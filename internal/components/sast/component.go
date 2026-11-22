package sast

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/components"
	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
	"github.com/Gabidiela/atalaiascan/internal/rules"
)

// Regras do Motor de Regras que também valem para os passos `run:` de
// Actions composite e workflows reutilizáveis.
var stepRules = []rules.Rule{rules.Secrets{}, rules.CodeInjection{}}

// AnalyzeComponent aplica a análise estática ao código de um componente já
// obtido. O que é analisado depende do tipo:
//   - node: os arquivos executados (runs.main, pre e post);
//   - composite e workflow reutilizável: os passos `run:` e, para composite,
//     os scripts do diretório da Action;
//   - docker: o Dockerfile e os scripts do diretório da Action.
func AnalyzeComponent(c *components.Component) []model.Finding {
	if c.Err != nil || c.Dir == "" {
		return nil
	}
	an := &componentAnalysis{c: c}
	actionDir := c.Ref.Path

	switch c.Type {
	case components.TypeNode:
		for _, f := range []string{c.Action.Main, c.Action.Pre, c.Action.Post} {
			if f != "" {
				an.file(joinRel(actionDir, f))
			}
		}
	case components.TypeComposite:
		an.steps(c.MetaFile, c.Action.Steps)
		an.scripts(actionDir)
	case components.TypeWorkflow:
		for _, j := range c.Workflow.Jobs {
			an.steps(c.MetaFile, j.Steps)
		}
	case components.TypeDocker:
		if img := c.Action.Image; img != "" && !strings.HasPrefix(img, "docker://") {
			an.dockerfile(joinRel(actionDir, img))
		}
		// Com `image: docker://...` a imagem já está pronta: os scripts do
		// repositório (desenvolvimento, testes) não fazem parte da Action.
		if !strings.HasPrefix(c.Action.Image, "docker://") {
			an.scripts(actionDir)
		}
	}
	return an.out
}

type componentAnalysis struct {
	c        *components.Component
	out      []model.Finding
	analyzed map[string]bool
}

func (an *componentAnalysis) emit(rel string, hits []Hit, posOf func(Hit) model.Pos) {
	for _, h := range hits {
		f := model.Finding{
			RuleID:    h.RuleID,
			Severity:  h.Severity,
			Message:   h.Message,
			Pos:       posOf(h),
			Evidence:  h.Evidence,
			Reference: reference(h.RuleID),
			// "confira o destino": a requisição só é problema conforme o uso.
			Attention: h.RuleID == RuleRequest && h.Severity == model.Low,
		}
		an.c.Locate(&f, rel)
		an.out = append(an.out, f)
	}
}

// reference associa cada detector à categoria do OWASP Top 10 CI/CD.
func reference(rule string) string {
	switch rule {
	case RuleSensitive:
		return "CICD-SEC-6" // higiene de credenciais
	case RuleEnvFile, RuleDynExec:
		return "CICD-SEC-4" // execução de pipeline envenenada
	case RulePrivilege:
		return "CICD-SEC-7" // configuração insegura do sistema
	}
	return "CICD-SEC-3" // dependências / cadeia de suprimentos
}

// file analisa um arquivo de código (rel é relativo à raiz do repositório).
func (an *componentAnalysis) file(rel string) {
	if an.analyzed == nil {
		an.analyzed = map[string]bool{}
	}
	if an.analyzed[rel] {
		return
	}
	an.analyzed[rel] = true
	src, err := os.ReadFile(filepath.Join(an.c.Dir, filepath.FromSlash(rel)))
	if err != nil {
		return // arquivo ausente ou ignorado na extração (tamanho)
	}
	lang := detectLang(rel, src)
	if lang == LangNone {
		return
	}
	hits, err := Analyze(lang, src)
	if err != nil {
		return
	}
	an.emit(rel, hits, func(h Hit) model.Pos { return model.Pos{Line: h.Row + 1, Col: h.Col + 1} })
}

// steps aplica R2, R4 e a análise de shell aos passos `run:`.
func (an *componentAnalysis) steps(metaFile string, steps []*parser.Step) {
	wf := &parser.Workflow{File: an.c.FileAt(metaFile), Jobs: []*parser.Job{{ID: "steps", Steps: steps}}}
	for _, r := range stepRules {
		for _, f := range r.Check(wf) {
			an.c.Locate(&f, metaFile)
			an.out = append(an.out, f)
		}
	}

	lines := readLines(filepath.Join(an.c.Dir, filepath.FromSlash(metaFile)))
	for _, s := range steps {
		if s.Run == "" {
			continue
		}
		lang := LangBash
		switch sh := strings.Fields(s.Shell); {
		case len(sh) == 0, sh[0] == "bash", sh[0] == "sh":
		case strings.HasPrefix(sh[0], "python"):
			lang = LangPython
		default:
			continue // pwsh, cmd e outros não são analisados
		}
		hits, err := Analyze(lang, []byte(MaskExpressions(s.Run)))
		if err != nil {
			continue
		}
		indent := blockIndent(lines, s.RunPos.Line)
		an.emit(metaFile, hits, func(h Hit) model.Pos {
			if s.RunLiteral {
				return model.Pos{Line: s.RunPos.Line + 1 + h.Row, Col: indent + h.Col + 1}
			}
			if h.Row == 0 {
				return model.Pos{Line: s.RunPos.Line, Col: s.RunPos.Col + h.Col}
			}
			return model.Pos{Line: s.RunPos.Line + h.Row, Col: h.Col + 1}
		})
	}
}

// scripts analisa os scripts do diretório da Action (rel à raiz do repositório),
// exceto testes e configuração do próprio repositório.
func (an *componentAnalysis) scripts(dir string) {
	root := filepath.Join(an.c.Dir, filepath.FromSlash(dir))
	var files []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && skipDir[strings.ToLower(name)] {
				return filepath.SkipDir
			}
			return nil
		}
		if testFileRe.MatchString(name) {
			return nil
		}
		rel, err := filepath.Rel(an.c.Dir, p)
		if err == nil {
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(files)
	for _, f := range files {
		if path.Base(f) == "Dockerfile" || strings.HasPrefix(path.Base(f), "Dockerfile.") {
			an.dockerfile(f)
			continue
		}
		an.file(f)
	}
}

var (
	skipDir = map[string]bool{
		".github": true, "test": true, "tests": true, "__tests__": true, "__test__": true,
		"__mocks__": true, "spec": true, "fixtures": true, "testdata": true, "docs": true, "examples": true,
	}
	testFileRe = regexp.MustCompile(`(?i)(\.(test|spec)\.[a-z]+$|\.d\.ts$|_test\.py$|^test_.*\.py$)`)
)

// detectLang escolhe a linguagem pela extensão ou, sem extensão, pelo shebang.
func detectLang(rel string, src []byte) Lang {
	switch strings.ToLower(path.Ext(rel)) {
	case ".sh", ".bash":
		return LangBash
	case ".js", ".mjs", ".cjs":
		return LangJS
	case ".ts", ".mts", ".cts":
		return LangTS
	case ".py":
		return LangPython
	case "":
		line, _, _ := bytes.Cut(src, []byte("\n"))
		if !bytes.HasPrefix(line, []byte("#!")) {
			return LangNone
		}
		switch l := string(line); {
		case strings.Contains(l, "python"):
			return LangPython
		case strings.Contains(l, "node"):
			return LangJS
		case strings.Contains(l, "sh"):
			return LangBash
		}
	}
	return LangNone
}

var dockerFromRe = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?`)

// dockerfile analisa um Dockerfile: imagens base sem digest e os comandos RUN,
// passados pela análise de shell com as posições originais.
func (an *componentAnalysis) dockerfile(rel string) {
	if an.analyzed == nil {
		an.analyzed = map[string]bool{}
	}
	if an.analyzed[rel] {
		return
	}
	an.analyzed[rel] = true
	lines := readLines(filepath.Join(an.c.Dir, filepath.FromSlash(rel)))
	if lines == nil {
		return
	}
	stages := map[string]bool{"scratch": true}
	for i := 0; i < len(lines); i++ {
		// Junta as linhas de continuação (\) da instrução.
		start := i
		for i < len(lines)-1 && strings.HasSuffix(strings.TrimRight(lines[i], " \t"), "\\") {
			i++
		}
		instr := lines[start : i+1]
		head := strings.TrimSpace(instr[0])
		upper := strings.ToUpper(head)

		switch {
		case strings.HasPrefix(upper, "FROM "):
			m := dockerFromRe.FindStringSubmatch(head)
			if m == nil {
				continue
			}
			img := m[1]
			if m[2] != "" {
				stages[strings.ToLower(m[2])] = true
			}
			if stages[strings.ToLower(img)] || strings.Contains(img, "$") {
				continue
			}
			col := strings.Index(instr[0], img) + 1
			for _, f := range rules.CheckPinned(an.c.FileAt(rel), model.ParseUses("docker://"+img, model.Pos{Line: start + 1, Col: col})) {
				f.Message = "Imagem base do Dockerfile referenciada por tag em vez de digest (@sha256:...)"
				f.Evidence = head
				an.c.Locate(&f, rel)
				an.out = append(an.out, f)
			}

		case strings.HasPrefix(upper, "RUN "):
			// Troca "RUN" e opções (--mount=...) por espaços para manter as colunas.
			script := strings.Join(instr, "\n")
			first := strings.Index(script, head[:3]) + 3
			rest := script[first:]
			for {
				trimmed := strings.TrimLeft(rest, " \t")
				if !strings.HasPrefix(trimmed, "--") {
					break
				}
				end := strings.IndexAny(trimmed, " \t\n")
				if end < 0 {
					end = len(trimmed)
				}
				rest = strings.Repeat(" ", len(rest)-len(trimmed)+end) + trimmed[end:]
			}
			if strings.HasPrefix(strings.TrimSpace(rest), "[") {
				continue // forma exec (JSON): sem shell
			}
			script = strings.Repeat(" ", first) + rest
			hits, err := Analyze(LangBash, []byte(script))
			if err != nil {
				continue
			}
			an.emit(rel, hits, func(h Hit) model.Pos {
				return model.Pos{Line: start + 1 + h.Row, Col: h.Col + 1}
			})
		}
	}
}

func readLines(file string) []string {
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// blockIndent devolve a indentação do conteúdo de um bloco literal que
// começa após a linha line (1-indexada) do arquivo.
func blockIndent(lines []string, line int) int {
	for i := line; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "" {
			return len(lines[i]) - len(strings.TrimLeft(lines[i], " \t"))
		}
	}
	return 0
}

func joinRel(dir, file string) string {
	return path.Clean(path.Join(dir, file))
}
