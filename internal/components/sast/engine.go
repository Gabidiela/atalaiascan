// Package sast implementa a análise estática (sub-etapa C do módulo 3) do
// código das Actions, sobre a AST gerada pelo tree-sitter.
package sast

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/Gabidiela/atalaiascan/internal/model"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/bash"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// Lang é uma linguagem suportada pela análise.
type Lang int

const (
	LangNone Lang = iota
	LangBash
	LangJS
	LangTS
	LangPython
)

func (l Lang) grammar() *sitter.Language {
	switch l {
	case LangBash:
		return bash.GetLanguage()
	case LangJS:
		return javascript.GetLanguage()
	case LangTS:
		return typescript.GetLanguage()
	case LangPython:
		return python.GetLanguage()
	}
	return nil
}

// Hit é um achado dentro de um trecho de código, com posição 0-indexada
// relativa ao início do trecho. O chamador converte em model.Finding.
type Hit struct {
	RuleID   string
	Severity model.Severity
	Message  string
	Row, Col int    // 0-indexados, em bytes
	Evidence string // trecho de código
}

// Analyze analisa um trecho de código na linguagem indicada.
func Analyze(lang Lang, src []byte) ([]Hit, error) {
	g := lang.grammar()
	if g == nil {
		return nil, fmt.Errorf("linguagem não suportada")
	}
	p := sitter.NewParser()
	defer p.Close()
	p.SetLanguage(g)
	tree, err := p.ParseCtx(context.Background(), nil, src)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	a := &analysis{src: src, lang: lang, seen: map[string]bool{}}
	switch lang {
	case LangBash:
		a.bash(tree.RootNode())
	case LangJS, LangTS:
		a.js(tree.RootNode())
	case LangPython:
		a.python(tree.RootNode())
	}
	sort.SliceStable(a.hits, func(i, j int) bool {
		if a.hits[i].Row != a.hits[j].Row {
			return a.hits[i].Row < a.hits[j].Row
		}
		return a.hits[i].Col < a.hits[j].Col
	})
	return a.hits, nil
}

// analysis acumula os achados de um trecho.
type analysis struct {
	src  []byte
	lang Lang
	hits []Hit
	seen map[string]bool // evita o mesmo achado duas vezes na mesma posição
}

func (a *analysis) text(n *sitter.Node) string { return n.Content(a.src) }

func (a *analysis) add(n *sitter.Node, rule string, sev model.Severity, msg string) {
	p := n.StartPoint()
	key := fmt.Sprintf("%s:%d:%d", rule, p.Row, p.Column)
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	a.hits = append(a.hits, Hit{
		RuleID: rule, Severity: sev, Message: msg,
		Row: int(p.Row), Col: int(p.Column),
		Evidence: evidence(a.text(n)),
	})
}

// evidence reduz o trecho a uma linha curta para o relatório.
func evidence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = s[:117] + "..."
	}
	return s
}

// matches executa uma consulta e devolve, para cada casamento, as capturas
// por nome. Os predicados (#eq?, #match?) são filtrados aqui, porque a
// biblioteca não os aplica sozinha; mesmo assim, com mais de uma captura
// aninhada eles não são confiáveis, então os detectores conferem os nomes em Go.
func (a *analysis) matches(root *sitter.Node, query string) []map[string]*sitter.Node {
	q := compile(a.lang, query)
	qc := sitter.NewQueryCursor()
	defer qc.Close()
	qc.Exec(q, root)
	var out []map[string]*sitter.Node
	for {
		m, ok := qc.NextMatch()
		if !ok {
			break
		}
		m = qc.FilterPredicates(m, a.src)
		if len(m.Captures) == 0 {
			continue
		}
		caps := map[string]*sitter.Node{}
		for _, c := range m.Captures {
			caps[q.CaptureNameForId(c.Index)] = c.Node
		}
		out = append(out, caps)
	}
	return out
}

var (
	queryMu    sync.Mutex
	queryCache = map[string]*sitter.Query{}
)

// compile compila (uma vez) a consulta. Consultas inválidas são erro de
// programação e geram panic, detectado pelos testes.
func compile(lang Lang, query string) *sitter.Query {
	key := fmt.Sprint(lang) + "\x00" + query
	queryMu.Lock()
	defer queryMu.Unlock()
	if q, ok := queryCache[key]; ok {
		return q
	}
	q, err := sitter.NewQuery([]byte(query), lang.grammar())
	if err != nil {
		panic(fmt.Sprintf("consulta tree-sitter inválida (%v): %s", err, query))
	}
	queryCache[key] = q
	return q
}

// descendants percorre a subárvore de n (inclusive), em pré-ordem.
func descendants(n *sitter.Node, visit func(*sitter.Node) bool) {
	if n == nil || !visit(n) {
		return
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		descendants(n.NamedChild(i), visit)
	}
}

// containsType informa se a subárvore de n contém algum nó dos tipos dados.
func containsType(n *sitter.Node, types ...string) bool {
	found := false
	descendants(n, func(c *sitter.Node) bool {
		for _, t := range types {
			if c.Type() == t {
				found = true
			}
		}
		return !found
	})
	return found
}

// Variáveis de ambiente que costumam guardar credenciais.
var sensitiveVarRe = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|ACCESS_?KEY)`)

// Variáveis que, escritas em GITHUB_ENV, alteram a execução dos passos seguintes.
var dangerousEnvRe = regexp.MustCompile(`\b(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|NODE_OPTIONS|BASH_ENV|ENV|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|GIT_ASKPASS|GIT_SSH_COMMAND)\b`)

// httpURLRe casa URLs sem TLS (exceto localhost).
var httpURLRe = regexp.MustCompile(`http://(?:[^/\s"'` + "`" + `]*)`)

func insecureURL(s string) bool {
	for _, u := range httpURLRe.FindAllString(s, -1) {
		host := strings.TrimPrefix(u, "http://")
		if !strings.HasPrefix(host, "localhost") && !strings.HasPrefix(host, "127.0.0.1") && host != "" {
			return true
		}
	}
	return false
}

// MaskExpressions troca as expressões `${{ ... }}` por caracteres neutros do
// mesmo tamanho, preservando linhas e colunas: o GitHub as substitui antes da
// execução e elas confundem o parser da linguagem.
func MaskExpressions(src string) string {
	b := []byte(src)
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '$' || b[i+1] != '{' || b[i+2] != '{' {
			continue
		}
		end := strings.Index(src[i:], "}}")
		if end < 0 {
			break
		}
		for j := i; j < i+end+2; j++ {
			if b[j] != '\n' {
				b[j] = 'X'
			}
		}
		i += end + 1
	}
	return string(b)
}
