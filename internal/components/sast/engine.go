// Package sast implementa a análise estática (sub-etapa C do módulo 3) do
// código das Actions, sobre a AST gerada pelo tree-sitter.
package sast

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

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

// Analyze analisa um trecho de código na linguagem indicada. Strings em base64
// que decodificam para código também são analisadas (veja embedded).
func Analyze(lang Lang, src []byte) ([]Hit, error) { return analyze(lang, src, 0) }

func analyze(lang Lang, src []byte, depth int) ([]Hit, error) {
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
	a.findAliases(tree.RootNode())
	switch lang {
	case LangBash:
		a.bash(tree.RootNode())
	case LangJS, LangTS:
		a.js(tree.RootNode())
	case LangPython:
		a.python(tree.RootNode())
	}
	a.embedded(depth)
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
	// aliases: variáveis locais que recebem uma variável de ambiente sensível
	// (`const t = process.env.GH_TOKEN`), para seguir o valor até um destino.
	aliases []alias
	// decls: texto atribuído a cada variável local (todas as declarações de um
	// nome no arquivo), para seguir de onde vem o argumento de uma execução dinâmica.
	decls map[string][]decl
}

// alias vale somente dentro do escopo (função ou arquivo) em que foi atribuído:
// em código minificado, o mesmo nome curto é reutilizado em muitas funções.
type decl struct {
	text  string
	scope *sitter.Node
}

type alias struct {
	name, env string
	scope     *sitter.Node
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

// notSecretNameRe reconhece nomes que citam um termo sensível mas guardam
// texto, caminho ou endereço (PASSWORD_DEPRECATION_NUDGE, TOKEN_FILE, SECRET_URL).
var notSecretNameRe = regexp.MustCompile(`(?i)_(NUDGE|MESSAGE|MSG|TEXT|HINT|LABEL|NAME|FILE|PATH|URL|DIR|WARNING|HELP)$`)

// notSecretPrefixRe: `missing_secret`, `unset_token` guardam o nome do que falta.
var notSecretPrefixRe = regexp.MustCompile(`(?i)^(missing|unset|required|expected|invalid)[_-]`)

// isSensitiveName informa se o nome de variável indica um segredo.
func isSensitiveName(name string) bool {
	return sensitiveVarRe.MatchString(name) && !notSecretNameRe.MatchString(name) && !notSecretPrefixRe.MatchString(name)
}

// integrityRe reconhece a verificação de integridade do que foi baixado
// (checksum, assinatura PGP, cosign). Um script que a faz trata o download
// como dado a conferir, e não como entrada confiável.
var integrityRe = regexp.MustCompile(`(?i)\b(sha(?:1|224|256|384|512)sum|shasum|gpgv?\s+--(?:verify|status-fd)|gpgv\b|cosign\s+verify|minisign|openssl\s+dgst|sha256sum\s+-c|Get-FileHash)\b`)

func (a *analysis) verifiesIntegrity() bool { return integrityRe.Match(a.src) }

// paramNames devolve os nomes de parâmetros das funções que envolvem o nó.
func (a *analysis) isParamOfEnclosingFunc(n *sitter.Node) bool {
	if n.Type() != "identifier" {
		return false
	}
	name := a.text(n)
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p.Type() {
		case "function_declaration", "function_expression", "function", "arrow_function", "method_definition", "generator_function", "generator_function_declaration":
			if ps := p.ChildByFieldName("parameters"); ps != nil {
				for i := 0; i < int(ps.NamedChildCount()); i++ {
					if a.text(ps.NamedChild(i)) == name {
						return true
					}
				}
			} else if pp := p.ChildByFieldName("parameter"); pp != nil && a.text(pp) == name {
				return true
			}
		}
	}
	return false
}

// pathLikeEnvRe: variáveis que só carregam código se o diretório for controlado
// por quem ataca; com um caminho fixo da própria Action (setup-python) são normais.
var pathLikeEnvRe = regexp.MustCompile(`^(LD_LIBRARY_PATH|PYTHONPATH)$`)

// Variáveis que, escritas em GITHUB_ENV, alteram a execução dos passos seguintes.
var dangerousEnvRe = regexp.MustCompile(`\b(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|NODE_OPTIONS|BASH_ENV|ENV|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|GIT_ASKPASS|GIT_SSH_COMMAND)\b`)

// httpURLRe casa URLs sem TLS (exceto localhost).
var httpURLRe = regexp.MustCompile(`http://(?:[^/\s"'` + "`" + `]*)`)

func insecureURL(s string) bool {
	for _, u := range httpURLRe.FindAllString(s, -1) {
		switch h := hostOf(u); h {
		case "localhost", "127.0.0.1", "[::1]", "0.0.0.0", "":
		default:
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

// --- Destinos de rede ---

var (
	urlRe = regexp.MustCompile("https?://(?:\\$\\{[^}]*\\}|[^\\s\"'`)<>}])+")
	// Hospedagens e registros de pacotes conhecidos. A requisição a eles é o uso
	// normal de uma Action; o que merece atenção é o destino desconhecido.
	trustedHostRe = regexp.MustCompile(`(?i)^(?:[a-z0-9-]+\.)*(?:github\.com|githubusercontent\.com|githubapp\.com|npmjs\.org|npmjs\.com|pypi\.org|pythonhosted\.org|rubygems\.org|crates\.io|ghcr\.io|docker\.io|golang\.org|go\.dev|maven\.org|nuget\.org|codecov\.io|codspeed\.io|docker\.com|helm\.sh|hashicorp\.com|nodejs\.org|dot\.net|nixos\.org|python\.org|rust-lang\.org|rustup\.rs|anthropic\.com|openai\.com|googleapis\.com|amazonaws\.com|azure\.com|microsoft\.com|gitlab\.com|bitbucket\.org|sigstore\.dev|keybase\.io)$`)
)

func hostOf(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(u), "https://"), "http://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndex(u, "@"); i >= 0 { // usuario:senha@host
		u = u[i+1:]
	}
	if i := strings.Index(u, ":"); i >= 0 && !strings.HasPrefix(u, "[") { // porta
		u = u[:i]
	}
	return u
}

// trustedURL informa se a URL aponta para a própria máquina ou para uma
// hospedagem conhecida. Gists não contam: foram usados para distribuir código
// malicioso no comprometimento do tj-actions/changed-files.
func trustedURL(u string) bool {
	h := hostOf(u)
	switch h {
	case "localhost", "127.0.0.1", "[::1]", "0.0.0.0":
		return true
	}
	if strings.HasPrefix(h, "gist.") {
		return false
	}
	return trustedHostRe.MatchString(h)
}

// hasUntrustedURL informa se o texto contém uma URL literal para um destino
// que não é confiável.
func hasUntrustedURL(s string) bool {
	for _, u := range urlRe.FindAllString(s, -1) {
		if !trustedURL(u) {
			return true
		}
	}
	return false
}

// --- Código embutido em base64 ---

var b64Re = regexp.MustCompile("[\"'`]([A-Za-z0-9+/]{120,}={0,2})[\"'`]")

var codeHintRe = regexp.MustCompile(`(?m)(^#!|\bimport \w|\bdef \w+\(|\brequire\(|\bfunction\b|\bcurl\b|\bwget\b|/proc/|\bsudo\b|\bsubprocess\b|\beval\b|\bexec\b|\bos\.|\bbash\b|\becho\b)`)

// decodeCode decodifica uma string base64 e devolve o texto, se parecer código.
func decodeCode(enc string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) < 40 || len(raw) > 4<<20 || !utf8.Valid(raw) {
		return "", false
	}
	printable := 0
	for _, c := range raw {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 127) {
			printable++
		}
	}
	if float64(printable)/float64(len(raw)) < 0.95 || !codeHintRe.Match(raw) {
		return "", false
	}
	return string(raw), true
}

// guessLang escolhe a linguagem de um código decodificado, pelo shebang ou
// por palavras características.
func guessLang(code string) Lang {
	first, _, _ := strings.Cut(code, "\n")
	switch {
	case strings.HasPrefix(first, "#!") && strings.Contains(first, "python"):
		return LangPython
	case strings.HasPrefix(first, "#!") && strings.Contains(first, "node"):
		return LangJS
	case strings.HasPrefix(first, "#!"):
		return LangBash
	case regexp.MustCompile(`(?m)^\s*(import \w|from \w+ import|def \w+\()`).MatchString(code):
		return LangPython
	case strings.Contains(code, "require(") || strings.Contains(code, "=>") || strings.Contains(code, "function"):
		return LangJS
	}
	return LangBash
}

// embedded analisa o código escondido em strings base64 (ex.: um script que o
// shell decodifica com `base64 -d` e executa). Os achados ficam na posição da
// string codificada, pois o texto decodificado não existe no arquivo.
func (a *analysis) embedded(depth int) {
	if depth >= 2 {
		return
	}
	for _, m := range b64Re.FindAllSubmatchIndex(a.src, -1) {
		code, ok := decodeCode(string(a.src[m[2]:m[3]]))
		if !ok {
			continue
		}
		hits, err := analyze(guessLang(code), []byte(code), depth+1)
		if err != nil || len(hits) == 0 {
			continue
		}
		row := strings.Count(string(a.src[:m[2]]), "\n")
		col := m[2] - (strings.LastIndex(string(a.src[:m[2]]), "\n") + 1)
		for _, h := range hits {
			key := fmt.Sprintf("b64:%s:%d:%d:%s", h.RuleID, row, col, h.Message)
			if a.seen[key] {
				continue
			}
			a.seen[key] = true
			a.hits = append(a.hits, Hit{
				RuleID: h.RuleID, Severity: h.Severity,
				Message: "[código embutido em base64] " + h.Message,
				Row:     row, Col: col, Evidence: h.Evidence,
			})
		}
	}
}

// --- Leitura da memória do runner ---

// runnerMemRe casa o acesso à memória de outro processo: /proc/<pid>/mem ou
// /proc/<pid>/maps (e não /proc/meminfo).
var runnerMemRe = regexp.MustCompile("/proc/[^\\s\"'`]*/(?:mem|maps)\\b")

// runnerMemoryString informa se a string literal indica leitura da memória do
// processo do runner (técnica do ataque ao tj-actions). O nome Runner.Worker
// sozinho não basta: ferramentas legítimas o citam (o CodeQL instrumenta o
// Runner.Worker.exe); só conta junto de acesso a /proc no mesmo código.
func (a *analysis) runnerMemoryString(s string) bool {
	if runnerMemRe.MatchString(s) {
		return true
	}
	return strings.Contains(s, "Runner.Worker") && strings.Contains(string(a.src), "/proc")
}

const runnerMemoryMsg = "Leitura da memória do processo do runner: técnica usada para extrair segredos (caso tj-actions/changed-files)"

// --- Variáveis de ambiente sensíveis levadas a um destino ---

var (
	jsEnvRe    = regexp.MustCompile(`process\.env(?:\.|\[\s*['"])([A-Za-z0-9_]+)`)
	pyEnvRe    = regexp.MustCompile(`os\.(?:environ\s*\[\s*|environ\.get\(\s*|getenv\(\s*)['"]([A-Za-z0-9_]+)`)
	hostPropRe = regexp.MustCompile(`\b(?:host|hostname)\s*:\s*['"]([^'"]+)['"]`)
)

func (a *analysis) envRegexp() *regexp.Regexp {
	if a.lang == LangPython {
		return pyEnvRe
	}
	return jsEnvRe
}

// sensitiveEnvName devolve a primeira variável de ambiente sensível lida no
// texto. Variáveis internas do runner (ACTIONS_*) são lidas pelas bibliotecas
// @actions/* e não contam.
func (a *analysis) sensitiveEnvName(text string) string {
	for _, m := range a.envRegexp().FindAllStringSubmatch(text, -1) {
		if isSensitiveName(m[1]) && !strings.HasPrefix(m[1], "ACTIONS_") {
			return m[1]
		}
	}
	return ""
}

// findAliases registra as variáveis locais que recebem uma variável sensível,
// com o escopo em que valem.
func (a *analysis) findAliases(root *sitter.Node) {
	var query string
	var scopeTypes map[string]bool
	switch a.lang {
	case LangJS, LangTS:
		query = `(variable_declarator name: (identifier) @n value: (_) @v)`
		scopeTypes = map[string]bool{"statement_block": true, "program": true}
	case LangPython:
		query = `(assignment left: (identifier) @n right: (_) @v)`
		scopeTypes = map[string]bool{"block": true, "module": true}
	default:
		return
	}
	for _, m := range a.matches(root, query) {
		name := a.text(m["n"])
		if a.decls == nil {
			a.decls = map[string][]decl{}
		}
		if sc := scopeOf(m["n"], scopeTypes); sc != nil {
			a.decls[name] = append(a.decls[name], decl{a.text(m["v"]), sc})
		}
		env := a.sensitiveEnvName(a.text(m["v"]))
		// Um objeto ou lista que contém o segredo (`config = {token: process.env.X}`)
		// não é o segredo: usar `config.nome` não o imprime nem o envia.
		if t := m["v"].Type(); t == "object" || t == "array" || t == "dictionary" || t == "list" {
			continue
		}
		if env == "" || len(name) < 3 { // nomes de 1-2 letras: código minificado
			continue
		}
		scope := scopeOf(m["n"], scopeTypes)
		if scope != nil {
			a.aliases = append(a.aliases, alias{name: name, env: env, scope: scope})
		}
	}
}

// sensitiveRef devolve o nome da primeira variável de ambiente sensível usada
// no texto da chamada `at`, diretamente ou por uma variável local que a
// recebeu no mesmo escopo; "" se nenhuma.
func (a *analysis) sensitiveRef(text string, at *sitter.Node) string {
	if v := a.sensitiveEnvName(text); v != "" {
		return v
	}
	for _, al := range a.aliases {
		if at.StartByte() < al.scope.StartByte() || at.EndByte() > al.scope.EndByte() {
			continue
		}
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(al.name) + `\b`).MatchString(plainStringRe.ReplaceAllString(text, `""`)) {
			return al.env
		}
	}
	return ""
}

// untrustedDest informa se o texto de uma chamada de rede aponta para um
// destino literal que não é confiável: uma URL ou a opção host/hostname.
func untrustedDest(text string) bool {
	if hasUntrustedURL(text) {
		return true
	}
	for _, m := range hostPropRe.FindAllStringSubmatch(text, -1) {
		if !trustedURL("https://" + m[1]) {
			return true
		}
	}
	return false
}

// cleanText devolve o texto do nó sem os comentários (trocados por espaços): uma
// URL citada em um comentário não é um destino de rede.
func (a *analysis) cleanText(n *sitter.Node) string {
	b := []byte(a.text(n))
	base := n.StartByte()
	descendants(n, func(c *sitter.Node) bool {
		if c.Type() == "comment" {
			for i := c.StartByte(); i < c.EndByte() && int(i-base) < len(b); i++ {
				b[i-base] = ' '
			}
			return false
		}
		return true
	})
	return string(b)
}

// externalOriginRe reconhece o que indica valor vindo de fora do código: entrada
// da Action, ambiente, argumentos, rede, arquivos, dados decodificados.
var externalOriginRe = regexp.MustCompile(`getInput|getMultilineInput|process\.env|process\.argv|\binputs?\b|\bcontext\b|payload|` +
	`Buffer\.from|\batob\b|base64|\bfetch\b|axios|https?\.|\bresponse\b|\.data\b|\.body\b|readFile|require\(|os\.environ|sys\.argv|\bargv\b`)

// plainStringRe casa textos entre aspas simples ou duplas (não templates): o
// nome de uma variável dentro de uma mensagem não é uso da variável.
var plainStringRe = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'`)

var identRe = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)

// hasExternalOrigin informa se o argumento de uma execução dinâmica tem origem
// externa visível: no próprio texto ou, seguindo um nível, na declaração das
// variáveis locais que ele usa. Sem origem visível (`new Function(params, source)`
// de um motor de templates, `execSync(cmd)` com `cmd` montado só com literais),
// o achado não é reportado: não há como saber de onde vem o valor, e as
// bibliotecas empacotadas dominam esse caso.
func (a *analysis) hasExternalOrigin(text string, at *sitter.Node) bool {
	text = codeOnly(text)
	if externalOriginRe.MatchString(text) {
		return true
	}
	for _, id := range identRe.FindAllString(text, -1) {
		for _, d := range a.decls[id] {
			// só declarações do escopo da chamada: em código minificado o mesmo
			// nome é reutilizado em muitas funções.
			if at.StartByte() >= d.scope.StartByte() && at.EndByte() <= d.scope.EndByte() && externalOriginRe.MatchString(codeOnly(d.text)) {
				return true
			}
		}
	}
	return false
}

// scopeOf devolve o bloco (função ou arquivo) em que o nó vale.
func scopeOf(n *sitter.Node, types map[string]bool) *sitter.Node {
	sc := n.Parent()
	for sc != nil && !types[sc.Type()] {
		sc = sc.Parent()
	}
	return sc
}

var templateRe = regexp.MustCompile("`(?:[^`\\\\]|\\\\.)*`")
var templateExprRe = regexp.MustCompile(`\$\{([^}]*)\}`)

// codeOnly devolve o texto sem o conteúdo de strings: o que vale são as
// expressões. `"... process.env ..."` é só texto; `${process.env.X}` num
// template é código.
func codeOnly(text string) string {
	text = templateRe.ReplaceAllStringFunc(text, func(t string) string {
		var parts []string
		for _, m := range templateExprRe.FindAllStringSubmatch(t, -1) {
			parts = append(parts, m[1])
		}
		return "(" + strings.Join(parts, ",") + ")"
	})
	return plainStringRe.ReplaceAllString(text, `""`)
}
