package rules

import (
	"regexp"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// expression é um trecho `${{ ... }}` dentro de um texto.
type expression struct {
	Full   string // incluindo `${{` e `}}`
	Body   string // conteúdo entre as chaves
	Offset int    // posição em bytes dentro do texto
}

var exprRe = regexp.MustCompile(`(?s)\$\{\{(.*?)\}\}`)

func expressions(text string) []expression {
	var out []expression
	for _, m := range exprRe.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, expression{Full: text[m[0]:m[1]], Body: text[m[2]:m[3]], Offset: m[0]})
	}
	return out
}

var (
	bracketStrRe = regexp.MustCompile(`\[\s*['"]([^'"\]]+)['"]\s*\]`)
	bracketIdxRe = regexp.MustCompile(`\[\s*(\d+|\*)\s*\]`)
	tokenRe      = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_*-]+)*`)
)

// tokens extrai os caminhos de contexto (ex.: github.event.issue.title) de uma
// expressão, normalizando `a['b']` e `a[0]` para `a.b` e `a.0`. Tudo em minúsculas,
// pois os nomes de contexto não diferenciam maiúsculas.
func tokens(body string) []string {
	b := bracketStrRe.ReplaceAllString(body, ".$1")
	b = bracketIdxRe.ReplaceAllString(b, ".$1")
	toks := tokenRe.FindAllString(b, -1)
	for i, t := range toks {
		toks[i] = strings.ToLower(t)
	}
	return toks
}

type taint int

const (
	taintNone taint = iota
	// taintInput: entrada controlada por quem dispara o workflow manualmente
	// ou por chamada (inputs, client_payload); exige permissão de escrita.
	taintInput
	// taintUntrusted: dado controlável por qualquer usuário externo
	// (título de issue, nome de branch de PR, mensagem de commit etc.).
	taintUntrusted
)

// Contextos com dados controláveis por atacantes, conforme a documentação do
// GitHub sobre injeção de scripts. `*` casa um segmento do caminho.
var untrustedContexts = []string{
	"github.head_ref",
	"github.event.issue.title",
	"github.event.issue.body",
	"github.event.comment.body",
	"github.event.review.body",
	"github.event.review_comment.body",
	"github.event.discussion.title",
	"github.event.discussion.body",
	"github.event.pull_request.title",
	"github.event.pull_request.body",
	"github.event.pull_request.head.ref",
	"github.event.pull_request.head.label",
	"github.event.pull_request.head.repo.default_branch",
	"github.event.pull_request.head.repo.description",
	"github.event.pull_request.head.repo.homepage",
	"github.event.pages.*.page_name",
	"github.event.head_commit.message",
	"github.event.head_commit.author.email",
	"github.event.head_commit.author.name",
	"github.event.head_commit.committer.email",
	"github.event.head_commit.committer.name",
	"github.event.commits.*.message",
	"github.event.commits.*.author.email",
	"github.event.commits.*.author.name",
	"github.event.workflow_run.head_branch",
	"github.event.workflow_run.head_commit.message",
	"github.event.workflow_run.head_commit.author.email",
	"github.event.workflow_run.head_commit.author.name",
	"github.event.workflow_run.head_repository.description",
	"github.event.workflow_run.pull_requests.*.head.ref",
	"github.event.workflow_run.pull_requests.*.head.repo.name",
}

var (
	untrustedRes []*regexp.Regexp
	inputRe      = regexp.MustCompile(`^((inputs|github\.event\.inputs|github\.event\.client_payload)\.[^.]|github\.ref_name$)`)
)

func init() {
	for _, c := range untrustedContexts {
		pat := strings.ReplaceAll(regexp.QuoteMeta(c), `\*`, `[^.]+`)
		untrustedRes = append(untrustedRes, regexp.MustCompile("^"+pat+"$"))
	}
}

func classify(token string) taint {
	for _, re := range untrustedRes {
		if re.MatchString(token) {
			return taintUntrusted
		}
	}
	if inputRe.MatchString(token) {
		return taintInput
	}
	return taintNone
}

// worstTaint devolve a pior contaminação entre os contextos de uma expressão
// e o contexto que a causou.
func worstTaint(e expression) (taint, string) { return worstTaintIn(nil, e) }

// worstTaintIn faz o mesmo, mas descarta o que não permite injetar comandos:
// expressões que só produzem verdadeiro/falso e inputs que o próprio workflow
// declara com tipo restrito (boolean, number, choice, environment). O GitHub
// valida esses tipos antes de executar o workflow, então o valor não pode
// carregar texto arbitrário. wf pode ser nil.
func worstTaintIn(wf *parser.Workflow, e expression) (taint, string) {
	if isBooleanExpr(e.Body) {
		return taintNone, ""
	}
	worst, which := taintNone, ""
	for _, tok := range tokens(e.Body) {
		if typedSafeInput(wf, tok) {
			continue
		}
		if t := classify(tok); t > worst {
			worst, which = t, tok
		}
	}
	return worst, which
}

// Tipos de input cujo valor o GitHub restringe antes da execução.
var safeInputTypes = map[string]bool{"boolean": true, "number": true, "choice": true, "environment": true}

// typedSafeInput informa se o token é um input declarado com tipo restrito.
func typedSafeInput(wf *parser.Workflow, token string) bool {
	if wf == nil {
		return false
	}
	var name string
	switch {
	case strings.HasPrefix(token, "inputs."):
		name = strings.TrimPrefix(token, "inputs.")
	case strings.HasPrefix(token, "github.event.inputs."):
		name = strings.TrimPrefix(token, "github.event.inputs.")
	default:
		return false
	}
	if i := strings.IndexByte(name, '.'); i >= 0 {
		name = name[:i]
	}
	return safeInputTypes[wf.InputTypes[name]]
}

var (
	comparisonRe = regexp.MustCompile(`^\s*!?\s*[\w.\-\[\]'"*]+\s*(==|!=|<=|>=|<|>)\s*[\w.\-'"]+\s*$`)
	predicateRe  = regexp.MustCompile(`(?i)^\s*!?\s*(contains|startsWith|endsWith)\s*\([^()]*\)\s*$`)
	negationRe   = regexp.MustCompile(`^\s*!\s*[\w.\-\[\]'"*]+\s*$`)
)

// isBooleanExpr informa se a expressão só pode produzir true ou false
// (comparação, negação ou contains/startsWith/endsWith, sem && nem ||).
func isBooleanExpr(body string) bool {
	if strings.Contains(body, "&&") || strings.Contains(body, "||") {
		return onlyLiteralOutcomes(body)
	}
	return comparisonRe.MatchString(body) || predicateRe.MatchString(body) || negationRe.MatchString(body)
}

var literalOperandRe = regexp.MustCompile(`^\s*(?:'[^']*'|"[^"]*"|true|false|null|-?\d+(?:\.\d+)?)\s*$`)

// onlyLiteralOutcomes reconhece o idioma `cond && 'a' || 'b'`: cada operando é
// uma comparação (condição) ou um literal (resultado), então o valor produzido
// é sempre um dos literais e nunca um conteúdo controlado por quem ataca. Um
// operando que seja um contexto qualquer (`github.event.issue.title`) desqualifica.
// Não há parênteses: expressões compostas ficam de fora.
func onlyLiteralOutcomes(body string) bool {
	if strings.ContainsAny(body, "()") {
		return false
	}
	parts := regexp.MustCompile(`&&|\|\|`).Split(body, -1)
	literals := 0
	for _, p := range parts {
		switch {
		case literalOperandRe.MatchString(p):
			literals++
		case comparisonRe.MatchString(p) || negationRe.MatchString(p):
		default:
			return false
		}
	}
	return literals > 0
}

// Gatilhos que rodam com o token/segredos do repositório base, mesmo quando
// disparados por conteúdo externo.
var privilegedTriggers = map[string]bool{
	"pull_request_target": true,
	"workflow_run":        true,
	"issue_comment":       true,
	"issues":              true,
	"discussion":          true,
	"discussion_comment":  true,
}

func hasTrigger(wf *parser.Workflow, set map[string]bool) bool {
	for _, t := range wf.Triggers {
		if set[t.Name] {
			return true
		}
	}
	return false
}

// textKind identifica a origem de um texto do workflow.
type textKind int

const (
	kindRun textKind = iota
	kindWith
	kindStepEnv
	kindJobEnv
	kindWorkflowEnv
)

// textItem é um texto do workflow que pode conter expressões ou valores sensíveis.
type textItem struct {
	Kind    textKind
	Key     string // nome da chave (env/with); vazio para run
	Text    string
	Pos     model.Pos // posição do valor
	Literal bool      // bloco literal (`|`)
	Job     *parser.Job
	Step    *parser.Step
}

// texts percorre run, with e env de todo o workflow.
func texts(wf *parser.Workflow) []textItem {
	var out []textItem
	for _, kv := range wf.Env {
		out = append(out, textItem{Kind: kindWorkflowEnv, Key: kv.Key, Text: kv.Value, Pos: kv.ValuePos, Literal: kv.Literal})
	}
	for _, j := range wf.Jobs {
		for _, kv := range j.Env {
			out = append(out, textItem{Kind: kindJobEnv, Key: kv.Key, Text: kv.Value, Pos: kv.ValuePos, Literal: kv.Literal, Job: j})
		}
		for _, s := range j.Steps {
			if s.Run != "" {
				out = append(out, textItem{Kind: kindRun, Text: s.Run, Pos: s.RunPos, Literal: s.RunLiteral, Job: j, Step: s})
			}
			for _, kv := range s.With {
				out = append(out, textItem{Kind: kindWith, Key: kv.Key, Text: kv.Value, Pos: kv.ValuePos, Literal: kv.Literal, Job: j, Step: s})
			}
			for _, kv := range s.Env {
				out = append(out, textItem{Kind: kindStepEnv, Key: kv.Key, Text: kv.Value, Pos: kv.ValuePos, Literal: kv.Literal, Job: j, Step: s})
			}
		}
	}
	return out
}

// posAt calcula a posição de um deslocamento dentro do texto de um item.
// Em blocos literais o conteúdo começa na linha seguinte ao indicador `|`.
func (t textItem) posAt(offset int) model.Pos {
	line := t.Pos.Line + strings.Count(t.Text[:offset], "\n")
	if t.Literal {
		line++
	}
	return model.Pos{Line: line, Col: t.Pos.Col}
}

// lineAt devolve a linha do texto que contém o deslocamento.
func lineAt(text string, offset int) string {
	start := strings.LastIndex(text[:offset], "\n") + 1
	end := strings.Index(text[offset:], "\n")
	if end < 0 {
		return text[start:]
	}
	return text[start : offset+end]
}
