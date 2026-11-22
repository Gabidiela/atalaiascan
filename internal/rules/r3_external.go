package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// ExternalInputs (R3) detecta o uso inseguro de conteúdo externo em gatilhos
// privilegiados: o clássico "pwn request", em que um workflow com acesso a
// segredos faz checkout e executa o código de um pull request de terceiros.
type ExternalInputs struct{}

func (ExternalInputs) ID() string { return "R3" }

// Gatilhos que rodam com privilégios do repositório base mas processam PRs externos.
var prTriggers = map[string]bool{
	"pull_request_target": true,
	"workflow_run":        true,
	"issue_comment":       true,
}

// Referências que apontam para o código do PR (ref ou repository do checkout).
var untrustedRefRe = regexp.MustCompile(
	`(?i)github\.event\.pull_request\.(head\.|merge_commit_sha)|github\.head_ref|` +
		`github\.event\.workflow_run\.head_|refs/pull/`)

func (r ExternalInputs) Check(wf *parser.Workflow) []model.Finding {
	if !hasTrigger(wf, prTriggers) {
		return nil
	}
	var trigger string
	for _, t := range wf.Triggers {
		if prTriggers[t.Name] {
			trigger = t.Name
			break
		}
	}

	var out []model.Finding
	for _, j := range wf.Jobs {
		for i, s := range j.Steps {
			pos, evidence, ok := r.untrustedCheckout(s)
			if !ok || unprivileged(j, s) {
				continue
			}
			barrier := gateReason(wf, j, s)
			sev := model.High
			for _, next := range j.Steps[i+1:] {
				if next.Run != "" || (next.Uses != nil && next.Uses.Kind == model.KindLocal) {
					sev = model.Critical // o código do PR é executado em seguida
					break
				}
			}
			msg := fmt.Sprintf("Checkout do código de um pull request externo em workflow disparado por `%s`: "+
				"o código não confiável roda com o token e os segredos do repositório", trigger)
			if barrier != "" {
				// Há uma barreira visível, mas a ferramenta não confirma que ela bloqueia.
				sev = model.Low
				msg = fmt.Sprintf("Checkout do código de um pull request externo em workflow disparado por `%s`, "+
					"com barreira aparente (%s): confirme que ela bloqueia PRs não confiáveis", trigger, barrier)
			}
			out = append(out, model.Finding{
				RuleID:    r.ID(),
				Severity:  sev,
				Attention: barrier != "", // a barreira pode bloquear PRs não confiáveis; só a configuração do repositório confirma
				Message:   msg,
				File:      wf.File,
				Pos:       pos,
				Evidence:  evidence,
				Reference: "CICD-SEC-4",
			})
		}
	}
	return out
}

// untrustedCheckout informa se o step obtém o código de um PR externo.
func (ExternalInputs) untrustedCheckout(s *parser.Step) (model.Pos, string, bool) {
	if s.Uses != nil && strings.EqualFold(s.Uses.Slug(), "actions/checkout") {
		for _, kv := range s.With {
			if (kv.Key == "ref" || kv.Key == "repository") && untrustedRefRe.MatchString(kv.Value) {
				return kv.ValuePos, fmt.Sprintf("%s: %s", kv.Key, kv.Value), true
			}
		}
	}
	if strings.Contains(s.Run, "gh pr checkout") {
		return s.RunPos, "gh pr checkout", true
	}
	return model.Pos{}, "", false
}

// Condições que restringem o job a código ou autores de confiança: PR do
// próprio repositório (não de fork), associação do autor com o repositório ou
// rótulo posto por quem tem permissão de triagem.
var trustedCondRe = regexp.MustCompile(`(?i)head\.repo\.full_name\s*==\s*github\.repository|` +
	`head\.repo\.fork\s*==\s*false|author_association|github\.event\.(label|pull_request\.labels)|` +
	`\.labels\.\*?\.?name|permission`)

// permissionCheckRe reconhece um job (id, nome ou passos) que verifica a
// permissão de quem disparou o workflow antes de os demais rodarem.
var permissionCheckRe = regexp.MustCompile(`(?i)check[-_ ]?(user|actor)?[-_ ]?permission|get-?user-?permission|` +
	`collaborators/[^\s]*permission|author_association|membership|is[-_ ]?(maintainer|collaborator)`)

// gateReason descreve a barreira que antecede o job, ou "" se não há: ambiente de implantação
// (que pode exigir aprovação), condição `if` que restringe a confiáveis, ou um
// job de que ele depende (`needs`) que verifica a permissão de quem disparou.
// A barreira é suposta eficaz; a ferramenta não vê as regras de proteção do ambiente.
func gateReason(wf *parser.Workflow, j *parser.Job, s *parser.Step) string {
	switch {
	case j.Environment != "":
		return "ambiente `" + j.Environment + "`, que só protege se exigir aprovação"
	case trustedCondRe.MatchString(j.If) || trustedCondRe.MatchString(s.If):
		return "condição `if` que restringe a PRs de confiança"
	}
	byID := map[string]*parser.Job{}
	for _, o := range wf.Jobs {
		byID[o.ID] = o
	}
	seen := map[string]bool{}
	found := ""
	var walk func(*parser.Job) bool
	walk = func(cur *parser.Job) bool {
		for _, n := range cur.Needs {
			if seen[n] || byID[n] == nil {
				continue
			}
			seen[n] = true
			if isPermissionCheck(byID[n]) {
				found = n
				return true
			}
			if walk(byID[n]) {
				return true
			}
		}
		return false
	}
	if walk(j) {
		return "job `" + found + "` que verifica permissão"
	}
	return ""
}

func isPermissionCheck(j *parser.Job) bool {
	if permissionCheckRe.MatchString(j.ID) || permissionCheckRe.MatchString(j.Name) {
		return true
	}
	for _, s := range j.Steps {
		if (s.Uses != nil && permissionCheckRe.MatchString(s.Uses.Raw)) || permissionCheckRe.MatchString(s.Run) {
			return true
		}
	}
	return false
}

var secretRefRe = regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)

// unprivileged informa se o código do PR roda sem nada a roubar: o job declara
// `permissions` sem escrita, o checkout não guarda o token (`persist-credentials:
// false`) e nenhum segredo (além do GITHUB_TOKEN) é usado no job.
func unprivileged(j *parser.Job, checkout *parser.Step) bool {
	if j.Permissions == nil || j.Permissions.Shorthand == "write-all" {
		return false
	}
	for _, kv := range j.Permissions.Scopes {
		if strings.EqualFold(kv.Value, "write") {
			return false
		}
	}
	persistOff := false
	for _, kv := range checkout.With {
		if kv.Key == "persist-credentials" && strings.EqualFold(kv.Value, "false") {
			persistOff = true
		}
	}
	if checkout.Uses == nil || !persistOff {
		return false
	}
	usesSecret := func(text string) bool {
		for _, m := range secretRefRe.FindAllStringSubmatch(text, -1) {
			if m[1] != "GITHUB_TOKEN" {
				return true
			}
		}
		return false
	}
	for _, kv := range j.Env {
		if usesSecret(kv.Value) {
			return false
		}
	}
	for _, st := range j.Steps {
		if usesSecret(st.Run) {
			return false
		}
		for _, kv := range append(append([]parser.KV{}, st.With...), st.Env...) {
			if usesSecret(kv.Value) {
				return false
			}
		}
	}
	return true
}
