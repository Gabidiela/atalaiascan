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
			if !ok {
				continue
			}
			sev := model.High
			for _, next := range j.Steps[i+1:] {
				if next.Run != "" || (next.Uses != nil && next.Uses.Kind == model.KindLocal) {
					sev = model.Critical // o código do PR é executado em seguida
					break
				}
			}
			out = append(out, model.Finding{
				RuleID:   r.ID(),
				Severity: sev,
				Message: fmt.Sprintf("Checkout do código de um pull request externo em workflow disparado por `%s`: "+
					"o código não confiável roda com o token e os segredos do repositório", trigger),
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
