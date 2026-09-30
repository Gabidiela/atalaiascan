// Package rules implementa o Motor de Regras: verificações de segurança
// aplicadas à estrutura de um workflow.
package rules

import (
	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// Rule é uma verificação de segurança sobre um workflow.
type Rule interface {
	ID() string
	Check(wf *parser.Workflow) []model.Finding
}

// Default devolve o conjunto de regras ativas.
func Default() []Rule {
	return []Rule{
		Permissions{},
		Secrets{},
		ExternalInputs{},
		CodeInjection{},
		PinnedActions{},
	}
}

// Result agrega o que o Motor de Regras produz para um workflow:
// os achados e as Actions externas a serem analisadas pelo módulo 3.
type Result struct {
	Findings []model.Finding
	Actions  []model.ActionRef
}

// Run aplica as regras ao workflow.
func Run(wf *parser.Workflow, rs []Rule) Result {
	var res Result
	for _, r := range rs {
		res.Findings = append(res.Findings, r.Check(wf)...)
	}
	res.Actions = wf.Actions()
	return res
}
