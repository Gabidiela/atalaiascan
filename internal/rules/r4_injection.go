package rules

import (
	"fmt"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// CodeInjection (R4) detecta entradas não confiáveis interpoladas diretamente
// em código executável (`run:` e `actions/github-script`), onde `${{ }}` é
// substituído antes da execução e permite injetar comandos.
type CodeInjection struct{}

func (CodeInjection) ID() string { return "R4" }

func (r CodeInjection) Check(wf *parser.Workflow) []model.Finding {
	privileged := hasTrigger(wf, privilegedTriggers)
	var out []model.Finding
	for _, it := range texts(wf) {
		var sink string
		switch {
		case it.Kind == kindRun:
			sink = "`run:`"
		case it.Kind == kindWith && it.Key == "script" && it.Step.Uses != nil &&
			strings.EqualFold(it.Step.Uses.Slug(), "actions/github-script"):
			sink = "`script` do actions/github-script"
		default:
			continue
		}
		for _, e := range expressions(it.Text) {
			t, ctx := worstTaintIn(wf, e)
			if t == taintNone {
				continue
			}
			f := model.Finding{
				RuleID:    r.ID(),
				File:      wf.File,
				Pos:       it.posAt(e.Offset),
				Evidence:  strings.TrimSpace(e.Full),
				Reference: "CICD-SEC-4",
			}
			switch {
			case t == taintUntrusted && privileged:
				f.Severity = model.Critical
			case t == taintUntrusted:
				f.Severity = model.High
			default:
				f.Severity = model.Medium
			}
			f.Message = fmt.Sprintf("`%s` interpolado diretamente em %s: permite injeção de comandos; "+
				"passe o valor por uma variável de ambiente", ctx, sink)
			out = append(out, f)
		}
	}
	return out
}
