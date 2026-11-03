package rules

import (
	"fmt"
	"regexp"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// PinnedActions (R5) sinaliza Actions externas que não estão fixadas por hash
// imutável. A lista de Actions para o módulo 3 vem de Workflow.Actions().
type PinnedActions struct{}

func (PinnedActions) ID() string { return "R5" }

// Versões no formato v1, 1.2, v1.2.3: tags que costumam ser mutáveis.
var versionTagRe = regexp.MustCompile(`^v?\d+(\.\d+)*$`)

func (r PinnedActions) Check(wf *parser.Workflow) []model.Finding {
	var out []model.Finding
	for _, j := range wf.Jobs {
		if j.Uses != nil {
			out = append(out, CheckPinned(wf.File, *j.Uses)...)
		}
		for _, s := range j.Steps {
			if s.Uses != nil {
				out = append(out, CheckPinned(wf.File, *s.Uses)...)
			}
		}
	}
	return out
}

// CheckPinned aplica a verificação da R5 a uma única referência. É usada
// também pelo Analisador de Componentes nas dependências das Actions.
func CheckPinned(file string, ref model.ActionRef) []model.Finding {
	if ref.IsPinned() {
		return nil
	}
	f := model.Finding{
		RuleID:    PinnedActions{}.ID(),
		File:      file,
		Pos:       ref.Pos,
		Evidence:  "uses: " + ref.Raw,
		Reference: "CICD-SEC-3",
	}
	switch {
	case ref.Kind == model.KindDynamic:
		f.Severity = model.Low
		f.Message = "Referência montada com expressão `${{ }}`: a Action executada só é conhecida em tempo de execução e não pôde ser verificada"
	case ref.Kind == model.KindDocker:
		f.Severity = model.Medium
		f.Message = "Imagem Docker referenciada por tag em vez de digest (@sha256:...)"
	case ref.Ref == "":
		f.Severity = model.High
		f.Message = "Action sem versão (`@ref`): não é possível garantir qual código será executado"
	case versionTagRe.MatchString(ref.Ref):
		f.Severity = model.Medium
		f.Message = fmt.Sprintf("Action referenciada pela tag `%s`, que pode ser movida para outro commit; fixe o SHA completo", ref.Ref)
	default:
		f.Severity = model.High
		f.Message = fmt.Sprintf("Action referenciada pela branch/ref `%s`, que muda a cada commit; fixe o SHA completo", ref.Ref)
	}
	return []model.Finding{f}
}
