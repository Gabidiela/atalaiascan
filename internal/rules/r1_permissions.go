package rules

import (
	"fmt"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// Permissions (R1) verifica se o GITHUB_TOKEN segue o princípio do menor privilégio.
type Permissions struct{}

func (Permissions) ID() string { return "R1" }

// Escopos cuja permissão de escrita permite alterar código, pipeline ou
// publicar artefatos e credenciais.
var sensitiveScopes = map[string]bool{
	"contents":    true,
	"actions":     true,
	"packages":    true,
	"id-token":    true,
	"deployments": true,
}

func (r Permissions) Check(wf *parser.Workflow) []model.Finding {
	var out []model.Finding

	if wf.Permissions == nil {
		var missing []string
		for _, j := range wf.Jobs {
			if j.Permissions == nil {
				missing = append(missing, j.ID)
			}
		}
		if len(missing) > 0 {
			out = append(out, model.Finding{
				RuleID:   r.ID(),
				Severity: model.Medium,
				Message: "Workflow sem `permissions` explícito: o GITHUB_TOKEN usa as permissões " +
					"padrão do repositório, possivelmente amplas",
				File:      wf.File,
				Pos:       model.Pos{Line: 1, Col: 1},
				Evidence:  "jobs sem permissions: " + strings.Join(missing, ", "),
				Reference: "CICD-SEC-5",
			})
		}
	} else {
		out = append(out, r.checkBlock(wf.File, wf.Permissions, "workflow")...)
	}

	for _, j := range wf.Jobs {
		if j.Permissions != nil {
			out = append(out, r.checkBlock(wf.File, j.Permissions, "job "+j.ID)...)
		}
	}
	return out
}

func (r Permissions) checkBlock(file string, p *parser.Permissions, where string) []model.Finding {
	var out []model.Finding
	if p.Shorthand == "write-all" {
		out = append(out, model.Finding{
			RuleID:    r.ID(),
			Severity:  model.High,
			Message:   fmt.Sprintf("`permissions: write-all` concede escrita em todos os escopos (%s)", where),
			File:      file,
			Pos:       p.Pos,
			Evidence:  "permissions: write-all",
			Reference: "CICD-SEC-5",
		})
	}
	for _, s := range p.Scopes {
		if s.Value != "write" {
			continue
		}
		sev := model.Low
		if sensitiveScopes[s.Key] {
			sev = model.Medium
		}
		out = append(out, model.Finding{
			RuleID:    r.ID(),
			Severity:  sev,
			Message:   fmt.Sprintf("Permissão de escrita em `%s` (%s); confirme se é necessária", s.Key, where),
			File:      file,
			Pos:       s.Pos,
			Evidence:  fmt.Sprintf("%s: write", s.Key),
			Reference: "CICD-SEC-5",
		})
	}
	return out
}
