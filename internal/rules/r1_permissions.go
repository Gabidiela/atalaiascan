package rules

import (
	"fmt"
	"regexp"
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
		// No nível do workflow a permissão vale para todos os jobs; só se
		// justifica quando há um único job.
		var jobs []*parser.Job
		if len(wf.Jobs) == 1 {
			jobs = wf.Jobs
		}
		out = append(out, r.checkBlock(wf.File, wf.Permissions, "workflow", jobs)...)
	}

	for _, j := range wf.Jobs {
		if j.Permissions != nil {
			out = append(out, r.checkBlock(wf.File, j.Permissions, "job "+j.ID, []*parser.Job{j})...)
		}
	}
	return out
}

// checkBlock avalia um bloco `permissions`. jobs são os jobs que usam o bloco e
// servem para reconhecer permissões de escrita que o job claramente usa (veja
// scopeJustified); vazio significa que não há como justificar.
func (r Permissions) checkBlock(file string, p *parser.Permissions, where string, jobs []*parser.Job) []model.Finding {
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
		if s.Value != "write" || scopeJustified(s.Key, jobs) {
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
			Attention: true, // depende do que as Actions e scripts do job fazem por dentro
		})
	}
	return out
}

// Sinais de que um job usa de fato uma permissão de escrita: Actions e comandos
// cuja função exige o escopo. Isso evita reportar o que é necessário (CodeQL
// precisa de security-events, a publicação de imagens precisa de packages etc.).
type scopeSignal struct {
	uses []string // prefixos de `uses:` (owner/repo[/caminho])
	run  []string // trechos de comandos em `run:`
}

var apiSignal = scopeSignal{
	uses: []string{"actions/github-script", "actions/stale", "actions/labeler", "actions/first-interaction",
		"peter-evans/", "thollander/", "marocchino/", "mshick/", "dependabot/fetch-metadata", "release-drafter/",
		"actions-cool/", "codecov/", "googleapis/release-please-action", "changesets/action"},
	run: []string{"gh ", "gh\n", "api.github.com"},
}

var scopeSignals = map[string]scopeSignal{
	"security-events": {uses: []string{"github/codeql-action/", "ossf/scorecard-action", "aquasecurity/trivy-action",
		"snyk/", "returntocorp/semgrep", "anchore/", "github/super-linter"}},
	"id-token": {uses: []string{"aws-actions/configure-aws-credentials", "google-github-actions/", "azure/login",
		"hashicorp/vault-action", "pypa/gh-action-pypi-publish", "actions/deploy-pages", "actions/attest",
		"sigstore/", "slsa-framework/", "rubygems/", "octo-sts/", "docker/build-push-action"},
		run: []string{"--provenance", "cosign", "id-token", "trusted-publish", "semantic-release", "npm publish", "pnpm publish", "yarn publish"}},
	"attestations": {uses: []string{"actions/attest", "slsa-framework/"}},
	"pages":        {uses: []string{"actions/deploy-pages", "actions/configure-pages", "peaceiris/actions-gh-pages", "jamesives/github-pages-deploy-action"}},
	// Login em registro e build sozinhos não publicam nada: só `push` ativo (ou um
	// comando de publicação) usa o escopo.
	"packages": {uses: []string{"docker/build-push-action", "actions/delete-package-versions",
		"actions/publish-immutable-action"}, run: []string{"docker push", "npm publish", "nuget push", "imagetools create", "docker manifest push", "oras push", "skopeo copy"}},
	"contents": {uses: []string{"softprops/action-gh-release", "actions/create-release", "ncipollo/release-action",
		"peter-evans/", "changesets/action", "stefanzweifel/git-auto-commit-action", "endbug/add-and-commit",
		"peaceiris/actions-gh-pages", "jamesives/github-pages-deploy-action", "googleapis/release-please-action",
		"release-drafter/", "actions/upload-release-asset", "marvinpinto/", "ad-m/github-push-action", "actions/github-script"},
		run: []string{"git push", "git commit", "git tag", "gh release", "gh pr ", "gh api"}},
	"actions":       {uses: []string{"actions/github-script"}, run: []string{"gh run", "gh cache", "gh actions-cache", "gh workflow", "gh api", "api.github.com"}},
	"pull-requests": withRun(apiSignal, "semantic-release", "release-please"),
	"issues":        withRun(apiSignal, "semantic-release", "release-please"),
	"checks":        {uses: []string{"actions/github-script", "dorny/test-reporter", "mikepenz/", "ericcornelissen/", "ruby/setup-ruby"}},
	"statuses":      {uses: []string{"actions/github-script"}, run: []string{"gh api", "api.github.com"}},
	"deployments":   {uses: []string{"actions/github-script", "chrnorm/deployment-action", "bobheadxi/deployments"}},
}

// scopeJustified informa se algum dos jobs usa claramente a permissão de
// escrita no escopo. Jobs que chamam um workflow reutilizável ou uma Action
// local contam como justificados (o que eles fazem não é visível aqui, então
// vale o benefício da dúvida). Sem jobs, não há como justificar.
func scopeJustified(scope string, jobs []*parser.Job) bool {
	sig, ok := scopeSignals[scope]
	if !ok || len(jobs) == 0 {
		return false
	}
	for _, j := range jobs {
		if j.Uses != nil || tokenScopes[scope] && tokenHanded(j) {
			return true // workflow reutilizável: o que ele faz não é visível aqui
		}
		for _, s := range j.Steps {
			if s.Uses != nil {
				slug := strings.ToLower(s.Uses.Raw)
				if strings.HasPrefix(slug, "./") {
					return true // Action local
				}
				for _, p := range sig.uses {
					if strings.HasPrefix(slug, strings.ToLower(p)) {
						// O build-push-action só publica com `push` ligado (o padrão é false).
						if strings.HasPrefix(slug, "docker/build-push-action") && scope == "packages" && !pushEnabled(s) {
							continue
						}
						return true
					}
				}
			}
			for _, p := range sig.run {
				if strings.Contains(s.Run, p) {
					return true
				}
			}
		}
	}
	return false
}

func withRun(s scopeSignal, run ...string) scopeSignal {
	s.run = append(append([]string{}, s.run...), run...)
	return s
}

// tokenScopes: escopos usados pela API com o GITHUB_TOKEN. id-token (OIDC),
// security-events, pages e attestations dependem de Actions específicas, e
// `packages` de publicar de fato; entregar o token a um script não os justifica.
var tokenScopes = map[string]bool{"contents": true, "pull-requests": true, "issues": true, "actions": true,
	"checks": true, "statuses": true, "deployments": true, "packages": true}

var tokenValueRe = regexp.MustCompile(`secrets\.GITHUB_TOKEN|github\.token`)

// tokenHanded informa se o job entrega o GITHUB_TOKEN de propósito a código do
// próprio repositório (variável de ambiente ou `with: token`). O código que o recebe é quem usa a escrita, e isso o torna parte da
// função do job; o que ele faz com o token não é visível aqui.
func tokenHanded(j *parser.Job) bool {
	// Só código do próprio repositório (scripts em `run:` e Actions locais): o
	// token entregue a uma Action de terceiros é o caso de maior risco e continua
	// sendo reportado.
	local := func(s *parser.Step) bool {
		return s.Uses == nil && s.Run != "" || s.Uses != nil && strings.HasPrefix(s.Uses.Raw, "./")
	}
	for _, kv := range j.Env {
		if tokenValueRe.MatchString(kv.Value) {
			for _, s := range j.Steps {
				if local(s) {
					return true
				}
			}
		}
	}
	for _, s := range j.Steps {
		if !local(s) {
			continue
		}
		for _, kv := range append(append([]parser.KV{}, s.Env...), s.With...) {
			if tokenValueRe.MatchString(kv.Value) {
				return true
			}
		}
	}
	return false
}

// pushEnabled informa se o passo liga `push` (qualquer valor diferente de false).
func pushEnabled(s *parser.Step) bool {
	for _, kv := range s.With {
		if kv.Key == "push" {
			return strings.TrimSpace(kv.Value) != "false"
		}
	}
	return false
}
