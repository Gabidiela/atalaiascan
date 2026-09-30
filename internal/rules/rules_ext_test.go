package rules

import (
	"testing"

	"github.com/Gabidiela/atalaiascan/internal/model"
)

func TestCodeInjection(t *testing.T) {
	t.Run("gatilho privilegiado", func(t *testing.T) {
		check(t, run(t, CodeInjection{}, "injection.yml"), []want{
			{18, model.Critical}, // issue.title em run
			{22, model.Critical}, // issue['body'] em bloco literal (linha exata)
			{23, model.Medium},   // inputs.nome
			{27, model.Critical}, // github-script
		})
	})
	t.Run("sem gatilho privilegiado", func(t *testing.T) {
		check(t, run(t, CodeInjection{}, "injection-unprivileged.yml"), []want{
			{8, model.High},
			{9, model.High},
			{9, model.High},
		})
	})
	t.Run("uso seguro via env", func(t *testing.T) {
		check(t, run(t, CodeInjection{}, "safe-secrets.yml"), nil)
	})
}

func TestExternalInputs(t *testing.T) {
	check(t, run(t, ExternalInputs{}, "pwn-request.yml"), []want{
		{15, model.Critical}, // checkout do PR seguido de `npm test`
		{22, model.High},     // checkout do PR sem execução posterior
	})
	// Sem gatilho privilegiado não há o que sinalizar.
	check(t, run(t, ExternalInputs{}, "vulnerable.yml"), nil)
}

func TestSecrets(t *testing.T) {
	check(t, run(t, Secrets{}, "secrets.yml"), []want{
		{8, model.Medium},    // API_TOKEN em env de workflow
		{15, model.Low},      // DB_PASSWORD em env de job
		{18, model.Medium},   // LEGACY_TOKEN literal (SERVICE_KEY_URL e GITHUB_TOKEN ignorados)
		{22, model.High},     // echo com segredo
		{23, model.Medium},   // segredo interpolado no curl
		{24, model.High},     // echo $DB_PASSWORD
		{27, model.High},     // toJSON(secrets)
		{30, model.Critical}, // chave AWS
		{36, model.Medium},   // secrets: inherit
	})
	check(t, run(t, Secrets{}, "safe-secrets.yml"), nil)
}

func TestSafeWorkflowsHaveNoFindings(t *testing.T) {
	for _, name := range []string{"safe.yml", "safe-secrets.yml", "anchors.yml"} {
		for _, r := range Default() {
			if got := run(t, r, name); len(got) != 0 {
				t.Errorf("%s/%s: %+v", name, r.ID(), got)
			}
		}
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		body string
		want taint
	}{
		{"github.event.issue.title", taintUntrusted},
		{" github.event['pull_request']['head']['ref'] ", taintUntrusted},
		{"github.event.commits[3].message", taintUntrusted},
		{"GitHub.Event.Issue.Title", taintUntrusted},
		{"contains(github.head_ref, 'x') && inputs.env", taintUntrusted},
		{"inputs.nome", taintInput},
		{"github.event.inputs.nome", taintInput},
		{"github.repository", taintNone},
		{"github.event.pull_request.number", taintNone},
		{"secrets.TOKEN", taintNone},
	}
	for _, tt := range tests {
		if got, _ := worstTaint(expression{Body: tt.body}); got != tt.want {
			t.Errorf("worstTaint(%q) = %v, quer %v", tt.body, got, tt.want)
		}
	}
}
