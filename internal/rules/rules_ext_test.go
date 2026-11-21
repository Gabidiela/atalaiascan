package rules

import (
	"testing"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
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

// parse lê um workflow escrito no próprio teste.
func parse(t *testing.T, src string) *parser.Workflow {
	t.Helper()
	wf, err := parser.Parse("t.yml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

func TestCodeInjectionTypedInputs(t *testing.T) {
	wf := parse(t, `on:
  workflow_dispatch:
    inputs:
      flag:
        type: boolean
      count:
        type: number
      pkg:
        type: choice
        options: [a, b]
      name:
        type: string
      untyped:
        description: sem tipo
jobs:
  j:
    runs-on: x
    steps:
      - run: |
          echo ${{ inputs.flag }}
          echo ${{ inputs.count }}
          echo ${{ inputs.pkg }}
          echo ${{ inputs.name }}
          echo ${{ inputs.untyped }}
          echo ${{ inputs.name != '' }}
          echo ${{ inputs.name && format('--x {0}', inputs.name) || '' }}
`)
	got := CodeInjection{}.Check(wf)
	// Só os inputs de texto e a expressão que devolve texto são reportados.
	check(t, got, []want{
		{23, model.Medium}, // inputs.name
		{24, model.Medium}, // inputs.untyped (sem tipo = texto)
		{26, model.Medium}, // && / || devolve texto
	})
}

func TestCodeInjectionBooleanExpressions(t *testing.T) {
	for body, want := range map[string]bool{
		"inputs.x != ''":                      true,
		"github.event_name == 'push'":         true,
		"!inputs.x":                           true,
		"contains(github.head_ref, 'x')":      true,
		"startsWith(inputs.v, 'v')":           true,
		"inputs.x && format('{0}', inputs.x)": false,
		"inputs.x || 'a'":                     false,
		"github.head_ref":                     false,
		"contains(a, b) && github.head_ref":   false,
	} {
		if got := isBooleanExpr(body); got != want {
			t.Errorf("isBooleanExpr(%q) = %v, quer %v", body, got, want)
		}
	}
}

func TestSecretsRedirectToFile(t *testing.T) {
	wf := parse(t, `on: push
jobs:
  j:
    runs-on: x
    env:
      TOKEN: ${{ secrets.T }}
    steps:
      - run: |
          echo "KEY=${{ secrets.K }}" >> .env
          echo "${{ secrets.K }}"
          echo "$TOKEN" > key.pem
          echo "$TOKEN"
          echo "$TOKEN" 2>&1
`)
	check(t, Secrets{}.Check(wf), []want{
		{6, model.Low},    // segredo em env de job
		{9, model.Medium}, // redireciona para arquivo: não vai ao log, só interpolação direta
		{10, model.High},  // echo no log
		{12, model.High},  // echo $TOKEN no log
		{13, model.High},  // 2>&1 não é arquivo
	})
}

func TestPermissionsJustifiedScopes(t *testing.T) {
	wf := parse(t, `on: push
jobs:
  codeql:
    runs-on: x
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: github/codeql-action/analyze@v3
  publish:
    runs-on: x
    permissions:
      packages: write
      id-token: write
    steps:
      - uses: docker/login-action@v3
      - uses: docker/build-push-action@v6
        with:
          push: true
  build-only:
    runs-on: x
    permissions:
      packages: write
    steps:
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
      - uses: docker/build-push-action@v6
        with:
          push: false
  unused:
    runs-on: x
    permissions:
      contents: write
      issues: write
    steps:
      - run: make test
  caller:
    permissions:
      contents: write
    uses: ./.github/workflows/reusable.yml
`)
	check(t, Permissions{}.Check(wf), []want{
		{23, model.Medium}, // packages: write sem publicar (push: false)
		{34, model.Medium}, // contents: write sem uso
		{35, model.Low},    // issues: write sem uso
	})
}

func TestPermissionsWorkflowLevel(t *testing.T) {
	single := parse(t, `on: push
permissions:
  contents: write
jobs:
  release:
    runs-on: x
    steps:
      - run: git push origin HEAD
`)
	check(t, Permissions{}.Check(single), nil) // um só job que faz git push
	multi := parse(t, `on: push
permissions:
  contents: write
jobs:
  release:
    runs-on: x
    steps:
      - run: git push origin HEAD
  test:
    runs-on: x
    steps:
      - run: make test
`)
	check(t, Permissions{}.Check(multi), []want{{3, model.Medium}}) // vale para os dois jobs
}
