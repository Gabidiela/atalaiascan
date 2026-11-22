package rules

import (
	"strings"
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

func TestPwnRequestGates(t *testing.T) {
	const head = "on: pull_request_target\njobs:\n"
	const co = "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
	cases := []struct {
		name, src string
		want      int
	}{
		{"sem barreira", head + "  b:\n    runs-on: x\n    steps:\n" + co + "      - run: make\n", 1},
		{"needs de job que verifica permissão", head +
			"  check-actor-permissions:\n    runs-on: x\n    steps:\n      - uses: actions-cool/check-user-permission@v2\n" +
			"  b:\n    needs: [check-actor-permissions]\n    runs-on: x\n    steps:\n" + co + "      - run: make\n", 1},
		{"needs de job comum não é barreira", head +
			"  lint:\n    runs-on: x\n    steps:\n      - run: echo\n" +
			"  b:\n    needs: lint\n    runs-on: x\n    steps:\n" + co, 1},
		{"ambiente de aprovação", head + "  b:\n    environment: external\n    runs-on: x\n    steps:\n" + co, 1},
		{"somente PR do mesmo repositório", head +
			"  b:\n    if: github.event.pull_request.head.repo.full_name == github.repository\n    runs-on: x\n    steps:\n" + co, 1},
		{"job sem escrita, sem credencial e sem segredo", head +
			"  b:\n    permissions:\n      contents: read\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n      - run: make\n", 0},
		{"mesmo job, mas usa segredo", head +
			"  b:\n    permissions:\n      contents: read\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n      - run: deploy\n        env:\n          K: ${{ secrets.DEPLOY_KEY }}\n", 1},
		{"permissão de escrita no job", head +
			"  b:\n    permissions:\n      contents: write\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExternalInputs{}.Check(parse(t, tc.src))
			if len(got) != tc.want {
				t.Fatalf("achados = %d, quer %d: %+v", len(got), tc.want, got)
			}
			// Barreira aparente: o achado continua, mas com severidade baixa.
			barrier := tc.name == "needs de job que verifica permissão" || tc.name == "ambiente de aprovação" || tc.name == "somente PR do mesmo repositório"
			if len(got) == 0 {
				return
			}
			if got[0].Attention != barrier {
				t.Errorf("Attention = %v, quer %v (só a R3 com barreira aparente é ponto de atenção)", got[0].Attention, barrier)
			}
			if barrier && got[0].Severity != model.Low {
				t.Errorf("com barreira, severidade = %s, quer Baixa", got[0].Severity)
			}
		})
	}
}

func TestPermissionsTokenHanded(t *testing.T) {
	const head = "on: push\njobs:\n  b:\n    runs-on: x\n    permissions:\n      pull-requests: write\n    steps:\n"
	cases := []struct {
		name, steps string
		want        int
	}{
		{"sem uso visível", "      - run: make\n", 1},
		{"token entregue a script via env", "      - run: python3 bot.py\n        env:\n          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n", 0},
		{"checkout com token não conta", "      - uses: actions/checkout@v4\n        with:\n          token: ${{ secrets.GITHUB_TOKEN }}\n      - run: make\n", 1},
		{"token entregue a Action de terceiros continua reportado", "      - uses: acme/bot@v1\n        with:\n          token: ${{ secrets.GITHUB_TOKEN }}\n", 1},
		{"token entregue a Action local", "      - uses: ./.github/actions/bot\n        with:\n          token: ${{ secrets.GITHUB_TOKEN }}\n", 0},
		{"token no env do job e passo de script", "      - run: python3 bot.py\n", 1},
		{"semantic-release", "      - run: npx semantic-release\n", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Permissions{}.Check(parse(t, head+tc.steps))
			if len(got) != tc.want {
				t.Fatalf("achados = %d, quer %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestSecretsNotCredentials(t *testing.T) {
	src := func(kv string) string {
		return "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: actions/setup-java@v4\n        with:\n          " + kv + "\n"
	}
	cases := []struct {
		name, kv string
		want     int
	}{
		{"nome de variável de ambiente como valor", "gpg-passphrase-env-var: MAVEN_GPG_PASSPHRASE", 0},
		{"marcador de exemplo", "api-token: placeholder", 0},
		{"credencial literal", "api-token: a8f3k29dk39dk2", 1},
		{"valor sintético de teste", "api-token: test-whisperx-secret", 0},
		{"valor sintético fake", "api-token: vercel_blob_rw_ci_fake_build_only", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := (Secrets{}).Check(parse(t, src(tc.kv))); len(got) != tc.want {
				t.Fatalf("achados = %d, quer %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestCodeInjectionLiteralOutcomes(t *testing.T) {
	src := func(expr string) string {
		return "on: workflow_dispatch\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ " + expr + " }}\n"
	}
	cases := []struct {
		name, expr string
		want       int
	}{
		{"idioma com literais", "inputs.measure == 'true' && '--measure' || ''", 0},
		{"resultado é um contexto", "github.event.issue.title == 'x' && github.event.issue.body || ''", 1},
		{"entrada direta", "github.event.issue.title", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := (CodeInjection{}).Check(parse(t, src(tc.expr))); len(got) != tc.want {
				t.Fatalf("achados = %d, quer %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestSecretsPipedToSink(t *testing.T) {
	wf := func(line string) string {
		return "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: " + line + "\n        env:\n          K: ${{ secrets.KEY }}\n"
	}
	cases := []struct {
		line string
		high int
	}{
		{`echo "${K}" | gpg --batch --import`, 0},
		{`echo "${K}" | tee out.txt`, 1},
		{`echo "${K}"`, 1},
	}
	for _, tc := range cases {
		n := 0
		for _, f := range (Secrets{}).Check(parse(t, wf(tc.line))) {
			if f.Severity == model.High {
				n++
			}
		}
		if n != tc.high {
			t.Errorf("%q: achados altos = %d, quer %d", tc.line, n, tc.high)
		}
	}
}

func TestPermissionsAttentionCategory(t *testing.T) {
	// Sem `permissions` é um fato do arquivo (achado); escrita em escopo
	// específico depende do que o job faz por dentro (ponto de atenção).
	missing := Permissions{}.Check(parse(t, "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo\n"))
	if len(missing) != 1 || missing[0].Attention {
		t.Errorf("sem permissions: %+v, quer 1 achado", missing)
	}
	all := Permissions{}.Check(parse(t, "on: push\npermissions: write-all\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo\n"))
	if len(all) != 1 || all[0].Attention {
		t.Errorf("write-all: %+v, quer 1 achado", all)
	}
	scope := Permissions{}.Check(parse(t, "on: push\npermissions:\n  issues: write\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo\n"))
	if len(scope) != 1 || !scope[0].Attention {
		t.Errorf("escopo write: %+v, quer 1 ponto de atenção", scope)
	}
}

func TestPinnedContainerImages(t *testing.T) {
	const head = "on: push\njobs:\n  b:\n    runs-on: x\n"
	cases := []struct {
		name, src string
		want      int
	}{
		{"container por tag", head + "    container: node:20\n    steps:\n      - run: echo\n", 1},
		{"container com image por tag", head + "    container:\n      image: ghcr.io/org/img:1.2\n    steps:\n      - run: echo\n", 1},
		{"container com digest", head + "    container: node:20@sha256:" + strings.Repeat("a", 64) + "\n    steps:\n      - run: echo\n", 0},
		{"serviço por tag", head + "    services:\n      db:\n        image: postgres:16\n    steps:\n      - run: echo\n", 1},
		{"imagem por expressão não é avaliada", head + "    container: ${{ matrix.image }}\n    steps:\n      - run: echo\n", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PinnedActions{}.Check(parse(t, tc.src))
			if len(got) != tc.want {
				t.Fatalf("achados = %d, quer %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestInjectionRefName(t *testing.T) {
	src := "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: echo ${{ github.ref_name }}\n"
	got := CodeInjection{}.Check(parse(t, src))
	if len(got) != 1 {
		t.Fatalf("achados = %d, quer 1 (nome de branch/tag é controlado por quem faz o push): %+v", len(got), got)
	}
}

func TestSecretsGeneratedAndPiped(t *testing.T) {
	src := func(kv string) string {
		return "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: actions/setup-java@v4\n        with:\n          " + kv + "\n"
	}
	for _, kv := range []string{"github-token: no-authentication", "secret-names: GH_AW_SECRET_A,GH_AW_SECRET_B"} {
		if got := (Secrets{}).Check(parse(t, src(kv))); len(got) != 0 {
			t.Errorf("%q: achados = %+v, quer 0", kv, got)
		}
	}
	wf := "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: printf '%s' \"${K}\" | npx wrangler secret put X\n        env:\n          K: ${{ secrets.KEY }}\n"
	for _, f := range (Secrets{}).Check(parse(t, wf)) {
		if f.Severity == model.High {
			t.Errorf("printf para pipe não imprime no log: %+v", f)
		}
	}
}
