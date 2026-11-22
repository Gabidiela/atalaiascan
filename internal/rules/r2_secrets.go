package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// Secrets (R2) detecta exposição de segredos: escritos no código do
// workflow, impressos em logs, interpolados em scripts ou concedidos de forma
// mais ampla que o necessário.
type Secrets struct{}

func (Secrets) ID() string { return "R2" }

const secretsRef = "CICD-SEC-6"

var (
	dumpRe = regexp.MustCompile(`(?i)tojson\(\s*secrets\s*\)`)
	// Comandos que imprimem no log.
	echoRe = regexp.MustCompile(`(?i)^\s*(echo|printf|cat|print|write-host|write-output)\b`)

	// Formatos de credenciais conhecidas.
	knownSecrets = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"token pessoal do GitHub", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`)},
		{"token pessoal do GitHub (fine-grained)", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{50,}\b`)},
		{"chave de acesso da AWS", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"token do Slack", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)},
		{"chave de API do Google", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"chave privada", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	}

	// Redirecionamento da saída para um arquivo (`> f`, `>> f`, `2> f`). Não casa
	// `2>&1` nem `>&2`: o alvo não pode começar com `&`.
	redirectRe = regexp.MustCompile(`(?:^|[^\d&>])\d?>>?\s*([^\s&|;<>]+)`)

	sensitiveKeyRe = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential)`)
	benignSuffixRe = regexp.MustCompile(`(?i)[_-](url|uri|path|file|dir|name|id|version|type|prefix|env|env-var|env_var|var|variable)$`)
	// Valor que é o nome de outra variável de ambiente (MAVEN_GPG_PASSPHRASE) ou um
	// marcador de exemplo, e não uma credencial.
	envNameValueRe   = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+(,[A-Z][A-Z0-9]*(_[A-Z0-9]+)+)*$`) // um nome ou uma lista deles (GH_AW_SECRET_NAMES)
	placeholderValRe = regexp.MustCompile(`(?i)^(placeholder|changeme|change-me|dummy|example|sample|fake|test|testing|todo|xxx+|\*+|<.*>|your[-_ ].*|none|null|no-authentication|anonymous)$`)
	// Valor sintético de CI: algum segmento (separado por `-`, `_` ou `.`) é
	// test, fake, dummy, mock etc. (`test-whisperx-secret`, `vercel_..._fake_build_only`).
	syntheticValRe = regexp.MustCompile(`(?i)(^|[-_.])(test|testing|fake|dummy|mock|example|sample|placeholder|changeme)([-_.]|$)`)
	// `echo "$SEGREDO" | gpg --import`: a saída do echo vai ao stdin do comando
	// seguinte, não ao log. Só vale para consumidores que não repetem a entrada.
	pipedToSinkRe = regexp.MustCompile(`^\s*(echo|printf)\b[^|]*\|\s*(sudo\s+)?(npx|pnpx|bunx|wrangler|gpg|gpg2|docker|podman|buildah|skopeo|ssh-add|kubectl|gh|cosign|oras|crane|age|openssl|keytool|security|git|helm|twine|npm|az|gcloud|aws|vault)\b`)
)

// redirectsToFile informa se a linha grava a saída em um arquivo, e não no log.
// Gravar em `/dev/stdout`, `/dev/stderr` ou `/dev/null` não conta.
func redirectsToFile(line string) bool {
	for _, m := range redirectRe.FindAllStringSubmatch(line, -1) {
		switch strings.Trim(m[1], `"'`) {
		case "/dev/stdout", "/dev/stderr", "/dev/null":
		default:
			return true
		}
	}
	return false
}

func (r Secrets) Check(wf *parser.Workflow) []model.Finding {
	var out []model.Finding
	add := func(sev model.Severity, pos model.Pos, msg, evidence string) {
		out = append(out, model.Finding{
			RuleID: r.ID(), Severity: sev, Message: msg, File: wf.File,
			Pos: pos, Evidence: evidence, Reference: secretsRef,
		})
	}

	// Variáveis de ambiente cujo valor vem de um segredo, para detectar
	// impressão indireta (`echo $VAR`).
	secretVars := map[string]bool{}
	for _, it := range texts(wf) {
		if it.Kind == kindWorkflowEnv || it.Kind == kindJobEnv || it.Kind == kindStepEnv {
			if usesSecret(it.Text, false) {
				secretVars[it.Key] = true
			}
		}
	}

	for _, it := range texts(wf) {
		// Segredos completos despejados (toJSON(secrets)).
		for _, e := range expressions(it.Text) {
			if dumpRe.MatchString(e.Body) || strings.TrimSpace(e.Body) == "secrets" {
				add(model.High, it.posAt(e.Offset),
					"Todos os segredos do repositório são expostos de uma vez (`toJSON(secrets)`)", e.Full)
			}
		}

		// Credenciais escritas no arquivo.
		if desc, sample, ok := literalSecret(it); ok {
			sev := model.Critical
			if sample.generic {
				sev = model.Medium
			}
			add(sev, it.Pos, fmt.Sprintf("Possível credencial escrita diretamente no workflow (%s); use `secrets.*`", desc), sample.masked)
		}

		switch it.Kind {
		case kindRun:
			for _, e := range expressions(it.Text) {
				if !bodyUsesSecret(e.Body, true) {
					continue
				}
				// Um echo cuja saída vai para um arquivo não imprime no log.
				if line := lineAt(it.Text, e.Offset); echoRe.MatchString(line) && !redirectsToFile(line) && !pipedToSinkRe.MatchString(line) {
					add(model.High, it.posAt(e.Offset),
						"Segredo impresso no log: o mascaramento do GitHub é facilmente contornável", e.Full)
				} else {
					add(model.Medium, it.posAt(e.Offset),
						"Segredo interpolado direto no script; passe-o por `env:` do step para reduzir a exposição", e.Full)
				}
			}
			out = append(out, r.indirectEcho(wf.File, it, secretVars)...)

		case kindWorkflowEnv, kindJobEnv:
			if usesSecret(it.Text, true) {
				sev, scope := model.Medium, "workflow"
				if it.Kind == kindJobEnv {
					sev, scope = model.Low, "job"
				}
				add(sev, it.Pos, fmt.Sprintf("Segredo em `env` no escopo de %s: fica disponível a todos os steps, incluindo Actions de terceiros; "+
					"declare-o apenas no step que precisa", scope), it.Key+": "+strings.TrimSpace(it.Text))
			}
		}
	}

	for _, j := range wf.Jobs {
		if j.SecretsInherit {
			add(model.Medium, j.Uses.Pos,
				"`secrets: inherit` repassa todos os segredos ao workflow chamado; repasse só os necessários",
				"secrets: inherit")
		}
	}
	return out
}

// indirectEcho detecta `echo $VAR` quando VAR recebe um segredo via env.
func (r Secrets) indirectEcho(file string, it textItem, secretVars map[string]bool) []model.Finding {
	var out []model.Finding
	offset := 0
	for _, line := range strings.Split(it.Text, "\n") {
		if echoRe.MatchString(line) && !redirectsToFile(line) && !pipedToSinkRe.MatchString(line) {
			for name := range secretVars {
				re := regexp.MustCompile(`\$(\{` + regexp.QuoteMeta(name) + `\}|` + regexp.QuoteMeta(name) + `\b)`)
				if re.MatchString(line) {
					out = append(out, model.Finding{
						RuleID: r.ID(), Severity: model.High, File: file, Pos: it.posAt(offset),
						Message:   fmt.Sprintf("Variável `%s`, alimentada por um segredo, é impressa no log", name),
						Evidence:  strings.TrimSpace(line),
						Reference: secretsRef,
					})
				}
			}
		}
		offset += len(line) + 1
	}
	return out
}

// usesSecret informa se o texto contém alguma expressão que referencia `secrets.X`.
func usesSecret(text string, skipGitHubToken bool) bool {
	for _, e := range expressions(text) {
		if bodyUsesSecret(e.Body, skipGitHubToken) {
			return true
		}
	}
	return false
}

// bodyUsesSecret analisa o corpo de uma expressão. Com skipGitHubToken, ignora
// o GITHUB_TOKEN, que é efêmero e escopado ao job.
func bodyUsesSecret(body string, skipGitHubToken bool) bool {
	for _, tok := range tokens(body) {
		if !strings.HasPrefix(tok, "secrets.") {
			continue
		}
		if skipGitHubToken && tok == "secrets.github_token" {
			continue
		}
		return true
	}
	return false
}

type secretSample struct {
	masked  string
	generic bool // detectado só pelo nome da chave, sem formato conhecido
}

// literalSecret procura credenciais em texto claro em run/env/with.
func literalSecret(it textItem) (string, secretSample, bool) {
	for _, k := range knownSecrets {
		if m := k.re.FindString(it.Text); m != "" {
			return k.name, secretSample{masked: mask(m)}, true
		}
	}
	isValue := it.Kind == kindWith || it.Kind == kindStepEnv || it.Kind == kindJobEnv || it.Kind == kindWorkflowEnv
	v := strings.TrimSpace(it.Text)
	if isValue && sensitiveKeyRe.MatchString(it.Key) && !benignSuffixRe.MatchString(it.Key) &&
		!strings.Contains(v, "${{") && len(v) >= 8 && !strings.ContainsAny(v, " /") &&
		!strings.EqualFold(v, "true") && !strings.EqualFold(v, "false") &&
		!envNameValueRe.MatchString(v) && !placeholderValRe.MatchString(v) && !syntheticValRe.MatchString(v) {
		return "valor sensível", secretSample{masked: it.Key + ": " + mask(v), generic: true}, true
	}
	return "", secretSample{}, false
}

// mask esconde o valor, preservando só o início para identificação.
func mask(s string) string {
	if len(s) <= 6 {
		return "****"
	}
	return s[:4] + "…"
}
