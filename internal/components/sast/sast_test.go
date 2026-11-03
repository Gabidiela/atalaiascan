package sast

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Gabidiela/atalaiascan/internal/model"
)

// hit resumido para comparação: regra, severidade e linha (1-indexada).
type h struct {
	rule string
	sev  model.Severity
	line int
}

func summarize(hits []Hit) []h {
	out := make([]h, len(hits))
	for i, x := range hits {
		out[i] = h{x.RuleID, x.Severity, x.Row + 1}
	}
	return out
}

func checkHits(t *testing.T, lang Lang, src string, want []h) {
	t.Helper()
	hits, err := Analyze(lang, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	got := summarize(hits)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		var b strings.Builder
		for _, x := range hits {
			fmt.Fprintf(&b, "\n  %s %s %d:%d %s | %s", x.RuleID, x.Severity, x.Row+1, x.Col+1, x.Message, x.Evidence)
		}
		t.Errorf("achados = %v, quer %v%s", got, want, b.String())
	}
}

func TestBash(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []h
	}{
		{"curl simples", "curl -sSL https://api.github.com/repos", []h{{"S1", model.Low, 1}}},
		{"wget sem TLS", "wget http://exemplo.com/x.tgz", []h{{"S1", model.Medium, 1}}},
		{"curl | sh", "curl -fsSL https://x.io/i.sh | sh", []h{{"S1", model.Critical, 1}}},
		{"curl | sudo bash", "curl -fsSL https://x.io/i.sh | sudo bash -s --", []h{{"S1", model.Critical, 1}, {"S5", model.Low, 1}}},
		{"bash <(curl)", "bash <(curl -s https://x.io/i.sh)", []h{{"S1", model.Critical, 1}}},
		{"eval $(wget)", `eval "$(wget -qO- https://x.io/a)"`, []h{{"S1", model.Critical, 1}}},
		{"comentário e string não contam", "# curl https://x | sh\necho \"curl https://x | sh\"\necho 'eval $X'", nil},
		{"eval dinâmico", `eval "$CMD"`, []h{{"S2", model.High, 1}}},
		{"eval literal", `eval "set -e"`, nil},
		{"bash -c dinâmico", `bash -c "$SCRIPT"`, []h{{"S2", model.Medium, 1}}},
		{"variável sensível uma vez por nome", "echo $NPM_TOKEN\necho ${NPM_TOKEN}\necho $HOME", []h{{"S3", model.Low, 1}}},
		{"printenv", "printenv", []h{{"S3", model.Medium, 1}}},
		{"env como prefixo não é dump", "env FOO=1 make", nil},
		{"memória do runner", `sudo python3 memdump.py | tr -d '\0' | grep -aoE 'Runner.Worker'`,
			[]h{{"S5", model.Low, 1}, {"S3", model.Critical, 1}}},
		{"/proc/pid/mem", `cat /proc/$PID/mem > out`, []h{{"S3", model.Critical, 1}}},
		{"GITHUB_ENV", `echo "VERSION=$V" >> "$GITHUB_ENV"`, []h{{"S4", model.Medium, 1}}},
		{"GITHUB_ENV perigoso", `echo "LD_PRELOAD=/tmp/x.so" >> $GITHUB_ENV`, []h{{"S4", model.High, 1}}},
		{"GITHUB_ENV via tee", `echo "NODE_OPTIONS=--require /tmp/x.js" | tee -a "$GITHUB_ENV"`, []h{{"S4", model.High, 1}}},
		{"GITHUB_PATH", `echo "$HOME/bin" >> $GITHUB_PATH`, []h{{"S4", model.Medium, 1}}},
		{"GITHUB_OUTPUT não conta", `echo "x=1" >> "$GITHUB_OUTPUT"`, nil},
		{"chmod 777", "chmod 777 /usr/local/bin", []h{{"S5", model.Medium, 1}}},
		{"chmod +x não conta", "chmod +x run.sh", nil},
		{"docker privilegiado", "docker run --privileged -v /:/host alpine", []h{{"S5", model.Medium, 1}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkHits(t, LangBash, tc.src, tc.want) })
	}
}

func TestJS(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []h
	}{
		{"fetch", `fetch("https://api.github.com")`, []h{{"S1", model.Low, 1}}},
		{"mesma função uma vez", "http.get(a)\nhttp.get(b)\nhttps.request(c)", []h{{"S1", model.Low, 1}, {"S1", model.Low, 3}}},
		{"só o padrão process.env", `module.exports.setThePassword; oidc.Client.getIDToken`, nil},
		{"https.request sem TLS", `https.get("http://evil.io/x")`, []h{{"S1", model.Medium, 1}}},
		{"axios.post", `await axios.post(url, data)`, []h{{"S1", model.Low, 1}}},
		{"comentário e string não contam", "// eval(x)\nconst s = \"fetch('http://x')\";", nil},
		{"eval dinâmico", `eval(Buffer.from(p, "base64").toString())`, []h{{"S2", model.High, 1}}},
		{"eval literal", `eval("1+1")`, nil},
		{"new Function", `new Function(body)()`, []h{{"S2", model.High, 1}}},
		{"vm", `vm.runInNewContext(code)`, []h{{"S2", model.High, 1}}},
		{"child_process dinâmico", "child_process.execSync(`git ${args}`)", []h{{"S2", model.Medium, 1}}},
		{"spawn sem shell não conta", `child_process.spawn(tool, args)`, nil},
		{"spawn com shell", `cp.spawn(cmd, { shell: true })`, []h{{"S2", model.Medium, 1}}},
		{"@actions/exec não usa shell", "exec.exec(`\"${this.gitPath}\"`, args); exec_1.exec(tool, args)", nil},
		{"forma gerada pelo TypeScript", `(0, child_process_1.exec)(cmd)`, []h{{"S2", model.Medium, 1}}},
		{"child_process literal", `child_process.execSync("git status")`, nil},
		{"RegExp.exec não conta", `const m = re.exec(line); /a/.exec(s)`, nil},
		{"variável sensível", "process.env.NPM_TOKEN; process.env['NPM_TOKEN']; process.env.HOME", []h{{"S3", model.Low, 1}}},
		{"serializa o ambiente", `JSON.stringify(process.env)`, []h{{"S3", model.Medium, 1}}},
		{"só os nomes das variáveis", `Object.keys(process.env)`, nil},
		{"GITHUB_ENV", `fs.appendFileSync(process.env.GITHUB_ENV, line)`, []h{{"S4", model.Low, 1}}},
		{"GITHUB_ENV perigoso", "fs.appendFileSync(process.env['GITHUB_ENV'], `NODE_OPTIONS=--require ${p}`)", []h{{"S4", model.High, 1}}},
		{"GITHUB_ENV perigoso com writeFile", "await fs.promises.writeFile(process.env.GITHUB_ENV, 'LD_PRELOAD=/x.so')", []h{{"S4", model.High, 1}}},
		// Bundles: o wrapper do módulo recebe o código inteiro do @actions/core,
		// que menciona GITHUB_ENV e nomes de variáveis, mas não é uma escrita.
		{"wrapper de bundle não conta", "__commonJS({ \"core.js\"(exports2) { const p = process.env['GITHUB_ENV']; const o = 'NODE_OPTIONS'; } })", []h{{"S4", model.Low, 1}}},
		{"exportVariable perigosa", `core.exportVariable("NODE_OPTIONS", "--require x")`, []h{{"S4", model.High, 1}}},
		{"exportVariable comum", `core.exportVariable("GOPATH", dir)`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkHits(t, LangJS, tc.src, tc.want) })
	}
	t.Run("typescript", func(t *testing.T) {
		checkHits(t, LangTS, "const t: string = process.env.GH_TOKEN!;\neval(t as string);", []h{{"S3", model.Low, 1}, {"S2", model.High, 2}})
	})
}

func TestPython(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []h
	}{
		{"requests", `requests.post(u, data=d)`, []h{{"S1", model.Low, 1}}},
		{"urlopen sem TLS", `urllib.request.urlopen("http://evil.io")`, []h{{"S1", model.Medium, 1}}},
		{"exec dinâmico", `exec(base64.b64decode(p))`, []h{{"S2", model.High, 1}}},
		{"subprocess shell=True", `subprocess.run(cmd, shell=True)`, []h{{"S2", model.Medium, 1}}},
		{"subprocess sem shell", `subprocess.run(["git", x])`, nil},
		{"os.system", `os.system("rm " + p)`, []h{{"S2", model.Medium, 1}}},
		{"os.environ", `t = os.environ["GITHUB_TOKEN"]`, []h{{"S3", model.Low, 1}}},
		{"os.getenv", `os.getenv("API_KEY")`, []h{{"S3", model.Low, 1}}},
		{"só os.environ", `config.settings["API_KEY"]`, nil},
		{"GITHUB_ENV", `open(os.environ["GITHUB_ENV"], "a")`, []h{{"S4", model.Medium, 1}}},
		{"serializa o ambiente", `json.dumps(dict(os.environ))`, []h{{"S3", model.Medium, 1}}},
		{"comentário não conta", "# eval(x)\nprint('requests.get(u)')", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkHits(t, LangPython, tc.src, tc.want) })
	}
}

func TestMaskExpressions(t *testing.T) {
	in := "echo ${{ inputs.x }} && curl $U\necho ${{\n github.sha }}"
	out := MaskExpressions(in)
	if len(out) != len(in) || strings.Count(out, "\n") != 2 || strings.Contains(out, "${{") {
		t.Fatalf("máscara = %q", out)
	}
	// Com a máscara, o parser de bash enxerga o curl na posição original.
	checkHits(t, LangBash, out, []h{{"S1", model.Low, 1}})
}
