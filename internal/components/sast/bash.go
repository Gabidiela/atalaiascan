package sast

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"

	sitter "github.com/smacker/go-tree-sitter"
)

// Identificadores dos detectores da análise estática.
const (
	RuleRequest   = "S1" // requisições externas
	RuleDynExec   = "S2" // execução dinâmica de código
	RuleSensitive = "S3" // acesso a variáveis sensíveis
	RuleEnvFile   = "S4" // escrita em GITHUB_ENV / GITHUB_PATH
	RulePrivilege = "S5" // permissões elevadas
)

var (
	downloaders = map[string]bool{"curl": true, "wget": true}
	shells      = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true}
	// Interpretadores que executam o que recebem pela entrada padrão.
	stdinRunners = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
		"python": true, "python3": true, "node": true, "perl": true, "ruby": true, "php": true,
	}
	// Prefixos que executam o comando seguinte.
	sudoInterpreters = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true, "python": true, "python3": true,
		"node": true, "perl": true, "ruby": true, "php": true,
	}
	wrappers = map[string]bool{"sudo": true, "env": true, "command": true, "exec": true, "nohup": true, "time": true, "nice": true}
)

// bashCommand é um comando simples já sem prefixos como sudo e env.
type bashCommand struct {
	node *sitter.Node
	name string         // nome efetivo (basename), ex.: curl
	args []*sitter.Node // argumentos após o nome efetivo
	sudo bool
	// queryOnly: `command -v/-V` só pergunta se o programa existe, não o executa.
	queryOnly bool
}

func (a *analysis) parseCommand(n *sitter.Node) bashCommand {
	c := bashCommand{node: n}
	var words []*sitter.Node
	for i := 0; i < int(n.NamedChildCount()); i++ {
		ch := n.NamedChild(i)
		if ch.Type() != "variable_assignment" {
			words = append(words, ch)
		}
	}
	for len(words) > 0 {
		w := path.Base(a.text(words[0]))
		words = words[1:]
		if !wrappers[w] {
			c.name = w
			break
		}
		if w == "sudo" {
			c.sudo = true
		}
		if w == "command" && len(words) > 0 && (a.text(words[0]) == "-v" || a.text(words[0]) == "-V") {
			c.queryOnly = true
		}
		// Opções e atribuições do prefixo (sudo -E, env FOO=1).
		for len(words) > 0 && (strings.HasPrefix(a.text(words[0]), "-") || strings.Contains(a.text(words[0]), "=")) {
			words = words[1:]
		}
	}
	c.args = words
	return c
}

func (a *analysis) bash(root *sitter.Node) {
	for _, m := range a.matches(root, `(command) @c`) {
		a.bashCommand(a.parseCommand(m["c"]))
	}

	for _, m := range a.matches(root, `(redirected_statement redirect: (file_redirect destination: (_) @dst)) @r`) {
		a.envFileWrite(m["r"], a.text(m["dst"]))
	}
}

func (a *analysis) bashCommand(c bashCommand) {
	argText := func() string {
		parts := make([]string, len(c.args))
		for i, n := range c.args {
			parts[i] = a.text(n)
		}
		return strings.Join(parts, " ")
	}()

	// `sudo` sozinho é o modo normal de instalar pacotes num runner hospedado e
	// não é reportado. Interessa o sudo que executa um script (`sudo python3 x.py`),
	// que dá a ele privilégios de root.
	if c.sudo && sudoInterpreters[c.name] && len(c.args) > 0 && !strings.HasPrefix(a.text(c.args[0]), "-") {
		a.add(c.node, RulePrivilege, model.Low, "Script executado com `sudo` (privilégios de root no runner)")
	}

	// Variável sensível levada a um destino perigoso: impressa no log ou enviada
	// a um servidor que não é confiável.
	if names := a.sensitiveExpansions(c.args); len(names) > 0 {
		switch {
		case (c.name == "echo" || c.name == "printf") && !strings.Contains(argText, "::add-mask::") && a.printsToLog(c.node):
			a.add(c.node, RuleSensitive, model.Medium,
				fmt.Sprintf("Variável sensível `%s` impressa no log: o mascaramento do GitHub é fácil de contornar", names[0]))
		case downloaders[c.name] && hasUntrustedURL(argText):
			a.add(c.node, RuleSensitive, model.Medium,
				fmt.Sprintf("Variável sensível `%s` enviada a um servidor que não é confiável", names[0]))
		}
	}

	switch {
	case downloaders[c.name] && c.queryOnly:
		// `command -v curl`: só verifica se o programa existe.
	case downloaders[c.name]:
		if a.pipedToInterpreter(c.node) {
			return // reportado no comando do interpretador
		}
		sev, msg := model.Low, "Requisição externa com `"+c.name+"`: confira o destino e o uso da resposta"
		if insecureURL(argText) {
			sev, msg = model.Medium, "Requisição externa com `"+c.name+"` sem TLS (http://): o conteúdo pode ser adulterado no caminho"
		} else if urls := urlRe.FindAllString(argText, -1); len(urls) > 0 && !hasUntrustedURL(argText) {
			return // só a própria máquina e hospedagens conhecidas (GitHub, registros de pacotes)
		} else if a.verifiesIntegrity() {
			return // o script confere checksum ou assinatura do que baixa
		} else if len(urlRe.FindAllString(argText, -1)) == 0 && !a.sendsData(c) {
			return // destino em variável (`curl "$URL"`): sem URL literal não há o que avaliar
		}
		a.add(c.node, RuleRequest, sev, msg)

	case stdinRunners[c.name] || c.name == "eval" || c.name == "source" || c.name == ".":
		if a.downloadAndRun(c) {
			return
		}
		dynamic := false
		for _, arg := range c.args {
			if containsType(arg, "simple_expansion", "expansion", "command_substitution") {
				dynamic = true
			}
		}
		switch {
		case c.name == "eval" && dynamic && !positionalEcho(c, argText) && !fixedEvalIdiomRe.MatchString(strings.TrimSpace(argText)):
			a.add(c.node, RuleDynExec, model.High, "`eval` com conteúdo dinâmico: executa como código o que estiver na variável")
		case shells[c.name] && dynamic && strings.HasPrefix(argText, "-c"):
			a.add(c.node, RuleDynExec, model.Medium, "`"+c.name+" -c` com conteúdo dinâmico: executa como código o valor de uma variável")
		}

	case c.name == "chmod":
		for _, arg := range c.args {
			if t := a.text(arg); t == "777" || t == "a+rwx" || strings.Contains(t, "+s") || t == "4755" || t == "6755" {
				a.add(c.node, RulePrivilege, model.Medium, fmt.Sprintf("`chmod %s`: permissões amplas ou bit setuid/setgid", t))
			}
		}

	case c.name == "docker" && len(c.args) > 0 && a.text(c.args[0]) == "run":
		if strings.Contains(argText, "--privileged") || strings.Contains(argText, "docker.sock") || strings.Contains(argText, "--cap-add=ALL") {
			a.add(c.node, RulePrivilege, model.Medium, "Contêiner executado com privilégios (--privileged, docker.sock ou todas as capabilities)")
		}

	case c.name == "printenv" && len(c.args) == 0, c.name == "env" && len(c.args) == 0:
		a.add(c.node, RuleSensitive, model.Medium, "Lista todas as variáveis de ambiente, incluindo segredos repassados ao passo")

	case c.name == "tee":
		for _, arg := range c.args {
			if t := a.text(arg); strings.Contains(t, "GITHUB_ENV") || strings.Contains(t, "GITHUB_PATH") {
				stmt := c.node
				if p := c.node.Parent(); p != nil && p.Type() == "pipeline" {
					stmt = p
				}
				a.envFileWrite(stmt, t)
			}
		}
	}

	// Leitura da memória ou do ambiente de outros processos: técnica usada no
	// comprometimento do tj-actions/changed-files para extrair segredos do runner.
	if strings.Contains(argText, "Runner.Worker") || runnerMemRe.MatchString(argText) {
		a.add(c.node, RuleSensitive, model.Critical, runnerMemoryMsg)
	} else if strings.Contains(argText, "/proc/") && strings.Contains(argText, "/environ") {
		a.add(c.node, RuleSensitive, model.High, "Leitura do ambiente de outro processo via /proc: pode expor segredos")
	}
}

// pipedToInterpreter informa se o comando (curl/wget) está em um pipeline que
// termina em um interpretador, e reporta o achado crítico nesse caso.
func (a *analysis) pipedToInterpreter(n *sitter.Node) bool {
	p := n.Parent()
	if p == nil || p.Type() != "pipeline" {
		return false
	}
	after := false
	for i := 0; i < int(p.NamedChildCount()); i++ {
		ch := p.NamedChild(i)
		if ch.Equal(n) {
			after = true
			continue
		}
		if after && ch.Type() == "command" && stdinRunners[a.parseCommand(ch).name] {
			a.add(p, RuleRequest, model.Critical,
				"Download e execução direta de código remoto (`curl | sh`): quem controla o servidor controla o runner")
			return true
		}
	}
	return false
}

// downloadAndRun detecta `bash <(curl ...)`, `eval "$(curl ...)"` e similares.
func (a *analysis) downloadAndRun(c bashCommand) bool {
	for _, arg := range c.args {
		found := false
		descendants(arg, func(n *sitter.Node) bool {
			if (n.Type() == "command_substitution" || n.Type() == "process_substitution") &&
				a.containsDownloader(n) {
				found = true
			}
			return !found
		})
		if found {
			a.add(c.node, RuleRequest, model.Critical,
				"Download e execução direta de código remoto (`"+c.name+"` sobre a saída de curl/wget): quem controla o servidor controla o runner")
			// O curl interno já está coberto por este achado.
			descendants(arg, func(n *sitter.Node) bool {
				if n.Type() == "command" {
					p := n.StartPoint()
					a.seen[fmt.Sprintf("%s:%d:%d", RuleRequest, p.Row, p.Column)] = true
				}
				return true
			})
			return true
		}
	}
	return false
}

func (a *analysis) containsDownloader(n *sitter.Node) bool {
	found := false
	descendants(n, func(ch *sitter.Node) bool {
		if ch.Type() == "command" && downloaders[a.parseCommand(ch).name] {
			found = true
		}
		return !found
	})
	return found
}

// Valores vindos da entrada da Action (variáveis INPUT_*, argumentos do script).
var inputDerivedRe = regexp.MustCompile(`\$\{?(INPUT_\w+|[1-9@*])\}?`)

// sensitiveExpansions devolve os nomes das variáveis sensíveis expandidas nos argumentos.
func (a *analysis) sensitiveExpansions(args []*sitter.Node) []string {
	var out []string
	for _, arg := range args {
		descendants(arg, func(n *sitter.Node) bool {
			if n.Type() == "variable_name" {
				if name := a.text(n); isSensitiveName(name) {
					out = append(out, name)
				}
			}
			return true
		})
	}
	return out
}

// printsToLog informa se a saída do comando vai para o log: não vai quando é
// gravada em arquivo, passada a outro comando por um pipe ou capturada por
// uma substituição de comando.
func (a *analysis) printsToLog(n *sitter.Node) bool {
	if a.redirectedToFile(n) {
		return false
	}
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p.Type() {
		case "command_substitution", "process_substitution":
			return false
		case "pipeline":
			// só o último comando de um pipeline escreve no terminal
			last := p.NamedChild(int(p.NamedChildCount()) - 1)
			return last != nil && last.StartByte() <= n.StartByte() && n.EndByte() <= last.EndByte()
		}
	}
	return true
}

// redirectedToFile informa se o comando grava a saída em um arquivo, e não no log.
func (a *analysis) redirectedToFile(n *sitter.Node) bool {
	p := n.Parent()
	if p == nil || p.Type() != "redirected_statement" {
		return false
	}
	for i := 0; i < int(p.NamedChildCount()); i++ {
		if ch := p.NamedChild(i); ch.Type() == "file_redirect" {
			t := a.text(ch)
			if !strings.Contains(t, "&") && !strings.Contains(t, "/dev/stdout") && !strings.Contains(t, "/dev/stderr") && !strings.Contains(t, "/dev/null") {
				return true
			}
		}
	}
	return false
}

// envFileWrite reporta escrita em GITHUB_ENV ou GITHUB_PATH. stmt é o
// comando completo (com heredoc, se houver), usado para ver o que é escrito.
func (a *analysis) envFileWrite(stmt *sitter.Node, dst string) {
	body := a.text(stmt)
	switch {
	case strings.Contains(dst, "GITHUB_ENV"):
		if v := dangerousEnvRe.FindString(body); v != "" && (!pathLikeEnvRe.MatchString(v) || inputDerivedRe.MatchString(body)) {
			a.add(stmt, RuleEnvFile, model.High,
				fmt.Sprintf("Define `%s` em GITHUB_ENV: altera o carregamento de código em todos os passos seguintes do job", v))
			return
		}
		if inputDerivedRe.MatchString(body) && !onlyCredentialInputs(body) {
			a.add(stmt, RuleEnvFile, model.Medium,
				"Escrita em GITHUB_ENV com valor vindo de entrada da Action: se contiver quebra de linha, permite definir outras variáveis")
		}
	case strings.Contains(dst, "GITHUB_PATH"):
		if inputDerivedRe.MatchString(body) {
			a.add(stmt, RuleEnvFile, model.Medium,
				"Escrita em GITHUB_PATH com diretório vindo de entrada da Action: ele passa a ter prioridade na busca de executáveis")
		}
	}
}

var inputVarRe = regexp.MustCompile(`\$\{?INPUT_(\w+)\}?`)

// onlyCredentialInputs: o valor vem só de variáveis INPUT_* com nome de
// credencial (INPUT_CODECOV_TOKEN). Quebra de linha ali exigiria que o próprio
// chamador passasse um segredo malformado, então não é vetor de injeção.
func onlyCredentialInputs(body string) bool {
	if regexp.MustCompile(`\$\{?[1-9@*]`).MatchString(body) {
		return false
	}
	ms := inputVarRe.FindAllStringSubmatch(body, -1)
	for _, m := range ms {
		if !isSensitiveName(m[1]) {
			return false
		}
	}
	return len(ms) > 0
}

// fixedEvalIdiomRe: `eval "$(ssh-agent -s)"`, `eval \`dircolors\“: a saída de
// um comando conhecido e sem argumentos variáveis, idioma de inicialização de shell.
var fixedEvalIdiomRe = regexp.MustCompile("^\"?(\\$\\(|`)\\s*(?:[\\w./-]*/)?(ssh-agent|dircolors|pyenv|rbenv|nodenv|jenv|direnv|opam|brew|fnm|mise|asdf|starship|conda|pipenv|poetry)\\b[^$`()]*(\\)|`)\"?$")

var namedExpansionRe = regexp.MustCompile(`\$\{?[A-Za-z_]`)

// positionalEcho reconhece `eval echo \$"PREFIXO_$1"`: indireção em que só
// parâmetros posicionais variam. Se algum nome de variável entra na expansão
// (`eval echo $CC_TOKEN`), o conteúdo pode vir de fora e continua reportado.
func positionalEcho(c bashCommand, argText string) bool {
	return len(c.args) > 0 && strings.HasPrefix(argText, "echo") && !namedExpansionRe.MatchString(strings.TrimPrefix(argText, "echo"))
}

var sendFlags = map[string]bool{"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true,
	"-F": true, "--form": true, "-T": true, "--upload-file": true, "--post-data": true, "--post-file": true, "--body-data": true}

// sendsData informa se o comando envia dados (corpo, formulário ou arquivo),
// caso em que o destino importa mesmo sem URL literal.
func (a *analysis) sendsData(c bashCommand) bool {
	for _, arg := range c.args {
		if sendFlags[a.text(arg)] || strings.HasPrefix(a.text(arg), "--data") {
			return true
		}
	}
	return false
}
