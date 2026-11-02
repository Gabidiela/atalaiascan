package sast

import (
	"fmt"
	"path"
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
	wrappers = map[string]bool{"sudo": true, "env": true, "command": true, "exec": true, "nohup": true, "time": true, "nice": true}
)

// bashCommand é um comando simples já sem prefixos como sudo e env.
type bashCommand struct {
	node *sitter.Node
	name string         // nome efetivo (basename), ex.: curl
	args []*sitter.Node // argumentos após o nome efetivo
	sudo bool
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

	for _, m := range a.matches(root, `[(simple_expansion (variable_name) @v) (expansion (variable_name) @v)] @e`) {
		name := a.text(m["v"])
		if sensitiveVarRe.MatchString(name) && !a.seen["S3var:"+name] {
			a.seen["S3var:"+name] = true
			a.add(m["e"], RuleSensitive, model.Low,
				fmt.Sprintf("Acesso à variável sensível `%s`: confira se ela não é enviada para fora ou impressa", name))
		}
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

	if c.sudo {
		a.add(c.node, RulePrivilege, model.Low, "Comando executado com `sudo` (privilégios de root no runner)")
	}

	switch {
	case downloaders[c.name]:
		if a.pipedToInterpreter(c.node) {
			return // reportado no comando do interpretador
		}
		sev, msg := model.Low, "Requisição externa com `"+c.name+"`: confira o destino e o uso da resposta"
		if insecureURL(argText) {
			sev, msg = model.Medium, "Requisição externa com `"+c.name+"` sem TLS (http://): o conteúdo pode ser adulterado no caminho"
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
		case c.name == "eval" && dynamic:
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
	if strings.Contains(argText, "Runner.Worker") || strings.Contains(argText, "/proc/") && strings.Contains(argText, "/mem") {
		a.add(c.node, RuleSensitive, model.Critical,
			"Leitura da memória do processo do runner: técnica usada para extrair segredos (caso tj-actions/changed-files)")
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

// envFileWrite reporta escrita em GITHUB_ENV ou GITHUB_PATH. stmt é o
// comando completo (com heredoc, se houver), usado para ver o que é escrito.
func (a *analysis) envFileWrite(stmt *sitter.Node, dst string) {
	body := a.text(stmt)
	switch {
	case strings.Contains(dst, "GITHUB_ENV"):
		if v := dangerousEnvRe.FindString(body); v != "" {
			a.add(stmt, RuleEnvFile, model.High,
				fmt.Sprintf("Define `%s` em GITHUB_ENV: altera o carregamento de código em todos os passos seguintes do job", v))
			return
		}
		a.add(stmt, RuleEnvFile, model.Medium,
			"Escrita em GITHUB_ENV: a variável vale para os passos seguintes; se o valor vier de entrada externa, permite injeção")
	case strings.Contains(dst, "GITHUB_PATH"):
		a.add(stmt, RuleEnvFile, model.Medium,
			"Escrita em GITHUB_PATH: o diretório passa a ter prioridade na busca de executáveis dos passos seguintes")
	}
}
