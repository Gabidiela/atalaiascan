package sast

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"

	sitter "github.com/smacker/go-tree-sitter"
)

var (
	jsHTTPFuncs   = map[string]bool{"fetch": true, "axios": true, "got": true, "needle": true, "superagent": true}
	jsHTTPObjects = map[string]bool{"http": true, "https": true, "axios": true, "got": true, "needle": true, "superagent": true, "request": true}
	httpMethods   = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "request": true}
	// child_process.exec/execSync passam o comando por /bin/sh; spawn e
	// execFile só usam shell com a opção `shell: true`. O pacote @actions/exec
	// nunca usa shell, então não permite injeção de comandos.
	jsShellFuncs = map[string]bool{"exec": true, "execSync": true}
	jsSpawnFuncs = map[string]bool{"spawn": true, "spawnSync": true, "execFile": true, "execFileSync": true}
	// Objetos que expõem child_process, incluindo nomes gerados pelo TypeScript
	// (child_process_1). Evita confundir com RegExp.exec e com @actions/exec.
	jsProcObjectRe   = regexp.MustCompile(`(?i)^(child_?process(_\d+)?|cp|childprocess)$`)
	jsShellTrueRe    = regexp.MustCompile(`\bshell\s*:\s*(true|['"])`)
	jsVMFuncs        = map[string]bool{"runInNewContext": true, "runInThisContext": true, "runInContext": true, "compileFunction": true}
	jsDangerousEnv   = regexp.MustCompile(`^(GITHUB_ENV|GITHUB_PATH)$`)
	jsLogFuncs       = map[string]bool{"info": true, "debug": true, "warning": true, "error": true, "notice": true, "setOutput": true}
	jsFileWriteFuncs = map[string]bool{"appendFileSync": true, "writeFileSync": true, "appendFile": true, "writeFile": true}
)

// callee devolve o objeto (se houver) e o nome da função chamada.
func (a *analysis) callee(fn *sitter.Node) (obj, name string) {
	// (0, child_process_1.exec)(...): forma gerada pelo TypeScript.
	if fn.Type() == "parenthesized_expression" || fn.Type() == "sequence_expression" {
		if last := fn.NamedChild(int(fn.NamedChildCount()) - 1); last != nil {
			return a.callee(last)
		}
	}
	switch fn.Type() {
	case "identifier":
		return "", a.text(fn)
	case "member_expression":
		o, p := fn.ChildByFieldName("object"), fn.ChildByFieldName("property")
		if o == nil || p == nil {
			return "", ""
		}
		obj = a.text(o)
		if i := strings.LastIndex(obj, "."); i >= 0 {
			obj = obj[i+1:]
		}
		return obj, a.text(p)
	}
	return "", ""
}

// jsLiteral informa se o nó é uma string constante (sem interpolação).
func jsLiteral(n *sitter.Node) bool {
	switch n.Type() {
	case "string":
		return true
	case "template_string":
		return !containsType(n, "template_substitution")
	}
	return false
}

func firstArg(args *sitter.Node) *sitter.Node {
	if args == nil || args.NamedChildCount() == 0 {
		return nil
	}
	return args.NamedChild(0)
}

func (a *analysis) js(root *sitter.Node) {
	calls := a.matches(root, `[
		(call_expression function: (_) @fn arguments: (arguments) @args)
		(new_expression constructor: (_) @fn arguments: (arguments) @args)
	] @call`)
	for _, m := range calls {
		a.jsCall(m["call"], m["fn"], m["args"])
	}

	// Leitura da memória do runner em strings (ex.: "/proc/${pid}/mem").
	for _, m := range a.matches(root, `[(string) (template_string)] @s`) {
		if a.runnerMemoryString(a.text(m["s"])) {
			a.add(m["s"], RuleSensitive, model.Critical, runnerMemoryMsg)
		}
	}
}

// onceKey marca e informa se a chave já tinha sido vista no trecho.
func (a *analysis) onceKey(key string) bool {
	if a.seen[key] {
		return true
	}
	a.seen[key] = true
	return false
}

// jsInputRe reconhece valores que vêm da entrada da Action.
var jsInputRe = regexp.MustCompile(`getInput|INPUT_|context\.payload|github\.context`)

func (a *analysis) jsCall(call, fn, args *sitter.Node) {
	obj, name := a.callee(fn)
	isNew := call.Type() == "new_expression"
	arg := firstArg(args)
	argsText := ""
	if args != nil {
		argsText = a.cleanText(args)
	}

	switch {
	case !isNew && obj == "" && jsHTTPFuncs[name],
		!isNew && jsHTTPObjects[obj] && httpMethods[name],
		isNew && (name == "XMLHttpRequest" || name == "WebSocket"):
		// Só os destinos literais que não são confiáveis: o cliente HTTP de uma
		// biblioteca (`fetch(options.url)`) não diz para onde a requisição vai.
		switch {
		case insecureURL(argsText):
			a.add(call, RuleRequest, model.Medium, "Requisição externa sem TLS (http://): o conteúdo pode ser adulterado no caminho")
		case untrustedDest(argsText):
			if !a.onceKey("S1fn:" + a.text(fn)) {
				a.add(call, RuleRequest, model.Low, "Requisição externa (`"+a.text(fn)+"`): confira o destino e o que é enviado")
			}
			if v := a.sensitiveRef(argsText, call); v != "" {
				a.add(call, RuleSensitive, model.Medium, fmt.Sprintf("Variável sensível `%s` enviada a um servidor que não é confiável", v))
			}
		}

	// Escrita direta no arquivo: o destino (1º argumento) é GITHUB_ENV e o
	// conteúdo (demais argumentos) define uma variável que carrega código.
	case !isNew && jsFileWriteFuncs[name] && arg != nil && strings.Contains(a.text(arg), "GITHUB_ENV") &&
		dangerousEnvRe.MatchString(strings.TrimPrefix(argsText[1:], a.text(arg))):
		v := dangerousEnvRe.FindString(strings.TrimPrefix(argsText[1:], a.text(arg)))
		a.seen["S4var:GITHUB_ENV"] = true // o acesso já está coberto por este achado
		a.add(call, RuleEnvFile, model.High,
			fmt.Sprintf("Escreve %s em GITHUB_ENV: altera o carregamento de código em todo o job", v))

	case obj == "" && (name == "eval" || name == "Function"),
		obj == "vm" && jsVMFuncs[name],
		isNew && obj == "vm" && name == "Script":
		if arg != nil && !jsLiteral(arg) && !a.isParamOfEnclosingFunc(arg) && a.hasExternalOrigin(argsText, call) {
			a.add(call, RuleDynExec, model.High, "`"+a.text(fn)+"` com conteúdo dinâmico: executa como código um valor calculado em tempo de execução")
		}

	case !isNew && (jsProcObjectRe.MatchString(obj) || obj == "" && name != "exec") &&
		(jsShellFuncs[name] || jsSpawnFuncs[name] && jsShellTrueRe.MatchString(argsText)):
		if arg != nil && !jsLiteral(arg) && !jsCommandInputRe.MatchString(strings.TrimSpace(a.text(arg))) && !a.isParamOfEnclosingFunc(arg) && a.hasExternalOrigin(argsText, call) {
			a.add(call, RuleDynExec, model.Medium, "Comando de shell dinâmico (`"+a.text(fn)+"`): se parte dele vier de entrada externa, permite injeção de comandos")
		}

	// Corpo enviado em uma requisição encadeada: https.request({host}).end(dados).
	case !isNew && (name == "end" || name == "write") && untrustedDest(a.text(fn)):
		if v := a.sensitiveRef(argsText, call); v != "" {
			a.add(call, RuleSensitive, model.Medium, fmt.Sprintf("Variável sensível `%s` enviada a um servidor que não é confiável", v))
		}

	case obj == "console" || obj == "core" && jsLogFuncs[name]:
		if v := a.sensitiveRef(argsText, call); v != "" {
			a.add(call, RuleSensitive, model.Medium, fmt.Sprintf("Variável sensível `%s` impressa no log: o mascaramento do GitHub é fácil de contornar", v))
		}

	case obj == "JSON" && name == "stringify", obj == "Object" && (name == "entries" || name == "values"):
		if arg != nil && a.text(arg) == "process.env" && untrustedDest(string(a.src)) && !consumedBySelection(call) {
			a.add(call, RuleSensitive, model.Medium, "Serializa todas as variáveis de ambiente, incluindo segredos repassados à Action")
		}

	case obj == "core" && name == "exportVariable":
		if v := dangerousEnvRe.FindString(a.text(arg)); arg != nil && jsLiteral(arg) && v != "" &&
			(!pathLikeEnvRe.MatchString(v) || jsInputRe.MatchString(argsText)) {
			a.add(call, RuleEnvFile, model.High,
				fmt.Sprintf("Define %s para os passos seguintes: altera o carregamento de código em todo o job", a.text(arg)))
		}
	}
}

// --- Python ---

var (
	pyHTTPObjects = map[string]bool{"requests": true, "httpx": true, "session": true}
)

func (a *analysis) python(root *sitter.Node) {
	for _, m := range a.matches(root, `(call function: (_) @fn arguments: (argument_list) @args) @call`) {
		a.pyCall(m["call"], m["fn"], m["args"])
	}
	// Leitura da memória do runner em strings (ex.: f"/proc/{pid}/mem").
	for _, m := range a.matches(root, `(string) @s`) {
		if a.runnerMemoryString(a.text(m["s"])) {
			a.add(m["s"], RuleSensitive, model.Critical, runnerMemoryMsg)
		}
	}
}

// pyLiteral informa se o nó é uma string constante (f-strings não contam).
func pyLiteral(n *sitter.Node) bool {
	return n.Type() == "string" && !containsType(n, "interpolation")
}

func (a *analysis) pyCall(call, fn, args *sitter.Node) {
	obj, name := "", ""
	switch fn.Type() {
	case "identifier":
		name = a.text(fn)
	case "attribute":
		if o, at := fn.ChildByFieldName("object"), fn.ChildByFieldName("attribute"); o != nil && at != nil {
			obj, name = a.text(o), a.text(at)
		}
	}
	arg := firstArg(args)
	argsText := a.cleanText(args)
	shellTrue := false
	for i := 0; i < int(args.NamedChildCount()); i++ {
		kw := args.NamedChild(i)
		if kw.Type() == "keyword_argument" && a.text(kw.ChildByFieldName("name")) == "shell" &&
			a.text(kw.ChildByFieldName("value")) == "True" {
			shellTrue = true
		}
	}

	switch {
	case pyHTTPObjects[obj] && httpMethods[name], name == "urlopen", obj == "urllib.request" && name == "Request":
		sev, msg := model.Low, "Requisição externa (`"+a.text(fn)+"`): confira o destino e o que é enviado"
		switch {
		case insecureURL(argsText):
			a.add(call, RuleRequest, model.Medium, "Requisição externa sem TLS (http://): o conteúdo pode ser adulterado no caminho")
		case untrustedDest(argsText):
			a.add(call, RuleRequest, sev, msg)
			if v := a.sensitiveRef(argsText, call); v != "" {
				a.add(call, RuleSensitive, model.Medium, fmt.Sprintf("Variável sensível `%s` enviada a um servidor que não é confiável", v))
			}
		}

	case obj == "" && (name == "eval" || name == "exec"):
		if arg != nil && !pyLiteral(arg) {
			a.add(call, RuleDynExec, model.High, "`"+name+"` com conteúdo dinâmico: executa como código um valor calculado em tempo de execução")
		}

	case obj == "os" && (name == "system" || name == "popen"),
		obj == "subprocess" && shellTrue:
		if arg != nil && !pyLiteral(arg) {
			a.add(call, RuleDynExec, model.Medium, "Comando de shell dinâmico (`"+a.text(fn)+"`): confira se ele não vem de entrada externa")
		}

	case obj == "" && (name == "print") || obj == "logging" || obj == "logger" || obj == "log":
		if v := a.sensitiveRef(argsText, call); v != "" {
			a.add(call, RuleSensitive, model.Medium, fmt.Sprintf("Variável sensível `%s` impressa no log: o mascaramento do GitHub é fácil de contornar", v))
		}

	case obj == "" && name == "open" && strings.Contains(argsText, "GITHUB_ENV"):
		// O conteúdo escrito não é visto aqui; só interessa se o arquivo menciona
		// variáveis que carregam código (LD_PRELOAD, NODE_OPTIONS...).
		if v := dangerousEnvRe.FindString(string(a.src)); v != "" {
			a.add(call, RuleEnvFile, model.High,
				fmt.Sprintf("Escreve em GITHUB_ENV e menciona %s: altera o carregamento de código em todo o job", v))
		}

	case obj == "json" && name == "dumps", obj == "" && name == "dict":
		if arg != nil && a.text(arg) == "os.environ" && untrustedDest(string(a.src)) {
			a.add(call, RuleSensitive, model.Medium, "Serializa todas as variáveis de ambiente, incluindo segredos repassados à Action")
		}
	}
}

// consumedBySelection informa se o resultado de Object.entries(process.env) é
// percorrido ou filtrado (`.filter(...)`, `.find(...)`, `for (const [k, v] of ...)`):
// quem seleciona poucas chaves (as de proxy, as INPUT_*) não serializa o ambiente.
func consumedBySelection(call *sitter.Node) bool {
	p := call.Parent()
	if p == nil {
		return false
	}
	switch p.Type() {
	case "member_expression":
		return true
	case "for_in_statement":
		return true
	}
	return false
}

// jsCommandInputRe: a entrada da própria Action é um comando (`inputs.on_retry_command`).
// Executá-lo é a finalidade declarada; quem o controla é o workflow chamador (R4).
var jsCommandInputRe = regexp.MustCompile(`(?i)^(\w+\.)?inputs\??\.\w*(command|cmd)\w*$|^(\w+\.)?getInput\(\s*['"][\w-]*(command|cmd)[\w-]*['"]`)
