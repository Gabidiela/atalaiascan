package report

import "sort"

// RuleInfo descreve uma regra ou detector para os relatórios exportados.
type RuleInfo struct {
	ID          string
	Name        string // identificador legível (PascalCase), usado no SARIF
	Title       string
	Description string
	Module      string // módulo da arquitetura que produz o achado
	Reference   string // categoria OWASP Top 10 CI/CD
}

// Catalog lista todas as regras e detectores da ferramenta.
var Catalog = map[string]RuleInfo{
	"R1": {"R1", "ExcessivePermissions", "Permissões excessivas do GITHUB_TOKEN",
		"O workflow não restringe as permissões do token, usa write-all ou concede escrita em escopos que talvez não precise.",
		"rules", "CICD-SEC-5"},
	"R2": {"R2", "SecretExposure", "Exposição de segredos",
		"Segredos impressos no log, interpolados em comandos, serializados com toJSON(secrets), definidos em escopo amplo, repassados com secrets: inherit ou escritos no próprio arquivo.",
		"rules", "CICD-SEC-6"},
	"R3": {"R3", "UntrustedCheckout", "Checkout de código não confiável em contexto privilegiado",
		"Workflow disparado por pull_request_target, workflow_run ou issue_comment faz checkout do código do pull request (\"pwn request\").",
		"rules", "CICD-SEC-4"},
	"R4": {"R4", "ExpressionInjection", "Injeção de código por expressão",
		"Contexto controlável por terceiros (título de issue, nome de branch, inputs etc.) interpolado com ${{ }} diretamente em run: ou em actions/github-script.",
		"rules", "CICD-SEC-4"},
	"R5": {"R5", "UnpinnedDependency", "Dependência sem fixação por hash",
		"Action, workflow reutilizável ou imagem Docker referenciada por tag, branch ou sem versão, em vez de SHA de commit ou digest. Também se aplica às dependências das Actions.",
		"rules", "CICD-SEC-3"},
	"A1": {"A1", "InaccessibleAction", "Action inacessível",
		"A Action referenciada não foi encontrada (removida, renomeada ou privada): o código não pode ser analisado, e o nome pode ser registrado por terceiros (repojacking).",
		"components", "CICD-SEC-3"},
	"S1": {"S1", "ExternalRequest", "Requisição externa no código da Action",
		"O código da Action faz requisições de rede; é crítico quando o conteúdo baixado é executado diretamente (curl | sh).",
		"sast", "CICD-SEC-3"},
	"S2": {"S2", "DynamicExecution", "Execução dinâmica de código",
		"eval, Function, vm ou comando de shell montado em tempo de execução no código da Action.",
		"sast", "CICD-SEC-4"},
	"S3": {"S3", "SensitiveEnvAccess", "Acesso a variáveis sensíveis",
		"O código da Action lê variáveis com credenciais, serializa todo o ambiente ou lê a memória do processo do runner.",
		"sast", "CICD-SEC-6"},
	"S4": {"S4", "EnvFileWrite", "Escrita em GITHUB_ENV ou GITHUB_PATH",
		"O código da Action altera o ambiente dos passos seguintes do job; é grave para variáveis que carregam código (LD_PRELOAD, NODE_OPTIONS).",
		"sast", "CICD-SEC-4"},
	"S5": {"S5", "ElevatedPrivileges", "Permissões elevadas",
		"O código da Action usa sudo, permissões amplas de arquivo ou contêineres privilegiados.",
		"sast", "CICD-SEC-7"},
}

// RuleIDs devolve os identificadores do catálogo em ordem.
func RuleIDs() []string {
	ids := make([]string, 0, len(Catalog))
	for id := range Catalog {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
