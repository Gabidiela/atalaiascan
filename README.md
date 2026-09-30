# AtalaiaScan

Ferramenta de linha de comando (CLI), escrita em Go, para detectar vulnerabilidades em pipelines de CI/CD do **GitHub Actions**. O objetivo é analisar de forma integrada:

1. a **configuração dos workflows** (`.github/workflows/*.yml`), e
2. o **código-fonte das Actions externas** que esses workflows referenciam.

Projeto do TCC II do Bacharelado em Sistemas de Informação do IFBA, Campus Vitória da Conquista.

> **Status:** em desenvolvimento. Hoje a ferramenta analisa a configuração dos workflows com as cinco regras (R1 a R5). A análise do código das Actions estão no [plano de execução](docs/plano-de-execucao.md).

## Requisitos

- [Go](https://go.dev/dl/) 1.27 ou superior (`go version` para conferir).
- Git.

Por enquanto não há dependências de sistema além do Go. Quando o módulo de análise estática (tree-sitter) for adicionado, será necessário um compilador C (`gcc` ou `clang`), porque ele usa cgo.

## Como rodar localmente

```bash
# 1. Clonar o repositório
git clone git@github.com:Gabidiela/atalaiascan.git
cd atalaiascan

# 2. Compilar (gera ./bin/atalaiascan)
go build -o bin/atalaiascan ./cmd/atalaiascan

# 3. Analisar um workflow
./bin/atalaiascan analyze testdata/workflows/vulnerable.yml
```

Sem compilar, também dá para rodar direto:

```bash
go run ./cmd/atalaiascan analyze testdata/workflows/vulnerable.yml
```

### Uso

```
atalaiascan analyze <workflow.yml | diretório>
```

- Se o alvo for um **arquivo**, ele é analisado.
- Se for um **diretório** com `.github/workflows`, apenas essa pasta é analisada.
- Se for um diretório sem essa pasta, todos os `.yml`/`.yaml` dentro dele são analisados.

Exemplos:

```bash
# um único arquivo
./bin/atalaiascan analyze .github/workflows/ci.yml

# um repositório inteiro (procura em .github/workflows)
./bin/atalaiascan analyze /caminho/para/um/repositorio

# os exemplos incluídos neste projeto
./bin/atalaiascan analyze testdata/workflows
```

### Exemplo de saída

```
testdata/workflows/vulnerable.yml
 Alta    4:14  [R1] `permissions: write-all` concede escrita em todos os escopos (workflow)
         permissions: write-all  (OWASP CICD-SEC-5)
 Alta    15:15  [R5] Action referenciada pela branch/ref `main`, que muda a cada commit; fixe o SHA completo
         uses: some-org/some-action@main  (OWASP CICD-SEC-3)
 Média   14:15  [R5] Action referenciada pela tag `v4`, que pode ser movida para outro commit; fixe o SHA completo
         uses: actions/checkout@v4  (OWASP CICD-SEC-3)

9 problema(s) em 1 arquivo(s): 3 Alta 5 Média 1 Baixa
```

Cada achado mostra a severidade (Crítica, Alta, Média ou Baixa), a posição `linha:coluna`, a regra, a evidência e a categoria correspondente do [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/). A saída é colorida quando o terminal suporta (e respeita `NO_COLOR`).

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | Nenhum problema encontrado |
| 1 | Foram encontrados problemas |
| 2 | Erro de execução (arquivo inexistente, YAML inválido etc.) |

Isso permite usar a ferramenta como etapa de um pipeline: ela falha o build quando há achados.

## Regras implementadas

| Regra | O que verifica | Referência OWASP |
|---|---|---|
| **R1. Permissões** | Ausência de `permissions`, `write-all` e permissões de escrita por escopo | CICD-SEC-5 |
| **R2. Segredos** | `toJSON(secrets)`, segredos impressos no log (direto ou via `env`), segredos interpolados em `run:`, segredos em `env` de workflow/job, credenciais escritas no arquivo (formatos conhecidos e nomes sensíveis) e `secrets: inherit` | CICD-SEC-6 |
| **R3. Entradas externas** | Checkout do código de um pull request de terceiros em workflows `pull_request_target`, `workflow_run` ou `issue_comment` ("pwn request") | CICD-SEC-4 |
| **R4. Injeção de código** | Contextos controláveis por atacantes (título de issue, nome de branch, mensagem de commit, `inputs.*` etc.) interpolados em `run:` ou `actions/github-script` | CICD-SEC-4 |
| **R5. Actions externas** | `uses:` sem fixação por SHA de commit (branch, tag, sem versão, imagem Docker sem digest) | CICD-SEC-3 |

Previstas: análise das Actions externas (verificação, busca de código e análise estática com AST) e exportação em JSON/SARIF. Veja o [plano de execução](docs/plano-de-execucao.md).

## Testes

```bash
go vet ./...
go test ./...
```

Os workflows de exemplo, seguros e vulneráveis, ficam em [testdata/workflows/](testdata/workflows/) e são usados pelos testes.

## Estrutura do projeto

```
atalaiascan/
├── cmd/atalaiascan/     # ponto de entrada da CLI
├── internal/
│   ├── model/           # Finding, Severity, ActionRef
│   ├── parser/          # módulo 1: Parser YAML (com linha/coluna)
│   ├── rules/           # módulo 2: Motor de Regras (R1 a R5)
│   └── report/          # módulo 4: relatório de terminal
├── testdata/workflows/  # fixtures usadas nos testes
└── docs/                # plano de execução e memória do projeto
```

O fluxo é: **Parser YAML → Motor de Regras → Analisador de Componentes → Gerador de Relatório**. O Analisador de Componentes (módulo 3) ainda não foi implementado.

## Documentação

- [Plano de execução](docs/plano-de-execucao.md)
- [Memória do projeto](docs/cicd-scanner-memoria.md)
