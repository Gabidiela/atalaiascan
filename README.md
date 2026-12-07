# AtalaiaScan

Ferramenta de linha de comando (CLI), escrita em Go, para detectar vulnerabilidades em pipelines de CI/CD do **GitHub Actions**. O objetivo é analisar de forma integrada:

1. a **configuração dos workflows** (`.github/workflows/*.yml`), e
2. o **código-fonte das Actions externas** que esses workflows referenciam.

Projeto do TCC II do Bacharelado em Sistemas de Informação do IFBA, Campus Vitória da Conquista.

> **Status:** prova de conceito (versão 1.6.1). A ferramenta analisa a configuração dos workflows com as cinco regras (R1 a R5), baixa o código das Actions referenciadas (e de suas dependências) pela API do GitHub, faz a análise estática desse código com AST (tree-sitter) e exporta os resultados em JSON e SARIF. A avaliação mostrou taxas altas de falsos positivos em parte das regras: trate os resultados como insumo para revisão. Veja os [dados da avaliação](dados/).

## Requisitos

- [Go](https://go.dev/dl/) 1.27 ou superior (`go version` para conferir).
- Git.

- Um compilador C (`gcc` ou `clang`): a análise estática usa o tree-sitter via cgo. No Ubuntu, `sudo apt install build-essential`; no macOS, `xcode-select --install`.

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
atalaiascan analyze [flags] <workflow.yml | diretório>
```

| Flag | Padrão | Descrição |
|---|---|---|
| `--depth N` | `1` | Níveis de dependências das Actions a analisar. `0` analisa só as Actions referenciadas pelo workflow; `1` também as Actions usadas por elas (composite e workflows reutilizáveis), e assim por diante. O padrão foi escolhido no [experimento de profundidade](docs/experimento-profundidade.md) |
| `--no-fetch` | | Não consulta a API do GitHub: analisa apenas a configuração dos workflows |
| `--cache-dir` | `~/.cache/atalaiascan` | Onde guardar o código baixado das Actions |
| `--api-url` | `https://api.github.com` | URL da API do GitHub (ex.: `https://github.empresa.com/api/v3` no GitHub Enterprise Server) |
| `-f`, `--format` | `terminal` | Formato da saída: `terminal`, `json` ou `sarif` |
| `-o`, `--output` | saída padrão | Grava o relatório em um arquivo |
| `--min-severity` | `baixa` | Omite achados abaixo da severidade (`baixa`, `media`, `alta`, `critica`); também vale para o código de saída |

Sem token, a API do GitHub permite 60 requisições por hora. Para análises maiores, exporte um token (não precisa de nenhum escopo para repositórios públicos):

```bash
export GITHUB_TOKEN=ghp_...
```

O código de cada Action é guardado em cache pelo SHA do commit (imutável) e a resolução de tags e branches vale por 24 horas, então execuções repetidas quase não gastam requisições.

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

9 achado(s) em 1 arquivo(s): 3 Alta 5 Média 1 Baixa
```

Cada achado mostra a severidade (Crítica, Alta, Média ou Baixa), a posição `linha:coluna`, a regra, a evidência e a categoria correspondente do [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/). A saída é colorida quando o terminal suporta (e respeita `NO_COLOR`).

**Achados e pontos de atenção.** A saída tem duas seções. *Achados* são problemas que procedem no código analisado. *Pontos de atenção* são casos em que o arquivo não basta para afirmar o problema, porque depende de configuração do repositório ou do que uma Action faz por dentro, e por isso pedem confirmação manual: R3 com barreira aparente (ambiente, condição ou verificação de permissão), R1 com escrita em escopo específico que a regra não consegue justificar, e S1 de severidade Baixa ("confira o destino"). R1 sem `permissions` e `write-all` continuam sendo achados.

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | Nenhum achado (pontos de atenção não contam) |
| 1 | Foram encontrados achados |
| 2 | Erro de execução (arquivo inexistente, YAML inválido etc.) |

Isso permite usar a ferramenta como etapa de um pipeline: ela falha o build quando há achados (acima de `--min-severity`). Pontos de atenção não falham o build.

### Formatos de saída

**JSON** (`-f json`): formato versionado (`schema_version`), pensado para consolidar resultados de vários repositórios. Contém:

- `findings`: cada achado com `rule_id`, `severity` (`low`, `medium`, `high`, `critical`), `category` (`finding` ou `attention`), `message`, `file`, `line`, `column`, `evidence` e `owasp`. Achados no código de Actions têm também `origin` (caminho de dependência), `entry` (o `uses:` do workflow que levou até ele) e `url` (link para a linha no GitHub);
- `components`: cada Action analisada, com tipo, SHA, tipo de ref, fonte confiável, visibilidade, profundidade e erro, se houver;
- `summary`: totais por severidade, por regra, por categoria (`by_category`) e por profundidade, requisições à API e duração.

**SARIF 2.1.0** (`-f sarif`): validado contra o [schema oficial da OASIS](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) nos testes. Achados no código de uma Action são localizados no `uses:` do workflow que a referencia (que é um arquivo do repositório) e trazem o arquivo da Action como localização relacionada. Pontos de atenção saem sempre com `level: warning`, e os achados seguem a severidade (Crítica e Alta `error`, Média `warning`, Baixa `note`). Exemplo para enviar ao GitHub Code Scanning:

```yaml
- run: ./bin/atalaiascan analyze -f sarif -o atalaiascan.sarif . || true
  env:
    GITHUB_TOKEN: ${{ github.token }}
- uses: github/codeql-action/upload-sarif@v3  # fixe o SHA em uso real
  with:
    sarif_file: atalaiascan.sarif
```

## Regras implementadas

| Regra | O que verifica | Referência OWASP |
|---|---|---|
| **R1. Permissões** | Ausência de `permissions`, `write-all` e permissões de escrita por escopo | CICD-SEC-5 |
| **R2. Segredos** | `toJSON(secrets)`, segredos impressos no log (direto ou via `env`), segredos interpolados em `run:`, segredos em `env` de workflow/job, credenciais escritas no arquivo (formatos conhecidos e nomes sensíveis) e `secrets: inherit` | CICD-SEC-6 |
| **R3. Entradas externas** | Checkout do código de um pull request de terceiros em workflows `pull_request_target`, `workflow_run` ou `issue_comment` ("pwn request") | CICD-SEC-4 |
| **R4. Injeção de código** | Contextos controláveis por atacantes (título de issue, nome de branch, mensagem de commit, `inputs.*` etc.) interpolados em `run:` ou `actions/github-script` | CICD-SEC-4 |
| **R5. Actions externas** | `uses:` sem fixação por SHA de commit (branch, tag, sem versão, imagem Docker sem digest) | CICD-SEC-3 |

### Analisador de Componentes

Para cada Action referenciada, a ferramenta resolve o `@ref` (SHA, SHA abreviado, tag ou branch), verifica se a fonte é confiável (`actions/` e `github/`) e baixa o código do commit correspondente (até 8 Actions em paralelo). Em Actions composite, Actions Docker e workflows reutilizáveis, as dependências são analisadas até a profundidade de `--depth`, com deduplicação por commit e proteção contra ciclos. Workflows reutilizáveis são baixados como arquivo único, sem o repositório inteiro.

**Actions locais** (`uses: ./.github/actions/x` ou `uses: $/...`) são lidas do próprio repositório analisado e passam pela mesma análise das remotas, inclusive as Actions remotas que elas usam; os achados apontam para o arquivo local. Referências com expressões (`uses: ${{ matrix.action }}`) não podem ser resolvidas estaticamente e são reportadas pela R5 com severidade Baixa.

| Regra | O que verifica | Referência OWASP |
|---|---|---|
| **R5 (transitiva)** | Dependências de uma Action sem fixação por SHA. O achado aponta para o `action.yml` da Action e mostra o caminho de origem (`via ci.yml → org/a@v1`) | CICD-SEC-3 |
| **A1. Action inacessível** | A Action não existe mais ou é privada: o código não pode ser analisado, e um owner removido pode ter o nome registrado por terceiros (*repojacking*) | CICD-SEC-3 |

### Análise estática do código das Actions (SAST)

O código é analisado sobre a AST gerada pelo [tree-sitter](https://tree-sitter.github.io/), e não por busca textual: chamadas em comentários ou dentro de strings não geram achados, e dá para distinguir um comando constante (`exec("git status")`) de um montado em tempo de execução (`exec(cmd)`).

| O que é analisado | Linguagem |
|---|---|
| Actions **node**: os arquivos executados (`runs.main`, `pre`, `post`) | JavaScript |
| Actions **composite** e workflows reutilizáveis: os passos `run:` (também com R2 e R4) e os scripts da Action | bash, Python |
| Actions **docker**: as instruções `FROM` e `RUN` do Dockerfile e os scripts da Action | bash, Python |
| Scripts avulsos (`.sh`, `.js`, `.ts`, `.py` ou com shebang), exceto testes e `.github/` | bash, JS/TS, Python |

| Detector | O que procura | Severidade |
|---|---|---|
| **S1. Requisições externas** | `curl`, `wget`, `fetch`, `http(s).request`, `axios`, `requests`, `urlopen` | Baixa; Média sem TLS; **Crítica** para download e execução (`curl \| sh`, `bash <(curl ...)`, `eval "$(curl ...)"`) |
| **S2. Execução dinâmica** | `eval`/`Function`/`vm` com valor calculado; comandos de shell montados em tempo de execução (`child_process.exec`, `spawn` com `shell: true`, `subprocess` com `shell=True`, `os.system`, `bash -c "$X"`) | Alta para `eval`; Média para shell |
| **S3. Variáveis sensíveis** | Leitura de variáveis com nomes de credenciais (`*_TOKEN`, `*SECRET*`...); listagem/serialização de todo o ambiente; leitura da memória do runner (`/proc/*/mem`, `Runner.Worker`, como no caso tj-actions/changed-files) | Baixa; Média; **Crítica** |
| **S4. GITHUB_ENV / GITHUB_PATH** | Escrita nesses arquivos, que alteram os passos seguintes do job | Média em shell; Alta para variáveis que carregam código (`LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`...) |
| **S5. Permissões elevadas** | `sudo`, `chmod 777`/setuid, `docker run --privileged` | Baixa a Média |

Os detectores foram calibrados com Actions oficiais (`actions/checkout`, `setup-go`, `upload-artifact`, `github-script`, `labeler`, `upload-pages-artifact`): nelas não há achados de SAST acima de Baixa. As fixtures de Actions maliciosas simuladas ficam em [testdata/actions/](testdata/actions/): são exemplos fictícios, usados apenas como entrada dos testes, e não devem ser executados.

Limitações atuais: diretórios `node_modules/` das Actions não são baixados; `uses: ./caminho` dentro de Actions **remotas** não é seguido (é relativo ao repositório de quem chama a Action), nem Actions locais em diretórios criados durante a execução (ex.: `./pr/.github/actions/x` após um checkout com `path: pr`); passos em PowerShell não são analisados; o código empacotado (`dist/`) das Actions node inclui as bibliotecas `@actions/*`, que geram achados de severidade Baixa; comandos dentro de strings passadas a `exec` não são analisados como shell.

## Testes

```bash
go vet ./...
go test ./...
```

Os workflows de exemplo, seguros e vulneráveis, ficam em [testdata/workflows/](testdata/workflows/) e são usados pelos testes. Os testes de integração ([cmd/atalaiascan/main_test.go](cmd/atalaiascan/main_test.go)) executam a CLI inteira sobre um repositório em disco, com a API do GitHub simulada ([internal/testutil/fakegh](internal/testutil/fakegh/)).

O [CI do projeto](.github/workflows/ci.yml) roda os testes com `-race` e analisa o próprio repositório com o atalaiascan (com as Actions fixadas por SHA).

## Coleta e experimentos

Os scripts em [scripts/](scripts/) usam `gh` (autenticado), `jq` e `curl`:

```bash
# Baixa os workflows de uma lista de repositórios, fixando o commit (manifest.csv)
scripts/collect-workflows.sh scripts/samples/depth-sample.txt results/coleta

# Roda o atalaiascan com --depth 0..3, cada um com cache vazio, e gera depth-table.csv
GITHUB_TOKEN=$(gh auth token) scripts/depth-experiment.sh results/coleta 3
```

## Estrutura do projeto

```
atalaiascan/
├── cmd/atalaiascan/     # ponto de entrada da CLI
├── internal/
│   ├── model/           # Finding, Severity, ActionRef
│   ├── parser/          # módulo 1: Parser YAML (com linha/coluna)
│   ├── rules/           # módulo 2: Motor de Regras (R1 a R5)
│   ├── components/      # módulo 3: verificação, busca e cache das Actions
│   │   └── sast/        # módulo 3C: análise estática com tree-sitter
│   └── report/          # módulo 4: terminal, JSON e SARIF
├── scripts/             # coleta de repositórios e experimento de profundidade
├── testdata/            # workflows, Actions de exemplo e schema SARIF usados nos testes
├── dados/               # planilhas e manifestos da avaliação
└── docs/                # protocolos e resultados da avaliação
```

O fluxo é: **Parser YAML → Motor de Regras → Analisador de Componentes → Gerador de Relatório**.

## Documentação

- [Dados da avaliação](dados/README.md)
- [Resultados consolidados](docs/resultados-consolidados.md)
- [Experimento de integração](docs/experimento-integracao.md)
- [Conjunto de referência](docs/referencia-v1.6.1.md)
- [Comparação com outras ferramentas](docs/comparacao-ferramentas.md)
- [Experimento de profundidade](docs/experimento-profundidade.md)

## Licença

Copyright (C) 2026 Gabriela Carrera Gomes Dutra.

Software livre distribuído sob a [GNU General Public License, versão 3](LICENSE): você pode usar, estudar, modificar e redistribuir; versões modificadas que forem distribuídas devem manter a mesma licença. Distribuído **sem qualquer garantia**.

O schema SARIF em `testdata/sarif/` é da OASIS e segue os termos próprios dela.
