# Dicionário de campos das planilhas da avaliação

Planilhas em `results/avaliacao/planilhas/`, geradas por `scripts/consolidate-results.py`.

## achados.csv e validacao.csv (campos do achado)

| Campo | Significado |
|---|---|
| `repo` | Repositório analisado (`owner/repo`). Para achados em Actions, é o repositório cujo workflow levou até a Action. |
| `rule` | Regra que gerou o achado. **R1** permissões, **R2** segredos, **R3** entradas externas (pwn request), **R4** injeção de código, **R5** referência sem SHA, **S1** requisição externa, **S2** execução dinâmica, **S3** variável sensível, **S4** escrita em `GITHUB_ENV`/`GITHUB_PATH`, **S5** permissão elevada. |
| `severity` | Severidade atribuída pela ferramenta: `critical`, `high`, `medium` ou `low`. |
| `location` | Onde está o problema: `workflow` (arquivo do repositório analisado) ou `action` (código de uma Action externa baixada). |
| `file` | Arquivo do achado. Para `workflow`, o caminho local; para `action`, `owner/repo@sha/caminho`. |
| `line`, `column` | Posição no arquivo (começa em 1). |
| `message` | Descrição do problema, em linguagem da regra. |
| `evidence` | Trecho de código que disparou o achado. Valores longos e parecidos com credenciais aparecem mascarados com `XXXX`. |
| `owasp` | Categoria do OWASP Top 10 CI/CD Security Risks (ex.: CICD-SEC-3). |
| `origin` | Para achados em Actions: o caminho de dependência (`workflow → Action@ref`). Vazio em achados do workflow. |
| `url` | Link para a linha no GitHub (achados em Actions), no commit exato analisado. |

## validacao.csv (campos adicionais)

| Campo | Significado |
|---|---|
| `n_unicos_na_regra` | Quantos achados distintos a regra tem na avaliação inteira, depois de juntar repetições do mesmo código de Action usado por vários repositórios. É o tamanho da população de onde a amostra de até 30 foi sorteada. |
| `classificacao` | **Decisão final, para você preencher:** `verdadeiro`, `falso_positivo` ou `indeterminado`. |
| `justificativa` | **Para você preencher:** por que decidiu assim (obrigatório nos falsos positivos). |
| `pre_classificacao` | Sugestão automática, com os mesmos três valores. Não é a decisão final. |
| `confianca` | Confiança da sugestão: `alta`, `media` ou `baixa`. Comece pelas de confiança baixa e média. |
| `pre_justificativa` | Razão da sugestão. |

**Critério das classes:**
- `verdadeiro`: o padrão descrito pela regra existe e contraria a boa prática, mesmo com risco real baixo.
- `falso_positivo`: o padrão não ocorre, ou ocorre de forma inofensiva ou necessária para a função evidente do código.
- `indeterminado`: depende de contexto que não foi possível verificar.

## por-repositorio.csv

| Campo | Significado |
|---|---|
| `repo` | Repositório. |
| `stars` | Estrelas na data da coleta. |
| `commit` | Commit fixado e analisado (reprodutibilidade). |
| `workflows` | Número de arquivos de workflow. |
| `actions_analyzed` | Actions baixadas e analisadas, incluindo dependências até `--depth 2`. |
| `component_errors` | Actions que não puderam ser analisadas (inexistente, privada, erro de rede). |
| `findings` | Total de achados do repositório. |
| `findings_in_actions` | Quantos desses estão no código de Actions. |
| `critical`, `high`, `medium`, `low` | Achados por severidade. |
| `api_requests` | Requisições feitas à API do GitHub. |
| `seconds` | Tempo da análise. |

## por-regra.csv

| Campo | Significado |
|---|---|
| `rule` | Regra. |
| `total` | Achados da regra em toda a amostra (conta repetições). |
| `repos_affected` | Em quantos repositórios a regra apareceu. |
| `critical`, `high`, `medium`, `low` | Achados da regra por severidade. |
