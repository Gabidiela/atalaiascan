# Guia da validação manual dos achados

Este guia descreve como validar manualmente os achados do atalaiascan na avaliação em repositórios reais: o que foi executado, como revisar cada achado, o que observar em cada regra e como registrar e calcular os resultados. Ele complementa o [planejamento da amostra](avaliacao-amostra.md) e o [dicionário de campos](avaliacao-campos.md).

## 1. Para que serve a validação manual

A ferramenta encontrou 6.466 achados em 60 repositórios. Esse número, sozinho, não diz nada sobre qualidade: ele mistura problemas reais com alertas que não procedem. A validação manual responde à pergunta **P2** da avaliação: *quanto do que a ferramenta reporta é correto?* O resultado é uma **taxa de falsos positivos por regra**, que vai para o capítulo de Resultados.

Ela não mede o que a ferramenta deixa de encontrar. Isso é a pergunta P3, tratada à parte, com o conjunto de referência.

## 2. Como os achados foram produzidos (parâmetros)

Anote estes dados no texto: eles permitem repetir a avaliação.

| Item | Valor |
|---|---|
| Ferramenta | atalaiascan, commit `8d1f1b3` (v1.0.0 mais ajustes posteriores) |
| Go | 1.27.4 |
| Amostra | 60 repositórios, 20 por faixa de estrelas (500 a 2.000, 2.001 a 10.000, acima de 10.000) |
| Seleção | semente `42`, push em até 12 meses antes de 13/11/2026, sem forks, arquivados nem templates, no mínimo 2 workflows |
| Coleta | 14/11/2026, commit de cada repositório fixado em `results/avaliacao/manifest.csv` |
| Execução | `atalaiascan analyze --depth 2 -f json` (severidade mínima `baixa`, padrão) |
| Profundidade | `--depth 2`: Actions do workflow, as dependências delas e as dependências das dependências |
| API | com `GITHUB_TOKEN`; o código das Actions é obtido pelo SHA do commit, então é imutável |
| Validação | semente `42`, até 30 achados por regra, sem repetir o mesmo código de Action |

Para repetir a execução:

```bash
# amostra e coleta
GITHUB_TOKEN=$(gh auth token) scripts/build-sample.sh docs/amostra-avaliacao.txt
scripts/collect-workflows.sh docs/amostra-avaliacao.txt results/avaliacao

# análise (um JSON por repositório) e planilhas
go build -o bin/atalaiascan ./cmd/atalaiascan
GITHUB_TOKEN=$(gh auth token) scripts/run-evaluation.sh results/avaliacao 2
python3 scripts/consolidate-results.py results/avaliacao --seed 42 --per-rule 30
python3 scripts/preclassify.py results/avaliacao/planilhas/validacao.csv
```

Para rodar a ferramenta em **um único repositório** e inspecionar um achado isolado:

```bash
GITHUB_TOKEN=$(gh auth token) bin/atalaiascan analyze --depth 2 results/avaliacao/repos/<owner>__<repo>
```

Outras opções úteis na revisão: `--min-severity media` (corta o ruído de severidade baixa), `-f json` (para filtrar com `jq`) e `--no-fetch` (só os workflows, sem baixar Actions).

## 3. O que revisar

Arquivo: `results/avaliacao/planilhas/validacao.csv` (288 linhas). Veja o significado de cada coluna no [dicionário de campos](avaliacao-campos.md).

### Como abrir o código de cada achado
- **Achado em Action externa** (`location = action`, com `url`): abra o link da coluna `url`. Ele leva à linha exata, no commit analisado.
- **Achado em workflow** (`location = workflow`): abra `results/avaliacao/repos/<owner>__<repo>/.github/workflows/<arquivo>`, na linha de `line`.
- **Achado em Action local** (`location = action`, sem `url`): o arquivo está em `results/avaliacao/repos/<owner>__<repo>/.github/actions/...`.
- Leia pelo menos 20 linhas ao redor. Quando a decisão depender do job, leia o job inteiro.

### A pergunta de cada achado
**O padrão que a regra descreve existe neste contexto e é problemático?**

| Classe | Quando usar |
|---|---|
| `verdadeiro` | O padrão existe e contraria a boa prática da regra, mesmo que o risco real seja baixo. |
| `falso_positivo` | O padrão não ocorre, ou ocorre de forma inofensiva ou necessária para a função evidente do código. |
| `indeterminado` | Falta contexto para decidir (código ofuscado, comportamento que depende de configuração externa). Use pouco. |

**Regras de decisão para os casos difíceis:**
1. **Risco baixo não é falso positivo.** Um segredo em `env` de job, sem uso de Actions de terceiros, continua sendo `verdadeiro` se o padrão existe. O risco real vai para a justificativa e não muda a classe.
2. **Necessário para a função é falso positivo.** `security-events: write` em um job do CodeQL é exigido pela própria Action.
3. **Na dúvida entre falso positivo e indeterminado, procure mais contexto** (documentação da Action, código ao redor) antes de usar `indeterminado`.
4. **Uma mitigação não elimina o padrão, mas pode eliminar a vulnerabilidade.** Anote qual é a mitigação e decida pela classe que o critério pede (veja R3 abaixo).
5. **Julgue o achado como a ferramenta o descreve.** Se a mensagem diz "impressa no log" e o código grava em arquivo, o achado não procede, ainda que haja outro problema ali. Registre o outro problema na justificativa.

### Preenchimento
- `classificacao`: um dos três valores acima, exatamente como escritos.
- `justificativa`: uma frase. **Obrigatória nos falsos positivos e nos indeterminados.** Escreva o motivo concreto (ex.: "redireciona para arquivo, não para o log"), não "não é problema".

## 4. Pontos a avaliar em detalhe, por regra

### R1: permissões excessivas (30 linhas)
**Mensagens:** "sem `permissions` explícito" ou "permissão de escrita em `X` (job/workflow); confirme se é necessária".

Verifique:
- **Sem `permissions`:** o token usa o padrão do repositório, que pode ser de leitura e escrita. A ferramenta não vê essa configuração. Classifique como `verdadeiro` e cite a limitação.
- **Escrita em um escopo:** o job usa de fato essa permissão? Procure um passo que publique, comente, faça deploy ou crie release. Se nenhum passo usa, é `verdadeiro`.
- **Escopo do bloco:** `write` declarado no nível do workflow vale para todos os jobs. Se só um job precisa, é `verdadeiro` (o mínimo seria declarar só no job).
- **Escopos que a própria função exige:** `security-events` (CodeQL), `id-token` (OIDC), `packages` (publicar imagem), `pages` (deploy do Pages), `attestations` (atestar build).

### R2: segredos (30 linhas)
**Mensagens:** segredo em `env` (workflow ou job), interpolado direto no script, `secrets: inherit`, "impresso no log".

Verifique:
- **"Impressa no log":** o `echo` ou `printf` tem redirecionamento (`> arquivo`, `>> arquivo`)? Se sim, nada vai para o log e o achado não procede (esta é uma limitação conhecida da regra; veja a seção 7). Se a saída vai para o log, é `verdadeiro`; confira se há mascaramento (`::add-mask::`).
- **Segredo em `env` de escopo amplo:** o valor é de fato sensível? Região, esquema e nome de bucket são pouco sensíveis, mas o padrão existe. Conte quantos passos de terceiros o job tem.
- **Interpolação direta (`${{ secrets.X }}` no `run:`):** é boa prática passar por `env:`. O risco depende do conteúdo do segredo.
- **`secrets: inherit`:** é `verdadeiro` por definição; avalie só se o workflow chamado precisa mesmo de todos os segredos.

### R3: entrada externa, "pwn request" (18 linhas, todas de um só workflow)
**Mensagem:** checkout do código de um PR externo em workflow disparado por `pull_request_target`.

Verifique, nesta ordem:
1. O workflow é disparado por `pull_request_target`, `workflow_run` ou `issue_comment`?
2. O checkout traz o código do PR (`ref: ...pull_request.head.sha`, `head.ref` ou `refs/pull/...`)?
3. Depois do checkout, o código do PR é executado (`npm install`, `pip install`, `make`, testes) em um job com acesso a segredos ou a token de escrita?
4. **Há um gate antes?** `needs` de um job que verifica permissão, `environment` com aprovação manual, `if` por rótulo ou por autor. Confirme que o job flagrado depende do gate e que o gate falha de verdade quando o autor não tem permissão.
5. O gate usa o autor correto (`github.triggering_actor`, `github.actor`) e vale para cada job?

**Caso conhecido:** `fivetran/great_expectations/ci.yml`. Todos os 18 jobs têm `needs: check-actor-permissions`, e o job verifica permissão de escrita. Decida se isso torna o padrão inofensivo (`falso_positivo`) ou se ele continua sendo um risco (`verdadeiro`), e justifique. Como são 18 achados do mesmo workflow, **conte-o como um caso** na análise e não como 18 amostras independentes.

### R4: injeção de código (30 linhas)
**Mensagem:** `inputs.*` ou contexto do evento interpolado direto em `run:` ou `github-script`.

Verifique:
- **De onde vem o valor:** `workflow_dispatch` só é disparado por quem tem escrita no repositório. `workflow_call` e Actions dependem de quem chama. Título de issue, nome de branch e corpo de PR são controlados por qualquer pessoa.
- **O valor é injetável?** Booleanos, números e comparações (`inputs.x != ''`) produzem `true`/`false`/dígitos e não permitem injetar comandos. Em Actions compostas os `inputs` são sempre texto, então um booleano por convenção ainda é `verdadeiro` tecnicamente.
- **A forma segura existe?** `env:` no passo, com `"$VAR"` no script.

### R5: Action sem SHA (30 linhas)
**Mensagem:** referência por tag, branch ou imagem Docker sem digest.

Verifique só que o `uses:` não termina em um SHA de 40 caracteres. É objetivo. Anote se a Action é oficial (`actions/`, `github/`), caso em que o risco prático é menor, ou de terceiros. Referência por **branch** (`@main`, `@devel`, `@stable`) é mais grave que por tag.

### S1: requisição externa (30 linhas)
**Mensagem:** `curl`, `wget`, `fetch`, `http.request`, `requests`...

Verifique:
- **Destino:** loopback (`127.0.0.1`, `localhost`) para health check não é problema. Destino fixo e conhecido (API do GitHub) é esperado. Destino vindo de entrada é suspeito.
- **Código empacotado (`dist/`):** é a biblioteca HTTP das Actions oficiais; a chamada é a função da Action.
- **Download de binário:** o hash ou a assinatura é verificado depois? HTTPS forçado?
- **Download seguido de execução** (`curl ... | sh`) é Crítico e `verdadeiro`.

### S2: execução dinâmica (30 linhas, a mais difícil)
**Mensagem:** `eval`, `new Function`, `execSync(cmd)`, `bash -c "$VAR"`.

Verifique:
- **Origem do valor executado:** constante no código, derivada de entrada da Action, ou de variável de ambiente?
- **Código próprio ou de biblioteca:** `new Function` dentro de código empacotado (gerador de template, WASM) não é lógica da Action.
- **Execução de comando fornecido pelo chamador** (`on_retry_command`, `pre-launch`) é a função declarada da Action; o risco só existe se o chamador passar entrada não confiável.
- `eval echo \$"VAR_$1"` com argumentos fixos é um idioma de expansão indireta, sem entrada externa. `eval` sobre variável sem aspas vinda de entrada é `verdadeiro`.

### S3: variável sensível (30 linhas)
**Mensagem:** acesso a `GITHUB_TOKEN`, `ACTIONS_*`, `*_TOKEN`...

Verifique:
- Variáveis `ACTIONS_*` lidas pela biblioteca `@actions/core` são o uso esperado do runner.
- O nome pode enganar (`PASSWORD_DEPRECATION_NUDGE` não é credencial).
- **O decisivo:** para onde o valor vai? Para a API da própria Action (esperado), para um servidor externo, ou para o log (suspeito)? Siga o valor no código.

### S4: `GITHUB_ENV` / `GITHUB_PATH` (30 linhas)
**Mensagem:** escrita ou acesso a esses arquivos.

Verifique:
- O que é gravado: valor fixo, derivado do contexto do job, ou vindo de entrada externa?
- **Variáveis perigosas:** `LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`, `PATH` com diretório controlável. Essas elevam o achado a `verdadeiro` com risco alto.
- Referência a `process.env['GITHUB_ENV']` em código empacotado é o `exportVariable` do `@actions/core`.

### S5: permissão elevada (30 linhas)
**Mensagem:** `sudo`, `chmod 777`, `docker run --privileged`.

Verifique:
- `sudo` em runner hospedado é o modo normal de instalar pacotes ou liberar espaço. Comandos fixos e coerentes com a função são `falso_positivo`.
- `--privileged`, `chmod 777`, `chmod u+s` e montagem do `docker.sock` são elevações reais: `verdadeiro`, mesmo que a Action precise delas.

## 5. Como usar a pré-classificação

As colunas `pre_classificacao`, `confianca` e `pre_justificativa` são uma **sugestão** gerada por regras e leitura de casos. Ela serve para acelerar, não para decidir.

- **Para reduzir o viés de ancoragem:** esconda as colunas `pre_*` ao classificar. Decida primeiro, sem ver a sugestão, em pelo menos uma amostra de 30 linhas (R3, R2, R4 e S2, de preferência).
- Compare depois: a concordância entre a sua classificação e a sugestão é um número que pode ir para o texto.
- Priorize as linhas de `confianca` **baixa** e **media**. Nas de confiança alta, revise por amostragem, mas abra o código de uma parte delas.
- Onde discordar da sugestão, **a sua decisão prevalece** e vale a pena anotar o motivo: isso mostra onde a pré-classificação (e talvez a ferramenta) erra.

## 6. Cálculo dos resultados

Depois de classificar, para cada regra:

- **n revisado**: número de linhas classificadas.
- **Taxa de falsos positivos** = `falso_positivo ÷ (verdadeiro + falso_positivo)`. Os `indeterminado` ficam fora da conta, mas devem ser reportados à parte (ou calcule também um intervalo: o melhor e o pior caso, contando os indeterminados como verdadeiros ou como falsos).
- **Precisão** = `1 − taxa de falsos positivos`.
- **Intervalo de confiança** (opcional, recomendado): como cada regra tem no máximo 30 linhas, a incerteza é grande. Um intervalo de Wilson de 95% mostra isso.

Apresente numa tabela com colunas: regra, população (`n_unicos_na_regra`), n revisado, verdadeiros, falsos positivos, indeterminados, taxa de FP.

**Atenção na interpretação:**
- Os 30 achados são uma amostra da regra, não de cada repositório. A taxa vale para a amostra de achados.
- **Achados em Actions repetem entre repositórios**: dos 4.730 achados em Actions, só 2.401 são distintos. A planilha de validação já remove duplicatas, mas na tabela de resultados mostre as duas contagens (total e distinto).
- **R3** tem só 18 achados, todos de um workflow: apresente como estudo de caso, sem taxa.
- **S1, S3, S4 e S5** são regras de severidade baixa, em boa parte sobre código empacotado de bibliotecas oficiais. A taxa de falsos positivos delas será alta, e isso deve ser discutido como limitação: a calibração para Actions oficiais funciona nas fixtures, mas o código real tem bibliotecas empacotadas.

## 7. Problemas já identificados na ferramenta

Registre-os no capítulo de Discussão ou em Limitações. Foram achados durante a pré-classificação:

1. **R2 "impressa no log" com redirecionamento.** A regra identifica `echo` ou `printf` com uma variável de segredo, sem considerar `> arquivo`. Resultado: achados que dizem "impressa no log" quando o segredo vai para um arquivo. Quatro casos na amostra de validação.
2. **R3 não reconhece gates.** A regra marca o checkout do PR mesmo quando o job só roda depois de um job que verifica a permissão do autor (`needs`). Os 18 achados críticos da amostra são desse tipo.
3. **S1, S3, S4 em código empacotado.** O código de `dist/` inclui as bibliotecas `@actions/*`, que acessam variáveis do runner e fazem requisições por definição. Já estava nas limitações do README, e a validação quantifica o efeito.
4. **R1 sem `permissions` não enxerga a configuração do repositório.** A regra não sabe se o padrão do repositório é leitura ou escrita.
5. **Actions que não puderam ser analisadas** (5 na execução original, 3 após reexecutar): `rhysd/actionlint` (sem `action.yml` no commit), `actions-cool/issues-helper` (HTTP 403) e duas Actions locais do `habitat-lab`, que ficam em uma pasta criada em tempo de execução.

## 8. Cuidados para a validade da avaliação

- **Fixe o critério antes de começar** e não o mude no meio. Se aparecer um caso que o critério não cobre, registre a decisão num parágrafo à parte e aplique-a às linhas seguintes.
- **Consistência:** depois de alguns dias, reclassifique cerca de 10% das linhas (sem olhar a resposta anterior) e calcule a concordância consigo mesma.
- **Segundo avaliador** (idealmente o orientador ou um colega): peça a classificação de 30 a 50 linhas e calcule a concordância (percentual e kappa de Cohen). É a melhor defesa contra a crítica de subjetividade.
- **Registre o tempo gasto** por regra: serve para a discussão do custo da validação manual.
- **Ameaças a registrar no texto:** amostra de 60 repositórios, validação por uma só pessoa, a busca da API do GitHub não é um sorteio uniforme, os repositórios mudam (os resultados valem para os commits fixados no `manifest.csv`), e a revisão não prova ausência de vulnerabilidade, só a correção do que foi reportado.

## 9. Ordem sugerida e tempo estimado

| Ordem | Regras | Linhas | Tempo por linha | Total |
|---|---|---|---|---|
| 1 | R3, S2, R2, R4 | 108 | 3 a 8 min | cerca de 3 a 4 h |
| 2 | R1 | 30 | 2 a 4 min | cerca de 1 h |
| 3 | R5, S1, S3, S4, S5 | 150 | 1 a 3 min | cerca de 3 a 4 h |

Total estimado: **8 a 12 horas**. Comece pelas regras da ordem 1, porque são as que mais mudam o resultado e as que mais precisam de contexto.

## 10. Depois da validação

Com `classificacao` preenchida, é possível gerar automaticamente a tabela de resultados por regra, os intervalos de confiança e a concordância com a pré-classificação. O passo seguinte é o conjunto de referência (esperado vs. detectado), que mede o que a ferramenta deixa de encontrar.
