# Amostra e critérios da avaliação em repositórios reais

**Status:** critérios aprovados (semana 7). Ao fechar os critérios, a data da coleta e a semente do sorteio ficam registradas na lista gerada.

## Objetivo da avaliação

Responder, com dados, ao terceiro objetivo específico do TCC: *avaliar a capacidade da ferramenta em identificar vulnerabilidades em repositórios públicos reais do GitHub*. Isso se desdobra em três perguntas:

1. **P1.** O que a ferramenta encontra em repositórios reais (quantidade, regras e severidades)?
2. **P2.** Quanto do que ela reporta é correto (taxa de falsos positivos por regra)?
3. **P3.** O que ela deixa de encontrar (esperado vs. detectado, em um conjunto de referência)?

## Critérios de inclusão

Um repositório entra na população de candidatos se:

| # | Critério | Justificativa |
|---|---|---|
| C1 | Público, com os workflows acessíveis | Reprodutibilidade |
| C2 | Usa GitHub Actions: pelo menos **2** arquivos em `.github/workflows` | Evita repositórios com um único workflow trivial |
| C3 | Pelo menos um `uses:` de Action externa (verificado após a coleta) | Sem isso o módulo 3 não tem o que analisar |
| C4 | Popularidade: **500 estrelas ou mais** | Critério de popularidade da memória do projeto; afasta projetos pessoais e de teste |
| C5 | Ativo: último push em até 12 meses antes da coleta | Os workflows refletem práticas atuais |
| C6 | Não é fork, não é arquivado e não é template | Evita duplicatas e projetos abandonados |
| C7 | Fora da amostra de calibração do experimento de profundidade | Evita usar os mesmos dados para calibrar e avaliar |

Excluídos também: o próprio `atalaiascan` e repositórios que só contêm exemplos de Actions (ex.: `starter-workflows`).

## Estratégia de amostragem

**Amostragem estratificada com sorteio de semente fixa.**

- **Estratos por popularidade** (3 faixas de estrelas, 20 repositórios cada): `500 a 2.000`, `2.001 a 10.000` e `acima de 10.000`.
- **Diversidade de linguagem**: no máximo 7 repositórios da mesma linguagem por faixa, entre Go, JavaScript, TypeScript, Python, Java, Rust, C++, PHP, C# e Ruby.
- **Sub-faixas**: a busca da API devolve os repositórios em ordem decrescente de estrelas, então sorteios dentro de uma faixa larga se concentram perto do limite superior (viés observado na primeira execução, em que a faixa de 500 a 2.000 só trouxe projetos com 1.900 a 2.000 estrelas). Por isso cada faixa é dividida em 7 sub-faixas estreitas, com até 100 candidatos cada, que entram juntas no sorteio.
- **Sorteio reprodutível**: dentro de cada faixa os candidatos são ordenados por `sha256(semente:owner/repo)`, e entram os primeiros que cumprem os critérios. Mesma semente e mesmos candidatos geram a mesma amostra.
- **Tamanho: 60 repositórios** (acima dos 20 a 30 do plano original, para dar confiança às regras raras como a R3; o custo da coleta automática é baixo). Se o tempo apertar, cai para 30 (10 por faixa) sem refazer o sorteio, porque a ordem é fixa.

**Por que estratificar e não pegar os mais populares?** O experimento de profundidade já apontou como ameaça à validade o viés para projetos grandes, que tendem a fixar Actions por SHA e a ter configuração mais cuidadosa. As faixas menores trazem projetos com práticas mais variadas.

## Procedimento

1. `scripts/build-sample.sh docs/amostra-avaliacao.txt` gera a lista (com data e semente no cabeçalho).
2. `scripts/collect-workflows.sh docs/amostra-avaliacao.txt results/avaliacao` baixa os workflows e fixa o commit de cada repositório (`manifest.csv`).
3. Verifica o critério C3 e substitui os repositórios que não o cumprem: `grep -rlE 'uses:\s*[^./ ]' results/avaliacao/repos/<repo>/.github/workflows`.
4. Executa `atalaiascan analyze --depth 2 -f json` em cada repositório (`--depth 2` conforme o [experimento de profundidade](experimento-profundidade.md)), com `GITHUB_TOKEN`.
5. Consolida os JSON em planilha (uma linha por achado: repositório, regra, severidade, arquivo, linha, origem).

## Validação manual (P2)

- **Unidade:** o achado. Cada achado sorteado é classificado como **verdadeiro positivo** (o problema existe e é explorável ou contraria a boa prática descrita pela regra), **falso positivo** (o problema não existe no contexto) ou **indeterminado**.
- **Amostragem por regra**, para que as regras raras não sejam engolidas pelas frequentes (R5 e R1 tendem a dominar): até **30 achados por regra**, sorteados com a mesma semente; se a regra tiver menos, todos são revisados.
- **Resultado:** taxa de falsos positivos por regra, com a contagem absoluta (n revisado) ao lado, para o leitor julgar a confiança.
- Registrar o critério de decisão de cada classe de falso positivo, para a escrita (ex.: "R1 em workflow que só lê").

## Conjunto de referência (P3)

Um conjunto pequeno e **independente da ferramenta**, com vulnerabilidades conhecidas, para medir o que ela deixa de detectar:

- **Fixtures do projeto** (`testdata/`): servem de verificação básica, mas não contam como validação, porque foram escritas junto com as regras.
- **Casos públicos documentados** (a levantar): incidentes e avisos de segurança de Actions e workflows (ex.: o comprometimento do `tj-actions/changed-files`, avisos de segurança do GitHub Advisory Database sobre injeção em workflows). A ferramenta é executada sobre o commit vulnerável e verifica-se se o problema é detectado.
- Meta: **10 a 15 casos**, cada um com link da fonte, commit afetado e regra esperada. Resultado: tabela esperado vs. detectado.

## Métricas e resultados a reportar

- Por regra e por severidade: nº de achados, nº de repositórios afetados.
- Por regra: taxa de falsos positivos estimada (com n revisado).
- Esperado vs. detectado no conjunto de referência (recall nos casos conhecidos).
- Custo: tempo e requisições por repositório.
- Opcional: comparação com `zizmor` ou `actionlint` na mesma amostra.

## Ameaças à validade (a registrar no texto)

- Amostra de 60 repositórios: os resultados descrevem a amostra e não generalizam para todo o GitHub.
- A busca da API do GitHub não é um sorteio uniforme da população; mesmo com sub-faixas, os candidatos de cada sub-faixa são os de mais estrelas (até 100), e os escolhidos se concentram no limite superior de cada sub-faixa; o sorteio vale sobre os candidatos retornados.
- Validação manual feita por uma só pessoa; a classificação de "verdadeiro positivo" tem componente subjetivo.
- Os repositórios mudam: os resultados valem para os commits fixados no `manifest.csv`.
- Limitações da ferramenta já documentadas no README (PowerShell, `node_modules`, Actions locais criadas em tempo de execução).
