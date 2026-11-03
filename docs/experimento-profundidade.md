# Experimento de profundidade da análise de Actions

**Data:** 02/11/2026 · **Versão da ferramenta:** commit da semana 5 · **Objetivo:** escolher, com dados, o valor padrão de `--depth` (princípio 3 do [plano de execução](plano-de-execucao.md)).

## Pergunta

Quantos níveis de dependências das Actions (Actions usadas por Actions composite, Docker e por workflows reutilizáveis) vale a pena analisar? Cada nível a mais custa requisições à API do GitHub e tempo; a questão é quanto ele acrescenta em Actions e achados.

## Método

- **Amostra:** 15 repositórios populares, ativos e de ecossistemas diferentes ([lista](../scripts/samples/depth-sample.txt)), totalizando **365 workflows**. Os workflows foram coletados com [`collect-workflows.sh`](../scripts/collect-workflows.sh), com o commit de cada repositório fixado no `manifest.csv`. Esta amostra serve só para calibrar a profundidade; não é a amostra da avaliação final.
- **Execução:** [`depth-experiment.sh`](../scripts/depth-experiment.sh) roda `atalaiascan analyze --depth d -f json` em cada repositório, para `d` de 0 a 3. `d = 0` analisa só as Actions referenciadas diretamente pelos workflows; `d = 1` também as dependências delas, e assim por diante.
- **Custo (requisições e tempo):** medido com o cache vazio no início de cada profundidade e compartilhado entre os repositórios, como numa execução real sem cache prévio. Os downloads são sequenciais; o tempo é dominado pela transferência dos repositórios das Actions.
- **Achados e componentes:** recalculados depois de uma correção no detector S4 (ver "Ameaças à validade"), sobre um cache persistente. A correção não altera a busca das Actions, então as colunas de custo da medição original continuam válidas.
- **Contagens:** componentes são únicos na amostra (`owner/repo/path@sha`); achados são somados por repositório (uma Action usada em dois repositórios conta duas vezes, como apareceria para cada usuário da ferramenta).

## Resultados

| depth | Actions | novas | achados | novos | achados em Actions | Alta + Crítica | requisições (cache vazio) | tempo (s) |
|---|---|---|---|---|---|---|---|---|
| 0 | 280 | 280 | 3307 | 3307 | 2111 | 132 | 310 | 629 |
| 1 | 357 | **77 (+27,5%)** | 4156 | **849 (+25,7%)** | 2960 | 135 | 372 (+20,0%) | 757 (+20,3%) |
| 2 | 362 | 5 (+1,4%) | 4226 | 70 (+1,7%) | 3030 | 135 | 376 (+1,1%) | 752 |
| 3 | 362 | 0 | 4226 | 0 | 3030 | 135 | 376 | 792 |

Nenhuma Action ficou sem análise por erro (a medição original teve um timeout de rede, refeito na reanálise).

## Análise

- **O nível 1 concentra o ganho.** Ele revela 77 Actions que só aparecem como dependência de outras (mais de um quarto do total) e 849 achados, por cerca de 20% a mais de requisições e tempo. Entre os achados novos de severidade Alta ou Crítica está um download seguido de execução (`curl https://sh.rustup.rs | sh` em `dtolnay/rust-toolchain`), alcançado apenas de forma transitiva.
- **O nível 2 é marginal.** As 5 Actions novas são de fontes conhecidas (`actions/cache/restore`, `actions/cache/save`, `actions/setup-node`, `google-github-actions/auth`, `hashicorp/vault-action`), e os 70 achados novos são de severidade Baixa ou Média; nenhum Alto ou Crítico.
- **O nível 3 não acrescenta nada.** Na amostra, a árvore de dependências das Actions satura no nível 2: não há Actions com dependências em três níveis.
- **O custo cresce com o que é novo**, não com a profundidade: como o cache é por commit e há deduplicação, os níveis 2 e 3 custam praticamente o mesmo que o 1 (a diferença de tempo entre eles está dentro da variação da rede).

## Decisão

**O valor padrão de `--depth` é 1.** Ele captura a maior parte das dependências transitivas e dos achados com um custo moderado. Como os níveis seguintes custam pouco (o cache e a deduplicação absorvem a repetição), `--depth 2` é uma opção razoável para análises completas, como a avaliação em repositórios reais; acima disso não houve ganho na amostra.

## Ameaças à validade

- **Amostra pequena e enviesada para projetos grandes**, que tendem a usar Actions mais conhecidas e fixadas por SHA. Projetos menores podem ter árvores de dependência diferentes.
- **Correção durante o experimento:** a primeira rodada revelou um falso positivo do detector S4 em código empacotado (o wrapper `__commonJS({...})` de bundles era tratado como escrita em `GITHUB_ENV`), que gerava 5 achados Altos falsos no nível 1. O detector foi corrigido e os achados recalculados; os números acima já refletem a correção.
- **Tempo depende da rede** e da implementação sequencial dos downloads; serve para comparar os níveis entre si, não como medida absoluta.
- **Achados não validados manualmente** neste experimento: a classificação em verdadeiros e falsos positivos é feita na avaliação final.
