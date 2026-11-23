# Resultados consolidados das validações

Gerado por `scripts/consolidate-validations.py`. Taxas de falso positivo (FP) entre os achados classificados como verdadeiro ou falso positivo; `I` = indeterminados; entre parênteses, intervalo de Wilson de 95%.

## 1. Taxa de falsos positivos por conjunto e regra (versão avaliada em cada um)

| Regra | Desenvolvimento (60 repos) — v1.0 | Holdout 1 (30 repos) — v1.1 | Holdout 3 (45 repos) — v1.4 | Holdout 4 (30 repos) — v1.5 |
|---|---|---|---|---|
| R1 | 22/30 = 73% (56–86%) | 4/12 = 33% (14–61%) | 0/12 = 0% (0–24%) | 5/12 = 42% (19–68%) |
| R2 | 4/30 = 13% (5–30%) | 2/12 = 17% (5–45%) | 3/12 = 25% (9–53%) | 3/12 = 25% (9–53%) |
| R3 | 18/18 = 100% (82–100%) | 1/1 = 100% (21–100%) | 4/4 = 100% (51–100%) | 5/5 = 100% (57–100%); I=1 |
| R4 | 7/30 = 23% (12–41%) | 1/12 = 8% (1–35%) | 1/12 = 8% (1–35%) | 0/12 = 0% (0–24%) |
| R5 | 0/30 = 0% (0–11%) | 0/12 = 0% (0–24%) | 0/12 = 0% (0–24%) | 0/12 = 0% (0–24%) |
| S1 | 30/30 = 100% (89–100%) | 12/12 = 100% (76–100%) | 8/12 = 67% (39–86%) | 4/5 = 80% (38–96%) |
| S2 | 24/30 = 80% (63–90%) | 10/12 = 83% (55–95%) | 6/12 = 50% (25–75%) | 4/8 = 50% (22–78%) |
| S3 | 30/30 = 100% (89–100%) | 12/12 = 100% (76–100%) | 3/3 = 100% (44–100%) | 1/1 = 100% (21–100%) |
| S4 | 30/30 = 100% (89–100%) | 6/7 = 86% (49–97%) | 2/4 = 50% (15–85%) | 1/1 = 100% (21–100%) |
| S5 | 29/30 = 97% (83–99%) | — | — | — |

Os conjuntos são amostras estratificadas por regra (até 30 por regra), então a taxa vale por regra, não globalmente. O desenvolvimento e o holdout 1 serviram para ajustar a ferramenta; o holdout 3 também serviu depois de validado. Só o holdout 4 foi uma medida independente da v1.5.

## 2. Estado atual (v1.6.1) dos achados rotulados

Cada achado rotulado é procurado na execução da v1.6.1 sobre o mesmo conjunto: continua como *achado*, virou *ponto de atenção* ou foi *eliminado*. Achados no código de Actions cujo commit mudou entre execuções podem aparecer como eliminados sem terem sido corrigidos.

| Conjunto | Estado em v1.6.1 | Verdadeiros | Falsos positivos | Indeterminados |
|---|---|---|---|---|
| Desenvolvimento (60 repos) (v1.0) | achado | 90 | 3 | 0 |
| Desenvolvimento (60 repos) (v1.0) | ponto de atenção | 2 | 21 | 0 |
| Desenvolvimento (60 repos) (v1.0) | eliminado | 0 | 148 | 0 |
| Desenvolvimento (60 repos) (v1.0) | não comparável | 2 | 22 | 0 |
| Holdout 1 (30 repos) (v1.1) | achado | 40 | 2 | 0 |
| Holdout 1 (30 repos) (v1.1) | ponto de atenção | 4 | 0 | 0 |
| Holdout 1 (30 repos) (v1.1) | eliminado | 0 | 46 | 0 |
| Holdout 1 (30 repos) (v1.1) | não comparável | 0 | 0 | 0 |
| Holdout 3 (45 repos) (v1.4) | achado | 48 | 5 | 0 |
| Holdout 3 (45 repos) (v1.4) | ponto de atenção | 8 | 1 | 0 |
| Holdout 3 (45 repos) (v1.4) | eliminado | 0 | 21 | 0 |
| Holdout 3 (45 repos) (v1.4) | não comparável | 0 | 0 | 0 |
| Holdout 4 (30 repos) (v1.5) | achado | 45 | 2 | 0 |
| Holdout 4 (30 repos) (v1.5) | ponto de atenção | 0 | 12 | 1 |
| Holdout 4 (30 repos) (v1.5) | eliminado | 0 | 9 | 0 |
| Holdout 4 (30 repos) (v1.5) | não comparável | 0 | 0 | 0 |

**Total nos quatro conjuntos:**

| Estado em v1.6.1 | Verdadeiros | Falsos positivos | Indeterminados | Precisão |
|---|---|---|---|---|
| Achado | 223 | 12 | 0 | 95% |
| Ponto de atenção | 14 | 34 | 1 | 29% |
| Eliminado | 0 | 224 | 0 | — |
| Não comparável (Action em outro commit) | 2 | 22 | 0 | — |

Verdadeiros eliminados indicam perda de detecção e devem ser 0; `não comparável` são achados no código de uma Action cuja versão mudou entre as execuções (a mesma regra de `scripts/compare-versions.py`). A precisão dos achados atuais está **inflada**, porque as correções foram feitas olhando exatamente esses casos.

### Por regra (estado em v1.6.1, soma dos quatro conjuntos)

| Regra | Achado V/FP | Ponto de atenção V/FP | Eliminados V/FP | Não comparáveis V/FP |
|---|---|---|---|---|
| R1 | 21/0 | 14/8 | 0/23 | 0/0 |
| R2 | 54/2 | 0/0 | 0/10 | 0/0 |
| R3 | 0/6 | 0/21 (+1 I) | 0/1 | 0/0 |
| R4 | 56/3 | 0/0 | 0/5 | 1/1 |
| R5 | 65/0 | 0/0 | 0/0 | 1/0 |
| S1 | 5/0 | 0/5 | 0/47 | 0/2 |
| S2 | 18/1 | 0/0 | 0/40 | 0/3 |
| S3 | 0/0 | 0/0 | 0/44 | 0/2 |
| S4 | 3/0 | 0/0 | 0/33 | 0/6 |
| S5 | 1/0 | 0/0 | 0/21 | 0/8 |

## 3. Comparação com o zizmor (holdout 5)

Validação manual dos achados exclusivos de cada ferramenta (46 linhas).

| Quem reportou | Categoria | Verdadeiros | Falsos positivos | Indeterminados |
|---|---|---|---|---|
| atalaiascan | injecao | 2 | 0 | 0 |
| atalaiascan | permissoes | 4 | 4 | 0 |
| atalaiascan | pinagem | 1 | 0 | 0 |
| atalaiascan | segredos | 3 | 7 | 0 |
| zizmor | env-file | 0 | 3 | 0 |
| zizmor | gatilho-privilegiado | 0 | 6 | 0 |
| zizmor | injecao | 1 | 11 | 0 |
| zizmor | pinagem | 4 | 0 | 0 |
| **atalaiascan** | **total** | **10** | **11** | |
| **zizmor** | **total** | **5** | **20** | |

## 4. Achados novos da v1.6.1 (R4 `ref_name`, R5 imagens)

- R4: 10 verdadeiros e 0 falsos positivos; taxa de FP 0/10 = 0% (0–28%)
- R5: 10 verdadeiros e 0 falsos positivos; taxa de FP 0/10 = 0% (0–28%)

## 5. Leitura

- **R4 e R5** são as regras de detecção mais confiáveis: 0 falsos positivos entre os achados atuais no holdout 4 (R4) e em todos os conjuntos (R5).
- **R1** tem duas naturezas. Os achados "sem `permissions`" e `write-all` são fatos do arquivo. A escrita em escopo específico depende do que as Actions fazem por dentro e virou ponto de atenção; nele houve verdadeiros nos conjuntos mais antigos (14) e nenhum no holdout 4 (0 de 5), então a taxa varia muito com a amostra.
- **R3** nunca teve um verdadeiro entre os casos rotulados; é o limite mais claro da análise estática (barreiras fora do YAML).
- **S1 a S4** foram reduzidas a pouquíssimos achados; as amostras são pequenas demais para afirmar precisão.
- A precisão dos *achados* atuais (95% somando os quatro conjuntos) está inflada por terem orientado as correções. A medida limpa é a do holdout 4 para a v1.5, já registrada na seção 1, e a do holdout 5 para a comparação.
- Não foi medido o recall: o que a ferramenta deixa de achar só foi explorado, de forma parcial, pela comparação com o zizmor.

