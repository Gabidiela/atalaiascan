# Validação em quarto conjunto (holdout 3) da v1.5

A v1.5 foi corrigida olhando as classificações do terceiro conjunto, que deixou de ser independente. Este conjunto foi montado **depois**, com repositórios novos, e **não foi usado para alterar nada** na ferramenta: é a estimativa independente da taxa de falsos positivos da v1.5.

## O conjunto

| Item | Valor |
|---|---|
| Repositórios | 30 (10 por faixa de estrelas), lista em [amostra-holdout4.txt](amostra-holdout4.txt) |
| Seleção | mesmos critérios de [avaliacao-amostra.md](avaliacao-amostra.md), semente `17`, máximo de 4 por linguagem em cada faixa |
| Exclusões | os 135 repositórios já usados (60 da primeira avaliação, 15 da calibração e 30 de cada um dos dois holdouts anteriores) |
| Execução | v1.5, `--depth 2`, mesmos commits (`results/holdout4/manifest.csv`) |
| Validação | `results/holdout4-v1.5/planilhas/validacao.csv`: 69 achados (até 12 por regra, semente `17`) |

Volume: 3.832 achados na v1.0 e 1.080 na v1.5 (-72%). Críticos: 7 na v1.0 e 2 na v1.5 (cinco eram R3 com barreira aparente, agora em severidade baixa).

| Regra | Achados distintos (população) | Na planilha |
|---|---|---|
| R1 | 108 | 12 |
| R2 | 80 | 12 |
| R3 | 6 | 6 |
| R4 | 106 | 12 |
| R5 | 754 | 12 |
| S1 | 5 | 5 |
| S2 | 8 | 8 |
| S3 | 1 | 1 |
| S4 | 1 | 1 |

## Como preencher

Mesmo critério de [avaliacao-manual.md](avaliacao-manual.md) (`verdadeiro`, `falso_positivo`, `indeterminado`, com justificativa nos falsos positivos e indeterminados). A planilha não tem pré-classificação. Dois cuidados que apareceram na rodada anterior:

- **Um passo pode ter mais de um achado na mesma linha** (por exemplo, duas interpolações no mesmo `run:`). Confira a mensagem e a evidência de cada linha da planilha: o que vale é o que a mensagem afirma.
- **R3 com barreira aparente:** use `indeterminado` quando a proteção depende de configuração fora do arquivo.

Não consulte `results/holdout4-v1.0` antes de classificar.

## Depois de preencher

```bash
python3 scripts/summarize-validation.py results/holdout4-v1.5/planilhas/validacao.csv
```
