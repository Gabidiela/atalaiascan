# Validação em terceiro conjunto (holdout 2) da v1.4

As versões v1.2 a v1.4 foram ajustadas olhando as classificações dos dois conjuntos anteriores (os 60 repositórios da primeira avaliação e os 30 do primeiro holdout). Este conjunto foi montado **depois** e **não foi usado para alterar nada** na ferramenta: é a estimativa independente da taxa de falsos positivos da v1.4.

## O conjunto

| Item | Valor |
|---|---|
| Repositórios | 30 (10 por faixa de estrelas), lista em [amostra-holdout3.txt](amostra-holdout3.txt) |
| Seleção | mesmos critérios de [avaliacao-amostra.md](avaliacao-amostra.md), semente `13`, máximo de 4 por linguagem em cada faixa |
| Exclusões | os 105 repositórios já usados (60 da primeira avaliação, 15 da calibração e 30 do primeiro holdout) |
| Execução | v1.4, `--depth 2`, mesmos commits (`results/holdout3/manifest.csv`) |
| Validação | `results/holdout3-v1.4/planilhas/validacao.csv`: 83 achados (até 12 por regra, semente `13`) |

Volume: 3.901 achados na v1.0 e 1.065 na v1.4 (-73%).

| Regra | Achados distintos (população) | Na planilha |
|---|---|---|
| R1 | 151 | 12 |
| R2 | 39 | 12 |
| R3 | 4 | 4 |
| R4 | 121 | 12 |
| R5 | 689 | 12 |
| S1 | 24 | 12 |
| S2 | 12 | 12 |
| S3 | 3 | 3 |
| S4 | 4 | 4 |

## Como preencher

Mesmo critério de [avaliacao-manual.md](avaliacao-manual.md) (`verdadeiro`, `falso_positivo`, `indeterminado`, com justificativa nos falsos positivos), com estas diferenças em relação às validações anteriores:

- **A planilha não tem pré-classificação**, para a decisão ser independente.
- **R3 tem severidade baixa quando há barreira aparente.** A mensagem diz qual é (job de verificação de permissão, ambiente, condição `if`). Julgue se a barreira de fato impede o código de um PR externo de rodar com segredos. Se o workflow depende de uma configuração que não está no arquivo (ex.: o ambiente exige aprovação), registre na justificativa e use `indeterminado`.
- **R1 aceita como justificada a escrita que o job usa** (comando, Action conhecida, ou token entregue a script do próprio repositório). Se o achado aparece, é porque a ferramenta não viu esse uso; avalie se a permissão é de fato necessária.
- **Não consulte os resultados da v1.0** (`results/holdout3-v1.0`) antes de classificar.

## Depois de preencher

```bash
python3 scripts/summarize-validation.py results/holdout3-v1.4/planilhas/validacao.csv
```

Isso gera a taxa de falsos positivos por regra, com intervalo de Wilson. Os números a comparar:
- v1.0 na primeira validação (dados de desenvolvimento);
- v1.1 no primeiro holdout (estimativa independente da v1.1);
- v1.4 neste conjunto (estimativa independente da v1.4).
