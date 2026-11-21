# Validação em conjunto novo (holdout) da v1.1

As regras da v1.1 foram ajustadas olhando as 288 classificações da primeira validação. Para saber se a melhora vale em repositórios que não influenciaram o ajuste, este conjunto foi montado **depois** e **sem** ser usado para alterar nada na ferramenta.

## O conjunto

| Item | Valor |
|---|---|
| Repositórios | 30 (10 por faixa de estrelas), lista em [amostra-holdout.txt](amostra-holdout.txt) |
| Seleção | mesmos critérios de [avaliacao-amostra.md](avaliacao-amostra.md), semente `7`, máximo de 4 por linguagem em cada faixa |
| Exclusões | os 60 repositórios da primeira avaliação e os 15 da calibração de profundidade |
| Execução | v1.1 e v1.0, `--depth 2`, mesmos commits (`results/holdout/manifest.csv`) |
| Validação | `results/holdout-v1.1/planilhas/validacao.csv`: 92 achados da v1.1 (até 12 por regra, semente `7`) |

## Como preencher

Mesmo critério de [avaliacao-manual.md](avaliacao-manual.md) (`verdadeiro`, `falso_positivo`, `indeterminado`, com justificativa nos falsos positivos). Diferenças:

- **A planilha não tem pré-classificação**, para a decisão ser independente.
- **Algumas mensagens são novas na v1.1.** A S3 agora diz "impressa no log" ou "enviada a um servidor que não é confiável", e a S4 e a S5 aparecem bem menos. Julgue o achado pelo que a mensagem afirma: se o código não imprime ou não envia, é falso positivo.
- **Não consulte os resultados da v1.0** (`results/holdout-v1.0`) antes de classificar.

## Depois de preencher

```bash
python3 scripts/summarize-validation.py results/holdout-v1.1/planilhas/validacao.csv
```

Isso gera a taxa de falsos positivos por regra, com intervalo de Wilson. Para comparar com a primeira validação (dados de desenvolvimento), os números a observar são a taxa por regra da v1.0 (planilha original) e a taxa por regra da v1.1 neste conjunto.
