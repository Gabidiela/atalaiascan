# Dados da avaliação

Planilhas e manifestos que sustentam os números do artigo. Cada `manifest.csv` registra o commit analisado de cada repositório.

| Pasta | Conjunto | Conteúdo |
|---|---|---|
| `D-desenvolvimento/` | 60 repositórios, v1.0 | validação manual (com a pré-classificação automática nas colunas `pre_*`) |
| `V1/`, `V2/`, `V3/` | 30 repositórios cada, v1.1, v1.4 e v1.5 | validação manual |
| `C-comparacao/` | 30 repositórios | validação dos achados exclusivos do AtalaiaScan 1.6.0 e do zizmor |
| `I-integracao/` | 30 repositórios, v1.6.1 | análise integrada vs. restrita; `validacao-antes-revisao.csv` guarda a classificação de explorabilidade anterior à revisão |
| `achados-novos-v1.6.1/` | 20 achados | verificações novas da R4 e da R5 |
| `referencia/` | avisos do GitHub Advisory Database | conjunto de referência e varredura, v1.6.1 |

Nos documentos de `docs/`, V1, V2, V3, C e I aparecem como holdout 1, 3, 4, 5 e 6.

**Sobre os repositórios citados.** Os achados se referem a commits específicos e podem já ter sido corrigidos. A classe `verdadeiro` indica que o padrão descrito pela regra existe, não que haja uma vulnerabilidade explorável. Se você mantém um dos projetos e quer esclarecer ou remover uma entrada, abra uma issue.

Os scripts em `scripts/` leem e gravam em `results/`, que não é versionado. Os critérios de classificação estão em [avaliacao-campos.md](../docs/avaliacao-campos.md).
