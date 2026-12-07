# Experimento: análise integrada vs. análise restrita aos workflows

**Data:** 26/11/2026 · **Versão:** v1.6.1 · Método registrado antes da execução.

## Hipótese

A análise integrada identifica vulnerabilidades reais que a análise restrita aos workflows não alcança.

## Método

- **Amostra:** holdout 6, 30 repositórios (10 por faixa de estrelas, no máximo 4 por linguagem em cada faixa, semente 29, `PUSHED_SINCE=2025-11-13`), sem os 195 já usados. Demais critérios em [avaliacao-amostra.md](avaliacao-amostra.md). A ferramenta não é alterada com base neste conjunto.
- **Condições**, sobre os mesmos commits e com o mesmo binário:
  - restrita: `--no-fetch` (não baixa o código das Actions externas);
  - integrada: `--depth 2`.
- **Comparação:** contagem, por regra, dos achados e pontos de atenção presentes só na análise integrada. Achados repetidos no mesmo código de Action contam uma vez nos totais únicos.
- **Validação manual:** até 15 achados por regra, entre os exclusivos da análise integrada (categoria *achado*, sem pontos de atenção), sorteados com a semente 29, sem pré-classificação. Classes: `verdadeiro`, `falso_positivo`, `indeterminado`, conforme [avaliacao-campos.md](avaliacao-campos.md).
- **Leitura:** a hipótese é sustentada se houver achados exclusivos validados como verdadeiros. O resultado é relatado separando fixação de dependências (R5) das demais regras, com a taxa de falsos positivos e o intervalo de Wilson de 95%.

## Ajustes ao método (depois da execução, antes da validação manual)

1. **Código local e externo.** Os exclusivos da análise integrada incluem Actions locais do próprio repositório, que `--no-fetch` também deixa de analisar. Como a pergunta de pesquisa trata de Actions **externas**, os dois grupos são relatados separadamente (coluna `origem_codigo`). A amostra sorteada não mudou. O único A1 aparece como `local` por estar em um workflow do repositório, mas não é código de Action.
2. **Explorabilidade.** A classe `verdadeiro` inclui práticas inseguras de baixo risco. Como a hipótese fala em vulnerabilidades reais, a planilha ganhou a coluna `exploravel` (`sim`, `nao`, `indeterminado`): `sim` quando há um caminho plausível para um terceiro explorar o problema.

## Resultados automáticos (antes da validação)

30 repositórios, 217 workflows; a análise integrada baixou 384 componentes (soma por repositório; 2 com erro). Todos os itens da análise restrita aparecem na integrada. Repetições do mesmo código entre repositórios não foram descontadas nesta tabela.

| Regra (categoria *achado*) | Restrita | Integrada | Exclusivos em código externo | Exclusivos em arquivos do repositório |
|---|---|---|---|---|
| A1 | 0 | 1 | 0 | 1 |
| R1 | 62 | 62 | 0 | 0 |
| R2 | 85 | 87 | 2 | 0 |
| R4 | 63 | 156 | 49 | 44 |
| R5 | 718 | 802 | 69 | 15 |
| S1 | 0 | 10 | 8 | 2 |
| S2 | 0 | 18 | 18 | 0 |
| S3 | 0 | 1 | 1 | 0 |
| S5 | 0 | 1 | 1 | 0 |
| **Total** | **928** | **1.138** | **148** (13 repositórios) | **62** |

O código externo acrescenta 148 achados (+15,9% sobre a análise restrita); sem a R5, são 79 sobre 210 (+37,6%). Há concentração: um repositório responde por 42 dos exclusivos de R5. Pontos de atenção: 10 exclusivos (S1), 7 em código externo.

**Validação:** `results/holdout6-comparacao/validacao.csv`, 60 itens (50 em código externo, 10 em arquivos do repositório).

## Resultado da validação (30/11/2026)

Classificação feita pela autora, com script de apoio. Nos 50 itens de código externo: 37 verdadeiros e 13 falsos positivos (8 em arquivos não executados por quem usa a Action; 5 com entrada tratada ou comando que é a função declarada). Nos 10 itens de arquivos do repositório: 10 verdadeiros.

Os ids 47, 48, 54 e 55 (S2, Codecov) foram marcados inicialmente como `exploravel = sim` e, após revisão, alterados pela autora para `nao`: definir a variável exige já executar código no mesmo job, sem ganho de privilégio identificado. A planilha anterior está em `results/holdout6-comparacao/validacao-antes-revisao.csv`. Nenhum item ficou como explorável.

**Leitura:** pelo critério registrado (exclusivos verdadeiros), a hipótese é sustentada; nenhuma exploração foi identificada nos repositórios consumidores.
