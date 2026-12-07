# Conjunto de referência e varredura de avisos na v1.6.1

Executado em 26/11/2026 com `bin/atalaiascan-v1.6.1`. Resultados em `results/referencia-v1.6.1/` e `results/referencia-ampla-v1.6.1/`.

## Conjunto de referência (13 casos)

| Medida | v1.0 | v1.1 | v1.6.1 |
|---|---|---|---|
| Casos cobertos pelas regras (10) | 9 | 10 | 9 |
| Todos os casos (13) | 9 | 10 | 9 |

Único caso coberto não detectado na v1.6.1: **R09, `wktk/conflibot` (CVE-2026-55158, S2)**, comando montado com o nome do branch dentro de um invólucro (`this.system()`). Detectado na v1.1; não detectado na v1.2, na v1.3 nem na v1.6.1. A v1.2 deixou de reportar argumentos que são parâmetros da função envolvente, para reduzir falsos positivos da S2. As verificações entre versões usavam só os achados classificados à mão e não perceberam a perda.

Nos 8 casos de R4, no de S3 e nos demais, o resultado é o mesmo da v1.1.

## Varredura dos avisos revisados (64)

42 analisados; 22 excluídos (20 sem commit de correção nas referências, 2 sem código analisável).

| Achado em | v1.1 | v1.6.1 |
|---|---|---|
| linha alterada pela correção | 16/42 | 15/42 |
| trecho do diff | 17/42 | 16/42 |

A única diferença é o caso `wktk/conflibot`. A correspondência é automática, por posição: um achado na linha corrigida não garante que a regra descreva a falha do aviso.
