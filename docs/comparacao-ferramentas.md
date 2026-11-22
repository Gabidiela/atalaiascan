# Comparação com outras ferramentas

Objetivo: entender se o atalaiascan agrega algo ou faz "mais do mesmo". A pergunta tem duas partes: (1) onde as regras de workflow (R1 a R5) coincidem ou divergem das ferramentas existentes; (2) se a análise do código das Actions (S1 a S4) cobre algo que elas não cobrem.

## Ferramentas e versões

| Ferramenta | Versão | Como roda | O que cobre |
|---|---|---|---|
| atalaiascan | v1.6.0 | `--depth 2`, JSON | R1–R5 e análise do código das Actions (S1–S4) |
| zizmor | 1.30.1 | modo padrão (persona regular), com token para as consultas online | Análise estática de workflows |
| actionlint | v1.7.12 | formato JSON | Sintaxe, tipos de expressão e alguns riscos de injeção |
| OpenSSF Scorecard | v5.7.0 | `--local`, só os checks Token-Permissions, Pinned-Dependencies e Dangerous-Workflow | Práticas do repositório |

Instaladas em `tools/` (ignorada pelo git): zizmor num venv, actionlint e scorecard por `go install`. Execução: `scripts/run-comparison.sh`.

## Conjunto

Holdout 5: 30 repositórios novos (semente 23, `docs/amostra-holdout5.txt`), sem nenhum dos 165 já usados. A v1.6.0 não foi ajustada com ele.

## Método

1. `scripts/run-comparison.sh results/holdout5 results/comparacao-holdout5` roda as quatro ferramentas sobre os mesmos arquivos.
2. `scripts/compare-tools.py` normaliza cada achado em (repositório, arquivo, linha, regra nativa) e mapeia a regra nativa para uma categoria comum:

| Categoria | atalaiascan | zizmor | Scorecard |
|---|---|---|---|
| permissões | R1 | excessive-permissions | Token-Permissions |
| segredos | R2 | hardcoded-container-credentials, secrets-inherit, secrets-outside-env | — |
| gatilho privilegiado | R3 | dangerous-triggers | Dangerous-Workflow |
| injeção | R4 | template-injection | — |
| pinagem | R5 | unpinned-uses, unpinned-images | Pinned-Dependencies |
| env-file | S4 | github-env | — |

3. Dois achados coincidem quando são da mesma categoria, no mesmo arquivo e na mesma linha. Exceções: em permissões vale o mesmo arquivo (as ferramentas apontam linhas diferentes do bloco), e em injeção e env-file vale uma janela de 5 linhas (o zizmor aponta o passo e o atalaiascan a linha da expressão).
4. Os achados exclusivos de cada lado vão para `scripts/build-comparison-sheet.py`, que sorteia uma amostra (46 linhas) para validação manual.

## Limites do método

- O mapeamento entre regras é uma aproximação. As ferramentas não definem "problema" do mesmo jeito. O `dangerous-triggers` do zizmor, por exemplo, aponta qualquer uso de `pull_request_target` e `workflow_run`, e a R3 só aponta quando há checkout do código do PR.
- A coincidência por linha é conservadora. Parte dos "exclusivos" pode ser diferença de granularidade.
- O Scorecard roda em modo local, então não avalia as proteções que dependem do repositório no GitHub.
- Um único conjunto de 30 repositórios e um único avaliador.

## Candidato a melhoria (não aplicado)

Entre os achados de injeção do zizmor que a R4 não reporta, a maior parte usa contextos que não vêm de atacante (`matrix.*`, `env.*`, `github.repository`, `github.sha`). Há exceções que parecem reais, como `github.ref_name`. Não foi alterado para não contaminar este conjunto.

## Resultados (holdout 5, 30 repositórios)

### Sobreposição automática

| Categoria | Coincidem | Só zizmor | Só atalaiascan |
|---|---|---|---|
| Permissões (por arquivo) | 51 | 0 | 51 |
| Pinagem | 493 | 4 | 1 |
| Injeção (janela de 5 linhas) | 84 | 171 | 2 |
| Segredos | 1 | 0 | 119 |
| Gatilho privilegiado | 0 | 11 | 0 |
| env-file | 0 | 3 | 0 |

Sem equivalente no atalaiascan (zizmor): persistência de credencial 303, cadeia de suprimentos 56, cache 29, outras 266. Só no atalaiascan: 192 achados no código de Actions.

### Validação manual dos exclusivos (46 linhas)

| Quem reportou | Categoria | Verdadeiros | Falsos positivos |
|---|---|---|---|
| atalaiascan | Permissões | 4 | 4 |
| atalaiascan | Segredos | 3 | 7 |
| atalaiascan | Injeção | 2 | 0 |
| atalaiascan | Pinagem | 1 | 0 |
| zizmor | Gatilho privilegiado | 0 | 6 |
| zizmor | Injeção | 1 | 11 |
| zizmor | env-file | 0 | 3 |
| zizmor | Pinagem | 4 | 0 |
| **atalaiascan** | **Total** | **10** | **11** |
| **zizmor** | **Total** | **5** | **20** |

Ajustes de leitura:

- O único verdadeiro de injeção do zizmor (id 21) é o mesmo `${{ inputs.buildArgs }}` que o atalaiascan reportou na linha 114 (id 46); o zizmor aponta a linha 121, 7 linhas adiante, fora da janela de 5. Não é falha de detecção do atalaiascan, e sim de pareamento.
- Dos 4 verdadeiros de pinagem do zizmor, 1 (id 39) já era reportado pelo atalaiascan em outra linha do mesmo arquivo (deduplicação). Os 3 restantes são `jobs.<job>.container.image` sem digest, campo que a R5 não inspeciona: **lacuna real**.
- Gatilho privilegiado (6/6 falsos positivos): os repositórios usam `pull_request_target` ou `workflow_run` sem checkout nem execução de código do PR. A R3, que exige o checkout, evita esse ruído.
- Falsos positivos do atalaiascan: em segredos, concentrados nos `.lock.yml` gerados pelo gh-aw (`GH_AW_SECRET_NAMES` lista nomes para redação; `github-token: no-authentication`) e um `printf | npx wrangler secret put`; em permissões, escopos que o job de fato usa (tauri-action, git-auto-commit-action, `COPILOT_GITHUB_TOKEN: ${{ github.token }}`).

### Leitura

- Em pinagem e permissões o atalaiascan faz o mesmo que o zizmor; não é diferencial.
- Em injeção, nesta amostra o zizmor não achou nenhum caso real que o atalaiascan tenha perdido, e o que ele acha a mais é quase todo ruído (11 de 12).
- Os exclusivos do atalaiascan têm precisão de 10/21 (48%) contra 5/25 (20%) do zizmor, mas a comparação é entre amostras de exclusivos, não das populações, e as definições de "problema" diferem (o zizmor tem modos de maior ou menor rigor; foi usado o padrão).
- Não foram validados: persistência de credencial, cadeia de suprimentos, cache e os demais exclusivos do zizmor (cerca de 650 achados), nem os 192 achados no código de Actions. Isso limita o que se pode afirmar sobre recall.
- Lacunas reais do atalaiascan: `container.image` sem digest (R5) e as categorias sem equivalente acima.
