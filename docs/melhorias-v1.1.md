# v1.1: melhorias guiadas pela avaliação

A avaliação da v1.0 em 60 repositórios reais (ver [avaliacao-amostra.md](avaliacao-amostra.md) e [avaliacao-manual.md](avaliacao-manual.md)) mostrou duas coisas: as regras de estilo (S1, S3, S4, S5) tinham de 97% a 100% de falsos positivos, e alguns padrões que a ferramenta promete detectar escapavam (código ofuscado em base64). A v1.1 corrige o que a avaliação apontou. A v1.0 (tag `v1.0.0`) continua como linha de base.

## O que mudou

| Regra | Mudança | Motivo (achado da avaliação) |
|---|---|---|
| R1 | Não reporta `write` que o próprio job usa (CodeQL, `git push`, comentários em PR, publicação de imagem com `push` ligado etc.). `write` no nível do workflow só é aceito com um único job. | 73% de falsos positivos: permissões necessárias à função do job |
| R2 | `echo`/`printf` cuja saída vai para arquivo não é "impresso no log". | `echo "$SEGREDO" > arquivo` não imprime nada |
| R4 | Ignora inputs `boolean`, `number`, `choice` e `environment`, e expressões que só devolvem verdadeiro/falso. | O GitHub valida esses tipos antes de executar |
| S1 | Só reporta destinos literais desconhecidos; GitHub, registros de pacotes e loopback ficam de fora (gists continuam suspeitos). URLs em comentários não contam. | O cliente HTTP de bibliotecas empacotadas dominava os achados |
| S3 | Deixa de marcar a leitura de variável sensível. Marca quando ela é impressa no log ou enviada a destino desconhecido, também por variável local do mesmo escopo. Leitura da memória do runner passou a valer em JS e Python. | Ler `GITHUB_TOKEN` é o uso normal; o risco é o destino |
| S4 | Só variáveis que carregam código (`LD_PRELOAD`, `NODE_OPTIONS`...) ou valor vindo da entrada da Action. | `GITHUB_ENV`/`GITHUB_PATH` com valores fixos é comum |
| S5 | `sudo` comum deixa de ser reportado; fica `sudo` executando script, `chmod 777`/setuid e `--privileged`. | `sudo` é o modo normal de instalar pacotes em runner hospedado |
| Todas (SAST) | Strings em base64 que decodificam para código são analisadas, com o achado na posição da string. | Caso `reviewdog/action-setup`: payload ofuscado que a v1.0 não via |

O parser agora guarda o tipo dos inputs, o `needs` e o `environment` dos jobs. Os dois últimos ainda não são usados.

## Como foi medido

- **Mesmos 60 repositórios**, mesmos commits do `manifest.csv`, `--depth 2`.
- **Achados classificados à mão** (288, na planilha de validação) como referência: cada um foi procurado na saída da v1.1 por repositório, regra, arquivo e linha. Achados de Actions analisadas em outro commit (tags e branches se movem entre execuções) não entram na comparação (24 casos).
- **Conjunto de referência** (13 avisos do GitHub Advisory Database) e **varrimento** dos 64 avisos revisados de Actions, os dois sem alteração de método.

Scripts: `scripts/run-evaluation.sh` (com diretório de saída), `scripts/compare-versions.py`, `scripts/run-reference.py` e `scripts/reference-sweep.py`.

## Resultado

**Volume** (todos os achados, 60 repositórios):

| | v1.0 | v1.1 |
|---|---|---|
| Total | 6.466 | 2.000 (-69%) |
| Baixa | 4.345 | 219 |
| Média | 1.765 | 1.437 |
| Alta | 326 | 314 |
| Crítica | 30 | 30 |

Os 30 achados críticos são os mesmos nas duas versões.

**Sobre os achados classificados à mão:**

| Regra | Verdadeiros | Mantidos | Falsos positivos | Eliminados |
|---|---|---|---|---|
| R1 | 8 | 8 | 22 | 17 |
| R2 | 26 | 26 | 4 | 3 |
| R3 | 0 | 0 | 18 | 0 |
| R4 | 22 | 22 | 6 | 5 |
| R5 | 29 | 29 | 0 | 0 |
| S1 | 0 | 0 | 28 | 28 |
| S2 | 6 | 6 | 21 | 0 |
| S3 | 0 | 0 | 28 | 27 |
| S4 | 0 | 0 | 24 | 24 |
| S5 | 1 | 1 | 21 | 21 |
| **Total** | **92** | **92 (100%)** | **172** | **125 (73%)** |

**Detecção de vulnerabilidades conhecidas:**
- Conjunto de referência: 10 de 10 nos casos cobertos pelas regras (a v1.0 detectava 9; o caso `reviewdog/action-setup` passou a ser detectado pela decodificação de base64).
- Varrimento dos avisos: 15 detecções com regra relacionada à falha, igual à v1.0.

## Limites e cuidados

- **Os números acima são sobre os dados usados para ajustar a ferramenta.** As regras foram alteradas olhando as 288 classificações, então a taxa de falsos positivos eliminados é otimista. A estimativa honesta da v1.1 exige validar um conjunto novo (outra semente, outros repositórios).
- **Falsos positivos que sobram:** R3 (18, todos do mesmo workflow com gate de permissão), S2 (21, sem alteração), R1 (5, casos de julgamento), R2 (1) e R4 (1).
- **A ferramenta ficou menos sensível em alguns pontos, de propósito.** Uma exfiltração por `fetch(process.env.DESTINO)` (destino vindo de variável) e uma variável sensível que passa por mais de uma atribuição já não são reportadas.
- **Não feito:** reconhecer gates na R3 (`needs` com verificação de permissão, `environment` com aprovação), reconhecer wrappers de execução na S2 (`@actions/exec`, scripts montados como texto) e análise de fluxo de dados completa.
- **Variação entre execuções:** tags e branches mudam de commit. Entre a v1.0 e a v1.1 apareceram achados em Actions de outros commits (principalmente R5, 47), que não vêm da mudança de código.

# v1.2: ajustes após a validação em conjunto novo

A validação da v1.1 em 30 repositórios novos (92 achados classificados à mão, `results/holdout-v1.1`) mostrou taxas de falsos positivos de R1 33%, R2 17%, R4 8%, R5 0%, S1 100%, S2 83%, S3 100% e S4 86%. A v1.2 trata os padrões de falso positivo de S1 a S4 encontrados ali:

| Regra | Mudança |
|---|---|
| S1 | Mais hospedagens de fornecedores confiáveis (codecov, codspeed, docker.com, helm.sh, keybase e outras); `command -v curl` não é chamada; download em script que confere checksum ou assinatura não é reportado; `}` não faz parte da URL (`${VAR:-https://...}`) |
| S2 | Argumento que é parâmetro da função envolvente (invólucro de biblioteca) não é reportado; `eval echo \$"CC_$1"` (só parâmetros posicionais) não é reportado |
| S3 | `echo "::add-mask::..."` não imprime o segredo; nomes como `PASSWORD_DEPRECATION_NUDGE` ou `TOKEN_FILE` não são segredos; serializar `process.env` só conta com destino externo desconhecido no código |
| S4 | `LD_LIBRARY_PATH` e `PYTHONPATH` só contam com valor vindo da entrada da Action |

**Efeito sobre os achados classificados à mão:** conjunto novo, 27 de 48 falsos positivos eliminados e 44 de 44 verdadeiros positivos mantidos; primeiro conjunto, 11 de 47 eliminados e 92 de 92 mantidos.

**Cuidado:** a v1.2 foi calibrada olhando essas classificações. Os números acima não são uma estimativa independente; ela exige um terceiro conjunto de repositórios.

# v1.3: gates na R3 e origem do valor na S2

Alvo: os falsos positivos de R3 (19 achados nos dois conjuntos) e de S2 em JavaScript, que a v1.2 não tratava.

| Regra | Mudança |
|---|---|
| R3 | Checkout de PR externo não é reportado quando há barreira: job em `needs` que verifica a permissão de quem disparou (`check-user-permission`, `author_association` etc.), `environment`, condição `if` que restringe a PR do mesmo repositório, associação do autor ou rótulo, ou job sem escrita, com `persist-credentials: false` e sem segredos. A barreira é suposta eficaz: a ferramenta não vê as regras de proteção do ambiente nem confirma que o job de verificação falha o workflow. |
| S2 (JS) | `eval`, `Function`, `vm` e `child_process` só são reportados se o argumento tiver origem externa visível (entrada da Action, ambiente, argumentos, rede, base64, arquivo), no texto ou na declaração da variável local, no mesmo escopo. Geradores de código de bibliotecas e `execSync(cmd)` com `cmd` montado só com literais deixam de aparecer. |

**Efeito sobre os achados classificados à mão** (v1.2 para v1.3): conjunto novo, 4 de 21 falsos positivos restantes eliminados; primeiro conjunto, 25 de 36; verdadeiros positivos mantidos 44 de 44 e 92 de 92.

**Custo de detecção:** `exec(x)` com `x` de origem desconhecida deixa de ser reportado em JS. Entre os achados classificados não havia verdadeiro positivo de S2 em JS (os 8 eram em bash). R3 com barreira falsa (ex.: job de verificação que não bloqueia) deixa de ser vista.

**Ainda não tratado:** S3 (8 falsos positivos no conjunto novo: Action que envia a chave da API ao seu próprio serviço, `process.env` filtrado), R1 (julgamento de escopo por job) e S2 em bash (`bash -c "$ENTRADA"` cuja função declarada é executar o comando do usuário).

# v1.4: S3, R1 e R3 com barreira aparente

| Regra | Mudança |
|---|---|
| S3 | `process.env` percorrido ou filtrado (`.filter`, `.find`, `for...of`) não é serialização do ambiente. Nome de variável dentro de texto entre aspas (mensagem de erro) não conta como uso da variável. |
| R1 | Escrita num escopo de API (`contents`, `pull-requests`, `issues`, `actions`, `checks`, `statuses`, `deployments`, `packages`) é justificada quando o job entrega o `GITHUB_TOKEN` a código do próprio repositório (script em `run:` ou Action local `./`, por variável de ambiente ou `with: token`). Token entregue a Action de terceiros não justifica: continua reportado. Novos comandos reconhecidos: `semantic-release`, `release-please`, `gh actions-cache`, `docker buildx imagetools create`, `docker manifest push`, `oras push`, `skopeo copy`. `id-token`, `security-events`, `pages` e `attestations` não são justificados por entregar o token. |
| R3 | Com barreira aparente (job de verificação de permissão em `needs`, `environment`, `if` de PR do mesmo repositório, associação ou rótulo), o achado continua, mas com severidade **baixa** e a mensagem diz qual é a barreira e que é preciso confirmar que ela bloqueia. Só o job sem privilégios (sem escrita, `persist-credentials: false`, sem segredos) deixa de ser reportado. |

**Efeito sobre os achados classificados à mão** (v1.2 para v1.4): conjunto novo, 16 de 21 falsos positivos restantes eliminados (S3 8 de 8, R1 4 de 4, S2 3 de 4, R3 1 de 1); primeiro conjunto, 9 de 36 (S2 7 de 11, R1 2 de 5); os 18 de R3 seguem reportados em severidade baixa, por decisão de projeto. Verdadeiros positivos mantidos: 44 de 44 e 92 de 92.

**Cuidado:** na R1, a regra de entrega do token é um atalho: um job que entrega o token a um script do próprio repositório passa a ser tratado como justificado, sem que a ferramenta saiba o que o script faz com ele (pode usar menos escrita do que a concedida). A primeira versão dessa regra, sem restrição de escopo, fez perder 2 verdadeiros positivos (`id-token` e `packages`); a restrição acima os recuperou. Como nas versões anteriores, os números são sobre dados usados no ajuste.

# v1.5: correções após a validação da v1.4 (terceiro conjunto)

A validação da v1.4 em 30 repositórios novos (83 achados, `results/holdout3-v1.4`) deu taxas de falsos positivos de R1 0%, R2 25%, R4 8%, R5 0%, S1 67%, S2 50%, S3 3 de 3, S4 2 de 4 e R3 4 de 4 (todos com barreira aparente). A inspeção manual apontou causas específicas, corrigidas na v1.5:

| Regra | Mudança |
|---|---|
| S1, S2 | Action Docker com `image: docker://...` não tem os scripts da raiz do repositório analisados: a imagem já está pronta e `devtools.sh`, `shunit2` etc. não fazem parte dela. |
| S1 | `curl`/`wget` com a URL só em variável e sem envio de dados não é reportado (sem destino literal não há o que avaliar); com `-d`/`--data`/`-F`/`-T` continua. `dot.net` e `nixos.org` entram entre os destinos conhecidos. |
| S2 | O texto dentro de strings não conta como origem externa (`process.env` dentro do comando do `ruby/setup-ruby` era lido como origem). |
| S3 | Objeto ou lista que contém o segredo (`config = {token: process.env.X}`) não é alias do segredo. `usuario:senha@localhost` é reconhecido como destino local. |
| R2 | Valor que é o nome de outra variável de ambiente (`MAVEN_GPG_PASSPHRASE`) ou marcador de exemplo (`placeholder`) não é credencial; chaves terminadas em `-env-var` ou `_var` também não. |
| R4 | O idioma `cond && 'literal' \| 'literal'` não conta como injeção quando todos os resultados são literais. |

**Efeito sobre os achados classificados à mão** (v1.4 para v1.5): terceiro conjunto, 19 de 27 falsos positivos eliminados (R2 3 de 3, S1 7 de 8, S2 6 de 6, S3 3 de 3); primeiro holdout, 1 de 5; primeiro conjunto, 2 de 27; verdadeiros positivos mantidos 56 de 56, 44 de 44 e 92 de 92.

**Cuidados:**
- A v1.5 foi corrigida olhando as classificações do terceiro conjunto. Ele deixa de ser independente; a estimativa da v1.5 exige um quarto conjunto.
- Sem URL literal, um `curl "$URL"` deixa de aparecer na S1 (perda de detecção por escolha).
- A R3 segue com 4 de 4 reportados como falso positivo: são barreiras aparentes (severidade baixa), que a análise estática não consegue confirmar.
- O achado de R4 em `coverallsapp/github-action` (linha 375) permanece porque o mesmo passo contém outra interpolação, `inputs.files`, que é um padrão de injeção real. A classificação da linha avaliou só o idioma de `--measure`.

## v1.5.1 — correções pontuais após a validação do quarto conjunto

Correções determinísticas dos falsos positivos do conjunto holdout 4 (30 repositórios, validação manual da v1.5):

| Regra | Falso positivo | Correção |
|---|---|---|
| R2 | Valores sintéticos de CI (`test-whisperx-secret`, `vercel_blob_rw_ci_fake_build_only`) | Valor com segmento `test`, `fake`, `dummy`, `mock`, `example`, `sample` etc. não é credencial |
| R2 | `echo "$CHAVE" \| gpg --import` | Echo com pipe para um consumidor que não repete a entrada (gpg, docker, ssh-add, ...) não imprime no log |
| S2 | `eval \`ssh-agent\`` | Idioma de inicialização com comando conhecido e sem expansão variável (ssh-agent, dircolors, pyenv, direnv, brew, ...) |
| S2 | `execSync(inputs.on_retry_command)` em `nick-fields/retry` | Entrada da própria Action chamada `*command*`/`*cmd*` é o propósito declarado; o controle fica com o workflow chamador (R4) |
| S3 | `missing_secret` guarda só o nome do segredo ausente | Prefixos `missing_`, `unset_`, `required_`, `expected_`, `invalid_` não indicam segredo |
| S4 | `CC_TOKEN=$INPUT_CODECOV_TOKEN` em GITHUB_ENV | Valor vindo só de `INPUT_*` com nome de credencial não é vetor de quebra de linha |

Não corrigidos (limites assumidos): S1 em scripts de benchmark fora do caminho de execução da action (`benchsuite/`), S1 em `curl` autenticado a um endereço em variável (mlflow), R1 por escopos exigidos por actions de terceiros, R3 com barreiras externas.

Verificação contra os achados já classificados à mão (v1.5 → v1.5.1): verdadeiros positivos mantidos 45/45 (holdout 4), 56/56 (holdout 3), 44/44 (holdout 1) e 92/92 (conjunto de desenvolvimento); falsos positivos eliminados 9/23, 2/8, 1/4 e 1/25. Os testes unitários cobrem cada caso, com contraexemplos que continuam reportados.

## v1.6.0 — achados e pontos de atenção

As validações mostraram que parte das regras depende de informação que o arquivo do workflow não tem (barreiras configuradas no repositório, o que uma Action de terceiros faz por dentro, a intenção de um script). Para a saída refletir isso, cada resultado passou a ter uma categoria, separada da severidade:

| Categoria | Significado | Origem |
|---|---|---|
| Achado | Procede no código analisado | R4, R5, R2, S1 a S4 (exceto abaixo), R3 sem barreira aparente, R1 sem `permissions` e `write-all` |
| Ponto de atenção | Pede confirmação humana | R3 com barreira aparente, R1 com escrita em escopo específico não justificado, S1 de severidade Baixa |

Efeitos: seções separadas no terminal; campo `category` e `summary.by_category` no JSON (o `schema_version` continua 1.0, só há campos novos); pontos de atenção sempre `level: warning` no SARIF; o código de saída 1 considera só achados.

Justificativa pelos dados do holdout 4 (v1.5, 69 linhas revisadas): nos pontos de atenção, 0 verdadeiros em 13 (12 falsos positivos e 1 indeterminado); em R1, todos os verdadeiros eram "sem `permissions`" (7/7) e todos os falsos positivos eram escrita em escopo específico (5/5). Rebaixar a R1 inteira esconderia os casos certos, por isso a divisão é por tipo de mensagem. R3 sem barreira aparente continua achado.

Os conjuntos validados continuam comparáveis: o conjunto de resultados é o mesmo, só reclassificado.

## v1.6.1 — ajustes após a comparação com outras ferramentas

Origem: a validação comparativa do holdout 5 (`docs/comparacao-ferramentas.md`).

| Regra | Mudança | Motivo |
|---|---|---|
| R5 | Passa a avaliar `container:` e `services.*.image` (imagem sem digest `@sha256:`; imagens com expressão `${{ }}` não são avaliadas) | 3 verdadeiros que o zizmor achou e a R5 não inspecionava |
| R2 | Lista de nomes de variáveis (`GH_AW_SECRET_NAMES`) e valores `no-authentication`/`anonymous` não são credencial; `printf ... \| npx/wrangler ...` não imprime no log | Falsos positivos dos `.lock.yml` do gh-aw e do `wrangler secret put` |
| R4 | `github.ref_name` é entrada controlável por quem faz o push (mesma classe de `inputs.*`) | Contexto que o zizmor reporta e a R4 ignorava; não veio de rotulagem manual |
| comparação | Janela de pareamento na injeção sobe de 5 para 10 linhas | Mesmo achado apontado em linhas diferentes do mesmo bloco `run` |

Verificação nos conjuntos rotulados (v1.5.1 → v1.6.1): verdadeiros positivos mantidos 45/45, 56/56, 44/44 e 92/92. Volume: +2% (holdout 4), +3% (holdout 3), +2% (holdout 1) e +1% (desenvolvimento), quase todo de R5 (imagens) e R4 (`ref_name`). **Esses achados novos de R4 e R5 não foram validados à mão.**

No holdout 5, dos 11 falsos positivos rotulados do atalaiascan nos exclusivos, 7 deixam de ser reportados e nenhum dos 10 verdadeiros se perde. Como os ajustes saíram deste conjunto, ele deixa de servir como medida independente.

### Validação dos achados novos da v1.6.1

Amostra de 20 achados novos (10 de R4 com `github.ref_name`, 10 de R5 em imagens de contêiner), sorteados dos conjuntos holdout 1, holdout 3, holdout 4 e desenvolvimento (`results/validacao-v1.6.1/validacao.csv`).

| Regra | Verdadeiros | Falsos positivos | Observação |
|---|---|---|---|
| R4 (`ref_name`) | 10 | 0 | 5 em `push` de tags/branches com curinga; 5 em workflows com `workflow_dispatch` ou `workflow_call` |
| R5 (imagens) | 10 | 0 | `:latest`, tags móveis, imagens da própria organização do projeto |

Com 10 de 10, o intervalo de Wilson de 95% para a taxa de falsos positivos vai de 0% a 28% em cada regra; é indício, não estimativa precisa.

A avaliação sugeriu filtrar `github.ref_name` pelo gatilho do workflow (ignorar workflows só de `pull_request` ou `schedule`). Conferindo os 51 achados novos de R4: 30 estão em workflows com `workflow_dispatch`/`workflow_call`, 20 em `push` de tags ou curingas e 1 em `push` de branch fixo; nenhum é só de `pull_request`. O filtro não removeria nada relevante e não foi implementado.
