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
