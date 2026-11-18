#!/usr/bin/env bash
# Monta a amostra da avaliação (semanas 7 e 8) de forma reproduzível: busca
# candidatos pela API do GitHub, agrupa por faixa de estrelas e linguagem e
# sorteia com semente fixa. Os critérios estão em docs/avaliacao-amostra.md.
#
# Uso: scripts/build-sample.sh <saída.txt>
#
# Variáveis (opcionais):
#   SEED=42               semente do sorteio (mesma semente + mesmos candidatos = mesma amostra)
#   PER_BAND=20           repositórios por faixa de estrelas
#   MAX_PER_LANG=7        máximo de repositórios da mesma linguagem por faixa
#   PUSHED_SINCE=2025-11-13   último push mínimo (12 meses antes da coleta)
#   EXCLUDE=scripts/samples/depth-sample.txt   lista de repositórios a excluir
#   GITHUB_TOKEN          recomendado: sem token a API permite 60 requisições/hora
#
# Requer: curl, jq e shasum. Compatível com bash 3.2 (macOS).
set -euo pipefail

out=${1:?uso: $0 <saída.txt>}
seed=${SEED:-42}
per_band=${PER_BAND:-20}
max_lang=${MAX_PER_LANG:-7}
since=${PUSHED_SINCE:-2025-11-13}
exclude=${EXCLUDE:-scripts/samples/depth-sample.txt}

# Cada faixa é dividida em sub-faixas estreitas. A busca devolve os resultados
# em ordem decrescente de estrelas; sem a divisão, os candidatos ficariam todos
# perto do limite superior da faixa (viés observado na primeira execução).
# Formato: "faixa|sub-faixa sub-faixa ..."
bands=(
  "500..2000|500..600 601..720 721..870 871..1050 1051..1300 1301..1600 1601..2000"
  "2001..10000|2001..2500 2501..3200 3201..4000 4001..5000 5001..6500 6501..8000 8001..10000"
  ">10000|10001..12000 12001..15000 15001..20000 20001..30000 30001..50000 50001..100000 >100000"
)
# Só entram repositórios cuja linguagem principal está nesta lista.
langs='["Go","JavaScript","TypeScript","Python","Java","Rust","C++","PHP","C#","Ruby"]'

auth=()
[ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
[ ${#auth[@]} -eq 0 ] && echo "aviso: sem GITHUB_TOKEN; o limite é de 60 requisições/hora" >&2

api() { # api <caminho> [curl-args...]
  local path=$1; shift
  curl -sS --fail-with-body "${auth[@]}" -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/$path" "$@"
}

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cand="$tmp/candidates.tsv" # faixa, repo, linguagem, estrelas, hash do sorteio
: > "$cand"

# 1. Candidatos: até 100 por sub-faixa. A busca é limitada a 10
#    requisições/minuto, por isso a pausa entre as chamadas.
for entry in "${bands[@]}"; do
  band=${entry%%|*}
  for sub in ${entry#*|}; do
    q="stars:$sub pushed:>=$since fork:false archived:false template:false"
    api search/repositories -G --data-urlencode "q=$q" --data-urlencode per_page=100 |
      jq -r --arg b "$band" --argjson l "$langs" \
        '.items[] | select(.language as $x | $l | index($x)) | [$b, .full_name, .language, .stargazers_count] | @tsv' |
      while IFS=$'\t' read -r b repo l s; do
        h=$(printf '%s:%s' "$seed" "$repo" | shasum -a 256 | cut -c1-16)
        printf '%s\t%s\t%s\t%s\t%s\n' "$b" "$repo" "$l" "$s" "$h"
      done >> "$cand"
    echo "candidatos: $band ($sub)" >&2
    sleep 7
  done
done

# Exclui os repositórios da calibração (e o próprio projeto).
excl="$tmp/excl.txt"
{ grep -vE '^\s*(#|$)' "$exclude" 2>/dev/null || true; echo "Gabidiela/atalaiascan"; } |
  tr 'A-Z' 'a-z' > "$excl"

# 2. Sorteio por faixa, na ordem do hash, com verificação do critério de
#    workflows (>= 2 arquivos .yml/.yaml em .github/workflows) e limite por linguagem.
{
  echo "# Amostra da avaliação final (semanas 7 e 8). Critérios: docs/avaliacao-amostra.md"
  echo "# Gerada em $(date -u +%Y-%m-%d) com SEED=$seed, PER_BAND=$per_band, PUSHED_SINCE=$since"
  echo "# Formato: owner/repo  # faixa de estrelas, linguagem, estrelas"
} > "$out"

for entry in "${bands[@]}"; do
  band=${entry%%|*}
  picked=0
  langcount="$tmp/langcount.txt"; : > "$langcount"
  while IFS=$'\t' read -r b repo lang stars _h; do
    [ "$picked" -ge "$per_band" ] && break
    if grep -qix "$repo" "$excl"; then continue; fi
    if [ "$(grep -cxF "$lang" "$langcount")" -ge "$max_lang" ]; then continue; fi
    n=$(api "repos/$repo/contents/.github/workflows" 2>/dev/null |
        jq '[.[] | select(.type=="file" and (.name|test("\\.ya?ml$")))] | length' 2>/dev/null || echo 0)
    if [ "${n:-0}" -lt 2 ]; then echo "descartado (workflows=$n): $repo" >&2; continue; fi
    echo "$lang" >> "$langcount"
    picked=$((picked + 1))
    printf '%s  # %s, %s, %s estrelas, %s workflows\n' "$repo" "$band" "$lang" "$stars" "$n" >> "$out"
    echo "escolhido: $repo ($band, $lang)" >&2
  done < <(awk -F'\t' -v b="$band" '$1 == b' "$cand" | sort -u -t$'\t' -k2,2 | sort -t$'\t' -k5,5)
  [ "$picked" -lt "$per_band" ] && echo "aviso: faixa $band com apenas $picked repositórios" >&2
done

echo "amostra gravada em $out ($(grep -cvE '^\s*(#|$)' "$out") repositórios)" >&2
