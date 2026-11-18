#!/usr/bin/env bash
# Baixa os workflows do GitHub Actions de uma lista de repositórios, fixando o
# commit analisado, e registra um manifesto para tornar a coleta reproduzível.
#
# Uso: scripts/collect-workflows.sh <lista.txt> <diretório-de-saída>
#   lista.txt: um owner/repo por linha (linhas com # são ignoradas)
#
# Requer: gh (autenticado), jq e curl.
# Saída:
#   <saída>/repos/<owner>__<repo>/.github/workflows/*.yml
#   <saída>/repos/<owner>__<repo>/<caminho>/...  Actions locais (uses: ./x, $/x)
#   <saída>/manifest.csv  (repo, commit, branch, estrelas, forks, workflows, coletado_em)
#
# As Actions locais referenciadas pelos workflows (e por outras Actions locais)
# são baixadas no mesmo commit, usando a árvore do repositório (1 requisição) e
# o endereço raw dos arquivos (fora do limite da API). Para `uses: ./` (Action
# na raiz), só os arquivos da raiz e de dist/ são baixados.
#
# Pode ser executado de novo após uma falha: repositórios já presentes no
# manifesto não têm os workflows coletados de novo, e arquivos já baixados
# são mantidos.
set -euo pipefail

list=${1:?uso: $0 <lista.txt> <diretório-de-saída>}
out=${2:?uso: $0 <lista.txt> <diretório-de-saída>}
mkdir -p "$out/repos"
manifest="$out/manifest.csv"
[ -f "$manifest" ] || echo "repo,commit,branch,stars,forks,workflows,collected_at" > "$manifest"

max_size=$((2 * 1024 * 1024)) # arquivos maiores não são baixados

# local_refs lista os diretórios das Actions locais referenciadas nos YAML de
# $1, relativos à raiz do repositório (workflows locais ficam de fora).
local_refs() {
  grep -rhoE "uses:[[:space:]]*[\"']?(\./|\\$/)[^\"'[:space:]#]*" "$1" --include='*.yml' --include='*.yaml' 2>/dev/null |
    sed -E "s/^uses:[[:space:]]*[\"']?//; s#^(\./|\\$/)##; s#/+\$##" |
    { grep -vE '\.ya?ml$' || true; } | sed -E 's#^$#.#' | sort -u
}

# fetch_local_actions baixa as Actions locais do repositório $1 no commit $2 para $3.
fetch_local_actions() {
  local repo=$1 sha=$2 root=$3 tree="$3/.tree.tsv" dir
  local seen=$'\n' nseen=0 # diretórios já processados, um por linha (compatível com bash 3.2)
  for _ in 1 2 3; do # Actions locais podem usar outras Actions locais
    local pending=()
    while read -r dir; do
      [ -n "$dir" ] && case "$seen" in *$'\n'"$dir"$'\n'*) ;; *) pending+=("$dir") ;; esac
    done < <(local_refs "$root")
    [ ${#pending[@]} -eq 0 ] && break
    [ -f "$tree" ] || gh api "repos/$repo/git/trees/$sha?recursive=1" \
      --jq '.tree[] | select(.type == "blob") | [.path, (.size | tostring)] | @tsv' > "$tree"
    for dir in "${pending[@]}"; do
      seen+="$dir"$'\n'; nseen=$((nseen + 1))
      if [ "$dir" = "." ]; then
        pattern='^([^/]+|dist/.+)$'
      else
        pattern="^$(printf '%s' "$dir" | sed 's/[.[\*^$()+?{|]/\\&/g')/"
      fi
      # Padrão via ENVIRON: com -v, o awk interpretaria os escapes (\. viraria .).
      re="$pattern" max="$max_size" awk -F'\t' '$1 ~ ENVIRON["re"] && $1 !~ /(^|\/)node_modules\// && $2 <= ENVIRON["max"] + 0 { print $1 }' "$tree" |
        while read -r path; do
          [ -f "$root/$path" ] && continue
          mkdir -p "$root/$(dirname "$path")"
          curl -sSfL --retry 3 --retry-all-errors --connect-timeout 20 -o "$root/$path" \
            "https://raw.githubusercontent.com/$repo/$sha/$path" || echo "$repo: falha ao baixar $path" >&2
        done
    done
  done
  if [ "$nseen" -gt 0 ]; then
    echo "$repo: $nseen Action(s) local(is)" >&2
  fi
}

grep -vE '^\s*(#|$)' "$list" | sed -E 's/[[:space:]]*#.*//' | while read -r repo; do
  root="$out/repos/${repo/\//__}"
  if line=$(grep "^$repo," "$manifest"); then
    fetch_local_actions "$repo" "$(cut -d, -f2 <<< "$line")" "$root"
    continue
  fi
  info=$(gh api "repos/$repo" --jq '[.default_branch, .stargazers_count, .forks_count] | @tsv')
  IFS=$'\t' read -r branch stars forks <<< "$info"
  sha=$(gh api "repos/$repo/commits/$branch" --jq .sha)
  dest="$out/repos/${repo/\//__}/.github/workflows"
  mkdir -p "$dest"

  # Lista os arquivos da pasta no commit fixado e baixa pelo raw (fora do limite da API).
  n=0
  while IFS=$'\t' read -r name url; do
    case "$name" in *.yml|*.yaml) ;; *) continue ;; esac
    curl -sSfL --retry 3 --retry-all-errors --connect-timeout 20 -o "$dest/$name" "$url"
    n=$((n + 1))
  done < <(gh api "repos/$repo/contents/.github/workflows?ref=$sha" \
             --jq '.[] | select(.type == "file") | [.name, .download_url] | @tsv' 2>/dev/null || true)

  echo "$repo: $n workflow(s) em ${sha:0:7}" >&2
  fetch_local_actions "$repo" "$sha" "$root"
  echo "$repo,$sha,$branch,$stars,$forks,$n,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$manifest"
done
