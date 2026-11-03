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
#   <saída>/manifest.csv  (repo, commit, branch, estrelas, forks, workflows, coletado_em)
#
# Pode ser executado de novo após uma falha: repositórios já presentes no
# manifesto são pulados.
set -euo pipefail

list=${1:?uso: $0 <lista.txt> <diretório-de-saída>}
out=${2:?uso: $0 <lista.txt> <diretório-de-saída>}
mkdir -p "$out/repos"
manifest="$out/manifest.csv"
[ -f "$manifest" ] || echo "repo,commit,branch,stars,forks,workflows,collected_at" > "$manifest"

grep -vE '^\s*(#|$)' "$list" | while read -r repo; do
  if grep -q "^$repo," "$manifest"; then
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

  echo "$repo,$sha,$branch,$stars,$forks,$n,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$manifest"
  echo "$repo: $n workflow(s) em ${sha:0:7}" >&2
done
