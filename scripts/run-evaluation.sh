#!/usr/bin/env bash
# Executa o atalaiascan em cada repositório coletado e grava um JSON por repositório.
#
# Uso: scripts/run-evaluation.sh <diretório-da-coleta> [profundidade]
#   <diretório-da-coleta>: saída do collect-workflows.sh (contém repos/ e manifest.csv)
#   profundidade: padrão 2 (ver docs/experimento-profundidade.md)
#
# Requer GITHUB_TOKEN (sem ele o limite de 60 requisições/hora não basta) e
# bin/atalaiascan compilado. Saída: <diretório-da-coleta>/json/<owner>__<repo>.json
# e <diretório-da-coleta>/run.csv (repo, código de saída, segundos).
set -uo pipefail

dir=${1:?uso: $0 <diretório-da-coleta> [profundidade]}
depth=${2:-2}
bin=${ATALAIASCAN:-bin/atalaiascan}
[ -n "${GITHUB_TOKEN:-}" ] || { echo "defina GITHUB_TOKEN" >&2; exit 2; }
[ -x "$bin" ] || { echo "compile antes: go build -o bin/atalaiascan ./cmd/atalaiascan" >&2; exit 2; }

mkdir -p "$dir/json"
echo "repo,exit,seconds" > "$dir/run.csv"
for repo in "$dir"/repos/*/; do
  name=$(basename "$repo")
  start=$(date +%s)
  "$bin" analyze --depth "$depth" -f json -o "$dir/json/$name.json" "$repo" 2> "$dir/json/$name.err"
  code=$?
  echo "$name,$code,$(( $(date +%s) - start ))" | tee -a "$dir/run.csv" >&2
done
