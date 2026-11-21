#!/usr/bin/env bash
# Executa o atalaiascan em cada repositório coletado e grava um JSON por repositório.
#
# Uso: scripts/run-evaluation.sh <diretório-da-coleta> [profundidade]
#   <diretório-da-coleta>: saída do collect-workflows.sh (contém repos/ e manifest.csv)
#   profundidade: padrão 2 (ver docs/experimento-profundidade.md)
#
# Requer GITHUB_TOKEN (sem ele o limite de 60 requisições/hora não basta) e
# bin/atalaiascan compilado (ou o caminho em ATALAIASCAN). Saída: <saída>/json/<owner>__<repo>.json
# e <saída>/run.csv (repo, código de saída, segundos). A saída é a própria coleta,
# a menos que se passe outro diretório (útil para comparar versões da ferramenta).
set -uo pipefail

dir=${1:?uso: $0 <diretório-da-coleta> [profundidade] [diretório-de-saída]}
depth=${2:-2}
out=${3:-$dir}
bin=${ATALAIASCAN:-bin/atalaiascan}
[ -n "${GITHUB_TOKEN:-}" ] || { echo "defina GITHUB_TOKEN" >&2; exit 2; }
[ -x "$bin" ] || { echo "compile antes: go build -o bin/atalaiascan ./cmd/atalaiascan" >&2; exit 2; }

mkdir -p "$out/json"
echo "repo,exit,seconds" > "$out/run.csv"
for repo in "$dir"/repos/*/; do
  name=$(basename "$repo")
  start=$(date +%s)
  "$bin" analyze --depth "$depth" -f json -o "$out/json/$name.json" "$repo" 2> "$out/json/$name.err"
  code=$?
  echo "$name,$code,$(( $(date +%s) - start ))" | tee -a "$out/run.csv" >&2
done
