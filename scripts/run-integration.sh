#!/usr/bin/env bash
# Experimento de integração (docs/experimento-integracao.md): monta o holdout 6,
# coleta os workflows, roda a análise restrita (--no-fetch) e a integrada
# (--depth 2) e gera a comparação. Requer GITHUB_TOKEN, gh e jq.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=bin/atalaiascan-v1.6.1
sample=docs/amostra-holdout6.txt
[ -f "$sample" ] || SEED=29 PER_BAND=10 MAX_PER_LANG=4 PUSHED_SINCE=2025-11-13 \
  EXCLUDE=results/excluir-holdout6.txt scripts/build-sample.sh "$sample"
scripts/collect-workflows.sh "$sample" results/holdout6
ATALAIASCAN=$bin scripts/run-evaluation.sh results/holdout6 2 results/holdout6-integrada
out=results/holdout6-restrita
mkdir -p "$out/json"
for repo in results/holdout6/repos/*/; do
  name=$(basename "$repo")
  code=0
  "$bin" analyze --no-fetch -f json -o "$out/json/$name.json" "$repo" 2> "$out/json/$name.err" || code=$?
  echo "$name,$code"
done > "$out/run.csv"
python3 scripts/compare-integration.py results/holdout6-restrita results/holdout6-integrada results/holdout6-comparacao --seed 29 --per-rule 15
