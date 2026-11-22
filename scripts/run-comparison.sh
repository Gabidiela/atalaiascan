#!/usr/bin/env bash
# Roda o atalaiascan e as ferramentas de comparação (zizmor, actionlint e
# OpenSSF Scorecard) sobre os mesmos repositórios coletados.
#
# Uso: scripts/run-comparison.sh <diretório-da-coleta> <diretório-de-saída>
#   Saída: <saída>/{atalaiascan,zizmor,actionlint,scorecard}/<owner__repo>.json
#
# Ferramentas esperadas em tools/ (veja docs/comparacao-ferramentas.md).
# Requer GITHUB_TOKEN (o atalaiascan e o zizmor consultam a API do GitHub).
set -uo pipefail

dir=${1:?uso: $0 <coleta> <saída>}
out=${2:?uso: $0 <coleta> <saída>}
ata=${ATALAIASCAN:-bin/atalaiascan}
ziz=${ZIZMOR:-tools/zizmor-venv/bin/zizmor}
act=${ACTIONLINT:-tools/bin/actionlint}
sco=${SCORECARD:-tools/bin/scorecard}
export GH_TOKEN=${GH_TOKEN:-${GITHUB_TOKEN:-}}
[ -n "${GITHUB_TOKEN:-}" ] || { echo "defina GITHUB_TOKEN" >&2; exit 2; }
for b in "$ata" "$ziz" "$act" "$sco"; do [ -x "$b" ] || { echo "falta $b" >&2; exit 2; }; done

mkdir -p "$out"/{atalaiascan,zizmor,actionlint,scorecard} "$out/tempos"
echo "repo,ferramenta,exit,segundos" > "$out/tempos.csv"

timed() { # timed <repo> <ferramenta> <comando...>
  local repo=$1 tool=$2; shift 2
  local s=$(date +%s)
  "$@"; local code=$?
  echo "$repo,$tool,$code,$(( $(date +%s) - s ))" >> "$out/tempos.csv"
}

for repo in "$dir"/repos/*/; do
  name=$(basename "$repo")
  wf="$repo/.github/workflows"
  [ -d "$wf" ] || continue
  timed "$name" atalaiascan "$ata" analyze --depth 2 -f json -o "$out/atalaiascan/$name.json" "$repo" 2> "$out/atalaiascan/$name.err"
  timed "$name" zizmor "$ziz" --format json --no-exit-codes --no-progress "$repo" > "$out/zizmor/$name.json" 2> "$out/zizmor/$name.err"
  timed "$name" actionlint "$act" -format '{{json .}}' $wf/*.y*ml > "$out/actionlint/$name.json" 2> "$out/actionlint/$name.err"
  timed "$name" scorecard "$sco" --local "$repo" --checks Token-Permissions,Pinned-Dependencies,Dangerous-Workflow --show-details --format json > "$out/scorecard/$name.json" 2> "$out/scorecard/$name.err"
  echo "$name ok" >&2
done
