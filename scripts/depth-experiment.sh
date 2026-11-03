#!/usr/bin/env bash
# Experimento de profundidade: roda o atalaiascan com --depth 0..N sobre os
# repositórios coletados e mede, por profundidade, componentes e achados
# novos, requisições à API e tempo. Cada profundidade começa com o cache
# vazio, para que requisições e tempo reflitam uma execução sem cache.
#
# Uso: scripts/depth-experiment.sh <diretório-da-coleta> [profundidade-máxima=3]
# Requer: atalaiascan compilado em ./bin, jq e GITHUB_TOKEN.
#
# Variáveis opcionais:
#   CACHE_DIR  usa este cache (persistente) em vez de um vazio por profundidade;
#              serve para reanalisar sem medir requisições e tempo de novo.
#   OUT        diretório dos resultados (padrão: <coleta>/depth).
set -euo pipefail

data=${1:?uso: $0 <diretório-da-coleta> [profundidade-máxima]}
maxdepth=${2:-3}
bin=${ATALAIASCAN:-./bin/atalaiascan}
: "${GITHUB_TOKEN:?defina GITHUB_TOKEN (ex.: export GITHUB_TOKEN=\$(gh auth token))}"
out=${OUT:-$data/depth}

# O cache guarda código não confiável baixado das Actions: fora do módulo Go,
# senão `go test ./...` e `go vet ./...` passariam a incluí-lo.
if [ -n "${CACHE_DIR:-}" ]; then
  root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
  mkdir -p "$CACHE_DIR"
  case "$(cd "$CACHE_DIR" && pwd -P)/" in
    "$(cd "$root" && pwd -P)"/*) echo "CACHE_DIR deve ficar fora do repositório ($root)" >&2; exit 2 ;;
  esac
fi
mkdir -p "$out"

for d in $(seq 0 "$maxdepth"); do
  cache=${CACHE_DIR:-$(mktemp -d)}
  start=$(date +%s.%N)
  for repo in "$data"/repos/*/; do
    name=$(basename "$repo")
    # Código de saída 1 (há achados) é o esperado.
    "$bin" analyze --depth "$d" --cache-dir "$cache" -f json -o "$out/d$d-$name.json" "$repo" 2>>"$out/d$d.log" || [ $? -eq 1 ]
  done
  end=$(date +%s.%N)
  echo "$d $(echo "$end - $start" | bc)" >> "$out/times.txt.tmp"
  [ -n "${CACHE_DIR:-}" ] || rm -rf "$cache"
  echo "profundidade $d concluída" >&2
done
mv "$out/times.txt.tmp" "$out/times.txt"

# Tabela: por profundidade, totais e o que é novo em relação à anterior.
# Componentes únicos por owner/repo/path@sha na amostra toda; achados por
# regra+arquivo+linha.
{
  echo "depth,components,new_components,components_with_error,findings,new_findings,findings_in_actions,findings_high_plus,api_requests,seconds"
  prev_c=0; prev_f=0
  for d in $(seq 0 "$maxdepth"); do
    files=("$out"/d$d-*.json)
    c=$(jq -s '[.[].components[] | select(.sha != "") | .ref + "@" + .sha] | unique | length' "${files[@]}")
    ce=$(jq -s '[.[].components[] | select(.error)] | length' "${files[@]}")
    f=$(jq -s '[.[].findings[]] | length' "${files[@]}")
    fa=$(jq -s '[.[].findings[] | select(.entry)] | length' "${files[@]}")
    fh=$(jq -s '[.[].findings[] | select(.severity == "high" or .severity == "critical")] | length' "${files[@]}")
    req=$(jq -s '[.[].summary.api_requests] | add' "${files[@]}")
    secs=$(awk -v d="$d" '$1 == d { printf "%.1f", $2 }' "$out/times.txt")
    echo "$d,$c,$((c - prev_c)),$ce,$f,$((f - prev_f)),$fa,$fh,$req,$secs"
    prev_c=$c; prev_f=$f
  done
} | tee "$out/depth-table.csv"
