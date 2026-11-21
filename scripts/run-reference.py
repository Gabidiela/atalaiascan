#!/usr/bin/env python3
"""Executa o atalaiascan sobre o conjunto de referência (esperado vs. detectado).

Cada caso vem de um aviso do GitHub Advisory Database e tem um commit vulnerável
e um commit corrigido. Para cada lado, a ferramenta é executada e verifica-se se
as regras esperadas disparam no arquivo vulnerável.

Uso: scripts/run-reference.py [docs/conjunto-referencia.csv] [diretório-de-saída]
Requer GITHUB_TOKEN e bin/atalaiascan.

Modos:
  action    cria um workflow mínimo com `uses: repo@commit` e analisa a Action (--depth 0)
  workflow  baixa o arquivo do commit e o analisa sozinho (--no-fetch)
"""
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

BIN = os.environ.get("ATALAIASCAN", "bin/atalaiascan")


def run_tool(workdir, extra):
    """Executa a ferramenta; repete até 3 vezes se alguma Action falhar por erro de rede."""
    out = workdir / "out.json"
    data = {"findings": [], "components": []}
    for _ in range(3):
        out.unlink(missing_ok=True)
        subprocess.run([BIN, "analyze", *extra, "-f", "json", "-o", str(out), str(workdir)],
                       capture_output=True, text=True)
        if out.exists() and out.stat().st_size:
            data = json.loads(out.read_text())
            if not any(c.get("error") for c in data.get("components", [])):
                break
    return data


def analyze(case, sha, side, root):
    d = root / "work" / f"{case['id']}-{side}"
    wf = d / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    if case["modo"] == "action":
        (wf / "t.yml").write_text(
            "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - uses: {case['repo']}@{sha}\n")
        data = run_tool(d, ["--depth", "0"])
    else:
        url = f"https://raw.githubusercontent.com/{case['repo']}/{sha}/{case['arquivo']}"
        r = subprocess.run(["curl", "-fsSL", "--retry", "3", "--connect-timeout", "20", url],
                           capture_output=True)
        if r.returncode != 0:  # arquivo removido na correção
            return None
        (wf / Path(case["arquivo"]).name).write_bytes(r.stdout)
        data = run_tool(d, ["--no-fetch"])
    path = case["arquivo"]
    rel = [f for f in data.get("findings", []) if f["file"].endswith(path)]
    errors = [c for c in data.get("components", []) if c.get("error")]
    return {"findings": rel, "errors": errors}


def main():
    manifest = sys.argv[1] if len(sys.argv) > 1 else "docs/conjunto-referencia.csv"
    root = Path(sys.argv[2] if len(sys.argv) > 2 else "results/referencia")
    root.mkdir(parents=True, exist_ok=True)
    cases = list(csv.DictReader(open(manifest, newline="")))
    rows = []
    for c in cases:
        expected = [r for r in c["regras_esperadas"].split(";") if r]
        v = analyze(c, c["commit_vulneravel"], "vuln", root)
        f = analyze(c, c["commit_corrigido"], "fix", root)

        def count(res, rules):
            return None if res is None else sum(1 for x in res["findings"] if x["rule_id"] in rules)

        def allrules(res):
            if res is None:
                return "arquivo removido"
            from collections import Counter
            return " ".join(f"{k}:{n}" for k, n in sorted(Counter(x["rule_id"] for x in res["findings"]).items())) or "nenhum"

        ev, ef = count(v, expected), count(f, expected)
        if v is None:
            outcome = "erro: arquivo vulnerável indisponível"
        elif v["errors"]:
            outcome = "erro: Action não pôde ser baixada"
        elif not expected:
            outcome = "fora do escopo (nenhum achado)" if not v["findings"] else "fora do escopo (achados sem relação)"
        elif ev and ev > 0:
            outcome = "detectado"
        else:
            outcome = "NÃO detectado"
        rows.append({
            "id": c["id"], "repo": c["repo"], "advisory": c["advisory"], "cobertura": c["cobertura"],
            "regras_esperadas": c["regras_esperadas"] or "-", "resultado": outcome,
            "esperados_vulneravel": ev if ev is not None else "", "esperados_corrigido": ef if ef is not None else "arquivo removido",
            "todas_regras_vulneravel": allrules(v), "todas_regras_corrigido": allrules(f),
            "erros_componente": "; ".join(e["error"][:80] for e in (v or {}).get("errors", [])),
        })
        print(f"{c['id']} {c['repo']:<38} {outcome:<34} esperado vuln={ev} corr={ef} | vuln: {allrules(v)} | corr: {allrules(f)}", file=sys.stderr)

    with open(root / "resultado.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    cov = [r for r in rows if r["cobertura"] == "coberto"]
    det = [r for r in cov if r["resultado"] == "detectado"]
    print(f"\nCasos cobertos pelas regras: {len(det)}/{len(cov)} detectados", file=sys.stderr)
    print(f"Todos os casos: {sum(r['resultado'] == 'detectado' for r in rows)}/{len(rows)} detectados", file=sys.stderr)


if __name__ == "__main__":
    main()
