#!/usr/bin/env python3
"""Consolida os JSON da avaliação em planilhas CSV e sorteia os achados da validação manual.

Uso: scripts/consolidate-results.py <diretório-da-coleta> [--seed 42] [--per-rule 30]

Lê <diretório>/json/*.json e <diretório>/manifest.csv; grava em <diretório>/planilhas/:
  achados.csv          um achado por linha (todos)
  por-repositorio.csv  totais por repositório (com estrelas, commit e workflows)
  por-regra.csv        totais por regra e severidade
  validacao.csv        amostra para validação manual (até --per-rule achados por regra)
"""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--seed", default="42")
    ap.add_argument("--per-rule", type=int, default=30)
    args = ap.parse_args()

    root = Path(args.dir)
    out = root / "planilhas"
    out.mkdir(exist_ok=True)

    manifest = {}
    with open(root / "manifest.csv", newline="") as fh:
        for row in csv.DictReader(fh):
            manifest[row["repo"].replace("/", "__")] = row

    rows = []
    per_repo = []
    for path in sorted((root / "json").glob("*.json")):
        name = path.stem
        data = json.loads(path.read_text())
        m = manifest.get(name, {})
        sev = Counter()
        for f in data["findings"]:
            in_action = f.get("origin") is not None
            sev[f["severity"]] += 1
            rows.append({
                "repo": name.replace("__", "/"),
                "rule": f["rule_id"],
                "severity": f["severity"],
                "location": "action" if in_action else "workflow",
                "file": f["file"],
                "line": f["line"],
                "column": f["column"],
                "message": f["message"],
                "evidence": f["evidence"],
                "owasp": f.get("owasp", ""),
                "origin": f.get("origin", ""),
                "url": f.get("url", ""),
            })
        s = data["summary"]
        per_repo.append({
            "repo": name.replace("__", "/"),
            "stars": m.get("stars", ""),
            "commit": m.get("commit", ""),
            "workflows": m.get("workflows", ""),
            "actions_analyzed": s.get("components", 0),
            "component_errors": s.get("component_errors", 0),
            "findings": s["findings"],
            "findings_in_actions": s.get("findings_in_actions", 0),
            **{k: sev[k] for k in SEVERITIES},
            "api_requests": s.get("api_requests", 0),
            "seconds": round(s.get("duration_ms", 0) / 1000, 1),
        })

    def write(name, fields, data):
        with open(out / name, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            w.writerows(data)

    write("achados.csv", list(rows[0].keys()), rows)
    write("por-repositorio.csv", list(per_repo[0].keys()), per_repo)

    by_rule = defaultdict(Counter)
    repos_by_rule = defaultdict(set)
    for r in rows:
        by_rule[r["rule"]][r["severity"]] += 1
        repos_by_rule[r["rule"]].add(r["repo"])
    rule_rows = []
    for rule in sorted(by_rule):
        c = by_rule[rule]
        rule_rows.append({"rule": rule, "total": sum(c.values()),
                          "repos_affected": len(repos_by_rule[rule]),
                          **{k: c[k] for k in SEVERITIES}})
    write("por-regra.csv", list(rule_rows[0].keys()), rule_rows)

    # Amostra de validação: dentro de cada regra, ordena por sha256(seed:chave).
    # Evidência idêntica no mesmo arquivo de Action (ex.: o mesmo dist/index.js
    # usado por vários repositórios) conta uma vez, para a revisão não ser repetida.
    val = []
    for rule in sorted(by_rule):
        seen = set()
        cands = []
        for r in rows:
            if r["rule"] != rule:
                continue
            key = (r["rule"], r["file"], r["line"], r["evidence"]) if r["location"] == "action" \
                else (r["rule"], r["repo"], r["file"], r["line"], r["evidence"])
            if key in seen:
                continue
            seen.add(key)
            h = hashlib.sha256(f"{args.seed}:{'|'.join(map(str, key))}".encode()).hexdigest()
            cands.append((h, r))
        cands.sort(key=lambda t: t[0])
        for _, r in cands[: args.per_rule]:
            val.append({**r, "n_unicos_na_regra": len(cands),
                        "classificacao": "", "justificativa": ""})
    write("validacao.csv", list(val[0].keys()), val)

    print(f"{len(rows)} achados, {len(per_repo)} repositórios, {len(val)} para validação -> {out}",
          file=sys.stderr)


if __name__ == "__main__":
    main()
