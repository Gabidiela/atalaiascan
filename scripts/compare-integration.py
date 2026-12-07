#!/usr/bin/env python3
"""Compara a análise restrita aos workflows com a integrada e sorteia a validação.

Uso: scripts/compare-integration.py <restrita> <integrada> <saída> [--seed 29] [--per-rule 15]
"""
import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("restricted")
ap.add_argument("integrated")
ap.add_argument("out")
ap.add_argument("--seed", default="29")
ap.add_argument("--per-rule", type=int, default=15)
args = ap.parse_args()


def load(root):
    res = {}
    for p in sorted((Path(root) / "json").glob("*.json")):
        for f in json.loads(p.read_text())["findings"]:
            key = (p.stem, f["rule_id"], f["file"], f["line"], f["column"], f["message"])
            res[key] = f
    return res


r, i = load(args.restricted), load(args.integrated)
names = lambda root: {p.stem for p in (Path(root) / "json").glob("*.json")}
missing = names(args.restricted) ^ names(args.integrated)
if missing:
    print("AVISO: repositórios sem uma das duas análises:", sorted(missing))
lost = set(r) - set(i)
if lost:
    print(f"AVISO: {len(lost)} itens da análise restrita não aparecem na integrada")

stats = defaultdict(lambda: defaultdict(int))
unique = defaultdict(dict)
for key, f in r.items():
    stats[(f["rule_id"], f["category"])]["restrita"] += 1
for key, f in i.items():
    s = stats[(f["rule_id"], f["category"])]
    s["integrada"] += 1
    if key in r:
        continue
    s["exclusivos"] += 1
    in_action = bool(f.get("origin"))
    s["exclusivos_em_actions"] += in_action
    ukey = (f["file"] if in_action else key[0] + ":" + f["file"],
            f["line"], f["column"], f["message"])
    unique[(f["rule_id"], f["category"])][ukey] = (key[0], f)

out = Path(args.out)
out.mkdir(parents=True, exist_ok=True)
cols = ["restrita", "integrada", "exclusivos", "exclusivos_em_actions"]
with open(out / "resumo.csv", "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["regra", "categoria", *cols, "exclusivos_unicos"])
    for k in sorted(stats):
        w.writerow([*k, *(stats[k][c] for c in cols), len(unique[k])])

fields = ["id", "repo", "rule", "severity", "file", "line", "column", "message",
          "evidence", "origin", "url", "n_unicos_na_regra", "classificacao", "justificativa"]
n = 0
with open(out / "validacao.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=fields)
    w.writeheader()
    for (rule, cat), items in sorted(unique.items()):
        if cat != "finding":
            continue
        order = sorted(items, key=lambda u: hashlib.sha256(f"{args.seed}:{rule}:{u}".encode()).hexdigest())
        for u in order[: args.per_rule]:
            repo, f = items[u]
            n += 1
            w.writerow({"id": n, "repo": repo.replace("__", "/"), "rule": rule,
                        **{k: f.get(k, "") for k in ["severity", "file", "line", "column", "message", "evidence", "origin", "url"]},
                        "n_unicos_na_regra": len(items), "classificacao": "", "justificativa": ""})
print((out / "resumo.csv").read_text())
print(f"{n} achados para validação em {out / 'validacao.csv'}")
