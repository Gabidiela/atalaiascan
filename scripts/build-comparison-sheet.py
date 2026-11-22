#!/usr/bin/env python3
"""Monta a planilha de validação dos achados exclusivos de cada lado
(atalaiascan x zizmor), a partir de scripts/compare-tools.py --csv.

Uso: scripts/build-comparison-sheet.py <diretório-da-comparação> [semente]
Saída: <diretório>/planilhas/validacao-comparacao.csv
"""
import csv
import json
import random
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 5
rnd = random.Random(seed)
rows = list(csv.DictReader(open(root / "exclusivos.csv")))

# quantos de cada grupo/categoria (todos, se a população for menor)
QUOTA = {("so-atalaiascan", "injecao"): 99, ("so-atalaiascan", "pinagem"): 99,
         ("so-atalaiascan", "segredos"): 10, ("so-atalaiascan", "permissoes"): 8,
         ("so-zizmor", "injecao"): 12, ("so-zizmor", "gatilho-privilegiado"): 6,
         ("so-zizmor", "env-file"): 99, ("so-zizmor", "pinagem"): 99}

ours, zz = {}, {}
for p in (root / "atalaiascan").glob("*.json"):
    d = json.loads(p.read_text())
    ours[p.stem] = [f for f in d["findings"] if not f.get("entry")]
for p in (root / "zizmor").glob("*.json"):
    try:
        zz[p.stem] = json.loads(p.read_text())
    except Exception:
        zz[p.stem] = []

ZCAT = {"injecao": {"template-injection"}, "gatilho-privilegiado": {"dangerous-triggers"},
        "env-file": {"github-env"}, "pinagem": {"unpinned-uses", "unpinned-images"}}
RCAT = {"injecao": "R4", "pinagem": "R5", "segredos": "R2", "permissoes": "R1", "env-file": "S4"}


def rel(p):
    m = re.search(r"\.github/.+", p or "")
    return m.group(0) if m else p


def ours_info(r):
    want = RCAT[r["categoria"]]
    cands = [f for f in ours.get(r["repo"], []) if f["rule_id"] == want and rel(f["file"]) == r["arquivo"]]
    if r["categoria"] != "permissoes":
        cands = [f for f in cands if f["line"] == int(r["linha"])]
    f = cands[0] if cands else None
    if f and r["categoria"] == "permissoes":
        r["linha"] = str(f["line"])  # a chave do arquivo usa linha 0; mostra a real
    return (f["message"], f.get("evidence", "")) if f else ("", "")


def zizmor_info(r):
    line = int(r["linha"])
    for x in zz.get(r["repo"], []):
        if x["ident"] not in ZCAT.get(r["categoria"], ()):
            continue
        loc = next((l for l in x["locations"] if l["symbolic"]["kind"] == "Primary"), x["locations"][0])
        key = loc["symbolic"]["key"].get("Local", {}).get("verbatim_path", "")
        if rel(key) == r["arquivo"] and loc["concrete"]["location"]["start_point"]["row"] + 1 == line:
            feat = " ".join(loc["concrete"]["feature"].split())
            return f'{x["ident"]}: {x["desc"]} ({loc["symbolic"]["annotation"]})', feat[:400]
    return "", ""


out = []
for (grupo, cat), q in QUOTA.items():
    pool = [r for r in rows if r["grupo"] == grupo and r["categoria"] == cat]
    rnd.shuffle(pool)
    for r in pool[:q]:
        msg, ev = ours_info(r) if grupo == "so-atalaiascan" else zizmor_info(r)
        out.append({"id": 0, "quem_reportou": "atalaiascan" if grupo == "so-atalaiascan" else "zizmor",
                    "categoria": cat, "repo": r["repo"], "arquivo": r["arquivo"], "linha": r["linha"],
                    "mensagem": msg, "evidencia": ev, "classificacao": "", "justificativa": ""})
rnd.shuffle(out)
for i, r in enumerate(out, 1):
    r["id"] = i
(root / "planilhas").mkdir(exist_ok=True)
dst = root / "planilhas" / "validacao-comparacao.csv"
with open(dst, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(out[0].keys()))
    w.writeheader()
    w.writerows(out)
from collections import Counter
print(len(out), "linhas em", dst)
print(Counter((r["quem_reportou"], r["categoria"]) for r in out))
print("sem mensagem:", sum(1 for r in out if not r["mensagem"]))
