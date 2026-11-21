#!/usr/bin/env python3
"""Compara duas execuções do atalaiascan sobre a mesma amostra, usando os achados
já classificados à mão como referência.

Uso: scripts/compare-versions.py <json-antigo> <json-novo> <validacao.csv>

Para cada achado classificado, verifica se a versão nova ainda o reporta (mesmo
repositório, regra, arquivo e linha). Um verdadeiro positivo que some é uma
perda de detecção; um falso positivo que some é ruído eliminado.
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

V, F = "verdadeiro", "falso_positivo"


def load(d):
    out, shas = {}, {}
    for p in sorted(Path(d).glob("*.json")):
        data = json.loads(p.read_text())
        out[p.stem.replace("__", "/")] = data["findings"]
        shas[p.stem.replace("__", "/")] = commits(data)
    return out, shas


def commits(data):
    """SHAs (7 primeiros caracteres) das Actions analisadas em cada repositório."""
    return {c["sha"][:7] for c in data.get("components", []) if c.get("sha")}


def key(repo, f):
    return (repo, f["rule_id"], f["file"], f["line"])


def main():
    (old, _), (new, new_shas) = load(sys.argv[1]), load(sys.argv[2])
    rows = list(csv.DictReader(open(sys.argv[3], newline="")))

    print("== Totais por regra (todos os achados, 60 repositórios) ==")
    co, cn = Counter(), Counter()
    for fs in old.values():
        co.update(f["rule_id"] for f in fs)
    for fs in new.values():
        cn.update(f["rule_id"] for f in fs)
    print(f"{'regra':<6}{'v1.0':>8}{'v1.1':>8}{'variação':>10}")
    for r in sorted(set(co) | set(cn)):
        d = (cn[r] - co[r]) / co[r] * 100 if co[r] else float("nan")
        print(f"{r:<6}{co[r]:>8}{cn[r]:>8}{d:>9.0f}%")
    print(f"{'total':<6}{sum(co.values()):>8}{sum(cn.values()):>8}{(sum(cn.values()) - sum(co.values())) / sum(co.values()) * 100:>9.0f}%")

    so, sn = Counter(), Counter()
    for fs in old.values():
        so.update(f["severity"] for f in fs)
    for fs in new.values():
        sn.update(f["severity"] for f in fs)
    print("\n== Por severidade ==")
    for s in ("critical", "high", "medium", "low"):
        print(f"{s:<9}{so[s]:>8}{sn[s]:>8}")

    newkeys = {key(r, f) for r, fs in new.items() for f in fs}
    oldkeys = {key(r, f) for r, fs in old.items() for f in fs}

    print("\n== Achados classificados à mão: o que a v1.1 ainda reporta ==")
    stat = defaultdict(Counter)
    lost_tp, notcomparable = [], Counter()
    for r in rows:
        k = (r["repo"], r["rule"], r["file"], int(r["line"]))
        cls = r["classificacao"]
        if k not in oldkeys:
            continue  # linha fora da execução antiga (não deve ocorrer)
        # Tags e branches se movem entre as execuções: se a Action não foi
        # analisada no mesmo commit, o achado não pode ser comparado.
        if "@" in r["file"] and r["location"] == "action":
            sha7 = r["file"].split("@", 1)[1][:7]
            if sha7 not in new_shas.get(r["repo"], set()):
                notcomparable[r["rule"]] += 1
                continue
        kept = k in newkeys
        stat[r["rule"]][(cls, kept)] += 1
        if cls == V and not kept:
            lost_tp.append(r)
    print(f"{'regra':<6}{'V':>4}{'V mantidos':>11}{'FP':>5}{'FP eliminados':>14}")
    tv = tvk = tf = tfe = 0
    for rule in sorted(stat):
        c = stat[rule]
        v = c[(V, True)] + c[(V, False)]
        f = c[(F, True)] + c[(F, False)]
        print(f"{rule:<6}{v:>4}{c[(V, True)]:>11}{f:>5}{c[(F, False)]:>14}")
        tv += v; tvk += c[(V, True)]; tf += f; tfe += c[(F, False)]
    print(f"{'total':<6}{tv:>4}{tvk:>11}{tf:>5}{tfe:>14}")
    if tf:
        print(f"\nFalsos positivos eliminados: {tfe}/{tf} ({100 * tfe / tf:.0f}%)")
    if tv:
        print(f"Verdadeiros positivos mantidos: {tvk}/{tv} ({100 * tvk / tv:.0f}%)")
    if notcomparable:
        print(f"\nNão comparáveis (a Action foi analisada em outro commit): {dict(notcomparable)}")
    if lost_tp:
        print("\nVerdadeiros positivos PERDIDOS:")
        for r in lost_tp:
            print(f"  {r['rule']} {r['repo']} {r['file'].split('repos/')[-1]}:{r['line']} | {r['evidence'][:70]}")

    added = Counter()
    for r, fs in new.items():
        for f in fs:
            if key(r, f) not in oldkeys:
                added[f["rule_id"]] += 1
    print("\n== Achados que só existem na v1.1 (novos) ==")
    print(dict(added) or "nenhum")


if __name__ == "__main__":
    main()
