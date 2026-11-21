#!/usr/bin/env python3
"""Resume a validação manual: taxa de falsos positivos por regra, intervalo de
Wilson (95%) e concordância com a pré-classificação.

Uso: scripts/summarize-validation.py <validacao.csv> [saída-resultados.csv]
"""
import csv
import math
import sys
from collections import Counter, defaultdict

V, F, I = "verdadeiro", "falso_positivo", "indeterminado"


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def kappa(pairs):
    n = len(pairs)
    if n == 0:
        return float("nan")
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return (po - pe) / (1 - pe) if pe < 1 else float("nan")


def pct(x):
    return "n/a" if x != x else f"{100 * x:.0f}%"


def main():
    rows = list(csv.DictReader(open(sys.argv[1], newline="")))
    out = sys.argv[2] if len(sys.argv) > 2 else None
    valid = {V, F, I}
    bad = [r for r in rows if r["classificacao"] not in valid]
    if bad:
        print(f"ATENÇÃO: {len(bad)} linha(s) sem classificação válida; ignoradas.", file=sys.stderr)
    rows = [r for r in rows if r["classificacao"] in valid]

    by = defaultdict(list)
    for r in rows:
        by[r["rule"]].append(r)

    table = []
    for rule in sorted(by):
        rs = by[rule]
        c = Counter(r["classificacao"] for r in rs)
        tp, fp, ind = c[V], c[F], c[I]
        n = tp + fp
        lo, hi = wilson(fp, n)
        # pior/melhor caso: indeterminados contados como verdadeiros ou como falsos
        best = fp / (n + ind) if n + ind else float("nan")
        worst = (fp + ind) / (n + ind) if n + ind else float("nan")
        table.append({
            "regra": rule, "populacao": rs[0]["n_unicos_na_regra"], "revisados": len(rs),
            "verdadeiro": tp, "falso_positivo": fp, "indeterminado": ind,
            "taxa_fp": round(fp / n, 3) if n else "",
            "ic95_min": round(lo, 3) if n else "", "ic95_max": round(hi, 3) if n else "",
            "fp_melhor_caso": round(best, 3), "fp_pior_caso": round(worst, 3),
        })

    print(f"{'regra':<5}{'pop.':>6}{'rev.':>6}{'V':>5}{'FP':>5}{'I':>4}{'taxa FP':>9}  IC 95%")
    for t in table:
        ic = f"{pct(t['ic95_min'] if t['ic95_min'] != '' else float('nan'))} a {pct(t['ic95_max'] if t['ic95_max'] != '' else float('nan'))}"
        print(f"{t['regra']:<5}{t['populacao']:>6}{t['revisados']:>6}{t['verdadeiro']:>5}{t['falso_positivo']:>5}"
              f"{t['indeterminado']:>4}{pct(t['taxa_fp'] if t['taxa_fp'] != '' else float('nan')):>9}  {ic}")

    tp = sum(t["verdadeiro"] for t in table)
    fp = sum(t["falso_positivo"] for t in table)
    print(f"\nTotal revisado: {len(rows)} (V={tp}, FP={fp}, I={len(rows) - tp - fp}). "
          "A taxa global NÃO é representativa: a amostra é de até 30 por regra, sem ponderar pelo volume de cada regra.")

    # Concordância com a pré-classificação (só se a planilha a tiver).
    pairs = [(r["classificacao"], r["pre_classificacao"]) for r in rows if r.get("pre_classificacao")]
    if pairs:
        agree = sum(a == b for a, b in pairs)
        print(f"\nConcordância com a pré-classificação: {agree}/{len(pairs)} = {pct(agree / len(pairs))}; kappa de Cohen = {kappa(pairs):.2f}")
        print("Por regra:")
        for rule in sorted(by):
            ps = [(r["classificacao"], r["pre_classificacao"]) for r in by[rule]]
            a = sum(x == y for x, y in ps)
            print(f"  {rule}: {a}/{len(ps)} = {pct(a / len(ps))}")
        print("Por confiança da sugestão:")
        for conf in ("alta", "media", "baixa"):
            ps = [(r["classificacao"], r["pre_classificacao"]) for r in rows if r["confianca"] == conf]
            if ps:
                a = sum(x == y for x, y in ps)
                print(f"  {conf}: {a}/{len(ps)} = {pct(a / len(ps))}")

    # Qualidade do preenchimento.
    sem_just = [r for r in rows if r["classificacao"] in (F, I) and not r["justificativa"].strip()]
    print(f"\nFalsos positivos/indeterminados sem justificativa: {len(sem_just)}")

    if out:
        with open(out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(table[0].keys()))
            w.writeheader()
            w.writerows(table)
        print(f"Tabela gravada em {out}")


if __name__ == "__main__":
    main()
