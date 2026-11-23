#!/usr/bin/env python3
"""Consolida as validações manuais num conjunto de tabelas para o capítulo de
Resultados: por conjunto e regra, estado atual (v1.6.1) dos achados rotulados
(achado, ponto de atenção ou eliminado) e comparação com o zizmor.

Uso: scripts/consolidate-validations.py > docs/resultados-consolidados.md
"""
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

V, F, I = "verdadeiro", "falso_positivo", "indeterminado"
SETS = [  # (rótulo, planilha, versão avaliada, execução v1.6.1 do mesmo conjunto)
    ("Desenvolvimento (60 repos)", "results/avaliacao/planilhas/validacao.csv", "v1.0", "results/avaliacao-v1.6.1/json"),
    ("Holdout 1 (30 repos)", "results/holdout-v1.1/planilhas/validacao.csv", "v1.1", "results/holdout-v1.6.1/json"),
    ("Holdout 3 (45 repos)", "results/holdout3-v1.4/planilhas/validacao.csv", "v1.4", "results/holdout3-v1.6.1/json"),
    ("Holdout 4 (30 repos)", "results/holdout4-v1.5/planilhas/validacao.csv", "v1.5", "results/holdout4-v1.6.1/json"),
]
RULES = ["R1", "R2", "R3", "R4", "R5", "S1", "S2", "S3", "S4", "S5"]


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def cell(v, f, i):
    n = v + f
    if n == 0:
        return f"0/0 (I={i})" if i else "—"
    lo, hi = wilson(f, n)
    s = f"{f}/{n} = {100 * f / n:.0f}% ({max(0, 100 * lo):.0f}–{100 * hi:.0f}%)"
    return s + (f"; I={i}" if i else "")


def load_rows(path):
    return [r for r in csv.DictReader(open(path, newline="")) if r["classificacao"] in (V, F, I)]


def current_state(rows, jdir):
    idx, shas = {}, defaultdict(set)
    for p in Path(jdir).glob("*.json"):
        d = json.loads(p.read_text())
        repo = p.stem.replace("__", "/")
        shas[repo] = {c["sha"][:7] for c in d.get("components", []) if c.get("sha")}
        for f in d["findings"]:
            idx[(repo, f["rule_id"], f["file"], f["line"])] = f.get("category", "finding")
    out = []
    for r in rows:
        k = (r["repo"], r["rule"], r["file"], int(r["line"]))
        if k in idx:
            out.append(idx[k])
        elif "@" in r["file"] and r["location"] == "action" and r["file"].split("@", 1)[1][:7] not in shas[r["repo"]]:
            out.append("nao-comparavel")  # a Action foi analisada em outro commit
        else:
            out.append("eliminado")
    return out


def main():
    print("# Resultados consolidados das validações\n")
    print("Gerado por `scripts/consolidate-validations.py`. Taxas de falso positivo (FP) entre os achados classificados como verdadeiro ou falso positivo; `I` = indeterminados; entre parênteses, intervalo de Wilson de 95%.\n")

    print("## 1. Taxa de falsos positivos por conjunto e regra (versão avaliada em cada um)\n")
    print("| Regra | " + " | ".join(f"{s[0]} — {s[2]}" for s in SETS) + " |")
    print("|---|" + "---|" * len(SETS))
    data = []
    for label, sheet, ver, jdir in SETS:
        data.append(load_rows(sheet))
    for rule in RULES:
        cells = []
        for rows in data:
            c = Counter(r["classificacao"] for r in rows if r["rule"] == rule)
            cells.append(cell(c[V], c[F], c[I]))
        if any(x != "—" for x in cells):
            print(f"| {rule} | " + " | ".join(cells) + " |")
    print("\nOs conjuntos são amostras estratificadas por regra (até 30 por regra), então a taxa vale por regra, não globalmente. O desenvolvimento e o holdout 1 serviram para ajustar a ferramenta; o holdout 3 também serviu depois de validado. Só o holdout 4 foi uma medida independente da v1.5.\n")

    print("## 2. Estado atual (v1.6.1) dos achados rotulados\n")
    print("Cada achado rotulado é procurado na execução da v1.6.1 sobre o mesmo conjunto: continua como *achado*, virou *ponto de atenção* ou foi *eliminado*. Achados no código de Actions cujo commit mudou entre execuções podem aparecer como eliminados sem terem sido corrigidos.\n")
    print("| Conjunto | Estado em v1.6.1 | Verdadeiros | Falsos positivos | Indeterminados |")
    print("|---|---|---|---|---|")
    tot = defaultdict(Counter)
    per_rule = defaultdict(lambda: defaultdict(Counter))
    for (label, _, ver, jdir), rows in zip(SETS, data):
        st = current_state(rows, jdir)
        by = defaultdict(Counter)
        for r, s in zip(rows, st):
            by[s][r["classificacao"]] += 1
            tot[s][r["classificacao"]] += 1
            per_rule[r["rule"]][s][r["classificacao"]] += 1
        nomes = {"finding": "achado", "attention": "ponto de atenção", "eliminado": "eliminado", "nao-comparavel": "não comparável"}
        for s in ("finding", "attention", "eliminado", "nao-comparavel"):
            c = by[s]
            print(f"| {label} ({ver}) | {nomes[s]} | {c[V]} | {c[F]} | {c[I]} |")
    print()
    print("**Total nos quatro conjuntos:**\n")
    print("| Estado em v1.6.1 | Verdadeiros | Falsos positivos | Indeterminados | Precisão |")
    print("|---|---|---|---|---|")
    for s, nome in (("finding", "Achado"), ("attention", "Ponto de atenção"), ("eliminado", "Eliminado"), ("nao-comparavel", "Não comparável (Action em outro commit)")):
        c = tot[s]
        n = c[V] + c[F]
        prec = f"{100 * c[V] / n:.0f}%" if n and s in ("finding", "attention") else "—"
        print(f"| {nome} | {c[V]} | {c[F]} | {c[I]} | {prec} |")
    print("\nVerdadeiros eliminados indicam perda de detecção e devem ser 0; `não comparável` são achados no código de uma Action cuja versão mudou entre as execuções (a mesma regra de `scripts/compare-versions.py`). A precisão dos achados atuais está **inflada**, porque as correções foram feitas olhando exatamente esses casos.\n")

    print("### Por regra (estado em v1.6.1, soma dos quatro conjuntos)\n")
    print("| Regra | Achado V/FP | Ponto de atenção V/FP | Eliminados V/FP | Não comparáveis V/FP |")
    print("|---|---|---|---|---|")
    for rule in RULES:
        if rule not in per_rule:
            continue
        p = per_rule[rule]
        fmt = lambda s: f"{p[s][V]}/{p[s][F]}" + (f" (+{p[s][I]} I)" if p[s][I] else "")
        print(f"| {rule} | {fmt('finding')} | {fmt('attention')} | {fmt('eliminado')} | {fmt('nao-comparavel')} |")

    print("\n## 3. Comparação com o zizmor (holdout 5)\n")
    sheet = Path("results/comparacao-holdout5/planilhas/validacao-comparacao.csv")
    if sheet.exists():
        rows = [r for r in csv.DictReader(open(sheet, newline="")) if r["classificacao"] in (V, F, I)]
        print("Validação manual dos achados exclusivos de cada ferramenta (46 linhas).\n")
        print("| Quem reportou | Categoria | Verdadeiros | Falsos positivos | Indeterminados |")
        print("|---|---|---|---|---|")
        c = Counter((r["quem_reportou"], r["categoria"], r["classificacao"]) for r in rows)
        keys = sorted({(a, b) for a, b, _ in c})
        for a, b in keys:
            print(f"| {a} | {b} | {c[(a, b, V)]} | {c[(a, b, F)]} | {c[(a, b, I)]} |")
        for who in ("atalaiascan", "zizmor"):
            v = sum(c[(who, b, V)] for a, b in keys if a == who)
            f = sum(c[(who, b, F)] for a, b in keys if a == who)
            print(f"| **{who}** | **total** | **{v}** | **{f}** | |")

    print("\n## 4. Achados novos da v1.6.1 (R4 `ref_name`, R5 imagens)\n")
    sheet = Path("results/validacao-v1.6.1/validacao.csv")
    if sheet.exists():
        rows = [r for r in csv.DictReader(open(sheet, newline="")) if r["classificacao"] in (V, F, I)]
        for rule in ("R4", "R5"):
            c = Counter(r["classificacao"] for r in rows if r["rule"] == rule)
            print(f"- {rule}: {c[V]} verdadeiros e {c[F]} falsos positivos; taxa de FP {cell(c[V], c[F], c[I])}")
    print("""
## 5. Leitura

- **R4 e R5** são as regras de detecção mais confiáveis: 0 falsos positivos entre os achados atuais no holdout 4 (R4) e em todos os conjuntos (R5).
- **R1** tem duas naturezas. Os achados "sem `permissions`" e `write-all` são fatos do arquivo. A escrita em escopo específico depende do que as Actions fazem por dentro e virou ponto de atenção; nele houve verdadeiros nos conjuntos mais antigos (14) e nenhum no holdout 4 (0 de 5), então a taxa varia muito com a amostra.
- **R3** nunca teve um verdadeiro entre os casos rotulados; é o limite mais claro da análise estática (barreiras fora do YAML).
- **S1 a S4** foram reduzidas a pouquíssimos achados; as amostras são pequenas demais para afirmar precisão.
- A precisão dos *achados* atuais (95% somando os quatro conjuntos) está inflada por terem orientado as correções. A medida limpa é a do holdout 4 para a v1.5, já registrada na seção 1, e a do holdout 5 para a comparação.
- Não foi medido o recall: o que a ferramenta deixa de achar só foi explorado, de forma parcial, pela comparação com o zizmor.
""")


if __name__ == "__main__":
    main()
