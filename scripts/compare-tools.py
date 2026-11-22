#!/usr/bin/env python3
"""Compara o atalaiascan com zizmor, actionlint e OpenSSF Scorecard sobre os
mesmos repositórios (saída de scripts/run-comparison.sh).

Uso: scripts/compare-tools.py <diretório-da-comparação> [--csv exclusivos.csv]

Cada achado vira (repositório, arquivo, linha, ferramenta, regra nativa) e a
regra nativa é mapeada para uma categoria comum. Dois achados "coincidem" quando
são da mesma categoria, no mesmo arquivo e na mesma linha; na categoria
`permissoes` basta o mesmo arquivo, porque as ferramentas apontam linhas
diferentes do mesmo bloco `permissions`.
"""
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

PATH_RE = re.compile(r"(\.github/(?:workflows|actions)/.+?\.ya?ml)")

# regra nativa -> categoria comum
ATALAIA = {"R1": "permissoes", "R2": "segredos", "R3": "gatilho-privilegiado",
           "R4": "injecao", "R5": "pinagem", "S4": "env-file"}
ZIZMOR = {"excessive-permissions": "permissoes",
          "hardcoded-container-credentials": "segredos", "secrets-inherit": "segredos",
          "secrets-outside-env": "segredos",
          "dangerous-triggers": "gatilho-privilegiado",
          "template-injection": "injecao",
          "unpinned-uses": "pinagem", "unpinned-images": "pinagem",
          "github-env": "env-file",
          "known-vulnerable-actions": "supply-chain", "impostor-commit": "supply-chain",
          "archived-uses": "supply-chain", "ref-version-mismatch": "supply-chain",
          "artipacked": "persistencia-credencial", "cache-poisoning": "cache"}
SCORECARD = {"Token-Permissions": "permissoes", "Dangerous-Workflow": "gatilho-privilegiado",
             "Pinned-Dependencies": "pinagem"}
CATS = ["permissoes", "segredos", "gatilho-privilegiado", "injecao", "pinagem", "env-file"]
LINE_FREE = {"permissoes"}  # coincidência por arquivo
WINDOW = {"injecao": 10, "env-file": 10}  # linha do passo vs linha da expressão no bloco `run`


def rel(path):
    m = PATH_RE.search(path or "")
    return m.group(1) if m else None


def load_json(p):
    try:
        return json.loads(Path(p).read_text())
    except Exception:
        return None


def collect(root):
    recs = []  # (repo, file, line, tool, native, category)
    for p in sorted((root / "atalaiascan").glob("*.json")):
        repo, d = p.stem, load_json(p)
        for f in (d or {}).get("findings", []):
            if f.get("entry"):  # código de Action remota: nenhuma outra ferramenta olha
                recs.append((repo, f["file"], f["line"], "atalaiascan", f["rule_id"], "codigo-de-action"))
                continue
            fl = rel(f["file"])
            cat = ATALAIA.get(f["rule_id"], "script-do-workflow")
            recs.append((repo, fl, f["line"], "atalaiascan", f["rule_id"] + ("*" if f.get("category") == "attention" else ""), cat))
    for p in sorted((root / "zizmor").glob("*.json")):
        repo, d = p.stem, load_json(p)
        for f in d or []:
            loc = next((l for l in f["locations"] if l["symbolic"]["kind"] == "Primary"), f["locations"][0])
            key = loc["symbolic"]["key"]
            path = key.get("Local", {}).get("verbatim_path") or key.get("Remote", {}).get("slug", "")
            line = loc["concrete"]["location"]["start_point"]["row"] + 1
            sev = f["determinations"]["severity"] + "/" + f["determinations"]["confidence"]
            recs.append((repo, rel(path), line, "zizmor", f["ident"] + "|" + sev, ZIZMOR.get(f["ident"], "outras")))
    for p in sorted((root / "actionlint").glob("*.json")):
        repo, d = p.stem, load_json(p)
        for f in d or []:
            cat = "injecao" if f["kind"] == "expression" and "untrusted" in f["message"] else "sintaxe-e-estilo"
            recs.append((repo, rel(f["filepath"]), f["line"], "actionlint", f["kind"], cat))
    for p in sorted((root / "scorecard").glob("*.json")):
        repo, d = p.stem, load_json(p)
        for ch in (d or {}).get("checks", []):
            for det in ch.get("details") or []:
                if not det.startswith("Warn"):
                    continue
                m = re.search(r"(\.github/\S+?\.ya?ml):(\d+)", det)
                if m:
                    recs.append((repo, m.group(1), int(m.group(2)), "scorecard", ch["name"], SCORECARD.get(ch["name"], "outras")))
    return recs


def keys(recs, tool, cat, native=None):
    out = set()
    for repo, fl, line, t, n, c in recs:
        if t == tool and c == cat and fl and (native is None or native(n)):
            out.add((repo, fl, 0 if cat in LINE_FREE else line))
    return out


def match(cat, a, b):
    """Pares de b que têm correspondente em a (mesmo arquivo e linha, com janela por categoria)."""
    w = WINDOW.get(cat, 0)
    by = defaultdict(list)
    for repo, fl, line in a:
        by[(repo, fl)].append(line)
    return {k for k in b if any(abs(l - k[2]) <= w for l in by.get((k[0], k[1]), []))}


def matched_ours(cat, a, b):
    return match(cat, b, a)


def main():
    root = Path(sys.argv[1])
    recs = collect(root)
    tools = ["atalaiascan", "zizmor", "actionlint", "scorecard"]
    print(f"{'categoria':<24}" + "".join(f"{t:>13}" for t in tools))
    for cat in CATS:
        print(f"{cat:<24}" + "".join(f"{len(keys(recs, t, cat)):>13}" for t in tools))
    print("\n(chaves = repositório+arquivo+linha; em `permissoes`, repositório+arquivo)\n")

    print(f"{'categoria':<24}{'ferram.':<12}{'coincide':>9}{'só ela':>8}{'só atalaia':>11}")
    excl = []
    for cat in CATS:
        a = keys(recs, "atalaiascan", cat)
        for t in ("zizmor", "actionlint", "scorecard"):
            b = keys(recs, t, cat)
            if not b and not a:
                continue
            if not b and t != "zizmor":
                continue
            both = match(cat, a, b)
            print(f"{cat:<24}{t:<12}{len(both):>9}{len(b - both):>8}{len(a - matched_ours(cat, a, b)):>11}")
        z = keys(recs, "zizmor", cat)
        for k in sorted(a - matched_ours(cat, a, z)):
            excl.append(("so-atalaiascan", cat) + k)
        for k in sorted(z - match(cat, a, z)):
            excl.append(("so-zizmor", cat) + k)

    print("\nzizmor-only em `injecao` por gravidade/confiança:")
    a = keys(recs, "atalaiascan", "injecao")
    from collections import Counter
    cnt = Counter()
    for repo, fl, line, t, n, c in recs:
        if t == "zizmor" and c == "injecao" and fl and (repo, fl, line) not in match("injecao", a, {(repo, fl, line)}) | set():
            cnt[n.split("|")[1]] += 1
    for k, v in cnt.most_common():
        print(f"  {k:<24}{v:>6}")
    print("\nSem equivalente no atalaiascan (zizmor):")
    for cat in ("supply-chain", "persistencia-credencial", "cache", "outras"):
        print(f"  {cat:<24}{len(keys(recs, 'zizmor', cat)):>6}")
    print("Só no atalaiascan (nenhuma outra ferramenta cobre):")
    for cat in ("script-do-workflow", "codigo-de-action"):
        n = sum(1 for r in recs if r[3] == "atalaiascan" and r[5] == cat)
        print(f"  {cat:<24}{n:>6}")

    if "--csv" in sys.argv:
        out = sys.argv[sys.argv.index("--csv") + 1]
        with open(out, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["grupo", "categoria", "repo", "arquivo", "linha"])
            w.writerows(excl)
        print(f"\nexclusivos gravados em {out} ({len(excl)} linhas)")


if __name__ == "__main__":
    main()
