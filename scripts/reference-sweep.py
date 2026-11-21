#!/usr/bin/env python3
"""Varre TODOS os avisos revisados do ecossistema `actions` do GitHub Advisory
Database e mede se o atalaiascan marca as linhas que a correção alterou.

Para evitar viés de seleção, o conjunto não é escolhido à mão. Para cada aviso:
  1. localiza os commits de correção citados nas referências, no repositório do aviso;
  2. pega os arquivos de código alterados (yml, sh, js, ts, py, Dockerfile; sem testes
     nem documentação) e, no diff, as linhas removidas/alteradas (numeração do commit
     vulnerável, que é o pai do commit de correção);
  3. executa a ferramenta no commit vulnerável;
  4. verifica se algum achado cai nessas linhas ("exato") ou no trecho do diff ("região").

Uso: scripts/reference-sweep.py [diretório-de-saída]    (padrão: results/referencia-ampla)
Requer: gh autenticado, GITHUB_TOKEN no ambiente e bin/atalaiascan.
"""
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

BIN = os.environ.get("ATALAIASCAN", "bin/atalaiascan")
CODE = re.compile(r"(\.(ya?ml|sh|bash|js|cjs|mjs|ts|py)$)|(^|/)Dockerfile[^/]*$")
SKIP = re.compile(r"(^|/)(test|tests|__tests__|spec|docs?|examples?|node_modules)(/|$)|\.test\.|\.spec\.|README", re.I)


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def gh_json(path, paginate=False):
    cmd = ["gh", "api", *(["--paginate"] if paginate else []), path]
    r = sh(cmd)
    if r.returncode != 0:
        return None
    text = r.stdout.strip()
    if paginate:  # --paginate concatena arrays: [..][..]
        text = "[" + text.replace("][", "],[") + "]"
        return [x for page in json.loads(text) for x in page]
    return json.loads(text)


def repo_of(adv):
    loc = adv.get("source_code_location") or ""
    m = re.match(r"https://github\.com/([^/]+/[^/#?]+)", loc)
    if m:
        return m.group(1).removesuffix(".git")
    name = adv["vulnerabilities"][0]["package"]["name"] if adv.get("vulnerabilities") else ""
    m = re.match(r"(?:https://github\.com/)?([^/\s]+/[^/\s]+)", name)
    return m.group(1) if m else None


def removed_lines(patch):
    """(linhas removidas no arquivo antigo, intervalos de hunks no arquivo antigo)."""
    removed, hunks = set(), []
    old = 0
    for line in patch.split("\n"):
        m = re.match(r"@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@", line)
        if m:
            old = int(m.group(1))
            n = int(m.group(2) or 1)
            hunks.append((old, old + max(n, 1) - 1))
            continue
        if line.startswith("-"):
            removed.add(old)
            old += 1
        elif line.startswith("+"):
            continue
        else:
            old += 1
    return removed, hunks


def run_tool(workdir, extra):
    out = workdir / "out.json"
    data = {"findings": [], "components": []}
    for _ in range(3):
        out.unlink(missing_ok=True)
        sh([BIN, "analyze", *extra, "-f", "json", "-o", str(out), str(workdir)])
        if out.exists() and out.stat().st_size:
            data = json.loads(out.read_text())
            if not any(c.get("error") for c in data.get("components", [])):
                break
    return data


def analyze_commit(repo, sha, files, root):
    """Executa a ferramenta no commit `sha` e devolve os achados por arquivo alterado."""
    d = root / "work" / f"{repo.replace('/', '__')}-{sha[:10]}"
    wf = d / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    result = {}
    # Workflows do próprio repositório: baixa e analisa isoladamente.
    own = [f for f in files if f.startswith(".github/workflows/")]
    others = [f for f in files if f not in own]
    if own:
        wd = d / "wf"
        (wd / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        for f in own:
            r = subprocess.run(["curl", "-fsSL", "--retry", "3", "--connect-timeout", "20",
                                f"https://raw.githubusercontent.com/{repo}/{sha}/{f}"], capture_output=True)
            if r.returncode == 0:
                (wd / ".github" / "workflows" / Path(f).name).write_bytes(r.stdout)
        data = run_tool(wd, ["--no-fetch"])
        for f in own:
            result[f] = [x for x in data["findings"] if x["file"].endswith(Path(f).name)]
    if others:
        (wf / "t.yml").write_text("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                                  f"      - uses: {repo}@{sha}\n")
        data = run_tool(d, ["--depth", "0"])
        err = [c["error"] for c in data["components"] if c.get("error")]
        for f in others:
            result[f] = ([x for x in data["findings"] if x["file"].endswith(f)] if not err else None)
    return result


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "results/referencia-ampla")
    root.mkdir(parents=True, exist_ok=True)
    advs = gh_json("/advisories?ecosystem=actions&type=reviewed&per_page=100", paginate=True) or []
    (root / "advisories.json").write_text(json.dumps(advs, ensure_ascii=False))
    print(f"{len(advs)} avisos revisados", file=sys.stderr)

    rows = []
    for adv in advs:
        gid = adv["ghsa_id"]
        repo = repo_of(adv)
        row = {"ghsa": gid, "cve": adv.get("cve_id") or "", "severidade": adv["severity"],
               "publicado": adv["published_at"][:10], "pacote": adv["vulnerabilities"][0]["package"]["name"] if adv.get("vulnerabilities") else "",
               "repo": repo or "", "cwe": ",".join(c["cwe_id"] for c in adv.get("cwes", [])),
               "resumo": adv["summary"][:110], "status": "", "commit": "", "arquivos": "", "exato": "", "regiao": "",
               "regras_exato": "", "regras_regiao": "", "achados_nos_arquivos": ""}
        rows.append(row)
        if not repo:
            row["status"] = "excluido: repositório não identificado"
            continue
        low = repo.lower()
        commits = []
        for ref in adv.get("references", []):
            m = re.match(rf"https://github\.com/{re.escape(low)}/commit/([0-9a-f]{{7,40}})", ref.lower())
            if m and m.group(1) not in commits:
                commits.append(m.group(1))
        if not commits:
            row["status"] = "excluido: sem commit de correção nas referências"
            continue

        cands = []
        for c in commits[:6]:
            info = gh_json(f"repos/{repo}/commits/{c}")
            if not info or not info.get("parents"):
                continue
            files = {}
            for f in info.get("files", []):
                if f["status"] in ("added", "renamed") or not CODE.search(f["filename"]) or SKIP.search(f["filename"]):
                    continue
                files[f["filename"]] = removed_lines(f["patch"]) if "patch" in f else None
            if files:
                cands.append((info["sha"], info["parents"][0]["sha"], files))
        if not cands:
            row["status"] = "excluido: a correção não altera código analisável (ou commit inacessível)"
            continue
        row["commit"] = ";".join(c[0][:10] for c in cands)
        row["arquivos"] = ";".join(sorted({f for c in cands for f in c[2]}))
        exact, region = set(), set()
        total = 0
        analyzed_any = False
        for _full, parent, files in cands:
            res = analyze_commit(repo, parent, [f for f in files if files[f] is not None], root)
            for f, rng in files.items():
                fnd = res.get(f)
                if fnd is None or rng is None:
                    continue
                analyzed_any = True
                removed, hunks = rng
                total += len(fnd)
                for x in fnd:
                    if x["line"] in removed:
                        exact.add(x["rule_id"])
                    if any(a <= x["line"] <= b for a, b in hunks):
                        region.add(x["rule_id"])
        row["achados_nos_arquivos"] = total
        if not analyzed_any:
            row["status"] = "excluido: arquivo não analisável pela ferramenta (patch ausente ou Action não baixada)"
            continue
        row["status"] = "analisado"
        row["exato"] = "sim" if exact else "nao"
        row["regiao"] = "sim" if region else "nao"
        row["regras_exato"] = ";".join(sorted(exact))
        row["regras_regiao"] = ";".join(sorted(region))
        print(f"{gid} {repo:<40} exato={row['exato']:<4} regiao={row['regiao']:<4} {row['regras_exato']}", file=sys.stderr)

    with open(root / "varredura.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    c = Counter(r["status"].split(":")[0] if r["status"].startswith("excluido") else "analisado" for r in rows)
    an = [r for r in rows if r["status"] == "analisado"]
    print(f"\nAvisos: {len(rows)}; analisados: {len(an)}; excluídos: {len(rows) - len(an)}", file=sys.stderr)
    print(f"Detecção exata (achado na linha alterada): {sum(r['exato'] == 'sim' for r in an)}/{len(an)}", file=sys.stderr)
    print(f"Detecção na região do diff: {sum(r['regiao'] == 'sim' for r in an)}/{len(an)}", file=sys.stderr)
    for k, n in Counter(r["status"] for r in rows if r["status"] != "analisado").most_common():
        print(f"  {n:>3} {k}", file=sys.stderr)


if __name__ == "__main__":
    main()
