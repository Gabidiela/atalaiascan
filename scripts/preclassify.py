#!/usr/bin/env python3
"""Pré-classifica os achados de validacao.csv para acelerar a revisão manual.

Uso: scripts/preclassify.py <validacao.csv>

Acrescenta três colunas: pre_classificacao, confianca e pre_justificativa.
A coluna `classificacao` (a decisão final) não é tocada. A pré-classificação é
uma sugestão baseada em regras e na leitura dos casos; ela NÃO substitui a
validação manual.

Critério:
  verdadeiro      o padrão descrito pela regra existe e contraria a boa prática
                  da regra, mesmo que o risco real seja baixo
  falso_positivo  o padrão descrito não ocorre, ou ocorre de forma inofensiva ou
                  necessária para a função evidente do código
  indeterminado   depende de contexto que a pré-classificação não verificou
"""
import csv
import re
import sys

V, F, I = "verdadeiro", "falso_positivo", "indeterminado"
FIRST_PARTY = ("actions/", "github/")


def r1(r):
    m, ev, f, loc = r["message"], r["evidence"], r["file"].lower(), r["line"]
    if "sem `permissions`" in m:
        return V, "media", "Sem `permissions`, o token usa o padrão do repositório; pode ser amplo (depende da configuração do repositório, que a ferramenta não vê)."
    scope = ev.split(":")[0].strip()
    in_job = "(job " in m
    if scope == "security-events" and "codeql" in f:
        return F, "alta", "`security-events: write` é exigido pelo CodeQL para enviar o SARIF."
    if scope == "security-events":
        return F, "media", "`security-events: write` é o que o envio de SARIF exige."
    if scope in ("attestations", "packages", "pages") and in_job:
        return F, "media", f"`{scope}: write` no job, coerente com a função do job (publicar/atestar/deploy)."
    if scope == "pages":
        return F, "media", "`pages: write` coerente com um workflow de publicação do GitHub Pages."
    if scope == "id-token":
        return F, "media", "`id-token: write` é necessário para autenticação OIDC em deploy/publicação, e está no escopo do job."
    if scope in ("issues", "pull-requests"):
        if re.search(r"stale|label|comment|milestone|target-branch|batch|command|actor|nightly|coverage", f):
            return F, "media", f"`{scope}: write` coerente com um workflow que rotula, comenta ou gerencia {scope}."
        return I, "baixa", f"`{scope}: write`; não foi verificado se o job precisa dele."
    if scope == "actions":
        return F, "media", "`actions: write` necessário para limpar caches ou reexecutar workflows."
    if scope == "contents":
        if not in_job:
            return V, "media", "`contents: write` no escopo do workflow vale para todos os jobs; o mínimo seria declará-lo só no job que grava."
        return I, "baixa", "`contents: write` no job; depende de o job realmente gravar no repositório (release, commit)."
    return I, "baixa", "Escopo de escrita não classificado."


def source_line(r):
    """Linha do arquivo analisado (a evidência pode ter só parte dela)."""
    try:
        with open(r["file"]) as fh:
            return fh.read().split("\n")[int(r["line"]) - 1]
    except (OSError, IndexError, ValueError):
        return ""


def r2(r):
    m, ev = r["message"], r["evidence"]
    if "é impressa no log" in m or "Segredo impresso no log" in m:
        if ">" in ev or ">" in source_line(r).split("${{")[0] + source_line(r).split("}}")[-1]:
            return F, "alta", "A evidência redireciona a saída para um arquivo (`> arquivo`); nada é impresso no log. A regra considera `echo`/`printf` mesmo com redirecionamento. Ainda é uma credencial gravada em disco, mas isso é outro achado."
        return V, "media", "Segredo/variável impresso pelo script; conferir o mascaramento."
    if "secrets: inherit" in ev:
        return V, "alta", "`secrets: inherit` repassa todos os segredos ao workflow chamado."
    if "no escopo de" in m:
        sens = "valor aparentemente não sensível (região, esquema, bucket)" if re.search(r"REGION|SCHEMA|BUCKET|DATABASE|WAREHOUSE|SSLMODE|PROJECT|HOST|ENDPOINT|URL", ev, re.I) else "credencial"
        return V, "media", f"Segredo em `env` de escopo amplo, visível a todos os steps e Actions de terceiros ({sens}). Risco real baixo, mas o padrão existe."
    if "interpolado direto" in m:
        return V, "media", "Segredo interpolado direto no script em vez de passado por `env:`. É boa prática de hardening; o risco depende do conteúdo do segredo."
    return I, "baixa", ""


def r3(r):
    return I, "media", ("Padrão presente (`pull_request_target` + checkout de `head.sha`), mas o job tem `needs: check-actor-permissions`, "
                        "que falha se o autor não tiver permissão de escrita; os jobs foram conferidos e todos dependem desse gate. "
                        "Avaliar se o gate é suficiente. Os 18 achados são do mesmo workflow.")


BOOL_INPUTS = re.compile(r"!=\s*''|==\s*''")


def r4(r):
    ev = r["evidence"]
    if BOOL_INPUTS.search(ev):
        return F, "alta", "Expressão de comparação: o resultado é `true`/`false`, sem texto controlável pelo atacante."
    if r["location"] == "workflow":
        return V, "media", "`inputs.*` direto no `run:`. Em `workflow_dispatch` só quem tem escrita no repositório dispara, então o risco é baixo, mas o padrão contraria a boa prática (usar `env:`)."
    return V, "media", "`inputs.*` direto no `run:` da Action: o valor vem de quem chama a Action. Risco só se o chamador passar entrada não confiável; o padrão é inseguro."


def s1(r):
    ev, f = r["evidence"], r["file"]
    if re.search(r"127\.0\.0\.1|localhost", ev) or "wait-for-server" in f:
        return F, "alta", "Requisição para a própria máquina (loopback), usada como health check."
    if f.startswith(FIRST_PARTY) or re.search(r"/dist/|\.cjs|\.js$", f):
        return F, "alta" if f.startswith(FIRST_PARTY) else "media", "Cliente HTTP do código empacotado (`@actions/http-client`, `fetch`); a Action precisa chamar a API para funcionar. O destino não é fixo no código."
    if "curl" in ev and "-o" in ev:
        return I, "media", "Download de binário por `curl` com HTTPS forçado; conferir se a integridade é verificada (hash/assinatura)."
    return I, "baixa", "Requisição externa; destino não verificado."


def s2(r):
    ev, f, m = r["evidence"], r["file"], r["message"]
    if "codecov.sh" in f:
        if re.search(r'eval echo \\\$"CC_\$1"|eval echo \\\$\$1\b', ev):
            return F, "media", "Idioma de expansão indireta de variável (`eval echo \\$NOME`) com nomes fixos no próprio script; sem entrada externa."
        return V, "media", "`eval` sobre variável sem aspas (token/nome vindo de entrada da Action); injeção possível se o valor contiver metacaracteres."
    if "new Function" in ev or ev.startswith("Function(") or "`Function`" in m:
        return F, "media", "`Function` em código empacotado de biblioteca (gerador de template/WASM), não na lógica da Action; o fonte avaliado é interno."
    if "execSync" in ev and "setup-ruby" in f:
        return I, "media", "`execSync(cmd)` com comando montado pela Action (instalação do Ruby); a origem das partes do comando não foi rastreada."
    if "on_retry_command" in ev or "bash -c" in ev or "sh -c" in ev:
        return I, "media", "Executa um comando fornecido pelo chamador (função declarada da Action); risco só se o chamador passar entrada não confiável."
    if "docpars" in ev:
        return I, "media", "`eval` da saída do `docopts` sobre `$@` (argumentos da Action); idioma conhecido, mas inseguro se os argumentos não forem confiáveis."
    return I, "baixa", ""


def s3(r):
    ev, m, f = r["evidence"], r["message"], r["file"]
    var = re.search(r"`([^`]+)`", m).group(1)
    if var.startswith("ACTIONS_"):
        return F, "alta", "Variável interna do runner, lida pela biblioteca `@actions/core`/`cache` empacotada; é o uso esperado."
    if var == "PASSWORD_DEPRECATION_NUDGE":
        return F, "alta", "O nome contém PASSWORD, mas é um interruptor de mensagem de depreciação, não uma credencial."
    if var in ("GITHUB_TOKEN", "GIT_AUTH_TOKEN", "CC_TOKEN"):
        return F, "media", f"Leitura de `{var}` para autenticar na API/serviço da própria Action (função declarada). A ferramenta não rastreia para onde o valor vai."
    return I, "baixa", ""


def s4(r):
    ev, f = r["evidence"], r["file"]
    if "process.env" in ev:
        return F, "alta", "Referência a `GITHUB_ENV`/`GITHUB_PATH` em código empacotado de `@actions/core` (`exportVariable`/`addPath`); é o mecanismo usado pelas Actions."
    if "CC_TOKEN=" in ev:
        return I, "media", "Grava `CC_TOKEN` em `GITHUB_ENV`, o que o torna visível aos passos seguintes; a evidência está mascarada e o valor gravado não foi verificado."
    if re.search(r"CMAKE_CXX_COMPILER_LAUNCHER=ccache|CARGO_INCREMENTAL=0|CARGO_HOME=|CC_FORK=|CC_PR=|CACHE_KEY=|NIX_PROFILES=|CRAFT_I18N_DIR=", ev):
        return F, "media", "Escrita de uma configuração de ambiente conhecida ou derivada do contexto do job; não carrega variável de código (`LD_PRELOAD`, `NODE_OPTIONS`...)."
    if "GITHUB_PATH" in ev:
        return F, "media", "Acrescenta ao `PATH` o diretório onde a própria Action instalou as ferramentas (função declarada)."
    return I, "baixa", ""


def s5(r):
    ev = r["evidence"]
    if "--privileged" in ev:
        return V, "media", "`docker run --privileged` existe de fato; pode ser necessário para o emulador (`/dev/kvm`), mas é uma elevação real."
    if r["severity"] == "low":
        return F, "alta" if re.search(r"apt-get|rm -|prune|swap|losetup|chmod|tar|systemctl", ev) else "media", \
            "`sudo` em runner hospedado é o modo normal de instalar pacotes ou liberar espaço; os comandos são fixos e coerentes com a função da Action."
    return I, "baixa", ""


def r5(r):
    ev, m = r["evidence"], r["message"]
    if "Imagem base" in m:
        return V, "alta", "Imagem Docker por tag, não por digest."
    ref = re.search(r"uses:\s*([^@\s]+)@(\S+)", ev)
    if not ref:
        return V, "alta", "Referência sem SHA."
    owner, tag = ref.group(1), ref.group(2)
    if "branch/ref" in m:
        return V, "alta", f"Referência por branch (`{tag}`), que muda a cada commit."
    if owner.startswith(FIRST_PARTY):
        return V, "alta", "Tag em vez de SHA; é uma Action oficial (`actions/`, `github/`), então o risco prático é menor, mas o padrão existe."
    return V, "alta", "Tag em vez de SHA em Action de terceiros, que pode ser movida para outro commit."


HANDLERS = {"R1": r1, "R2": r2, "R3": r3, "R4": r4, "R5": r5, "S1": s1, "S2": s2, "S3": s3, "S4": s4, "S5": s5}


def main():
    path = sys.argv[1]
    with open(path, newline="") as fh:
        rd = csv.DictReader(fh)
        rows = list(rd)
        fields = [c for c in rd.fieldnames if c not in ("pre_classificacao", "confianca", "pre_justificativa")]
    fields += ["pre_classificacao", "confianca", "pre_justificativa"]
    for r in rows:
        c, conf, why = HANDLERS[r["rule"]](r)
        r["pre_classificacao"], r["confianca"], r["pre_justificativa"] = c, conf, why
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    from collections import Counter
    t = Counter((r["rule"], r["pre_classificacao"]) for r in rows)
    for rule in sorted({k[0] for k in t}):
        print(rule, {c: t[(rule, c)] for c in (V, F, I) if t[(rule, c)]})
    print("confiança:", dict(Counter(r["confianca"] for r in rows)))


if __name__ == "__main__":
    main()
