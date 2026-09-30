# atalaiascan — Plano de Execução (v2, comprimido)

**Janela:** 29/09/2026 a ~23/11/2026 (8 semanas), com as últimas semanas até a defesa (dezembro) como folga.
**Dedicação estimada:** 10 a 20 h/semana. Desenvolvimento em par com o Claude, então as etapas são mais curtas que na v1.
**Escrita do TCC:** fora deste plano, já em andamento em paralelo.

## Princípios

1. **Fatia vertical primeiro.** No fim da semana 1 a CLI já roda ponta a ponta com uma regra.
2. **Cada regra e cada detector tem fixture e teste.** As fixtures também servem de base para a validação.
3. **Profundidade da análise de Actions é uma decisão medida, não fixada.** Implementa-se recursão com limite configurável (`--depth N`) e decide-se o padrão com dados (semana 5).
4. **Congelamento de escopo no fim da semana 6.** Depois só correções e avaliação.

## Decisões técnicas propostas

| Tema | Proposta | Motivo |
|---|---|---|
| CLI | `cobra` | Subcomando `analyze` e flags |
| Parser YAML | `gopkg.in/yaml.v3` com `yaml.Node` | Preserva linha e coluna, necessárias ao SARIF |
| Cliente GitHub | `net/http` com `GITHUB_TOKEN` e cache em disco | Rate limit (60 req/h sem token) |
| **SAST com AST** | **tree-sitter** (`smacker/go-tree-sitter`) para bash, JS/TS e Python; `Dockerfile` também | Uma API única para várias linguagens, com consultas declarativas |
| Alternativa ao tree-sitter | `mvdan.cc/sh` (bash) + parser JS em Go puro | Evita cgo, mas exige uma API por linguagem |
| Saída | `fatih/color`, JSON versionado e SARIF 2.1.0 | Conforme a memória do projeto |
| Testes | `testing`, table-driven, `testdata/` | Idiomático |

**Ponto de decisão (semana 1, spike de 2 h):** confirmar que tree-sitter compila e funciona no seu ambiente (usa cgo, então precisa de gcc/clang). Se der problema, usamos a alternativa em Go puro.

**Linguagens das Actions e cobertura de AST:**
- **composite** (`action.yml`): reaproveita o parser YAML e as regras R2/R3/R4 nos passos `run:`; o shell embutido passa pelo AST de bash.
- **node** (JS/TS): AST de JS/TS. É o tipo mais comum.
- **docker**: Dockerfile e entrypoint (bash).
- **Python** e outras: cobertura básica no que couber. O que ficar fora vai para "limitações".

## Estrutura de projeto

```
atalaiascan/
├── cmd/atalaiascan/main.go
├── internal/
│   ├── model/        # Finding, Severity, Location, ActionRef
│   ├── parser/       # módulo 1
│   ├── rules/        # módulo 2 (r1_permissions.go ... r5_actions.go)
│   ├── components/   # módulo 3
│   │   ├── verify.go    # sub-etapa A
│   │   ├── fetch.go     # sub-etapa B (API + cache + recursão por profundidade)
│   │   └── sast/        # sub-etapa C (bash.go, js.go, python.go, docker.go, queries)
│   └── report/       # módulo 4 (terminal, json, sarif)
├── testdata/
└── README.md
```

`model.Finding`: `RuleID`, `Severity`, `Message`, `File`, `Line`, `Col`, `Evidence`, `Reference` (OWASP CICD-SEC-x), `Origin` (workflow ou action + caminho de dependência).

---

## Cronograma

### Semana 1 (29/09 a 05/10) — Base, parser e primeira regra
- Ambiente Go, `go mod`, estrutura, lint (`go vet`, `staticcheck`) e CI mínimo. Um tour rápido de Go conforme a necessidade, junto do código.
- Spike do tree-sitter (decisão acima).
- `model` e CLI `analyze <arquivo|diretório>`.
- Parser YAML completo: triggers (as três formas de `on`), permissions, env, jobs, steps, `uses`/`run`/`with`, referências a `secrets.*`, lista de Actions.
- R1 (permissões) e R5 (Actions sem SHA) ponta a ponta, com saída simples no terminal.
- **Pronto quando:** a CLI lê workflows reais em `testdata/`, extrai tudo com linha/coluna e reporta R1 e R5.

### Semana 2 (06/10 a 12/10) — Motor de Regras completo
- R3 (entradas externas: contextos `github.event.*` controláveis pelo atacante).
- R4 (injeção em `run:` e `github-script`, mais `pull_request_target` com checkout do PR).
- R2 (segredos: `toJSON(secrets)`, echo de segredo, env de escopo amplo, literais óbvios).
- Registro de regras e casos positivos e negativos para cada uma.
- **Pronto quando:** as 5 regras rodam e não geram falsos positivos nas fixtures seguras.

### Semana 3 (13/10 a 19/10) — Componentes: verificação e busca de código
- **A.** Classificação de `ref` (SHA, tag, branch), fonte confiável, visibilidade.
- **B.** Cliente GitHub: resolve o ref, baixa `action.yml` e a árvore de arquivos relevantes, cache em disco, rate limit, 404 e privado, tipo da Action.
- **Recursão:** para Actions composite (e outras que referenciam Actions), resolve as dependências até `--depth N`, com detecção de ciclos e deduplicação por `owner/repo@sha`.
- Testes com `httptest`.
- **Pronto quando:** dado um workflow real, a ferramenta baixa o código das Actions e das dependências até a profundidade escolhida.

### Semana 4 (20/10 a 26/10) — SAST com AST
- Camada de análise sobre tree-sitter: carregar gramática, executar consultas, mapear para `Finding` com posição.
- Detectores: requisições externas (`curl`/`wget`, `fetch`, `http`/`requests`, `curl | sh`), execução dinâmica (`eval`, `exec`, `child_process`, `Function`, `os.system`, `subprocess` com shell), acesso a variáveis sensíveis (`GITHUB_TOKEN`, `process.env.*`, `os.environ`), escrita em `GITHUB_ENV`/`GITHUB_PATH`, permissões elevadas.
- Vantagem do AST: distinguir chamada real de comentário ou string, e rastrear fluxo simples (entrada → `exec`).
- Fixtures de Actions maliciosas simuladas, mais Actions populares como controle de falsos positivos.
- **Pronto quando:** todos os padrões são detectados nas fixtures maliciosas e as Actions oficiais geram poucos alertas.

### Semana 5 (27/10 a 02/11) — Relatório e decisão de profundidade
- Terminal colorido com agrupamento e resumo, JSON versionado e SARIF 2.1.0 validado com o schema oficial. Flags: `--format`, `--output`, `--min-severity`, `--depth`, `--no-fetch`. Código de saída não zero quando houver achados.
- **Experimento de profundidade:** rodar em uma amostra de workflows com `depth` 0, 1, 2, 3... e medir: quantas Actions novas aparecem por nível, quantos achados novos, tempo e uso da API. Com isso definir o padrão e registrar a justificativa para o TCC.
- **Pronto quando:** as 3 saídas funcionam e há uma tabela de profundidade com um valor padrão escolhido.

### Semana 6 (03/11 a 09/11) — Endurecimento e congelamento (v1.0)
- Testes de integração ponta a ponta, casos difíceis (anchors, matrix, reusable workflows, composite locais, Actions em subpasta) e verificação de que não há panics em dezenas de workflows reais.
- Desempenho (busca em paralelo com limite) e README.
- **Pronto quando:** `go test ./...` verde e a v1.0 marcada com tag.

### Semanas 7 e 8 (10/11 a 23/11) — Avaliação em repositórios reais
- Amostra de 20 a 30 repositórios (usa Actions, arquivos públicos, popularidade por stars/forks), com script de coleta e a lista registrada (data e critérios).
- Executar, exportar JSON e consolidar em planilha.
- Validação manual por amostragem para classificar verdadeiros e falsos positivos, por regra.
- Conjunto de referência (vulnerabilidades conhecidas) para o "esperado vs detectado".
- Opcional: comparação com `zizmor` ou `actionlint`.
- **Pronto quando:** tabela de resultados por regra e severidade, com a taxa de falsos positivos estimada, entregue como insumo para a escrita.

### Folga (24/11 até a defesa)
Correções, ajustes de resultados solicitados pela escrita e apoio à demonstração da defesa.

---

## Riscos e mitigação

| Risco | Mitigação |
|---|---|
| tree-sitter/cgo com problema de build | Spike na semana 1; fallback em Go puro |
| AST de várias linguagens é muito trabalho | Priorizar bash e JS/TS (maior cobertura); Python e Docker em nível básico |
| Explosão de Actions na recursão | `--depth`, cache, deduplicação por SHA, ciclos |
| Rate limit da API | Token, cache em disco, execução em lotes |
| Falsos positivos no SAST | Consultas AST precisas, fixtures de controle e medição explícita |

## Cortes possíveis, se apertar (em ordem)

1. Comparação com outra ferramenta.
2. Amostra reduzida para cerca de 15 repositórios.
3. Python e Docker fora do SAST (fica como limitação).
4. SARIF só validado por schema, sem subir no Code Scanning.

**Não cortar:** as 5 regras, a busca de código das Actions e o SAST com AST de bash e JS/TS.

## Checklist

- [ ] S1 Ambiente + parser + R1/R5
- [ ] S2 R2, R3, R4
- [ ] S3 Componentes A/B + recursão por profundidade
- [ ] S4 SAST com AST
- [ ] S5 Relatório + experimento de profundidade
- [ ] S6 Endurecimento + v1.0
- [ ] S7–8 Avaliação em repositórios reais
