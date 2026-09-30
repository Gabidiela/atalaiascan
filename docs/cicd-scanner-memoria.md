# atalaiascan — Memória do Projeto

## Contexto Geral

**Trabalho:** TCC II — Bacharelado em Sistemas de Informação  
**Instituição:** Instituto Federal de Educação, Ciência e Tecnologia da Bahia (IFBA), Campus Vitória da Conquista  
**Discente:** Gabriela Carrera Gomes Dutra  
**Orientador:** Prof. Stenio Longo Araújo  
**Linha de pesquisa:** Infraestrutura de Ambientes Computacionais  

---

## O Problema

As ferramentas existentes para análise de segurança em pipelines de CI/CD restringem-se à detecção de problemas de configuração nos arquivos de workflow, sem inspecionar o código-fonte das Actions externas referenciadas. Uma Action comprometida pode introduzir vulnerabilidades silenciosas em qualquer pipeline que a utilize, representando um risco concreto à cadeia de suprimentos de software.

---

## Objetivo Geral

Desenvolver uma ferramenta de linha de comando (CLI), em linguagem **Go**, para a detecção automatizada de vulnerabilidades em pipelines de CI/CD do **GitHub Actions**, capaz de analisar de forma integrada tanto as configurações dos arquivos de workflow quanto o código-fonte das Actions externas neles referenciadas.

---

## Objetivos Específicos

- Investigar na literatura vulnerabilidades e falhas de configuração recorrentes em pipelines de CI/CD, incluindo riscos associados aos componentes executados em suas etapas
- Desenvolver uma ferramenta CLI capaz de analisar pipelines de CI/CD e os componentes utilizados em suas etapas, identificando de forma automatizada configurações inseguras e possíveis vulnerabilidades
- Avaliar a capacidade da ferramenta em identificar vulnerabilidades mediante sua aplicação em repositórios públicos reais do GitHub

---

## Especificações Técnicas

| Item | Escolha |
|---|---|
| Linguagem | Go (Golang) |
| Plataforma analisada | GitHub Actions |
| Formato de entrada | Arquivos YAML de workflow |
| API externa | GitHub API (busca de código-fonte de Actions) |
| Saída terminal | Colorida, classificada por severidade |
| Saída exportável | JSON / SARIF |
| Avaliação | Repositórios públicos reais do GitHub |
| Editor | Visual Studio Code |
| SO de desenvolvimento | macOS |

---

## Arquitetura da Ferramenta

A ferramenta é composta por **4 módulos sequenciais**:

### 1. Parser YAML
- Lê o arquivo de workflow `.yml`
- Estrutura seus elementos em uma estrutura de dados navegável
- Extrai: jobs, steps, permissões, segredos, triggers e Actions referenciadas

### 2. Motor de Regras
Aplica 5 regras de segurança sequencialmente sobre a estrutura parsed:

| Regra | Descrição |
|---|---|
| R1. Permissões | Token com escopo mínimo necessário? |
| R2. Segredos | Segredos expostos em logs ou variáveis? |
| R3. Entradas externas | Uso inseguro de `${{ github.event }}` ou inputs? |
| R4. Injeção de código | `run:` com entradas não sanitizadas? |
| R5. Actions externas | `uses:` sem hash fixo? Coleta Actions para o módulo 3 |

> A regra R5 tem função dupla: sinaliza Actions sem hash como vulnerabilidade e alimenta o Analisador de Componentes com a lista de Actions a analisar.

### 3. Analisador de Componentes
Recebe as Actions identificadas pelo Motor de Regras e as analisa em 3 sub-etapas sequenciais:

**A. Verificação básica**
- Versão ou hash fixado?
- Fonte confiável?
- Action pública ou privada?

**B. Busca de código-fonte**
- Recupera o repositório da Action via API do GitHub

**C. Análise estática (SAST)**
- Requisições externas suspeitas (`curl`, `wget`)
- Execução dinâmica de código (`eval`, `exec`)
- Acesso a variáveis de ambiente sensíveis
- Escrita em `GITHUB_ENV` / `GITHUB_PATH`
- Permissões elevadas no código da Action

### 4. Gerador de Relatório
- Consolida os resultados de todos os módulos anteriores
- Classifica por severidade: **Crítica**, **Alta**, **Média**, **Baixa**
- Formatos de saída:
  - Terminal colorido (humano-legível)
  - JSON / SARIF (exportável, para integração com outras ferramentas)

---

## Fluxo de Dados

```
Usuário
  │
  ▼
atalaiascan analyze workflow.yml
  │
  ▼
[1] Parser YAML
  │  estrutura parsed
  ▼
[2] Motor de Regras
  │  vulnerabilidades (YAML) + Actions identificadas
  ▼
[3] Analisador de Componentes
  │  A → B → C
  │  vulnerabilidades (Actions)
  │  ↕ GitHub API (requisição/código-fonte)
  ▼
[4] Gerador de Relatório
  │
  ├── Terminal (colorido por severidade)
  └── JSON / SARIF (exportável)
```

---

## Vulnerabilidades Detectadas

Com base na literatura e no OWASP Top 10 CI/CD Security Risks, a ferramenta cobre as seguintes categorias:

| Categoria | Exemplos |
|---|---|
| Permissões excessivas | `permissions: write-all`, tokens sem escopo mínimo |
| Segredos expostos | Secrets logados, expostos em `env:` ou `run:` |
| Entradas não confiáveis | `${{ github.event.issue.title }}` em `run:` |
| Injeção de código | Inputs não sanitizados em comandos shell |
| Actions sem fixação | `uses: actions/checkout@v3` sem hash SHA |
| Código suspeito em Actions | `eval`, `curl` para domínios externos, escrita em `GITHUB_ENV` |

---

## Critério de Avaliação

A ferramenta será aplicada em repositórios públicos reais do GitHub, selecionados com base em:
- Utilização do GitHub Actions
- Disponibilidade pública dos arquivos de configuração
- Popularidade (número de stars / forks)

Os resultados serão analisados comparando as vulnerabilidades esperadas com as efetivamente detectadas.

---

## Referências Principais

### Artigos
- BENEDETTI; VERDERAME; MERLO (2022) — Avaliação automática de segurança em GitHub Actions
- DELICHEH; MENS (2024) — Mitigação de problemas em GitHub Actions
- DHANDAPANI (2025) — Segurança da cadeia de suprimentos via modelagem de ameaças em CI/CD
- FARES; GAMAGE; BAUDRY (2026) — Análise de scanners de segurança para GitHub Actions
- FREITAS; ROCHA (2024) — GASH, ferramenta de detecção de smells em GitHub Actions
- JABBARI et al. (2016) — Definição de DevOps
- KOISHYBAYEV et al. (2022) — Caracterização de segurança em workflows CI do GitHub
- MOYÓN et al. (2020) — Integração de padrões de segurança em pipelines DevOps
- MURALEE et al. (2023) — ARGUS, análise estática em GitHub Actions
- RAMAJ et al. (2024) — DevSecOps em infraestruturas críticas
- RIGGIO; PAUTASSO (2025) — Estudo empírico de misconfigurações em GitHub Workflows

### Livros
- CHESS; WEST (2007) — Secure Programming with Static Analysis
- HINTZBERGEN et al. (2018) — Fundamentos de Segurança da Informação
- HUMBLE; FARLEY (2010) — Continuous Delivery
- KIM et al. (2018) — Manual de DevOps
- VALENTE (2020) — Engenharia de Software Moderna

### Documentações / Padrões
- OWASP Top 10 CI/CD Security Risks (2022)
- OWASP Top 10:2025

---

## Estado Atual do Projeto

- [x] TCC I concluído e apresentado
- [x] Artigo escrito (Introdução, Objetivos, Metodologia, Trabalhos Relacionados, Fundamentação Teórica, Cronograma)
- [x] Arquitetura da ferramenta definida
- [ ] Ambiente de desenvolvimento configurado
- [ ] Implementação do Parser YAML
- [ ] Implementação do Motor de Regras
- [ ] Implementação do Analisador de Componentes
- [ ] Implementação do Gerador de Relatório
- [ ] Testes e validação
- [ ] Avaliação em repositórios reais
- [ ] Redação dos capítulos finais (Resultados e Conclusão)
- [ ] Defesa do TCC II

---

## Próximos Passos Imediatos

1. Configurar o ambiente de desenvolvimento (Go + VS Code + extensão Go)
2. Criar a estrutura do projeto em Go
3. Iniciar a implementação pelo Parser YAML

---

*Documento gerado em setembro de 2026.*
