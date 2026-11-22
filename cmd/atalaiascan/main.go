package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Gabidiela/atalaiascan/internal/components"
	"github.com/Gabidiela/atalaiascan/internal/components/sast"
	"github.com/Gabidiela/atalaiascan/internal/parser"
	"github.com/Gabidiela/atalaiascan/internal/report"
	"github.com/Gabidiela/atalaiascan/internal/rules"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// Códigos de saída: 0 sem achados, 1 com achados, 2 erro de execução.
const (
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executa a CLI com os argumentos dados e devolve o código de saída.
func run(args []string, stdout, stderr io.Writer) int {
	root := &cobra.Command{
		Use:           "atalaiascan",
		Short:         "Analisador de segurança para pipelines do GitHub Actions",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(analyzeCmd())
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	if err := root.Execute(); err != nil {
		var ee *exitCodeError
		if errors.As(err, &ee) {
			return ee.code
		}
		fmt.Fprintln(stderr, "erro:", err)
		return exitError
	}
	return 0
}

// exitCodeError carrega um código de saída sem mensagem adicional.
type exitCodeError struct{ code int }

func (e *exitCodeError) Error() string { return fmt.Sprintf("saída %d", e.code) }

// version é definida na compilação: -ldflags "-X main.version=v1.0.0".
var version = "dev"

func analyzeCmd() *cobra.Command {
	var (
		depth       int
		noFetch     bool
		cacheDir    string
		format      string
		output      string
		minSeverity string
		apiURL      string
	)
	cmd := &cobra.Command{
		Use:   "analyze <workflow.yml | diretório>",
		Short: "Analisa um workflow ou todos os workflows de um repositório",
		Long: "Analisa um arquivo de workflow, ou um diretório. Se o diretório contiver " +
			".github/workflows, apenas essa pasta é analisada.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			minSev, err := report.ParseSeverity(minSeverity)
			if err != nil {
				return err
			}
			if format != "terminal" && format != "json" && format != "sarif" {
				return fmt.Errorf("formato desconhecido %q (use terminal, json ou sarif)", format)
			}
			files, err := collectFiles(args[0])
			if err != nil {
				return err
			}
			if len(files) == 0 {
				return fmt.Errorf("nenhum arquivo .yml/.yaml encontrado em %s", args[0])
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			start := time.Now()

			var resolver *components.Resolver
			var client *components.Client
			if !noFetch {
				client = components.NewClient(os.Getenv("GITHUB_TOKEN"))
				client.BaseURL = apiURL
				resolver = components.NewResolver(&components.Fetcher{
					Client: client, Dir: cacheDir, RefTTL: 24 * time.Hour,
				}, depth)
			}

			// Módulos 1 e 2 em todos os workflows; depois o módulo 3 de uma vez,
			// para que Actions comuns sejam buscadas uma única vez e em paralelo.
			var wfResults []report.FileResult
			var roots []components.Root
			failed := false
			for _, f := range files {
				wf, err := parser.ParseFile(f)
				if err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "erro:", err)
					failed = true
					continue
				}
				res := rules.Run(wf, rules.Default())
				wfResults = append(wfResults, report.FileResult{File: f, Findings: res.Findings})
				roots = append(roots, components.Root{File: f, RepoDir: repoRoot(f), Refs: res.Actions})
			}
			var byRoot map[string][]*components.Component
			if resolver != nil {
				byRoot = map[string][]*components.Component{}
				for _, c := range resolver.ResolveAll(ctx, roots) {
					byRoot[c.Chain[0]] = append(byRoot[c.Chain[0]], c)
				}
			}
			var results []report.FileResult
			var comps []report.ComponentInfo
			for i := range wfResults {
				fr := &wfResults[i]
				deps, infos := componentResults(byRoot[fr.File], fr)
				comps = append(comps, infos...)
				results = append(results, *fr)
				results = append(results, deps...)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			results = report.Filter(results, minSev)

			rep := report.Report{
				ToolVersion: version,
				Target:      args[0],
				Depth:       -1,
				MinSeverity: minSev,
				Files:       results,
				Components:  comps,
				Duration:    time.Since(start),
				GeneratedAt: time.Now(),
			}
			if resolver != nil {
				rep.Depth = depth
				rep.Requests = client.Requests()
			}

			out := cmd.OutOrStdout()
			if output != "" {
				fh, err := os.Create(output)
				if err != nil {
					return err
				}
				defer fh.Close()
				out = fh
				color.NoColor = true
			}
			switch format {
			case "json":
				err = report.JSON(out, rep)
			case "sarif":
				err = report.SARIF(out, rep)
			default:
				report.Terminal(out, results)
			}
			if err != nil {
				return err
			}
			if resolver != nil {
				report.Components(cmd.ErrOrStderr(), summarize(comps, rep.Requests))
			}

			if failed {
				return &exitCodeError{exitError}
			}
			for _, r := range results {
				for _, f := range r.Findings {
					if !f.Attention { // pontos de atenção não quebram o pipeline
						return &exitCodeError{exitFindings}
					}
				}
			}
			return nil
		},
	}
	// Padrão definido no experimento de profundidade (docs/experimento-profundidade.md).
	cmd.Flags().IntVar(&depth, "depth", 1,
		"níveis de dependências das Actions a analisar (0 = só as referenciadas pelo workflow)")
	cmd.Flags().BoolVar(&noFetch, "no-fetch", false,
		"não consulta a API do GitHub: analisa apenas a configuração dos workflows")
	cmd.Flags().StringVar(&cacheDir, "cache-dir", components.DefaultCacheDir(),
		"diretório do cache das Actions baixadas")
	cmd.Flags().StringVarP(&format, "format", "f", "terminal", "formato da saída: terminal, json ou sarif")
	cmd.Flags().StringVarP(&output, "output", "o", "", "grava o relatório neste arquivo em vez da saída padrão")
	cmd.Flags().StringVar(&apiURL, "api-url", "https://api.github.com",
		"URL da API do GitHub (ex.: https://github.empresa.com/api/v3 no GitHub Enterprise Server)")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "baixa",
		"omite achados abaixo desta severidade (baixa, media, alta, critica); também vale para o código de saída")
	return cmd
}

// componentResults separa os achados dos componentes: os que apontam para o
// próprio workflow (ex.: Action inacessível) vão para wf; os demais são
// agrupados pelo arquivo da Action. Devolve também o resumo de cada componente.
func componentResults(cs []*components.Component, wf *report.FileResult) ([]report.FileResult, []report.ComponentInfo) {
	var out []report.FileResult
	var infos []report.ComponentInfo
	byFile := map[string]int{}
	for _, c := range cs {
		fs := append(c.Findings(), sast.AnalyzeComponent(c)...)
		info := report.ComponentInfo{
			Ref: c.Label(), Type: c.Type, SHA: c.SHA, RefType: c.RefType.String(),
			Trusted: c.Trusted, Visibility: c.Visibility.String(), Depth: c.Depth,
			Origin: c.Origin(), Findings: len(fs),
		}
		if c.Err != nil {
			info.Error = c.Err.Error()
		}
		infos = append(infos, info)
		for _, f := range fs {
			if f.File == wf.File {
				wf.Findings = append(wf.Findings, f)
				continue
			}
			i, ok := byFile[f.File]
			if !ok {
				i = len(out)
				byFile[f.File] = i
				out = append(out, report.FileResult{File: f.File, Remote: true})
			}
			out[i].Findings = append(out[i].Findings, f)
		}
	}
	return out, infos
}

func summarize(cs []report.ComponentInfo, requests int64) report.ComponentSummary {
	s := report.ComponentSummary{ByType: map[string]int{}, Requests: requests}
	for _, c := range cs {
		s.Total++
		if c.Error != "" {
			s.Errors = append(s.Errors, fmt.Sprintf("%s: %s", c.Origin, c.Error))
			continue
		}
		s.ByType[c.Type]++
	}
	return s
}

// collectFiles resolve o alvo em uma lista de arquivos de workflow.
func collectFiles(target string) ([]string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{target}, nil
	}
	if wfDir := filepath.Join(target, ".github", "workflows"); isDir(wfDir) {
		target = wfDir
	}
	var files []string
	err = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(p)); ext == ".yml" || ext == ".yaml" {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

// repoRoot devolve a raiz do repositório de um workflow: o diretório mais
// próximo, acima do arquivo, que contém `.github`. Vazio se não houver.
func repoRoot(file string) string {
	abs, err := filepath.Abs(file)
	if err != nil {
		return ""
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		if isDir(filepath.Join(dir, ".github")) {
			if rel, err := filepath.Rel(mustGetwd(), dir); err == nil && !strings.HasPrefix(rel, "..") {
				return rel // caminho relativo, como os demais arquivos do relatório
			}
			return dir
		}
		if filepath.Dir(dir) == dir {
			return ""
		}
	}
}

func mustGetwd() string {
	wd, _ := os.Getwd()
	return wd
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}
