package main

import (
	"errors"
	"fmt"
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

	"github.com/spf13/cobra"
)

// Códigos de saída: 0 sem achados, 1 com achados, 2 erro de execução.
const (
	exitFindings = 1
	exitError    = 2
)

func main() {
	root := &cobra.Command{
		Use:           "atalaiascan",
		Short:         "Analisador de segurança para pipelines do GitHub Actions",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(analyzeCmd())

	if err := root.Execute(); err != nil {
		var ee *exitCodeError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(exitError)
	}
}

// exitCodeError carrega um código de saída sem mensagem adicional.
type exitCodeError struct{ code int }

func (e *exitCodeError) Error() string { return fmt.Sprintf("saída %d", e.code) }

func analyzeCmd() *cobra.Command {
	var (
		depth    int
		noFetch  bool
		cacheDir string
	)
	cmd := &cobra.Command{
		Use:   "analyze <workflow.yml | diretório>",
		Short: "Analisa um workflow ou todos os workflows de um repositório",
		Long: "Analisa um arquivo de workflow, ou um diretório. Se o diretório contiver " +
			".github/workflows, apenas essa pasta é analisada.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := collectFiles(args[0])
			if err != nil {
				return err
			}
			if len(files) == 0 {
				return fmt.Errorf("nenhum arquivo .yml/.yaml encontrado em %s", args[0])
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()

			var resolver *components.Resolver
			var client *components.Client
			if !noFetch {
				client = components.NewClient(os.Getenv("GITHUB_TOKEN"))
				resolver = components.NewResolver(&components.Fetcher{
					Client: client, Dir: cacheDir, RefTTL: 24 * time.Hour,
				}, depth)
			}

			var results []report.FileResult
			var comps []*components.Component
			failed := false
			for _, f := range files {
				wf, err := parser.ParseFile(f)
				if err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "erro:", err)
					failed = true
					continue
				}
				res := rules.Run(wf, rules.Default())
				fr := report.FileResult{File: f, Findings: res.Findings}
				var deps []report.FileResult
				if resolver != nil {
					cs := resolver.Resolve(ctx, f, res.Actions)
					comps = append(comps, cs...)
					deps = componentResults(cs, &fr)
				}
				results = append(results, fr)
				results = append(results, deps...)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}

			report.Terminal(cmd.OutOrStdout(), results)
			if resolver != nil {
				report.Components(cmd.ErrOrStderr(), summarize(comps, client.Requests()))
			}

			if failed {
				return &exitCodeError{exitError}
			}
			for _, r := range results {
				if len(r.Findings) > 0 {
					return &exitCodeError{exitFindings}
				}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&depth, "depth", 1,
		"níveis de dependências das Actions a analisar (0 = só as referenciadas pelo workflow)")
	cmd.Flags().BoolVar(&noFetch, "no-fetch", false,
		"não consulta a API do GitHub: analisa apenas a configuração dos workflows")
	cmd.Flags().StringVar(&cacheDir, "cache-dir", components.DefaultCacheDir(),
		"diretório do cache das Actions baixadas")
	return cmd
}

// componentResults separa os achados dos componentes: os que apontam para o
// próprio workflow (ex.: Action inacessível) vão para wf; os demais são
// agrupados pelo arquivo da Action.
func componentResults(cs []*components.Component, wf *report.FileResult) []report.FileResult {
	var out []report.FileResult
	byFile := map[string]int{}
	for _, c := range cs {
		for _, f := range append(c.Findings(), sast.AnalyzeComponent(c)...) {
			if f.File == wf.File {
				wf.Findings = append(wf.Findings, f)
				continue
			}
			i, ok := byFile[f.File]
			if !ok {
				i = len(out)
				byFile[f.File] = i
				out = append(out, report.FileResult{File: f.File})
			}
			out[i].Findings = append(out[i].Findings, f)
		}
	}
	return out
}

func summarize(cs []*components.Component, requests int64) report.ComponentSummary {
	s := report.ComponentSummary{ByType: map[string]int{}, Requests: requests}
	for _, c := range cs {
		s.Total++
		if c.Err != nil {
			s.Errors = append(s.Errors, fmt.Sprintf("%s: %v", c.Origin(), c.Err))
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

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}
