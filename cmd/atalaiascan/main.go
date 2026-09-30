package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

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
	return &cobra.Command{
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

			var results []report.FileResult
			failed := false
			for _, f := range files {
				wf, err := parser.ParseFile(f)
				if err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "erro:", err)
					failed = true
					continue
				}
				res := rules.Run(wf, rules.Default())
				results = append(results, report.FileResult{File: f, Findings: res.Findings})
			}

			report.Terminal(cmd.OutOrStdout(), results)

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
