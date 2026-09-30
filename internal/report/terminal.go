// Package report formata os achados para o usuário.
package report

import (
	"fmt"
	"io"
	"sort"

	"github.com/Gabidiela/atalaiascan/internal/model"

	"github.com/fatih/color"
)

// FileResult reúne os achados de um arquivo analisado.
type FileResult struct {
	File     string
	Findings []model.Finding
}

var severityColor = map[model.Severity]*color.Color{
	model.Critical: color.New(color.FgWhite, color.BgRed, color.Bold),
	model.High:     color.New(color.FgRed, color.Bold),
	model.Medium:   color.New(color.FgYellow, color.Bold),
	model.Low:      color.New(color.FgCyan),
}

// Sort ordena os achados por gravidade (maior primeiro) e posição.
func Sort(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Pos.Line != b.Pos.Line {
			return a.Pos.Line < b.Pos.Line
		}
		return a.Pos.Col < b.Pos.Col
	})
}

// Terminal escreve o relatório legível, colorido por gravidade.
func Terminal(w io.Writer, results []FileResult) {
	bold := color.New(color.Bold)
	dim := color.New(color.Faint)
	counts := map[model.Severity]int{}

	for _, r := range results {
		if len(r.Findings) == 0 {
			continue
		}
		Sort(r.Findings)
		bold.Fprintf(w, "\n%s\n", r.File)
		for _, f := range r.Findings {
			counts[f.Severity]++
			severityColor[f.Severity].Fprintf(w, " %-7s", f.Severity)
			fmt.Fprintf(w, " %d:%d  [%s] %s\n", f.Pos.Line, f.Pos.Col, f.RuleID, f.Message)
			if f.Evidence != "" {
				dim.Fprintf(w, "         %s", f.Evidence)
				if f.Reference != "" {
					dim.Fprintf(w, "  (OWASP %s)", f.Reference)
				}
				fmt.Fprintln(w)
			}
		}
	}

	total := 0
	for _, n := range counts {
		total += n
	}
	if total == 0 {
		color.New(color.FgGreen, color.Bold).Fprintf(w, "\nNenhum problema encontrado em %d arquivo(s).\n", len(results))
		return
	}
	bold.Fprintf(w, "\n%d problema(s) em %d arquivo(s): ", total, len(results))
	for _, s := range []model.Severity{model.Critical, model.High, model.Medium, model.Low} {
		if counts[s] > 0 {
			severityColor[s].Fprintf(w, "%d %s ", counts[s], s)
		}
	}
	fmt.Fprintln(w)
}
