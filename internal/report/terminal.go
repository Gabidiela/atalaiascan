// Package report formata os achados para o usuário.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"

	"github.com/fatih/color"
)

// FileResult reúne os achados de um arquivo analisado.
type FileResult struct {
	File     string
	Findings []model.Finding
	Remote   bool // arquivo do código de uma Action, não do repositório analisado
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

// Terminal escreve o relatório legível, colorido por gravidade. Os achados vêm
// primeiro; os pontos de atenção (que pedem confirmação humana) ficam numa
// seção própria.
func Terminal(w io.Writer, results []FileResult) {
	bold := color.New(color.Bold)
	counts, attention := map[model.Severity]int{}, 0

	section := func(title string, want bool) {
		printed := false
		for _, r := range results {
			var fs []model.Finding
			for _, f := range r.Findings {
				if f.Attention == want {
					fs = append(fs, f)
				}
			}
			if len(fs) == 0 {
				continue
			}
			if !printed {
				printed = true
				bold.Fprintf(w, "\n== %s ==\n", title)
			}
			Sort(fs)
			bold.Fprintf(w, "\n%s\n", r.File)
			for _, f := range fs {
				printFinding(w, f)
				if want {
					attention++
				} else {
					counts[f.Severity]++
				}
			}
		}
	}
	section("Achados", false)
	section("Pontos de atenção (confirme manualmente)", true)

	total := 0
	for _, n := range counts {
		total += n
	}
	switch {
	case total == 0 && attention == 0:
		color.New(color.FgGreen, color.Bold).Fprintf(w, "\nNenhum problema encontrado em %d workflow(s).\n", analyzedFiles(results))
		return
	case total == 0:
		color.New(color.FgGreen, color.Bold).Fprintf(w, "\nNenhum achado em %d workflow(s) analisado(s)", analyzedFiles(results))
	default:
		bold.Fprintf(w, "\n%d achado(s) em %d workflow(s) analisado(s): ", total, analyzedFiles(results))
		for _, s := range []model.Severity{model.Critical, model.High, model.Medium, model.Low} {
			if counts[s] > 0 {
				severityColor[s].Fprintf(w, "%d %s ", counts[s], s)
			}
		}
	}
	if attention > 0 {
		color.New(color.FgYellow).Fprintf(w, "; %d ponto(s) de atenção", attention)
	}
	fmt.Fprintln(w)
}

func printFinding(w io.Writer, f model.Finding) {
	dim := color.New(color.Faint)
	severityColor[f.Severity].Fprintf(w, " %-7s", f.Severity)
	fmt.Fprintf(w, " %d:%d  [%s] %s\n", f.Pos.Line, f.Pos.Col, f.RuleID, f.Message)
	if f.Evidence != "" {
		dim.Fprintf(w, "         %s", f.Evidence)
		if f.Reference != "" {
			dim.Fprintf(w, "  (OWASP %s)", f.Reference)
		}
		fmt.Fprintln(w)
	}
	if f.Origin != "" {
		dim.Fprintf(w, "         via %s\n", f.Origin)
	}
}

// ComponentSummary resume o que o Analisador de Componentes processou.
type ComponentSummary struct {
	Total    int
	ByType   map[string]int
	Errors   []string // componentes que não puderam ser obtidos
	Requests int64    // requisições feitas à API do GitHub
}

// Components escreve o resumo das Actions analisadas e os avisos de erro.
func Components(w io.Writer, s ComponentSummary) {
	dim := color.New(color.Faint)
	warn := color.New(color.FgYellow)
	types := make([]string, 0, len(s.ByType))
	for t := range s.ByType {
		types = append(types, t)
	}
	sort.Strings(types)
	parts := make([]string, 0, len(types))
	for _, t := range types {
		parts = append(parts, fmt.Sprintf("%d %s", s.ByType[t], t))
	}
	dim.Fprintf(w, "\nActions analisadas: %d", s.Total)
	if len(parts) > 0 {
		dim.Fprintf(w, " (%s)", strings.Join(parts, ", "))
	}
	dim.Fprintf(w, "; %d requisição(ões) à API\n", s.Requests)
	for _, e := range s.Errors {
		warn.Fprintf(w, "aviso: %s\n", e)
	}
}
