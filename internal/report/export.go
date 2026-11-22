package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Gabidiela/atalaiascan/internal/model"
)

// SchemaVersion é a versão do formato JSON. Muda quando campos são
// removidos ou mudam de sentido; campos novos não mudam a versão.
const SchemaVersion = "1.0"

// Report reúne o resultado de uma execução para os formatos exportados.
type Report struct {
	ToolVersion string
	Target      string // alvo passado na linha de comando
	Depth       int    // -1 quando a busca das Actions está desligada
	MinSeverity model.Severity
	Files       []FileResult
	Components  []ComponentInfo
	Requests    int64 // requisições feitas à API do GitHub
	Duration    time.Duration
	GeneratedAt time.Time
}

// ComponentInfo descreve uma Action analisada pelo módulo 3.
type ComponentInfo struct {
	Ref        string `json:"ref"`
	Type       string `json:"type,omitempty"`
	SHA        string `json:"sha,omitempty"`
	RefType    string `json:"ref_type"`
	Trusted    bool   `json:"trusted"`
	Visibility string `json:"visibility"`
	Depth      int    `json:"depth"`
	Origin     string `json:"origin"`
	Findings   int    `json:"findings"`
	Error      string `json:"error,omitempty"`
}

// ParseSeverity interpreta um nome de severidade em português ou inglês.
func ParseSeverity(s string) (model.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "baixa", "low":
		return model.Low, nil
	case "media", "média", "medium":
		return model.Medium, nil
	case "alta", "high":
		return model.High, nil
	case "critica", "crítica", "critical":
		return model.Critical, nil
	}
	return 0, fmt.Errorf("severidade desconhecida %q (use baixa, media, alta ou critica)", s)
}

// Filter remove os achados abaixo da severidade mínima.
func Filter(files []FileResult, min model.Severity) []FileResult {
	out := make([]FileResult, 0, len(files))
	for _, fr := range files {
		kept := fr
		kept.Findings = nil
		for _, f := range fr.Findings {
			if f.Severity >= min {
				kept.Findings = append(kept.Findings, f)
			}
		}
		out = append(out, kept)
	}
	return out
}

// severityKey é o nome estável (em inglês) da severidade nos formatos exportados.
func severityKey(s model.Severity) string {
	switch s {
	case model.Low:
		return "low"
	case model.Medium:
		return "medium"
	case model.High:
		return "high"
	case model.Critical:
		return "critical"
	}
	return "unknown"
}

// categoryKey é o nome estável da categoria nos formatos exportados.
func categoryKey(f model.Finding) string {
	if f.Attention {
		return "attention"
	}
	return "finding"
}

// --- JSON ---

type jsonReport struct {
	SchemaVersion string          `json:"schema_version"`
	Tool          jsonTool        `json:"tool"`
	GeneratedAt   string          `json:"generated_at"`
	Target        string          `json:"target"`
	Options       jsonOptions     `json:"options"`
	Summary       jsonSummary     `json:"summary"`
	Findings      []jsonFinding   `json:"findings"`
	Components    []ComponentInfo `json:"components"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonOptions struct {
	Depth       *int   `json:"depth"` // null quando --no-fetch
	MinSeverity string `json:"min_severity"`
}

type jsonSummary struct {
	FilesAnalyzed      int            `json:"files_analyzed"`
	Findings           int            `json:"findings"`
	BySeverity         map[string]int `json:"by_severity"`
	ByRule             map[string]int `json:"by_rule"`
	Components         int            `json:"components"`
	ComponentsByDepth  map[string]int `json:"components_by_depth"`
	ComponentErrors    int            `json:"component_errors"`
	APIRequests        int64          `json:"api_requests"`
	DurationMillis     int64          `json:"duration_ms"`
	FindingsFromAction int            `json:"findings_in_actions"`
	ByCategory         map[string]int `json:"by_category"`
}

type jsonFinding struct {
	RuleID    string        `json:"rule_id"`
	Severity  string        `json:"severity"`
	Message   string        `json:"message"`
	File      string        `json:"file"`
	Line      int           `json:"line"`
	Column    int           `json:"column"`
	Category  string        `json:"category"` // "finding" ou "attention"
	Evidence  string        `json:"evidence,omitempty"`
	Reference string        `json:"owasp,omitempty"`
	Origin    string        `json:"origin,omitempty"`
	Entry     *jsonLocation `json:"entry,omitempty"`
	URL       string        `json:"url,omitempty"`
}

type jsonLocation struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// analyzedFiles conta os workflows analisados (os arquivos de Actions não contam).
func analyzedFiles(files []FileResult) int {
	n := 0
	for _, fr := range files {
		if !fr.Remote {
			n++
		}
	}
	return n
}

// JSON escreve o relatório no formato JSON versionado.
func JSON(w io.Writer, r Report) error {
	out := jsonReport{
		SchemaVersion: SchemaVersion,
		Tool:          jsonTool{"atalaiascan", r.ToolVersion},
		GeneratedAt:   r.GeneratedAt.UTC().Format(time.RFC3339),
		Target:        r.Target,
		Options:       jsonOptions{MinSeverity: severityKey(r.MinSeverity)},
		Summary: jsonSummary{
			FilesAnalyzed:     analyzedFiles(r.Files),
			BySeverity:        map[string]int{},
			ByRule:            map[string]int{},
			ByCategory:        map[string]int{"finding": 0, "attention": 0},
			Components:        len(r.Components),
			ComponentsByDepth: map[string]int{},
			APIRequests:       r.Requests,
			DurationMillis:    r.Duration.Milliseconds(),
		},
		Findings:   []jsonFinding{},
		Components: r.Components,
	}
	if out.Components == nil {
		out.Components = []ComponentInfo{}
	}
	if r.Depth >= 0 {
		d := r.Depth
		out.Options.Depth = &d
	}
	for _, c := range r.Components {
		out.Summary.ComponentsByDepth[fmt.Sprint(c.Depth)]++
		if c.Error != "" {
			out.Summary.ComponentErrors++
		}
	}
	for _, fr := range r.Files {
		Sort(fr.Findings)
		for _, f := range fr.Findings {
			jf := jsonFinding{
				RuleID: f.RuleID, Severity: severityKey(f.Severity), Message: f.Message,
				File: f.File, Line: f.Pos.Line, Column: f.Pos.Col,
				Category: categoryKey(f), Evidence: f.Evidence, Reference: f.Reference, Origin: f.Origin, URL: f.URL,
			}
			if f.Entry != nil {
				jf.Entry = &jsonLocation{f.Entry.File, f.Entry.Pos.Line, f.Entry.Pos.Col}
				out.Summary.FindingsFromAction++
			}
			out.Findings = append(out.Findings, jf)
			out.Summary.Findings++
			out.Summary.BySeverity[jf.Severity]++
			out.Summary.ByRule[f.RuleID]++
			out.Summary.ByCategory[jf.Category]++
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
