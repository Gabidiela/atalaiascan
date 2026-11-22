package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
)

// Formato SARIF 2.1.0 (OASIS), aceito pelo GitHub Code Scanning.
// Só os campos usados pela ferramenta estão modelados.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID           string          `json:"ruleId"`
	RuleIndex        int             `json:"ruleIndex"`
	Level            string          `json:"level"`
	Message          sarifText       `json:"message"`
	Locations        []sarifLocation `json:"locations"`
	RelatedLocations []sarifLocation `json:"relatedLocations,omitempty"`
	Properties       map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	ID               *int                  `json:"id,omitempty"`
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	Message          *sarifText            `json:"message,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// Severidade padrão de cada regra (0 a 10), usada pelo GitHub para
// classificar os alertas; o nível de cada resultado vem do achado.
var securitySeverity = map[string]string{
	"R1": "5.5", "R2": "7.5", "R3": "9.0", "R4": "8.0", "R5": "5.0",
	"A1": "5.0",
	"S1": "5.0", "S2": "7.5", "S3": "5.0", "S4": "6.0", "S5": "3.0",
}

// sarifLevelOf: pontos de atenção são sempre `warning` (nem `error`, nem `note`).
func sarifLevelOf(f model.Finding) string {
	if f.Attention {
		return "warning"
	}
	return sarifLevel(f.Severity)
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.Critical, model.High:
		return "error"
	case model.Medium:
		return "warning"
	}
	return "note"
}

// sarifURI converte o caminho do arquivo em URI relativa à raiz do
// repositório (o diretório atual), como o Code Scanning espera.
func sarifURI(file string) string {
	if filepath.IsAbs(file) {
		if wd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(wd, file); err == nil && !strings.HasPrefix(rel, "..") {
				file = rel
			}
		}
	}
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(file)), "./")
}

func region(p model.Pos) *sarifRegion {
	r := &sarifRegion{StartLine: max(p.Line, 1)}
	if p.Col > 0 {
		r.StartColumn = p.Col
	}
	return r
}

// SARIF escreve o relatório no formato SARIF 2.1.0. Achados no código de
// Actions remotas são localizados no `uses:` do workflow que levou até eles
// (Entry), com o arquivo da Action como localização relacionada.
func SARIF(w io.Writer, r Report) error {
	ids := RuleIDs()
	index := map[string]int{}
	rules := make([]sarifRule, 0, len(ids))
	for i, id := range ids {
		info := Catalog[id]
		index[id] = i
		rules = append(rules, sarifRule{
			ID:                   id,
			Name:                 info.Name,
			ShortDescription:     sarifText{info.Title},
			FullDescription:      sarifText{info.Description},
			HelpURI:              "https://github.com/Gabidiela/atalaiascan#regras-implementadas",
			DefaultConfiguration: sarifConfig{"warning"},
			Properties: map[string]any{
				"tags":              []string{"security", "ci-cd", strings.ToLower(info.Reference)},
				"security-severity": securitySeverity[id],
			},
		})
	}

	results := []sarifResult{}
	for _, fr := range r.Files {
		Sort(fr.Findings)
		for _, f := range fr.Findings {
			i, ok := index[f.RuleID]
			if !ok {
				return fmt.Errorf("regra %s fora do catálogo", f.RuleID)
			}
			res := sarifResult{
				RuleID:    f.RuleID,
				RuleIndex: i,
				Level:     sarifLevelOf(f),
				Message:   sarifText{f.Message},
				Properties: map[string]any{
					"severity": severityKey(f.Severity),
					"category": categoryKey(f),
					"owasp":    f.Reference,
				},
			}
			if f.Evidence != "" {
				res.Properties["evidence"] = f.Evidence
			}
			if f.Entry == nil {
				res.Locations = []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifact{URI: sarifURI(f.File), URIBaseID: "%SRCROOT%"},
					Region:           region(f.Pos),
				}}}
			} else {
				res.Message.Text = fmt.Sprintf("%s (no código de %s:%d, via %s)", f.Message, f.File, f.Pos.Line, f.Origin)
				res.Properties["origin"] = f.Origin
				res.Locations = []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifact{URI: sarifURI(f.Entry.File), URIBaseID: "%SRCROOT%"},
					Region:           region(f.Entry.Pos),
				}}}
				if f.URL != "" {
					id := 1
					res.RelatedLocations = []sarifLocation{{
						ID: &id,
						PhysicalLocation: sarifPhysicalLocation{
							ArtifactLocation: sarifArtifact{URI: f.URL},
							Region:           region(f.Pos),
						},
						Message: &sarifText{"Código da Action: " + f.File},
					}}
				}
			}
			results = append(results, res)
		}
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "atalaiascan",
				Version:        r.ToolVersion,
				InformationURI: "https://github.com/Gabidiela/atalaiascan",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}
