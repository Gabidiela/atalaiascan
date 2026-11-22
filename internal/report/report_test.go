package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Gabidiela/atalaiascan/internal/model"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// sample tem um achado local, um no código de uma Action (com Entry e URL)
// e um de severidade baixa.
func sample() Report {
	return Report{
		ToolVersion: "test",
		Target:      ".github/workflows",
		Depth:       1,
		MinSeverity: model.Low,
		Files: []FileResult{
			{File: ".github/workflows/ci.yml", Findings: []model.Finding{
				{RuleID: "R5", Severity: model.Medium, Message: "tag", File: ".github/workflows/ci.yml",
					Pos: model.Pos{Line: 8, Col: 15}, Evidence: "uses: org/a@v1", Reference: "CICD-SEC-3"},
				{RuleID: "R1", Severity: model.Low, Message: "escrita", File: ".github/workflows/ci.yml",
					Pos: model.Pos{Line: 3, Col: 3}, Reference: "CICD-SEC-5"},
			}},
			{File: "org/a@aaaaaaa/dist/index.js", Remote: true, Findings: []model.Finding{
				{RuleID: "S2", Severity: model.High, Message: "eval", File: "org/a@aaaaaaa/dist/index.js",
					Pos: model.Pos{Line: 11, Col: 3}, Evidence: "eval(x)", Reference: "CICD-SEC-4",
					Origin: ".github/workflows/ci.yml → org/a@v1",
					Entry:  &model.Location{File: ".github/workflows/ci.yml", Pos: model.Pos{Line: 8, Col: 15}},
					URL:    "https://github.com/org/a/blob/" + strings.Repeat("a", 40) + "/dist/index.js#L11"},
			}},
		},
		Components: []ComponentInfo{
			{Ref: "org/a@v1", Type: "node", SHA: strings.Repeat("a", 40), RefType: "tag", Visibility: "pública", Depth: 0, Findings: 1},
			{Ref: "org/b@main", RefType: "desconhecido", Visibility: "inacessível", Depth: 1, Error: "não encontrado"},
		},
		Requests:    6,
		Duration:    1500 * time.Millisecond,
		GeneratedAt: time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC),
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido: %v\n%s", err, buf.String())
	}
	if got["schema_version"] != SchemaVersion || got["generated_at"] != "2026-11-02T12:00:00Z" {
		t.Errorf("cabeçalho = %v %v", got["schema_version"], got["generated_at"])
	}
	sum := got["summary"].(map[string]any)
	want := map[string]any{
		"files_analyzed": 1.0, "findings": 3.0, "components": 2.0, "component_errors": 1.0,
		"api_requests": 6.0, "duration_ms": 1500.0, "findings_in_actions": 1.0,
	}
	for k, v := range want {
		if sum[k] != v {
			t.Errorf("summary.%s = %v, quer %v", k, sum[k], v)
		}
	}
	if bs := sum["by_severity"].(map[string]any); bs["high"] != 1.0 || bs["medium"] != 1.0 || bs["low"] != 1.0 {
		t.Errorf("by_severity = %v", bs)
	}
	if bd := sum["components_by_depth"].(map[string]any); bd["0"] != 1.0 || bd["1"] != 1.0 {
		t.Errorf("components_by_depth = %v", bd)
	}
	fs := got["findings"].([]any)
	// Ordenados por severidade dentro de cada arquivo: R5 (média) antes de R1 (baixa).
	if fs[0].(map[string]any)["rule_id"] != "R5" || fs[1].(map[string]any)["rule_id"] != "R1" {
		t.Errorf("ordem dos achados = %v", fs)
	}
	remote := fs[2].(map[string]any)
	if remote["entry"].(map[string]any)["line"] != 8.0 || !strings.HasSuffix(remote["url"].(string), "#L11") {
		t.Errorf("achado remoto = %v", remote)
	}
	if got["options"].(map[string]any)["depth"] != 1.0 {
		t.Errorf("options = %v", got["options"])
	}
}

func TestJSONNoFetch(t *testing.T) {
	r := sample()
	r.Depth, r.Components, r.Files = -1, nil, nil
	var buf bytes.Buffer
	if err := JSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	// Listas vazias, não null, e depth null quando a busca está desligada.
	for _, s := range []string{`"findings": []`, `"components": []`, `"depth": null`} {
		if !strings.Contains(buf.String(), s) {
			t.Errorf("faltou %s em:\n%s", s, buf.String())
		}
	}
}

// TestSARIFSchema valida a saída contra o schema oficial do SARIF 2.1.0 (OASIS).
func TestSARIFSchema(t *testing.T) {
	schemaFile := filepath.Join("..", "..", "testdata", "sarif", "sarif-schema-2.1.0.json")
	c := jsonschema.NewCompiler()
	sch, err := c.Compile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}

	for name, r := range map[string]Report{"com achados": sample(), "vazio": {ToolVersion: "test", Depth: -1}} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := SARIF(&buf, r); err != nil {
				t.Fatal(err)
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if err := sch.Validate(doc); err != nil {
				t.Errorf("SARIF fora do schema: %v\n%s", err, buf.String())
			}
		})
	}

	// Controle: o validador rejeita um SARIF inválido.
	var buf bytes.Buffer
	SARIF(&buf, sample())
	bad := strings.Replace(buf.String(), `"level": "error"`, `"level": "fatal"`, 1)
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(bad))
	if sch.Validate(doc) == nil {
		t.Error("o validador aceitou level inválido")
	}
}

func TestSARIFLocations(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != len(Catalog) {
		t.Errorf("regras = %d, quer %d", len(run.Tool.Driver.Rules), len(Catalog))
	}
	res := run.Results
	if len(res) != 3 {
		t.Fatalf("resultados = %d", len(res))
	}
	for _, r := range res {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex de %s aponta para %s", r.RuleID, run.Tool.Driver.Rules[r.RuleIndex].ID)
		}
	}
	// O achado da Action aparece no `uses:` do workflow, com o código remoto relacionado.
	remote := res[2]
	loc := remote.Locations[0].PhysicalLocation
	if remote.Level != "error" || loc.ArtifactLocation.URI != ".github/workflows/ci.yml" || loc.Region.StartLine != 8 {
		t.Errorf("localização = %+v (%s)", loc, remote.Level)
	}
	if len(remote.RelatedLocations) != 1 || !strings.HasPrefix(remote.RelatedLocations[0].PhysicalLocation.ArtifactLocation.URI, "https://github.com/org/a/blob/") {
		t.Errorf("relacionadas = %+v", remote.RelatedLocations)
	}
	if res[1].Level != "note" {
		t.Errorf("nível de achado baixo = %s", res[1].Level)
	}
}

func TestSARIFURI(t *testing.T) {
	wd, _ := os.Getwd()
	cases := map[string]string{
		"./.github/workflows/ci.yml":                       ".github/workflows/ci.yml",
		filepath.Join(wd, ".github", "workflows", "x.yml"): ".github/workflows/x.yml",
	}
	for in, want := range cases {
		if got := sarifURI(in); got != want {
			t.Errorf("sarifURI(%q) = %q, quer %q", in, got, want)
		}
	}
}

func TestFilterAndParseSeverity(t *testing.T) {
	min, err := ParseSeverity("média")
	if err != nil || min != model.Medium {
		t.Fatalf("ParseSeverity = %v %v", min, err)
	}
	if _, err := ParseSeverity("urgente"); err == nil {
		t.Error("severidade inválida aceita")
	}
	got := Filter(sample().Files, min)
	if len(got) != 2 || len(got[0].Findings) != 1 || got[0].Findings[0].RuleID != "R5" || len(got[1].Findings) != 1 || !got[1].Remote {
		t.Errorf("Filter = %+v", got)
	}
}

func attentionSample() Report {
	r := sample()
	r.Files[0].Findings = append(r.Files[0].Findings, model.Finding{
		RuleID: "R3", Severity: model.Low, Attention: true, Message: "com barreira aparente", File: ".github/workflows/ci.yml",
		Pos: model.Pos{Line: 20, Col: 7}, Reference: "CICD-SEC-4"})
	return r
}

func TestAttentionOutputs(t *testing.T) {
	r := attentionSample()

	var term bytes.Buffer
	Terminal(&term, r.Files)
	out := term.String()
	iAch, iAtt := strings.Index(out, "== Achados =="), strings.Index(out, "== Pontos de atenção")
	if iAch < 0 || iAtt < iAch || strings.Index(out, "com barreira aparente") < iAtt {
		t.Errorf("seções fora de ordem ou ausentes:\n%s", out)
	}
	if !strings.Contains(out, "1 ponto(s) de atenção") {
		t.Errorf("resumo sem pontos de atenção:\n%s", out)
	}

	var js bytes.Buffer
	if err := JSON(&js, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary struct {
			ByCategory map[string]int `json:"by_category"`
		} `json:"summary"`
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Category string `json:"category"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.ByCategory["attention"] != 1 || doc.Summary.ByCategory["finding"] != 3 {
		t.Errorf("by_category = %v", doc.Summary.ByCategory)
	}
	for _, f := range doc.Findings {
		if want := map[bool]string{true: "attention", false: "finding"}[f.RuleID == "R3"]; f.Category != want {
			t.Errorf("%s: category = %s, quer %s", f.RuleID, f.Category, want)
		}
	}

	var sf bytes.Buffer
	if err := SARIF(&sf, r); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(sf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	for _, res := range log.Runs[0].Results {
		if res.RuleID == "R3" && res.Level != "warning" {
			t.Errorf("R3 atenção com level %q, quer warning", res.Level)
		}
		if res.RuleID == "S2" && res.Level != "error" {
			t.Errorf("S2 alta com level %q, quer error", res.Level)
		}
	}
}
