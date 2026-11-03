package parser

import (
	"github.com/Gabidiela/atalaiascan/internal/model"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, name string) *Workflow {
	t.Helper()
	wf, err := ParseFile(filepath.Join("..", "..", "testdata", "workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

func TestParseVulnerable(t *testing.T) {
	wf := load(t, "vulnerable.yml")

	if wf.Name != "Vulnerável" {
		t.Errorf("name = %q", wf.Name)
	}
	if len(wf.Triggers) != 2 || wf.Triggers[1].Name != "pull_request_target" {
		t.Errorf("triggers = %+v", wf.Triggers)
	}
	if wf.Permissions == nil || wf.Permissions.Shorthand != "write-all" || wf.Permissions.Pos.Line != 4 {
		t.Errorf("permissions = %+v", wf.Permissions)
	}
	if len(wf.Jobs) != 3 {
		t.Fatalf("jobs = %d", len(wf.Jobs))
	}
	build := wf.Jobs[0]
	if build.ID != "build" || len(build.Steps) != 4 || len(build.Permissions.Scopes) != 3 {
		t.Errorf("build = %+v", build)
	}
	if s := build.Permissions.Scopes[0]; s.Key != "contents" || s.Value != "write" || s.Pos.Line != 10 {
		t.Errorf("scope = %+v", s)
	}
	if u := build.Steps[0].Uses; u == nil || u.Pos.Line != 14 || u.Pos.Col != 15 {
		t.Errorf("uses pos = %+v", u)
	}
	if wf.Jobs[2].Uses == nil || wf.Jobs[2].Uses.Path != ".github/workflows/ci.yml" {
		t.Errorf("reusable = %+v", wf.Jobs[2].Uses)
	}
}

func TestActionsDedupIncludesLocal(t *testing.T) {
	wf := load(t, "safe.yml")
	got := wf.Actions()
	// checkout, a Action local e a imagem docker, na ordem do arquivo.
	if len(got) != 3 || got[1].Kind != model.KindLocal || got[1].Raw != "./local-action" {
		t.Fatalf("actions = %+v", got)
	}
}

func TestAnchorsAndMerge(t *testing.T) {
	wf := load(t, "anchors.yml")
	if len(wf.Jobs) != 2 {
		t.Fatalf("jobs = %d", len(wf.Jobs))
	}
	if len(wf.Jobs[1].Env) != 2 {
		t.Errorf("env com merge = %+v", wf.Jobs[1].Env)
	}
	if u := wf.Jobs[1].Steps[0].Uses; u == nil || u.Repo != "checkout" {
		t.Errorf("step via alias = %+v", wf.Jobs[1].Steps[0])
	}
}

func TestTriggerForms(t *testing.T) {
	tests := map[string]int{
		"on: push\njobs: {}":                                 1,
		"on: [push, pull_request]\njobs: {}":                 2,
		"on:\n  push:\n  schedule:\n    - cron: x\njobs: {}": 2,
	}
	for src, want := range tests {
		wf, err := Parse("t.yml", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if len(wf.Triggers) != want {
			t.Errorf("%q: triggers = %+v", src, wf.Triggers)
		}
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]string{
		"":               "vazio",
		"a: [":           "YAML inválido",
		"- a\n- b":       "mapa",
		"name: sem-jobs": "jobs",
	}
	for src, want := range tests {
		_, err := Parse("t.yml", []byte(src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, quer %q", src, err, want)
		}
	}
}
