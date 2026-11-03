package rules

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

func run(t *testing.T, r Rule, name string) []model.Finding {
	t.Helper()
	wf, err := parser.ParseFile(filepath.Join("..", "..", "testdata", "workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	return r.Check(wf)
}

type want struct {
	line int
	sev  model.Severity
}

func check(t *testing.T, got []model.Finding, wants []want) {
	t.Helper()
	if len(got) != len(wants) {
		t.Fatalf("achados = %d, quer %d: %+v", len(got), len(wants), got)
	}
	for i, w := range wants {
		if got[i].Pos.Line != w.line || got[i].Severity != w.sev {
			t.Errorf("achado %d = linha %d %s, quer linha %d %s (%s)",
				i, got[i].Pos.Line, got[i].Severity, w.line, w.sev, got[i].Message)
		}
	}
}

func TestPermissions(t *testing.T) {
	t.Run("seguro", func(t *testing.T) {
		check(t, run(t, Permissions{}, "safe.yml"), nil)
	})
	t.Run("vulnerável", func(t *testing.T) {
		check(t, run(t, Permissions{}, "vulnerable.yml"), []want{
			{4, model.High},    // write-all no workflow
			{10, model.Medium}, // contents: write
			{11, model.Low},    // issues: write
		})
	})
	t.Run("sem permissions", func(t *testing.T) {
		got := run(t, Permissions{}, "no-permissions.yml")
		check(t, got, []want{{1, model.Medium}})
		if got[0].Evidence != "jobs sem permissions: a" {
			t.Errorf("evidência = %q", got[0].Evidence)
		}
	})
}

func TestPinnedActions(t *testing.T) {
	t.Run("seguro", func(t *testing.T) {
		check(t, run(t, PinnedActions{}, "safe.yml"), nil)
	})
	t.Run("vulnerável", func(t *testing.T) {
		check(t, run(t, PinnedActions{}, "vulnerable.yml"), []want{
			{14, model.Medium}, // checkout@v4 (tag)
			{15, model.High},   // @main (branch)
			{16, model.High},   // sem versão
			{17, model.Medium}, // docker por tag
			{21, model.Medium}, // setup-go@v5
			{23, model.Medium}, // workflow reutilizável @v1
		})
	})
}

func TestRunCollectsActions(t *testing.T) {
	wf, err := parser.ParseFile(filepath.Join("..", "..", "testdata", "workflows", "vulnerable.yml"))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(wf, Default())
	if len(res.Actions) != 6 || len(res.Findings) == 0 {
		t.Errorf("actions = %d, findings = %d", len(res.Actions), len(res.Findings))
	}
}

func TestPinnedDynamicUses(t *testing.T) {
	wf, err := parser.Parse("dyn.yml", []byte("on: push\njobs:\n  j:\n    runs-on: x\n    steps:\n      - uses: ${{ matrix.action }}\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := PinnedActions{}.Check(wf)
	check(t, got, []want{{6, model.Low}})
	if !strings.Contains(got[0].Message, "expressão") {
		t.Errorf("mensagem = %q", got[0].Message)
	}
}
