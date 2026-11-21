package sast

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gabidiela/atalaiascan/internal/components"
	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
)

// fixtureComponent monta um componente a partir de testdata/actions/<name>,
// como se tivesse sido baixado de org/<name>@v1.
func fixtureComponent(t *testing.T, name, typ string) *components.Component {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "testdata", "actions", name)
	a, err := parser.ParseActionFile(filepath.Join(dir, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return &components.Component{
		Ref:      model.ParseUses("org/"+name+"@v1", model.Pos{Line: 1, Col: 1}),
		Chain:    []string{"ci.yml"},
		SHA:      strings.Repeat("a", 40),
		Type:     typ,
		Dir:      dir,
		MetaFile: "action.yml",
		Action:   a,
	}
}

// f resume um achado: arquivo:linha:coluna regra severidade.
func f(file string, line, col int, rule string, sev model.Severity) string {
	return fmt.Sprintf("%s:%d:%d %s %s", file, line, col, rule, sev)
}

func checkComponent(t *testing.T, c *components.Component, want []string) {
	t.Helper()
	fs := AnalyzeComponent(c)
	var got []string
	var detail strings.Builder
	for _, x := range fs {
		file := strings.TrimPrefix(x.File, c.Ref.Slug()+"@aaaaaaa/")
		got = append(got, f(file, x.Pos.Line, x.Pos.Col, x.RuleID, x.Severity))
		fmt.Fprintf(&detail, "\n  %s:%d:%d %s %s %s | %s", file, x.Pos.Line, x.Pos.Col, x.RuleID, x.Severity, x.Message, x.Evidence)
		if x.Origin != "ci.yml → org/"+c.Ref.Repo+"@v1" {
			t.Errorf("origem = %q", x.Origin)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("achados:%s\nquer:\n  %s", detail.String(), strings.Join(want, "\n  "))
	}
}

func TestMaliciousComposite(t *testing.T) {
	// O R5 de actions/setup-node@v4 vem de Component.Findings (módulo 3A), não do SAST.
	checkComponent(t, fixtureComponent(t, "malicious-composite", components.TypeComposite), []string{
		f("action.yml", 14, 12, "R4", model.Medium),
		f("action.yml", 15, 9, "S1", model.Critical),
		f("action.yml", 16, 9, "S4", model.High),
		f("action.yml", 18, 12, "S2", model.High),
		// passo pwsh e __tests__/ não são analisados
		f("scripts/post.sh", 3, 1, "S3", model.Medium),
		f("scripts/post.sh", 4, 1, "S1", model.Medium),
	})
}

func TestMaliciousNode(t *testing.T) {
	// Só os arquivos executados (main e post); src/main.ts fica de fora.
	checkComponent(t, fixtureComponent(t, "malicious-node", components.TypeNode), []string{
		f("dist/index.js", 9, 3, "S2", model.Medium),
		f("dist/index.js", 10, 32, "S1", model.Medium),
		f("dist/index.js", 11, 3, "S2", model.High),
		f("dist/index.js", 12, 3, "S4", model.High),
		f("dist/post.js", 2, 15, "S3", model.Medium),
		f("dist/post.js", 3, 1, "S1", model.Low),
		f("dist/post.js", 3, 1, "S3", model.Medium), // token enviado em https.request(...).end(...)
	})
}

func TestMaliciousDocker(t *testing.T) {
	checkComponent(t, fixtureComponent(t, "malicious-docker", components.TypeDocker), []string{
		f("Dockerfile", 1, 6, "R5", model.Medium),
		f("Dockerfile", 4, 6, "R5", model.Medium),
		f("Dockerfile", 8, 5, "S1", model.Critical),
		f("entrypoint.py", 4, 1, "S2", model.Medium),
		f("entrypoint.py", 5, 1, "S1", model.Low),
		f("entrypoint.py", 5, 1, "S3", model.Medium), // token (via variável local) enviado a coleta.exemplo
	})
}

func TestSafeComposite(t *testing.T) {
	checkComponent(t, fixtureComponent(t, "safe-composite", components.TypeComposite), nil)
}
