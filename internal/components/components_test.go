package components

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/testutil/fakegh"
)

func newTestResolver(t *testing.T, g *fakegh.GitHub, depth int) (*Resolver, *Client) {
	t.Helper()
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	c := NewClient("")
	c.BaseURL = srv.URL
	f := &Fetcher{Client: c, Dir: t.TempDir(), RefTTL: time.Hour}
	return NewResolver(f, depth), c
}

func uses(raw string) model.ActionRef { return model.ParseUses(raw, model.Pos{Line: 10, Col: 15}) }

// Cenário: org/a@v1 é composite e usa org/b@main e uma imagem Docker por tag;
// org/b é composite e usa org/a@v1 de volta (ciclo).
func cycleGitHub() *fakegh.GitHub {
	return &fakegh.GitHub{Repos: map[string]*fakegh.Repo{
		"org/a": {
			Tags: map[string]string{"v1": fakegh.SHA('a')},
			Files: map[string]map[string]string{fakegh.SHA('a'): {
				"action.yml": `
name: A
runs:
  using: composite
  steps:
    - uses: org/b@main
    - uses: docker://alpine:3
    - run: echo oi
      shell: bash
`,
			}},
		},
		"org/b": {
			Branches: map[string]string{"main": fakegh.SHA('b')},
			Files: map[string]map[string]string{fakegh.SHA('b'): {
				"action.yaml": `
runs:
  using: composite
  steps:
    - uses: org/a@v1
`,
			}},
		},
		"org/node": {
			Tags: map[string]string{"v2": fakegh.SHA('c')},
			Files: map[string]map[string]string{fakegh.SHA('c'): {
				"sub/action.yml":     "runs:\n  using: node20\n  main: dist/index.js\n",
				"sub/dist/index.js":  "console.log(1)\n",
				"node_modules/x.js":  "ignorado\n",
				".git/config":        "ignorado\n",
				"README.md":          "# node\n",
				"sub/dist/extra.mjs": "export {}\n",
			}},
		},
		"org/wf": {
			Tags: map[string]string{"v1": fakegh.SHA('d')},
			Files: map[string]map[string]string{fakegh.SHA('d'): {
				".github/workflows/build.yml": "on: workflow_call\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
			}},
		},
	}}
}

func labels(cs []*Component) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Label())
	}
	return out
}

func TestResolveDepth(t *testing.T) {
	cases := []struct {
		depth int
		want  []string
	}{
		{0, []string{"org/a@v1"}},
		{1, []string{"org/a@v1", "org/b@main", "docker://alpine:3"}},
		// Profundidade 2: org/b usa org/a@v1 de novo; o ciclo não gera componente novo.
		{2, []string{"org/a@v1", "org/b@main", "docker://alpine:3"}},
	}
	for _, tc := range cases {
		r, _ := newTestResolver(t, cycleGitHub(), tc.depth)
		got := labels(r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@v1")}))
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("depth %d: componentes = %v, quer %v", tc.depth, got, tc.want)
		}
	}
}

func TestComponentMetadata(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 1)
	cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@v1")})
	a, b, img := cs[0], cs[1], cs[2]

	if a.Err != nil || a.Type != TypeComposite || a.RefType != RefTag || a.SHA != fakegh.SHA('a') ||
		a.Visibility != VisPublic || a.Trusted || a.Depth != 0 || a.MetaFile != "action.yml" {
		t.Errorf("org/a = %+v", a)
	}
	if b.RefType != RefBranch || b.Depth != 1 || b.MetaFile != "action.yaml" || b.Origin() != "ci.yml → org/a@v1 → org/b@main" {
		t.Errorf("org/b = %+v, origem %q", b, b.Origin())
	}
	if img.Type != TypeDockerImage || img.RefType != RefImageTag {
		t.Errorf("imagem = %+v", img)
	}

	// Dependências de org/a sem hash: org/b@main (branch) e alpine:3 (tag de imagem).
	fs := a.Findings()
	if len(fs) != 2 || fs[0].Severity != model.High || fs[1].Severity != model.Medium {
		t.Fatalf("achados de org/a = %+v", fs)
	}
	if fs[0].File != "org/a@aaaaaaa/action.yml" || fs[0].Origin != "ci.yml → org/a@v1" || fs[0].Pos.Line != 6 {
		t.Errorf("achado = %+v", fs[0])
	}
}

func TestNodeActionInSubdirAndExtraction(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 1)
	c := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/node/sub@v2")})[0]
	if c.Err != nil || c.Type != TypeNode || c.MetaFile != "sub/action.yml" || c.Action.Main != "dist/index.js" {
		t.Fatalf("componente = %+v", c)
	}
	for _, p := range []string{"sub/dist/index.js", "sub/dist/extra.mjs", "README.md"} {
		if _, err := os.Stat(filepath.Join(c.Dir, p)); err != nil {
			t.Errorf("%s não extraído: %v", p, err)
		}
	}
	for _, p := range []string{"node_modules", ".git"} {
		if _, err := os.Stat(filepath.Join(c.Dir, p)); err == nil {
			t.Errorf("%s deveria ser ignorado", p)
		}
	}
}

func TestReusableWorkflow(t *testing.T) {
	g := cycleGitHub()
	r, client := newTestResolver(t, g, 0)
	c := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/wf/.github/workflows/build.yml@v1")})[0]
	if c.Err != nil || c.Type != TypeWorkflow || len(c.Deps) != 1 || c.Deps[0].Raw != "actions/checkout@v4" {
		t.Fatalf("componente = %+v", c)
	}
	// Só o arquivo é baixado: commits + git/ref/tags + contents, sem tarball.
	if g.Tarballs() != 0 || client.Requests() != 3 {
		t.Errorf("tarballs = %d, requisições = %d; quer 0 e 3", g.Tarballs(), client.Requests())
	}
	if fs := c.Findings(); len(fs) != 1 || fs[0].File != "org/wf@ddddddd/.github/workflows/build.yml" {
		t.Errorf("achados = %+v", fs)
	}
}

func TestCacheAvoidsRequests(t *testing.T) {
	g := cycleGitHub()
	srv := httptest.NewServer(g)
	defer srv.Close()
	dir := t.TempDir()
	newClient := func() *Client {
		c := NewClient("")
		c.BaseURL = srv.URL
		return c
	}

	c1 := newClient()
	NewResolver(&Fetcher{Client: c1, Dir: dir, RefTTL: time.Hour}, 0).
		Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@v1")})
	// commits + git/ref/tags + tarball
	if c1.Requests() != 3 {
		t.Errorf("primeira execução: %d requisições, quer 3", c1.Requests())
	}

	c2 := newClient()
	cs := NewResolver(&Fetcher{Client: c2, Dir: dir, RefTTL: time.Hour}, 0).
		Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@v1")})
	if c2.Requests() != 0 || cs[0].Err != nil || cs[0].Type != TypeComposite {
		t.Errorf("com cache: %d requisições, componente %+v", c2.Requests(), cs[0])
	}

	// SHA completo não precisa resolver o ref: só o tarball, já em cache.
	c3 := newClient()
	NewResolver(&Fetcher{Client: c3, Dir: dir, RefTTL: time.Hour}, 0).
		Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@" + fakegh.SHA('a'))})
	if c3.Requests() != 0 {
		t.Errorf("SHA em cache: %d requisições, quer 0", c3.Requests())
	}
}

func TestSameCommitDifferentRefs(t *testing.T) {
	for _, order := range [][]string{{"v1", fakegh.SHA('a')}, {fakegh.SHA('a'), "v1"}} {
		r, _ := newTestResolver(t, cycleGitHub(), 0)
		cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@" + order[0]), uses("org/a@" + order[1])})
		if len(cs) != 1 || cs[0].Ref.Ref != order[0] || cs[0].Err != nil {
			t.Errorf("ordem %v: componentes = %v, quer só o primeiro (mesmo commit)", order, labels(cs))
		}
	}
}

func TestPinnedBySHA(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 0)
	cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@" + fakegh.SHA('a'))})
	if len(cs) != 1 || cs[0].RefType != RefSHA || cs[0].Type != TypeComposite {
		t.Fatalf("componentes = %+v, quer org/a analisada", cs)
	}
}

func TestShortSHA(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 0)
	c := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@aaaaaaa")})[0]
	if c.RefType != RefShortSHA || c.SHA != fakegh.SHA('a') {
		t.Errorf("componente = %+v", c)
	}
}

func TestNotFound(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 0)
	c := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("sumiu/acao@v1")})[0]
	if !errors.Is(c.Err, ErrNotFound) || c.Visibility != VisInaccessible {
		t.Fatalf("componente = %+v", c)
	}
	fs := c.Findings()
	if len(fs) != 1 || fs[0].RuleID != "A1" || fs[0].File != "ci.yml" || fs[0].Pos.Line != 10 || fs[0].Origin != "" {
		t.Errorf("achados = %+v", fs)
	}
}

func TestRateLimitStopsFetching(t *testing.T) {
	g := cycleGitHub()
	g.RateLimited = true
	r, client := newTestResolver(t, g, 1)
	// Em paralelo, as Actions de um mesmo nível podem sair juntas antes do 403;
	// com um worker, a contagem é exata.
	r.Workers = 1
	cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@v1"), uses("org/node/sub@v2")})
	var rl *RateLimitError
	if len(cs) != 2 || !errors.As(cs[0].Err, &rl) || !errors.As(cs[1].Err, &rl) {
		t.Fatalf("componentes = %+v", cs)
	}
	if rl.Reset.IsZero() {
		t.Error("horário de liberação não lido do cabeçalho")
	}
	if client.Requests() != 1 {
		t.Errorf("%d requisições após o limite, quer 1", client.Requests())
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(h *tar.Header, content string) {
		h.Size = int64(len(content))
		tw.WriteHeader(h)
		tw.Write([]byte(content))
	}
	add(&tar.Header{Name: "root/ok.sh", Typeflag: tar.TypeReg, Mode: 0o644}, "echo ok")
	add(&tar.Header{Name: "root/../../fora.sh", Typeflag: tar.TypeReg, Mode: 0o644}, "x")
	add(&tar.Header{Name: "/abs.sh", Typeflag: tar.TypeReg, Mode: 0o644}, "x")
	add(&tar.Header{Name: "root/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, "")
	tw.Close()
	gz.Close()

	base := t.TempDir()
	dst := filepath.Join(base, "dst")
	os.Mkdir(dst, 0o755)
	if err := extractTarGz(&buf, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "ok.sh")); err != nil {
		t.Error("ok.sh deveria ser extraído")
	}
	for _, p := range []string{filepath.Join(base, "fora.sh"), filepath.Join(dst, "link"), filepath.Join(dst, "abs.sh")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s não deveria existir", p)
		}
	}
}

func TestClassifyOffline(t *testing.T) {
	cases := map[string]RefType{
		"actions/checkout@" + fakegh.SHA('1'): RefSHA,
		"actions/checkout":                    RefNone,
		"actions/checkout@v4":                 RefUnknown,
		"docker://alpine@sha256:abc":          RefDigest,
		"docker://alpine:3":                   RefImageTag,
	}
	for raw, want := range cases {
		if got := ClassifyOffline(uses(raw)); got != want {
			t.Errorf("%s: %s, quer %s", raw, got, want)
		}
	}
	if !IsTrusted(uses("actions/checkout@v4")) || IsTrusted(uses("tj-actions/changed-files@v45")) {
		t.Error("IsTrusted")
	}
	if !IsWorkflow(uses("o/r/.github/workflows/x.yml@v1")) || IsWorkflow(uses("o/r/sub@v1")) {
		t.Error("IsWorkflow")
	}
}

func TestFailedDownloadNotRepeated(t *testing.T) {
	g := cycleGitHub()
	// Tarball corrompido: a extração falha.
	g.Repos["org/a"].Files[fakegh.SHA('a')] = nil
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/tarball/") {
			g.CountTarball()
			w.Write([]byte("não é gzip"))
			return
		}
		g.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := NewClient("")
	c.BaseURL = srv.URL
	r := NewResolver(&Fetcher{Client: c, Dir: t.TempDir(), RefTTL: time.Hour}, 0)
	cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@v1"), uses("org/a/sub@v1")})
	if len(cs) != 2 || cs[0].Err == nil || cs[1].Err == nil {
		t.Fatalf("componentes = %+v", cs)
	}
	if g.Tarballs() != 1 {
		t.Errorf("tarball baixado %d vezes, quer 1", g.Tarballs())
	}
}

// writeFiles cria os arquivos (caminho relativo -> conteúdo) em dir.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLocalActions(t *testing.T) {
	repo := t.TempDir()
	writeFiles(t, repo, map[string]string{
		".github/actions/build/action.yml": `
runs:
  using: composite
  steps:
    - uses: org/a@v1
    - uses: ./.github/actions/lint
`,
		".github/actions/lint/action.yaml": "runs:\n  using: composite\n  steps:\n    - run: make lint\n      shell: bash\n",
	})
	g := cycleGitHub()
	// org/node usa uma Action local: relativa ao repositório de quem chama, não resolvível aqui.
	g.Repos["org/node"].Files[fakegh.SHA('c')]["sub/action.yml"] = "runs:\n  using: composite\n  steps:\n    - uses: ./interna\n"
	r, _ := newTestResolver(t, g, 1)
	cs := r.ResolveAll(context.Background(), []Root{{
		File:    filepath.Join(repo, ".github/workflows/ci.yml"),
		RepoDir: repo,
		Refs: []model.ActionRef{
			uses("./.github/actions/build"),
			uses("$/.github/actions/build"), // mesma Action pela outra sintaxe
			uses("./.github/workflows/reusable.yml"),
			uses("./../fora"),
			uses("org/node/sub@v2"),
		},
	}})

	got := map[string]*Component{}
	for _, c := range cs {
		got[c.Label()] = c
	}
	if len(cs) != 5 {
		t.Fatalf("componentes = %v", labels(cs))
	}
	build := got["./.github/actions/build"]
	if build == nil || !build.Local || build.Err != nil || build.Type != TypeComposite || build.RefType != RefLocal ||
		build.File() != filepath.Join(repo, ".github/actions/build/action.yml") || len(build.Deps) != 2 {
		t.Fatalf("build = %+v", build)
	}
	// Dependências da Action local: a remota e a local (depth 1).
	if a := got["org/a@v1"]; a == nil || a.Depth != 1 || a.Err != nil {
		t.Errorf("org/a = %+v", a)
	}
	if l := got["./.github/actions/lint"]; l == nil || !l.Local || l.Depth != 1 || l.MetaFile != ".github/actions/lint/action.yaml" {
		t.Errorf("lint = %+v", l)
	}
	if f := got["./../fora"]; f == nil || f.Err == nil {
		t.Errorf("caminho fora do repositório deveria dar erro: %+v", f)
	}
	if _, ok := got["./interna"]; ok {
		t.Error("ref local dentro de Action remota não deveria ser resolvida")
	}

	// Achados de uma Action local apontam para o arquivo local, sem `entry`.
	fs := build.Findings()
	if len(fs) != 1 || fs[0].File != build.File() || fs[0].Entry != nil || fs[0].URL != "" || fs[0].Origin == "" {
		t.Errorf("achados = %+v", fs)
	}
}

func TestParallelSameRepoDownloadsOnce(t *testing.T) {
	g := cycleGitHub()
	g.Repos["org/node"].Files[fakegh.SHA('c')]["outra/action.yml"] = "runs:\n  using: node20\n  main: x.js\n"
	r, _ := newTestResolver(t, g, 0)
	cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/node/sub@v2"), uses("org/node/outra@v2")})
	if len(cs) != 2 || cs[0].Err != nil || cs[1].Err != nil {
		t.Fatalf("componentes = %+v", cs)
	}
	if g.Tarballs() != 1 {
		t.Errorf("tarball baixado %d vezes, quer 1", g.Tarballs())
	}
}
