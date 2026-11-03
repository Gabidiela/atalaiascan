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
)

// fakeRepo é um repositório simulado: refs (tag ou branch) apontam para
// commits, e cada commit tem um conjunto de arquivos.
type fakeRepo struct {
	tags     map[string]string            // tag -> sha
	branches map[string]string            // branch -> sha
	files    map[string]map[string]string // sha -> caminho -> conteúdo
}

type fakeGitHub struct {
	repos       map[string]*fakeRepo // "owner/repo"
	rateLimited bool
	tarballs    int // downloads do repositório inteiro
}

func sha(c byte) string { return strings.Repeat(string(c), 40) }

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.rateLimited {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1900000000")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// /repos/{owner}/{repo}/{op}/{resto...}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/repos/"), "/", 4)
	if len(parts) < 4 {
		http.NotFound(w, r)
		return
	}
	repo := g.repos[parts[0]+"/"+parts[1]]
	if repo == nil {
		http.NotFound(w, r)
		return
	}
	op, rest := parts[2], parts[3]
	switch {
	case op == "commits":
		s := repo.tags[rest]
		if s == "" {
			s = repo.branches[rest]
		}
		if s == "" {
			for c := range repo.files {
				if strings.HasPrefix(c, rest) {
					s = c
				}
			}
		}
		if s == "" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(s))
	case op == "git" && strings.HasPrefix(rest, "ref/tags/"):
		if _, ok := repo.tags[strings.TrimPrefix(rest, "ref/tags/")]; !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{}`))
	case op == "contents":
		content, ok := repo.files[r.URL.Query().Get("ref")][rest]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(content))
	case op == "tarball":
		g.tarballs++
		files, ok := repo.files[rest]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(tarGz(map[string]string(prefixed(parts[0]+"-"+parts[1]+"-"+rest[:7], files))))
	default:
		http.NotFound(w, r)
	}
}

func prefixed(root string, files map[string]string) map[string]string {
	out := map[string]string{}
	for p, c := range files {
		out[root+"/"+p] = c
	}
	return out
}

func tarGz(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg})
		tw.Write([]byte(content))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func newTestResolver(t *testing.T, g *fakeGitHub, depth int) (*Resolver, *Client) {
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
func cycleGitHub() *fakeGitHub {
	return &fakeGitHub{repos: map[string]*fakeRepo{
		"org/a": {
			tags: map[string]string{"v1": sha('a')},
			files: map[string]map[string]string{sha('a'): {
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
			branches: map[string]string{"main": sha('b')},
			files: map[string]map[string]string{sha('b'): {
				"action.yaml": `
runs:
  using: composite
  steps:
    - uses: org/a@v1
`,
			}},
		},
		"org/node": {
			tags: map[string]string{"v2": sha('c')},
			files: map[string]map[string]string{sha('c'): {
				"sub/action.yml":     "runs:\n  using: node20\n  main: dist/index.js\n",
				"sub/dist/index.js":  "console.log(1)\n",
				"node_modules/x.js":  "ignorado\n",
				".git/config":        "ignorado\n",
				"README.md":          "# node\n",
				"sub/dist/extra.mjs": "export {}\n",
			}},
		},
		"org/wf": {
			tags: map[string]string{"v1": sha('d')},
			files: map[string]map[string]string{sha('d'): {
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

	if a.Err != nil || a.Type != TypeComposite || a.RefType != RefTag || a.SHA != sha('a') ||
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
	if g.tarballs != 0 || client.Requests() != 3 {
		t.Errorf("tarballs = %d, requisições = %d; quer 0 e 3", g.tarballs, client.Requests())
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
		Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@" + sha('a'))})
	if c3.Requests() != 0 {
		t.Errorf("SHA em cache: %d requisições, quer 0", c3.Requests())
	}
}

func TestSameCommitDifferentRefs(t *testing.T) {
	for _, order := range [][]string{{"v1", sha('a')}, {sha('a'), "v1"}} {
		r, _ := newTestResolver(t, cycleGitHub(), 0)
		cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@" + order[0]), uses("org/a@" + order[1])})
		if len(cs) != 1 || cs[0].Ref.Ref != order[0] || cs[0].Err != nil {
			t.Errorf("ordem %v: componentes = %v, quer só o primeiro (mesmo commit)", order, labels(cs))
		}
	}
}

func TestPinnedBySHA(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 0)
	cs := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@" + sha('a'))})
	if len(cs) != 1 || cs[0].RefType != RefSHA || cs[0].Type != TypeComposite {
		t.Fatalf("componentes = %+v, quer org/a analisada", cs)
	}
}

func TestShortSHA(t *testing.T) {
	r, _ := newTestResolver(t, cycleGitHub(), 0)
	c := r.Resolve(context.Background(), "ci.yml", []model.ActionRef{uses("org/a@aaaaaaa")})[0]
	if c.RefType != RefShortSHA || c.SHA != sha('a') {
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
	g.rateLimited = true
	r, client := newTestResolver(t, g, 1)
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
		"actions/checkout@" + sha('1'): RefSHA,
		"actions/checkout":             RefNone,
		"actions/checkout@v4":          RefUnknown,
		"docker://alpine@sha256:abc":   RefDigest,
		"docker://alpine:3":            RefImageTag,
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
	g.repos["org/a"].files[sha('a')] = nil
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/tarball/") {
			g.tarballs++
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
	if g.tarballs != 1 {
		t.Errorf("tarball baixado %d vezes, quer 1", g.tarballs)
	}
}
