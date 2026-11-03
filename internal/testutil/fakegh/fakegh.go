// Package fakegh simula a parte da API do GitHub usada pelo AtalaiaScan,
// para os testes: resolução de refs, tags, conteúdo de arquivos e tarballs.
package fakegh

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"sync/atomic"
)

// Repo é um repositório simulado: refs (tag ou branch) apontam para
// commits, e cada commit tem um conjunto de arquivos.
type Repo struct {
	Tags     map[string]string            // tag -> sha
	Branches map[string]string            // branch -> sha
	Files    map[string]map[string]string // sha -> caminho -> conteúdo
}

// GitHub é o servidor simulado (um http.Handler).
type GitHub struct {
	Repos       map[string]*Repo // "owner/repo"
	RateLimited bool

	tarballs atomic.Int64
}

// SHA devolve um SHA de commit fictício formado pelo caractere c.
func SHA(c byte) string { return strings.Repeat(string(c), 40) }

// Tarballs devolve quantas vezes um repositório inteiro foi baixado.
func (g *GitHub) Tarballs() int { return int(g.tarballs.Load()) }

// CountTarball registra um download de repositório feito fora de ServeHTTP.
func (g *GitHub) CountTarball() { g.tarballs.Add(1) }

func (g *GitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.RateLimited {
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
	repo := g.Repos[parts[0]+"/"+parts[1]]
	if repo == nil {
		http.NotFound(w, r)
		return
	}
	op, rest := parts[2], parts[3]
	switch {
	case op == "commits":
		s := repo.Tags[rest]
		if s == "" {
			s = repo.Branches[rest]
		}
		if s == "" {
			for c := range repo.Files {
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
		if _, ok := repo.Tags[strings.TrimPrefix(rest, "ref/tags/")]; !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{}`))
	case op == "contents":
		content, ok := repo.Files[r.URL.Query().Get("ref")][rest]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(content))
	case op == "tarball":
		g.tarballs.Add(1)
		files, ok := repo.Files[rest]
		if !ok {
			http.NotFound(w, r)
			return
		}
		// A API do GitHub coloca tudo sob um diretório owner-repo-sha/.
		root := parts[0] + "-" + parts[1] + "-" + rest[:7]
		prefixed := map[string]string{}
		for p, c := range files {
			prefixed[root+"/"+p] = c
		}
		w.Write(TarGz(prefixed))
	default:
		http.NotFound(w, r)
	}
}

// TarGz monta um .tar.gz com os arquivos dados (caminho -> conteúdo).
func TarGz(files map[string]string) []byte {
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
