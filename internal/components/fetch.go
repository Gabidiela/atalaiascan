package components

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Limites da extração: o código baixado não é confiável.
const (
	maxFileSize  = 5 << 20   // arquivos maiores são ignorados
	maxTotalSize = 200 << 20 // aborta a extração acima disso
)

// Fetcher obtém o código das Actions, usando o cache em disco antes da API.
type Fetcher struct {
	Client *Client
	Dir    string        // diretório do cache
	RefTTL time.Duration // validade da resolução de tags/branches (podem mudar)

	// failed guarda, durante a execução, os downloads que falharam (ex.:
	// repositório grande demais), para não repeti-los a cada referência.
	failed map[string]error
	mu     sync.Mutex
	locks  sync.Map // chave -> *sync.Mutex: uma busca por vez para o mesmo recurso
}

// lock serializa o trabalho sobre a mesma chave (ex.: o mesmo repo@sha
// pedido por duas Actions em paralelo) e devolve a função de liberação.
func (f *Fetcher) lock(key string) func() {
	m, _ := f.locks.LoadOrStore(key, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (f *Fetcher) failure(key string) (error, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	err, ok := f.failed[key]
	return err, ok
}

func (f *Fetcher) setFailure(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed == nil {
		f.failed = map[string]error{}
	}
	f.failed[key] = err
}

// DefaultCacheDir devolve o diretório de cache padrão do usuário.
func DefaultCacheDir() string {
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "atalaiascan")
	}
	return filepath.Join(os.TempDir(), "atalaiascan-cache")
}

type refEntry struct {
	SHA     string    `json:"sha"`
	Type    RefType   `json:"type"`
	Fetched time.Time `json:"fetched"`
}

func (f *Fetcher) refFile(owner, repo, ref string) string {
	h := sha256.Sum256([]byte(ref))
	return filepath.Join(f.Dir, "refs", strings.ToLower(owner), strings.ToLower(repo), hex.EncodeToString(h[:8])+".json")
}

// Resolve devolve o SHA completo e o tipo do ref. SHAs completos não
// consultam a API; tags e branches usam o cache enquanto válidos.
func (f *Fetcher) Resolve(ctx context.Context, owner, repo, ref string) (string, RefType, error) {
	if fullSHARe.MatchString(ref) {
		return strings.ToLower(ref), RefSHA, nil
	}
	file := f.refFile(owner, repo, ref)
	defer f.lock("ref:" + file)()
	if data, err := os.ReadFile(file); err == nil {
		var e refEntry
		if json.Unmarshal(data, &e) == nil && time.Since(e.Fetched) < f.RefTTL {
			return e.SHA, e.Type, nil
		}
	}
	sha, typ, err := f.Client.ResolveRef(ctx, owner, repo, ref)
	if err != nil {
		return "", RefUnknown, err
	}
	if data, err := json.Marshal(refEntry{sha, typ, time.Now()}); err == nil {
		writeFileAtomic(file, data) // falha no cache não é fatal
	}
	return sha, typ, nil
}

// Source devolve o diretório com o código do repositório no commit sha,
// baixando-o se ainda não estiver no cache.
func (f *Fetcher) Source(ctx context.Context, owner, repo, sha string) (string, error) {
	dir := filepath.Join(f.Dir, "src", strings.ToLower(owner), strings.ToLower(repo), sha)
	if isDir(dir) {
		return dir, nil
	}
	key := strings.ToLower(owner+"/"+repo) + "@" + sha
	defer f.lock("src:" + key)()
	if isDir(dir) { // baixado por outra Action enquanto esperávamos
		return dir, nil
	}
	if err, ok := f.failure(key); ok {
		return "", err
	}
	dir, err := f.download(ctx, owner, repo, sha, dir)
	if err != nil {
		var rl *RateLimitError
		if !errors.As(err, &rl) && !errors.Is(err, context.Canceled) {
			f.setFailure(key, err)
		}
		return "", err
	}
	return dir, nil
}

// File devolve um diretório que contém apenas o arquivo rel do repositório
// no commit sha, baixando-o se ainda não estiver no cache. Usado para
// workflows reutilizáveis, que são um arquivo só.
func (f *Fetcher) File(ctx context.Context, owner, repo, sha, rel string) (string, error) {
	root := filepath.Join(f.Dir, "files", strings.ToLower(owner), strings.ToLower(repo), sha)
	clean, ok := safeRelPath("x/" + rel)
	if !ok {
		return "", fmt.Errorf("caminho inválido: %s", rel)
	}
	target := filepath.Join(root, filepath.FromSlash(clean))
	defer f.lock("file:" + target)()
	if _, err := os.Stat(target); err == nil {
		return root, nil
	}
	data, err := f.Client.File(ctx, owner, repo, sha, clean)
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(target, data); err != nil {
		return "", err
	}
	return root, nil
}

func (f *Fetcher) download(ctx context.Context, owner, repo, sha, dir string) (string, error) {
	body, err := f.Client.Tarball(ctx, owner, repo, sha)
	if err != nil {
		return "", err
	}
	defer body.Close()

	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".tmp-"+sha[:7]+"-")
	if err != nil {
		return "", err
	}
	if err := extractTarGz(body, tmp); err != nil {
		os.RemoveAll(tmp)
		return "", fmt.Errorf("%s/%s@%s: %w", owner, repo, sha[:7], err)
	}
	// Extração completa vai para o lugar definitivo de uma vez; se outra
	// execução chegou antes, usamos a dela.
	if err := os.Rename(tmp, dir); err != nil {
		os.RemoveAll(tmp)
		if !isDir(dir) {
			return "", err
		}
	}
	return dir, nil
}

// extractTarGz extrai os arquivos regulares do tarball em dst, removendo o
// diretório raiz (owner-repo-sha/) que a API do GitHub adiciona.
func extractTarGz(r io.Reader, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// Só arquivos regulares: links simbólicos poderiam apontar para fora de dst.
		if h.Typeflag != tar.TypeReg {
			continue
		}
		rel, ok := safeRelPath(h.Name)
		if !ok || skipPath(rel) || h.Size > maxFileSize {
			continue
		}
		if total += h.Size; total > maxTotalSize {
			return fmt.Errorf("repositório excede %d MB", maxTotalSize>>20)
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(tr, maxFileSize))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}

// safeRelPath remove o primeiro componente do caminho e rejeita caminhos
// absolutos ou que saiam do diretório de destino.
func safeRelPath(name string) (string, bool) {
	name = strings.ReplaceAll(name, "\\", "/")
	if path.IsAbs(name) {
		return "", false
	}
	_, rest, found := strings.Cut(name, "/")
	if !found || rest == "" {
		return "", false
	}
	clean := path.Clean(rest)
	if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

// skipPath ignora diretórios sem interesse para a análise.
func skipPath(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".git" || seg == "node_modules" {
			return true
		}
	}
	return false
}

func writeFileAtomic(file string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".tmp-")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), file)
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}
