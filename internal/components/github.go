package components

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ErrNotFound indica 404: repositório ou ref inexistente, ou privado
// (sem token, a API não diferencia os casos).
var ErrNotFound = errors.New("não encontrado")

// RateLimitError indica que o limite de requisições da API foi atingido.
type RateLimitError struct {
	Reset time.Time // zero se a API não informou
}

func (e *RateLimitError) Error() string {
	if e.Reset.IsZero() {
		return "limite de requisições da API do GitHub atingido"
	}
	return fmt.Sprintf("limite de requisições da API do GitHub atingido (libera às %s); use GITHUB_TOKEN",
		e.Reset.Local().Format("15:04"))
}

// Client acessa a API REST do GitHub.
type Client struct {
	BaseURL string // https://api.github.com por padrão; trocado nos testes
	Token   string // GITHUB_TOKEN; vazio = acesso anônimo (60 req/h)
	HTTP    *http.Client

	requests atomic.Int64
}

// NewClient cria um cliente para api.github.com.
func NewClient(token string) *Client {
	return &Client{
		BaseURL: "https://api.github.com",
		Token:   token,
		HTTP:    &http.Client{Timeout: 60 * time.Second},
	}
}

// Requests devolve quantas requisições foram feitas à API.
func (c *Client) Requests() int64 { return c.requests.Load() }

// get faz um GET em path (já escapado) e devolve a resposta com status 200.
// O chamador fecha o corpo.
func (c *Client) get(ctx context.Context, path, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "atalaiascan")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	req.Header.Set("Accept", accept)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	c.requests.Add(1)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0":
		e := &RateLimitError{}
		if s, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			e.Reset = time.Unix(s, 0)
		}
		return nil, e
	}
	return nil, fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
}

// escapeRef escapa cada segmento do ref, preservando as barras de refs como releases/v1.
func escapeRef(ref string) string {
	parts := strings.Split(ref, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func repoPath(owner, repo string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

// ResolveRef resolve um ref (tag, branch ou SHA) para o SHA completo do
// commit e classifica o tipo do ref.
func (c *Client) ResolveRef(ctx context.Context, owner, repo, ref string) (string, RefType, error) {
	resp, err := c.get(ctx, repoPath(owner, repo)+"/commits/"+escapeRef(ref), "application/vnd.github.sha")
	if err != nil {
		return "", RefUnknown, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	resp.Body.Close()
	if err != nil {
		return "", RefUnknown, err
	}
	sha := strings.ToLower(strings.TrimSpace(string(body)))
	if !fullSHARe.MatchString(sha) {
		return "", RefUnknown, fmt.Errorf("resposta inesperada ao resolver %s/%s@%s", owner, repo, ref)
	}

	lref := strings.ToLower(ref)
	switch {
	case lref == sha:
		return sha, RefSHA, nil
	case shortSHARe.MatchString(ref) && strings.HasPrefix(sha, lref):
		return sha, RefShortSHA, nil
	}

	// git/ref/ (singular) só responde para correspondência exata.
	tr, err := c.get(ctx, repoPath(owner, repo)+"/git/ref/tags/"+escapeRef(ref), "")
	switch {
	case err == nil:
		tr.Body.Close()
		return sha, RefTag, nil
	case errors.Is(err, ErrNotFound):
		return sha, RefBranch, nil
	}
	return "", RefUnknown, err
}

// Tarball baixa o código do repositório no commit sha (.tar.gz).
// O chamador fecha o leitor.
func (c *Client) Tarball(ctx context.Context, owner, repo, sha string) (io.ReadCloser, error) {
	resp, err := c.get(ctx, repoPath(owner, repo)+"/tarball/"+url.PathEscape(sha), "")
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// File baixa um único arquivo do repositório no commit sha.
func (c *Client) File(ctx context.Context, owner, repo, sha, path string) ([]byte, error) {
	resp, err := c.get(ctx, repoPath(owner, repo)+"/contents/"+escapeRef(path)+"?ref="+url.QueryEscape(sha),
		"application/vnd.github.raw")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("%s excede %d MB", path, maxFileSize>>20)
	}
	return data, nil
}
