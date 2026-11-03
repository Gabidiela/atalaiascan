package components

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
	"github.com/Gabidiela/atalaiascan/internal/parser"
	"github.com/Gabidiela/atalaiascan/internal/rules"
)

// Tipos de componente, conforme runs.using do action.yml.
const (
	TypeNode        = "node"
	TypeComposite   = "composite"
	TypeDocker      = "docker"
	TypeWorkflow    = "workflow"     // workflow reutilizável
	TypeDockerImage = "docker-image" // uses: docker://...
)

// Component é uma Action (ou workflow reutilizável) analisada.
type Component struct {
	Ref   model.ActionRef
	Chain []string // caminho desde o workflow até quem referenciou este componente
	// ParentFile é o arquivo onde está o `uses:` (o workflow ou o action.yml do pai).
	ParentFile string
	// Entry é o `uses:` no workflow analisado que levou até este componente.
	Entry model.Location
	Depth int // 0 = referenciado diretamente pelo workflow

	RefType    RefType
	SHA        string
	Trusted    bool
	Visibility Visibility

	Type     string           // Type* acima; vazio se não foi possível obter
	Dir      string           // raiz do código do repositório no cache
	MetaFile string           // caminho relativo a Dir do action.yml ou do workflow
	Action   *parser.Action   // preenchido para Actions
	Workflow *parser.Workflow // preenchido para workflows reutilizáveis
	Deps     []model.ActionRef

	Err error // erro ao verificar ou obter o código
}

// Label identifica o componente como ele foi referenciado (owner/repo/path@ref).
func (c *Component) Label() string { return c.Ref.Raw }

// Origin devolve o caminho de dependência completo até este componente.
func (c *Component) Origin() string {
	return strings.Join(append(append([]string{}, c.Chain...), c.Label()), " → ")
}

// File identifica o arquivo de metadados do componente nos relatórios.
func (c *Component) File() string { return c.FileAt(c.MetaFile) }

// FileAt identifica nos relatórios um arquivo do repositório do componente
// (rel é relativo à raiz do repositório).
func (c *Component) FileAt(rel string) string {
	short := c.SHA
	if len(short) > 7 {
		short = short[:7]
	}
	return fmt.Sprintf("%s@%s/%s", c.Ref.Slug(), short, rel)
}

// Locate associa o achado a um arquivo do componente (rel é relativo à raiz
// do repositório): nome para o relatório, link para o código, origem e o
// `uses:` do workflow que levou até ele.
func (c *Component) Locate(f *model.Finding, rel string) {
	f.File = c.FileAt(rel)
	f.Origin = c.Origin()
	entry := c.Entry
	f.Entry = &entry
	if c.SHA != "" {
		f.URL = fmt.Sprintf("https://github.com/%s/blob/%s/%s", c.Ref.Slug(), c.SHA, rel)
		if f.Pos.Line > 0 {
			f.URL += fmt.Sprintf("#L%d", f.Pos.Line)
		}
	}
}

// Resolver percorre as Actions referenciadas e suas dependências até Depth
// níveis abaixo do workflow. É reaproveitado entre workflows: cada
// componente (owner/repo/path@sha) é analisado uma única vez.
type Resolver struct {
	Fetcher *Fetcher
	Depth   int

	seen    map[string]bool // chave owner/repo/path@sha ou @ref
	stopErr error           // erro que interrompe novas buscas (rate limit)
}

// NewResolver cria um Resolver.
func NewResolver(f *Fetcher, depth int) *Resolver {
	return &Resolver{Fetcher: f, Depth: depth, seen: map[string]bool{}}
}

// Resolve analisa as Actions referenciadas pelo workflow file e, em largura,
// suas dependências. Devolve apenas os componentes ainda não vistos.
func (r *Resolver) Resolve(ctx context.Context, file string, refs []model.ActionRef) []*Component {
	type item struct {
		ref    model.ActionRef
		chain  []string
		parent string
		entry  model.Location
		depth  int
	}
	queue := make([]item, 0, len(refs))
	for _, a := range refs {
		queue = append(queue, item{a, []string{file}, file, model.Location{File: file, Pos: a.Pos}, 0})
	}

	var out []*Component
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		if it.ref.Kind == model.KindLocal {
			continue
		}
		// Primeiro filtro pelo ref como escrito, antes de gastar requisições.
		rawKey := strings.ToLower(it.ref.Slug()+"/"+it.ref.Path) + "@" + it.ref.Ref
		if r.seen[rawKey] {
			continue
		}
		r.seen[rawKey] = true

		c := &Component{Ref: it.ref, Chain: it.chain, ParentFile: it.parent, Entry: it.entry, Depth: it.depth, Trusted: IsTrusted(it.ref)}
		r.analyze(ctx, c)
		if c.SHA != "" {
			// Refs diferentes (tag e SHA) que levam ao mesmo commit.
			// Para refs por SHA completo, key == rawKey (já marcada acima).
			key := strings.ToLower(it.ref.Slug()+"/"+it.ref.Path) + "@" + c.SHA
			if key != rawKey && r.seen[key] {
				continue
			}
			r.seen[key] = true
		}
		out = append(out, c)

		if it.depth < r.Depth {
			for _, d := range c.Deps {
				queue = append(queue, item{d, append(append([]string{}, it.chain...), c.Label()), c.File(), it.entry, it.depth + 1})
			}
		}
	}
	return out
}

// analyze preenche c com a verificação (A) e o código obtido (B).
func (r *Resolver) analyze(ctx context.Context, c *Component) {
	c.RefType = ClassifyOffline(c.Ref)
	if c.Ref.Kind == model.KindDocker {
		c.Type = TypeDockerImage
		return
	}
	if c.Ref.Ref == "" {
		c.Err = errors.New("sem @ref: não há versão a buscar")
		return
	}
	if r.stopErr != nil {
		c.Err = r.stopErr
		return
	}

	sha, typ, err := r.Fetcher.Resolve(ctx, c.Ref.Owner, c.Ref.Repo, c.Ref.Ref)
	if err == nil {
		c.SHA, c.RefType = sha, typ
		if IsWorkflow(c.Ref) {
			// Um workflow é um arquivo só: não vale baixar o repositório inteiro.
			c.Dir, err = r.Fetcher.File(ctx, c.Ref.Owner, c.Ref.Repo, sha, c.Ref.Path)
		} else {
			c.Dir, err = r.Fetcher.Source(ctx, c.Ref.Owner, c.Ref.Repo, sha)
		}
	}
	var rl *RateLimitError
	switch {
	case errors.As(err, &rl):
		r.stopErr = err
		c.Err = err
		return
	case errors.Is(err, ErrNotFound):
		c.Visibility = VisInaccessible
		c.Err = err
		return
	case err != nil:
		c.Err = err
		return
	}
	c.Visibility = VisPublic

	if IsWorkflow(c.Ref) {
		c.MetaFile = c.Ref.Path
		wf, err := parser.ParseFile(filepath.Join(c.Dir, filepath.FromSlash(c.Ref.Path)))
		if err != nil {
			c.Err = err
			return
		}
		c.Type, c.Workflow, c.Deps = TypeWorkflow, wf, wf.Actions()
		return
	}

	for _, name := range []string{"action.yml", "action.yaml"} {
		rel := joinPath(c.Ref.Path, name)
		if _, err := os.Stat(filepath.Join(c.Dir, filepath.FromSlash(rel))); err == nil {
			c.MetaFile = rel
			break
		}
	}
	if c.MetaFile == "" {
		c.Err = fmt.Errorf("action.yml não encontrado em %s", c.Label())
		return
	}
	a, err := parser.ParseActionFile(filepath.Join(c.Dir, filepath.FromSlash(c.MetaFile)))
	if err != nil {
		c.Err = err
		return
	}
	c.Action = a
	using := strings.ToLower(a.Using)
	switch {
	case strings.HasPrefix(using, "node"):
		c.Type = TypeNode
	case using == "composite":
		c.Type = TypeComposite
		c.Deps = a.Actions()
	case using == "docker":
		c.Type = TypeDocker
		if strings.HasPrefix(a.Image, "docker://") {
			c.Deps = []model.ActionRef{model.ParseUses(a.Image, a.UsingPos)}
		}
	default:
		c.Type = using
	}
}

func joinPath(dir, name string) string {
	if dir == "" {
		return name
	}
	return strings.TrimSuffix(dir, "/") + "/" + name
}

// Findings devolve os achados da verificação do componente: Action
// inacessível e dependências sem fixação por hash.
func (c *Component) Findings() []model.Finding {
	var out []model.Finding
	if c.Visibility == VisInaccessible {
		out = append(out, model.Finding{
			RuleID:   "A1",
			Severity: model.Medium,
			Message: "Action não encontrada pela API (removida, renomeada ou privada): o código não pôde ser " +
				"analisado e, se o owner deixar de existir, o nome pode ser registrado por terceiros (repojacking)",
			File:      c.ParentFile,
			Pos:       c.Ref.Pos,
			Evidence:  "uses: " + c.Ref.Raw,
			Reference: "CICD-SEC-3",
		})
		if c.Depth > 0 {
			out[len(out)-1].Origin = strings.Join(c.Chain, " → ")
			entry := c.Entry
			out[len(out)-1].Entry = &entry
		}
	}
	for _, d := range c.Deps {
		for _, f := range rules.CheckPinned(c.File(), d) {
			c.Locate(&f, c.MetaFile)
			out = append(out, f)
		}
	}
	return out
}
