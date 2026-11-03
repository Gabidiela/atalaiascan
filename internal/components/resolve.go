package components

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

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

	// Local indica uma Action do próprio repositório analisado (uses: ./x):
	// Dir é a raiz do repositório e os arquivos são reportados pelo caminho local.
	Local bool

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
	if c.Local {
		return filepath.Join(c.Dir, filepath.FromSlash(rel))
	}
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
	if c.Local {
		return // arquivo do próprio repositório: a localização já é direta
	}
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
	Workers int // Actions verificadas e baixadas em paralelo

	seen    map[string]bool // refs como escritas (owner/repo/path@ref), já enfileiradas
	commits map[string]bool // componentes consolidados (owner/repo/path@sha)
	mu      sync.Mutex
	stopErr error // erro que interrompe novas buscas (rate limit)
}

// NewResolver cria um Resolver.
func NewResolver(f *Fetcher, depth int) *Resolver {
	return &Resolver{Fetcher: f, Depth: depth, Workers: 8, seen: map[string]bool{}, commits: map[string]bool{}}
}

// Root é um workflow analisado e as Actions que ele referencia.
type Root struct {
	File string
	// RepoDir é a raiz do repositório do workflow, usada para as Actions
	// locais (uses: ./x); vazio se desconhecida.
	RepoDir string
	Refs    []model.ActionRef
}

type item struct {
	ref     model.ActionRef
	chain   []string
	parent  string
	entry   model.Location
	depth   int
	repoDir string // raiz para resolver refs locais; vazio fora do repositório analisado
}

func (it item) key() string {
	if it.ref.Kind == model.KindLocal {
		return "local:" + it.repoDir + ":" + localPath(it.ref.Raw)
	}
	return strings.ToLower(it.ref.Slug()+"/"+it.ref.Path) + "@" + it.ref.Ref
}

// Resolve analisa as Actions referenciadas por um único workflow.
func (r *Resolver) Resolve(ctx context.Context, file string, refs []model.ActionRef) []*Component {
	return r.ResolveAll(ctx, []Root{{File: file, Refs: refs}})
}

// ResolveAll analisa, em largura, as Actions referenciadas pelos workflows e
// suas dependências. Cada nível é verificado e baixado em paralelo; a ordem
// do resultado segue a ordem das referências. Devolve apenas os componentes
// ainda não vistos por este Resolver.
func (r *Resolver) ResolveAll(ctx context.Context, roots []Root) []*Component {
	var level []item
	for _, root := range roots {
		for _, a := range root.Refs {
			level = append(level, item{a, []string{root.File}, root.File,
				model.Location{File: root.File, Pos: a.Pos}, 0, root.RepoDir})
		}
	}

	var out []*Component
	for len(level) > 0 && ctx.Err() == nil {
		// 1. Filtra pelo ref como escrito, antes de gastar requisições.
		var todo []item
		for _, it := range level {
			if it.ref.Kind == model.KindDynamic {
				continue // valor só conhecido na execução (já reportado pela R5)
			}
			if it.ref.Kind == model.KindLocal && (it.repoDir == "" || IsWorkflow(model.ActionRef{Path: localPath(it.ref.Raw)})) {
				// Fora do repositório analisado não há como resolver; workflows
				// locais já são analisados como workflows.
				continue
			}
			if k := it.key(); !r.seen[k] {
				r.seen[k] = true
				todo = append(todo, it)
			}
		}

		// 2. Verifica e baixa em paralelo.
		cs := make([]*Component, len(todo))
		sem := make(chan struct{}, max(r.Workers, 1))
		var wg sync.WaitGroup
		for i, it := range todo {
			cs[i] = &Component{Ref: it.ref, Chain: it.chain, ParentFile: it.parent, Entry: it.entry,
				Depth: it.depth, Trusted: IsTrusted(it.ref)}
			wg.Add(1)
			sem <- struct{}{}
			go func(c *Component, repoDir string) {
				defer func() { <-sem; wg.Done() }()
				if c.Ref.Kind == model.KindLocal {
					r.analyzeLocal(c, repoDir)
				} else {
					r.analyze(ctx, c)
				}
			}(cs[i], it.repoDir)
		}
		wg.Wait()

		// 3. Consolida na ordem original e monta o próximo nível.
		var next []item
		for i, c := range cs {
			it := todo[i]
			if c.SHA != "" && !c.Local {
				// Refs diferentes (tag e SHA) que levam ao mesmo commit: fica a primeira.
				key := strings.ToLower(it.ref.Slug()+"/"+it.ref.Path) + "@" + c.SHA
				if r.commits[key] {
					continue
				}
				r.commits[key] = true
			}
			out = append(out, c)

			if it.depth < r.Depth {
				// Dependências de uma Action local continuam no repositório
				// analisado; as de uma Action remota, não.
				depRepo := ""
				if c.Local {
					depRepo = it.repoDir
				}
				for _, d := range c.Deps {
					next = append(next, item{d, append(append([]string{}, it.chain...), c.Label()), c.File(),
						it.entry, it.depth + 1, depRepo})
				}
			}
		}
		level = next
	}
	return out
}

// localPath normaliza uma referência local (./x, $/x) para um caminho
// relativo à raiz do repositório.
func localPath(raw string) string {
	p := strings.TrimPrefix(strings.TrimPrefix(raw, "$/"), "./")
	return path.Clean(p)
}

// analyzeLocal lê uma Action do próprio repositório analisado.
func (r *Resolver) analyzeLocal(c *Component, repoDir string) {
	c.Local, c.Dir, c.RefType, c.Visibility = true, repoDir, RefLocal, VisLocal
	rel := localPath(c.Ref.Raw)
	if rel == ".." || strings.HasPrefix(rel, "../") {
		c.Err = fmt.Errorf("caminho fora do repositório: %s", c.Ref.Raw)
		return
	}
	c.Ref.Path = rel
	r.readAction(c)
}

func (r *Resolver) stopped() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopErr
}

func (r *Resolver) stop(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopErr == nil {
		r.stopErr = err
	}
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
	if err := r.stopped(); err != nil {
		c.Err = err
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
		r.stop(err)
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
	r.readAction(c)
}

// readAction lê o action.yml do componente (em c.Dir/c.Ref.Path) e define
// o tipo e as dependências.
func (r *Resolver) readAction(c *Component) {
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
