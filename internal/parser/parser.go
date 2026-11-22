// Package parser lê workflows do GitHub Actions e os estrutura preservando
// a posição (linha/coluna) de cada elemento.
package parser

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"

	"gopkg.in/yaml.v3"
)

// KV é um par chave/valor com as posições da chave e do valor.
type KV struct {
	Key      string
	Value    string
	Pos      model.Pos
	ValuePos model.Pos
	Literal  bool // valor em bloco literal (`|`): o conteúdo começa na linha seguinte
}

// Permissions representa um bloco `permissions:`. Shorthand é preenchido
// para as formas `read-all` / `write-all`; Scopes para a forma de mapa.
type Permissions struct {
	Pos       model.Pos
	Shorthand string
	Scopes    []KV
}

// Trigger é um evento em `on:`.
type Trigger struct {
	Name string
	Pos  model.Pos
}

// Step é um passo de um job.
type Step struct {
	Pos    model.Pos
	ID     string
	Name   string
	Uses   *model.ActionRef
	Run    string
	RunPos model.Pos
	// RunLiteral indica `run: |`: o conteúdo começa na linha seguinte a RunPos.
	RunLiteral bool
	Shell      string // valor de `shell:`; vazio usa o padrão do runner (bash)
	If         string // condição `if:` do step
	With       []KV
	Env        []KV
}

// Job é um job do workflow. Uses é preenchido para workflows reutilizáveis.
type Job struct {
	ID          string
	Pos         model.Pos
	Name        string
	Permissions *Permissions // nil quando o job não define permissions
	Env         []KV
	Uses        *model.ActionRef
	// SecretsInherit indica `secrets: inherit` em uma chamada de workflow reutilizável.
	SecretsInherit bool
	Steps          []*Step
	// Needs lista os jobs dos quais este depende (`needs:`).
	Needs []string
	// Environment é o ambiente de implantação do job (`environment:`), que pode
	// exigir aprovação manual antes da execução. Vazio quando não há.
	Environment string
	// If é a condição `if:` do job.
	If string
	// Images são as imagens de contêiner do job (`container:` e `services:`).
	Images []Image
}

// Image é uma imagem de contêiner declarada em `container:` ou `services:`.
type Image struct {
	Ref   string
	Pos   model.Pos
	Where string // "container" ou "services.<nome>"
}

// Workflow é a estrutura navegável de um arquivo de workflow.
type Workflow struct {
	File     string
	Name     string
	Triggers []Trigger
	// InputTypes guarda o tipo declarado de cada input de `workflow_dispatch` e
	// `workflow_call` (boolean, number, choice, environment, string), com o nome
	// em minúsculas. Se o mesmo nome tem tipos diferentes nos dois gatilhos,
	// vale o menos restrito (string).
	InputTypes  map[string]string
	Permissions *Permissions // nil quando o workflow não define permissions
	Env         []KV
	Jobs        []*Job
}

// ParseFile lê e interpreta um arquivo de workflow.
func ParseFile(path string) (*Workflow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, data)
}

// Parse interpreta o conteúdo de um workflow. file é usado apenas nos relatórios.
func Parse(file string, data []byte) (*Workflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: YAML inválido: %w", file, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, fmt.Errorf("%s: arquivo vazio", file)
	}
	root := deref(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: a raiz do workflow deve ser um mapa", file)
	}

	jobsNode := get(root, "jobs")
	if jobsNode == nil {
		return nil, fmt.Errorf("%s: %w", file, errNoJobs)
	}

	wf := &Workflow{
		File:        file,
		Name:        scalar(get(root, "name")),
		Triggers:    parseTriggers(get(root, "on")),
		InputTypes:  parseInputTypes(get(root, "on")),
		Permissions: parsePermissions(get(root, "permissions")),
		Env:         keyValues(get(root, "env")),
	}
	for _, f := range fields(jobsNode) {
		wf.Jobs = append(wf.Jobs, parseJob(f.key, f.val))
	}
	return wf, nil
}

var errNoJobs = errors.New("workflow sem a chave `jobs`")

func parseTriggers(n *yaml.Node) []Trigger {
	n = deref(n)
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []Trigger{{Name: n.Value, Pos: pos(n)}}
	case yaml.SequenceNode:
		var out []Trigger
		for _, c := range n.Content {
			if s := scalar(c); s != "" {
				out = append(out, Trigger{Name: s, Pos: pos(c)})
			}
		}
		return out
	case yaml.MappingNode:
		var out []Trigger
		for _, f := range fields(n) {
			out = append(out, Trigger{Name: f.key.Value, Pos: pos(f.key)})
		}
		return out
	}
	return nil
}

// parseInputTypes extrai o tipo dos inputs declarados em `on.workflow_dispatch`
// e `on.workflow_call`. Inputs sem `type` são texto (string).
func parseInputTypes(on *yaml.Node) map[string]string {
	out := map[string]string{}
	for _, trig := range []string{"workflow_dispatch", "workflow_call"} {
		for _, in := range fields(get(deref(on), trig)) {
			if in.key.Value != "inputs" {
				continue
			}
			for _, f := range fields(in.val) {
				typ := strings.ToLower(scalar(get(f.val, "type")))
				if typ == "" {
					typ = "string"
				}
				name := strings.ToLower(f.key.Value)
				if old, ok := out[name]; ok && old != typ {
					typ = "string" // tipos diferentes: vale o menos restrito
				}
				out[name] = typ
			}
		}
	}
	return out
}

func parsePermissions(n *yaml.Node) *Permissions {
	n = deref(n)
	if n == nil {
		return nil
	}
	p := &Permissions{Pos: pos(n)}
	switch n.Kind {
	case yaml.ScalarNode:
		p.Shorthand = n.Value
	case yaml.MappingNode:
		p.Scopes = keyValues(n)
	}
	return p
}

func parseJob(key, n *yaml.Node) *Job {
	j := &Job{
		ID:          key.Value,
		Pos:         pos(key),
		Name:        scalar(get(n, "name")),
		Permissions: parsePermissions(get(n, "permissions")),
		Env:         keyValues(get(n, "env")),
		If:          scalar(get(n, "if")),
	}
	if u := get(n, "uses"); u != nil {
		ref := model.ParseUses(scalar(u), pos(u))
		j.Uses = &ref
	}
	j.SecretsInherit = scalar(get(n, "secrets")) == "inherit"
	switch nd := deref(get(n, "needs")); {
	case nd == nil:
	case nd.Kind == yaml.ScalarNode:
		j.Needs = []string{nd.Value}
	case nd.Kind == yaml.SequenceNode:
		for _, c := range nd.Content {
			if v := scalar(c); v != "" {
				j.Needs = append(j.Needs, v)
			}
		}
	}
	if env := deref(get(n, "environment")); env != nil {
		if env.Kind == yaml.ScalarNode {
			j.Environment = env.Value
		} else if name := scalar(get(env, "name")); name != "" {
			j.Environment = name
		}
	}
	if c := deref(get(n, "container")); c != nil {
		if c.Kind == yaml.ScalarNode {
			j.Images = append(j.Images, Image{Ref: c.Value, Pos: pos(c), Where: "container"})
		} else if img := get(c, "image"); img != nil && scalar(img) != "" {
			j.Images = append(j.Images, Image{Ref: scalar(img), Pos: pos(img), Where: "container"})
		}
	}
	if sv := deref(get(n, "services")); sv != nil && sv.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(sv.Content); i += 2 {
			if img := get(deref(sv.Content[i+1]), "image"); img != nil && scalar(img) != "" {
				j.Images = append(j.Images, Image{Ref: scalar(img), Pos: pos(img), Where: "services." + sv.Content[i].Value})
			}
		}
	}
	if steps := deref(get(n, "steps")); steps != nil && steps.Kind == yaml.SequenceNode {
		for _, s := range steps.Content {
			j.Steps = append(j.Steps, parseStep(s))
		}
	}
	return j
}

func parseStep(n *yaml.Node) *Step {
	n = deref(n)
	s := &Step{
		Pos:   pos(n),
		ID:    scalar(get(n, "id")),
		Name:  scalar(get(n, "name")),
		Shell: scalar(get(n, "shell")),
		If:    scalar(get(n, "if")),
		With:  keyValues(get(n, "with")),
		Env:   keyValues(get(n, "env")),
	}
	if u := get(n, "uses"); u != nil {
		ref := model.ParseUses(scalar(u), pos(u))
		s.Uses = &ref
	}
	if r := get(n, "run"); r != nil {
		s.Run = scalar(r)
		s.RunPos = pos(r)
		s.RunLiteral = deref(r).Style&yaml.LiteralStyle != 0
	}
	return s
}

// Actions devolve todas as referências `uses:` do workflow (steps e workflows
// reutilizáveis), incluindo as locais, sem duplicatas, na ordem em que aparecem.
func (w *Workflow) Actions() []model.ActionRef {
	seen := map[string]bool{}
	var out []model.ActionRef
	add := func(r *model.ActionRef) {
		if r == nil || seen[r.Raw] {
			return
		}
		seen[r.Raw] = true
		out = append(out, *r)
	}
	for _, j := range w.Jobs {
		add(j.Uses)
		for _, s := range j.Steps {
			add(s.Uses)
		}
	}
	return out
}
