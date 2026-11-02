package parser

import (
	"fmt"
	"os"

	"github.com/Gabidiela/atalaiascan/internal/model"

	"gopkg.in/yaml.v3"
)

// Action é a estrutura de um arquivo de metadados `action.yml`.
type Action struct {
	File     string
	Name     string
	Using    string // valor de runs.using: node20, composite, docker...
	UsingPos model.Pos
	Main     string  // runs.main (Actions JavaScript)
	Pre      string  // runs.pre
	Post     string  // runs.post
	Image    string  // runs.image (Actions Docker): Dockerfile ou docker://...
	Steps    []*Step // runs.steps (Actions composite)
}

// ParseActionFile lê e interpreta um arquivo `action.yml`.
func ParseActionFile(path string) (*Action, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseAction(path, data)
}

// ParseAction interpreta o conteúdo de um `action.yml`. file é usado apenas nos relatórios.
func ParseAction(file string, data []byte) (*Action, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: YAML inválido: %w", file, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, fmt.Errorf("%s: arquivo vazio", file)
	}
	root := deref(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: a raiz da action deve ser um mapa", file)
	}
	runs := get(root, "runs")
	if runs == nil {
		return nil, fmt.Errorf("%s: action sem a chave `runs`", file)
	}

	a := &Action{
		File:  file,
		Name:  scalar(get(root, "name")),
		Main:  scalar(get(runs, "main")),
		Pre:   scalar(get(runs, "pre")),
		Post:  scalar(get(runs, "post")),
		Image: scalar(get(runs, "image")),
	}
	if u := get(runs, "using"); u != nil {
		a.Using = scalar(u)
		a.UsingPos = pos(u)
	}
	if steps := deref(get(runs, "steps")); steps != nil && steps.Kind == yaml.SequenceNode {
		for _, s := range steps.Content {
			a.Steps = append(a.Steps, parseStep(s))
		}
	}
	return a, nil
}

// Actions devolve as referências `uses:` dos passos de uma Action composite,
// sem duplicatas e sem as locais.
func (a *Action) Actions() []model.ActionRef {
	seen := map[string]bool{}
	var out []model.ActionRef
	for _, s := range a.Steps {
		if s.Uses == nil || s.Uses.Kind == model.KindLocal || seen[s.Uses.Raw] {
			continue
		}
		seen[s.Uses.Raw] = true
		out = append(out, *s.Uses)
	}
	return out
}
