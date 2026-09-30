package parser

import (
	"github.com/Gabidiela/atalaiascan/internal/model"

	"gopkg.in/yaml.v3"
)

type field struct {
	key *yaml.Node
	val *yaml.Node
}

// deref segue aliases YAML até o nó real.
func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// fields devolve os pares de um mapping na ordem original, expandindo
// chaves de merge (`<<`).
func fields(n *yaml.Node) []field {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	var out []field
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], deref(n.Content[i+1])
		if k.Value == "<<" && k.Tag == "!!merge" {
			switch {
			case v == nil:
			case v.Kind == yaml.MappingNode:
				out = append(out, fields(v)...)
			case v.Kind == yaml.SequenceNode:
				for _, m := range v.Content {
					out = append(out, fields(m)...)
				}
			}
			continue
		}
		out = append(out, field{k, v})
	}
	return out
}

// get devolve o valor de uma chave do mapping, ou nil.
func get(n *yaml.Node, key string) *yaml.Node {
	for _, f := range fields(n) {
		if f.key.Value == key {
			return f.val
		}
	}
	return nil
}

// scalar devolve o texto de um nó escalar ("" se não for escalar).
func scalar(n *yaml.Node) string {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func pos(n *yaml.Node) model.Pos {
	if n == nil {
		return model.Pos{}
	}
	return model.Pos{Line: n.Line, Col: n.Column}
}

// keyValues converte um mapping de escalares em []KV.
func keyValues(n *yaml.Node) []KV {
	var out []KV
	for _, f := range fields(n) {
		out = append(out, KV{
			Key: f.key.Value, Value: scalar(f.val), Pos: pos(f.key), ValuePos: pos(f.val),
			Literal: f.val != nil && f.val.Style&yaml.LiteralStyle != 0,
		})
	}
	return out
}
