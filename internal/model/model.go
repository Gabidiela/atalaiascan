// Package model define os tipos compartilhados entre os módulos do AtalaiaScan.
package model

import (
	"fmt"
	"regexp"
	"strings"
)

// Severity classifica a gravidade de um achado.
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Low:
		return "Baixa"
	case Medium:
		return "Média"
	case High:
		return "Alta"
	case Critical:
		return "Crítica"
	}
	return "Desconhecida"
}

// Pos é uma posição (1-indexada) em um arquivo.
type Pos struct {
	Line int
	Col  int
}

// Finding é um achado de segurança produzido por qualquer módulo.
type Finding struct {
	RuleID    string
	Severity  Severity
	Message   string
	File      string
	Pos       Pos
	Evidence  string
	Reference string // categoria OWASP Top 10 CI/CD, ex.: CICD-SEC-3
	// Attention marca um ponto de atenção: o código analisado não basta para
	// afirmar o problema (depende de configuração do repositório ou do que uma
	// Action faz por dentro), então pede confirmação humana. Não conta no
	// código de saída. O valor zero é um achado.
	Attention bool
	// Origin é o caminho de dependência até o arquivo do achado, quando ele
	// não é o próprio workflow analisado (ex.: "ci.yml → org/a@v1 → org/b@main").
	Origin string
	// Entry é o `uses:` no workflow analisado que levou até o achado, quando
	// o achado está no código de uma Action (File não é um arquivo local).
	Entry *Location
	// URL aponta para o arquivo remoto do achado, quando houver.
	URL string
}

// Location é uma posição em um arquivo.
type Location struct {
	File string
	Pos  Pos
}

// ActionKind indica de onde vem uma referência `uses:`.
type ActionKind int

const (
	KindRemote  ActionKind = iota // owner/repo[/path]@ref
	KindLocal                     // ./caminho ou $/caminho (raiz do próprio repositório)
	KindDocker                    // docker://imagem:tag
	KindDynamic                   // contém ${{ }}: só se sabe o valor na execução
)

// ActionRef é uma referência `uses:` de um step ou de um job (workflow reutilizável).
type ActionRef struct {
	Raw   string
	Kind  ActionKind
	Owner string // remoto
	Repo  string // remoto, ou imagem quando Docker
	Path  string // subdiretório dentro do repositório remoto
	Ref   string // tag, branch, SHA ou digest; vazio se ausente
	Pos   Pos
}

var sha1Re = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// ParseUses interpreta o valor de um `uses:`.
func ParseUses(raw string, pos Pos) ActionRef {
	ref := ActionRef{Raw: raw, Pos: pos}
	switch {
	case strings.Contains(raw, "${{"):
		ref.Kind = KindDynamic
	case strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") || strings.HasPrefix(raw, "$/"):
		ref.Kind = KindLocal
	case strings.HasPrefix(raw, "docker://"):
		ref.Kind = KindDocker
		image := strings.TrimPrefix(raw, "docker://")
		if i := strings.Index(image, "@"); i >= 0 {
			ref.Repo, ref.Ref = image[:i], image[i+1:]
		} else if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
			ref.Repo, ref.Ref = image[:i], image[i+1:]
		} else {
			ref.Repo = image
		}
	default:
		ref.Kind = KindRemote
		path, version, _ := strings.Cut(raw, "@")
		ref.Ref = version
		parts := strings.SplitN(path, "/", 3)
		ref.Owner = parts[0]
		if len(parts) > 1 {
			ref.Repo = parts[1]
		}
		if len(parts) > 2 {
			ref.Path = parts[2]
		}
	}
	return ref
}

// Slug devolve owner/repo para Actions remotas.
func (a ActionRef) Slug() string {
	if a.Kind != KindRemote {
		return a.Raw
	}
	return a.Owner + "/" + a.Repo
}

// Key identifica unicamente a versão referenciada (para deduplicação).
func (a ActionRef) Key() string {
	return fmt.Sprintf("%s@%s", a.Slug(), a.Ref)
}

// IsPinned informa se a referência está fixada de forma imutável
// (SHA de commit para Actions remotas, digest para imagens Docker).
func (a ActionRef) IsPinned() bool {
	switch a.Kind {
	case KindLocal:
		return true
	case KindDocker:
		return strings.HasPrefix(a.Ref, "sha256:")
	default:
		return sha1Re.MatchString(a.Ref)
	}
}
