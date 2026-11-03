// Package components implementa o Analisador de Componentes (módulo 3):
// verificação das Actions referenciadas (A), busca do código-fonte pela API
// do GitHub (B) e, a partir dele, a análise estática (C).
package components

import (
	"regexp"
	"strings"

	"github.com/Gabidiela/atalaiascan/internal/model"
)

// RefType classifica o `@ref` de uma Action.
type RefType int

const (
	RefUnknown  RefType = iota // não resolvido (sem acesso à API)
	RefNone                    // `uses:` sem @ref
	RefSHA                     // SHA completo de commit: imutável
	RefShortSHA                // SHA abreviado: ambíguo, pode colidir
	RefTag                     // tag: mutável, pode ser movida
	RefBranch                  // branch: muda a cada commit
	RefDigest                  // digest de imagem Docker (sha256:...): imutável
	RefImageTag                // tag de imagem Docker: mutável
	RefLocal                   // Action do próprio repositório: versionada com ele
)

func (t RefType) String() string {
	switch t {
	case RefNone:
		return "ausente"
	case RefSHA:
		return "sha"
	case RefShortSHA:
		return "sha-curto"
	case RefTag:
		return "tag"
	case RefBranch:
		return "branch"
	case RefDigest:
		return "digest"
	case RefImageTag:
		return "tag-imagem"
	case RefLocal:
		return "local"
	}
	return "desconhecido"
}

// Immutable informa se o tipo de ref garante sempre o mesmo código.
func (t RefType) Immutable() bool { return t == RefSHA || t == RefDigest || t == RefLocal }

var (
	fullSHARe  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	shortSHARe = regexp.MustCompile(`^[0-9a-fA-F]{7,39}$`)
)

// ClassifyOffline classifica o ref sem consultar a API. Para Actions remotas
// só distingue SHA e ausência; tag e branch exigem a API (ver Client.ResolveRef).
func ClassifyOffline(a model.ActionRef) RefType {
	switch a.Kind {
	case model.KindDocker:
		if strings.HasPrefix(a.Ref, "sha256:") {
			return RefDigest
		}
		return RefImageTag
	case model.KindRemote:
		switch {
		case a.Ref == "":
			return RefNone
		case fullSHARe.MatchString(a.Ref):
			return RefSHA
		}
	}
	return RefUnknown
}

// TrustedOwners são as organizações cujas Actions são consideradas de fonte
// confiável: as mantidas pelo próprio GitHub.
var TrustedOwners = map[string]bool{
	"actions": true,
	"github":  true,
}

// IsTrusted informa se a Action vem de uma fonte confiável.
func IsTrusted(a model.ActionRef) bool {
	return a.Kind == model.KindRemote && TrustedOwners[strings.ToLower(a.Owner)]
}

// Visibility é a visibilidade do repositório da Action, vista pela API.
type Visibility int

const (
	VisUnknown      Visibility = iota // não consultado
	VisPublic                         // código obtido
	VisInaccessible                   // 404: privado, removido ou renomeado
	VisLocal                          // no próprio repositório analisado
)

func (v Visibility) String() string {
	switch v {
	case VisPublic:
		return "pública"
	case VisInaccessible:
		return "inacessível"
	case VisLocal:
		return "local"
	}
	return "desconhecida"
}

// IsWorkflow informa se a referência aponta para um workflow reutilizável
// (owner/repo/.github/workflows/x.yml@ref) em vez de uma Action.
func IsWorkflow(a model.ActionRef) bool {
	p := strings.ToLower(a.Path)
	return strings.HasPrefix(p, ".github/workflows/") &&
		(strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"))
}
