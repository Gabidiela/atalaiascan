package model

import "testing"

func TestParseUses(t *testing.T) {
	sha := "11bd71901bbe5b1630ceea73d27597364c9af683"
	tests := []struct {
		raw    string
		kind   ActionKind
		owner  string
		repo   string
		path   string
		ref    string
		pinned bool
	}{
		{"actions/checkout@v4", KindRemote, "actions", "checkout", "", "v4", false},
		{"actions/checkout@" + sha, KindRemote, "actions", "checkout", "", sha, true},
		{"org/repo/sub/dir@main", KindRemote, "org", "repo", "sub/dir", "main", false},
		{"org/repo", KindRemote, "org", "repo", "", "", false},
		{"./local", KindLocal, "", "", "", "", true},
		{"$/.github/workflows/build.yml", KindLocal, "", "", "", "", true},
		{"${{ matrix.action }}", KindDynamic, "", "", "", "", false},
		{"org/${{ inputs.name }}@v1", KindDynamic, "", "", "", "", false},
		{"docker://alpine:3.19", KindDocker, "", "alpine", "", "3.19", false},
		{"docker://ghcr.io/o/i:1@sha256:abc", KindDocker, "", "ghcr.io/o/i:1", "", "sha256:abc", true},
		{"docker://localhost:5000/img", KindDocker, "", "localhost:5000/img", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			a := ParseUses(tt.raw, Pos{})
			if a.Kind != tt.kind || a.Owner != tt.owner || a.Repo != tt.repo ||
				a.Path != tt.path || a.Ref != tt.ref || a.IsPinned() != tt.pinned {
				t.Errorf("ParseUses(%q) = %+v, pinned=%v", tt.raw, a, a.IsPinned())
			}
		})
	}
}
