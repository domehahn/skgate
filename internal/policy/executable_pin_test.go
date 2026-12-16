package policy

import "testing"

// An executable pin must name a well-formed digest: a pin that cannot match anything would silently pin nothing.
func TestMalformedExecutablePinDigestIsRefused(t *testing.T) {
	p, _ := basePolicy(t)
	p.Runtime.AllowedCommands = []string{"git"}
	p.Runtime.Executables = map[string]ExecutablePin{"git": {Path: "/usr/bin/git", SHA256: "sha256:not-a-digest"}}
	if p.Validate() == nil {
		t.Fatal("a malformed sha256 pin must be refused")
	}
	p.Runtime.Executables["git"] = ExecutablePin{Path: "/usr/bin/git", SHA256: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	if err := p.Validate(); err != nil {
		t.Fatalf("a well-formed pin: %v", err)
	}
}
