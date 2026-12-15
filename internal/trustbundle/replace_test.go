package trustbundle

import (
	"strings"
	"testing"
)

// A bundle with the installed version that is NOT the installed bundle is a rollback/replace attempt even when it chains to the installed digest, and
// --trust-genesis never overwrites an installed state, not even with a valid newer bundle.
func TestEqualVersionAndGenesisOverStateAreRefused(t *testing.T) {
	f := newFx(t)
	g := f.bundle(t, 1, "", nil)
	if err := Accept(g, f.state, true, now); err != nil {
		t.Fatal(err)
	}
	other := f.bundle(t, 1, g.Digest, nil) // same version, different content, chained to the installed digest
	if err := Accept(other, f.state, false, now); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("an equal-version replacement must be refused as a rollback: %v", err)
	}
	u2 := f.bundle(t, 2, g.Digest, nil)
	if err := Accept(u2, f.state, true, now); err == nil || !strings.Contains(err.Error(), "genesis") {
		t.Fatalf("--trust-genesis over an installed state must be refused even for a valid next bundle: %v", err)
	}
	if st, _ := LoadState(f.state); st == nil || st.Version != 1 {
		t.Fatalf("the refused bundles must not change the state: %+v", st)
	}
}
