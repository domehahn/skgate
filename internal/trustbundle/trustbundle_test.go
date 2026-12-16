package trustbundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

type fx struct {
	root  ed25519.PrivateKey
	roots []ed25519.PublicKey
	state string
}

func newFx(t *testing.T) fx {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return fx{priv, []ed25519.PublicKey{pub}, filepath.Join(t.TempDir(), "state", "trust.json")}
}

func (f fx) bundle(t *testing.T, version int64, prev string, mut func(*Bundle)) *Verified {
	_, key := testutil.Key(t, "ev-"+string(rune('a'+version)))
	b := Bundle{Version: version, PreviousDigest: prev, IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
		TrustedKeys: []attestation.TrustedKey{key}}
	if mut != nil {
		mut(&b)
	}
	env, err := Sign(f.root, b)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(env, f.roots, now)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGenesisThenChainedUpdates(t *testing.T) {
	f := newFx(t)
	g := f.bundle(t, 1, "", nil)
	if err := Accept(g, f.state, true, now); err != nil {
		t.Fatal(err)
	}
	u2 := f.bundle(t, 2, g.Digest, nil)
	if err := Accept(u2, f.state, false, now); err != nil {
		t.Fatal(err)
	}
	// the same bundle again is a restart, not an update
	if err := Accept(u2, f.state, false, now); err != nil {
		t.Fatalf("restart with the installed bundle: %v", err)
	}
	st, _ := LoadState(f.state)
	if st.Version != 2 || st.Digest != u2.Digest {
		t.Fatalf("state: %+v", st)
	}
}

func TestNoTrustOnFirstUse(t *testing.T) {
	f := newFx(t)
	if err := Accept(f.bundle(t, 1, "", nil), f.state, false, now); err == nil || !strings.Contains(err.Error(), "--trust-genesis") {
		t.Fatalf("a first registry was installed implicitly: %v", err)
	}
	if _, err := os.Stat(f.state); err == nil {
		t.Fatal("state written after a refusal")
	}
	for name, v := range map[string]*Verified{"version 2": f.bundle(t, 2, "", nil), "with a previous digest": f.bundle(t, 1, "sha256:"+strings.Repeat("a", 64), nil)} {
		if err := Accept(v, f.state, true, now); err == nil {
			t.Errorf("genesis with %s accepted", name)
		}
	}
	// genesis is not a way to reset an existing installation
	_ = Accept(f.bundle(t, 1, "", nil), f.state, true, now)
	if err := Accept(f.bundle(t, 1, "", func(b *Bundle) { b.ExpiresAt = now.Add(48 * time.Hour).Format(time.RFC3339) }), f.state, true, now); err == nil {
		t.Fatal("--trust-genesis re-installed over an existing state")
	}
}

func TestRollbackForkAndSkipAreRefused(t *testing.T) {
	f := newFx(t)
	g := f.bundle(t, 1, "", nil)
	_ = Accept(g, f.state, true, now)
	u2 := f.bundle(t, 2, g.Digest, nil)
	_ = Accept(u2, f.state, false, now)
	// an old, still validly signed bundle (it may trust a key that was removed since)
	if err := Accept(g, f.state, false, now); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("rollback to version 1: %v", err)
	}
	// a fork: version 3 that chains to the wrong predecessor
	if err := Accept(f.bundle(t, 3, g.Digest, nil), f.state, false, now); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Fatalf("fork: %v", err)
	}
	// a skipped update: version 4 chaining to something that is not installed
	if err := Accept(f.bundle(t, 4, "sha256:"+strings.Repeat("b", 64), nil), f.state, false, now); err == nil {
		t.Fatal("a skipped update was accepted")
	}
	// another bundle of the SAME version (different content) is not an update either
	if err := Accept(f.bundle(t, 2, g.Digest, func(b *Bundle) { b.ExpiresAt = now.Add(72 * time.Hour).Format(time.RFC3339) }), f.state, false, now); err == nil {
		t.Fatal("a different bundle of the installed version was accepted")
	}
	st, _ := LoadState(f.state)
	if st.Version != 2 || st.Digest != u2.Digest {
		t.Fatalf("a refused bundle changed the state: %+v", st)
	}
}

func TestSignatureAndStructureRules(t *testing.T) {
	f := newFx(t)
	mk := func(root ed25519.PrivateKey, mut func(*Bundle)) (attestation.DSSEEnvelope, error) {
		_, key := testutil.Key(t, "ev")
		b := Bundle{Version: 1, IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), TrustedKeys: []attestation.TrustedKey{key}}
		if mut != nil {
			mut(&b)
		}
		return Sign(root, b)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	env, _ := mk(other, nil)
	if _, err := Verify(env, f.roots, now); err == nil || !strings.Contains(err.Error(), "pinned root") {
		t.Errorf("a bundle signed by an unpinned key: %v", err)
	}
	if _, err := Verify(env, nil, now); err == nil {
		t.Error("verified without a pinned root")
	}
	env, _ = mk(f.root, func(b *Bundle) {
		b.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
		b.IssuedAt = now.Add(-time.Hour).Format(time.RFC3339)
	})
	if _, err := Verify(env, f.roots, now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired registry: %v", err)
	}
	env, _ = mk(f.root, func(b *Bundle) { b.TrustedKeys = nil })
	if _, err := Verify(env, f.roots, now); err == nil {
		t.Error("a registry that trusts nothing was accepted")
	}
	env, _ = mk(f.root, func(b *Bundle) {
		b.IssuedAt = now.Add(time.Hour).Format(time.RFC3339)
		b.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339)
	})
	if _, err := Verify(env, f.roots, now); err == nil {
		t.Error("a registry issued in the future was accepted")
	}
	env, _ = mk(f.root, nil)
	env.PayloadType = "application/vnd.skgate.decision.v1+json"
	if _, err := Verify(env, f.roots, now); err == nil {
		t.Error("another payload type was accepted")
	}
	env, _ = mk(f.root, nil)
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"version":1`, `"version":9`, 1)))
	if _, err := Verify(env, f.roots, now); err == nil {
		t.Error("a tampered bundle was accepted")
	}
}

func TestCorruptStateRefusesToStart(t *testing.T) {
	f := newFx(t)
	_ = os.MkdirAll(filepath.Dir(f.state), 0o700)
	_ = os.WriteFile(f.state, []byte(`{"version":0}`), 0o600)
	if err := Accept(f.bundle(t, 1, "", nil), f.state, true, now); err == nil {
		t.Fatal("a corrupt state was overwritten silently")
	}
}

func TestRootKeyFileParsing(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hexs := ""
	for _, b := range pub {
		hexs += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15])
	}
	if ks, err := ParseRootKeys([]byte("# root\n" + hexs + "\n")); err != nil || len(ks) != 1 {
		t.Fatalf("%v %v", ks, err)
	}
	for _, bad := range []string{"", "# only a comment\n", "zz\n", hexs[:10] + "\n"} {
		if _, err := ParseRootKeys([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
