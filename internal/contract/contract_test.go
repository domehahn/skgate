package contract

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/fsutil/fsutiltest"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func newSigner(t *testing.T) *Signer {
	t.Helper()
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	s, err := NewSigner(sk, "test")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func payload() Payload {
	return Payload{DecisionID: "d1", Decision: "ALLOW", Environment: "production", ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		RuntimePolicy: RuntimePolicy{SchemaVersion: "1.0.0", ArtifactDigest: "sha256:" + strings.Repeat("a", 64), AllowedCommands: []string{}, AllowedSecrets: []string{}, TimeoutSeconds: 1, MaxOutputBytes: 1}}
}

func TestSignVerifyRoundTripAndRejections(t *testing.T) {
	s := newSigner(t)
	env, err := s.Sign(payload())
	if err != nil {
		t.Fatal(err)
	}
	p, err := Verify(env, s.PublicKey(), now)
	if err != nil || p.IssuedBy != "test" || p.Audience != AudienceSkrun || p.KeyID != s.KeyID() {
		t.Fatalf("%v %+v", err, p)
	}
	other := newSigner(t)
	if _, err := Verify(env, other.PublicKey(), now); err == nil {
		t.Error("verified with another key")
	}
	if _, err := Verify(env, s.PublicKey(), now.Add(2*time.Hour)); err == nil {
		t.Error("expired decision verified")
	}
	bad := env
	bad.PayloadType = "application/json"
	if _, err := Verify(bad, s.PublicKey(), now); err == nil {
		t.Error("wrong payloadType verified")
	}
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	bad = env
	bad.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "production", "staging000", 1)))
	if _, err := Verify(bad, s.PublicKey(), now); err == nil {
		t.Error("tampered payload verified")
	}
	// a DENY is not a decision that can be consumed even when signed
	d := payload()
	d.Decision = "DENY"
	env2, _ := s.Sign(d)
	if _, err := Verify(env2, s.PublicKey(), now); err == nil {
		t.Error("signed DENY verified as a decision")
	}
}

func TestLoadSignerRefusesLooseModesAndBadKeys(t *testing.T) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	f := filepath.Join(dir, "k")
	if err := fsutil.WritePrivateFile(f, []byte(hex.EncodeToString(sk))); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(f, ""); err != nil {
		t.Errorf("owner-only key refused: %v", err)
	}
	// widened the way an operator would on this platform: chmod 644 on unix, an Everyone-read ACE on Windows
	if err := fsutiltest.GrantOthersRead(f); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(f, ""); err == nil {
		t.Error("key readable by others accepted")
	}
	_ = fsutil.WritePrivateFile(filepath.Join(dir, "short"), []byte("abcd"))
	if _, err := LoadSigner(filepath.Join(dir, "short"), ""); err == nil {
		t.Error("short key accepted")
	}
	if _, err := LoadSigner(filepath.Join(dir, "missing"), ""); err == nil {
		t.Error("missing key accepted")
	}
}
