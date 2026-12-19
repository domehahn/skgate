package contract

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/testutil/transitstub"
)

func transitSigner(t *testing.T, s *transitstub.Stub, key string) *Signer {
	t.Helper()
	ks, err := NewTransitKeySigner(TransitConfig{Addr: s.URL, Key: key, Token: s.Token})
	if err != nil {
		t.Fatal(err)
	}
	sg, err := NewSignerFrom(ks, "")
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// A decision signed through Transit is an ordinary Decision Contract v1 envelope: the reference verifier accepts it with the Transit public key,
// the key id is the fingerprint of that key, the signer never held the private key, and the pinned version is named in every sign request.
func TestTransitSignerSignsVerifiableDecisions(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	pub := s.AddKey("skgate-decision", nil)
	sg := transitSigner(t, s, "skgate-decision")
	if sg.Custody() != CustodyTransit || sg.KeyID() != KeyID(pub) || !pub.Equal(sg.PublicKey()) {
		t.Fatalf("custody %q key id %q", sg.Custody(), sg.KeyID())
	}
	env, err := sg.Sign(payload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, pub, now); err != nil {
		t.Fatalf("Transit-signed decision does not verify: %v", err)
	}
	if s.Signs.Load() != 1 || s.LastKeyVersion.Load() != 1 {
		t.Fatalf("signs=%d version=%d", s.Signs.Load(), s.LastKeyVersion.Load())
	}
	// statements (anchors, epochs), status answers and authorizations go through the same key
	sig, err := sg.SignStatement("anchor", []byte("m"))
	if err != nil || !VerifyStatement(pub, "anchor", []byte("m"), sig) {
		t.Fatalf("statement: %v", err)
	}
	if _, err := sg.SignStatus(StatusPayload{DecisionID: "d1", Nonce: strings.Repeat("n", 16)}); err != nil {
		t.Fatal(err)
	}
}

// Every way the custody service can misbehave is a refusal: nothing is signed, no envelope is produced.
func TestTransitSignerRefusesBadAnswers(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	s.AddKey("k", nil)
	sg := transitSigner(t, s, "k")
	_, other, _ := ed25519.GenerateKey(nil)
	for name, bend := range map[string]func(string) string{
		"signature by another key": func(string) string {
			return "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(other, []byte("x")))
		},
		"other version":    func(sig string) string { return strings.Replace(sig, "vault:v1:", "vault:v2:", 1) },
		"no prefix":        func(sig string) string { return strings.TrimPrefix(sig, "vault:v1:") },
		"not base64":       func(string) string { return "vault:v1:@@@" },
		"truncated":        func(sig string) string { return sig[:len(sig)-8] },
		"empty":            func(string) string { return "" },
		"tampered sig":     func(sig string) string { b := []byte(sig); b[len(b)-3] ^= 1; return string(b) },
		"wrong scheme tag": func(sig string) string { return strings.Replace(sig, "vault:", "bao:", 1) },
	} {
		s.Misbehave = bend
		if env, err := sg.Sign(payload()); err == nil {
			t.Errorf("%s: signed anyway (%v)", name, env.Signatures)
		}
		if _, err := sg.SignStatement("d", []byte("m")); err == nil {
			t.Errorf("%s: statement signed anyway", name)
		}
	}
	s.Misbehave = nil
	s.FailSign.Store(true)
	if _, err := sg.Sign(payload()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("an error answer must refuse: %v", err)
	}
	s.FailSign.Store(false)
	if _, err := sg.Sign(payload()); err != nil {
		t.Fatalf("recovered service: %v", err)
	}
}

// Construction refuses: wrong token, unknown key, a non-ed25519 key, plain http to a non-loopback host, missing token, bad names.
func TestTransitSignerConstructionRefusals(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	s.AddKey("k", nil)
	for name, c := range map[string]TransitConfig{
		"wrong token":         {Addr: s.URL, Key: "k", Token: "nope"},
		"unknown key":         {Addr: s.URL, Key: "missing", Token: s.Token},
		"no token":            {Addr: s.URL, Key: "k"},
		"no key":              {Addr: s.URL, Token: s.Token},
		"key with slash":      {Addr: s.URL, Key: "a/b", Token: s.Token},
		"mount traversal":     {Addr: s.URL, Mount: "..", Key: "k", Token: s.Token},
		"http to remote":      {Addr: "http://openbao.example:8200", Key: "k", Token: s.Token},
		"credentials in url":  {Addr: strings.Replace(s.URL, "http://", "http://u:p@", 1), Key: "k", Token: s.Token},
		"no scheme":           {Addr: "openbao:8200", Key: "k", Token: s.Token},
		"other mount (empty)": {Addr: s.URL, Mount: "pki", Key: "k", Token: s.Token},
	} {
		if _, err := NewTransitKeySigner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s.KeyType = "rsa-2048"
	if _, err := NewTransitKeySigner(TransitConfig{Addr: s.URL, Key: "k", Token: s.Token}); err == nil || !strings.Contains(err.Error(), "ed25519") {
		t.Errorf("rsa key accepted: %v", err)
	}
}

// A rotation in Transit after start does not silently change the signing key: the pinned version keeps signing, and a new signer pins the new one.
func TestTransitSignerPinsTheKeyVersion(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	v1 := s.AddKey("k", nil)
	sg := transitSigner(t, s, "k")
	v2 := s.Rotate("k")
	env, err := sg.Sign(payload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, v1, now); err != nil || s.LastKeyVersion.Load() != 1 {
		t.Fatalf("pinned version 1 must keep signing: %v (version %d)", err, s.LastKeyVersion.Load())
	}
	if _, err := Verify(env, v2, now); err == nil {
		t.Fatal("a v1 signature verified under v2")
	}
	sg2 := transitSigner(t, s, "k")
	if !sg2.PublicKey().Equal(v2) {
		t.Fatal("a new signer must pin the latest version")
	}
}

// File and memory custody are reported as such (production refuses CustodyFile; see cmd/skgate).
func TestSignerCustody(t *testing.T) {
	if newSigner(t).Custody() != CustodyMemory {
		t.Fatal("memory")
	}
	_, sk, _ := ed25519.GenerateKey(nil)
	f := t.TempDir() + "/k"
	if err := fsutil.WritePrivateFile(f, []byte(hex.EncodeToString(sk))); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(f, "")
	if err != nil || s.Custody() != CustodyFile {
		t.Fatalf("file: %v %v", err, s)
	}
}

// Optional integration test against a real OpenBao (dev server or container). It runs only when SKGATE_TEST_OPENBAO_ADDR and
// SKGATE_TEST_OPENBAO_TOKEN are set and the Transit engine holds an ed25519 key named by SKGATE_TEST_OPENBAO_KEY (default "skgate-decision"), e.g.:
//
//	docker run -d --cap-add IPC_LOCK -p 127.0.0.1:8200:8200 -e BAO_DEV_ROOT_TOKEN_ID=dev-only openbao/openbao server -dev
//	bao secrets enable transit && bao write -f transit/keys/skgate-decision type=ed25519
func TestTransitSignerAgainstRealOpenBao(t *testing.T) {
	addr, tok := os.Getenv("SKGATE_TEST_OPENBAO_ADDR"), os.Getenv("SKGATE_TEST_OPENBAO_TOKEN")
	if addr == "" || tok == "" {
		t.Skip("SKIPPED: set SKGATE_TEST_OPENBAO_ADDR and SKGATE_TEST_OPENBAO_TOKEN (an OpenBao with Transit and an ed25519 key) to run the real OpenBao integration test")
	}
	key := os.Getenv("SKGATE_TEST_OPENBAO_KEY")
	if key == "" {
		key = "skgate-decision"
	}
	ks, err := NewTransitKeySigner(TransitConfig{Addr: addr, Key: key, Token: tok, Mount: os.Getenv("SKGATE_TEST_OPENBAO_MOUNT")})
	if err != nil {
		t.Fatal(err)
	}
	sg, err := NewSignerFrom(ks, "")
	if err != nil {
		t.Fatal(err)
	}
	p := payload()
	p.IssuedAt, p.ExpiresAt = time.Now().UTC().Format(time.RFC3339), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	env, err := sg.Sign(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, sg.PublicKey(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if env.PayloadType != PayloadType || len(env.Signatures) != 1 || env.Signatures[0].KeyID != sg.KeyID() {
		t.Fatalf("%+v", env)
	}
}
