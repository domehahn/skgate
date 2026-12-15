package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
	"github.com/domehahn/skgate/internal/trustbundle"
)

func bundlePolicy() policy.Policy {
	return policy.Policy{SchemaVersion: "1.0.0", Name: "p", Environments: []string{"production"}, Assurance: policy.AssurancePolicy{Provider: "skil", MinimumVersion: "0.1.0"},
		Signatures: policy.SignaturePolicy{TrustBundle: true}, Risk: policy.RiskPolicy{Maximum: "low"}, Runtime: policy.RuntimePolicy{AllowedCommands: []string{"git"}, TimeoutSeconds: 1, MaxOutputBytes: 1}}
}

func TestPolicyWithTrustBundleListsNoKeysItself(t *testing.T) {
	p := bundlePolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("a registry-backed policy must validate without keys: %v", err)
	}
	_, key := testutil.Key(t, "inline")
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "trust registry") {
		t.Fatalf("inline keys next to trust_bundle: %v", err)
	}
}

func TestApplyTrustBundleEndToEnd(t *testing.T) {
	dir := t.TempDir()
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	rootFile := filepath.Join(dir, "root.pub")
	_ = os.WriteFile(rootFile, []byte(hex.EncodeToString(rootPub)+"\n"), 0o600)
	state := filepath.Join(dir, "state.json")
	now := time.Now()
	write := func(name string, version int64, prev string) (string, string) {
		_, key := testutil.Key(t, "ev-"+name)
		env, err := trustbundle.Sign(rootPriv, trustbundle.Bundle{Version: version, PreviousDigest: prev, IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
			ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), TrustedKeys: []attestation.TrustedKey{key}})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(env)
		f := filepath.Join(dir, name+".json")
		_ = os.WriteFile(f, b, 0o600)
		v, _ := trustbundle.Verify(env, []ed25519.PublicKey{rootPub}, now)
		return f, v.Digest
	}
	g, gd := write("g", 1, "")
	// the policy says trust_bundle: no bundle, no start
	if _, err := applyTrustBundle(bundlePolicy(), "", "", "", false, now); err == nil || !strings.Contains(err.Error(), "no trust on first use") {
		t.Fatalf("started without a registry: %v", err)
	}
	if _, err := applyTrustBundle(bundlePolicy(), g, rootFile, state, false, now); err == nil || !strings.Contains(err.Error(), "--trust-genesis") {
		t.Fatalf("implicit genesis: %v", err)
	}
	p, err := applyTrustBundle(bundlePolicy(), g, rootFile, state, true, now)
	if err != nil || len(p.Signatures.TrustedKeys) != 1 {
		t.Fatalf("genesis: %v", err)
	}
	// the policy digest changes with the registry: decisions made under another registry are re-evaluated, not trusted
	u, _ := write("u", 2, gd)
	p2, err := applyTrustBundle(bundlePolicy(), u, rootFile, state, false, now)
	if err != nil || p2.Signatures.TrustedKeys[0].ID == p.Signatures.TrustedKeys[0].ID {
		t.Fatalf("update: %v", err)
	}
	// restart with the installed registry works, rollback to the old one does not
	if _, err := applyTrustBundle(bundlePolicy(), u, rootFile, state, false, now); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if _, err := applyTrustBundle(bundlePolicy(), g, rootFile, state, false, now); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("rollback: %v", err)
	}
	// a policy without trust_bundle refuses a bundle (no mixing)
	plain := bundlePolicy()
	plain.Signatures.TrustBundle = false
	if _, err := applyTrustBundle(plain, u, rootFile, state, false, now); err == nil {
		t.Fatal("a bundle was applied to a policy that did not ask for one")
	}
	// a bundle signed by an unpinned key
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_, key := testutil.Key(t, "x")
	env, _ := trustbundle.Sign(other, trustbundle.Bundle{Version: 3, IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), TrustedKeys: []attestation.TrustedKey{key}})
	b, _ := json.Marshal(env)
	forged := filepath.Join(dir, "forged.json")
	_ = os.WriteFile(forged, b, 0o600)
	if _, err := applyTrustBundle(bundlePolicy(), forged, rootFile, state, false, now); err == nil {
		t.Fatal("a bundle signed by an unpinned key was applied")
	}
}
