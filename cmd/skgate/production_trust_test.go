package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const inlineKeyPolicy = `{"schema_version":"1.0.0","name":"p","environments":["production"],"assurance":{"provider":"skil","minimum_version":"0.6.0"},"signatures":{"required":false,"trusted_identities":[],"trusted_keys":[{"id":"k","purpose":"evidence-provider","algorithm":"ed25519","public_key_pem":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=\n-----END PUBLIC KEY-----\n"}]},"capabilities":{"deny":[],"approval_required":[]},"provenance":{"required":false},"risk":{"maximum":"low"},"runtime":{"allowed_commands":["git"],"timeout_seconds":1,"max_output_bytes":1}}`

const bundlePolicyJSON = `{"schema_version":"1.0.0","name":"p","environments":["production"],"assurance":{"provider":"skil","minimum_version":"0.6.0"},"signatures":{"required":false,"trusted_identities":[],"trust_bundle":true},"capabilities":{"deny":[],"approval_required":[]},"provenance":{"required":false},"risk":{"maximum":"low"},"runtime":{"allowed_commands":["git"],"timeout_seconds":1,"max_output_bytes":1}}`

// --production never takes trusted keys from the policy file, and never starts without the root-signed registry.
func TestProductionRefusesInlineTrustRootsAndStartsOnlyWithARegistry(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SKGATE_API_TOKEN", "admin-token-0123456789-abcdef")
	key := filepath.Join(dir, "decision.key")
	if err := run([]string{"keygen", "--out", key, "--pub-out", filepath.Join(dir, "decision.pub")}); err != nil {
		t.Fatal(err)
	}
	inline := filepath.Join(dir, "inline.json")
	_ = os.WriteFile(inline, []byte(inlineKeyPolicy), 0o600)
	serve := func(pol string, extra ...string) error {
		return run(append([]string{"serve", "--production", "--policy", pol, "--decision-key-file", key, "--data-dir", dir, "--addr", "127.0.0.1:0"}, extra...))
	}
	if err := serve(inline); err == nil || !strings.Contains(err.Error(), "signatures.trust_bundle") {
		t.Fatalf("production started with inline trusted keys: %v", err)
	}
	// ...also when a registry is offered: the policy must ask for it, mixing is refused
	if err := serve(inline, "--trust-bundle", "b.json", "--trust-root-key-file", "r", "--trust-state", filepath.Join(dir, "s")); err == nil {
		t.Fatal("production accepted a registry next to inline keys")
	}
	// a registry-backed policy without the registry does not start
	bp := filepath.Join(dir, "bundle.json")
	_ = os.WriteFile(bp, []byte(bundlePolicyJSON), 0o600)
	if err := serve(bp); err == nil || !strings.Contains(err.Error(), "no trust on first use") {
		t.Fatalf("production started without a trust registry: %v", err)
	}
	// the same refusals for the one-shot evaluator
	in := filepath.Join(dir, "in.json")
	_ = os.WriteFile(in, []byte(`{"subject":{"name":"a","version":"1.0.0","digest":"sha256:`+strings.Repeat("1", 64)+`"},"environment":"production","evidence":{"subject_digest":"sha256:`+strings.Repeat("1", 64)+`"}}`), 0o600)
	if err := run([]string{"evaluate", "--production", "--policy", inline, "--input", in, "--decision-key-file", key, "--data-dir", dir}); err == nil || !strings.Contains(err.Error(), "signatures.trust_bundle") {
		t.Fatalf("evaluate --production with inline keys: %v", err)
	}
	// non-production keeps working with inline keys (tests, fixtures, development): that is the documented non-production path
	if err := run([]string{"policy", "validate", "--policy", inline}); err != nil {
		t.Fatalf("a non-production inline-key policy must still validate: %v", err)
	}
}
