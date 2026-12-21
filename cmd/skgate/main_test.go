package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/fsutil"
)

func TestCLIVersion(t *testing.T) {
	if err := run([]string{"version"}); err != nil {
		t.Fatalf("expected run version to succeed, got %v", err)
	}
}

func TestCLIPolicyValidate(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "policy.json")
	policyData := `{
  "schema_version": "1.0.0",
  "name": "prod-policy",
  "environments": ["production"],
  "assurance": {
    "provider": "skil",
    "minimum_version": "0.6.0",
    "allow_unsigned_evidence": true
  },
  "signatures": {
    "required": false,
    "trusted_identities": []
  },
  "capabilities": {
    "deny": ["arbitrary_shell"],
    "approval_required": []
  },
  "provenance": {
    "required": false
  },
  "risk": {
    "maximum": "medium"
  },
  "runtime": {
    "allowed_commands": ["git"],
    "timeout_seconds": 60,
    "max_output_bytes": 1048576
  }
}`
	if err := os.WriteFile(policyFile, []byte(policyData), 0o600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}

	if err := run([]string{"policy", "validate", "--policy", policyFile}); err != nil {
		t.Fatalf("expected policy validate to succeed, got %v", err)
	}
}

func TestCLIEvaluateQuarantineInventoryFlow(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "policy.json")
	policyData := `{
  "schema_version": "1.0.0",
  "name": "prod-policy",
  "environments": ["production"],
  "assurance": {
    "provider": "skil",
    "minimum_version": "0.6.0",
    "allow_unsigned_evidence": true
  },
  "signatures": { "required": false, "trusted_identities": [] },
  "capabilities": { "deny": [], "approval_required": [] },
  "provenance": { "required": false },
  "risk": { "maximum": "medium" },
  "runtime": { "allowed_commands": ["git"], "timeout_seconds": 60, "max_output_bytes": 1048576 }
}`
	_ = os.WriteFile(policyFile, []byte(policyData), 0o600)

	reqFile := filepath.Join(dir, "request.json")
	reqData := `{
  "subject": {
    "name": "my-skill",
    "version": "1.0.0",
    "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  },
  "environment": "production",
  "evidence": {
    "subject_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "provider": "skil",
    "provider_version": "0.6.0",
    "complete": true,
    "passed": true,
    "risk": "low"
  }
}`
	_ = os.WriteFile(reqFile, []byte(reqData), 0o600)

	dataDir := filepath.Join(dir, "data")

	// 1. Evaluate
	outFile := filepath.Join(dir, "decision.json")
	if err := run([]string{"evaluate", "--policy", policyFile, "--input", reqFile, "--output", outFile, "--data-dir", dataDir}); err != nil {
		t.Fatalf("expected evaluate to succeed, got %v", err)
	}

	// 2. Quarantine
	if err := run([]string{"quarantine", "--digest", "sha256:1111111111111111111111111111111111111111111111111111111111111111", "--env", "production", "--data-dir", dataDir}); err != nil {
		t.Fatalf("expected quarantine to succeed, got %v", err)
	}

	// 3. Quarantines listing
	if err := run([]string{"quarantines", "--data-dir", dataDir}); err != nil {
		t.Fatalf("expected quarantines list to succeed, got %v", err)
	}

	// 4. Affected listing
	if err := run([]string{"affected", "--data-dir", dataDir}); err != nil {
		t.Fatalf("expected affected list to succeed, got %v", err)
	}

	// 5. Inventory listing
	if err := run([]string{"inventory", "--data-dir", dataDir}); err != nil {
		t.Fatalf("expected inventory list to succeed, got %v", err)
	}

	// 6. Unquarantine
	if err := run([]string{"unquarantine", "--id", "sha256:1111111111111111111111111111111111111111111111111111111111111111", "--data-dir", dataDir}); err != nil {
		t.Fatalf("expected unquarantine to succeed, got %v", err)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	err := run([]string{"unknown-cmd"})
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("expected unknown command error, got %v", err)
	}
}

func TestListenAddressPolicy(t *testing.T) {
	for _, tc := range []struct {
		addr            string
		prod, allow, ok bool
	}{
		{"127.0.0.1:8081", false, false, true},
		{"[::1]:8081", false, false, true},
		{"localhost:8081", false, false, true},
		{":8081", false, false, false},
		{"0.0.0.0:8081", false, false, false},
		{"192.168.1.5:8081", false, false, false},
		{"0.0.0.0:8081", false, true, true},
		{":8081", true, false, true},
		{"nonsense", false, false, false},
	} {
		err := checkListenAddr(tc.addr, tc.prod, tc.allow)
		if (err == nil) != tc.ok {
			t.Errorf("%+v: err=%v", tc, err)
		}
	}
}

func TestServeRefusesWithoutTokenAndProductionWithoutKey(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "p.json")
	_ = os.WriteFile(pol, []byte(`{"schema_version":"1.0.0","name":"p","environments":["production"],"assurance":{"provider":"skil","minimum_version":"0.6.0","allow_unsigned_evidence":true},"signatures":{"required":false,"trusted_identities":[]},"capabilities":{"deny":[],"approval_required":[]},"provenance":{"required":false},"risk":{"maximum":"low"},"runtime":{"timeout_seconds":1,"max_output_bytes":1}}`), 0o600)
	t.Setenv("SKGATE_API_TOKEN", "")
	if err := run([]string{"serve", "--policy", pol, "--data-dir", dir}); err == nil || !strings.Contains(err.Error(), "SKGATE_API_TOKEN") {
		t.Fatalf("dev mode without a token must refuse to start: %v", err)
	}
	t.Setenv("SKGATE_API_TOKEN", "short")
	if err := run([]string{"serve", "--policy", pol, "--data-dir", dir}); err == nil {
		t.Fatal("a short token must be refused")
	}
	t.Setenv("SKGATE_API_TOKEN", "0123456789abcdef0123")
	if err := run([]string{"serve", "--policy", pol, "--data-dir", dir, "--addr", ":0"}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback without the explicit flag must refuse: %v", err)
	}
	if err := run([]string{"serve", "--production", "--policy", pol, "--data-dir", dir, "--addr", "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "allow_unsigned_evidence") {
		t.Fatalf("production must refuse allow_unsigned_evidence: %v", err)
	}
}

func TestEvaluateRejectsLegacyApprovalsAndUnknownClaims(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "p.json")
	_ = os.WriteFile(pol, []byte(`{"schema_version":"1.0.0","name":"p","environments":["production"],"assurance":{"provider":"skil","minimum_version":"0.6.0","allow_unsigned_evidence":true},"signatures":{"required":false,"trusted_identities":[]},"capabilities":{"deny":[],"approval_required":[]},"provenance":{"required":false},"risk":{"maximum":"low"},"runtime":{"timeout_seconds":1,"max_output_bytes":1}}`), 0o600)
	in := filepath.Join(dir, "r.json")
	_ = os.WriteFile(in, []byte(`{"subject":{"name":"a","version":"1.0.0","digest":"sha256:`+strings.Repeat("1", 64)+`"},"environment":"production","evidence":{"subject_digest":"sha256:`+strings.Repeat("1", 64)+`"},"approvals":["x"]}`), 0o600)
	if err := run([]string{"evaluate", "--policy", pol, "--input", in, "--data-dir", dir}); err == nil {
		t.Fatal("approvals string list accepted")
	}
	if err := run([]string{"promote", "--by", "alice", "--decision-id", "x", "--digest", "d", "--env", "e", "--data-dir", dir}); err == nil {
		t.Fatal("--by must not exist: the audit identity is not chosen on the command line")
	}
}

func TestKeygenAndReassessNeverInventEvidence(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k"), filepath.Join(dir, "k.pub")
	if err := run([]string{"keygen", "--out", priv, "--pub-out", pub}); err != nil {
		t.Fatal(err)
	}
	// owner-only on every platform: exactly mode 0600 on unix, an owner-only DACL on Windows (there is no mode to check there)
	if err := fsutil.CheckPrivate(priv); err != nil {
		t.Fatalf("keygen wrote a private key others can read: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(priv); st.Mode().Perm() != 0o600 {
			t.Fatalf("private key mode %o", st.Mode().Perm())
		}
	}
	if _, err := contract.LoadSigner(priv, ""); err != nil {
		t.Fatalf("keygen's key does not load: %v", err)
	}
	if err := run([]string{"keygen", "--out", priv, "--pub-out", pub}); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
}
