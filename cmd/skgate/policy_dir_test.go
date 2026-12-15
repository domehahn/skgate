package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const keyPEM = "-----BEGIN PUBLIC KEY-----\\nMCowBQYDK2VwAyEAebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=\\n-----END PUBLIC KEY-----\\n"

func policyJSON(purpose string) string {
	p := ""
	if purpose != "" {
		p = `"purpose": "` + purpose + `",`
	}
	return `{"schema_version":"1.0.0","name":"p","environments":["production"],"assurance":{"provider":"skil","minimum_version":"0.1.0"},
"signatures":{"trusted_keys":[{"id":"k1",` + p + `"algorithm":"ed25519","public_key_pem":"` + keyPEM + `"}]},
"capabilities":{},"provenance":{},"risk":{"maximum":"low"},"runtime":{"allowed_commands":["git"],"timeout_seconds":5,"max_output_bytes":10}}`
}

func TestPolicyValidateDirFindsUnmigratedPolicies(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "old.json"), []byte(policyJSON("")), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "sub", "new.json"), []byte(policyJSON("evidence-provider")), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "unrelated.json"), []byte(`{"hello":"world"}`), 0o600)
	var out bytes.Buffer
	err := validateDir(dir, &out)
	if err == nil {
		t.Fatalf("an unmigrated policy must fail the directory validation:\n%s", out.String())
	}
	s := out.String()
	if !strings.Contains(s, "INVALID "+filepath.Join(dir, "old.json")) || !strings.Contains(s, "purpose") || !strings.Contains(s, "ok      "+filepath.Join(dir, "sub", "new.json")) ||
		strings.Contains(s, "unrelated.json") || !strings.Contains(s, "2 policy file(s) found, 1 invalid") {
		t.Fatalf("report:\n%s", s)
	}
	_ = os.Remove(filepath.Join(dir, "old.json"))
	out.Reset()
	if err := validateDir(dir, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func TestShippedExamplePoliciesAreValid(t *testing.T) {
	var out bytes.Buffer
	if err := validateDir("../../examples", &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "production-policy.json") {
		t.Fatalf("example policy not found:\n%s", out.String())
	}
}

func TestPolicyValidateNeedsExactlyOneTarget(t *testing.T) {
	if run([]string{"policy", "validate"}) == nil || run([]string{"policy", "validate", "--policy", "a", "--dir", "b"}) == nil {
		t.Fatal("ambiguous or missing target accepted")
	}
}
