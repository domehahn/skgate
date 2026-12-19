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

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil"
	"github.com/domehahn/skgate/internal/testutil/transitstub"
	"github.com/domehahn/skgate/internal/trustbundle"
)

// prodSetup writes a production policy (every invariant, registry-backed, evaluation block), the trust registry with an evidence and an evaluation
// verifier key, and a request whose evidence and verified evaluation a production gate admits.
type prodSetup struct {
	dir, policy, bundle, root, input string
}

func newProdSetup(t *testing.T) prodSetup {
	t.Helper()
	dir := t.TempDir()
	evPriv, evKey := testutil.Key(t, "evidence-key")
	vePriv, veKey := testutil.KeyFor(t, "ve-key", attestation.PurposeEvaluationVerifier)
	bPriv, bKey := testutil.KeyFor(t, "builder-key", attestation.PurposeBuilder)
	pol := map[string]any{
		"schema_version": "1.0.0", "name": "prod", "environments": []string{"production"},
		"assurance": testutil.ProductionAssurance(), "evaluation": testutil.ProductionEvaluationPolicy(),
		"signatures":   testutil.ProductionSignatures(),
		"capabilities": map[string]any{"deny": []string{}, "approval_required": []string{}},
		"provenance":   testutil.ProductionProvenance(), "risk": map[string]any{"maximum": "medium"},
		"runtime": map[string]any{"allowed_commands": []string{"echo"}, "allowed_secrets": []string{}, "timeout_seconds": 30, "max_output_bytes": 4096},
	}
	s := prodSetup{dir: dir, policy: filepath.Join(dir, "policy.json"), bundle: filepath.Join(dir, "bundle.json"), root: filepath.Join(dir, "root.pub"), input: filepath.Join(dir, "in.json")}
	b, _ := json.Marshal(pol)
	_ = os.WriteFile(s.policy, b, 0o600)
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	env, err := trustbundle.Sign(rootPriv, trustbundle.Bundle{Version: 1, IssuedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		TrustedKeys: []attestation.TrustedKey{evKey, veKey, bKey}})
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := json.Marshal(env)
	_ = os.WriteFile(s.bundle, bb, 0o600)
	_ = os.WriteFile(s.root, []byte(hex.EncodeToString(rootPub)+"\n"), 0o600)
	dg, tree := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	ev := testutil.Clean(dg, time.Now())
	ev.Subject.TreeDigest = tree
	ve := testutil.SignEvaluation(testutil.ProductionEvaluation(dg, tree, time.Now(), "ve-key"), vePriv, "ve-key")
	req := map[string]any{"subject": map[string]any{"name": "s", "version": "1.0.0", "digest": dg}, "environment": "production",
		"evidence": map[string]any{"subject_digest": dg, "security_evidence": testutil.Sign(ev, evPriv, "evidence-key"), "verified_evaluation": ve,
			"dsse_envelope": testutil.Provenance(dg, bPriv, "builder-key")}}
	rb, _ := json.Marshal(req)
	_ = os.WriteFile(s.input, rb, 0o600)
	return s
}

func (s prodSetup) trustArgs(state string) []string {
	return []string{"--trust-bundle", s.bundle, "--trust-root-key-file", s.root, "--trust-state", filepath.Join(s.dir, state), "--trust-genesis"}
}

// D8: production refuses a decision key (and an evaluation-authorizer key) from a file, refuses to start without a Transit key, and requires a gate id.
func TestProductionRefusesFileKeysAndRequiresTransitAndGateID(t *testing.T) {
	s := newProdSetup(t)
	t.Setenv("SKGATE_API_TOKEN", "admin-token-0123456789-abcdef")
	key := filepath.Join(s.dir, "decision.key")
	if err := run([]string{"keygen", "--out", key, "--pub-out", filepath.Join(s.dir, "decision.pub")}); err != nil {
		t.Fatal(err)
	}
	ts := transitstub.New()
	defer ts.Close()
	ts.AddKey("skgate-decision", nil)
	ts.AddKey("skgate-evaluation-authorizer", nil)
	t.Setenv("SKGATE_TRANSIT_TOKEN", ts.Token)
	serve := func(state string, extra ...string) error {
		return run(append(append([]string{"serve", "--production", "--policy", s.policy, "--data-dir", s.dir, "--addr", "127.0.0.1:0"}, s.trustArgs(state)...), extra...))
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"file decision key":           {[]string{"--gate-id", "g", "--decision-key-file", key, "--evaluation-authorizer-key-transit-key", "skgate-evaluation-authorizer"}, "file-based decision key"},
		"file evaluation key":         {[]string{"--gate-id", "g", "--decision-key-transit", ts.URL, "--evaluation-authorizer-key-file", key}, "file-based evaluation-authorizer key"},
		"no decision key":             {[]string{"--gate-id", "g"}, "--decision-key-transit"},
		"no gate id":                  {[]string{"--decision-key-transit", ts.URL, "--evaluation-authorizer-key-transit-key", "skgate-evaluation-authorizer"}, "--gate-id"},
		"bad gate id":                 {[]string{"--gate-id", "Bad Gate", "--decision-key-transit", ts.URL}, "--gate-id"},
		"file and transit":            {[]string{"--gate-id", "g", "--decision-key-transit", ts.URL, "--decision-key-file", key}, "file-based"},
		"unknown transit key":         {[]string{"--gate-id", "g", "--decision-key-transit", ts.URL, "--decision-key-transit-key", "missing"}, "transit"},
		"transit over http to remote": {[]string{"--gate-id", "g", "--decision-key-transit", "http://openbao.example:8200"}, "https"},
	} {
		if err := serve("state-"+strings.ReplaceAll(name, " ", "-")+".json", c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the one-shot evaluator applies the same rules
	if err := run(append([]string{"evaluate", "--production", "--policy", s.policy, "--input", s.input, "--data-dir", s.dir, "--gate-id", "g", "--decision-key-file", key}, s.trustArgs("ev1.json")...)); err == nil || !strings.Contains(err.Error(), "file-based decision key") {
		t.Errorf("evaluate --production with a file key: %v", err)
	}
	if err := run(append([]string{"evaluate", "--production", "--policy", s.policy, "--input", s.input, "--data-dir", s.dir, "--decision-key-transit", ts.URL}, s.trustArgs("ev2.json")...)); err == nil || !strings.Contains(err.Error(), "--gate-id") {
		t.Errorf("evaluate --production without a gate id: %v", err)
	}
	// outside production the file key keeps working (tests, development)
	out := filepath.Join(s.dir, "nonprod.json")
	if err := run(append([]string{"evaluate", "--policy", s.policy, "--input", s.input, "--data-dir", filepath.Join(s.dir, "np"), "--decision-key-file", key, "--output", out}, s.trustArgs("ev3.json")...)); err != nil {
		t.Fatalf("non-production evaluate with a file key: %v", err)
	}
	var d admission.Decision
	raw, _ := os.ReadFile(out)
	_ = json.Unmarshal(raw, &d)
	if d.Decision != admission.Allow || d.SignedDecisionV11 == nil {
		t.Fatalf("non-production: %s %v", d.Decision, d.Reasons)
	}
	pk, _ := os.ReadFile(filepath.Join(s.dir, "decision.pub"))
	pub, _ := hex.DecodeString(strings.TrimSpace(string(pk)))
	p, err := contract.VerifyV11(*d.SignedDecisionV11, pub, time.Now(), contract.V11Requirements{})
	if err != nil || p.Production || p.KeyCustody != contract.CustodyFile || p.GateID != admission.UnnamedGateID {
		t.Fatalf("non-production v1.1: %+v %v", p, err)
	}
	if _, err := contract.VerifyV11(*d.SignedDecisionV11, pub, time.Now(), contract.V11Requirements{RequireProduction: true}); err == nil {
		t.Fatal("a non-production decision passed a production verifier")
	}
}

// A production evaluation with the decision key in Transit: ALLOW, both envelopes signed by the Transit key, the v1.1 one says production, the gate
// id and openbao-transit custody, and the v1 one is unchanged for skrun/skpm.
func TestProductionEvaluateSignsWithTransitAndMarksTheDecision(t *testing.T) {
	s := newProdSetup(t)
	ts := transitstub.New()
	defer ts.Close()
	pub := ts.AddKey("skgate-decision", nil)
	t.Setenv("SKGATE_TRANSIT_TOKEN", ts.Token)
	out := filepath.Join(s.dir, "d.json")
	if err := run(append([]string{"evaluate", "--production", "--gate-id", "gate-eu-1", "--policy", s.policy, "--input", s.input, "--data-dir", s.dir, "--decision-key-transit", ts.URL, "--output", out}, s.trustArgs("st.json")...)); err != nil {
		t.Fatal(err)
	}
	var d admission.Decision
	raw, _ := os.ReadFile(out)
	if err := json.Unmarshal(raw, &d); err != nil || d.Decision != admission.Allow || d.SignedDecision == nil || d.SignedDecisionV11 == nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	if _, err := contract.Verify(*d.SignedDecision, pub, time.Now()); err != nil {
		t.Fatalf("v1: %v", err)
	}
	p, err := contract.VerifyV11(*d.SignedDecisionV11, pub, time.Now(), contract.V11Requirements{RequireProduction: true, GateIDs: []string{"gate-eu-1"}})
	if err != nil || !p.Production || p.GateID != "gate-eu-1" || p.KeyCustody != contract.CustodyTransit || p.DecisionID != d.DecisionID {
		t.Fatalf("v1.1: %+v %v", p, err)
	}
	if ts.Signs.Load() < 2 {
		t.Fatalf("Transit signed %d times", ts.Signs.Load())
	}
}
