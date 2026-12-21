package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
)

const subj = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var t0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type fixture struct {
	pol    policy.Policy
	evPriv ed25519.PrivateKey
	apPriv ed25519.PrivateKey
	signer *contract.Signer
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	evPriv, evKey := testutil.Key(t, "evidence-key")
	apPriv, apKey := testutil.KeyFor(t, "alice", attestation.PurposeApprover)
	p := basePolicy()
	p.Assurance.AllowUnsignedEvidence = false
	p.Signatures.TrustedKeys = []attestation.TrustedKey{evKey}
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{apKey}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	f := filepath.Join(t.TempDir(), "k")
	if err := fsutil.WritePrivateFile(f, []byte(hex.EncodeToString(sk))); err != nil {
		t.Fatal(err)
	}
	signer, err := contract.LoadSigner(f, "")
	if err != nil {
		t.Fatal(err)
	}
	fx := fixture{pol: p, evPriv: evPriv, apPriv: apPriv, signer: signer}
	return fx
}

// evaluate always uses the CURRENT fx.pol, so tests can change the policy after newFixture.
func (fx fixture) evaluate(req EvaluationRequest, requester string) Decision {
	e := New(fx.pol).WithSigner(fx.signer)
	e.Now = func() time.Time { return t0.Add(time.Minute) }
	return e.EvaluateAs(req, requester)
}

func (fx fixture) req(ev testutil.Evidence) EvaluationRequest {
	return EvaluationRequest{
		Subject:     ArtifactSubject{Name: "x", Version: "1.0.0", Digest: subj},
		Environment: "production",
		Evidence:    Evidence{SubjectDigest: subj, SecurityEvidence: testutil.Sign(ev, fx.evPriv, "evidence-key")},
	}
}

func hasCode(d Decision, code string) bool {
	for _, r := range d.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func TestSignedEvidenceAllowsAndIsSignedForSkrun(t *testing.T) {
	fx := newFixture(t)
	d := fx.evaluate(fx.req(testutil.Clean(subj, t0)), "jwt:bob")
	if d.Decision != Allow || d.EvidenceSource != "signed" {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	if d.SignedDecision == nil {
		t.Fatal("ALLOW from signed evidence must carry a signed decision")
	}
	p, err := contract.Verify(*d.SignedDecision, fx.signer.PublicKey(), t0)
	if err != nil || p.ArtifactDigest != subj || p.Environment != "production" || p.DecisionID != d.DecisionID {
		t.Fatalf("%v %+v", err, p)
	}
	if p.RuntimePolicy.ArtifactDigest != subj || p.RuntimePolicy.TimeoutSeconds != 60 {
		t.Fatalf("runtime policy: %+v", p.RuntimePolicy)
	}
}

func TestNoSignedEvidenceIsDeniedEvenWithPerfectClaims(t *testing.T) {
	fx := newFixture(t)
	r := fx.req(testutil.Clean(subj, t0))
	r.Evidence.SecurityEvidence = nil
	r.Evidence.Provider, r.Evidence.ProviderVersion = "skil", "0.6.0"
	r.Evidence.Passed, r.Evidence.Complete, r.Evidence.Risk = Ptr(true), Ptr(true), "low"
	r.Evidence.CompletedAt = Ptr(t0)
	d := fx.evaluate(r, "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-UNSIGNED") || d.SignedDecision != nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestTamperedPayloadWrongKeyWrongSubjectExpired(t *testing.T) {
	fx := newFixture(t)
	good := testutil.Clean(subj, t0)

	// tampered: change a signed value, keep the signature
	r := fx.req(good)
	raw, _ := base64.StdEncoding.DecodeString(r.Evidence.SecurityEvidence.Payload)
	forged := strings.Replace(string(raw), `"critical_count":0`, `"critical_count":7`, 1)
	if forged == string(raw) {
		t.Fatal("test bug: nothing replaced")
	}
	r.Evidence.SecurityEvidence.Payload = base64.StdEncoding.EncodeToString([]byte(forged))
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Errorf("tampered: %s %v", d.Decision, d.Reasons)
	}

	// wrong key: valid signature by a key the policy does not trust
	otherPriv, _ := testutil.Key(t, "x")
	r = fx.req(good)
	r.Evidence.SecurityEvidence = testutil.Sign(good, otherPriv, "evidence-key")
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Errorf("wrong key: %s %v", d.Decision, d.Reasons)
	}

	// wrong subject: validly signed evidence about another artifact
	other := testutil.Clean("sha256:"+strings.Repeat("b", 64), t0)
	r = fx.req(other)
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SUBJECT-MISMATCH") {
		t.Errorf("wrong subject: %s %v", d.Decision, d.Reasons)
	}

	// expired
	exp := testutil.Clean(subj, t0.Add(-48*time.Hour))
	if d := fx.evaluate(fx.req(exp), "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-EXPIRED") {
		t.Errorf("expired: %s %v", d.Decision, d.Reasons)
	}

	// no expiry at all
	noexp := testutil.Clean(subj, t0)
	noexp.ExpiresAt = time.Time{}
	if d := fx.evaluate(fx.req(noexp), "jwt:bob"); d.Decision != Deny {
		t.Errorf("no expiry: %s", d.Decision)
	}

	// signed under another payload type (an in-toto signature is not security evidence)
	r = fx.req(good)
	rawGood, _ := json.Marshal(good)
	r.Evidence.SecurityEvidence = testutil.SignRaw("application/vnd.in-toto+json", rawGood, fx.evPriv, "evidence-key")
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny {
		t.Errorf("wrong payload type: %s", d.Decision)
	}

	// duplicate JSON members (parsers disagree on which one wins)
	dup := strings.Replace(string(rawGood), `"complete":true`, `"complete":false,"complete":true`, 1)
	r = fx.req(good)
	r.Evidence.SecurityEvidence = testutil.SignRaw(testutil.EvidencePayloadType, []byte(dup), fx.evPriv, "evidence-key")
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-PAYLOAD-INVALID") {
		t.Errorf("duplicate member: %s %v", d.Decision, d.Reasons)
	}
}

func TestClaimMismatchIsDeniedAndMatchingClaimsAreAccepted(t *testing.T) {
	fx := newFixture(t)
	base := fx.req(testutil.Clean(subj, t0))
	cases := map[string]func(*Evidence){
		"provider":         func(e *Evidence) { e.Provider = "other" },
		"provider_version": func(e *Evidence) { e.ProviderVersion = "9.9.9" },
		"completed_at":     func(e *Evidence) { e.CompletedAt = Ptr(t0.Add(time.Hour)) },
		"complete":         func(e *Evidence) { e.Complete = Ptr(false) },
		"passed":           func(e *Evidence) { e.Passed = Ptr(false) },
		"risk":             func(e *Evidence) { e.Risk = "critical" },
		"capabilities":     func(e *Evidence) { e.Capabilities = []string{} },
	}
	for name, mutate := range cases {
		r := base
		mutate(&r.Evidence)
		if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-CLAIM-MISMATCH") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	// the claim "passed: true" over evidence that did not pass is a mismatch, not a pass
	failing := testutil.Clean(subj, t0)
	failing.Scan.Status = "FAIL"
	r := fx.req(failing)
	r.Evidence.Passed = Ptr(true)
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny {
		t.Errorf("forged passed claim: %s", d.Decision)
	}
	// matching claims are fine
	r = base
	r.Evidence.Provider, r.Evidence.ProviderVersion, r.Evidence.Passed, r.Evidence.Complete, r.Evidence.Risk = "skil", "0.6.0", Ptr(true), Ptr(true), "low"
	r.Evidence.CompletedAt, r.Evidence.Capabilities = Ptr(t0), []string{"filesystem_read"}
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Allow {
		t.Errorf("matching claims: %s %v", d.Decision, d.Reasons)
	}
}

func TestCapabilityInjection(t *testing.T) {
	fx := newFixture(t)
	// the caller adds a capability the signed evidence does not have
	r := fx.req(testutil.Clean(subj, t0))
	r.Evidence.Capabilities = []string{"filesystem_read", "arbitrary_shell"}
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-CLAIM-MISMATCH") {
		t.Errorf("injected capability: %s %v", d.Decision, d.Reasons)
	}
	// the caller hides a capability the signed evidence has: still the signed value that is judged
	ev := testutil.Clean(subj, t0)
	ev.Capabilities = []string{"arbitrary_shell"}
	r = fx.req(ev)
	r.Evidence.Capabilities = []string{"filesystem_read"}
	d := fx.evaluate(r, "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-CAPABILITY-DENIED") {
		t.Errorf("hidden capability: %s %v", d.Decision, d.Reasons)
	}
	// without any claim the signed capability is judged
	r.Evidence.Capabilities = nil
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-CAPABILITY-DENIED") {
		t.Errorf("signed capability: %s %v", d.Decision, d.Reasons)
	}
}

func TestRiskMappingFromSignedCounts(t *testing.T) {
	for _, tc := range []struct {
		c, h, m, l int
		want       string
	}{{0, 0, 0, 0, "low"}, {0, 0, 0, 9, "low"}, {0, 0, 1, 0, "medium"}, {0, 1, 5, 0, "high"}, {1, 0, 0, 0, "critical"}, {2, 3, 4, 5, "critical"}} {
		if got := RiskFromCounts(tc.c, tc.h, tc.m); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
	fx := newFixture(t) // policy maximum risk: medium
	ev := testutil.Clean(subj, t0)
	ev.Scan.HighCount = 1
	if d := fx.evaluate(fx.req(ev), "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-RISK-TOO-HIGH") {
		t.Errorf("high findings: %s %v", d.Decision, d.Reasons)
	}
	ev.Scan.HighCount, ev.Scan.MediumCount = 0, 2
	if d := fx.evaluate(fx.req(ev), "jwt:bob"); d.Decision != Allow {
		t.Errorf("medium findings under a medium maximum: %s %v", d.Decision, d.Reasons)
	}
	// a caller-supplied lower risk label is a mismatch, not an override
	ev.Scan.MediumCount, ev.Scan.HighCount = 0, 1
	r := fx.req(ev)
	r.Evidence.Risk = "low"
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny {
		t.Errorf("risk label override: %s", d.Decision)
	}
}

func TestPassedDerivation(t *testing.T) {
	fx := newFixture(t)
	for name, mutate := range map[string]func(*testutil.Evidence){
		"scan FAIL":       func(e *testutil.Evidence) { e.Scan.Status = "FAIL" },
		"scan WARN":       func(e *testutil.Evidence) { e.Scan.Status = "WARN" },
		"verdict BLOCK":   func(e *testutil.Evidence) { e.Scan.Verdict = "BLOCK" },
		"verdict REVIEW":  func(e *testutil.Evidence) { e.Scan.Verdict = "REVIEW" },
		"closure UNSAFE":  func(e *testutil.Evidence) { e.Assurance.ClosureState = "UNSAFE" },
		"incomplete":      func(e *testutil.Evidence) { e.Complete = false },
		"provider forged": func(e *testutil.Evidence) { e.Provider = "attacker" },
	} {
		ev := testutil.Clean(subj, t0)
		mutate(&ev)
		if d := fx.evaluate(fx.req(ev), "jwt:bob"); d.Decision != Deny {
			t.Errorf("%s: %s", name, d.Decision)
		}
	}
}

func TestUnsignedTestModeIsNeverSignedAndRefusedInProduction(t *testing.T) {
	fx := newFixture(t)
	p := fx.pol
	p.Assurance.AllowUnsignedEvidence = true
	r := baseReq(t0)
	e := New(p).WithSigner(fx.signer)
	e.Now = func() time.Time { return t0 }
	d := e.EvaluateAs(r, "jwt:bob")
	if d.Decision != Allow || d.EvidenceSource != "unsigned-test" || d.SignedDecision != nil {
		t.Fatalf("test mode must allow but never sign: %s %v signed=%v", d.Decision, d.Reasons, d.SignedDecision != nil)
	}
	d = e.WithProduction(true).EvaluateAs(r, "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-PRODUCTION-CONFIG") {
		t.Fatalf("production must refuse allow_unsigned_evidence: %s %v", d.Decision, d.Reasons)
	}
	// production without a decision key is refused too
	e2 := New(fx.pol).WithProduction(true)
	e2.Now = func() time.Time { return t0.Add(time.Minute) }
	if d := e2.EvaluateAs(fx.req(testutil.Clean(subj, t0)), "jwt:bob"); d.Decision != Deny {
		t.Fatalf("production without decision key: %s", d.Decision)
	}
}

func TestDecisionNeverOutlivesTheEvidence(t *testing.T) {
	fx := newFixture(t)
	ev := testutil.Clean(subj, t0)
	ev.ExpiresAt = t0.Add(10 * time.Minute)
	d := fx.evaluate(fx.req(ev), "jwt:bob")
	if d.Decision != Allow || !d.ExpiresAt.Equal(ev.ExpiresAt) {
		t.Fatalf("%s expires %s want %s", d.Decision, d.ExpiresAt, ev.ExpiresAt)
	}
}

func TestRealSkilEvidenceEnvelope(t *testing.T) {
	raw, err := os.ReadFile("testdata/skil-security-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile("testdata/skil-security-evidence-key.pem")
	key := attestation.TrustedKey{ID: env.Signatures[0].KeyID, Purpose: attestation.PurposeEvidenceProvider, Algorithm: attestation.AlgEd25519, PublicKeyPEM: string(pem)}
	p := basePolicy()
	p.Assurance.AllowUnsignedEvidence = false
	p.Assurance.MinimumVersion = "0.1.0" // skil.Version of the pinned skil that produced the fixture
	p.Assurance.RequireComplete = false  // that skil reports complete=false for a scan without a closure; that is derived, not overridden
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:b7b92570ee63c1fea10242e21163dab65030b2e9081a53fb63106cc29db3e31a"
	now := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	a, code, err := DeriveAssurance(attestation.NewVerifier(), env, p, digest, "production", "", now)
	if err != nil {
		t.Fatalf("%s %v", code, err)
	}
	if a.Provider != "skil" || a.ProviderVersion != "0.1.0" || !a.Passed || a.Complete || a.Risk != "low" || !a.Signed {
		t.Fatalf("%+v", a)
	}
	req := EvaluationRequest{Subject: ArtifactSubject{Name: "demo", Version: "1.0.0", Digest: digest}, Environment: "production", Evidence: Evidence{SubjectDigest: digest, SecurityEvidence: &env}}
	e := New(p)
	e.Now = func() time.Time { return now }
	if d := e.EvaluateAs(req, "jwt:bob"); d.Decision != Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	// the same evidence under a policy that requires completeness is denied: complete=false is the signed truth
	p.Assurance.RequireComplete = true
	e = New(p)
	e.Now = func() time.Time { return now }
	if d := e.EvaluateAs(req, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-ASSURANCE-INCOMPLETE") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	// after expiry
	e.Now = func() time.Time { return now.Add(48 * time.Hour) }
	if d := e.EvaluateAs(req, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-EXPIRED") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	// another artifact digest
	req.Subject.Digest, req.Evidence.SubjectDigest = subj, subj
	e.Now = func() time.Time { return now }
	if d := e.EvaluateAs(req, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SUBJECT-MISMATCH") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

// ---- approvals ----

func (fx fixture) approvalReq(t *testing.T, mutate func(*ApprovalPayload), key ed25519.PrivateKey, keyID string) EvaluationRequest {
	t.Helper()
	ev := testutil.Clean(subj, t0)
	ev.Capabilities = []string{"filesystem_write"}
	r := fx.req(ev)
	ap := ApprovalPayload{ApprovalID: "ap-1", SubjectDigest: subj, Environment: "production", Capability: "filesystem_write", PolicyDigest: policyDigest(fx.pol), ApprovedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if mutate != nil {
		mutate(&ap)
	}
	env, err := SignApproval(ap, key, keyID)
	if err != nil {
		t.Fatal(err)
	}
	r.ApprovalRecords = []attestation.DSSEEnvelope{env}
	return r
}

func TestSignedApprovalSatisfiesTheRequirement(t *testing.T) {
	fx := newFixture(t)
	if d := fx.evaluate(fx.approvalReq(t, nil, fx.apPriv, "alice"), "jwt:bob"); d.Decision != Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestApprovalRejections(t *testing.T) {
	fx := newFixture(t)
	otherPriv, _ := testutil.Key(t, "x")
	cases := map[string]struct {
		mutate    func(*ApprovalPayload)
		key       ed25519.PrivateKey
		id        string
		requester string
	}{
		"requester is the approver": {nil, fx.apPriv, "alice", "alice"},
		"unknown requester":         {nil, fx.apPriv, "alice", ""},
		"untrusted key":             {nil, otherPriv, "alice", "jwt:bob"},
		"evidence key as approver":  {nil, fx.evPriv, "evidence-key", "jwt:bob"},
		"other digest":              {func(a *ApprovalPayload) { a.SubjectDigest = "sha256:" + strings.Repeat("c", 64) }, fx.apPriv, "alice", "jwt:bob"},
		"other environment":         {func(a *ApprovalPayload) { a.Environment = "staging" }, fx.apPriv, "alice", "jwt:bob"},
		"no environment":            {func(a *ApprovalPayload) { a.Environment = "" }, fx.apPriv, "alice", "jwt:bob"},
		"other capability":          {func(a *ApprovalPayload) { a.Capability = "external_api" }, fx.apPriv, "alice", "jwt:bob"},
		"other policy digest":       {func(a *ApprovalPayload) { a.PolicyDigest = "sha256:" + strings.Repeat("d", 64) }, fx.apPriv, "alice", "jwt:bob"},
		"expired":                   {func(a *ApprovalPayload) { a.ExpiresAt = t0.Add(-time.Hour) }, fx.apPriv, "alice", "jwt:bob"},
		"expired after being valid": {func(a *ApprovalPayload) { a.ApprovedAt, a.ExpiresAt = t0.Add(-3*time.Hour), t0.Add(-time.Hour) }, fx.apPriv, "alice", "jwt:bob"},
		"approved in the future":    {func(a *ApprovalPayload) { a.ApprovedAt, a.ExpiresAt = t0.Add(time.Hour), t0.Add(2*time.Hour) }, fx.apPriv, "alice", "jwt:bob"},
		"no expiry":                 {func(a *ApprovalPayload) { a.ExpiresAt = time.Time{} }, fx.apPriv, "alice", "jwt:bob"},
	}
	for name, c := range cases {
		d := fx.evaluate(fx.approvalReq(t, c.mutate, c.key, c.id), c.requester)
		if d.Decision != ReviewRequired {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	// a tampered approval
	r := fx.approvalReq(t, nil, fx.apPriv, "alice")
	raw, _ := base64.StdEncoding.DecodeString(r.ApprovalRecords[0].Payload)
	r.ApprovalRecords[0].Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "ap-1", "ap-2", 1)))
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != ReviewRequired {
		t.Errorf("tampered approval: %s", d.Decision)
	}
	// no approval at all
	r = fx.approvalReq(t, nil, fx.apPriv, "alice")
	r.ApprovalRecords = nil
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != ReviewRequired {
		t.Errorf("no approval: %s", d.Decision)
	}
}
