package admission

import (
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
)

const tree = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// ---- S-18: the signed tree digest is what skrun binds ----

func TestTreeDigestIsCarriedIntoTheSignedDecision(t *testing.T) {
	fx := newFixture(t)
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = tree
	d := fx.evaluate(fx.req(ev), "jwt:bob")
	if d.Decision != Allow || d.TreeDigest != tree {
		t.Fatalf("%s %v %s", d.Decision, d.Reasons, d.TreeDigest)
	}
	p, err := contract.Verify(*d.SignedDecision, fx.signer.PublicKey(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if p.ArtifactDigest != tree || p.PackageDigest != subj || p.RuntimePolicy.ArtifactDigest != tree {
		t.Fatalf("artifact_digest must be the tree digest, package_digest the archive digest: %+v", p)
	}
	if d.Subject.Digest != subj {
		t.Fatal("the admission subject (revocation key) stays the package digest")
	}
}

func TestWithoutTreeDigestTheDecisionKeepsThePackageDigest(t *testing.T) {
	fx := newFixture(t)
	d := fx.evaluate(fx.req(testutil.Clean(subj, t0)), "jwt:bob")
	p, err := contract.Verify(*d.SignedDecision, fx.signer.PublicKey(), t0)
	if d.Decision != Allow || err != nil || p.ArtifactDigest != subj || p.PackageDigest != "" {
		t.Fatalf("%s %v %+v", d.Decision, err, p)
	}
}

func TestRequireTreeDigestRefusesEvidenceWithout(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Assurance.RequireTreeDigest = true
	if d := fx.evaluate(fx.req(testutil.Clean(subj, t0)), "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-TREE-DIGEST-MISSING") || d.SignedDecision != nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = tree
	if d := fx.evaluate(fx.req(ev), "jwt:bob"); d.Decision != Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestMalformedTreeDigestIsRefused(t *testing.T) {
	fx := newFixture(t)
	for _, bad := range []string{"deadbeef", "sha256:xyz", "sha256:" + strings.Repeat("b", 63), "sha512:" + strings.Repeat("b", 64)} {
		ev := testutil.Clean(subj, t0)
		ev.Subject.TreeDigest = bad
		if d := fx.evaluate(fx.req(ev), "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-PAYLOAD-INVALID") {
			t.Errorf("%q: %s %v", bad, d.Decision, d.Reasons)
		}
	}
}

// A tree digest is only meaningful inside the SIGNED payload. A mapping signed by a key that is not an evidence-provider key of the policy
// (here: an approver key, and an unknown key under the evidence key's id) is refused.
func TestTreeDigestMappingSignedByANonEvidenceKeyIsRefused(t *testing.T) {
	fx := newFixture(t)
	otherPriv, _ := testutil.Key(t, "other")
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = tree
	for name, env := range map[string]*attestation.DSSEEnvelope{
		"unknown key under the evidence key id": testutil.Sign(ev, otherPriv, "evidence-key"),
		"approver key":                          testutil.Sign(ev, fx.apPriv, "alice"),
	} {
		req := fx.req(ev)
		req.Evidence.SecurityEvidence = env
		if d := fx.evaluate(req, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
}

// ---- S-19: REVIEW verdicts need an approval ----

func reviewEvidence() testutil.Evidence {
	ev := testutil.Clean(subj, t0)
	ev.Scan.Verdict, ev.Scan.LowCount = "REVIEW", 1
	return ev
}

func (fx fixture) reviewReq(t *testing.T, mutate func(*ApprovalPayload), key []byte, keyID string, withApproval bool) EvaluationRequest {
	t.Helper()
	r := fx.req(reviewEvidence())
	if !withApproval {
		return r
	}
	ap := ApprovalPayload{ApprovalID: "ap-r", SubjectDigest: subj, Environment: "production", Capability: policy.ReviewApprovalCapability, PolicyDigest: policyDigest(fx.pol), ApprovedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if mutate != nil {
		mutate(&ap)
	}
	priv := fx.apPriv
	if key != nil {
		priv = key
	}
	env, err := SignApproval(ap, priv, keyID)
	if err != nil {
		t.Fatal(err)
	}
	r.ApprovalRecords = []attestation.DSSEEnvelope{env}
	return r
}

func TestReviewVerdictIsDeniedWithoutThePolicySwitch(t *testing.T) {
	fx := newFixture(t) // review_requires_approval is off: the behaviour is unchanged
	d := fx.evaluate(fx.reviewReq(t, nil, nil, "alice", true), "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-ASSURANCE-FAILED") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestReviewVerdictRequiresApprovalThenAllows(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Assurance.ReviewRequiresApproval = true
	d := fx.evaluate(fx.reviewReq(t, nil, nil, "alice", false), "jwt:bob")
	if d.Decision != ReviewRequired || !hasCode(d, "SKGATE-REVIEW-APPROVAL-REQUIRED") || d.SignedDecision != nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	d = fx.evaluate(fx.reviewReq(t, nil, nil, "alice", true), "jwt:bob")
	if d.Decision != Allow || d.SignedDecision == nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestReviewApprovalRejections(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Assurance.ReviewRequiresApproval = true
	otherPriv, _ := testutil.Key(t, "x")
	cases := map[string]struct {
		mutate    func(*ApprovalPayload)
		key       []byte
		id        string
		requester string
	}{
		"self-approval":     {nil, fx.apPriv, "alice", "alice"},
		"wrong digest":      {func(a *ApprovalPayload) { a.SubjectDigest = "sha256:" + strings.Repeat("c", 64) }, fx.apPriv, "alice", "jwt:bob"},
		"wrong environment": {func(a *ApprovalPayload) { a.Environment = "staging" }, fx.apPriv, "alice", "jwt:bob"},
		"wrong policy":      {func(a *ApprovalPayload) { a.PolicyDigest = "sha256:" + strings.Repeat("d", 64) }, fx.apPriv, "alice", "jwt:bob"},
		"expired":           {func(a *ApprovalPayload) { a.ExpiresAt = t0.Add(-time.Hour) }, fx.apPriv, "alice", "jwt:bob"},
		"untrusted signer":  {nil, otherPriv, "alice", "jwt:bob"},
		"evidence key":      {nil, fx.evPriv, "evidence-key", "jwt:bob"},
		"unknown requester": {nil, fx.apPriv, "alice", ""},
	}
	for name, c := range cases {
		d := fx.evaluate(fx.reviewReq(t, c.mutate, c.key, c.id, true), c.requester)
		if d.Decision != Deny || !hasCode(d, "SKGATE-REVIEW-APPROVAL-INVALID") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	// an approval of ANOTHER capability does not accept a review verdict
	r := fx.reviewReq(t, func(a *ApprovalPayload) { a.Capability = "filesystem_write" }, nil, "alice", true)
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != ReviewRequired {
		t.Errorf("approval of another capability: %s %v", d.Decision, d.Reasons)
	}
}

func TestReviewApprovalDoesNotRescueBlockFailUnsafeOrIncomplete(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Assurance.ReviewRequiresApproval = true
	for name, mutate := range map[string]func(*testutil.Evidence){
		"BLOCK verdict":   func(e *testutil.Evidence) { e.Scan.Verdict, e.Scan.Status = "BLOCK", "FAIL" },
		"FAIL status":     func(e *testutil.Evidence) { e.Scan.Status = "FAIL" },
		"UNSAFE closure":  func(e *testutil.Evidence) { e.Assurance.ClosureState = "UNSAFE" },
		"incomplete":      func(e *testutil.Evidence) { e.Complete = false },
		"unknown verdict": func(e *testutil.Evidence) { e.Scan.Verdict = "MAYBE" },
	} {
		ev := reviewEvidence()
		mutate(&ev)
		r := fx.req(ev)
		ap := ApprovalPayload{ApprovalID: "ap", SubjectDigest: subj, Environment: "production", Capability: policy.ReviewApprovalCapability, PolicyDigest: policyDigest(fx.pol), ApprovedAt: t0, ExpiresAt: t0.Add(time.Hour)}
		env, _ := SignApproval(ap, fx.apPriv, "alice")
		r.ApprovalRecords = []attestation.DSSEEnvelope{env}
		if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
}

func TestReviewWithWarnStatusIsAnApprovalCase(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Assurance.ReviewRequiresApproval = true
	ev := reviewEvidence()
	ev.Scan.Status = "WARN"
	if d := fx.evaluate(fx.req(ev), "jwt:bob"); d.Decision != ReviewRequired {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestPolicyValidationOfPins(t *testing.T) {
	p := basePolicy()
	p.Runtime.Executables = map[string]policy.ExecutablePin{"git": {Path: "/usr/bin/git", SHA256: "sha256:" + strings.Repeat("a", 64)}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*policy.Policy){
		"relative path": func(p *policy.Policy) { p.Runtime.Executables["git"] = policy.ExecutablePin{Path: "git"} },
		"dotdot":        func(p *policy.Policy) { p.Runtime.Executables["git"] = policy.ExecutablePin{Path: "/usr/../bin/git"} },
		"bad sha": func(p *policy.Policy) {
			p.Runtime.Executables["git"] = policy.ExecutablePin{Path: "/usr/bin/git", SHA256: "abc"}
		},
		"not allowed command": func(p *policy.Policy) { p.Runtime.Executables["curl"] = policy.ExecutablePin{Path: "/usr/bin/curl"} },
		"require without pin": func(p *policy.Policy) {
			p.Runtime.AllowedCommands = []string{"git", "ls"}
			p.Runtime.RequireExecutablePins = true
		},
	} {
		q := basePolicy()
		q.Runtime.Executables = map[string]policy.ExecutablePin{"git": {Path: "/usr/bin/git"}}
		mut(&q)
		if err := q.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
