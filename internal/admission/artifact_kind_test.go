package admission

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
)

// Artifact kinds (skillspec docs/artifact-kinds.md, operator decision 2026-12-25): a hook is an artifact kind of its own. The kind comes from the
// signed evidence, is admitted only when the policy lists it, is signed into the decision, and changes NO admission rule.

// kindRequest is a complete production request whose signed evidence states artifactType.
func (e evalFx) kindRequest(t *testing.T, artifactType string, mutate func(*testutil.Evidence)) EvaluationRequest {
	t.Helper()
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = evalTree
	ev.Subject.ArtifactType = artifactType
	if mutate != nil {
		mutate(&ev)
	}
	req := e.req(ev)
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	return req
}

func payloadBytes(t *testing.T, env *attestation.DSSEEnvelope) string {
	t.Helper()
	if env == nil {
		t.Fatal("no signed envelope")
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func codes(d Decision) []string {
	var out []string
	for _, r := range d.Reasons {
		out = append(out, r.Code)
	}
	slices.Sort(out)
	return out
}

// A skill decision is byte-for-byte what it was: no artifact_kind member anywhere, whatever skill artifact_type the evidence carries.
func TestASkillDecisionCarriesNoArtifactKind(t *testing.T) {
	for _, at := range []string{"", ArtifactTypeSkill, ArtifactTypeCompiledSkill} {
		e := newEvalFx(t)
		d := e.evaluateProduction(e.kindRequest(t, at, nil))
		if d.Decision != Allow || d.SignedDecision == nil {
			t.Fatalf("artifact_type %q: %s %v", at, d.Decision, d.Reasons)
		}
		if d.ArtifactKind != "" || d.Kind() != policy.KindSkill {
			t.Fatalf("artifact_type %q: kind %q / %q", at, d.ArtifactKind, d.Kind())
		}
		for _, env := range []*attestation.DSSEEnvelope{d.SignedDecision, d.SignedDecisionV11} {
			if raw := payloadBytes(t, env); strings.Contains(raw, "artifact_kind") {
				t.Fatalf("artifact_type %q: a skill decision carries artifact_kind: %s", at, raw)
			}
		}
	}
}

// A hook is never admitted by a policy that does not list the kind: the default policy admits skills only.
func TestAHookIsNotAdmittedUnlessThePolicyListsTheKind(t *testing.T) {
	e := newEvalFx(t)
	for name, eval := range map[string]func(EvaluationRequest) Decision{
		"production":     e.evaluateProduction,
		"non-production": func(r EvaluationRequest) Decision { return e.evaluate(r, "") },
	} {
		d := eval(e.kindRequest(t, ArtifactTypeHook, nil))
		if d.Decision != Deny || !hasCode(d, "SKGATE-ARTIFACT-KIND-NOT-ADMITTED") || d.SignedDecision != nil || d.SignedDecisionV11 != nil || d.RuntimePolicy != nil {
			t.Fatalf("%s: %s %v", name, d.Decision, d.Reasons)
		}
		if d.Kind() != policy.KindHook {
			t.Fatalf("%s: the denied decision still names the kind: %q", name, d.ArtifactKind)
		}
	}
	// ... and the other direction: a policy for hooks only does not admit a skill.
	e.pol.ArtifactKinds = []string{policy.KindHook}
	if d := e.evaluateProduction(e.kindRequest(t, ArtifactTypeSkill, nil)); d.Decision != Deny || !hasCode(d, "SKGATE-ARTIFACT-KIND-NOT-ADMITTED") || d.SignedDecision != nil {
		t.Fatalf("skill under a hook-only policy: %s %v", d.Decision, d.Reasons)
	}
}

// With the kind listed a hook is admitted, and the kind is signed into both decision envelopes.
func TestAnAdmittedHookDecisionIsSignedWithItsKind(t *testing.T) {
	e := newEvalFx(t)
	e.pol.ArtifactKinds = []string{policy.KindSkill, policy.KindHook}
	if err := e.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	d := e.evaluateProduction(e.kindRequest(t, ArtifactTypeHook, nil))
	if d.Decision != Allow || d.SignedDecision == nil || d.SignedDecisionV11 == nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	if d.ArtifactKind != policy.KindHook || d.Kind() != policy.KindHook {
		t.Fatalf("decision kind %q", d.ArtifactKind)
	}
	now := t0.Add(2 * time.Minute)
	p, err := contract.Verify(*d.SignedDecision, e.signer.PublicKey(), now)
	if err != nil || p.ArtifactKind != contract.KindHook {
		t.Fatalf("v1: %v kind=%q", err, p.ArtifactKind)
	}
	p11, err := contract.VerifyV11(*d.SignedDecisionV11, e.signer.PublicKey(), now, contract.V11Requirements{})
	if err != nil || p11.ArtifactKind != contract.KindHook || !p11.Production {
		t.Fatalf("v1.1: %v kind=%q production=%v", err, p11.ArtifactKind, p11.Production)
	}
	// the same policy still signs a skill without the member
	s := e.evaluateProduction(e.kindRequest(t, ArtifactTypeSkill, nil))
	if s.Decision != Allow || s.ArtifactKind != "" || strings.Contains(payloadBytes(t, s.SignedDecision), "artifact_kind") {
		t.Fatalf("skill under a policy that also admits hooks: %s kind=%q", s.Decision, s.ArtifactKind)
	}
}

// Every production requirement holds for a hook exactly as for a skill: the same weakened evidence is denied with the same reason codes.
func TestAHookPassesExactlyTheChecksASkillPasses(t *testing.T) {
	cases := map[string]struct {
		mutate func(t *testing.T, e *evalFx, req *EvaluationRequest, ev *testutil.Evidence)
		code   string
	}{
		"no verified evaluation": {func(_ *testing.T, _ *evalFx, req *EvaluationRequest, _ *testutil.Evidence) {
			req.Evidence.VerifiedEvaluation = nil
		}, "SKGATE-EVALUATION-MISSING"},
		"incomplete evidence": {func(_ *testing.T, _ *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) {
			ev.Checks[0].Outcome = "skipped"
			ev.Complete = false
		}, "SKGATE-ASSURANCE-INCOMPLETE"},
		"evidence without pipeline members": {func(_ *testing.T, _ *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) { *ev = testutil.Legacy(*ev) }, "SKGATE-EVIDENCE-PIPELINE-REQUIRED"},
		"scan did not pass": {func(_ *testing.T, _ *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) {
			ev.Scan.Status, ev.Scan.Verdict = "FAIL", "BLOCK"
		}, "SKGATE-ASSURANCE-FAILED"},
		"evidence expired": {func(_ *testing.T, _ *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) {
			ev.IssuedAt, ev.ExpiresAt = t0.Add(-48*time.Hour), t0.Add(-24*time.Hour)
		}, "SKGATE-EVIDENCE-EXPIRED"},
		"no tree digest": {func(_ *testing.T, e *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) {
			e.pol.Assurance.RequireTreeDigest = true
			ev.Subject.TreeDigest = ""
		}, "SKGATE-EVIDENCE-TREE-DIGEST-MISSING"},
		"no SBOM": {func(_ *testing.T, e *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) {
			e.pol.Assurance.RequireSBOM = true
			ev.OmitSBOM = true
		}, "SKGATE-EVIDENCE-SBOM-MISSING"},
		"failed evaluation": {func(t *testing.T, e *evalFx, req *EvaluationRequest, _ *testutil.Evidence) {
			req.Evidence.VerifiedEvaluation = e.good(t, func(m map[string]any) { m["passed"] = false })
		}, "SKGATE-EVALUATION-FAILED"},
		"scripted evaluation": {func(t *testing.T, e *evalFx, req *EvaluationRequest, _ *testutil.Evidence) {
			req.Evidence.VerifiedEvaluation = e.good(t, scriptedEvaluation)
		}, "SKGATE-EVALUATION-SCRIPTED-ONLY"},
		"denied capability": {func(_ *testing.T, _ *evalFx, _ *EvaluationRequest, ev *testutil.Evidence) {
			ev.Capabilities = []string{"arbitrary_shell"}
		}, "SKGATE-CAPABILITY-DENIED"},
	}
	for name, c := range cases {
		got := map[string][]string{}
		for _, at := range []string{ArtifactTypeSkill, ArtifactTypeHook} {
			e := newEvalFx(t)
			e.pol.ArtifactKinds = []string{policy.KindSkill, policy.KindHook}
			ev := testutil.Clean(subj, t0)
			ev.Subject.TreeDigest, ev.Subject.ArtifactType = evalTree, at
			req := EvaluationRequest{Subject: ArtifactSubject{Name: "x", Version: "1.0.0", Digest: subj}, Environment: "production",
				Evidence: Evidence{SubjectDigest: subj, VerifiedEvaluation: e.good(t, nil)}}
			c.mutate(t, &e, &req, &ev)
			req.Evidence.SecurityEvidence = testutil.Sign(ev, e.evPriv, "evidence-key")
			d := e.evaluateProduction(req)
			if d.Decision == Allow || !hasCode(d, c.code) || d.SignedDecision != nil || d.SignedDecisionV11 != nil || d.RuntimePolicy != nil {
				t.Errorf("%s / %s: want a refusal with %s and nothing signed, got %s %v", name, at, c.code, d.Decision, d.Reasons)
			}
			got[at] = codes(d)
		}
		if !slices.Equal(got[ArtifactTypeSkill], got[ArtifactTypeHook]) {
			t.Errorf("%s: a hook is judged differently from a skill: skill %v, hook %v", name, got[ArtifactTypeSkill], got[ArtifactTypeHook])
		}
	}
}

// The requester's claim never decides the kind; a claim that differs from the signed evidence is a denial in both directions.
func TestAKindClaimThatDiffersFromTheSignedEvidenceIsDenied(t *testing.T) {
	for _, c := range []struct {
		artifactType, claim string
		allow               bool
		code                string
	}{
		{ArtifactTypeHook, policy.KindHook, true, ""},
		{ArtifactTypeSkill, policy.KindSkill, true, ""},
		{ArtifactTypeHook, "", true, ""},
		{ArtifactTypeHook, policy.KindSkill, false, "SKGATE-ARTIFACT-KIND-MISMATCH"}, // a hook package presented as a skill
		{ArtifactTypeSkill, policy.KindHook, false, "SKGATE-ARTIFACT-KIND-MISMATCH"}, // a skill package presented as a hook
		{"", policy.KindHook, false, "SKGATE-ARTIFACT-KIND-MISMATCH"},                // evidence without a type is about a skill
		{ArtifactTypeHook, "plugin", false, "SKGATE-ARTIFACT-KIND-UNKNOWN"},
		{ArtifactTypeSkill, "Hook", false, "SKGATE-ARTIFACT-KIND-UNKNOWN"},
	} {
		e := newEvalFx(t)
		e.pol.ArtifactKinds = []string{policy.KindSkill, policy.KindHook}
		req := e.kindRequest(t, c.artifactType, nil)
		req.ArtifactKind = c.claim
		d := e.evaluateProduction(req)
		if c.allow {
			if d.Decision != Allow || d.SignedDecision == nil {
				t.Errorf("type %q claim %q: %s %v", c.artifactType, c.claim, d.Decision, d.Reasons)
			}
			continue
		}
		if d.Decision != Deny || !hasCode(d, c.code) || d.SignedDecision != nil || d.SignedDecisionV11 != nil || d.RuntimePolicy != nil {
			t.Errorf("type %q claim %q: want DENY %s and nothing signed, got %s %v", c.artifactType, c.claim, c.code, d.Decision, d.Reasons)
		}
	}
}

// skgate does not guess: a signed artifact_type it does not know is refused, never treated as a skill.
func TestAnUnknownSignedArtifactTypeIsRefused(t *testing.T) {
	for _, at := range []string{"Hook-Package", "hook_package", "hook", "plugin-package", "skill-package ", "HOOK-PACKAGE"} {
		e := newEvalFx(t)
		e.pol.ArtifactKinds = []string{policy.KindSkill, policy.KindHook}
		d := e.evaluateProduction(e.kindRequest(t, at, nil))
		if d.Decision != Deny || !hasCode(d, "SKGATE-ARTIFACT-KIND-UNKNOWN") || d.SignedDecision != nil || d.RuntimePolicy != nil {
			t.Errorf("artifact_type %q: %s %v", at, d.Decision, d.Reasons)
		}
	}
	if _, err := KindFromArtifactType("hook-package"); err != nil {
		t.Fatal(err)
	}
}

// The unsigned test path (refused in production) may be told the kind, and still never yields a signed decision for it.
func TestTheUnsignedTestPathNeverSignsAHookDecision(t *testing.T) {
	p := basePolicy()
	p.ArtifactKinds = []string{policy.KindSkill, policy.KindHook}
	fx := newFixture(t)
	req := baseReq(t0)
	req.ArtifactKind = policy.KindHook
	e := New(p).WithSigner(fx.signer)
	e.Now = func() time.Time { return t0 }
	d := e.EvaluateAs(req, "")
	if d.SignedDecision != nil || d.SignedDecisionV11 != nil {
		t.Fatalf("an unsigned-evidence decision was signed: %s %v", d.Decision, d.Reasons)
	}
	if d.Decision == Allow && d.Kind() != policy.KindHook {
		t.Fatalf("kind %q", d.ArtifactKind)
	}
	if d := New(p).WithSigner(fx.signer).WithProduction(true).EvaluateAs(req, ""); d.Decision != Deny {
		t.Fatalf("production accepted unsigned evidence: %v", d.Reasons)
	}
}
