package admission

import (
	"testing"

	"github.com/domehahn/skgate/internal/testutil"
)

func (e evalFx) pipelineRequest(t *testing.T, mutate func(*testutil.Evidence), recordDigest string) EvaluationRequest {
	ev := testutil.WithPipeline(testutil.Clean(subj, t0), recordDigest)
	ev.Subject.TreeDigest = evalTree
	if mutate != nil {
		mutate(&ev)
	}
	req := e.req(ev)
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	return req
}

// the record digest the fixture's verified evaluation carries
const veRecord = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func TestSemanticallyConsistentPipelineEvidenceIsAllowed(t *testing.T) {
	e := newEvalFx(t)
	d := e.evaluate(e.pipelineRequest(t, nil, veRecord), "")
	if d.Decision != Allow || d.EvaluationCheck != EvaluationExecuted {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

// skgate derives `complete` from the checks itself: a signed payload whose members contradict each other is refused whoever signed it.
func TestPipelineEvidenceContradictingItselfIsRefused(t *testing.T) {
	for name, mut := range map[string]func(*testutil.Evidence){
		"complete=true although a check was skipped": func(e *testutil.Evidence) { e.Checks[3].Outcome = "skipped" },
		"complete=true although a check failed":      func(e *testutil.Evidence) { e.Checks[1].Outcome = "failed" },
		"complete=true although a check is optional": func(e *testutil.Evidence) { e.Checks[2].Required = false },
		"a baseline check missing":                   func(e *testutil.Evidence) { e.Checks = e.Checks[1:] },
		"a check twice":                              func(e *testutil.Evidence) { e.Checks = append(e.Checks, e.Checks[0]) },
		"an unknown extra check": func(e *testutil.Evidence) {
			e.Checks = append(e.Checks, testutil.Check{ID: "vibes", Required: true, Outcome: "executed"})
		},
		"an unknown outcome":             func(e *testutil.Evidence) { e.Checks[0].Outcome = "mostly" },
		"unknown profile":                func(e *testutil.Evidence) { e.Pipeline.Profile = "other/v1" },
		"unknown required-checks policy": func(e *testutil.Evidence) { e.Pipeline.PolicyVersion = "skil.required-checks/v0" },
		"counts below the findings":      func(e *testutil.Evidence) { e.Findings = []testutil.Finding{{RuleID: "r", Severity: "high"}} },
		"counts above the findings":      func(e *testutil.Evidence) { e.Scan.LowCount = 2; e.Findings = []testutil.Finding{} },
	} {
		e := newEvalFx(t)
		d := e.evaluate(e.pipelineRequest(t, mut, veRecord), "")
		if d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SEMANTICS") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	// a suppressed finding does not count (as in skil)
	e := newEvalFx(t)
	d := e.evaluate(e.pipelineRequest(t, func(ev *testutil.Evidence) {
		ev.Findings = []testutil.Finding{{RuleID: "r", Severity: "high", Suppressed: true}}
	}, veRecord), "")
	if d.Decision != Allow {
		t.Errorf("suppressed finding: %s %v", d.Decision, d.Reasons)
	}
}

// The evaluation check the evidence states must be the one the verified evaluation derives, about the same record.
func TestEvidenceEvaluationCheckMustMatchTheVerifiedEvaluation(t *testing.T) {
	e := newEvalFx(t)
	if d := e.evaluate(e.pipelineRequest(t, nil, "sha256:"+"9999999999999999999999999999999999999999999999999999999999999999"), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-CHECK-MISMATCH") {
		t.Errorf("another record digest: %s %v", d.Decision, d.Reasons)
	}
	e = newEvalFx(t)
	// the evidence says the evaluation was skipped (and therefore is not complete), the verified evaluation is positive
	d := e.evaluate(e.pipelineRequest(t, func(ev *testutil.Evidence) {
		ev.Checks[6].Outcome = "skipped"
		ev.Complete = false
	}, veRecord), "")
	if d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-CHECK-MISMATCH") {
		t.Errorf("skipped vs executed: %s %v", d.Decision, d.Reasons)
	}
}
