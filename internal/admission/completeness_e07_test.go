package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/testutil"
)

// E07 priority 1: an ALLOW rests on complete, independently re-checked evidence. These tests pin the rules added for it: require_complete counts only a
// DERIVED completeness (skil pipeline members), the signed SBOM is verified and bound to package and tree digest (and required by require_sbom), and a
// production gate counts only an evaluation of a pinned, reviewed specification.

func sbomReq(e evalFx, mutate func(*testutil.Evidence)) EvaluationRequest {
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = evalTree
	if mutate != nil {
		mutate(&ev)
	}
	req := e.req(ev)
	return req
}

// bomWith returns a valid SBOM with one member changed (bom_digest recomputed unless keepDigest).
func bomWith(t *testing.T, pkg, tree string, change func(map[string]any), recompute bool) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(testutil.SBOMFor(pkg, tree), &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	if recompute {
		m["bom_digest"] = ""
		b, _ := json.Marshal(m)
		m["bom_digest"] = "sha256:" + sha256hex(b)
	}
	out, _ := json.Marshal(m)
	return out
}

func TestTheSignedSBOMIsVerifiedAndBound(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Assurance.RequireSBOM = true
	req := sbomReq(e, nil)
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	if d := e.evaluate(req, ""); d.Decision != Allow {
		t.Fatalf("valid SBOM: %s %v", d.Decision, d.Reasons)
	}
	for name, c := range map[string]struct {
		mut  func(*testutil.Evidence)
		code string
	}{
		"no SBOM":         {func(ev *testutil.Evidence) { ev.OmitSBOM = true }, "SKGATE-EVIDENCE-SBOM-MISSING"},
		"another package": {func(ev *testutil.Evidence) { ev.SBOM = testutil.SBOMFor("sha256:"+strings.Repeat("c", 64), evalTree) }, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"another tree":    {func(ev *testutil.Evidence) { ev.SBOM = testutil.SBOMFor(subj, "sha256:"+strings.Repeat("c", 64)) }, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"no tree in SBOM": {func(ev *testutil.Evidence) {
			ev.SBOM = bomWith(t, subj, evalTree, func(m map[string]any) { delete(m, "tree_digest") }, true)
		}, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"edited, digest kept": {func(ev *testutil.Evidence) {
			ev.SBOM = bomWith(t, subj, evalTree, func(m map[string]any) { m["license"] = "GPL-3.0" }, false)
		}, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"file digest edited, digest kept": {func(ev *testutil.Evidence) {
			ev.SBOM = bomWith(t, subj, evalTree, func(m map[string]any) {
				m["files"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("0", 64)
			}, false)
		}, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"unsorted files": {func(ev *testutil.Evidence) {
			ev.SBOM = bomWith(t, subj, evalTree, func(m map[string]any) { f := m["files"].([]any); f[0], f[1] = f[1], f[0] }, true)
		}, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"no files": {func(ev *testutil.Evidence) {
			ev.SBOM = bomWith(t, subj, evalTree, func(m map[string]any) { m["files"] = []any{} }, true)
		}, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"unknown format": {func(ev *testutil.Evidence) {
			ev.SBOM = bomWith(t, subj, evalTree, func(m map[string]any) { m["format"] = "spdx" }, true)
		}, "SKGATE-EVIDENCE-SBOM-INVALID"},
		"duplicate member": {func(ev *testutil.Evidence) {
			raw := string(testutil.SBOMFor(subj, evalTree))
			ev.SBOM = json.RawMessage(strings.Replace(raw, `"license":"MIT"`, `"license":"MIT","license":"GPL-3.0"`, 1))
		}, "SKGATE-EVIDENCE-PAYLOAD-INVALID"}, // the whole signed payload is refused first
	} {
		req := sbomReq(e, c.mut)
		req.Evidence.VerifiedEvaluation = e.good(t, nil)
		d := e.evaluate(req, "")
		if d.Decision != Deny || !hasCode(d, c.code) || d.SignedDecision != nil {
			t.Errorf("%s: want DENY %s, got %s %v", name, c.code, d.Decision, d.Reasons)
		}
	}
	// a present but invalid SBOM is refused even when the policy does not require one: inconsistent signed members never pass
	e.pol.Assurance.RequireSBOM = false
	req = sbomReq(e, func(ev *testutil.Evidence) { ev.SBOM = testutil.SBOMFor(subj, "sha256:"+strings.Repeat("c", 64)) })
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SBOM-INVALID") {
		t.Errorf("invalid SBOM without require_sbom: %s %v", d.Decision, d.Reasons)
	}
	req = sbomReq(e, func(ev *testutil.Evidence) { ev.OmitSBOM = true })
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	if d := e.evaluate(req, ""); d.Decision != Allow {
		t.Errorf("no SBOM and no require_sbom: %s %v", d.Decision, d.Reasons)
	}
}

// Evidence that only STATES complete=true (no pipeline checks skgate can re-derive it from) never satisfies require_complete, and never passes a
// production server.
func TestRequireCompleteCountsOnlyDerivedCompleteness(t *testing.T) {
	e := newEvalFx(t)
	req := sbomReq(e, func(ev *testutil.Evidence) { *ev = testutil.Legacy(*ev) })
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-PIPELINE-REQUIRED") || d.SignedDecision != nil {
		t.Fatalf("legacy evidence under require_complete: %s %v", d.Decision, d.Reasons)
	}
	if d := e.evaluateProduction(req); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-PIPELINE-REQUIRED") {
		t.Fatalf("legacy evidence on a production server: %s %v", d.Decision, d.Reasons)
	}
	// control: the same evidence with its pipeline members is admitted
	req = sbomReq(e, nil)
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	if d := e.evaluate(req, ""); d.Decision != Allow {
		t.Fatalf("pipeline evidence: %s %v", d.Decision, d.Reasons)
	}
}

// A production gate counts a Verified Evaluation only of a (spec, suite) pair pinned in policy.evaluation.pinned_specs.
func TestProductionCountsOnlyAnEvaluationOfAPinnedSpecification(t *testing.T) {
	other := "sha256:" + strings.Repeat("7", 64)
	for name, mut := range map[string]func(map[string]any){
		"another spec":  func(m map[string]any) { m["spec_digest"] = other },
		"another suite": func(m map[string]any) { m["suite_digest"] = other },
	} {
		e := newEvalFx(t)
		d := e.evaluate(e.request(e.good(t, mut), evalTree), "")
		if d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SPEC-NOT-PINNED") || d.SignedDecision != nil {
			t.Errorf("%s (production environment): %s %v", name, d.Decision, d.Reasons)
		}
		e.pol.Environments = append(e.pol.Environments, "staging")
		req := e.request(e.good(t, mut), evalTree)
		req.Environment = "staging"
		if d := e.evaluateProduction(req); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SPEC-NOT-PINNED") {
			t.Errorf("%s (--production server): %s %v", name, d.Decision, d.Reasons)
		}
	}
	// a production gate without an evaluation block pins nothing: fail closed
	e := newEvalFx(t)
	e.pol.Evaluation = nil
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SPEC-NOT-PINNED") {
		t.Errorf("no evaluation block: %s %v", d.Decision, d.Reasons)
	}
	// a VE without suite_digest is malformed
	e = newEvalFx(t)
	if d := e.evaluate(e.request(e.good(t, func(m map[string]any) { m["suite_digest"] = "" }), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PAYLOAD-INVALID") {
		t.Errorf("no suite digest: %s %v", d.Decision, d.Reasons)
	}
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
