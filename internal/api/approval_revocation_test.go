package api

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/domehahn/skgate/internal/admission"
)

func TestDecisionRevocationIdentifiersIncludeApprovalsAndEvaluation(t *testing.T) {
	d := admission.Decision{EvidenceKeyID: "ev-1", EvidenceDigest: "sha256:e", EvaluationRecordDigest: "sha256:r", ApprovalDigests: []string{"sha256:a"}, ApproverKeyIDs: []string{"alice"}}
	ids := evidenceRevocationIDs(d)
	for _, want := range []string{"key:ev-1", "evidence:sha256:e", "evaluation:sha256:r", "approval:sha256:a", "key:alice"} {
		if !slices.Contains(ids, want) {
			t.Errorf("missing %s in %v", want, ids)
		}
	}
}

// Revoking an approval after the decision was made invalidates the decision: status revoked, no new execution authorization.
func TestApprovalRevocationInvalidatesAStoredDecision(t *testing.T) {
	f := newAuthFixture(t)
	d := f.dec
	d.DecisionID = "dec-with-approval"
	d.ApprovalDigests = []string{"sha256:1111111111111111111111111111111111111111111111111111111111111111"}
	d.ApproverKeyIDs = []string{"alice"}
	if err := f.s.store.SaveDecision(d); err != nil {
		t.Fatal(err)
	}
	status := func() string {
		rr := do(f.s, "GET", "/api/v1/decisions/"+d.DecisionID+"/status?nonce=nonce-0123456789abcdef", runnerTok, nil)
		var st struct {
			Status string `json:"status"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &st)
		return st.Status
	}
	if s := status(); s != "valid" {
		t.Fatalf("before the revocation: %s", s)
	}
	if rr := do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": "approval:" + d.ApprovalDigests[0]}); rr.Code != 201 {
		t.Fatalf("revoke approval: %d", rr.Code)
	}
	if s := status(); s != "revoked" {
		t.Errorf("after the approval revocation: %s", s)
	}
	if resp, _, raw := f.issue(t, authzTok, map[string]any{"decision_id": d.DecisionID, "run_id": "run-x", "commands": []string{"git"}}); resp.StatusCode != 403 {
		t.Errorf("issue after approval revocation: %d %v", resp.StatusCode, raw)
	}
	// the original decision, which used no approval, is untouched
	if resp, _, raw := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-y", "commands": []string{"git"}}); resp.StatusCode != 201 {
		t.Errorf("unrelated decision refused: %d %v", resp.StatusCode, raw)
	}
}
