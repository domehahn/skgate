package api

import "testing"

// The stored issuance record of an Evaluation Authorization is single-issue: one use, never more, so a replayed request cannot mint a second authorization.
func TestEvaluationAuthorizationRecordIsSingleUse(t *testing.T) {
	f := newEvalFixture(t, nil)
	code, out, raw := f.issue(evalIssuerTok, evalReq())
	if code != 200 {
		t.Fatalf("issue: %d %v", code, raw)
	}
	a, err := f.st.GetAuthorization(out.AuthorizationID)
	if err != nil {
		t.Fatal(err)
	}
	if a.MaxUses != 1 || a.DecisionID != "" {
		t.Fatalf("stored record: max_uses=%d decision=%q", a.MaxUses, a.DecisionID)
	}
}
