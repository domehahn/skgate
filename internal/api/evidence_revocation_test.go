package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/admission"
)

// Revoking the key that signed the evidence, or the evidence itself, is effective at admission, at execution authorization, at consume and in the
// signed status answer that skrun polls (the runtime kill-switch).
func TestEvidenceAndKeyRevocationIsEffectiveEverywhere(t *testing.T) {
	for _, id := range []func(f authFixture) string{
		func(f authFixture) string { return "key:ev-1" },
		func(f authFixture) string { return "evidence:" + f.dec.EvidenceDigest },
	} {
		f := newAuthFixture(t)
		ident := id(f)
		if f.dec.EvidenceKeyID != "ev-1" || f.dec.EvidenceDigest == "" {
			t.Fatalf("the decision does not record its evidence key/digest: %+v", f.dec)
		}
		out, _ := f.issueOK(t, "run-before")
		if code, _ := f.consume(out.AuthorizationID, cbody("run-before", attempt1), runnerTok); code != 200 {
			t.Fatalf("consume before the revocation: %d", code)
		}
		if rr := do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": ident, "reason": "test"}); rr.Code != 201 {
			t.Fatalf("revoke %s: %d %s", ident, rr.Code, rr.Body.String())
		}
		// the signed status of the decision (what skrun polls while a run is in flight) says revoked
		rr := do(f.s, "GET", "/api/v1/decisions/"+f.dec.DecisionID+"/status?nonce=nonce-0123456789abcdef", runnerTok, nil)
		var st struct {
			Status string `json:"status"`
			Valid  bool   `json:"valid"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &st)
		if st.Status != "revoked" || st.Valid {
			t.Errorf("%s: status after the revocation: %+v", ident, st)
		}
		// no new execution authorization
		if resp, _, raw := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-after", "commands": []string{"git"}}); resp.StatusCode != 403 {
			t.Errorf("%s: issuing after the revocation: %d %v", ident, resp.StatusCode, raw)
		}
		// no consume of one issued earlier (another attempt)
		if code, m := f.consume(out.AuthorizationID, cbody("run-before", attempt2), runnerTok); code == 200 {
			t.Errorf("%s: consumed after the revocation: %v", ident, m)
		}
		// a fresh admission with the same evidence is DENY
		rr = do(f.s, "POST", "/api/v1/evaluate", adminTok, evalBody(f.priv, digestA))
		var d admission.Decision
		_ = json.Unmarshal(rr.Body.Bytes(), &d)
		if d.Decision != admission.Deny || d.SignedDecision != nil {
			t.Errorf("%s: admission after the revocation: %s", ident, d.Decision)
		}
		found := false
		for _, r := range d.Reasons {
			found = found || strings.HasPrefix(r.Code, "SKGATE-EVIDENCE-")
		}
		if !found {
			t.Errorf("%s: reasons %+v", ident, d.Reasons)
		}
	}
}
