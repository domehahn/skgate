package admission

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/testutil"
)

func semanticsEvidence(t *testing.T, mutate func(*testutil.Evidence)) *SecurityEvidenceV1 {
	t.Helper()
	ev := testutil.WithPipeline(testutil.Clean(subj, t0), veRecord)
	if mutate != nil {
		mutate(&ev)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var out SecurityEvidenceV1
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// semanticChecks directly: each severity is counted, a failed check is never "executed", and the signer named in the pipeline record must be the key that
// signed the envelope.
func TestSemanticChecksDirectly(t *testing.T) {
	signer := "sha256:" + strings.Repeat("a", 64)
	if _, _, code, err := semanticChecks(semanticsEvidence(t, nil), signer); err != nil || code != "" {
		t.Fatalf("consistent evidence: %v %s", err, code)
	}
	for name, mut := range map[string]func(*testutil.Evidence){
		"a critical finding with critical_count 0":    func(e *testutil.Evidence) { e.Findings = []testutil.Finding{{RuleID: "r", Severity: "CRITICAL"}} },
		"a high finding with high_count 0":            func(e *testutil.Evidence) { e.Findings = []testutil.Finding{{RuleID: "r", Severity: "high"}} },
		"a medium finding with medium_count 0":        func(e *testutil.Evidence) { e.Findings = []testutil.Finding{{RuleID: "r", Severity: "Medium"}} },
		"a low finding with low_count 0":              func(e *testutil.Evidence) { e.Findings = []testutil.Finding{{RuleID: "r", Severity: "low"}} },
		"critical_count without a critical finding":   func(e *testutil.Evidence) { e.Scan.CriticalCount = 1 },
		"medium_count without a medium finding":       func(e *testutil.Evidence) { e.Scan.MediumCount = 1 },
		"a failed check while complete is claimed":    func(e *testutil.Evidence) { e.Checks[2].Outcome = "failed" },
		"a skipped check while complete is claimed":   func(e *testutil.Evidence) { e.Checks[2].Outcome = "skipped" },
		"a check twice while complete is claimed":     func(e *testutil.Evidence) { e.Checks = append(e.Checks, e.Checks[1]) },
		"an optional check while complete is claimed": func(e *testutil.Evidence) { e.Checks[4].Required = false },
	} {
		if _, _, code, err := semanticChecks(semanticsEvidence(t, mut), signer); err == nil || code != "SKGATE-EVIDENCE-SEMANTICS" {
			t.Errorf("%s was not refused: %v %s", name, err, code)
		}
	}
	// the signer recorded in the pipeline must be the signing key
	ok := semanticsEvidence(t, nil)
	ok.Pipeline.SignerKeyID = signer
	if _, _, _, err := semanticChecks(ok, signer); err != nil {
		t.Fatalf("matching signer: %v", err)
	}
	if _, _, code, err := semanticChecks(ok, "sha256:"+strings.Repeat("b", 64)); err == nil || code != "SKGATE-EVIDENCE-SEMANTICS" {
		t.Fatalf("a pipeline record naming another signer must be refused: %v %s", err, code)
	}
}
