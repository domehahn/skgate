package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil"
)

func TestKeyPurposeIsMandatoryAndKnown(t *testing.T) {
	p, k := basePolicy(t)
	k.Purpose = ""
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	err := p.Validate()
	if err == nil || !strings.Contains(err.Error(), "purpose") || !strings.Contains(err.Error(), "MIGRATION") {
		t.Fatalf("a key without purpose must be refused with a pointer to the migration guide: %v", err)
	}
	k.Purpose = "god-mode"
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "unknown purpose") {
		t.Fatalf("unknown purpose: %v", err)
	}
}

func TestOneKeyOnePurpose(t *testing.T) {
	p, k := basePolicy(t)
	b := k
	b.ID, b.Purpose = "same-material-as-evidence", attestation.PurposeBuilder
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k, b}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "one purpose only") {
		t.Fatalf("the same key material under two purposes: %v", err)
	}
	ap := k
	ap.ID, ap.Purpose = "same-as-approver", attestation.PurposeApprover
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k, ap}
	if p.Validate() == nil {
		t.Fatal("an evidence key listed again as an approver in trusted_keys")
	}
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{{ID: k.ID, Algorithm: k.Algorithm, PublicKeyPEM: k.PublicKeyPEM}}
	if p.Validate() == nil {
		t.Fatal("approver_keys entry reusing an id of trusted_keys")
	}
	_, other := testutil.KeyFor(t, "other-approver", attestation.PurposeEvidenceProvider)
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{other}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "purpose must be") {
		t.Fatalf("approver_keys entry declaring another purpose: %v", err)
	}
}

func TestEvidenceProviderIsRequiredForSignedEvidence(t *testing.T) {
	p, _ := basePolicy(t)
	_, b := testutil.KeyFor(t, "builder-only", attestation.PurposeBuilder)
	p.Signatures.TrustedKeys = []attestation.TrustedKey{b}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), attestation.PurposeEvidenceProvider) {
		t.Fatalf("a policy with only a builder key can never accept evidence: %v", err)
	}
}

func TestKeyScopeValidation(t *testing.T) {
	p, k := basePolicy(t)
	for name, sc := range map[string]*attestation.KeyScope{
		"empty scope":     {},
		"unserved env":    {Environments: []string{"mars"}},
		"empty tenant":    {Tenants: []string{" "}},
		"empty namespace": {ArtifactNamespaces: []string{""}},
	} {
		kk := k
		kk.Scope = sc
		p.Signatures.TrustedKeys = []attestation.TrustedKey{kk}
		if p.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	k.Scope = &attestation.KeyScope{Environments: []string{"prod"}, Tenants: []string{"acme"}, ArtifactNamespaces: []string{"skills/pay"}}
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyFileWithoutPurposeIsRefusedByLoadAndUpgrades(t *testing.T) {
	p, k := basePolicy(t)
	k.Purpose = ""
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	b, _ := json.Marshal(p)
	f := filepath.Join(t.TempDir(), "old.json")
	_ = os.WriteFile(f, b, 0o600)
	if _, err := Load(f); err == nil || !strings.Contains(err.Error(), "signatures.trusted_keys["+k.ID+"]") {
		t.Fatalf("Load must name the offending key: %v", err)
	}
	// upgrade: adding the purpose makes the same file load
	k.Purpose = attestation.PurposeEvidenceProvider
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	b, _ = json.Marshal(p)
	_ = os.WriteFile(f, b, 0o600)
	if _, err := Load(f); err != nil {
		t.Fatalf("upgraded policy: %v", err)
	}
}
