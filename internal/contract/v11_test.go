package contract

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil/transitstub"
)

// A production gate's v1.1 decision says production, its gate id and Transit custody; a verifier that requires production accepts it, and refuses
// the same decision from a non-production gate or one signed with a file key.
func TestDecisionV11CarriesProductionModeAndGateID(t *testing.T) {
	s := transitstub.New()
	defer s.Close()
	s.AddKey("k", nil)
	prod := transitSigner(t, s, "k")
	env, err := prod.SignV11(payload(), true, "gate-eu-1")
	if err != nil {
		t.Fatal(err)
	}
	p, err := VerifyV11(env, prod.PublicKey(), now, V11Requirements{RequireProduction: true, GateIDs: []string{"gate-eu-1"}})
	if err != nil || !p.Production || p.GateID != "gate-eu-1" || p.KeyCustody != CustodyTransit || p.SchemaVersion != SchemaVersionV11 {
		t.Fatalf("%+v %v", p, err)
	}
	// the v1.1 payload repeats every v1 member under the same name
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"decision_id", "environment", "artifact_digest", "policy_digest", "expires_at", "runtime_policy", "production", "gate_id", "key_custody"} {
		if _, ok := m[k]; !ok {
			t.Errorf("v1.1 payload lacks %s", k)
		}
	}
	if _, err := VerifyV11(env, prod.PublicKey(), now, V11Requirements{GateIDs: []string{"other"}}); err == nil {
		t.Error("an unexpected gate id was accepted")
	}

	nonProd := newSigner(t)
	np, _ := nonProd.SignV11(payload(), false, "laptop")
	if _, err := VerifyV11(np, nonProd.PublicKey(), now, V11Requirements{RequireProduction: true}); err == nil || !strings.Contains(err.Error(), "NON-production") {
		t.Errorf("non-production decision accepted as production: %v", err)
	}
	if _, err := VerifyV11(np, nonProd.PublicKey(), now, V11Requirements{}); err != nil {
		t.Errorf("a non-production decision verifies when production is not required: %v", err)
	}
	// production claimed but the key was not in custody (memory/file): refused
	fileProd, _ := nonProd.SignV11(payload(), true, "g")
	if _, err := VerifyV11(fileProd, nonProd.PublicKey(), now, V11Requirements{RequireProduction: true}); err == nil || !strings.Contains(err.Error(), "custody") {
		t.Errorf("production decision with a memory key accepted: %v", err)
	}
	if _, err := nonProd.SignV11(payload(), false, ""); err == nil {
		t.Error("v1.1 without a gate id was signed")
	}
}

// Downgrade and confusion: a v1 envelope is not a v1.1 one, a v1.1 envelope is not v1 (a v1 verifier refuses it at the payload type), and flipping
// production in the payload breaks the signature.
func TestDecisionV11Tampering(t *testing.T) {
	sg := newSigner(t)
	v1, _ := sg.Sign(payload())
	if _, err := VerifyV11(v1, sg.PublicKey(), now, V11Requirements{}); err == nil {
		t.Error("v1 envelope verified as v1.1")
	}
	v11, _ := sg.SignV11(payload(), false, "g")
	if _, err := Verify(v11, sg.PublicKey(), now); err == nil {
		t.Error("v1.1 envelope verified as v1")
	}
	// relabel the v1.1 payload as v1 type: signature (PAE binds the type) fails
	relabel := v11
	relabel.PayloadType = PayloadType
	if _, err := Verify(relabel, sg.PublicKey(), now); err == nil {
		t.Error("relabelled v1.1 envelope verified as v1")
	}
	raw, _ := base64.StdEncoding.DecodeString(v11.Payload)
	flipped := strings.Replace(string(raw), `"production":false`, `"production":true`, 1)
	if flipped == string(raw) {
		t.Fatal("fixture: production member not found")
	}
	forged := attestation.DSSEEnvelope{PayloadType: PayloadTypeV11, Payload: base64.StdEncoding.EncodeToString([]byte(flipped)), Signatures: v11.Signatures}
	if _, err := VerifyV11(forged, sg.PublicKey(), now, V11Requirements{RequireProduction: true}); err == nil {
		t.Error("flipped production flag verified")
	}
	other := newSigner(t)
	if _, err := VerifyV11(v11, other.PublicKey(), now, V11Requirements{}); err == nil {
		t.Error("verified under another key")
	}
}
