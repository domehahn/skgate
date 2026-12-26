package contract

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The signed artifact_kind member (skillspec docs/artifact-kinds.md) is omitted for a skill and "hook" for a hook; no other value is defined, so a
// decision that states one is refused by the reference verifier of both contract versions.
func TestDecisionArtifactKindIsOmittedForASkillAndStrictForAHook(t *testing.T) {
	s := newSigner(t)
	skill, err := s.Sign(payload())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(skill.Payload)
	if strings.Contains(string(raw), "artifact_kind") {
		t.Fatalf("a skill decision carries artifact_kind: %s", raw)
	}
	if p, err := Verify(skill, s.PublicKey(), now); err != nil || p.ArtifactKind != "" {
		t.Fatalf("skill: %v %q", err, p.ArtifactKind)
	}

	hp := payload()
	hp.ArtifactKind = KindHook
	hook, _ := s.Sign(hp)
	if p, err := Verify(hook, s.PublicKey(), now); err != nil || p.ArtifactKind != KindHook {
		t.Fatalf("hook: %v %q", err, p.ArtifactKind)
	}
	hook11, _ := s.SignV11(hp, false, "g")
	if p, err := VerifyV11(hook11, s.PublicKey(), now, V11Requirements{}); err != nil || p.ArtifactKind != KindHook {
		t.Fatalf("hook v1.1: %v %q", err, p.ArtifactKind)
	}

	for _, kind := range []string{"skill", "Hook", "plugin", "hook-package", " "} {
		bp := payload()
		bp.ArtifactKind = kind
		env, _ := s.Sign(bp)
		if _, err := Verify(env, s.PublicKey(), now); err == nil || !strings.Contains(err.Error(), "artifact_kind") {
			t.Errorf("v1 artifact_kind %q: %v", kind, err)
		}
		env11, _ := s.SignV11(bp, false, "g")
		if _, err := VerifyV11(env11, s.PublicKey(), now, V11Requirements{}); err == nil || !strings.Contains(err.Error(), "artifact_kind") {
			t.Errorf("v1.1 artifact_kind %q: %v", kind, err)
		}
	}
}

// An execution authorization names the kind the same way: only a hook authorization carries the member.
func TestAuthorizationArtifactKindIsOmittedForASkill(t *testing.T) {
	s := newSigner(t)
	for kind, want := range map[string]bool{"": false, KindHook: true} {
		env, err := s.SignAuthorization(AuthorizationPayload{AuthorizationID: "a", DecisionID: "d", ArtifactKind: kind})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(env.Payload)
		if got := strings.Contains(string(raw), `"artifact_kind":"hook"`); got != want || (!want && strings.Contains(string(raw), "artifact_kind")) {
			t.Errorf("kind %q: %s", kind, raw)
		}
		var p AuthorizationPayload
		if err := VerifyEnvelope(env, AuthorizationPayloadType, s.PublicKey(), &p); err != nil || p.ArtifactKind != kind {
			t.Errorf("kind %q: %v %q", kind, err, p.ArtifactKind)
		}
	}
}
