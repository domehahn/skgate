package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
	"github.com/domehahn/skgate/internal/testutil"
)

// Artifact kinds at the authorization endpoint (skillspec docs/artifact-kinds.md): the admission decision of a hook package yields an execution
// authorization for a hook only, the decision of a skill package for a skill only, and a hook authorization is single-use, short and pinned.

const kindDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const gitPin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type kindFixture struct {
	s      *Server
	priv   ed25519.PrivateKey
	signer *contract.Signer
}

// newKindFixture is a production server whose policy admits both kinds; "git" is pinned by content, "go" by path only, "sh" not at all.
func newKindFixture(t *testing.T, kinds ...string) kindFixture {
	t.Helper()
	priv, key := testutil.Key(t, "ev-1")
	p := policy.Policy{
		SchemaVersion: "1.0.0", Name: "p", Environments: []string{"prod"},
		Assurance:     policy.AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0", RequireComplete: true},
		Signatures:    policy.SignaturePolicy{TrustedKeys: []attestation.TrustedKey{key}},
		Capabilities:  policy.CapabilityPolicy{Deny: policy.ProductionDeniedCapabilities(), ApprovalRequired: policy.ProductionApprovalCapabilities()},
		Risk:          policy.RiskPolicy{Maximum: "low"},
		ArtifactKinds: kinds,
		Runtime: policy.RuntimePolicy{AllowedCommands: []string{"git", "go", "sh"}, TimeoutSeconds: 1, MaxOutputBytes: 1,
			Executables: map[string]policy.ExecutablePin{"git": {Path: "/usr/bin/git", SHA256: gitPin}, "go": {Path: "/usr/bin/go"}}},
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	keyFile := filepath.Join(t.TempDir(), "k")
	if err := fsutil.WritePrivateFile(keyFile, []byte(hex.EncodeToString(sk))); err != nil {
		t.Fatal(err)
	}
	signer, err := contract.LoadSigner(keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.NewFileStore(t.TempDir())
	s := New(admission.New(p).WithSigner(signer), st, adminTok, true, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	s.authenticator.RegisterAPIToken(runnerTok, auth.RoleRunner)
	s.authenticator.RegisterAPIToken(authzTok, auth.RoleAuthorizer)
	return kindFixture{s, priv, signer}
}

// decide admits a package whose signed evidence states artifactType and returns the decision.
func (f kindFixture) decide(t *testing.T, digest, artifactType string) admission.Decision {
	t.Helper()
	ev := testutil.Clean(digest, time.Now())
	ev.Subject.ArtifactType = artifactType
	rr := do(f.s, "POST", "/api/v1/evaluate", adminTok, admission.EvaluationRequest{
		Subject: admission.ArtifactSubject{Name: "x", Version: "1.0.0", Digest: digest}, Environment: "prod",
		Evidence: admission.Evidence{SubjectDigest: digest, SecurityEvidence: testutil.Sign(ev, f.priv, "ev-1")}})
	var d admission.Decision
	if err := json.Unmarshal(rr.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func (f kindFixture) issue(body map[string]any) (int, string, authorizationResponse) {
	rr := do(f.s, "POST", "/api/v1/execution-authorizations", authzTok, body)
	var e struct {
		Code string `json:"code"`
	}
	var raw map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &raw)
	_ = json.Unmarshal(rr.Body.Bytes(), &e)
	if e.Code == "" {
		if m, ok := raw["error"].(map[string]any); ok {
			e.Code, _ = m["code"].(string)
		}
	}
	var out authorizationResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, e.Code + " " + rr.Body.String(), out
}

func (f kindFixture) payload(t *testing.T, out authorizationResponse) (contract.AuthorizationPayload, string) {
	t.Helper()
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(out.Envelope, &env); err != nil {
		t.Fatal(err)
	}
	var p contract.AuthorizationPayload
	if err := contract.VerifyEnvelope(env, contract.AuthorizationPayloadType, f.signer.PublicKey(), &p); err != nil {
		t.Fatalf("authorization does not verify: %v", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	return p, string(raw)
}

func TestKindConfusionIsRefusedAtTheAuthorizationEndpointInBothDirections(t *testing.T) {
	f := newKindFixture(t, policy.KindSkill, policy.KindHook)
	hook := f.decide(t, digestA, admission.ArtifactTypeHook)
	skill := f.decide(t, kindDigestB, admission.ArtifactTypeSkill)
	if hook.Decision != admission.Allow || hook.ArtifactKind != policy.KindHook || skill.Decision != admission.Allow || skill.ArtifactKind != "" {
		t.Fatalf("decisions: hook %s %q %v / skill %s %q %v", hook.Decision, hook.ArtifactKind, hook.Reasons, skill.Decision, skill.ArtifactKind, skill.Reasons)
	}
	req := func(d admission.Decision, run string, kind any) map[string]any {
		m := map[string]any{"decision_id": d.DecisionID, "run_id": run, "commands": []string{"git"}}
		if kind != nil {
			m["artifact_kind"] = kind
		}
		return m
	}
	for name, c := range map[string]struct {
		body map[string]any
		want int
		code string
	}{
		"a hook decision as a skill (default)":   {req(hook, "r1", nil), 403, "SKGATE-ARTIFACT-KIND-MISMATCH"},
		"a hook decision as an explicit skill":   {req(hook, "r2", "skill"), 403, "SKGATE-ARTIFACT-KIND-MISMATCH"},
		"a skill decision as a hook":             {req(skill, "r3", "hook"), 403, "SKGATE-ARTIFACT-KIND-MISMATCH"},
		"an unknown kind":                        {req(hook, "r4", "plugin"), 400, "SKGATE-AUTHORIZATION-INVALID"},
		"a kind in another spelling":             {req(hook, "r5", "Hook"), 400, "SKGATE-AUTHORIZATION-INVALID"},
		"a kind that is not a string is refused": {req(hook, "r6", true), 400, "SKGATE-AUTHORIZATION-INVALID"},
	} {
		if status, body, _ := f.issue(c.body); status != c.want || !strings.Contains(body, c.code) {
			t.Errorf("%s: got %d %s, want %d %s", name, status, body, c.want, c.code)
		}
	}
	// positive: each decision yields the authorization of its own kind, and only the hook authorization names a kind
	status, body, out := f.issue(req(hook, "r-hook", "hook"))
	if status != 201 {
		t.Fatalf("hook authorization: %d %s", status, body)
	}
	p, raw := f.payload(t, out)
	if p.ArtifactKind != contract.KindHook || p.MaxUses != 1 || p.DecisionID != hook.DecisionID || !strings.Contains(raw, `"artifact_kind":"hook"`) {
		t.Fatalf("hook authorization payload: %s", raw)
	}
	if len(p.Executables) != 1 || p.Executables[0].SHA256 != gitPin {
		t.Fatalf("a hook authorization must pin its executable by content: %+v", p.Executables)
	}
	iss, _ := time.Parse(time.RFC3339, p.IssuedAt)
	exp, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	if exp.Sub(iss) > MaxHookAuthorizationTTL {
		t.Fatalf("hook authorization lifetime %s", exp.Sub(iss))
	}
	for _, kind := range []any{nil, "skill"} {
		status, body, out := f.issue(req(skill, "r-skill-"+map[bool]string{true: "default", false: "explicit"}[kind == nil], kind))
		if status != 201 {
			t.Fatalf("skill authorization (%v): %d %s", kind, status, body)
		}
		if p, raw := f.payload(t, out); p.ArtifactKind != "" || strings.Contains(raw, "artifact_kind") {
			t.Fatalf("a skill authorization carries artifact_kind: %s", raw)
		}
	}
}

func TestAHookAuthorizationIsSingleUseShortAndPinnedByContent(t *testing.T) {
	f := newKindFixture(t, policy.KindSkill, policy.KindHook)
	hook := f.decide(t, digestA, admission.ArtifactTypeHook)
	base := func(run string) map[string]any {
		return map[string]any{"decision_id": hook.DecisionID, "run_id": run, "commands": []string{"git"}, "artifact_kind": "hook"}
	}
	mut := func(run, k string, v any) map[string]any { m := base(run); m[k] = v; return m }
	for name, c := range map[string]struct {
		body map[string]any
		want int
		code string
	}{
		"two uses":                 {mut("h1", "max_uses", 2), 400, "SKGATE-HOOK-AUTHORIZATION-INVALID"},
		"ten uses":                 {mut("h2", "max_uses", 10), 400, "SKGATE-HOOK-AUTHORIZATION-INVALID"},
		"a lifetime of 301s":       {mut("h3", "ttl_seconds", 301), 400, "SKGATE-HOOK-AUTHORIZATION-INVALID"},
		"a lifetime of an hour":    {mut("h4", "ttl_seconds", 3600), 400, "SKGATE-HOOK-AUTHORIZATION-INVALID"},
		"a command without a pin":  {mut("h5", "commands", []string{"sh"}), 403, "SKGATE-EXECUTABLE-NOT-PINNED"},
		"a command pinned by path": {mut("h6", "commands", []string{"go"}), 403, "SKGATE-EXECUTABLE-NOT-PINNED"},
		"one of two not pinned":    {mut("h7", "commands", []string{"git", "go"}), 403, "SKGATE-EXECUTABLE-NOT-PINNED"},
	} {
		if status, body, _ := f.issue(c.body); status != c.want || !strings.Contains(body, c.code) {
			t.Errorf("%s: got %d %s, want %d %s", name, status, body, c.want, c.code)
		}
	}
	// the same grants are still available to a skill (nothing was tightened or loosened for skills)
	skill := f.decide(t, kindDigestB, admission.ArtifactTypeSkill)
	if status, body, _ := f.issue(map[string]any{"decision_id": skill.DecisionID, "run_id": "s1", "commands": []string{"go", "sh"}, "max_uses": 3, "ttl_seconds": 3600}); status != 201 {
		t.Fatalf("skill authorization with the existing limits: %d %s", status, body)
	}
	// one use means one use: the second attempt is refused
	status, body, out := f.issue(mut("h-ok", "ttl_seconds", 300))
	if status != 201 {
		t.Fatalf("hook authorization: %d %s", status, body)
	}
	consume := func(attempt string) int {
		return do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/consume", runnerTok,
			map[string]any{"run_id": "h-ok", "attempt_id": attempt, "artifact_digest": digestA, "environment": "prod"}).Code
	}
	if c := consume(attempt1); c != 200 {
		t.Fatalf("first consume: %d", c)
	}
	if c := consume(attempt2); c != 409 {
		t.Fatalf("a second attempt consumed a single-use hook authorization: %d", c)
	}
}

// A gate whose policy does not list the hook kind never authorizes a hook: there is no decision to authorize from.
func TestNoHookAuthorizationWithoutAnAdmittedHookDecision(t *testing.T) {
	f := newKindFixture(t)
	d := f.decide(t, digestA, admission.ArtifactTypeHook)
	if d.Decision != admission.Deny || d.SignedDecision != nil {
		t.Fatalf("a hook was admitted by a policy without the kind: %s %v", d.Decision, d.Reasons)
	}
	for _, kind := range []any{nil, "hook", "skill"} {
		body := map[string]any{"decision_id": d.DecisionID, "run_id": "n1", "commands": []string{"git"}}
		if kind != nil {
			body["artifact_kind"] = kind
		}
		if status, resp, _ := f.issue(body); status != 403 || !strings.Contains(resp, "SKGATE-DECISION-NOT-ALLOW") {
			t.Errorf("kind %v: %d %s", kind, status, resp)
		}
	}
}
