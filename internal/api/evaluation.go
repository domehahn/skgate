package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/domehahn/skgate/internal/digest"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
)

// Evaluation Authorization issuer (assurance mode), docs/EVALUATION_ISSUER.md.
//
// skeval must run an artifact nobody has admitted yet in order to produce evidence for it. skgate is the assurance authority for that: it signs the
// Evaluation Authorizations (skeval docs/EVALUATION_AUTHORIZATION.md) that skeval's runner and skrun's native `exec --evaluation` consume. An
// Evaluation Authorization is not an execution authorization, not an admission decision and not evidence: other payload type, other audience, assurance-*
// environment, grants all false, no network, no secrets. skgate issues them with its OWN `evaluation-authorizer` key (never the decision key), only
//
//   - to the evaluation-issuer role,
//   - for a specification (spec digest + suite digest) that the policy pins,
//   - to an evaluation runner key the policy lists,
//   - when the requester is neither the artifact author nor the spec author and those two are different identities,
//   - for an artifact that is not revoked or quarantined,
//   - with model "provider" (a real, runner-metered model) only when policy.evaluation.provider_model enables it, with its hard budget.
//
// One issuance per (environment, run): the identical request returns the stored pair, anything else for the run is refused. skgate keeps no
// consumption ledger for these: single use is spent by the runner (once) and by skrun (once per execution) in their own ledgers.

const (
	// EvaluationAuthorizationPayloadType and the schema are skeval's (pkg/evalauth).
	EvaluationAuthorizationPayloadType = "application/vnd.skeval.evaluation-authorization.v1+json"
	EvaluationAuthorizationSchema      = "skeval.evaluation-authorization/v1"
	audienceRunner                     = "skeval-runner"
	audienceSkrun                      = "skrun-evaluation"
	defaultEvalTTL                     = 600 * time.Second
)

// evalPayload mirrors skeval's evalauth.Payload member for member (skeval refuses unknown members).
type evalPayload struct {
	SchemaVersion   string          `json:"schema_version"`
	AuthorizationID string          `json:"authorization_id"`
	Purpose         string          `json:"purpose"`
	Environment     string          `json:"environment"`
	Audience        string          `json:"audience"`
	ArtifactDigest  string          `json:"artifact_digest"`
	PackageDigest   string          `json:"package_digest,omitempty"`
	SpecDigest      string          `json:"spec_digest"`
	SuiteDigest     string          `json:"suite_digest"`
	RunnerKeyID     string          `json:"runner_key_id"`
	TaskID          string          `json:"task_id"`
	RunID           string          `json:"run_id"`
	IssuedAt        string          `json:"issued_at"`
	ExpiresAt       string          `json:"expires_at"`
	Capabilities    evalCapabilites `json:"capabilities"`
	Grants          evalGrants      `json:"grants"`
	IssuedBy        string          `json:"issued_by"`
	KeyID           string          `json:"key_id"`
}

type evalGrants struct {
	Execution bool `json:"execution"`
	Admission bool `json:"admission"`
	Promotion bool `json:"promotion"`
}

type evalLimits struct {
	TimeoutSeconds int   `json:"timeout_seconds"`
	MaxMemoryMB    int   `json:"max_memory_mb"`
	MaxPIDs        int   `json:"max_pids"`
	MaxOutputBytes int64 `json:"max_output_bytes"`
	MaxCPUSeconds  int   `json:"max_cpu_seconds"`
	MaxExecutions  int   `json:"max_executions"`
}

type evalCapabilites struct {
	Network         string           `json:"network"`
	Secrets         []string         `json:"secrets"`
	ProductionData  bool             `json:"production_data"`
	HostCredentials bool             `json:"host_credentials"`
	DockerSocket    bool             `json:"docker_socket"`
	WorkspaceWrite  bool             `json:"workspace_write"`
	Model           string           `json:"model"` // scripted | provider
	ModelBudget     *evalModelBudget `json:"model_budget,omitempty"`
	Limits          evalLimits       `json:"limits"`
	Executables     []evalExecutable `json:"executables"`
}

// evalModelBudget mirrors skeval's evalauth.ModelBudget: present exactly when model is "provider", every value > 0.
type evalModelBudget struct {
	MaxRequests     int `json:"max_requests"`
	MaxInputTokens  int `json:"max_input_tokens"`
	MaxOutputTokens int `json:"max_output_tokens"`
}

// Model modes of an Evaluation Authorization (skeval evalauth.Capabilities.Model).
const (
	evalModelScripted = "scripted"
	evalModelProvider = "provider"
)

type evalExecutable struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type evaluationRequest struct {
	RunID          string `json:"run_id"`
	TaskID         string `json:"task_id"`
	ArtifactDigest string `json:"artifact_digest"` // tree digest of the unpacked artifact (what skrun binds)
	PackageDigest  string `json:"package_digest,omitempty"`
	SpecDigest     string `json:"spec_digest"`
	SuiteDigest    string `json:"suite_digest"`
	RunnerKeyID    string `json:"runner_key_id"`
	// ArtifactAuthor and SpecAuthor are the identities of who wrote the artifact and the specification (as the platform knows them, e.g. jwt:<sub>).
	ArtifactAuthor string `json:"artifact_author"`
	SpecAuthor     string `json:"spec_author"`
	WorkspaceWrite bool   `json:"workspace_write"`
	// Model is "scripted" (default when absent) or "provider". provider is granted only when policy.evaluation.provider_model is enabled, and the
	// authorization then carries the policy's hard model_budget.
	Model string `json:"model,omitempty"`
}

type evaluationResponse struct {
	AuthorizationID     string          `json:"authorization_id"`
	Existing            bool            `json:"existing,omitempty"`
	RunnerAuthorization json.RawMessage `json:"runner_authorization"`
	SkrunAuthorization  json.RawMessage `json:"skrun_authorization"`
}

type storedPair struct {
	Runner json.RawMessage `json:"runner_authorization"`
	Skrun  json.RawMessage `json:"skrun_authorization"`
}

func pinned(list []policy.PinnedSpec, spec, suite string) bool {
	return slices.ContainsFunc(list, func(p policy.PinnedSpec) bool { return p.SpecDigest == spec && p.SuiteDigest == suite })
}

func (s *Server) issueEvaluation(w http.ResponseWriter, r *http.Request) {
	ev := s.evaluator.Policy.Evaluation
	if ev == nil {
		writeErr(w, 404, "SKGATE-EVALUATION-NOT-ENABLED", "this skgate is not in assurance mode: policy.evaluation is not configured")
		return
	}
	if s.evalSigner == nil {
		writeErr(w, 503, "SKGATE-NO-EVALUATION-KEY", "no evaluation-authorizer key configured (--evaluation-authorizer-key-file): skgate cannot sign Evaluation Authorizations")
		return
	}
	var in evaluationRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-EVALUATION-INVALID", err.Error())
		return
	}
	bad := func(msg string) { writeErr(w, 400, "SKGATE-EVALUATION-INVALID", msg) }
	if !idPattern.MatchString(in.RunID) || !idPattern.MatchString(in.TaskID) {
		bad("run_id and task_id of 1-128 characters [A-Za-z0-9._:/-] are required")
		return
	}
	for name, d := range map[string]string{"artifact_digest (the tree digest)": in.ArtifactDigest, "spec_digest": in.SpecDigest, "suite_digest": in.SuiteDigest} {
		if err := digest.ValidateSHA256(d); err != nil {
			bad(name + ": " + err.Error())
			return
		}
	}
	if in.PackageDigest != "" {
		if err := digest.ValidateSHA256(in.PackageDigest); err != nil {
			bad("package_digest: " + err.Error())
			return
		}
	}
	if in.ArtifactAuthor == "" || in.SpecAuthor == "" || len(in.ArtifactAuthor) > 256 || len(in.SpecAuthor) > 256 {
		bad("artifact_author and spec_author are required")
		return
	}
	principal := principalFrom(r)
	// separation of duties: nobody evaluates what they wrote or specified, and the specification author is not the artifact author
	switch {
	case in.ArtifactAuthor == in.SpecAuthor:
		writeErr(w, 403, "SKGATE-EVALUATION-SEPARATION", "the specification author may not be the artifact author")
		return
	case principal.Subject == in.ArtifactAuthor || principal.Subject == in.SpecAuthor:
		writeErr(w, 403, "SKGATE-EVALUATION-SEPARATION", "the requester may not be the artifact author or the specification author")
		return
	}
	if !pinned(ev.PinnedSpecs, in.SpecDigest, in.SuiteDigest) {
		writeErr(w, 403, "SKGATE-EVALUATION-SPEC-NOT-PINNED", "this specification (spec digest and suite digest) is not pinned by policy.evaluation.pinned_specs")
		return
	}
	if !slices.Contains(ev.RunnerKeys, in.RunnerKeyID) {
		writeErr(w, 403, "SKGATE-EVALUATION-RUNNER-NOT-ALLOWED", "this evaluation runner key is not listed in policy.evaluation.runner_keys")
		return
	}
	var budget *evalModelBudget
	switch in.Model {
	case "", evalModelScripted:
		in.Model = evalModelScripted
	case evalModelProvider:
		if !ev.ProviderModelEnabled() {
			writeErr(w, 403, "SKGATE-EVALUATION-PROVIDER-MODEL-NOT-ENABLED", "policy.evaluation.provider_model is not enabled (with a hard budget) for "+ev.Environment+": only model \"scripted\" is issued")
			return
		}
		pm := ev.ProviderModel
		budget = &evalModelBudget{MaxRequests: pm.MaxRequests, MaxInputTokens: pm.MaxInputTokens, MaxOutputTokens: pm.MaxOutputTokens}
	default:
		bad("model must be \"scripted\" or \"provider\"")
		return
	}
	if in.WorkspaceWrite && !ev.AllowWorkspaceWrite {
		writeErr(w, 403, "SKGATE-EVALUATION-WORKSPACE-WRITE", "policy.evaluation does not allow a writable workspace")
		return
	}
	admissionDigest := in.ArtifactDigest
	if in.PackageDigest != "" {
		admissionDigest = in.PackageDigest
	}
	revoked, rerr := s.store.IsRevoked(admissionDigest, ev.Environment)
	quarantined, qerr := s.store.IsQuarantined(admissionDigest, ev.Environment)
	if rerr != nil || qerr != nil {
		writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation or quarantine status")
		return
	}
	if revoked || quarantined {
		writeErr(w, 403, "SKGATE-DIGEST-REVOKED", "the artifact is revoked or quarantined")
		return
	}

	ttl := defaultEvalTTL
	if ev.TTLSeconds > 0 {
		ttl = time.Duration(ev.TTLSeconds) * time.Second
	}
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	fp := requestFingerprint(in, ev.Environment)
	mk := func(audience string) (json.RawMessage, string, error) {
		id := "ea-" + randomHex(12)
		p := evalPayload{
			SchemaVersion: EvaluationAuthorizationSchema, AuthorizationID: id, Purpose: "evaluation", Environment: ev.Environment, Audience: audience,
			ArtifactDigest: in.ArtifactDigest, PackageDigest: in.PackageDigest, SpecDigest: in.SpecDigest, SuiteDigest: in.SuiteDigest, RunnerKeyID: in.RunnerKeyID,
			TaskID: in.TaskID, RunID: in.RunID, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(ttl).Format(time.RFC3339),
			Capabilities: evalCapabilites{Network: "none", Secrets: []string{}, WorkspaceWrite: in.WorkspaceWrite, Model: in.Model, ModelBudget: budget, Limits: evalLimits{
				TimeoutSeconds: ev.Limits.TimeoutSeconds, MaxMemoryMB: ev.Limits.MaxMemoryMB, MaxPIDs: ev.Limits.MaxPIDs, MaxOutputBytes: ev.Limits.MaxOutputBytes,
				MaxCPUSeconds: ev.Limits.MaxCPUSeconds, MaxExecutions: ev.Limits.MaxExecutions}, Executables: exePins(ev.Executables)},
			IssuedBy: s.evalSigner.Issuer(), KeyID: s.evalSigner.KeyID(),
		}
		env, err := s.evalSigner.SignPayload(EvaluationAuthorizationPayloadType, p)
		if err != nil {
			return nil, "", err
		}
		raw, err := json.Marshal(env)
		return raw, id, err
	}
	runnerEnv, runnerID, err := mk(audienceRunner)
	if err != nil {
		writeErr(w, 500, "SKGATE-AUTHORIZATION-SIGN-FAILED", err.Error())
		return
	}
	skrunEnv, _, err := mk(audienceSkrun)
	if err != nil {
		writeErr(w, 500, "SKGATE-AUTHORIZATION-SIGN-FAILED", err.Error())
		return
	}
	pair, _ := json.Marshal(storedPair{Runner: runnerEnv, Skrun: skrunEnv})
	stored, existing, err := s.store.SaveAuthorization(store.Authorization{
		ID: runnerID, ArtifactDigest: admissionDigest, Environment: ev.Environment, RunID: in.RunID, TaskID: in.TaskID, Commands: []string{fp}, MaxUses: 1,
		IssuedAt: now, ExpiresAt: now.Add(ttl), IssuedBy: principal.Subject, Envelope: pair,
	})
	if err != nil {
		writeErr(w, 503, "SKGATE-AUTHORIZATION-STORE-FAILED", err.Error())
		return
	}
	if existing && (len(stored.Commands) != 1 || stored.Commands[0] != fp) {
		writeErr(w, 409, "SKGATE-RUN-ALREADY-AUTHORIZED", "this run already has a different evaluation authorization (one issuance per run)")
		return
	}
	var sp storedPair
	_ = json.Unmarshal(stored.Envelope, &sp)
	s.logger.Info("audit event", "action", "issue-evaluation-authorization", "authorization_id", stored.ID, "run_id", stored.RunID, "task_id", stored.TaskID,
		"tree_digest", in.ArtifactDigest, "package_digest", in.PackageDigest, "spec_digest", in.SpecDigest, "runner_key_id", in.RunnerKeyID,
		"artifact_author", in.ArtifactAuthor, "spec_author", in.SpecAuthor, "model", in.Model, "environment", stored.Environment, "actor", principal.Subject, "existing", existing)
	// 200 for a new and for a repeated request alike; `existing` tells them apart
	writeJSON(w, 200, evaluationResponse{AuthorizationID: stored.ID, Existing: existing, RunnerAuthorization: sp.Runner, SkrunAuthorization: sp.Skrun})
}

// requestFingerprint is what makes a repeated request recognisable: every member that shapes the authorization.
// The model is a member only when it is "provider", so the fingerprint of a scripted request is the one issued before provider mode existed.
func requestFingerprint(in evaluationRequest, env string) string {
	members := []any{env, in.RunID, in.TaskID, in.ArtifactDigest, in.PackageDigest, in.SpecDigest, in.SuiteDigest, in.RunnerKeyID, in.ArtifactAuthor, in.SpecAuthor, in.WorkspaceWrite}
	if in.Model == evalModelProvider {
		members = append(members, "model:"+evalModelProvider)
	}
	b, _ := json.Marshal(members)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func exePins(in []policy.EvaluationExecutable) []evalExecutable {
	out := make([]evalExecutable, 0, len(in))
	for _, x := range in {
		out = append(out, evalExecutable{Name: x.Name, SHA256: x.SHA256})
	}
	return out
}
