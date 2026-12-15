package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/digest"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
)

// Evaluation Issuer (assurance mode), docs/EVALUATION_ISSUER.md.
//
// skeval must run an artifact nobody has admitted yet in order to produce evidence for it. This endpoint issues the one object skrun needs for
// that, an execution authorization, under hard limits that the production path does not have: an assurance-* environment (never an admission
// environment), exactly one use, a pinned `sh`-class command, no network, no secrets, bound to the tree (and package) digest. It issues ONLY to the
// evaluation-issuer role. It stores no admission decision, signs no decision and mints no evidence: the evidence for a skill comes from skil, from
// a verifier-signed skeval Verified Evaluation, and the admission decision from POST /api/v1/evaluate.
//
// The authorization is stored with the same ledger as production authorizations, so consume (single use, atomic, replay-safe, also across
// processes), complete and the signed status answer are the very same, already tested, code paths.

const (
	evalAuthIDPrefix     = "evalauth-"
	evalDecisionIDPrefix = "eval-" // the "decision id" skrun asks the status of; resolves to the authorization, never to an admission decision
	defaultEvalTTL       = 600 * time.Second
)

// evaluationRequest is the Issuer contract of skeval's sandbox.Issuer (docs/EVALUATION_AUTHORIZATION.md, section 7). Member names are the Go field
// names skeval serialises.
type evaluationRequest struct {
	RunID          string `json:"RunID"`
	TaskID         string `json:"TaskID,omitempty"`
	ArtifactDigest string `json:"ArtifactDigest"` // tree digest of the unpacked artifact (what skrun binds)
	PackageDigest  string `json:"PackageDigest,omitempty"`
	Command        string `json:"Command"` // basename or the resolved absolute path of a command pinned in policy.evaluation.executables
	WorkspaceWrite bool   `json:"WorkspaceWrite"`
	TimeoutSeconds int    `json:"TimeoutSeconds"`
	MaxOutputBytes int64  `json:"MaxOutputBytes"`
}

func (s *Server) issueEvaluation(w http.ResponseWriter, r *http.Request) {
	ev := s.evaluator.Policy.Evaluation
	if ev == nil {
		writeErr(w, 404, "SKGATE-EVALUATION-NOT-ENABLED", "this skgate is not in assurance mode: policy.evaluation is not configured")
		return
	}
	if s.evaluator.Signer == nil {
		writeErr(w, 503, "SKGATE-NO-DECISION-KEY", "no signing key configured: skgate cannot sign evaluation authorizations")
		return
	}
	var in evaluationRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-EVALUATION-INVALID", err.Error())
		return
	}
	bad := func(msg string) { writeErr(w, 400, "SKGATE-EVALUATION-INVALID", msg) }
	if !idPattern.MatchString(in.RunID) || (in.TaskID != "" && !idPattern.MatchString(in.TaskID)) {
		bad("RunID (and optional TaskID) of 1-128 characters [A-Za-z0-9._:/-] are required")
		return
	}
	if err := digest.ValidateSHA256(in.ArtifactDigest); err != nil {
		bad("ArtifactDigest (the tree digest): " + err.Error())
		return
	}
	if in.PackageDigest != "" {
		if err := digest.ValidateSHA256(in.PackageDigest); err != nil {
			bad("PackageDigest: " + err.Error())
			return
		}
	}
	cmd := filepath.Base(in.Command)
	pin, ok := ev.Executables[cmd]
	if !ok || in.Command == "" || (strings.Contains(in.Command, "/") && in.Command != pin.Path) {
		writeErr(w, 403, "SKGATE-COMMAND-NOT-ADMITTED", fmt.Sprintf("command %q is not pinned in policy.evaluation.executables (an evaluation runs only pinned binaries)", in.Command))
		return
	}
	if in.WorkspaceWrite && !ev.AllowWorkspaceWrite {
		writeErr(w, 403, "SKGATE-EVALUATION-WORKSPACE-WRITE", "policy.evaluation does not allow a writable workspace")
		return
	}
	if in.TimeoutSeconds < 1 || in.TimeoutSeconds > ev.MaxTimeoutSeconds || in.MaxOutputBytes < 1 || in.MaxOutputBytes > ev.MaxOutputBytes {
		bad(fmt.Sprintf("TimeoutSeconds must be 1..%d and MaxOutputBytes 1..%d", ev.MaxTimeoutSeconds, ev.MaxOutputBytes))
		return
	}
	// skrun keys consume, status and revocation by the admission digest: the package digest when there is one, else the bound (tree) digest.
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
	suffix := randomHex(12)
	id, decisionID := evalAuthIDPrefix+suffix, evalDecisionIDPrefix+suffix
	pol := contract.RuntimePolicy{
		SchemaVersion:       contract.RuntimePolicySchema,
		ArtifactDigest:      in.ArtifactDigest,
		AllowedCommands:     []string{cmd},
		AllowedSecrets:      []string{}, // an evaluation never receives a secret
		AllowWorkspaceWrite: in.WorkspaceWrite,
		AllowNetwork:        false, // and never a network
		TimeoutSeconds:      in.TimeoutSeconds,
		MaxOutputBytes:      in.MaxOutputBytes,
	}
	payload := contract.AuthorizationPayload{
		AuthorizationID: id,
		DecisionID:      decisionID,
		Environment:     ev.Environment,
		ArtifactDigest:  in.ArtifactDigest,
		PackageDigest:   in.PackageDigest,
		Executables:     []contract.ExecutablePin{{Command: cmd, Path: pin.Path, SHA256: pin.SHA256}},
		PolicyDigest:    admission.PolicyDigest(s.evaluator.Policy),
		RunID:           in.RunID,
		TaskID:          in.TaskID,
		Commands:        []string{cmd},
		MaxUses:         1,
		IssuedAt:        now.Format(time.RFC3339),
		ExpiresAt:       now.Add(ttl).Format(time.RFC3339),
		RuntimePolicy:   pol,
	}
	env, err := s.evaluator.Signer.SignAuthorization(payload)
	if err != nil {
		writeErr(w, 500, "SKGATE-AUTHORIZATION-SIGN-FAILED", err.Error())
		return
	}
	raw, _ := json.Marshal(env)
	principal := principalFrom(r)
	stored, existing, err := s.store.SaveAuthorization(store.Authorization{
		ID: id, DecisionID: decisionID, ArtifactDigest: admissionDigest, Environment: ev.Environment, RunID: in.RunID, TaskID: in.TaskID,
		Commands: []string{cmd}, MaxUses: 1, IssuedAt: now, ExpiresAt: now.Add(ttl), IssuedBy: principal.Subject, Envelope: raw,
	})
	if err != nil {
		writeErr(w, 503, "SKGATE-AUTHORIZATION-STORE-FAILED", err.Error())
		return
	}
	if existing && !sameEvaluationRequest(stored, in, ev, pin) {
		writeErr(w, 409, "SKGATE-RUN-ALREADY-AUTHORIZED", "this run already has a different evaluation authorization (one authorization per run)")
		return
	}
	s.logger.Info("audit event", "action", "issue-evaluation-authorization", "authorization_id", stored.ID, "run_id", stored.RunID, "task_id", stored.TaskID,
		"tree_digest", in.ArtifactDigest, "package_digest", in.PackageDigest, "environment", stored.Environment, "actor", principal.Subject, "existing", existing)
	// 200 for a new and for a repeated request alike (skeval's issuer client accepts exactly 200); `existing` tells them apart.
	writeJSON(w, 200, authorizationResponse{AuthorizationID: stored.ID, Existing: existing, Envelope: stored.Envelope})
}

// sameEvaluationRequest reports whether an already stored authorization for this (environment, run) was issued for exactly this request. A repeated
// identical request returns the stored authorization (so a lost response can be retried); anything else for the run is refused.
func sameEvaluationRequest(stored store.Authorization, in evaluationRequest, ev *policy.EvaluationPolicy, pin policy.ExecutablePin) bool {
	if !strings.HasPrefix(stored.ID, evalAuthIDPrefix) || stored.TaskID != in.TaskID {
		return false
	}
	var e struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(stored.Envelope, &e) != nil {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return false
	}
	var p contract.AuthorizationPayload
	if json.Unmarshal(b, &p) != nil {
		return false
	}
	rp := p.RuntimePolicy
	return p.ArtifactDigest == in.ArtifactDigest && p.PackageDigest == in.PackageDigest && p.Environment == ev.Environment &&
		len(p.Commands) == 1 && p.Commands[0] == filepath.Base(in.Command) && len(p.Executables) == 1 && p.Executables[0].Path == pin.Path && p.Executables[0].SHA256 == pin.SHA256 &&
		rp.AllowWorkspaceWrite == in.WorkspaceWrite && rp.TimeoutSeconds == in.TimeoutSeconds && rp.MaxOutputBytes == in.MaxOutputBytes
}

// evaluationStatus answers the status query for the "decision id" of an evaluation authorization. There is no admission decision behind it: the
// authorization itself is looked up, and it is `valid` while it exists, is unexpired (a run that started in time is not aborted by expiry) and its
// artifact is neither revoked nor quarantined.
func (s *Server) evaluationStatus(w http.ResponseWriter, id, nonce string) {
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	st := contract.StatusPayload{DecisionID: id, Nonce: nonce, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(contract.StatusFreshness).Format(time.RFC3339), Status: "unknown"}
	code := 404
	a, err := s.store.GetAuthorization(evalAuthIDPrefix + strings.TrimPrefix(id, evalDecisionIDPrefix))
	switch {
	case err == nil && a.DecisionID == id:
		st.ArtifactDigest, st.Environment = a.ArtifactDigest, a.Environment
		code = 200
		revoked, rerr := s.store.IsRevoked(a.ArtifactDigest, a.Environment)
		quarantined, qerr := s.store.IsQuarantined(a.ArtifactDigest, a.Environment)
		switch {
		case rerr != nil || qerr != nil:
			writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation or quarantine status")
			return
		case revoked:
			st.Status = "revoked"
		case quarantined:
			st.Status = "quarantined"
		case !now.Before(a.ExpiresAt):
			st.Status = "expired"
		default:
			st.Status, st.Valid = "valid", true
		}
	case err != nil && err != store.ErrAuthorizationNotFound:
		writeErr(w, 503, "SKGATE-DECISIONS-UNAVAILABLE", err.Error())
		return
	}
	env, err := s.evaluator.Signer.SignStatus(st)
	if err != nil {
		writeErr(w, 500, "SKGATE-STATUS-SIGN-FAILED", err.Error())
		return
	}
	writeJSON(w, code, map[string]any{"decision_id": id, "status": st.Status, "valid": st.Valid, "checked_at": st.IssuedAt, "signed_status": env})
}
