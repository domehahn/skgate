package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
)

// DefaultAuthorizationTTL is the validity of an execution authorization when the request names none: long enough to start the run, short
// enough that a revocation cannot be outrun for long (the runtime also consumes before it starts).
const DefaultAuthorizationTTL = 5 * time.Minute

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

type authorizationRequest struct {
	DecisionID string   `json:"decision_id"`
	RunID      string   `json:"run_id"`
	TaskID     string   `json:"task_id,omitempty"`
	Commands   []string `json:"commands"`
	// TTLSeconds is the validity (default 300s, at most one hour and never beyond the admission decision).
	TTLSeconds int `json:"ttl_seconds,omitempty"`
	// MaxUses is the number of distinct run attempts that may consume it (default 1, at most contract.MaxAuthorizationUses).
	MaxUses int `json:"max_uses,omitempty"`
	// ArtifactKind is what the caller is about to execute: "skill" (the default when absent) or "hook". It must equal the kind of the admitted
	// artifact (skillspec docs/artifact-kinds.md): a hook decision yields no skill authorization and a skill decision no hook authorization.
	ArtifactKind string `json:"artifact_kind,omitempty"`
}

// MaxHookAuthorizationTTL is the longest validity of the execution authorization of a hook: it authorizes one start, soon.
const MaxHookAuthorizationTTL = 5 * time.Minute

type authorizationResponse struct {
	AuthorizationID string          `json:"authorization_id"`
	Existing        bool            `json:"existing,omitempty"`
	Envelope        json.RawMessage `json:"signed_authorization"`
}

func (s *Server) newID() string { return fmt.Sprintf("auth-%s", randomHex(12)) }

// issueAuthorization turns a valid ALLOW admission decision into the authorization for ONE run. The admission decision alone never authorizes an
// execution; this is the only way to get one.
func (s *Server) issueAuthorization(w http.ResponseWriter, r *http.Request) {
	if s.evaluator.Signer == nil {
		writeErr(w, 503, "SKGATE-NO-DECISION-KEY", "no decision key configured: skgate cannot sign execution authorizations")
		return
	}
	var in authorizationRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-AUTHORIZATION-INVALID", err.Error())
		return
	}
	if !idPattern.MatchString(in.RunID) || (in.TaskID != "" && !idPattern.MatchString(in.TaskID)) || in.DecisionID == "" {
		writeErr(w, 400, "SKGATE-AUTHORIZATION-INVALID", "decision_id and a run_id (and optional task_id) of 1-128 characters [A-Za-z0-9._:/-] are required")
		return
	}
	if len(in.Commands) == 0 || len(in.Commands) > 32 {
		writeErr(w, 400, "SKGATE-AUTHORIZATION-INVALID", "commands must list between 1 and 32 command basenames")
		return
	}
	use := admission.NormalizeKind(in.ArtifactKind)
	if !policy.ValidArtifactKind(use) {
		writeErr(w, 400, "SKGATE-AUTHORIZATION-INVALID", fmt.Sprintf("artifact_kind must be %q (the default) or %q", policy.KindSkill, policy.KindHook))
		return
	}
	cmds := slices.Clone(in.Commands)
	slices.Sort(cmds)
	cmds = slices.Compact(cmds)
	// The execution of a hook is authorized once and for a short time; a hook request never gets the defaults of a larger grant.
	if use == policy.KindHook && (in.MaxUses > 1 || time.Duration(in.TTLSeconds)*time.Second > MaxHookAuthorizationTTL) {
		writeErr(w, 400, "SKGATE-HOOK-AUTHORIZATION-INVALID", fmt.Sprintf("a hook execution authorization is single-use (max_uses 1) and valid for at most %d seconds", int(MaxHookAuthorizationTTL.Seconds())))
		return
	}
	if in.MaxUses == 0 {
		in.MaxUses = 1
	}
	if in.MaxUses < 1 || in.MaxUses > contract.MaxAuthorizationUses {
		writeErr(w, 400, "SKGATE-AUTHORIZATION-INVALID", fmt.Sprintf("max_uses must be between 1 and %d", contract.MaxAuthorizationUses))
		return
	}
	ttl := time.Duration(in.TTLSeconds) * time.Second
	if in.TTLSeconds == 0 {
		ttl = DefaultAuthorizationTTL
	}
	if ttl <= 0 || ttl > contract.MaxAuthorizationLifetime {
		writeErr(w, 400, "SKGATE-AUTHORIZATION-INVALID", fmt.Sprintf("ttl_seconds must be between 1 and %d", int(contract.MaxAuthorizationLifetime.Seconds())))
		return
	}

	d, found, err := s.store.GetDecision(in.DecisionID)
	if err != nil {
		writeErr(w, 503, "SKGATE-DECISIONS-UNAVAILABLE", err.Error())
		return
	}
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	switch {
	case !found || !store.TenantApplies(d.Tenant, principalFrom(r).Tenant):
		// a decision of another tenant is not disclosed to a tenant-bound caller
		writeErr(w, 404, "SKGATE-DECISION-UNKNOWN", "no such admission decision")
		return
	case d.Decision != admission.Allow || d.SignedDecision == nil || d.RuntimePolicy == nil:
		writeErr(w, 403, "SKGATE-DECISION-NOT-ALLOW", "only a signed ALLOW admission decision can be turned into an execution authorization")
		return
	case !now.Before(d.ExpiresAt):
		writeErr(w, 403, "SKGATE-DECISION-EXPIRED", "the admission decision has expired")
		return
	case d.PolicyDigest != admission.PolicyDigest(s.evaluator.Policy):
		writeErr(w, 409, "SKGATE-POLICY-CHANGED", "the policy changed since the admission decision: re-evaluate the artifact")
		return
	case d.Kind() != use:
		// Kind confusion, both directions: the decision admits a package of one kind, the caller wants to execute it as the other.
		writeErr(w, 403, "SKGATE-ARTIFACT-KIND-MISMATCH", fmt.Sprintf("the admission decision is about a %s package: it yields no execution authorization for a %s (request artifact_kind)", d.Kind(), use))
		return
	case !policy.ValidArtifactKind(d.Kind()) || !s.evaluator.Policy.AdmitsKind(d.Kind()):
		writeErr(w, 403, "SKGATE-ARTIFACT-KIND-NOT-ADMITTED", fmt.Sprintf("the policy does not admit artifacts of kind %q", d.Kind()))
		return
	}
	revoked, rerr := s.store.IsRevokedFor(d.Subject.Digest, d.Environment, d.Tenant)
	quarantined, qerr := s.store.IsQuarantinedFor(d.Subject.Digest, d.Environment, d.Tenant)
	if rerr != nil || qerr != nil {
		writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation or quarantine status")
		return
	}
	if revoked || quarantined {
		writeErr(w, 403, "SKGATE-DIGEST-REVOKED", "the artifact is revoked or quarantined")
		return
	}
	if er, eerr := s.evidenceRevoked(d); eerr != nil {
		writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation status of the evidence or its key")
		return
	} else if er {
		writeErr(w, 403, "SKGATE-EVIDENCE-REVOKED", "the evidence this decision rests on, or the key that signed it, has been revoked")
		return
	}
	for _, c := range cmds {
		if !slices.Contains(d.RuntimePolicy.AllowedCommands, c) || !slices.Contains(s.evaluator.Policy.Runtime.AllowedCommands, c) {
			writeErr(w, 403, "SKGATE-COMMAND-NOT-ADMITTED", fmt.Sprintf("command %q is not within the runtime policy the artifact was admitted under", c))
			return
		}
	}
	var pins []contract.ExecutablePin
	for _, c := range cmds {
		if pin, ok := s.evaluator.Policy.Runtime.Executables[c]; ok {
			pins = append(pins, contract.ExecutablePin{Command: c, Path: pin.Path, SHA256: pin.SHA256})
		} else if s.evaluator.Policy.Runtime.RequireExecutablePins || use == policy.KindHook {
			writeErr(w, 403, "SKGATE-EXECUTABLE-NOT-PINNED", fmt.Sprintf("command %q has no executable pin in the policy (runtime.executables)", c))
			return
		}
		// A hook runs only a binary that is pinned by content, whatever require_executable_pins says.
		if pin := s.evaluator.Policy.Runtime.Executables[c]; use == policy.KindHook && pin.SHA256 == "" {
			writeErr(w, 403, "SKGATE-EXECUTABLE-NOT-PINNED", fmt.Sprintf("command %q is pinned by path only: a hook needs an executable pin with a sha256 (runtime.executables)", c))
			return
		}
	}
	// skrun binds the digest of the directory it runs: the signed tree digest when the evidence carried one, else the admitted digest.
	boundDigest, packageDigest := d.Subject.Digest, ""
	if d.TreeDigest != "" {
		boundDigest, packageDigest = d.TreeDigest, d.Subject.Digest
	}
	exp := now.Add(ttl)
	if d.ExpiresAt.Before(exp) {
		exp = d.ExpiresAt
	}
	pol := s.evaluator.Policy.Runtime
	id := s.newID()
	principal := principalFrom(r)
	env, err := s.evaluator.Signer.SignAuthorization(contract.AuthorizationPayload{
		AuthorizationID: id,
		DecisionID:      d.DecisionID,
		Environment:     d.Environment,
		Tenant:          d.Tenant,
		ArtifactDigest:  boundDigest,
		PackageDigest:   packageDigest,
		ArtifactKind:    d.ArtifactKind,
		Executables:     pins,
		PolicyDigest:    d.PolicyDigest,
		RunID:           in.RunID,
		TaskID:          in.TaskID,
		Commands:        cmds,
		MaxUses:         in.MaxUses,
		IssuedAt:        now.Format(time.RFC3339),
		ExpiresAt:       exp.Format(time.RFC3339),
		RuntimePolicy: contract.RuntimePolicy{
			SchemaVersion:       contract.RuntimePolicySchema,
			ArtifactDigest:      boundDigest,
			AllowedCommands:     cmds,
			AllowedSecrets:      append([]string{}, pol.AllowedSecrets...),
			AllowWorkspaceWrite: pol.AllowWorkspaceWrite,
			AllowNetwork:        pol.AllowNetwork,
			TimeoutSeconds:      pol.TimeoutSeconds,
			MaxOutputBytes:      pol.MaxOutputBytes,
		},
	})
	if err != nil {
		writeErr(w, 500, "SKGATE-AUTHORIZATION-SIGN-FAILED", err.Error())
		return
	}
	raw, _ := json.Marshal(env)
	stored, existing, err := s.store.SaveAuthorization(store.Authorization{
		ID: id, DecisionID: d.DecisionID, ArtifactDigest: d.Subject.Digest, Environment: d.Environment, Tenant: d.Tenant, RunID: in.RunID, TaskID: in.TaskID,
		Commands: cmds, MaxUses: in.MaxUses, IssuedAt: now, ExpiresAt: exp, IssuedBy: principal.Subject, Envelope: raw,
	})
	if err != nil {
		writeErr(w, 503, "SKGATE-AUTHORIZATION-STORE-FAILED", err.Error())
		return
	}
	if existing {
		// The same request repeated returns the stored authorization; anything else for this run is refused (one authorization per run).
		if stored.DecisionID != d.DecisionID || !slices.Equal(stored.Commands, cmds) || stored.MaxUses != in.MaxUses || stored.TaskID != in.TaskID {
			writeErr(w, 409, "SKGATE-RUN-ALREADY-AUTHORIZED", "this run already has a different execution authorization")
			return
		}
	}
	s.logger.Info("audit event", "action", "issue-execution-authorization", "authorization_id", stored.ID, "decision_id", stored.DecisionID, "run_id", stored.RunID, "digest", stored.ArtifactDigest, "environment", stored.Environment, "actor", principal.Subject, "existing", existing)
	writeJSON(w, map[bool]int{true: 200, false: 201}[existing], authorizationResponse{AuthorizationID: stored.ID, Existing: existing, Envelope: stored.Envelope})
}

type consumeRequest struct {
	RunID          string `json:"run_id"`
	AttemptID      string `json:"attempt_id"`
	ArtifactDigest string `json:"artifact_digest"`
	Environment    string `json:"environment"`
}

// consumeAuthorization atomically uses one run attempt of the authorization. The runtime must call it BEFORE it starts anything and must not
// run when it fails. The same attempt_id returns the same result (a retry after a lost response); another attempt after the uses are spent, or
// another run_id, is refused.
func (s *Server) consumeAuthorization(w http.ResponseWriter, r *http.Request) {
	if s.evaluator.Signer == nil {
		writeErr(w, 503, "SKGATE-NO-DECISION-KEY", "no decision key configured")
		return
	}
	var in consumeRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-CONSUME-INVALID", err.Error())
		return
	}
	if !idPattern.MatchString(in.RunID) || len(in.AttemptID) < 16 || len(in.AttemptID) > 128 || in.ArtifactDigest == "" || in.Environment == "" {
		writeErr(w, 400, "SKGATE-CONSUME-INVALID", "run_id, attempt_id (16-128 characters, unguessable), artifact_digest and environment are required")
		return
	}
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	// Only execution authorizations (issued from an admission decision) are consumable. The ledger also holds Evaluation Authorization records (no
	// decision behind them); skgate never consumes or signs a consumption for those: single use is spent by the runner and skrun in their own ledgers.
	if a, gerr := s.store.GetAuthorization(r.PathValue("id")); gerr == nil && a.DecisionID == "" {
		writeErr(w, 404, "SKGATE-AUTHORIZATION-UNKNOWN", "no such execution authorization")
		return
	}
	// The identifiers of the evidence key and the evidence of the decision are handed to the store, which checks their revocation INSIDE the critical
	// section of the consumption (see store.ConsumeInput.ExtraRevocationIDs): there is no window between this check and the use being spent.
	var extra []string
	if a, gerr := s.store.GetAuthorization(r.PathValue("id")); gerr == nil {
		if !store.TenantApplies(a.Tenant, principalFrom(r).Tenant) {
			writeErr(w, 404, "SKGATE-AUTHORIZATION-UNKNOWN", "no such execution authorization")
			return
		}
		d, found, derr := s.store.GetDecision(a.DecisionID)
		if derr != nil {
			writeErr(w, 503, "SKGATE-DECISIONS-UNAVAILABLE", "cannot read the decision behind the authorization")
			return
		}
		switch {
		case !found:
			// an execution authorization is only as good as the admission decision behind it: without that decision nothing is consumed
			writeErr(w, 409, "SKGATE-DECISION-UNKNOWN", "the admission decision behind this authorization is unknown: nothing is consumed")
			return
		case d.Decision != admission.Allow || !now.Before(d.ExpiresAt):
			writeErr(w, 403, "SKGATE-DECISION-NOT-VALID", "the admission decision behind this authorization is not a valid ALLOW any more")
			return
		case d.PolicyDigest != admission.PolicyDigest(s.evaluator.Policy):
			writeErr(w, 409, "SKGATE-POLICY-CHANGED", "the policy changed since the admission decision: re-evaluate the artifact before running it")
			return
		}
		extra = evidenceRevocationIDs(d)
	}
	res, err := s.store.ConsumeAuthorization(store.ConsumeInput{ExtraRevocationIDs: extra,
		AuthorizationID: r.PathValue("id"), RunID: in.RunID, AttemptID: in.AttemptID, ArtifactDigest: in.ArtifactDigest, Environment: in.Environment,
		ConsumedBy: principalFrom(r).Subject, Now: now,
	})
	if err != nil {
		status, code := 503, "SKGATE-CONSUME-UNAVAILABLE"
		switch {
		case errors.Is(err, store.ErrAuthorizationNotFound):
			status, code = 404, "SKGATE-AUTHORIZATION-UNKNOWN"
		case errors.Is(err, store.ErrAuthorizationExpired):
			status, code = 410, "SKGATE-AUTHORIZATION-EXPIRED"
		case errors.Is(err, store.ErrAuthorizationBeforeEpoch):
			status, code = 410, "SKGATE-AUTHORIZATION-STALE-EPOCH"
		case errors.Is(err, store.ErrIntegrity):
			status, code = 503, "SKGATE-STORE-INTEGRITY"
		case errors.Is(err, store.ErrAuthorizationExhausted):
			status, code = 409, "SKGATE-AUTHORIZATION-CONSUMED"
		case errors.Is(err, store.ErrAuthorizationRunMismatch):
			status, code = 409, "SKGATE-AUTHORIZATION-OTHER-RUN"
		case errors.Is(err, store.ErrAuthorizationBinding):
			status, code = 409, "SKGATE-AUTHORIZATION-BINDING"
		case errors.Is(err, store.ErrAuthorizationRevoked):
			status, code = 403, "SKGATE-DIGEST-REVOKED"
		}
		s.logger.Warn("audit event", "action", "consume-execution-authorization", "outcome", code, "authorization_id", r.PathValue("id"), "run_id", in.RunID, "actor", principalFrom(r).Subject)
		writeErr(w, status, code, err.Error())
		return
	}
	env, err := s.evaluator.Signer.SignConsumption(contract.ConsumptionPayload{
		AuthorizationID: res.Authorization.ID, DecisionID: res.Authorization.DecisionID, RunID: res.Consumption.RunID, AttemptID: res.Consumption.AttemptID,
		ArtifactDigest: res.Authorization.ArtifactDigest, Environment: res.Authorization.Environment, UseNumber: res.Consumption.UseNumber,
		MaxUses: res.Authorization.MaxUses, Replay: res.Replay, ConsumedAt: res.Consumption.ConsumedAt.Format(time.RFC3339), IssuedAt: now.Format(time.RFC3339),
	})
	if err != nil {
		writeErr(w, 500, "SKGATE-CONSUME-SIGN-FAILED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "consume-execution-authorization", "outcome", "consumed", "authorization_id", res.Authorization.ID, "run_id", in.RunID, "use", res.Consumption.UseNumber, "replay", res.Replay, "actor", principalFrom(r).Subject)
	writeJSON(w, 200, map[string]any{"authorization_id": res.Authorization.ID, "use_number": res.Consumption.UseNumber, "replay": res.Replay, "signed_consumption": env})
}

type completeRequest struct {
	AttemptID     string `json:"attempt_id"`
	Result        string `json:"result"`
	ReceiptDigest string `json:"receipt_digest"`
}

// completeAuthorization records the post-run receipt digest of a consumed attempt. It is an audit record, not a gate: the use was spent at consume.
func (s *Server) completeAuthorization(w http.ResponseWriter, r *http.Request) {
	var in completeRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-COMPLETE-INVALID", err.Error())
		return
	}
	if in.AttemptID == "" || in.Result == "" || len(in.Result) > 64 || len(in.ReceiptDigest) > 128 {
		writeErr(w, 400, "SKGATE-COMPLETE-INVALID", "attempt_id and result (and an optional receipt_digest) are required")
		return
	}
	if a, gerr := s.store.GetAuthorization(r.PathValue("id")); gerr == nil && a.DecisionID == "" {
		writeErr(w, 404, "SKGATE-COMPLETE-REFUSED", "no such execution authorization")
		return
	}
	if err := s.store.CompleteAuthorization(r.PathValue("id"), in.AttemptID, in.Result, in.ReceiptDigest, s.evaluator.Now()); err != nil {
		status := 409
		if errors.Is(err, store.ErrAuthorizationNotFound) {
			status = 404
		}
		writeErr(w, status, "SKGATE-COMPLETE-REFUSED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "complete-execution-authorization", "authorization_id", r.PathValue("id"), "result", in.Result, "receipt_digest", in.ReceiptDigest, "actor", principalFrom(r).Subject)
	writeJSON(w, 200, map[string]string{"status": "recorded"})
}
