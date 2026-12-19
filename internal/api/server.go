package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/store"
	"github.com/domehahn/skgate/pkg/revfeed"
)

type Server struct {
	evaluator     admission.Evaluator
	store         store.Store
	authenticator *auth.Authenticator
	production    bool
	// evalSigner signs Evaluation Authorizations with the evaluation-authorizer key (never the decision key); nil: the issuer answers 503.
	evalSigner *contract.Signer
	logger     *slog.Logger
	total      atomic.Uint64
	denied     atomic.Uint64
}

func New(e admission.Evaluator, st store.Store, token string, production bool, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	authenticator := auth.NewAuthenticator(token, nil)
	return &Server{
		evaluator:     e.WithRevocations(st).WithQuarantines(st).WithProduction(production),
		store:         st,
		authenticator: authenticator,
		production:    production,
		logger:        logger,
	}
}

// WithEvaluationSigner sets the evaluation-authorizer key. It must not be the decision key.
func (s *Server) WithEvaluationSigner(sg *contract.Signer) *Server {
	s.evalSigner = sg
	return s
}

func (s *Server) WithAuthenticator(a *auth.Authenticator) *Server {
	s.authenticator = a
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.store != nil {
			if err := s.store.Ping(); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(fmt.Sprintf("not ready: store error: %v\n", err)))
				return
			}
		}
		if err := s.evaluator.Policy.Validate(); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(fmt.Sprintf("not ready: policy invalid: %v\n", err)))
			return
		}
		if s.production && s.authenticator != nil {
			if err := s.authenticator.ValidateReadiness(); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(fmt.Sprintf("not ready: auth error: %v\n", err)))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("GET /metrics", s.metrics)

	mux.Handle("POST /api/v1/evaluate", s.requireRole(auth.RoleEvaluator, http.HandlerFunc(s.evaluate)))

	mux.Handle("POST /api/v1/promotions", s.requireRole(auth.RolePromoter, http.HandlerFunc(s.promote)))
	mux.Handle("GET /api/v1/promotions", s.requireRole(auth.RoleViewer, http.HandlerFunc(s.getPromotions)))

	mux.Handle("POST /api/v1/revocations", s.requireRole(auth.RoleAdmin, http.HandlerFunc(s.revoke)))
	mux.Handle("GET /api/v1/revocations", s.requireRole(auth.RoleViewer, http.HandlerFunc(s.getRevocations)))
	// the signed, hash-chained revocation feed for skvault, skwatch, skrun, skpm and ADP (pkg/revfeed verifies it)
	mux.Handle("GET /api/v1/revocations/feed", s.requireRole(auth.RoleViewer, http.HandlerFunc(s.revocationFeed)))
	// signed offline-decision bundles (pkg/offline), only when policy.offline is set
	mux.Handle("POST /api/v1/offline-bundles", s.requireRole(auth.RoleAuthorizer, http.HandlerFunc(s.issueOfflineBundle)))

	mux.Handle("POST /api/v1/quarantines", s.requireRole(auth.RoleSecurityReviewer, http.HandlerFunc(s.quarantine)))
	mux.Handle("GET /api/v1/quarantines", s.requireRole(auth.RoleViewer, http.HandlerFunc(s.getQuarantines)))
	mux.Handle("DELETE /api/v1/quarantines", s.requireRole(auth.RoleSecurityReviewer, http.HandlerFunc(s.unquarantine)))

	mux.Handle("GET /api/v1/decisions", s.requireRole(auth.RoleAuditor, http.HandlerFunc(s.getDecisions)))
	// Revocation re-check for a consumer (skrun) that holds a signed decision: is it still valid right now?
	// The signed status is read by the runtime (runner) and by the continuous-trust monitor (skwatch, role security-reviewer), which re-checks every
	// admitted decision of a deployed skill; neither role can do the other's job (security-reviewer cannot consume, runner cannot quarantine).
	mux.Handle("GET /api/v1/decisions/{id}/status", s.requireAnyRole([]auth.Role{auth.RoleRunner, auth.RoleSecurityReviewer}, http.HandlerFunc(s.decisionStatus)))

	// Execution authorizations: the admission decision above is reusable and authorizes NO execution; a run needs one of these, consumed once.
	mux.Handle("POST /api/v1/execution-authorizations", s.requireRole(auth.RoleAuthorizer, http.HandlerFunc(s.issueAuthorization)))
	mux.Handle("POST /api/v1/execution-authorizations/{id}/consume", s.requireRole(auth.RoleRunner, http.HandlerFunc(s.consumeAuthorization)))
	mux.Handle("POST /api/v1/execution-authorizations/{id}/complete", s.requireRole(auth.RoleRunner, http.HandlerFunc(s.completeAuthorization)))

	// Evaluation Issuer (assurance mode): single-use execution authorizations for an evaluation run, issued only to the evaluation-issuer role.
	// Consume, complete and status are the routes above (runner role); they serve both kinds of authorization.
	mux.Handle("POST /api/v1/evaluation-authorizations", s.requireRole(auth.RoleEvaluationIssuer, http.HandlerFunc(s.issueEvaluation)))

	return securityHeaders(mux)
}

type principalKey struct{}

// principalFrom is the authenticated caller of the request; requireRole guarantees it is set on every handler it wraps.
func principalFrom(r *http.Request) auth.Principal {
	p, _ := r.Context().Value(principalKey{}).(auth.Principal)
	return p
}

// requireRole authenticates every request in every mode: a request without credentials is a 401, there is no anonymous or development role.
func (s *Server) requireRole(requiredRole auth.Role, next http.Handler) http.Handler {
	return s.requireAnyRole([]auth.Role{requiredRole}, next)
}

// requireAnyRole admits a principal whose role has the permission of at least one of the roles.
func (s *Server) requireAnyRole(roles []auth.Role, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="skgate"`)
			writeErr(w, 401, "SKGATE-UNAUTHORIZED", "missing authorization header")
			return
		}
		if s.authenticator == nil {
			writeErr(w, 503, "SKGATE-AUTH-NOT-CONFIGURED", "no authenticator configured")
			return
		}
		principal, err := s.authenticator.AuthenticatePrincipal(authHeader)
		if err != nil {
			writeErr(w, 401, "SKGATE-UNAUTHORIZED", err.Error())
			return
		}
		permitted := false
		for _, role := range roles {
			permitted = permitted || auth.HasPermission(principal.Role, role)
		}
		if !permitted {
			writeErr(w, 403, "SKGATE-FORBIDDEN", fmt.Sprintf("role %s insufficient for required role %s", principal.Role, roles[0]))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
	})
}

// decodeStrict reads one JSON object, refusing unknown members (so a body that names revoked_by, promoted_by, ... is a 400, not a forgery)
// and trailing data.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("unexpected data after the JSON object")
	}
	return nil
}

func (s *Server) evaluate(w http.ResponseWriter, r *http.Request) {
	var req admission.EvaluationRequest
	if err := decodeStrict(w, r, &req); err != nil {
		writeErr(w, 400, "SKGATE-REQUEST-INVALID", err.Error())
		return
	}

	principal := principalFrom(r)
	if principal.Tenant != "" && req.Tenant != principal.Tenant {
		writeErr(w, 403, "SKGATE-TENANT-MISMATCH", "a tenant-bound caller evaluates for its own tenant only: set tenant to the tenant of the token")
		return
	}
	decision := s.evaluator.EvaluateAs(req, principal.Subject)
	s.total.Add(1)
	if decision.Decision != admission.Allow {
		s.denied.Add(1)
	}

	if s.store != nil {
		if err := s.store.SaveDecision(decision); err != nil {
			writeErr(w, 500, "SKGATE-AUDIT-WRITE-FAILED", err.Error())
			return
		}
	}

	s.logger.Info("admission decision", "decision_id", decision.DecisionID, "decision", decision.Decision, "digest", decision.Subject.Digest, "environment", decision.Environment, "requested_by", principal.Subject)
	writeJSON(w, 200, decision)
}

// StatusPolicySuperseded is the signed status of an ALLOW decision that was made under another policy revision than the one this gate enforces now.
const StatusPolicySuperseded = "policy-superseded"

// decisionStatus answers whether a previously issued decision may still be acted on: unknown decisions, non-ALLOW decisions, expired decisions,
// decisions made under a superseded policy revision and decisions whose artifact has been revoked or quarantined since are not valid. A store error is a 503, never "valid".
// The answer is signed with the decision key (payload type application/vnd.skgate.status.v1+json) and bound to the decision id, to the nonce the
// caller supplied (?nonce=, at least 16 characters, so an old answer cannot be replayed for a new question) and to its issue time; a verifier
// also enforces contract.StatusFreshness. The unsigned fields next to signed_status are for humans only.
func (s *Server) decisionStatus(w http.ResponseWriter, r *http.Request) {
	id, nonce := r.PathValue("id"), r.URL.Query().Get("nonce")
	if len(nonce) < 16 || len(nonce) > 128 {
		writeErr(w, 400, "SKGATE-STATUS-NONCE", "nonce (16-128 characters) is required: the status answer is bound to it")
		return
	}
	if s.evaluator.Signer == nil {
		writeErr(w, 503, "SKGATE-NO-DECISION-KEY", "no decision key configured: skgate cannot sign status answers")
		return
	}
	d, found, err := s.store.GetDecision(id)
	if err != nil {
		writeErr(w, 503, "SKGATE-DECISIONS-UNAVAILABLE", err.Error())
		return
	}
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	st := contract.StatusPayload{DecisionID: id, Nonce: nonce, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(contract.StatusFreshness).Format(time.RFC3339), Status: "unknown"}
	code := 404
	if found && !store.TenantApplies(d.Tenant, principalFrom(r).Tenant) {
		found = false // a decision of another tenant is not disclosed: it is unknown to this caller
	}
	if found {
		st.ArtifactDigest, st.Environment = d.Subject.Digest, d.Environment
		code = 200
		switch {
		case d.Decision != admission.Allow:
			st.Status = "not-allow"
		case !now.Before(d.ExpiresAt):
			st.Status = "expired"
		case d.PolicyDigest != admission.PolicyDigest(s.evaluator.Policy):
			// Continuous trust: a decision made under another policy revision is not acted on any more. The artifact must be re-evaluated under
			// the policy in force (issuance and consume refuse it too); skrun aborts a running job at its next recheck, skwatch reports it.
			st.Status = StatusPolicySuperseded
		default:
			revoked, rerr := s.store.IsRevokedFor(d.Subject.Digest, d.Environment, d.Tenant)
			quarantined, qerr := s.store.IsQuarantinedFor(d.Subject.Digest, d.Environment, d.Tenant)
			switch {
			case rerr != nil || qerr != nil:
				writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation or quarantine status")
				return
			case revoked:
				st.Status = "revoked"
			case s.evidenceRevokedFlag(d, &err):
				if err != nil {
					writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation status of the evidence or its key")
					return
				}
				st.Status = "revoked"
			case quarantined:
				st.Status = "quarantined"
			default:
				st.Status, st.Valid = "valid", true
			}
		}
	}
	env, err := s.evaluator.Signer.SignStatus(st)
	if err != nil {
		writeErr(w, 500, "SKGATE-STATUS-SIGN-FAILED", err.Error())
		return
	}
	writeJSON(w, code, map[string]any{"decision_id": id, "status": st.Status, "valid": st.Valid, "checked_at": st.IssuedAt, "signed_status": env})
}

type promotionRequest struct {
	DecisionID  string `json:"decision_id"`
	Digest      string `json:"digest"`
	Environment string `json:"environment"`
	Tenant      string `json:"tenant,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func (s *Server) promote(w http.ResponseWriter, r *http.Request) {
	var in promotionRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-PROMOTION-INVALID", err.Error())
		return
	}
	if in.DecisionID == "" || in.Digest == "" || in.Environment == "" {
		writeErr(w, 400, "SKGATE-PROMOTION-INVALID", "decision_id, digest, and environment are required")
		return
	}
	tenant, ok := scopeTenant(principalFrom(r), in.Tenant)
	if !ok {
		writeErr(w, 403, "SKGATE-TENANT-MISMATCH", "a tenant-bound caller promotes for its own tenant only")
		return
	}
	p := store.Promotion{DecisionID: in.DecisionID, Digest: in.Digest, Environment: in.Environment, Tenant: tenant, Reason: in.Reason, PromotedBy: principalFrom(r).Subject}
	if err := s.store.Promote(p); err != nil {
		writeErr(w, 500, "SKGATE-PROMOTION-FAILED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "promote", "digest", p.Digest, "environment", p.Environment, "tenant", p.Tenant, "decision_id", p.DecisionID, "actor", p.PromotedBy)
	writeJSON(w, 201, p)
}

func (s *Server) getPromotions(w http.ResponseWriter, r *http.Request) {
	env := r.URL.Query().Get("environment")
	list, err := s.store.GetPromotions(env)
	if err != nil {
		writeErr(w, 500, "SKGATE-PROMOTIONS-FAILED", err.Error())
		return
	}
	writeJSON(w, 200, visible(principalFrom(r), list, func(p store.Promotion) string { return p.Tenant }))
}

type revocationRequest struct {
	Digest      string     `json:"digest"`
	Environment string     `json:"environment,omitempty"`
	Tenant      string     `json:"tenant,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	IncidentID  string     `json:"incident_id,omitempty"`
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	var in revocationRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-REVOCATION-INVALID", err.Error())
		return
	}
	if in.Digest == "" {
		writeErr(w, 400, "SKGATE-REVOCATION-INVALID", "digest is required")
		return
	}
	tenant, ok := scopeTenant(principalFrom(r), in.Tenant)
	if !ok {
		writeErr(w, 403, "SKGATE-TENANT-MISMATCH", "a tenant-bound caller revokes for its own tenant only")
		return
	}
	rev := store.Revocation{Digest: in.Digest, Environment: in.Environment, Tenant: tenant, ExpiresAt: in.ExpiresAt, Reason: in.Reason, IncidentID: in.IncidentID, RevokedBy: principalFrom(r).Subject}
	if err := s.store.Revoke(rev); err != nil {
		writeErr(w, 500, "SKGATE-REVOCATION-FAILED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "revoke", "digest", rev.Digest, "environment", rev.Environment, "tenant", rev.Tenant, "actor", rev.RevokedBy)
	writeJSON(w, 201, rev)
}

func (s *Server) getRevocations(w http.ResponseWriter, r *http.Request) {
	env := r.URL.Query().Get("environment")
	list, err := s.store.GetRevocations(env)
	if err != nil {
		writeErr(w, 500, "SKGATE-REVOCATIONS-FAILED", err.Error())
		return
	}
	writeJSON(w, 200, visible(principalFrom(r), list, func(v store.Revocation) string { return v.Tenant }))
}

type quarantineRequest struct {
	Digest      string `json:"digest"`
	Environment string `json:"environment,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
	Reason      string `json:"reason,omitempty"`
	IncidentID  string `json:"incident_id,omitempty"`
}

func (s *Server) quarantine(w http.ResponseWriter, r *http.Request) {
	var in quarantineRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-QUARANTINE-INVALID", err.Error())
		return
	}
	if in.Digest == "" {
		writeErr(w, 400, "SKGATE-QUARANTINE-INVALID", "digest is required")
		return
	}
	tenant, ok := scopeTenant(principalFrom(r), in.Tenant)
	if !ok {
		writeErr(w, 403, "SKGATE-TENANT-MISMATCH", "a tenant-bound caller quarantines for its own tenant only")
		return
	}
	q := store.Quarantine{Digest: in.Digest, Environment: in.Environment, Tenant: tenant, Reason: in.Reason, IncidentID: in.IncidentID, QuarantinedBy: principalFrom(r).Subject}
	if err := s.store.Quarantine(q); err != nil {
		writeErr(w, 500, "SKGATE-QUARANTINE-FAILED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "quarantine", "digest", q.Digest, "environment", q.Environment, "tenant", q.Tenant, "incident_id", q.IncidentID, "actor", q.QuarantinedBy)
	writeJSON(w, 201, q)
}

func (s *Server) getQuarantines(w http.ResponseWriter, r *http.Request) {
	env := r.URL.Query().Get("environment")
	list, err := s.store.GetQuarantines(env)
	if err != nil {
		writeErr(w, 500, "SKGATE-QUARANTINES-FAILED", err.Error())
		return
	}
	writeJSON(w, 200, visible(principalFrom(r), list, func(q store.Quarantine) string { return q.Tenant }))
}

func (s *Server) unquarantine(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "SKGATE-UNQUARANTINE-INVALID", "id or digest parameter is required")
		return
	}
	// A tenant-bound caller lifts only its own tenant's quarantines, never a global one or another tenant's.
	if err := s.store.UnquarantineFor(id, principalFrom(r).Tenant); err != nil {
		writeErr(w, 500, "SKGATE-UNQUARANTINE-FAILED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "unquarantine", "target", id, "tenant", principalFrom(r).Tenant, "actor", principalFrom(r).Subject)
	writeJSON(w, 200, map[string]string{"status": "unquarantined", "target": id})
}

func (s *Server) getDecisions(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.GetDecisions()
	if err != nil {
		writeErr(w, 500, "SKGATE-DECISIONS-FAILED", err.Error())
		return
	}
	writeJSON(w, 200, visible(principalFrom(r), list, func(d admission.Decision) string { return d.Tenant }))
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = fmt.Fprintf(w, "skgate_evaluations_total %d\nskgate_non_allow_total %d\n", s.total.Load(), s.denied.Load())
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error":     map[string]string{"code": code, "message": msg},
		"status":    strconv.Itoa(status),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("skgate: no randomness: " + err.Error()) // an unguessable id cannot be produced: refuse to continue
	}
	return hex.EncodeToString(b)
}

// evidenceRevoked reports whether the key that signed a decision's evidence, or the evidence itself, has been revoked since the decision was made.
// That invalidates the decision: no new execution authorization, no consume, and `revoked` in every status answer, which skrun polls and aborts on.
func (s *Server) evidenceRevoked(d admission.Decision) (bool, error) {
	for _, id := range evidenceRevocationIDs(d) {
		rv, err := s.store.IsRevokedFor(id, d.Environment, d.Tenant)
		if err != nil {
			return false, err
		}
		if rv {
			return true, nil
		}
	}
	return false, nil
}

// evidenceRevokedFlag adapts evidenceRevoked to a switch case: an error is reported through *err and counts as "revoked" so the caller reaches the branch.
func (s *Server) evidenceRevokedFlag(d admission.Decision, err *error) bool {
	rv, e := s.evidenceRevoked(d)
	*err = e
	return rv || e != nil
}

// evidenceRevocationIDs are the ledger identifiers whose revocation invalidates a decision: the key that signed its evidence, the evidence itself,
// the verified evaluation it rests on, and every approval it used (approval:<digest>) with the approver key that signed it.
func evidenceRevocationIDs(d admission.Decision) []string {
	var ids []string
	if d.EvidenceKeyID != "" {
		ids = append(ids, "key:"+d.EvidenceKeyID)
	}
	if d.EvidenceDigest != "" {
		ids = append(ids, "evidence:"+d.EvidenceDigest)
	}
	if d.EvaluationRecordDigest != "" {
		ids = append(ids, "evaluation:"+d.EvaluationRecordDigest)
	}
	for _, a := range d.ApprovalDigests {
		ids = append(ids, admission.ApprovalRevocationPrefix+a)
	}
	for _, k := range d.ApproverKeyIDs {
		ids = append(ids, "key:"+k)
	}
	return ids
}

// scopeTenant is the tenant a write by p is scoped to. A caller bound to a tenant always writes for that tenant (requested "" included: it cannot
// write a global record) and is refused another tenant; an unbound (operator) caller writes for the tenant it asks for, "" meaning every tenant.
func scopeTenant(p auth.Principal, requested string) (string, bool) {
	if p.Tenant == "" {
		return requested, true
	}
	if requested != "" && requested != p.Tenant {
		return "", false
	}
	return p.Tenant, true
}

// visible filters a listing to what p may see: everything for an unbound caller; for a tenant-bound caller, the records of its tenant and the
// records of no tenant (store.TenantApplies), never those of another tenant.
func visible[T any](p auth.Principal, list []T, tenantOf func(T) string) []T {
	if p.Tenant == "" {
		return list
	}
	out := make([]T, 0, len(list))
	for _, v := range list {
		if t := tenantOf(v); t == "" || t == p.Tenant {
			out = append(out, v)
		}
	}
	return out
}

// revocationFeed answers GET /api/v1/revocations/feed?since=N&nonce=X with a DSSE envelope (revfeed.PayloadType) signed by the decision key: the
// ledger events after N (at most revfeed.MaxPage), the ledger head, the gate id and mode, the caller's nonce and a short validity
// (revfeed.Freshness). A sequence beyond the head is a 409 (the consumer holds a history this gate does not: never answered as "nothing new").
// The feed covers every tenant, so a tenant-bound caller is refused: its hash chain cannot be cut per tenant.
func (s *Server) revocationFeed(w http.ResponseWriter, r *http.Request) {
	if principalFrom(r).Tenant != "" {
		writeErr(w, 403, "SKGATE-FEED-TENANT", "the revocation feed covers every tenant: use a principal that is not bound to a tenant")
		return
	}
	q := r.URL.Query()
	nonce := q.Get("nonce")
	if len(nonce) < 16 || len(nonce) > 128 {
		writeErr(w, 400, "SKGATE-FEED-NONCE", "nonce (16-128 characters) is required: the feed answer is bound to it")
		return
	}
	var since uint64
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeErr(w, 400, "SKGATE-FEED-INVALID", "since must be a sequence number")
			return
		}
		since = n
	}
	if s.evaluator.Signer == nil {
		writeErr(w, 503, "SKGATE-NO-DECISION-KEY", "no decision key configured: skgate cannot sign the revocation feed")
		return
	}
	pg, err := s.store.RevocationFeed(since, revfeed.MaxPage)
	switch {
	case errors.Is(err, store.ErrFeedAhead):
		writeErr(w, 409, "SKGATE-FEED-AHEAD", "since is beyond the head of the revocation ledger: the consumer's state is not this gate's history")
		return
	case err != nil:
		writeErr(w, 503, "SKGATE-FEED-UNAVAILABLE", err.Error())
		return
	}
	gate := s.evaluator.GateID
	if gate == "" {
		gate = admission.UnnamedGateID
	}
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	events := pg.Events
	if events == nil {
		events = []revfeed.Event{}
	}
	f := revfeed.Feed{
		SchemaVersion: revfeed.SchemaVersion, GateID: gate, Production: s.production, Since: since, SinceHash: pg.SinceHash,
		Through: since + uint64(len(events)), Head: pg.Head, HeadHash: pg.HeadHash, Events: events, Nonce: nonce,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(revfeed.Freshness).Format(time.RFC3339),
	}
	env, err := s.evaluator.Signer.SignPayload(revfeed.PayloadType, f)
	if err != nil {
		writeErr(w, 500, "SKGATE-FEED-SIGN-FAILED", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"head": f.Head, "through": f.Through, "signed_feed": env})
}
