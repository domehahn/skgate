package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/store"
	"github.com/domehahn/skgate/pkg/offline"
	"github.com/domehahn/skgate/pkg/revfeed"
)

type offlineBundleRequest struct {
	DecisionIDs []string `json:"decision_ids"`
	TTLSeconds  int      `json:"ttl_seconds"`
}

// maxOfflineEntries bounds one bundle.
const maxOfflineEntries = 100

// issueOfflineBundle answers POST /api/v1/offline-bundles: a signed offline-decision bundle (pkg/offline) for the listed decisions. It is refused
// unless policy.offline is set; every decision must be a signed ALLOW of the caller's tenant, unexpired, under the current policy and unrevoked
// (artifact, evidence, key, evaluation, approval). The bundle lives at most ttl_seconds (<= policy.offline.max_ttl_seconds) and never beyond a
// decision it carries, and it embeds the revocation records in force at the current head of the revocation ledger.
func (s *Server) issueOfflineBundle(w http.ResponseWriter, r *http.Request) {
	pol := s.evaluator.Policy.Offline
	if pol == nil {
		writeErr(w, 403, "SKGATE-OFFLINE-NOT-ENABLED", "policy.offline is not set: skgate issues no offline bundles")
		return
	}
	if s.evaluator.Signer == nil {
		writeErr(w, 503, "SKGATE-NO-DECISION-KEY", "no decision key configured")
		return
	}
	var in offlineBundleRequest
	if err := decodeStrict(w, r, &in); err != nil {
		writeErr(w, 400, "SKGATE-OFFLINE-INVALID", err.Error())
		return
	}
	if len(in.DecisionIDs) == 0 || len(in.DecisionIDs) > maxOfflineEntries || in.TTLSeconds <= 0 || in.TTLSeconds > pol.MaxTTLSeconds {
		writeErr(w, 400, "SKGATE-OFFLINE-INVALID", fmt.Sprintf("1-%d decision_ids and 0 < ttl_seconds <= %d (policy.offline.max_ttl_seconds) are required", maxOfflineEntries, pol.MaxTTLSeconds))
		return
	}
	principal := principalFrom(r)
	now := s.evaluator.Now().UTC().Truncate(time.Second)
	exp := now.Add(time.Duration(in.TTLSeconds) * time.Second)
	policyDigest := admission.PolicyDigest(s.evaluator.Policy)
	var entries []offline.Entry
	seen := map[string]bool{}
	for _, id := range in.DecisionIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		d, found, err := s.store.GetDecision(id)
		if err != nil {
			writeErr(w, 503, "SKGATE-DECISIONS-UNAVAILABLE", err.Error())
			return
		}
		refuse := func(code, msg string) { writeErr(w, 403, code, fmt.Sprintf("decision %s: %s", id, msg)) }
		switch {
		case !found || !store.TenantApplies(d.Tenant, principal.Tenant):
			writeErr(w, 404, "SKGATE-DECISION-UNKNOWN", "no such admission decision: "+id)
			return
		case d.Decision != admission.Allow || d.SignedDecision == nil:
			refuse("SKGATE-DECISION-NOT-ALLOW", "only a signed ALLOW decision can be carried offline")
			return
		case !now.Before(d.ExpiresAt):
			refuse("SKGATE-DECISION-EXPIRED", "the decision has expired")
			return
		case d.PolicyDigest != policyDigest:
			refuse("SKGATE-POLICY-CHANGED", "the policy changed since the decision")
			return
		}
		revoked, rerr := s.store.IsRevokedFor(d.Subject.Digest, d.Environment, d.Tenant)
		quarantined, qerr := s.store.IsQuarantinedFor(d.Subject.Digest, d.Environment, d.Tenant)
		er, eerr := s.evidenceRevoked(d)
		if rerr != nil || qerr != nil || eerr != nil {
			writeErr(w, 503, "SKGATE-REVOCATION-STATE-UNAVAILABLE", "cannot determine revocation or quarantine status")
			return
		}
		if revoked || quarantined || er {
			refuse("SKGATE-DIGEST-REVOKED", "the decision is revoked or quarantined")
			return
		}
		signed := d.SignedDecisionV11
		if signed == nil {
			signed = d.SignedDecision
		}
		raw, _ := json.Marshal(signed)
		if d.ExpiresAt.Before(exp) {
			exp = d.ExpiresAt.UTC().Truncate(time.Second)
		}
		entries = append(entries, offline.Entry{
			DecisionID: d.DecisionID, ArtifactDigest: d.Subject.Digest, TreeDigest: d.TreeDigest, Environment: d.Environment, Tenant: d.Tenant,
			PolicyDigest: d.PolicyDigest, ExpiresAt: d.ExpiresAt.UTC().Format(time.RFC3339),
			RevocationIDs: append([]string{d.Subject.Digest}, evidenceRevocationIDs(d)...), SignedDecision: raw,
		})
	}
	if !exp.After(now) {
		writeErr(w, 403, "SKGATE-DECISION-EXPIRED", "a decision expires now")
		return
	}
	pg, err := s.store.RevocationFeed(0, 0) // the whole ledger: the snapshot must be complete
	if err != nil {
		writeErr(w, 503, "SKGATE-FEED-UNAVAILABLE", err.Error())
		return
	}
	for pg.Head > uint64(len(pg.Events)) {
		more, err := s.store.RevocationFeed(uint64(len(pg.Events)), 0)
		if err != nil || len(more.Events) == 0 {
			writeErr(w, 503, "SKGATE-FEED-UNAVAILABLE", "cannot read the whole revocation ledger")
			return
		}
		pg.Events = append(pg.Events, more.Events...)
	}
	revoked := []revfeed.Record{}
	for _, rec := range revfeed.Fold(pg.Events) {
		revoked = append(revoked, rec)
	}
	gate := s.evaluator.GateID
	if gate == "" {
		gate = admission.UnnamedGateID
	}
	b := offline.Bundle{
		SchemaVersion: offline.SchemaVersion, BundleID: "ob-" + randomHex(12), GateID: gate, Production: s.production, PolicyDigest: policyDigest,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: exp.Format(time.RFC3339), RevocationHead: pg.Head, RevocationHeadHash: pg.HeadHash,
		Revoked: revoked, Entries: entries,
	}
	env, err := s.evaluator.Signer.SignPayload(offline.PayloadType, b)
	if err != nil {
		writeErr(w, 500, "SKGATE-OFFLINE-SIGN-FAILED", err.Error())
		return
	}
	s.logger.Info("audit event", "action", "issue-offline-bundle", "bundle_id", b.BundleID, "decisions", len(entries), "expires_at", b.ExpiresAt, "tenant", principal.Tenant, "actor", principal.Subject)
	writeJSON(w, 201, map[string]any{"bundle_id": b.BundleID, "expires_at": b.ExpiresAt, "signed_bundle": env})
}
