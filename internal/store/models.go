package store

import (
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/pkg/revfeed"
)

type Promotion struct {
	ID          string `json:"id"`
	DecisionID  string `json:"decision_id"`
	Digest      string `json:"digest"`
	Environment string `json:"environment"`
	// Tenant is the tenant of the decision the promotion rests on ("" = an untenanted decision).
	Tenant     string    `json:"tenant,omitempty"`
	PromotedBy string    `json:"promoted_by"`
	PromotedAt time.Time `json:"promoted_at"`
	Reason     string    `json:"reason,omitempty"`
}

type Revocation struct {
	ID          string `json:"id"`
	Digest      string `json:"digest"`
	Environment string `json:"environment"`
	// Tenant scopes the revocation (TenantApplies): "" revokes for every tenant, "t" only for tenant t (and for untenanted decisions, fail closed).
	Tenant     string     `json:"tenant,omitempty"`
	RevokedBy  string     `json:"revoked_by"`
	RevokedAt  time.Time  `json:"revoked_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	IncidentID string     `json:"incident_id,omitempty"`
}

type Quarantine struct {
	ID          string `json:"id"`
	Digest      string `json:"digest"`
	Environment string `json:"environment"`
	// Tenant scopes the quarantine exactly as Revocation.Tenant scopes a revocation.
	Tenant        string    `json:"tenant,omitempty"`
	QuarantinedBy string    `json:"quarantined_by"`
	QuarantinedAt time.Time `json:"quarantined_at"`
	Reason        string    `json:"reason,omitempty"`
	IncidentID    string    `json:"incident_id,omitempty"`
}

type BackupData struct {
	SchemaVersion string               `json:"schema_version"`
	ExportedAt    time.Time            `json:"exported_at"`
	Decisions     []admission.Decision `json:"decisions"`
	Promotions    []Promotion          `json:"promotions"`
	Revocations   []Revocation         `json:"revocations"`
	Quarantines   []Quarantine         `json:"quarantines"`
	// Authorizations and Consumptions MUST travel with every backup: restoring decisions without the consumption ledger would re-open used authorizations.
	Authorizations []Authorization `json:"authorizations,omitempty"`
	Consumptions   []Consumption   `json:"consumptions,omitempty"`
	// RevocationEvents is the hash-chained revocation ledger behind the signed feed. A backup without it is restored with a fresh ledger seeded
	// from its records; consumers that followed the old ledger then see a rollback or fork and must be reset deliberately (fail closed).
	RevocationEvents []revfeed.Event `json:"revocation_events,omitempty"`
}

type Store interface {
	AuthorizationStore
	Ping() error

	SaveDecision(d admission.Decision) error
	GetDecisions() ([]admission.Decision, error)

	Promote(p Promotion) error
	GetPromotions(env string) ([]Promotion, error)

	Revoke(r Revocation) error
	GetRevocations(env string) ([]Revocation, error)
	// IsRevoked is IsRevokedFor with no tenant: every revocation of the digest counts, whatever its tenant (fail closed).
	IsRevoked(digest, env string) (bool, error)
	// IsRevokedFor reports a revocation of digest (or of an identifier key:/evidence:/evaluation:/approval:) that applies to env and tenant.
	IsRevokedFor(digest, env, tenant string) (bool, error)

	Quarantine(q Quarantine) error
	GetQuarantines(env string) ([]Quarantine, error)
	IsQuarantined(digest, env string) (bool, error)
	IsQuarantinedFor(digest, env, tenant string) (bool, error)
	// Unquarantine lifts every quarantine with this id or digest.
	Unquarantine(id string) error
	// UnquarantineFor lifts only the quarantines of tenant (by id or digest); tenant "" is Unquarantine.
	UnquarantineFor(id, tenant string) error

	// RevocationFeed returns up to limit ledger events after sequence since (ErrFeedAhead beyond the head). Revoke, Quarantine and
	// Unquarantine(For) append to the ledger atomically with the record they change.
	RevocationFeed(since uint64, limit int) (FeedPage, error)

	Backup() ([]byte, error)
	Restore(data []byte) error
}

// TenantApplies is the tenant rule of revocations, quarantines and status (E07-R026). A record without a tenant applies to every tenant; a record of
// tenant t applies to tenant t only, never to another tenant (cross-tenant isolation); and an untenanted question (a decision made without a tenant,
// which any tenant may act on) is answered by every record, whatever its tenant (fail closed).
func TenantApplies(recordTenant, queryTenant string) bool {
	return recordTenant == "" || queryTenant == "" || recordTenant == queryTenant
}

// envApplies is the environment rule: a record without an environment applies to every environment.
func envApplies(recordEnv, env string) bool { return recordEnv == "" || recordEnv == env }
