package store

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/domehahn/skgate/internal/admission"
)

// Authorization is an issued execution authorization (docs/DECISION_CONTRACT.md, "Execution authorization"): one run of one admitted artifact.
// Envelope is the signed DSSE envelope exactly as returned to the requester (stored so a repeated issue request returns the same bytes).
type Authorization struct {
	ID             string          `json:"id"`
	DecisionID     string          `json:"decision_id"`
	ArtifactDigest string          `json:"artifact_digest"`
	Environment    string          `json:"environment"`
	Tenant         string          `json:"tenant,omitempty"`
	RunID          string          `json:"run_id"`
	TaskID         string          `json:"task_id,omitempty"`
	Commands       []string        `json:"commands"`
	MaxUses        int             `json:"max_uses"`
	IssuedAt       time.Time       `json:"issued_at"`
	ExpiresAt      time.Time       `json:"expires_at"`
	IssuedBy       string          `json:"issued_by"`
	Envelope       json.RawMessage `json:"envelope"`
}

// Consumption is one counted use of an authorization, identified by the attempt (idempotency key) that made it.
type Consumption struct {
	AuthorizationID string     `json:"authorization_id"`
	AttemptID       string     `json:"attempt_id"`
	RunID           string     `json:"run_id"`
	UseNumber       int        `json:"use_number"`
	ConsumedAt      time.Time  `json:"consumed_at"`
	ConsumedBy      string     `json:"consumed_by"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
	Result          string     `json:"result,omitempty"`
	ReceiptDigest   string     `json:"receipt_digest,omitempty"`
}

// ConsumeInput is what a runtime presents to consume an authorization. Every field is compared with the stored authorization.
type ConsumeInput struct {
	AuthorizationID string
	RunID           string
	AttemptID       string
	ArtifactDigest  string
	Environment     string
	ConsumedBy      string
	Now             time.Time
	// ExtraRevocationIDs are further identifiers of the ledger ("key:<id>", "evidence:<digest>") whose revocation refuses the consume. They are
	// checked INSIDE the critical section of the consumption (PostgreSQL: the advisory locks of all of them are taken, in sorted order, before the
	// check; file store: the exclusive file lock), so a revocation that returned before the consume committed is always seen: no window.
	ExtraRevocationIDs []string
}

// ConsumeResult is the outcome of a successful consume. Replay is true when AttemptID had already been consumed (idempotent retry).
type ConsumeResult struct {
	Authorization Authorization
	Consumption   Consumption
	Replay        bool
	// Chain is the head of the consumption log after this consumption (zero for a replay and for the file store).
	Chain ChainHead
}

// Errors of the authorization lifecycle. Each one is a refusal; none of them consumes a use.
var (
	ErrAuthorizationNotFound    = errors.New("execution authorization not found")
	ErrAuthorizationExpired     = errors.New("execution authorization has expired")
	ErrAuthorizationExhausted   = errors.New("execution authorization has no uses left (already consumed by another attempt)")
	ErrAuthorizationRunMismatch = errors.New("execution authorization is bound to another run")
	ErrAuthorizationBinding     = errors.New("execution authorization is bound to another artifact digest or environment")
	ErrAuthorizationRevoked     = errors.New("artifact is revoked or quarantined")
	ErrAuthorizationConflict    = errors.New("a different execution authorization already exists for this run")
)

// AuthorizationStore is the persistent, transactional part of the store. ConsumeAuthorization is atomic: of any number of concurrent callers
// (goroutines, processes, replicas) at most MaxUses distinct attempts succeed, the revocation/quarantine state is read inside the same critical
// section, and the result survives a restart.
type AuthorizationStore interface {
	// SaveAuthorization stores a new authorization. If one for the same (tenant, environment, run_id) exists it is returned with existing=true
	// (the caller decides whether it is the same request); a second distinct authorization for one run is never stored.
	SaveAuthorization(a Authorization) (stored Authorization, existing bool, err error)
	GetAuthorization(id string) (Authorization, error)
	ConsumeAuthorization(in ConsumeInput) (ConsumeResult, error)
	// CompleteAuthorization records the post-run receipt of a consumed attempt (once).
	CompleteAuthorization(authorizationID, attemptID, result, receiptDigest string, now time.Time) error
	GetDecision(id string) (admission.Decision, bool, error)
}
