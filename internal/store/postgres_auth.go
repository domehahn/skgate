package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/domehahn/skgate/internal/admission"
)

// lockDigest takes a transaction-scoped advisory lock keyed by the artifact digest. Revoke, Quarantine and ConsumeAuthorization all take it, so a
// consumption and a revocation of the same digest are strictly ordered: a consume that commits did so before any revocation that returned later.
func lockDigest(tx *sql.Tx, digest string) error {
	_, err := tx.Exec("SELECT pg_advisory_xact_lock(hashtext($1))", digest)
	return err
}

func (s *SQLStore) GetDecision(id string) (admission.Decision, bool, error) {
	var raw string
	err := s.db.QueryRow("SELECT data FROM decisions WHERE decision_id = $1", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return admission.Decision{}, false, nil
	}
	if err != nil {
		return admission.Decision{}, false, err
	}
	var d admission.Decision
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return admission.Decision{}, false, err
	}
	return d, true, nil
}

func (s *SQLStore) SaveAuthorization(a Authorization) (Authorization, bool, error) {
	if a.ID == "" || a.RunID == "" {
		return Authorization{}, false, fmt.Errorf("authorization needs an id and a run_id")
	}
	cmds, _ := json.Marshal(a.Commands)
	res, err := s.db.Exec(`INSERT INTO execution_authorizations
(id, decision_id, artifact_digest, environment, tenant, run_id, task_id, commands, max_uses, issued_at, expires_at, issued_by, envelope)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT (tenant, environment, run_id) DO NOTHING`,
		a.ID, a.DecisionID, a.ArtifactDigest, a.Environment, a.Tenant, a.RunID, a.TaskID, string(cmds), a.MaxUses, a.IssuedAt.UTC(), a.ExpiresAt.UTC(), a.IssuedBy, string(a.Envelope))
	if err != nil {
		return Authorization{}, false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return a, false, nil
	}
	row := s.db.QueryRow(authSelect+" WHERE tenant = $1 AND environment = $2 AND run_id = $3", a.Tenant, a.Environment, a.RunID)
	ex, err := scanAuth(row)
	if err != nil {
		return Authorization{}, false, err
	}
	return ex, true, nil
}

const authSelect = `SELECT id, decision_id, artifact_digest, environment, tenant, run_id, task_id, commands, max_uses, issued_at, expires_at, issued_by, envelope FROM execution_authorizations`

type rowScanner interface{ Scan(dest ...any) error }

func scanAuth(r rowScanner) (Authorization, error) {
	var a Authorization
	var cmds, env string
	if err := r.Scan(&a.ID, &a.DecisionID, &a.ArtifactDigest, &a.Environment, &a.Tenant, &a.RunID, &a.TaskID, &cmds, &a.MaxUses, &a.IssuedAt, &a.ExpiresAt, &a.IssuedBy, &env); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Authorization{}, ErrAuthorizationNotFound
		}
		return Authorization{}, err
	}
	if err := json.Unmarshal([]byte(cmds), &a.Commands); err != nil {
		return Authorization{}, err
	}
	a.Envelope = json.RawMessage(env)
	a.IssuedAt, a.ExpiresAt = a.IssuedAt.UTC(), a.ExpiresAt.UTC()
	return a, nil
}

func (s *SQLStore) GetAuthorization(id string) (Authorization, error) {
	return scanAuth(s.db.QueryRow(authSelect+" WHERE id = $1", id))
}

func (s *SQLStore) ConsumeAuthorization(in ConsumeInput) (res ConsumeResult, err error) {
	if in.AttemptID == "" || in.RunID == "" {
		return ConsumeResult{}, fmt.Errorf("run_id and attempt_id are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return ConsumeResult{}, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// Lock order: digest advisory lock, then the authorization row. The digest comes from the caller; if it is wrong the binding check below
	// refuses without consuming, so locking the wrong digest only costs contention.
	lockIDs := append([]string{in.ArtifactDigest}, in.ExtraRevocationIDs...)
	sort.Strings(lockIDs) // one global order: a revoke of one id and a consume locking several cannot deadlock
	for i, id := range lockIDs {
		if i > 0 && id == lockIDs[i-1] {
			continue
		}
		if err = lockDigest(tx, id); err != nil {
			return ConsumeResult{}, err
		}
	}
	a, err := scanAuth(tx.QueryRow(authSelect+" WHERE id = $1 FOR UPDATE", in.AuthorizationID))
	if err != nil {
		return ConsumeResult{}, err
	}
	switch {
	case !in.Now.Before(a.ExpiresAt):
		return ConsumeResult{}, ErrAuthorizationExpired
	case a.RunID != in.RunID:
		return ConsumeResult{}, ErrAuthorizationRunMismatch
	case a.ArtifactDigest != in.ArtifactDigest || a.Environment != in.Environment:
		return ConsumeResult{}, ErrAuthorizationBinding
	}
	// An authorization issued before the store epoch took effect predates a restore or reset of the database: it is never consumable.
	epoch, err := readEpoch(tx)
	if err != nil {
		return ConsumeResult{}, fmt.Errorf("store epoch unavailable: %w", err)
	}
	if a.IssuedAt.Before(epoch.EffectiveAt) {
		return ConsumeResult{}, ErrAuthorizationBeforeEpoch
	}
	var n int
	if err = tx.QueryRow(`SELECT (SELECT COUNT(*) FROM revocations WHERE digest = $1 AND (environment = '' OR environment = $2))
 + (SELECT COUNT(*) FROM quarantines WHERE digest = $1 AND (environment = '' OR environment = $2))`, a.ArtifactDigest, a.Environment).Scan(&n); err != nil {
		return ConsumeResult{}, fmt.Errorf("revocation state unavailable: %w", err)
	}
	for _, id := range append([]string{a.ArtifactDigest}, in.ExtraRevocationIDs...) {
		var n int
		if err = tx.QueryRow(`SELECT (SELECT COUNT(*) FROM revocations WHERE digest = $1 AND (environment = '' OR environment = $2))
 + (SELECT COUNT(*) FROM quarantines WHERE digest = $1 AND (environment = '' OR environment = $2))`, id, a.Environment).Scan(&n); err != nil {
			return ConsumeResult{}, fmt.Errorf("revocation state unavailable: %w", err)
		}
		if n > 0 {
			return ConsumeResult{}, ErrAuthorizationRevoked
		}
	}
	var c Consumption
	var completed sql.NullTime
	var result, receipt sql.NullString
	err = tx.QueryRow(`SELECT authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by, completed_at, result, receipt_digest
FROM authorization_consumptions WHERE authorization_id = $1 AND attempt_id = $2`, a.ID, in.AttemptID).
		Scan(&c.AuthorizationID, &c.AttemptID, &c.RunID, &c.UseNumber, &c.ConsumedAt, &c.ConsumedBy, &completed, &result, &receipt)
	switch {
	case err == nil:
		c.ConsumedAt = c.ConsumedAt.UTC()
		if completed.Valid {
			t := completed.Time.UTC()
			c.CompletedAt = &t
		}
		c.Result, c.ReceiptDigest = result.String, receipt.String
		// A replay reports the current head so that its anchor is written too: a consume answer is never sent before an anchor at least as new
		// as the consumption it reports exists (the first answer may have been lost before its anchor was written).
		head, herr := readHead(tx)
		if herr != nil {
			return ConsumeResult{}, herr
		}
		head.Epoch = epoch.Epoch
		if err = tx.Commit(); err != nil {
			return ConsumeResult{}, err
		}
		return ConsumeResult{Authorization: a, Consumption: c, Replay: true, Chain: head}, nil
	case !errors.Is(err, sql.ErrNoRows):
		return ConsumeResult{}, err
	}
	var used int
	if err = tx.QueryRow("SELECT COUNT(*) FROM authorization_consumptions WHERE authorization_id = $1", a.ID).Scan(&used); err != nil {
		return ConsumeResult{}, err
	}
	if used >= a.MaxUses {
		return ConsumeResult{}, ErrAuthorizationExhausted
	}
	c = Consumption{AuthorizationID: a.ID, AttemptID: in.AttemptID, RunID: in.RunID, UseNumber: used + 1, ConsumedAt: in.Now.UTC(), ConsumedBy: in.ConsumedBy}
	// The primary key (authorization_id, attempt_id) and the unique (authorization_id, use_number) are the last line of defence: even a bug in
	// the checks above cannot record a use twice.
	if _, err = tx.Exec(`INSERT INTO authorization_consumptions (authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by) VALUES ($1,$2,$3,$4,$5,$6)`,
		c.AuthorizationID, c.AttemptID, c.RunID, c.UseNumber, c.ConsumedAt, c.ConsumedBy); err != nil {
		return ConsumeResult{}, err
	}
	head, err := appendChain(tx, epoch.Epoch, c)
	if err != nil {
		return ConsumeResult{}, err
	}
	if err = tx.Commit(); err != nil {
		return ConsumeResult{}, err
	}
	return ConsumeResult{Authorization: a, Consumption: c, Chain: head}, nil
}

func (s *SQLStore) CompleteAuthorization(authorizationID, attemptID, result, receiptDigest string, now time.Time) error {
	res, err := s.db.Exec(`UPDATE authorization_consumptions SET completed_at = $3, result = $4, receipt_digest = $5
WHERE authorization_id = $1 AND attempt_id = $2 AND completed_at IS NULL`, authorizationID, attemptID, now.UTC(), result, receiptDigest)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("attempt %q of authorization %q is unknown or already completed", attemptID, authorizationID)
	}
	return nil
}
