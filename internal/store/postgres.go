package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/pkg/revfeed"
)

type SQLStore struct {
	db *sql.DB
}

func NewSQLStore(db *sql.DB) (*SQLStore, error) {
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(15 * time.Minute)

	if err := Migrate(db); err != nil {
		return nil, fmt.Errorf("run schema migrations: %w", err)
	}
	return &SQLStore{db: db}, nil
}

func (s *SQLStore) Ping() error {
	return s.db.Ping()
}

func (s *SQLStore) SaveDecision(d admission.Decision) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	query := `
INSERT INTO decisions (decision_id, schema_version, decision, subject_name, subject_version, subject_digest, environment, policy_name, policy_digest, evaluated_at, data)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT (decision_id) DO NOTHING`
	res, err := s.db.Exec(query, d.DecisionID, d.SchemaVersion, d.Decision, d.Subject.Name, d.Subject.Version, d.Subject.Digest, d.Environment, d.PolicyName, d.PolicyDigest, d.EvaluatedAt.UTC(), string(b))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("decision_id %q already exists: decision ids are unique", d.DecisionID)
	}
	return nil
}

func (s *SQLStore) GetDecisions() ([]admission.Decision, error) {
	rows, err := s.db.Query("SELECT data FROM decisions ORDER BY evaluated_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []admission.Decision
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var d admission.Decision
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

func (s *SQLStore) Promote(p Promotion) error {
	if p.DecisionID == "" {
		return fmt.Errorf("promotion requires a valid decision_id proving prior ALLOW admission decision")
	}

	var decRaw string
	err := s.db.QueryRow("SELECT data FROM decisions WHERE decision_id = $1", p.DecisionID).Scan(&decRaw)
	if err == sql.ErrNoRows {
		return fmt.Errorf("decision_id %q not found in decision store", p.DecisionID)
	}
	if err != nil {
		return fmt.Errorf("query decision_id: %w", err)
	}

	var d admission.Decision
	if err := json.Unmarshal([]byte(decRaw), &d); err != nil {
		return fmt.Errorf("unmarshal decision data: %w", err)
	}

	if d.Decision != admission.Allow {
		return fmt.Errorf("decision_id %q is %s, promotion requires ALLOW decision", p.DecisionID, d.Decision)
	}
	if d.Subject.Digest != p.Digest {
		return fmt.Errorf("decision digest %s mismatch promotion digest %s", d.Subject.Digest, p.Digest)
	}
	if d.Environment != p.Environment {
		return fmt.Errorf("decision environment %s mismatch promotion environment %s", d.Environment, p.Environment)
	}
	if d.Tenant != p.Tenant {
		return fmt.Errorf("decision tenant %q mismatch promotion tenant %q", d.Tenant, p.Tenant)
	}
	if !d.ExpiresAt.IsZero() && time.Now().After(d.ExpiresAt) {
		return fmt.Errorf("decision_id %q has expired at %s", p.DecisionID, d.ExpiresAt.Format(time.RFC3339))
	}

	revoked, err := s.IsRevokedFor(p.Digest, p.Environment, p.Tenant)
	if err != nil {
		return fmt.Errorf("check revocation for promotion: %w", err)
	}
	if revoked {
		return fmt.Errorf("digest %s is revoked in environment %q, promotion denied", p.Digest, p.Environment)
	}

	quarantined, err := s.IsQuarantinedFor(p.Digest, p.Environment, p.Tenant)
	if err != nil {
		return fmt.Errorf("check quarantine for promotion: %w", err)
	}
	if quarantined {
		return fmt.Errorf("digest %s is quarantined in environment %q, promotion denied", p.Digest, p.Environment)
	}

	if p.ID == "" {
		p.ID = newID("promo")
	}
	if p.PromotedAt.IsZero() {
		p.PromotedAt = time.Now().UTC()
	}
	query := `INSERT INTO promotions (id, decision_id, digest, environment, tenant, promoted_by, promoted_at, reason) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	_, err = s.db.Exec(query, p.ID, p.DecisionID, p.Digest, p.Environment, p.Tenant, p.PromotedBy, p.PromotedAt.UTC(), p.Reason)
	return err
}

func (s *SQLStore) GetPromotions(env string) ([]Promotion, error) {
	var rows *sql.Rows
	var err error
	if env == "" {
		rows, err = s.db.Query("SELECT id, COALESCE(decision_id, ''), digest, environment, tenant, promoted_by, promoted_at, COALESCE(reason, '') FROM promotions ORDER BY promoted_at ASC")
	} else {
		rows, err = s.db.Query("SELECT id, COALESCE(decision_id, ''), digest, environment, tenant, promoted_by, promoted_at, COALESCE(reason, '') FROM promotions WHERE environment = $1 ORDER BY promoted_at ASC", env)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Promotion
	for rows.Next() {
		var p Promotion
		if err := rows.Scan(&p.ID, &p.DecisionID, &p.Digest, &p.Environment, &p.Tenant, &p.PromotedBy, &p.PromotedAt, &p.Reason); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

func (s *SQLStore) Revoke(r Revocation) error {
	if r.ID == "" {
		r.ID = newID("rev")
	}
	if r.RevokedAt.IsZero() {
		r.RevokedAt = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDigest(tx, r.Digest); err != nil {
		return err
	}
	if err := pgAppendEventsTx(tx, revokeEvent(r)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO revocations (id, digest, environment, tenant, revoked_by, revoked_at, reason) VALUES ($1, $2, $3, $4, $5, $6, $7)`, r.ID, r.Digest, r.Environment, r.Tenant, r.RevokedBy, r.RevokedAt.UTC(), r.Reason); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) GetRevocations(env string) ([]Revocation, error) {
	var rows *sql.Rows
	var err error
	if env == "" {
		rows, err = s.db.Query("SELECT id, digest, environment, tenant, revoked_by, revoked_at, COALESCE(reason, '') FROM revocations ORDER BY revoked_at ASC")
	} else {
		rows, err = s.db.Query("SELECT id, digest, environment, tenant, revoked_by, revoked_at, COALESCE(reason, '') FROM revocations WHERE environment = $1 ORDER BY revoked_at ASC", env)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Revocation
	for rows.Next() {
		var r Revocation
		if err := rows.Scan(&r.ID, &r.Digest, &r.Environment, &r.Tenant, &r.RevokedBy, &r.RevokedAt, &r.Reason); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

// tenantClause is TenantApplies in SQL; the tenant asked about is bound as $3.
const tenantClause = `(tenant = '' OR $3 = '' OR tenant = $3)`

func (s *SQLStore) IsRevoked(digest, env string) (bool, error) {
	return s.IsRevokedFor(digest, env, "")
}

func (s *SQLStore) IsRevokedFor(digest, env, tenant string) (bool, error) {
	var count int
	query := `SELECT COUNT(*) FROM revocations WHERE digest = $1 AND (environment = '' OR environment = $2) AND ` + tenantClause
	err := s.db.QueryRow(query, digest, env, tenant).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *SQLStore) Quarantine(q Quarantine) error {
	if q.ID == "" {
		q.ID = newID("quar")
	}
	if q.QuarantinedAt.IsZero() {
		q.QuarantinedAt = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDigest(tx, q.Digest); err != nil {
		return err
	}
	if err := pgAppendEventsTx(tx, quarantineEvent(q)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO quarantines (id, digest, environment, tenant, quarantined_by, quarantined_at, reason, incident_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, q.ID, q.Digest, q.Environment, q.Tenant, q.QuarantinedBy, q.QuarantinedAt.UTC(), q.Reason, q.IncidentID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) GetQuarantines(env string) ([]Quarantine, error) {
	var rows *sql.Rows
	var err error
	if env == "" {
		rows, err = s.db.Query("SELECT id, digest, environment, tenant, quarantined_by, quarantined_at, COALESCE(reason, ''), COALESCE(incident_id, '') FROM quarantines ORDER BY quarantined_at ASC")
	} else {
		rows, err = s.db.Query("SELECT id, digest, environment, tenant, quarantined_by, quarantined_at, COALESCE(reason, ''), COALESCE(incident_id, '') FROM quarantines WHERE environment = '' OR environment = $1 ORDER BY quarantined_at ASC", env)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Quarantine
	for rows.Next() {
		var q Quarantine
		if err := rows.Scan(&q.ID, &q.Digest, &q.Environment, &q.Tenant, &q.QuarantinedBy, &q.QuarantinedAt, &q.Reason, &q.IncidentID); err != nil {
			return nil, err
		}
		list = append(list, q)
	}
	return list, rows.Err()
}

func (s *SQLStore) IsQuarantined(digest, env string) (bool, error) {
	return s.IsQuarantinedFor(digest, env, "")
}

func (s *SQLStore) IsQuarantinedFor(digest, env, tenant string) (bool, error) {
	var count int
	query := `SELECT COUNT(*) FROM quarantines WHERE digest = $1 AND (environment = '' OR environment = $2) AND ` + tenantClause
	err := s.db.QueryRow(query, digest, env, tenant).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *SQLStore) Unquarantine(id string) error { return s.UnquarantineFor(id, "") }

func (s *SQLStore) UnquarantineFor(id, tenant string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// lock the ledger first, then read what will be lifted, so the events name exactly the rows deleted in this transaction
	if _, _, err := pgLedgerHeadTx(tx); err != nil {
		return err
	}
	rows, err := tx.Query("SELECT id, digest, environment, tenant FROM quarantines WHERE (id = $1 OR digest = $1) AND ($2 = '' OR tenant = $2) ORDER BY quarantined_at ASC, id ASC", id, tenant)
	if err != nil {
		return err
	}
	var lifted []revfeed.Event
	now := time.Now()
	for rows.Next() {
		var q Quarantine
		if err := rows.Scan(&q.ID, &q.Digest, &q.Environment, &q.Tenant); err != nil {
			rows.Close()
			return err
		}
		lifted = append(lifted, unquarantineEvent(q, now))
	}
	rows.Close()
	if err := pgAppendEventsTx(tx, lifted...); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM quarantines WHERE (id = $1 OR digest = $1) AND ($2 = '' OR tenant = $2)", id, tenant); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) Backup() ([]byte, error) {
	decs, err := s.GetDecisions()
	if err != nil {
		return nil, err
	}
	proms, err := s.GetPromotions("")
	if err != nil {
		return nil, err
	}
	revs, err := s.GetRevocations("")
	if err != nil {
		return nil, err
	}
	quars, err := s.GetQuarantines("")
	if err != nil {
		return nil, err
	}
	auths, cons, err := s.exportAuthorizations()
	if err != nil {
		return nil, err
	}
	evs, err := s.exportEvents()
	if err != nil {
		return nil, err
	}
	backup := BackupData{
		RevocationEvents: evs,
		SchemaVersion:    "1.0.0",
		ExportedAt:       time.Now().UTC(),
		Decisions:        decs,
		Promotions:       proms,
		Revocations:      revs,
		Quarantines:      quars,
		Authorizations:   auths,
		Consumptions:     cons,
	}
	return json.MarshalIndent(backup, "", "  ")
}

func (s *SQLStore) Restore(data []byte) error {
	var backup BackupData
	if err := json.Unmarshal(data, &backup); err != nil {
		return fmt.Errorf("unmarshal backup: %w", err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec("TRUNCATE consumption_log; DELETE FROM authorization_consumptions; DELETE FROM execution_authorizations; DELETE FROM decisions; DELETE FROM promotions; DELETE FROM revocations; DELETE FROM quarantines;"); err != nil {
		return err
	}
	for _, d := range backup.Decisions {
		b, _ := json.Marshal(d)
		if _, err := tx.Exec("INSERT INTO decisions (decision_id, schema_version, decision, subject_name, subject_version, subject_digest, environment, policy_name, policy_digest, evaluated_at, data) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)", d.DecisionID, d.SchemaVersion, d.Decision, d.Subject.Name, d.Subject.Version, d.Subject.Digest, d.Environment, d.PolicyName, d.PolicyDigest, d.EvaluatedAt.UTC(), string(b)); err != nil {
			return err
		}
	}
	for _, p := range backup.Promotions {
		if _, err := tx.Exec("INSERT INTO promotions (id, decision_id, digest, environment, tenant, promoted_by, promoted_at, reason) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)", p.ID, p.DecisionID, p.Digest, p.Environment, p.Tenant, p.PromotedBy, p.PromotedAt.UTC(), p.Reason); err != nil {
			return err
		}
	}
	for _, r := range backup.Revocations {
		if _, err := tx.Exec("INSERT INTO revocations (id, digest, environment, tenant, revoked_by, revoked_at, reason) VALUES ($1, $2, $3, $4, $5, $6, $7)", r.ID, r.Digest, r.Environment, r.Tenant, r.RevokedBy, r.RevokedAt.UTC(), r.Reason); err != nil {
			return err
		}
	}
	for _, q := range backup.Quarantines {
		if _, err := tx.Exec("INSERT INTO quarantines (id, digest, environment, tenant, quarantined_by, quarantined_at, reason, incident_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)", q.ID, q.Digest, q.Environment, q.Tenant, q.QuarantinedBy, q.QuarantinedAt.UTC(), q.Reason, q.IncidentID); err != nil {
			return err
		}
	}
	if err := restoreAuthorizations(tx, backup); err != nil {
		return err
	}
	if err := restoreEvents(tx, backup.RevocationEvents); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) exportAuthorizations() ([]Authorization, []Consumption, error) {
	rows, err := s.db.Query(authSelect + " ORDER BY issued_at ASC")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var auths []Authorization
	for rows.Next() {
		a, err := scanAuth(rows)
		if err != nil {
			return nil, nil, err
		}
		auths = append(auths, a)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	crows, err := s.db.Query(`SELECT authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by, completed_at, result, receipt_digest FROM authorization_consumptions ORDER BY consumed_at ASC`)
	if err != nil {
		return nil, nil, err
	}
	defer crows.Close()
	var cons []Consumption
	for crows.Next() {
		var c Consumption
		var completed sql.NullTime
		var result, receipt sql.NullString
		if err := crows.Scan(&c.AuthorizationID, &c.AttemptID, &c.RunID, &c.UseNumber, &c.ConsumedAt, &c.ConsumedBy, &completed, &result, &receipt); err != nil {
			return nil, nil, err
		}
		c.ConsumedAt = c.ConsumedAt.UTC()
		if completed.Valid {
			t := completed.Time.UTC()
			c.CompletedAt = &t
		}
		c.Result, c.ReceiptDigest = result.String, receipt.String
		cons = append(cons, c)
	}
	return auths, cons, crows.Err()
}

func restoreAuthorizations(tx *sql.Tx, b BackupData) error {
	for _, a := range b.Authorizations {
		cmds, _ := json.Marshal(a.Commands)
		if _, err := tx.Exec(`INSERT INTO execution_authorizations (id, decision_id, artifact_digest, environment, tenant, run_id, task_id, commands, max_uses, issued_at, expires_at, issued_by, envelope)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, a.ID, a.DecisionID, a.ArtifactDigest, a.Environment, a.Tenant, a.RunID, a.TaskID, string(cmds), a.MaxUses, a.IssuedAt.UTC(), a.ExpiresAt.UTC(), a.IssuedBy, string(a.Envelope)); err != nil {
			return err
		}
	}
	for _, c := range b.Consumptions {
		var completed any
		if c.CompletedAt != nil {
			completed = c.CompletedAt.UTC()
		}
		if _, err := tx.Exec(`INSERT INTO authorization_consumptions (authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by, completed_at, result, receipt_digest) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			c.AuthorizationID, c.AttemptID, c.RunID, c.UseNumber, c.ConsumedAt.UTC(), c.ConsumedBy, completed, c.Result, c.ReceiptDigest); err != nil {
			return err
		}
	}
	// The restored consumptions start a fresh chain under the current epoch. Anchors written before the restore no longer match it, which is the
	// point: run `skgate store bump-epoch` after a restore (docs/STORE_INTEGRITY.md).
	ep, err := readEpoch(tx)
	if err != nil {
		return err
	}
	cons := append([]Consumption(nil), b.Consumptions...)
	sort.SliceStable(cons, func(i, j int) bool {
		if !cons[i].ConsumedAt.Equal(cons[j].ConsumedAt) {
			return cons[i].ConsumedAt.Before(cons[j].ConsumedAt)
		}
		return cons[i].UseNumber < cons[j].UseNumber
	})
	for _, c := range cons {
		if _, err := appendChain(tx, ep.Epoch, c); err != nil {
			return err
		}
	}
	return nil
}
