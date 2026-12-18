package store

import (
	"database/sql"
	"fmt"
)

type Migration struct {
	Version int
	Name    string
	SQL     string
}

var migrations = []Migration{
	{
		Version: 1,
		Name:    "initial_schema",
		SQL: `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS decisions (
    decision_id VARCHAR(128) PRIMARY KEY,
    schema_version VARCHAR(32) NOT NULL,
    decision VARCHAR(64) NOT NULL,
    subject_name VARCHAR(256) NOT NULL,
    subject_version VARCHAR(64) NOT NULL,
    subject_digest VARCHAR(128) NOT NULL,
    environment VARCHAR(64) NOT NULL,
    policy_name VARCHAR(256) NOT NULL,
    policy_digest VARCHAR(128) NOT NULL,
    evaluated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS promotions (
    id VARCHAR(128) PRIMARY KEY,
    decision_id VARCHAR(128),
    digest VARCHAR(128) NOT NULL,
    environment VARCHAR(64) NOT NULL,
    promoted_by VARCHAR(256) NOT NULL,
    promoted_at TIMESTAMP WITH TIME ZONE NOT NULL,
    reason TEXT
);

CREATE TABLE IF NOT EXISTS revocations (
    id VARCHAR(128) PRIMARY KEY,
    digest VARCHAR(128) NOT NULL,
    environment VARCHAR(64) NOT NULL,
    revoked_by VARCHAR(256) NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE NOT NULL,
    reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_decisions_subject_digest ON decisions(subject_digest);
CREATE INDEX IF NOT EXISTS idx_promotions_digest ON promotions(digest, environment);
CREATE INDEX IF NOT EXISTS idx_revocations_digest ON revocations(digest, environment);
`,
	},
	{
		Version: 2,
		Name:    "quarantines_schema",
		SQL: `
CREATE TABLE IF NOT EXISTS quarantines (
    id VARCHAR(128) PRIMARY KEY,
    digest VARCHAR(128) NOT NULL,
    environment VARCHAR(64) NOT NULL,
    quarantined_by VARCHAR(256) NOT NULL,
    quarantined_at TIMESTAMP WITH TIME ZONE NOT NULL,
    reason TEXT,
    incident_id VARCHAR(128)
);

CREATE INDEX IF NOT EXISTS idx_quarantines_digest ON quarantines(digest, environment);
`,
	},
	{
		Version: 3,
		Name:    "execution_authorizations",
		SQL: `
CREATE TABLE IF NOT EXISTS execution_authorizations (
    id VARCHAR(128) PRIMARY KEY,
    decision_id VARCHAR(128) NOT NULL,
    artifact_digest VARCHAR(128) NOT NULL,
    environment VARCHAR(64) NOT NULL,
    tenant VARCHAR(128) NOT NULL DEFAULT '',
    run_id VARCHAR(256) NOT NULL,
    task_id VARCHAR(256) NOT NULL DEFAULT '',
    commands TEXT NOT NULL,
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
    issued_at TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    issued_by VARCHAR(256) NOT NULL,
    envelope TEXT NOT NULL,
    CONSTRAINT execution_authorizations_one_per_run UNIQUE (tenant, environment, run_id)
);

CREATE TABLE IF NOT EXISTS authorization_consumptions (
    authorization_id VARCHAR(128) NOT NULL,
    attempt_id VARCHAR(256) NOT NULL,
    run_id VARCHAR(256) NOT NULL,
    use_number INTEGER NOT NULL CHECK (use_number >= 1),
    consumed_at TIMESTAMP WITH TIME ZONE NOT NULL,
    consumed_by VARCHAR(256) NOT NULL,
    completed_at TIMESTAMP WITH TIME ZONE,
    result VARCHAR(64),
    receipt_digest VARCHAR(128),
    PRIMARY KEY (authorization_id, attempt_id),
    CONSTRAINT authorization_consumptions_unique_use UNIQUE (authorization_id, use_number)
);

CREATE INDEX IF NOT EXISTS idx_execution_authorizations_decision ON execution_authorizations(decision_id);
`,
	},
	{
		// The tamper-evident consumption log and the signed store epoch (docs/STORE_INTEGRITY.md).
		Version: 4,
		Name:    "consumption_chain_and_epoch",
		SQL: `
CREATE TABLE IF NOT EXISTS consumption_log (
    seq BIGINT PRIMARY KEY CHECK (seq >= 1),
    epoch BIGINT NOT NULL,
    authorization_id VARCHAR(128) NOT NULL,
    attempt_id VARCHAR(256) NOT NULL,
    run_id VARCHAR(256) NOT NULL,
    use_number INTEGER NOT NULL,
    consumed_at TIMESTAMP WITH TIME ZONE NOT NULL,
    consumed_by VARCHAR(256) NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL UNIQUE,
    CONSTRAINT consumption_log_one_per_attempt UNIQUE (authorization_id, attempt_id)
);

CREATE TABLE IF NOT EXISTS store_epoch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    effective_at TIMESTAMP WITH TIME ZONE NOT NULL,
    key_id VARCHAR(128) NOT NULL,
    signature TEXT NOT NULL
);

-- Appending is the only normal operation. The trigger turns an accidental UPDATE or DELETE (a bug, a careless operator, a restricted role)
-- into an error. A database administrator can drop it, which is why the chain is anchored outside the database.
CREATE OR REPLACE FUNCTION consumption_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'consumption_log is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS consumption_log_no_change ON consumption_log;
CREATE TRIGGER consumption_log_no_change BEFORE UPDATE OR DELETE ON consumption_log
    FOR EACH ROW EXECUTE FUNCTION consumption_log_append_only();
`,
	},
	{
		// Tenant scoping of revocations, quarantines and promotions (E07-R026). Existing rows get tenant '' (they apply to every tenant, as before).
		Version: 5,
		Name:    "tenant_scoped_revocations",
		SQL: `
ALTER TABLE revocations ADD COLUMN IF NOT EXISTS tenant VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE quarantines ADD COLUMN IF NOT EXISTS tenant VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE promotions ADD COLUMN IF NOT EXISTS tenant VARCHAR(128) NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_revocations_digest_tenant ON revocations(digest, environment, tenant);
CREATE INDEX IF NOT EXISTS idx_quarantines_digest_tenant ON quarantines(digest, environment, tenant);
`,
	},
	{
		Version: 6,
		Name:    "revocation_feed_ledger",
		SQL: `
CREATE TABLE IF NOT EXISTS revocation_events (
    seq BIGINT PRIMARY KEY CHECK (seq > 0),
    action VARCHAR(32) NOT NULL,
    identifier VARCHAR(512) NOT NULL,
    environment VARCHAR(64) NOT NULL DEFAULT '',
    tenant VARCHAR(128) NOT NULL DEFAULT '',
    record_id VARCHAR(128) NOT NULL,
    at VARCHAR(64) NOT NULL,
    prev_hash VARCHAR(80) NOT NULL,
    hash VARCHAR(80) NOT NULL UNIQUE
);
`,
	},
}

// Migrate applies the pending migrations. Every migration runs in its own transaction under a PostgreSQL advisory lock, so replicas that start
// at the same time do not race, and schema_migrations is created first: asking an absent table for the applied versions would abort the whole
// transaction ("current transaction is aborted") and make every fresh installation fail.
func Migrate(db *sql.DB) error {
	for _, m := range migrations {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec("SELECT pg_advisory_xact_lock(7240001)"); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d (%s): lock: %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP)`); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d (%s): schema_migrations: %w", m.Version, m.Name, err)
		}
		var count int
		if err := tx.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = $1", m.Version).Scan(&count); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d (%s): read applied versions: %w", m.Version, m.Name, err)
		}
		if count > 0 {
			_ = tx.Rollback()
			continue
		}
		if _, err := tx.Exec(m.SQL); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d (%s) failed: %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations (version) VALUES ($1)", m.Version); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d failed: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
