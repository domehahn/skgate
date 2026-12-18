package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/domehahn/skgate/pkg/revfeed"
)

// pgLedgerHeadTx locks the revocation ledger for the rest of tx (writers serialise; readers outside tx are not blocked) and returns its head,
// seeding it from the existing records the first time. Callers append BEFORE they insert or delete the record, inside the same transaction.
func pgLedgerHeadTx(tx *sql.Tx) (uint64, string, error) {
	if _, err := tx.Exec("LOCK TABLE revocation_events IN EXCLUSIVE MODE"); err != nil {
		return 0, "", err
	}
	var seq uint64
	var hash string
	err := tx.QueryRow("SELECT seq, hash FROM revocation_events ORDER BY seq DESC LIMIT 1").Scan(&seq, &hash)
	if err == nil {
		return seq, hash, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	var seed []revfeed.Event
	rows, err := tx.Query("SELECT id, digest, environment, tenant, revoked_at FROM revocations ORDER BY revoked_at ASC, id ASC")
	if err != nil {
		return 0, "", err
	}
	for rows.Next() {
		var r Revocation
		if err := rows.Scan(&r.ID, &r.Digest, &r.Environment, &r.Tenant, &r.RevokedAt); err != nil {
			rows.Close()
			return 0, "", err
		}
		seed = append(seed, revokeEvent(r))
	}
	rows.Close()
	rows, err = tx.Query("SELECT id, digest, environment, tenant, quarantined_at FROM quarantines ORDER BY quarantined_at ASC, id ASC")
	if err != nil {
		return 0, "", err
	}
	for rows.Next() {
		var q Quarantine
		if err := rows.Scan(&q.ID, &q.Digest, &q.Environment, &q.Tenant, &q.QuarantinedAt); err != nil {
			rows.Close()
			return 0, "", err
		}
		seed = append(seed, quarantineEvent(q))
	}
	rows.Close()
	chained := revfeed.Chain(0, "", seed)
	if err := pgInsertEvents(tx, chained); err != nil {
		return 0, "", err
	}
	if len(chained) == 0 {
		return 0, "", nil
	}
	last := chained[len(chained)-1]
	return last.Sequence, last.Hash, nil
}

func pgInsertEvents(tx *sql.Tx, evs []revfeed.Event) error {
	for _, e := range evs {
		if _, err := tx.Exec(`INSERT INTO revocation_events (seq, action, identifier, environment, tenant, record_id, at, prev_hash, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			int64(e.Sequence), e.Action, e.Identifier, e.Environment, e.Tenant, e.RecordID, e.At, e.Prev, e.Hash); err != nil {
			return err
		}
	}
	return nil
}

// pgAppendEventsTx appends events to the ledger inside tx.
func pgAppendEventsTx(tx *sql.Tx, evs ...revfeed.Event) error {
	if len(evs) == 0 {
		return nil
	}
	seq, hash, err := pgLedgerHeadTx(tx)
	if err != nil {
		return err
	}
	return pgInsertEvents(tx, revfeed.Chain(seq, hash, evs))
}

func scanEvents(rows *sql.Rows) ([]revfeed.Event, error) {
	defer rows.Close()
	var out []revfeed.Event
	for rows.Next() {
		var e revfeed.Event
		var seq int64
		if err := rows.Scan(&seq, &e.Action, &e.Identifier, &e.Environment, &e.Tenant, &e.RecordID, &e.At, &e.Prev, &e.Hash); err != nil {
			return nil, err
		}
		e.Sequence = uint64(seq)
		out = append(out, e)
	}
	return out, rows.Err()
}

const eventColumns = "seq, action, identifier, environment, tenant, record_id, at, prev_hash, hash"

func (s *SQLStore) RevocationFeed(since uint64, limit int) (FeedPage, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return FeedPage{}, err
	}
	defer func() { _ = tx.Rollback() }()
	head, headHash, err := pgLedgerHeadTx(tx) // may seed; holds the ledger lock so the page is consistent with the head
	if err != nil {
		return FeedPage{}, err
	}
	if since > head {
		return FeedPage{}, ErrFeedAhead
	}
	p := FeedPage{Head: head, HeadHash: headHash}
	if since > 0 {
		if err := tx.QueryRow("SELECT hash FROM revocation_events WHERE seq = $1", int64(since)).Scan(&p.SinceHash); err != nil {
			return FeedPage{}, fmt.Errorf("%w: revocation ledger has no event %d: %v", ErrIntegrity, since, err)
		}
	}
	if limit <= 0 || limit > revfeed.MaxPage {
		limit = revfeed.MaxPage
	}
	rows, err := tx.Query("SELECT "+eventColumns+" FROM revocation_events WHERE seq > $1 ORDER BY seq ASC LIMIT $2", int64(since), limit)
	if err != nil {
		return FeedPage{}, err
	}
	evs, err := scanEvents(rows)
	if err != nil {
		return FeedPage{}, err
	}
	// the page must chain onto SinceHash, gap-free: a ledger edited behind skgate's back is an integrity failure, not a feed
	prev := p.SinceHash
	for i, e := range evs {
		if e.Sequence != since+uint64(i)+1 || e.Prev != prev || revfeed.EventHash(e) != e.Hash {
			return FeedPage{}, fmt.Errorf("%w: revocation ledger broken at sequence %d", ErrIntegrity, since+uint64(i)+1)
		}
		prev = e.Hash
	}
	p.Events = evs
	return p, tx.Commit()
}

func (s *SQLStore) exportEvents() ([]revfeed.Event, error) {
	rows, err := s.db.Query("SELECT " + eventColumns + " FROM revocation_events ORDER BY seq ASC")
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

func restoreEvents(tx *sql.Tx, evs []revfeed.Event) error {
	if err := checkChain(evs); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM revocation_events"); err != nil {
		return err
	}
	return pgInsertEvents(tx, evs)
}
