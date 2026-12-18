package store

import (
	"errors"
	"fmt"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

// FeedPage is a slice of the revocation ledger: the events after a sequence, with the head of the ledger and the hash of the event the slice
// continues (SinceHash, "" for sequence 0).
type FeedPage struct {
	Events    []revfeed.Event
	SinceHash string
	Head      uint64
	HeadHash  string
}

// ErrFeedAhead is returned for a sequence beyond the head of the ledger: the consumer holds a history this ledger does not have (a restore or a
// replaced store). It is answered 409 and a verifier treats it as a rollback.
var ErrFeedAhead = errors.New("store: the requested sequence is beyond the head of the revocation ledger")

func feedTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func revokeEvent(r Revocation) revfeed.Event {
	return revfeed.Event{Action: revfeed.ActionRevoke, Identifier: r.Digest, Environment: r.Environment, Tenant: r.Tenant, RecordID: r.ID, At: feedTime(r.RevokedAt)}
}

func quarantineEvent(q Quarantine) revfeed.Event {
	return revfeed.Event{Action: revfeed.ActionQuarantine, Identifier: q.Digest, Environment: q.Environment, Tenant: q.Tenant, RecordID: q.ID, At: feedTime(q.QuarantinedAt)}
}

func unquarantineEvent(q Quarantine, at time.Time) revfeed.Event {
	return revfeed.Event{Action: revfeed.ActionUnquarantine, Identifier: q.Digest, Environment: q.Environment, Tenant: q.Tenant, RecordID: q.ID, At: feedTime(at)}
}

// seedEvents are the events of a ledger that existed before the feed (or of a backup without events): every revocation, then every quarantine in
// force, in their stored order.
func seedEvents(revs []Revocation, quars []Quarantine) []revfeed.Event {
	var out []revfeed.Event
	for _, r := range revs {
		out = append(out, revokeEvent(r))
	}
	for _, q := range quars {
		out = append(out, quarantineEvent(q))
	}
	return out
}

// page cuts the chained events after since (at most limit) out of the whole ledger.
func page(all []revfeed.Event, since uint64, limit int) (FeedPage, error) {
	head := uint64(len(all))
	if since > head {
		return FeedPage{}, ErrFeedAhead
	}
	p := FeedPage{Head: head}
	if head > 0 {
		p.HeadHash = all[head-1].Hash
	}
	if since > 0 {
		p.SinceHash = all[since-1].Hash
	}
	end := head
	if limit > 0 && since+uint64(limit) < end {
		end = since + uint64(limit)
	}
	p.Events = append([]revfeed.Event{}, all[since:end]...)
	return p, nil
}

// checkChain verifies a whole ledger: gap-free sequence from 1 and an unbroken hash chain.
func checkChain(all []revfeed.Event) error {
	prev := ""
	for i, e := range all {
		if e.Sequence != uint64(i+1) || e.Prev != prev || revfeed.EventHash(e) != e.Hash {
			return fmt.Errorf("%w: revocation ledger broken at sequence %d", ErrIntegrity, i+1)
		}
		prev = e.Hash
	}
	return nil
}

// ledgerLocked reads the whole ledger of a file store, seeding it from the existing records the first time. The caller holds lockWrite.
func (fs *FileStore) ledgerLocked() ([]revfeed.Event, error) {
	all, err := readNDJSON[revfeed.Event](fs.events)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		revs, err := readNDJSON[Revocation](fs.revocations)
		if err != nil {
			return nil, err
		}
		quars, err := readNDJSON[Quarantine](fs.quarantines)
		if err != nil {
			return nil, err
		}
		if seed := seedEvents(revs, quars); len(seed) > 0 {
			all = revfeed.Chain(0, "", seed)
			if err := rewriteNDJSON(fs.events, all); err != nil {
				return nil, err
			}
		}
	}
	return all, checkChain(all)
}

// appendEventsLocked appends events to the ledger of a file store. The caller holds lockWrite and appends BEFORE it changes the record, so a
// crash in between leaves the feed announcing a revocation the store lacks (over-revocation), never the reverse.
func (fs *FileStore) appendEventsLocked(evs ...revfeed.Event) error {
	if len(evs) == 0 {
		return nil
	}
	all, err := fs.ledgerLocked()
	if err != nil {
		return err
	}
	head, hash := uint64(len(all)), ""
	if head > 0 {
		hash = all[head-1].Hash
	}
	for _, e := range revfeed.Chain(head, hash, evs) {
		if err := appendNDJSON(fs.events, e); err != nil {
			return err
		}
	}
	return nil
}

func (fs *FileStore) RevocationFeed(since uint64, limit int) (FeedPage, error) {
	unlock, err := fs.lockWrite() // exclusive: the first read may seed the ledger
	if err != nil {
		return FeedPage{}, err
	}
	defer unlock()
	all, err := fs.ledgerLocked()
	if err != nil {
		return FeedPage{}, err
	}
	return page(all, since, limit)
}
