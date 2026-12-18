package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

func mustFeed(t *testing.T, st Store, since uint64, limit int) FeedPage {
	t.Helper()
	p, err := st.RevocationFeed(since, limit)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Revoke, Quarantine and Unquarantine append to a gap-free, hash-chained ledger that survives a reopen.
func TestRevocationLedgerAppendsEveryChange(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, reopen func() Store) {
		if p := mustFeed(t, st, 0, 0); p.Head != 0 || len(p.Events) != 0 || p.HeadHash != "" {
			t.Fatalf("empty ledger: %+v", p)
		}
		if err := st.Revoke(Revocation{ID: "rev-1", Digest: digA, Environment: envP, Tenant: "t1", RevokedBy: "a"}); err != nil {
			t.Fatal(err)
		}
		if err := st.Quarantine(Quarantine{ID: "q-1", Digest: "key:k1", QuarantinedBy: "s"}); err != nil {
			t.Fatal(err)
		}
		if err := st.UnquarantineFor("key:k1", ""); err != nil {
			t.Fatal(err)
		}
		if err := st.UnquarantineFor("key:none", ""); err != nil { // lifts nothing: no event
			t.Fatal(err)
		}
		p := mustFeed(t, reopen(), 0, 0)
		if p.Head != 3 || len(p.Events) != 3 || p.HeadHash != p.Events[2].Hash {
			t.Fatalf("ledger: %+v", p)
		}
		want := []struct{ action, id, rec, tenant string }{{revfeed.ActionRevoke, digA, "rev-1", "t1"}, {revfeed.ActionQuarantine, "key:k1", "q-1", ""}, {revfeed.ActionUnquarantine, "key:k1", "q-1", ""}}
		prev := ""
		for i, e := range p.Events {
			if e.Sequence != uint64(i+1) || e.Action != want[i].action || e.Identifier != want[i].id || e.RecordID != want[i].rec || e.Tenant != want[i].tenant ||
				e.Prev != prev || revfeed.EventHash(e) != e.Hash {
				t.Errorf("event %d: %+v", i+1, e)
			}
			prev = e.Hash
		}
		// a page after 1 continues event 1, limited
		p2 := mustFeed(t, st, 1, 1)
		if p2.SinceHash != p.Events[0].Hash || len(p2.Events) != 1 || p2.Events[0].Sequence != 2 || p2.Head != 3 {
			t.Errorf("page: %+v", p2)
		}
		if _, err := st.RevocationFeed(4, 0); !errors.Is(err, ErrFeedAhead) {
			t.Errorf("beyond the head: %v", err)
		}
	})
}

// A ledger created before the feed existed is seeded from the records in force, once.
func TestRevocationLedgerSeedsFromExistingRecords(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, reopen func() Store) {
		// records written as an older skgate wrote them: without events
		switch s := st.(type) {
		case *FileStore:
			_ = appendNDJSON(s.revocations, Revocation{ID: "old-rev", Digest: digA, RevokedBy: "a", RevokedAt: time.Now().UTC()})
			_ = appendNDJSON(s.quarantines, Quarantine{ID: "old-q", Digest: "key:k", QuarantinedBy: "s", QuarantinedAt: time.Now().UTC()})
		case *SQLStore:
			if _, err := s.db.Exec(`INSERT INTO revocations (id, digest, environment, tenant, revoked_by, revoked_at, reason) VALUES ('old-rev', $1, '', '', 'a', now(), '')`, digA); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`INSERT INTO quarantines (id, digest, environment, tenant, quarantined_by, quarantined_at, reason, incident_id) VALUES ('old-q', 'key:k', '', '', 's', now(), '', '')`); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Revoke(Revocation{ID: "new-rev", Digest: "key:x", RevokedBy: "a"}); err != nil {
			t.Fatal(err)
		}
		p := mustFeed(t, reopen(), 0, 0)
		if p.Head != 3 || p.Events[0].RecordID != "old-rev" || p.Events[1].RecordID != "old-q" || p.Events[2].RecordID != "new-rev" {
			t.Fatalf("seeded ledger: %+v", p.Events)
		}
		if p2 := mustFeed(t, reopen(), 0, 0); p2.HeadHash != p.HeadHash {
			t.Fatal("seeding ran twice")
		}
	})
}

// Backup carries the ledger and Restore puts it back exactly; a tampered ledger in a backup is refused.
func TestRevocationLedgerBackupRestore(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		for _, id := range []string{"r1", "r2"} {
			if err := st.Revoke(Revocation{ID: id, Digest: "key:" + id, RevokedBy: "a"}); err != nil {
				t.Fatal(err)
			}
		}
		before := mustFeed(t, st, 0, 0)
		b, err := st.Backup()
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Revoke(Revocation{ID: "r3", Digest: "key:r3", RevokedBy: "a"}); err != nil {
			t.Fatal(err)
		}
		if err := st.Restore(b); err != nil {
			t.Fatal(err)
		}
		after := mustFeed(t, st, 0, 0)
		if after.Head != 2 || after.HeadHash != before.HeadHash {
			t.Fatalf("restored ledger: %+v vs %+v", after, before)
		}
		// a consumer that had seen r3 (sequence 3) now asks beyond the head: refused, never "nothing new"
		if _, err := st.RevocationFeed(3, 0); !errors.Is(err, ErrFeedAhead) {
			t.Errorf("after restore: %v", err)
		}
		tampered := []byte(string(b))
		var bd BackupData
		if err := json.Unmarshal(tampered, &bd); err != nil {
			t.Fatal(err)
		}
		bd.RevocationEvents[0].Identifier = "key:forged"
		raw, _ := json.Marshal(bd)
		if err := st.Restore(raw); !errors.Is(err, ErrIntegrity) {
			t.Errorf("a tampered ledger was restored: %v", err)
		}
	})
}
