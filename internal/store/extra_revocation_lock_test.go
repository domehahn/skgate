package store

import (
	"errors"
	"testing"
	"time"
)

// The consume takes the advisory lock of every extra identifier before it reads the ledger. A revocation transaction that holds the lock of the evidence
// key and has not committed yet therefore blocks the consume, and once it commits the consume sees it: there is no window between check and spend.
func TestPostgresConsumeWaitsForAnOpenRevocationOfTheEvidenceKey(t *testing.T) {
	st, _ := postgresBackend().open(t)
	db := st.(*SQLStore).db
	if _, _, err := st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDigest(tx, "key:ev-lock"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		c := in("a1", "run-1", "attempt-0000000000000001")
		c.ExtraRevocationIDs = []string{"key:ev-lock"}
		_, err := st.ConsumeAuthorization(c)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the consume did not wait for the open revocation of its evidence key (returned %v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := tx.Exec(`INSERT INTO revocations (id, digest, environment, revoked_by, revoked_at, reason) VALUES ('rev-lock', 'key:ev-lock', '', 't', now(), 'race')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("after the revocation committed the consume must be refused: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the consume never returned")
	}
}

// Quarantine counts like revocation, for the digest and for the extra identifiers.
func TestConsumeRefusedWhenAnExtraIdentifierIsQuarantined(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		if _, _, err := st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		if err := st.Quarantine(Quarantine{Digest: "key:ev-q", QuarantinedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		c := in("a1", "run-1", "attempt-0000000000000001")
		c.ExtraRevocationIDs = []string{"key:ev-q"}
		if _, err := st.ConsumeAuthorization(c); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("consume with a quarantined key: %v", err)
		}
	})
}
