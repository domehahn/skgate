package store

import (
	"errors"
	"testing"
	"time"
)

// The identifiers of the evidence key and of the evidence are revoked in the same ledger and checked inside the consumption itself.
func TestConsumeRefusedWhenAnExtraIdentifierIsRevoked(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		if _, _, err := st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.SaveAuthorization(newAuth("a2", "run-2", 1, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		extra := []string{"key:ev-1", "evidence:sha256:" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}
		// nothing revoked: the extra identifiers do not matter
		c := in("a1", "run-1", "attempt-0000000000000001")
		c.ExtraRevocationIDs = extra
		if _, err := st.ConsumeAuthorization(c); err != nil {
			t.Fatal(err)
		}
		if err := st.Revoke(Revocation{Digest: "key:ev-1", RevokedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		// the revoked key refuses a consume that names it, and does not spend the use
		c2 := in("a2", "run-2", "attempt-0000000000000002")
		c2.ExtraRevocationIDs = extra
		if _, err := st.ConsumeAuthorization(c2); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("consume with a revoked key: %v", err)
		}
		// ...and an unrelated authorization (no extra identifiers named) is unaffected
		c3 := in("a2", "run-2", "attempt-0000000000000003")
		if _, err := st.ConsumeAuthorization(c3); err != nil {
			t.Fatalf("an authorization not tied to the key: %v", err)
		}
		// the evidence identifier works the same way
		if _, _, err := st.SaveAuthorization(newAuth("a3", "run-3", 1, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		if err := st.Revoke(Revocation{Digest: extra[1], RevokedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		c4 := in("a3", "run-3", "attempt-0000000000000004")
		c4.ExtraRevocationIDs = []string{extra[1]}
		if _, err := st.ConsumeAuthorization(c4); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("consume with revoked evidence: %v", err)
		}
	})
}
