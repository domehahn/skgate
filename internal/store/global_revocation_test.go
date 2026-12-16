package store

import "testing"

// A revocation or quarantine without an environment applies to every environment. The file store used to filter by the queried environment first
// and so ignored it in IsRevoked/IsQuarantined (fail open for admission, status and issuance), while consume honoured it.
func TestGlobalRevocationAndQuarantineApplyToEveryEnvironment(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		dg := "sha256:" + "9999999999999999999999999999999999999999999999999999999999999999"
		if err := st.Revoke(Revocation{Digest: dg, RevokedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		for _, env := range []string{"production", "assurance-eval"} {
			if r, err := st.IsRevoked(dg, env); err != nil || !r {
				t.Fatalf("env %s: revoked=%v err=%v, want revoked", env, r, err)
			}
		}
		dq := "sha256:" + "8888888888888888888888888888888888888888888888888888888888888888"
		if err := st.Quarantine(Quarantine{Digest: dq, QuarantinedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		for _, env := range []string{"production", "assurance-eval"} {
			if q, err := st.IsQuarantined(dq, env); err != nil || !q {
				t.Fatalf("env %s: quarantined=%v err=%v, want quarantined", env, q, err)
			}
		}
		if r, _ := st.IsRevoked("sha256:"+"7777777777777777777777777777777777777777777777777777777777777777", "production"); r {
			t.Fatal("an unrelated digest is revoked")
		}
	})
}
