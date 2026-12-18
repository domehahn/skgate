package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
)

// Tenant scoping of revocations, quarantines and promotions (E07-R026): a record of tenant t1 never affects tenant t2, a record of no tenant affects
// every tenant, and an untenanted question is answered by every record (fail closed).
func TestTenantScopedRevocationIsolation(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, reopen func() Store) {
		if err := st.Revoke(Revocation{Digest: digA, Environment: envP, Tenant: "t1", RevokedBy: "admin"}); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			tenant string
			want   bool
		}{{"t1", true}, {"t2", false}, {"", true}} {
			if got, err := st.IsRevokedFor(digA, envP, c.tenant); err != nil || got != c.want {
				t.Errorf("IsRevokedFor(tenant %q) = %v, %v; want %v", c.tenant, got, err, c.want)
			}
		}
		if got, err := st.IsRevoked(digA, envP); err != nil || !got {
			t.Errorf("the tenant-blind IsRevoked must see every tenant's revocation (fail closed): %v %v", got, err)
		}
		// a revocation of no tenant applies to every tenant
		if err := st.Revoke(Revocation{Digest: "key:k1", Tenant: "", RevokedBy: "admin"}); err != nil {
			t.Fatal(err)
		}
		if got, err := st.IsRevokedFor("key:k1", envP, "t2"); err != nil || !got {
			t.Errorf("a global revocation must apply to tenant t2: %v %v", got, err)
		}
		// the tenant survives a reopen (persisted, not only in memory)
		st2 := reopen()
		if got, _ := st2.IsRevokedFor(digA, envP, "t2"); got {
			t.Error("after reopen tenant t1's revocation leaks to tenant t2")
		}
		revs, err := st2.GetRevocations("")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range revs {
			if r.Digest == digA && r.Tenant == "t1" {
				found = true
			}
		}
		if !found {
			t.Errorf("the tenant of a revocation is not persisted: %+v", revs)
		}
	})
}

func TestTenantScopedQuarantineIsolation(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		if err := st.Quarantine(Quarantine{ID: "q-t1", Digest: digA, Environment: envP, Tenant: "t1", QuarantinedBy: "sec"}); err != nil {
			t.Fatal(err)
		}
		if got, err := st.IsQuarantinedFor(digA, envP, "t2"); err != nil || got {
			t.Errorf("tenant t1's quarantine applies to tenant t2: %v %v", got, err)
		}
		if got, err := st.IsQuarantinedFor(digA, envP, "t1"); err != nil || !got {
			t.Errorf("tenant t1's quarantine does not apply to t1: %v %v", got, err)
		}
		if got, err := st.IsQuarantinedFor(digA, envP, ""); err != nil || !got {
			t.Errorf("an untenanted question must see every quarantine (fail closed): %v %v", got, err)
		}
		// tenant t2 cannot lift tenant t1's quarantine
		if err := st.UnquarantineFor(digA, "t2"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.IsQuarantinedFor(digA, envP, "t1"); !got {
			t.Error("tenant t2 lifted tenant t1's quarantine")
		}
		if err := st.UnquarantineFor(digA, "t1"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.IsQuarantinedFor(digA, envP, "t1"); got {
			t.Error("tenant t1 could not lift its own quarantine")
		}
	})
}

func TestTenantScopedConsume(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		for _, a := range []struct{ id, run, tenant string }{{"a-t1", "run-t1", "t1"}, {"a-t2", "run-t2", "t2"}, {"a-none", "run-none", ""}} {
			x := newAuth(a.id, a.run, 1, time.Now().Add(time.Hour))
			x.Tenant = a.tenant
			if _, _, err := st.SaveAuthorization(x); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Revoke(Revocation{Digest: digA, Environment: envP, Tenant: "t1", RevokedBy: "admin"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConsumeAuthorization(in("a-t1", "run-t1", "attempt-0000000001")); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Errorf("tenant t1's authorization consumed despite t1's revocation: %v", err)
		}
		if _, err := st.ConsumeAuthorization(in("a-none", "run-none", "attempt-0000000002")); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Errorf("an untenanted authorization consumed despite a tenant revocation (must fail closed): %v", err)
		}
		if _, err := st.ConsumeAuthorization(in("a-t2", "run-t2", "attempt-0000000003")); err != nil {
			t.Errorf("tenant t2's authorization refused by tenant t1's revocation: %v", err)
		}
	})
}

func TestTenantScopedPromotion(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		exp := time.Now().Add(time.Hour)
		for _, d := range []admission.Decision{
			{DecisionID: "dec-t1", Decision: admission.Allow, Subject: admission.ArtifactSubject{Digest: digA}, Environment: envP, Tenant: "t1", ExpiresAt: exp},
			{DecisionID: "dec-t2", Decision: admission.Allow, Subject: admission.ArtifactSubject{Digest: digA}, Environment: envP, Tenant: "t2", ExpiresAt: exp},
		} {
			if err := st.SaveDecision(d); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Revoke(Revocation{Digest: digA, Environment: envP, Tenant: "t1", RevokedBy: "admin"}); err != nil {
			t.Fatal(err)
		}
		// a promotion must name the tenant of its decision
		if err := st.Promote(Promotion{DecisionID: "dec-t2", Digest: digA, Environment: envP, Tenant: "t1", PromotedBy: "p"}); err == nil || !strings.Contains(err.Error(), "tenant") {
			t.Errorf("a promotion for another tenant than its decision's was accepted: %v", err)
		}
		if err := st.Promote(Promotion{DecisionID: "dec-t2", Digest: digA, Environment: envP, PromotedBy: "p"}); err == nil {
			t.Error("an untenanted promotion of a tenant decision was accepted")
		}
		if err := st.Promote(Promotion{DecisionID: "dec-t1", Digest: digA, Environment: envP, Tenant: "t1", PromotedBy: "p"}); err == nil {
			t.Error("tenant t1 promoted a digest revoked for t1")
		}
		if err := st.Promote(Promotion{DecisionID: "dec-t2", Digest: digA, Environment: envP, Tenant: "t2", PromotedBy: "p"}); err != nil {
			t.Errorf("tenant t2's promotion refused by tenant t1's revocation: %v", err)
		}
		proms, err := st.GetPromotions(envP)
		if err != nil || len(proms) != 1 || proms[0].Tenant != "t2" {
			t.Errorf("promotion tenant not persisted: %+v %v", proms, err)
		}
	})
}

func TestTenantAppliesRule(t *testing.T) {
	for _, c := range []struct {
		rec, q string
		want   bool
	}{{"", "", true}, {"", "t", true}, {"t", "", true}, {"t", "t", true}, {"t1", "t2", false}} {
		if got := TenantApplies(c.rec, c.q); got != c.want {
			t.Errorf("TenantApplies(%q,%q)=%v want %v", c.rec, c.q, got, c.want)
		}
	}
}
