package admission

import (
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/testutil"
)

// Version contract (skillspec docs/package-layout.md, Versioning): pre-releases only in explicitly authorized non-production environments.

func stagingFixture(t *testing.T, authorized ...string) fixture {
	fx := newFixture(t)
	fx.pol.Environments = []string{"production", "staging", "dev"}
	fx.pol.Assurance.PrereleaseEnvironments = authorized
	if err := fx.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	return fx
}

func versioned(fx fixture, env, version, signed string) EvaluationRequest {
	ev := testutil.Clean(subj, t0)
	ev.Subject.Name, ev.Subject.Version = "x", signed
	r := fx.req(ev)
	r.Environment, r.Subject.Version = env, version
	return r
}

func TestAPrereleaseIsAdmittedOnlyInAnAuthorizedNonProductionEnvironment(t *testing.T) {
	fx := stagingFixture(t, "staging")
	if d := fx.evaluate(versioned(fx, "staging", "1.4.0-rc.1", "1.4.0-rc.1"), "jwt:bob"); d.Decision != Allow {
		t.Fatalf("authorized staging: %s %v", d.Decision, d.Reasons)
	}
	if d := fx.evaluate(versioned(fx, "dev", "1.4.0-rc.1", "1.4.0-rc.1"), "jwt:bob"); !hasCode(d, "SKGATE-PRERELEASE-NOT-AUTHORIZED") {
		t.Fatalf("dev is not listed: %s %v", d.Decision, d.Reasons)
	}
	if d := fx.evaluate(versioned(fx, "production", "1.4.0-rc.1", "1.4.0-rc.1"), "jwt:bob"); !hasCode(d, "SKGATE-PRERELEASE-IN-PRODUCTION") {
		t.Fatalf("production: %s %v", d.Decision, d.Reasons)
	}
	// skillspec docs/prerelease.md 1.2: build metadata is refused everywhere (one version names one immutable artifact)
	if d := fx.evaluate(versioned(fx, "production", "1.4.0+build.7", "1.4.0+build.7"), "jwt:bob"); !hasCode(d, "SKGATE-SUBJECT-VERSION-INVALID") {
		t.Fatalf("build metadata must be refused: %s %v", d.Decision, d.Reasons)
	}
}

func TestAProductionServerNeverAdmitsAPrereleaseWhateverTheEnvironmentIsCalled(t *testing.T) {
	fx := stagingFixture(t, "staging")
	e := New(fx.pol).WithSigner(fx.signer)
	e.Now = func() time.Time { return t0 }
	e.Production = true
	if d := e.EvaluateAs(versioned(fx, "staging", "2.0.0-beta.1", "2.0.0-beta.1"), "jwt:bob"); !hasCode(d, "SKGATE-PRERELEASE-IN-PRODUCTION") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestTheSignedVersionDecidesAndAClaimedStableVersionIsAMismatch(t *testing.T) {
	fx := stagingFixture(t)
	d := fx.evaluate(versioned(fx, "production", "1.4.0", "1.4.0-rc.1"), "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SUBJECT-MISMATCH") {
		t.Fatalf("a pre-release must not pass as stable: %s %v", d.Decision, d.Reasons)
	}
	fx.pol.Assurance.RequireSignedVersion = true
	if d := fx.evaluate(versioned(fx, "production", "1.4.0", ""), "jwt:bob"); !hasCode(d, "SKGATE-SUBJECT-VERSION-UNSIGNED") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestVersionsThatAreNotSemVerOrMissingInProductionAreDenied(t *testing.T) {
	fx := stagingFixture(t)
	for _, v := range []string{"latest", "v1.2.3", "1.2"} {
		if d := fx.evaluate(versioned(fx, "staging", v, ""), "jwt:bob"); !hasCode(d, "SKGATE-SUBJECT-VERSION-INVALID") {
			t.Fatalf("%s: %s %v", v, d.Decision, d.Reasons)
		}
	}
	if d := fx.evaluate(versioned(fx, "production", "", ""), "jwt:bob"); !hasCode(d, "SKGATE-SUBJECT-VERSION-MISSING") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestThePolicyRefusesPrereleaseEnvironmentsThatAreProductionOrNotServed(t *testing.T) {
	fx := newFixture(t)
	p := fx.pol
	p.Environments = []string{"production", "staging"}
	for _, bad := range [][]string{{"production"}, {"prod"}, {"qa"}} {
		p.Assurance.PrereleaseEnvironments = bad
		if err := p.Validate(); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	p.Assurance.PrereleaseEnvironments = []string{"staging"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := p.ValidateProduction(); err == nil || !strings.Contains(err.Error(), "prerelease_environments") {
		t.Fatalf("production must refuse a policy that authorizes pre-releases: %v", err)
	}
}
