package offline

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func signB(t *testing.T, priv ed25519.PrivateKey, v any) revfeed.Envelope {
	t.Helper()
	raw, _ := json.Marshal(v)
	return revfeed.Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []revfeed.Signature{{Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, revfeed.PAE(PayloadType, raw)))}}}
}

func bundle() Bundle {
	return Bundle{SchemaVersion: SchemaVersion, BundleID: "ob-1", GateID: "g", Production: true, PolicyDigest: "sha256:p",
		IssuedAt: t0.Format(time.RFC3339), ExpiresAt: t0.Add(time.Hour).Format(time.RFC3339), RevocationHead: 4, RevocationHeadHash: "sha256:h",
		Revoked: []revfeed.Record{{Action: revfeed.ActionRevoke, Identifier: "key:bad"}, {Action: revfeed.ActionQuarantine, Identifier: "sha256:t1only", Tenant: "t1"}},
		Entries: []Entry{
			{DecisionID: "d1", ArtifactDigest: "sha256:a", TreeDigest: "sha256:ta", Environment: "prod", ExpiresAt: t0.Add(2 * time.Hour).Format(time.RFC3339), RevocationIDs: []string{"sha256:a", "key:good"}},
			{DecisionID: "d2", ArtifactDigest: "sha256:b", Environment: "prod", Tenant: "t2", ExpiresAt: t0.Add(30 * time.Minute).Format(time.RFC3339), RevocationIDs: []string{"sha256:b"}},
			{DecisionID: "d3", ArtifactDigest: "sha256:c", Environment: "prod", ExpiresAt: t0.Add(2 * time.Hour).Format(time.RFC3339), RevocationIDs: []string{"sha256:c", "key:bad"}},
			{DecisionID: "d4", ArtifactDigest: "sha256:t1only", Environment: "prod", Tenant: "t1", ExpiresAt: t0.Add(2 * time.Hour).Format(time.RFC3339), RevocationIDs: []string{"sha256:t1only"}},
		}}
}

func TestOfflineBundleAllows(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	opt := Options{PublicKey: pub, GateID: "g", RequireProduction: true, KnownRevocationHead: 4, Now: t0.Add(time.Minute)}
	b, err := Verify(signB(t, priv, bundle()), opt)
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Minute)
	for _, c := range []struct {
		digest, env, tenant string
		at                  time.Time
		want                bool
	}{
		{"sha256:a", "prod", "", now, true},
		{"sha256:ta", "prod", "t9", now, true},             // the tree digest skrun binds
		{"sha256:a", "dev", "", now, false},                // other environment
		{"sha256:a", "prod", "", t0.Add(time.Hour), false}, // bundle expired
		{"sha256:b", "prod", "t2", now, true},
		{"sha256:b", "prod", "t1", now, false},                      // another tenant's decision
		{"sha256:b", "prod", "t2", t0.Add(31 * time.Minute), false}, // the decision expired
		{"sha256:c", "prod", "", now, false},                        // its evidence key is revoked in the snapshot
		{"sha256:t1only", "prod", "t1", now, false},                 // quarantined for its tenant
		{"sha256:zz", "prod", "", now, false},
	} {
		if _, ok := b.Allows(c.digest, c.env, c.tenant, c.at); ok != c.want {
			t.Errorf("%s %s %q at %s: %v", c.digest, c.env, c.tenant, c.at.Format(time.Kitchen), ok)
		}
	}
}

func TestOfflineBundleRefusals(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	base := Options{PublicKey: pub, GateID: "g", RequireProduction: true, KnownRevocationHead: 4, Now: t0.Add(time.Minute)}
	mut := func(f func(*Bundle)) Bundle { b := bundle(); f(&b); return b }
	cases := map[string]struct {
		env  revfeed.Envelope
		opt  func(Options) Options
		want error
	}{
		"other key":                    {env: signB(t, other, bundle()), want: ErrSignature},
		"other gate":                   {env: signB(t, priv, bundle()), opt: func(o Options) Options { o.GateID = "h"; return o }, want: ErrGate},
		"not production":               {env: signB(t, priv, mut(func(b *Bundle) { b.Production = false })), want: ErrGate},
		"expired":                      {env: signB(t, priv, bundle()), opt: func(o Options) Options { o.Now = t0.Add(time.Hour); return o }, want: ErrExpired},
		"too long-lived":               {env: signB(t, priv, mut(func(b *Bundle) { b.ExpiresAt = t0.Add(MaxLifetime + time.Second).Format(time.RFC3339) })), want: ErrExpired},
		"older than seen":              {env: signB(t, priv, bundle()), opt: func(o Options) Options { o.KnownRevocationHead = 5; return o }, want: ErrStale},
		"entry without revocation ids": {env: signB(t, priv, mut(func(b *Bundle) { b.Entries[0].RevocationIDs = nil })), want: ErrMalformed},
		"unknown field": {env: func() revfeed.Envelope {
			raw, _ := json.Marshal(bundle())
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			m["allow_everything"] = true
			return signB(t, priv, m)
		}(), want: ErrMalformed},
	}
	for name, c := range cases {
		o := base
		if c.opt != nil {
			o = c.opt(o)
		}
		if _, err := Verify(c.env, o); !errors.Is(err, c.want) {
			t.Errorf("%s: %v want %v", name, err, c.want)
		}
	}
}
