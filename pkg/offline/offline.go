// Package offline is the offline-decision bundle of skgate (E06-R026): an explicit, signed, time-bound set of admission decisions that a consumer
// may act on while it cannot reach the gate.
//
// A bundle is issued only when the policy enables it (policy.offline), only for signed ALLOW decisions that are valid, unrevoked and of the
// caller's tenant at issuance, and never for longer than policy.offline.max_ttl_seconds. It is a DSSE envelope signed with the decision key. It
// carries the revocation records in force at the head of the revocation ledger it was issued against (revfeed), so a consumer refuses a bundle
// older than the revocation state it has already seen, and refuses any entry whose artifact, evidence, key, evaluation or approval is revoked in
// the bundle's own snapshot.
//
// This package imports nothing from skgate's internal packages so that consumers can import it, or copy it, as it is.
package offline

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

const (
	// PayloadType is the DSSE payloadType of a signed offline bundle.
	PayloadType = "application/vnd.skgate.offline-bundle.v1+json"
	// SchemaVersion is the schema_version of a bundle.
	SchemaVersion = "skgate.offline-bundle/v1"
	// MaxLifetime is the hard ceiling of expires_at - issued_at, whatever the policy says.
	MaxLifetime = 7 * 24 * time.Hour
)

var (
	ErrSignature = errors.New("offline: the bundle is not signed by the gate's decision key")
	ErrMalformed = errors.New("offline: malformed bundle")
	ErrGate      = errors.New("offline: the bundle is for another gate or mode")
	ErrExpired   = errors.New("offline: the bundle is expired, not yet valid or too long-lived")
	ErrStale     = errors.New("offline: the bundle is older than the revocation state already known")
)

// Entry is one admitted decision. RevocationIDs are the ledger identifiers whose revocation invalidates it (the artifact digest, key:<evidence key>,
// evidence:<digest>, evaluation:<record digest>, approval:<digest>, key:<approver>). SignedDecision is the decision's signed v1.1 envelope (or v1
// when no v1.1 was signed), for a consumer that verifies decisions with its own decision verifier as well.
type Entry struct {
	DecisionID     string          `json:"decision_id"`
	ArtifactDigest string          `json:"artifact_digest"`
	TreeDigest     string          `json:"tree_digest,omitempty"`
	Environment    string          `json:"environment"`
	Tenant         string          `json:"tenant,omitempty"`
	PolicyDigest   string          `json:"policy_digest"`
	ExpiresAt      string          `json:"expires_at"`
	RevocationIDs  []string        `json:"revocation_ids"`
	SignedDecision json.RawMessage `json:"signed_decision"`
}

// Bundle is the signed content.
type Bundle struct {
	SchemaVersion      string           `json:"schema_version"`
	BundleID           string           `json:"bundle_id"`
	GateID             string           `json:"gate_id"`
	Production         bool             `json:"production"`
	PolicyDigest       string           `json:"policy_digest"`
	IssuedAt           string           `json:"issued_at"`
	ExpiresAt          string           `json:"expires_at"`
	RevocationHead     uint64           `json:"revocation_head"`
	RevocationHeadHash string           `json:"revocation_head_hash"`
	Revoked            []revfeed.Record `json:"revoked"`
	Entries            []Entry          `json:"entries"`
}

// Options are what the consumer expects.
type Options struct {
	PublicKey         ed25519.PublicKey
	GateID            string
	RequireProduction bool
	// KnownRevocationHead is the revocation-ledger sequence the consumer has already verified (revfeed.State.Head): an older bundle is refused.
	KnownRevocationHead uint64
	Now                 time.Time
}

// Verify checks a signed bundle and returns it.
func Verify(env revfeed.Envelope, opt Options) (Bundle, error) {
	if len(opt.PublicKey) != ed25519.PublicKeySize || opt.GateID == "" {
		return Bundle{}, fmt.Errorf("%w: public key and gate id are required", ErrMalformed)
	}
	if env.PayloadType != PayloadType {
		return Bundle{}, fmt.Errorf("%w: payload type %q", ErrMalformed, env.PayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: payload is not base64", ErrMalformed)
	}
	signed := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(opt.PublicKey, revfeed.PAE(env.PayloadType, raw), sig) {
			signed = true
			break
		}
	}
	if !signed {
		return Bundle{}, ErrSignature
	}
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Bundle{}, fmt.Errorf("%w: data after the bundle", ErrMalformed)
	}
	if b.SchemaVersion != SchemaVersion || b.BundleID == "" {
		return Bundle{}, fmt.Errorf("%w: schema %q", ErrMalformed, b.SchemaVersion)
	}
	if b.GateID != opt.GateID || (opt.RequireProduction && !b.Production) {
		return Bundle{}, fmt.Errorf("%w: gate %q production=%v", ErrGate, b.GateID, b.Production)
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	issued, err1 := time.Parse(time.RFC3339, b.IssuedAt)
	expires, err2 := time.Parse(time.RFC3339, b.ExpiresAt)
	switch {
	case err1 != nil || err2 != nil:
		return Bundle{}, fmt.Errorf("%w: issued_at/expires_at", ErrMalformed)
	case issued.After(now.Add(revfeed.MaxClockSkew)), !now.Before(expires), !expires.After(issued), expires.Sub(issued) > MaxLifetime:
		return Bundle{}, ErrExpired
	case b.RevocationHead < opt.KnownRevocationHead:
		return Bundle{}, fmt.Errorf("%w: bundle at revocation sequence %d, consumer at %d", ErrStale, b.RevocationHead, opt.KnownRevocationHead)
	}
	for _, e := range b.Entries {
		if e.DecisionID == "" || e.ArtifactDigest == "" || e.Environment == "" || len(e.RevocationIDs) == 0 {
			return Bundle{}, fmt.Errorf("%w: incomplete entry", ErrMalformed)
		}
		if _, err := time.Parse(time.RFC3339, e.ExpiresAt); err != nil {
			return Bundle{}, fmt.Errorf("%w: entry %s expires_at", ErrMalformed, e.DecisionID)
		}
	}
	return b, nil
}

// Allows returns the entry that admits digest (the artifact digest or the tree digest skrun binds) in env for tenant at now, if any. An entry of
// tenant t serves tenant t only; an untenanted entry serves every tenant. An entry is refused when it or the bundle has expired, or when any of its
// RevocationIDs is revoked or quarantined in the bundle's revocation snapshot (the State.Blocked rule of revfeed). Allows does not consult a live
// feed: a consumer that holds a newer revfeed.State must ALSO check it (state.Blocked) for every RevocationID.
func (b Bundle) Allows(digest, env, tenant string, now time.Time) (Entry, bool) {
	exp, err := time.Parse(time.RFC3339, b.ExpiresAt)
	if err != nil || !now.Before(exp) {
		return Entry{}, false
	}
	snap := revfeed.State{Records: map[string]revfeed.Record{}}
	for i, r := range b.Revoked {
		snap.Records[fmt.Sprint(i)] = r
	}
	for _, e := range b.Entries {
		if (e.ArtifactDigest != digest && (e.TreeDigest == "" || e.TreeDigest != digest)) || e.Environment != env || (e.Tenant != "" && e.Tenant != tenant) {
			continue
		}
		eexp, err := time.Parse(time.RFC3339, e.ExpiresAt)
		if err != nil || !now.Before(eexp) {
			continue
		}
		blocked := false
		for _, id := range e.RevocationIDs {
			if snap.Blocked(id, env, e.Tenant) {
				blocked = true
				break
			}
		}
		if !blocked {
			return e, true
		}
	}
	return Entry{}, false
}
