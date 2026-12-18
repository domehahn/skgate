// Package revfeed is the signed revocation feed of skgate (GET /api/v1/revocations/feed) and its verifier.
//
// skgate is the revocation authority (decision D5). Every revocation, quarantine and lifted quarantine is an event in an append-only, hash-chained
// ledger with a gap-free sequence. The feed hands consumers (skvault, skwatch, skrun, skpm, ADP) the events after the sequence they already hold,
// signed with the decision key as a DSSE envelope. A consumer keeps a State (the sequence and hash it has verified up to, and the records in force)
// and Verify refuses a feed that would move it backwards (rollback), skip events (gap), continue another history (fork), is not signed by the
// gate's decision key, is for another gate, or is stale.
//
// This package imports nothing from skgate's internal packages so that consumers can import it, or copy it, as it is.
package revfeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

const (
	// PayloadType is the DSSE payloadType of a signed feed page.
	PayloadType = "application/vnd.skgate.revocation-feed.v1+json"
	// SchemaVersion is the schema_version of a feed page and the domain of the event hash.
	SchemaVersion = "skgate.revocation-feed/v1"
	// Freshness is the longest a feed page may be valid (expires_at - issued_at); a verifier refuses an expired page.
	Freshness = 5 * time.Minute
	// MaxClockSkew is the tolerance for an issued_at slightly in the future.
	MaxClockSkew = 30 * time.Second
	// MaxPage is the largest number of events skgate puts in one page.
	MaxPage = 500
)

// Actions of an event.
const (
	ActionRevoke       = "revoke"
	ActionQuarantine   = "quarantine"
	ActionUnquarantine = "unquarantine"
)

// Errors of Verify. Every one of them means: keep the state you have, do not trust the page, and treat the revocation state as unknown (fail closed).
var (
	ErrSignature = errors.New("revfeed: the feed is not signed by the gate's decision key")
	ErrMalformed = errors.New("revfeed: malformed feed")
	ErrGate      = errors.New("revfeed: the feed is for another gate or mode")
	ErrStale     = errors.New("revfeed: the feed is expired or not yet valid")
	ErrNonce     = errors.New("revfeed: the feed answers another request (nonce)")
	ErrRollback  = errors.New("revfeed: the feed would move the state backwards (rollback or replay)")
	ErrGap       = errors.New("revfeed: the feed skips events (gap)")
	ErrFork      = errors.New("revfeed: the feed continues another history (fork)")
)

// Event is one entry of the revocation ledger. Identifier is an artifact digest or a ledger identifier (key:<id>, evidence:<digest>,
// evaluation:<record digest>, approval:<digest>). Environment and Tenant scope it ("" = every environment / tenant). RecordID names the revocation
// or quarantine record; an unquarantine event names the quarantine record it lifts. At is RFC 3339 UTC. Prev is the Hash of the previous event
// ("" for sequence 1) and Hash is EventHash of this event.
type Event struct {
	Sequence    uint64 `json:"sequence"`
	Action      string `json:"action"`
	Identifier  string `json:"identifier"`
	Environment string `json:"environment,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
	RecordID    string `json:"record_id"`
	At          string `json:"at"`
	Prev        string `json:"prev"`
	Hash        string `json:"hash"`
}

// EventHash is "sha256:<hex>" over the netstring encoding ("<len>:<bytes>,") of, in order: SchemaVersion, the decimal sequence, action,
// identifier, environment, tenant, record_id, at and prev. Any language can recompute it without a canonical JSON encoder.
func EventHash(e Event) string {
	var b bytes.Buffer
	for _, f := range []string{SchemaVersion, strconv.FormatUint(e.Sequence, 10), e.Action, e.Identifier, e.Environment, e.Tenant, e.RecordID, e.At, e.Prev} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte(',')
	}
	sum := sha256.Sum256(b.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Chain sets Sequence, Prev and Hash of events so that they follow (seq, hash). It is what the ledger does when it appends.
func Chain(seq uint64, hash string, events []Event) []Event {
	out := make([]Event, len(events))
	for i, e := range events {
		seq++
		e.Sequence, e.Prev = seq, hash
		e.Hash = EventHash(e)
		hash = e.Hash
		out[i] = e
	}
	return out
}

// Feed is the signed content of one feed page. It carries the events Since+1 .. Through; Head and HeadHash are the ledger's head when the page
// was issued (Through < Head means: ask again from Through). SinceHash is the hash of event Since ("" for 0), which binds the page to the history
// the consumer already holds.
type Feed struct {
	SchemaVersion string  `json:"schema_version"`
	GateID        string  `json:"gate_id"`
	Production    bool    `json:"production"`
	Since         uint64  `json:"since"`
	SinceHash     string  `json:"since_hash"`
	Through       uint64  `json:"through"`
	Head          uint64  `json:"head"`
	HeadHash      string  `json:"head_hash"`
	Events        []Event `json:"events"`
	Nonce         string  `json:"nonce"`
	IssuedAt      string  `json:"issued_at"`
	ExpiresAt     string  `json:"expires_at"`
}

// Signature and Envelope are a DSSE envelope, field-compatible with skgate's signed decisions.
type Signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	Payload     string      `json:"payload"`
	PayloadType string      `json:"payloadType"`
	Signatures  []Signature `json:"signatures"`
}

// PAE is the DSSE pre-authentication encoding that the signature covers.
func PAE(payloadType string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))), payload...)
}

// Record is a revocation or quarantine in force.
type Record struct {
	Action      string `json:"action"`
	Identifier  string `json:"identifier"`
	Environment string `json:"environment,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
}

// State is what a consumer has verified: the gate, the sequence and hash it holds, and the records in force (by record id). The zero State (with
// GateID unset) accepts the gate named in Options and starts at sequence 0. Persist it after every successful Verify (SaveState).
type State struct {
	GateID   string            `json:"gate_id"`
	Head     uint64            `json:"head"`
	HeadHash string            `json:"head_hash"`
	Records  map[string]Record `json:"records"`
}

func applies(record, query string) bool { return record == "" || query == "" || record == query }

func (s State) holds(action, identifier, env, tenant string) bool {
	for _, r := range s.Records {
		if r.Action == action && r.Identifier == identifier && applies(r.Environment, env) && applies(r.Tenant, tenant) {
			return true
		}
	}
	return false
}

// Revoked reports a revocation of identifier in force for env and tenant. The rule is skgate's: a record of no environment / tenant applies to
// every one; a record of tenant t applies to t only; an untenanted question ("" tenant) is answered by every record (fail closed).
func (s State) Revoked(identifier, env, tenant string) bool {
	return s.holds(ActionRevoke, identifier, env, tenant)
}

// Quarantined reports a quarantine of identifier in force for env and tenant (same rule as Revoked).
func (s State) Quarantined(identifier, env, tenant string) bool {
	return s.holds(ActionQuarantine, identifier, env, tenant)
}

// Blocked is Revoked or Quarantined.
func (s State) Blocked(identifier, env, tenant string) bool {
	return s.Revoked(identifier, env, tenant) || s.Quarantined(identifier, env, tenant)
}

// Options are what the consumer expects of the feed.
type Options struct {
	// PublicKey is the gate's decision public key (the key that signs its decisions). Required.
	PublicKey ed25519.PublicKey
	// GateID is the gate the consumer follows. Required.
	GateID string
	// RequireProduction refuses a feed of a gate not running in production mode.
	RequireProduction bool
	// Nonce, when set, must be the nonce the page answers (the client sets it per request).
	Nonce string
	// Now is the verification time (default time.Now).
	Now time.Time
}

// Verify checks a signed feed page against the consumer's state and returns the next state and the page. On any error the returned state is the
// unchanged input: never persist anything from a refused page.
func Verify(env Envelope, st State, opt Options) (State, Feed, error) {
	if len(opt.PublicKey) != ed25519.PublicKeySize || opt.GateID == "" {
		return st, Feed{}, fmt.Errorf("%w: public key and gate id are required", ErrMalformed)
	}
	if st.GateID != "" && st.GateID != opt.GateID {
		return st, Feed{}, fmt.Errorf("%w: the state follows gate %q", ErrGate, st.GateID)
	}
	if env.PayloadType != PayloadType {
		return st, Feed{}, fmt.Errorf("%w: payload type %q", ErrMalformed, env.PayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return st, Feed{}, fmt.Errorf("%w: payload is not base64", ErrMalformed)
	}
	signed := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(opt.PublicKey, PAE(env.PayloadType, raw), sig) {
			signed = true
			break
		}
	}
	if !signed {
		return st, Feed{}, ErrSignature
	}
	var f Feed
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return st, Feed{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return st, Feed{}, fmt.Errorf("%w: data after the feed", ErrMalformed)
	}
	if f.SchemaVersion != SchemaVersion {
		return st, Feed{}, fmt.Errorf("%w: schema %q", ErrMalformed, f.SchemaVersion)
	}
	if f.GateID != opt.GateID || (opt.RequireProduction && !f.Production) {
		return st, Feed{}, fmt.Errorf("%w: gate %q production=%v", ErrGate, f.GateID, f.Production)
	}
	if opt.Nonce != "" && f.Nonce != opt.Nonce {
		return st, Feed{}, ErrNonce
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	issued, err1 := time.Parse(time.RFC3339, f.IssuedAt)
	expires, err2 := time.Parse(time.RFC3339, f.ExpiresAt)
	switch {
	case err1 != nil || err2 != nil:
		return st, Feed{}, fmt.Errorf("%w: issued_at/expires_at", ErrMalformed)
	case issued.After(now.Add(MaxClockSkew)), !now.Before(expires), expires.Sub(issued) > Freshness, !expires.After(issued):
		return st, Feed{}, ErrStale
	}
	// position: the page must continue exactly the history the consumer holds
	switch {
	case f.Since < st.Head || f.Head < st.Head:
		return st, Feed{}, fmt.Errorf("%w: page from %d (head %d), state at %d", ErrRollback, f.Since, f.Head, st.Head)
	case f.Since > st.Head:
		return st, Feed{}, fmt.Errorf("%w: page from %d, state at %d", ErrGap, f.Since, st.Head)
	case f.SinceHash != st.HeadHash:
		return st, Feed{}, fmt.Errorf("%w: page continues %q, state holds %q", ErrFork, f.SinceHash, st.HeadHash)
	case f.Through != f.Since+uint64(len(f.Events)) || f.Through > f.Head:
		return st, Feed{}, fmt.Errorf("%w: through %d with %d events from %d (head %d)", ErrGap, f.Through, len(f.Events), f.Since, f.Head)
	case f.Through < f.Head && len(f.Events) == 0:
		return st, Feed{}, fmt.Errorf("%w: an empty page behind the head", ErrGap)
	}
	next := State{GateID: opt.GateID, Head: st.Head, HeadHash: st.HeadHash, Records: make(map[string]Record, len(st.Records))}
	for k, v := range st.Records {
		next.Records[k] = v
	}
	for _, e := range f.Events {
		switch {
		case e.Sequence != next.Head+1:
			return st, Feed{}, fmt.Errorf("%w: event %d after %d", ErrGap, e.Sequence, next.Head)
		case e.Prev != next.HeadHash || EventHash(e) != e.Hash:
			return st, Feed{}, fmt.Errorf("%w: event %d does not chain", ErrFork, e.Sequence)
		case e.Identifier == "" || e.RecordID == "":
			return st, Feed{}, fmt.Errorf("%w: event %d has no identifier or record id", ErrMalformed, e.Sequence)
		}
		switch e.Action {
		case ActionRevoke, ActionQuarantine:
			next.Records[e.RecordID] = Record{Action: e.Action, Identifier: e.Identifier, Environment: e.Environment, Tenant: e.Tenant}
		case ActionUnquarantine:
			delete(next.Records, e.RecordID)
		default:
			return st, Feed{}, fmt.Errorf("%w: event %d has action %q", ErrMalformed, e.Sequence, e.Action)
		}
		next.Head, next.HeadHash = e.Sequence, e.Hash
	}
	if f.Through == f.Head && next.HeadHash != f.HeadHash {
		return st, Feed{}, fmt.Errorf("%w: head hash", ErrFork)
	}
	return next, f, nil
}

// Fold returns the records in force after events (applied in order from an empty ledger), keyed by record id. skgate uses it to snapshot the
// revocation state into an offline bundle.
func Fold(events []Event) map[string]Record {
	out := map[string]Record{}
	for _, e := range events {
		switch e.Action {
		case ActionRevoke, ActionQuarantine:
			out[e.RecordID] = Record{Action: e.Action, Identifier: e.Identifier, Environment: e.Environment, Tenant: e.Tenant}
		case ActionUnquarantine:
			delete(out, e.RecordID)
		}
	}
	return out
}
