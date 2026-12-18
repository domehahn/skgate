package revfeed

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type ledger struct {
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	events []Event
}

func newLedger(t *testing.T) *ledger {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader) // generated per test: no key material in the source
	if err != nil {
		t.Fatal(err)
	}
	return &ledger{priv: priv, pub: pub}
}

func (l *ledger) add(evs ...Event) {
	var seq uint64
	hash := ""
	if n := len(l.events); n > 0 {
		seq, hash = l.events[n-1].Sequence, l.events[n-1].Hash
	}
	l.events = append(l.events, Chain(seq, hash, evs)...)
}

func (l *ledger) feed(since uint64, limit int) Feed {
	head := uint64(len(l.events))
	f := Feed{SchemaVersion: SchemaVersion, GateID: "gate-a", Production: true, Since: since, Head: head, Nonce: "nonce-0123456789",
		IssuedAt: t0.Format(time.RFC3339), ExpiresAt: t0.Add(Freshness).Format(time.RFC3339), Events: []Event{}}
	if head > 0 {
		f.HeadHash = l.events[head-1].Hash
	}
	if since > 0 {
		f.SinceHash = l.events[since-1].Hash
	}
	end := head
	if limit > 0 && since+uint64(limit) < end {
		end = since + uint64(limit)
	}
	f.Events = append(f.Events, l.events[since:end]...)
	f.Through = end
	return f
}

func sign(t *testing.T, priv ed25519.PrivateKey, v any) Envelope {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []Signature{{KeyID: "k", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, PAE(PayloadType, raw)))}}}
}

func (l *ledger) opts() Options {
	return Options{PublicKey: l.pub, GateID: "gate-a", RequireProduction: true, Nonce: "nonce-0123456789", Now: t0.Add(time.Minute)}
}

func ev(action, id, rec string) Event {
	return Event{Action: action, Identifier: id, RecordID: rec, At: t0.Format(time.RFC3339)}
}

func TestVerifyFollowsTheLedger(t *testing.T) {
	l := newLedger(t)
	l.add(ev(ActionRevoke, "sha256:aa", "rev-1"), Event{Action: ActionQuarantine, Identifier: "sha256:bb", Tenant: "t1", RecordID: "q-1", At: t0.Format(time.RFC3339)})
	st, f, err := Verify(sign(t, l.priv, l.feed(0, 0)), State{}, l.opts())
	if err != nil || st.Head != 2 || f.Through != 2 || st.GateID != "gate-a" {
		t.Fatalf("%+v %v", st, err)
	}
	if !st.Revoked("sha256:aa", "prod", "t9") || !st.Quarantined("sha256:bb", "prod", "t1") || st.Quarantined("sha256:bb", "prod", "t2") ||
		!st.Quarantined("sha256:bb", "prod", "") || st.Revoked("sha256:bb", "prod", "t1") || !st.Blocked("sha256:bb", "", "t1") {
		t.Fatalf("records: %+v", st.Records)
	}
	// an empty page at the head keeps the state
	st2, _, err := Verify(sign(t, l.priv, l.feed(2, 0)), st, l.opts())
	if err != nil || st2.Head != 2 {
		t.Fatalf("empty page: %+v %v", st2, err)
	}
	// an unquarantine lifts the quarantine record
	l.add(Event{Action: ActionUnquarantine, Identifier: "sha256:bb", Tenant: "t1", RecordID: "q-1", At: t0.Format(time.RFC3339)})
	st3, _, err := Verify(sign(t, l.priv, l.feed(2, 0)), st2, l.opts())
	if err != nil || st3.Head != 3 || st3.Quarantined("sha256:bb", "prod", "t1") || !st3.Revoked("sha256:aa", "prod", "") {
		t.Fatalf("after unquarantine: %+v %v", st3, err)
	}
	// the input state is never mutated
	if !st2.Quarantined("sha256:bb", "prod", "t1") {
		t.Fatal("Verify mutated the input state")
	}
}

func TestVerifyPagesUntilTheHead(t *testing.T) {
	l := newLedger(t)
	for i := 0; i < 5; i++ {
		l.add(ev(ActionRevoke, fmt.Sprintf("key:k%d", i), fmt.Sprintf("rev-%d", i)))
	}
	st := State{}
	var err error
	var f Feed
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("did not reach the head")
		}
		st, f, err = Verify(sign(t, l.priv, l.feed(st.Head, 2)), st, l.opts())
		if err != nil {
			t.Fatal(err)
		}
		if f.Through == f.Head {
			break
		}
	}
	if st.Head != 5 || !st.Revoked("key:k4", "x", "") {
		t.Fatalf("%+v", st)
	}
}

func TestVerifyRefusals(t *testing.T) {
	l := newLedger(t)
	l.add(ev(ActionRevoke, "sha256:aa", "rev-1"), ev(ActionRevoke, "sha256:bb", "rev-2"), ev(ActionRevoke, "sha256:cc", "rev-3"))
	at2, _, err := Verify(sign(t, l.priv, l.feed(0, 2)), State{}, l.opts())
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other := newLedger(t) // another history of the same length
	other.priv = l.priv
	other.add(ev(ActionRevoke, "sha256:aa", "rev-1"), ev(ActionRevoke, "sha256:XX", "rev-2"), ev(ActionRevoke, "sha256:cc", "rev-3"))

	cases := map[string]struct {
		env  func() Envelope
		st   State
		opt  func(Options) Options
		want error
	}{
		"wrong key":       {env: func() Envelope { return sign(t, otherKey, l.feed(2, 0)) }, st: at2, want: ErrSignature},
		"rollback replay": {env: func() Envelope { return sign(t, l.priv, l.feed(0, 0)) }, st: at2, want: ErrRollback},
		"rollback head": {env: func() Envelope {
			f := l.feed(2, 0)
			f.Events, f.Through, f.Head = []Event{}, 2, 1
			return sign(t, l.priv, f)
		}, st: at2, want: ErrRollback},
		"gap ahead": {env: func() Envelope { return sign(t, l.priv, l.feed(2, 0)) }, st: State{GateID: "gate-a", Head: 1, HeadHash: l.events[0].Hash}, want: ErrGap},
		"gap inside": {env: func() Envelope {
			f := l.feed(0, 0)
			f.Events = []Event{f.Events[0], f.Events[2]}
			f.Through = 2
			return sign(t, l.priv, f)
		}, st: State{}, want: ErrGap},
		"through lies": {env: func() Envelope {
			f := l.feed(2, 0)
			f.Through = 3
			f.Events = []Event{}
			return sign(t, l.priv, f)
		}, st: at2, want: ErrGap},
		"empty behind head": {env: func() Envelope {
			f := l.feed(2, 0)
			f.Events, f.Through = []Event{}, 2
			return sign(t, l.priv, f)
		}, st: at2, want: ErrGap},
		"fork since hash": {env: func() Envelope { return sign(t, other.priv, other.feed(2, 0)) }, st: at2, want: ErrFork},
		"fork head hash": {env: func() Envelope {
			f := l.feed(2, 0)
			f.HeadHash = other.events[2].Hash
			return sign(t, l.priv, f)
		}, st: at2, want: ErrFork},
		"tampered event": {env: func() Envelope {
			f := l.feed(2, 0)
			f.Events[0].Identifier = "sha256:dd"
			return sign(t, l.priv, f)
		}, st: at2, want: ErrFork},
		"tampered payload": {env: func() Envelope {
			e := sign(t, l.priv, l.feed(2, 0))
			raw, _ := base64.StdEncoding.DecodeString(e.Payload)
			e.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "gate-a", "gate-b", 1)))
			return e
		}, st: at2, want: ErrSignature},
		"expired":       {env: func() Envelope { return sign(t, l.priv, l.feed(2, 0)) }, st: at2, opt: func(o Options) Options { o.Now = t0.Add(Freshness); return o }, want: ErrStale},
		"future issued": {env: func() Envelope { return sign(t, l.priv, l.feed(2, 0)) }, st: at2, opt: func(o Options) Options { o.Now = t0.Add(-time.Hour); return o }, want: ErrStale},
		"long validity": {env: func() Envelope {
			f := l.feed(2, 0)
			f.ExpiresAt = t0.Add(time.Hour).Format(time.RFC3339)
			return sign(t, l.priv, f)
		}, st: at2, want: ErrStale},
		"nonce":           {env: func() Envelope { return sign(t, l.priv, l.feed(2, 0)) }, st: at2, opt: func(o Options) Options { o.Nonce = "another-nonce-000000"; return o }, want: ErrNonce},
		"other gate":      {env: func() Envelope { return sign(t, l.priv, l.feed(2, 0)) }, st: at2, opt: func(o Options) Options { o.GateID = "gate-b"; return o }, want: ErrGate},
		"state of a gate": {env: func() Envelope { return sign(t, l.priv, l.feed(2, 0)) }, st: State{GateID: "gate-z", Head: 2, HeadHash: at2.HeadHash}, want: ErrGate},
		"not production": {env: func() Envelope {
			f := l.feed(2, 0)
			f.Production = false
			return sign(t, l.priv, f)
		}, st: at2, want: ErrGate},
		"unknown field": {env: func() Envelope {
			b, _ := json.Marshal(l.feed(2, 0))
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			m["extra"] = true
			return sign(t, l.priv, m)
		}, st: at2, want: ErrMalformed},
		"payload type": {env: func() Envelope {
			e := sign(t, l.priv, l.feed(2, 0))
			e.PayloadType = "application/json"
			return e
		}, st: at2, want: ErrMalformed},
		"bad action": {env: func() Envelope {
			l2 := newLedger(t)
			l2.priv = l.priv
			l2.events = append([]Event{}, l.events[:2]...)
			l2.add(ev("delete-everything", "sha256:cc", "rev-3"))
			return sign(t, l.priv, l2.feed(2, 0))
		}, st: at2, want: ErrMalformed},
	}
	for name, c := range cases {
		opt := l.opts()
		if c.opt != nil {
			opt = c.opt(opt)
		}
		got, _, err := Verify(c.env(), c.st, opt)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
		if got.Head != c.st.Head || got.HeadHash != c.st.HeadHash {
			t.Errorf("%s: a refused page changed the state", name)
		}
	}
}

func TestEventHashIsStable(t *testing.T) {
	e := Event{Sequence: 1, Action: ActionRevoke, Identifier: "sha256:aa", RecordID: "rev-1", At: "2026-12-01T12:00:00Z"}
	h := EventHash(e)
	// field boundaries are length-prefixed: moving bytes between fields changes the hash
	e2 := e
	e2.Identifier, e2.Environment = "sha256:a", "a"
	if EventHash(e2) == h || !strings.HasPrefix(h, "sha256:") || len(h) != 71 {
		t.Fatalf("%s %s", h, EventHash(e2))
	}
	if EventHash(e) != h {
		t.Fatal("not deterministic")
	}
}

func TestStateFileRoundTrip(t *testing.T) {
	p := t.TempDir() + "/state.json"
	st, err := LoadState(p)
	if err != nil || st.Head != 0 || st.Records == nil {
		t.Fatalf("%+v %v", st, err)
	}
	st = State{GateID: "g", Head: 3, HeadHash: "sha256:x", Records: map[string]Record{"r": {Action: ActionRevoke, Identifier: "key:a"}}}
	if err := SaveState(p, st); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(p)
	if err != nil || got.Head != 3 || !got.Revoked("key:a", "", "") {
		t.Fatalf("%+v %v", got, err)
	}
}
