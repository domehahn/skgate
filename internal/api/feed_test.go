package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/pkg/revfeed"
)

// A consumer follows the gate with pkg/revfeed: it sees every revocation and quarantine in order, signed by the decision key, and refuses a
// gate whose ledger went backwards.
func TestRevocationFeedEndToEnd(t *testing.T) {
	f := newTenantFixture(t)
	f.s.evaluator = f.s.evaluator.WithGateID("gate-feed")
	srv := httptest.NewServer(f.s.Handler())
	defer srv.Close()
	c := revfeed.Client{BaseURL: srv.URL, Token: adminTok, Options: revfeed.Options{PublicKey: f.signer.PublicKey(), GateID: "gate-feed", RequireProduction: true}}

	st, err := c.Sync(context.Background(), revfeed.State{})
	if err != nil || st.Head != 0 {
		t.Fatalf("empty feed: %+v %v", st, err)
	}
	backup, err := f.s.store.Backup()
	if err != nil {
		t.Fatal(err)
	}
	for _, rq := range []struct {
		path, tok string
		body      map[string]any
	}{
		{"/api/v1/revocations", adminTok, map[string]any{"digest": digestA, "environment": "prod"}},
		{"/api/v1/revocations", f.t1, map[string]any{"digest": "approval:sha256:" + "11111111111111111111111111111111111111111111111111111111111111aa"}},
		{"/api/v1/quarantines", adminTok, map[string]any{"digest": "key:ev-9"}},
	} {
		if rr := do(f.s, "POST", rq.path, rq.tok, rq.body); rr.Code != 201 {
			t.Fatalf("%s: %d", rq.path, rr.Code)
		}
	}
	if rr := do(f.s, "DELETE", "/api/v1/quarantines?id=key:ev-9", adminTok, nil); rr.Code != 200 {
		t.Fatal(rr.Code)
	}
	st, err = c.Sync(context.Background(), st)
	if err != nil || st.Head != 4 {
		t.Fatalf("sync: %+v %v", st, err)
	}
	if !st.Revoked(digestA, "prod", "t2") || st.Revoked(digestA, "dev", "") || st.Quarantined("key:ev-9", "prod", "") {
		t.Errorf("records: %+v", st.Records)
	}
	appr := "approval:sha256:11111111111111111111111111111111111111111111111111111111111111aa"
	if !st.Revoked(appr, "prod", "t1") || st.Revoked(appr, "prod", "t2") {
		t.Errorf("tenant-scoped approval revocation: %+v", st.Records)
	}

	// the wrong key, gate or mode is refused
	for name, o := range map[string]revfeed.Options{
		"other gate": {PublicKey: f.signer.PublicKey(), GateID: "gate-other"},
		"other key":  {PublicKey: make([]byte, 32), GateID: "gate-feed"},
	} {
		cc := c
		cc.Options = o
		if _, err := cc.Sync(context.Background(), revfeed.State{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}

	// restore of an older backup: the gate's ledger is behind the consumer, which refuses it and keeps its state
	if err := f.s.store.Restore(backup); err != nil {
		t.Fatal(err)
	}
	got, err := c.Sync(context.Background(), st)
	if !errors.Is(err, revfeed.ErrRollback) || got.Head != 4 {
		t.Errorf("after rollback: %+v %v", got.Head, err)
	}
}

func TestRevocationFeedRefusals(t *testing.T) {
	f := newTenantFixture(t)
	if rr := do(f.s, "GET", "/api/v1/revocations/feed?since=0", adminTok, nil); rr.Code != 400 {
		t.Errorf("no nonce: %d", rr.Code)
	}
	if rr := do(f.s, "GET", "/api/v1/revocations/feed?since=x&nonce=nonce-0123456789abcdef", adminTok, nil); rr.Code != 400 {
		t.Errorf("bad since: %d", rr.Code)
	}
	if rr := do(f.s, "GET", "/api/v1/revocations/feed?since=0&nonce=nonce-0123456789abcdef", f.t1, nil); rr.Code != 403 {
		t.Errorf("tenant-bound caller: %d", rr.Code)
	}
	if rr := do(f.s, "GET", "/api/v1/revocations/feed?since=7&nonce=nonce-0123456789abcdef", adminTok, nil); rr.Code != 409 {
		t.Errorf("beyond the head: %d", rr.Code)
	}
	if rr := do(f.s, "GET", "/api/v1/revocations/feed?since=0&nonce=nonce-0123456789abcdef", "", nil); rr.Code != 401 {
		t.Errorf("anonymous: %d", rr.Code)
	}
	f.s.evaluator = admission.New(f.s.evaluator.Policy) // no decision key
	if rr := do(f.s, "GET", "/api/v1/revocations/feed?since=0&nonce=nonce-0123456789abcdef", adminTok, nil); rr.Code != 503 {
		t.Errorf("no decision key: %d", rr.Code)
	}
}
