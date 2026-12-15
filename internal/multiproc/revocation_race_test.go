package multiproc

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Revoking the key that signed the evidence races with consumption over three real skgate processes on one PostgreSQL. The revocation check is made
// inside the critical section of the consumption (advisory locks of the key identifier and the digest), so there is no window: every consume that
// STARTS after the revocation returned is refused, no matter which process handles it, and every consume is either spent (200) or refused (403),
// never lost.
func TestKeyRevocationRacingWithConsumeHasNoWindow(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	ps := fx.cluster(t, 3, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), t.TempDir(), "")
	fx.evaluate(t, ps[0])

	const n = 60
	ids := make([]string, n)
	runs := make([]string, n)
	for i := 0; i < n; i++ {
		runs[i] = fmt.Sprintf("run-revrace-%d", i)
		ids[i] = fx.issue(t, ps[i%3], runs[i], 1)
	}
	lateRuns := []string{"run-revrace-late-0", "run-revrace-late-1", "run-revrace-late-2"}
	lateIDs := make([]string, 3)
	for i, r := range lateRuns {
		lateIDs[i] = fx.issue(t, ps[i], r, 1) // issued BEFORE the revocation: a later consume must still be refused
	}
	var revokedAt atomic.Int64 // unix nanoseconds at which the revoke request RETURNED (0: not yet)
	var spentAfter, refusedBefore, spent, refused atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			time.Sleep(time.Duration(i%20) * 3 * time.Millisecond) // spread the consumes over the revocation
			began := time.Now().UnixNano()
			a := consume(ps[i%3], ids[i], runs[i], attempt("revrace", i))
			ended := time.Now().UnixNano()
			rev := revokedAt.Load()
			switch {
			case a.Code == 200:
				spent.Add(1)
				if rev != 0 && began > rev {
					spentAfter.Add(1) // started after the revocation had returned and still succeeded: a window
				}
			case a.Code == 403 && a.ErrCode != "":
				refused.Add(1)
				if rev == 0 || ended < rev {
					refusedBefore.Add(1) // refused before any revocation returned: only possible if the revocation was already committed (fine) — counted for the report
				}
			default:
				t.Errorf("consume %d: unexpected answer %+v", i, a)
			}
		}(i)
	}
	close(start)
	// fire the revocation while the consumes are in flight: after about a quarter of them were spent, so that spent and refused consumes interleave
	for dl := time.Now().Add(20 * time.Second); spent.Load() < n/4 && time.Now().Before(dl); {
		time.Sleep(time.Millisecond)
	}
	code, body := call(ps[1], adminTok, "POST", "/api/v1/revocations", map[string]any{"digest": "key:evidence-key", "reason": "race test"})
	revokedAt.Store(time.Now().UnixNano())
	if code != 201 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	wg.Wait()
	if spentAfter.Load() != 0 {
		t.Fatalf("%d consumes that started after the revocation returned were spent: the revocation check is not atomic with the consumption", spentAfter.Load())
	}
	if spent.Load()+refused.Load() != n {
		t.Fatalf("spent %d + refused %d != %d", spent.Load(), refused.Load(), n)
	}
	// from now on nothing is spent, on any process
	for i := 0; i < 3; i++ {
		if a := consume(ps[i], lateIDs[i], lateRuns[i], attempt("late", i)); a.Code == 200 {
			t.Fatalf("process %d spent a consume after the revocation: %+v", i, a)
		}
	}
	// the consumptions recorded in the database are exactly the ones answered 200
	d := openDB(t, db)
	if got := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions"); got != int(spent.Load()) {
		t.Fatalf("%d consumption rows, %d consumes answered 200", got, spent.Load())
	}
	t.Logf("spent before the revocation: %d, refused: %d (of which already before the revoke request returned: %d)", spent.Load(), refused.Load(), refusedBefore.Load())
}
