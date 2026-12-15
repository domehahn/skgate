package multiproc

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Several OS processes started at the same moment on an EMPTY database all come up (the migrations race on an advisory lock).
func TestProcessesStartingTogetherMigrateOnce(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	dsn := dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db)
	var ps []*proc
	for i := 0; i < 4; i++ {
		ps = append(ps, fx.newProc(t, fmt.Sprintf("p%d", i), extra{storageDSN: dsn}))
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(ps))
	for _, p := range ps {
		wg.Add(1)
		go func(p *proc) { defer wg.Done(); errs <- p.start() }(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	d := openDB(t, db)
	if n := countRows(t, d, "SELECT COUNT(*) FROM schema_migrations"); n != 4 {
		t.Fatalf("schema_migrations has %d rows, want 4", n)
	}
}

// The single-use guarantee over processes: many clients, several processes, one authorization: exactly one attempt wins.
func TestSingleUseAuthorizationIsConsumedOnceAcrossProcesses(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	anchors := t.TempDir()
	ps := fx.cluster(t, 3, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), anchors, "")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)

	const rounds, clients = 10, 30
	for r := 0; r < rounds; r++ {
		run := fmt.Sprintf("run-race-%d", r)
		id := fx.issue(t, ps[r%3], run, 1)
		// the authorization issued on one process is the same one on all (idempotent issue from another process)
		if id2 := fx.issue(t, ps[(r+1)%3], run, 1); id2 != id {
			t.Fatalf("issue on another process returned %s, want %s", id2, id)
		}
		var wins, consumedRefusals atomic.Int32
		var winner atomic.Value
		var wg sync.WaitGroup
		start := make(chan struct{})
		for c := 0; c < clients; c++ {
			wg.Add(1)
			go func(c int) {
				defer wg.Done()
				<-start
				a := consume(ps[c%3], id, run, attempt(fmt.Sprintf("race%d", r), c))
				switch {
				case a.Code == 200 && !a.Replay && a.Use == 1:
					wins.Add(1)
					winner.Store(attempt(fmt.Sprintf("race%d", r), c))
				case a.Code == 409 && a.ErrCode == "SKGATE-AUTHORIZATION-CONSUMED":
					consumedRefusals.Add(1)
				default:
					t.Errorf("client %d: unexpected answer %+v", c, a)
				}
			}(c)
		}
		close(start)
		wg.Wait()
		if wins.Load() != 1 || consumedRefusals.Load() != clients-1 {
			t.Fatalf("round %d: %d winners, %d refused of %d clients", r, wins.Load(), consumedRefusals.Load(), clients)
		}
		win := winner.Load().(string)
		if n := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions WHERE authorization_id = $1", id); n != 1 {
			t.Fatalf("round %d: %d consumption rows", r, n)
		}
		// idempotent retry of the winning attempt from EVERY process returns the same result
		for i, p := range ps {
			a := consume(p, id, run, win)
			if a.Code != 200 || !a.Replay || a.Use != 1 {
				t.Fatalf("retry of the winner on process %d: %+v", i, a)
			}
		}
		// another run id presenting this authorization is refused, another attempt is refused, on every process
		for i, p := range ps {
			if a := consume(p, id, run+"-other", attempt("other", i)); a.Code != 409 || a.ErrCode != "SKGATE-AUTHORIZATION-OTHER-RUN" {
				t.Fatalf("other run id on process %d: %+v", i, a)
			}
			if a := consume(p, id, run, attempt("late", i)); a.Code != 409 || a.ErrCode != "SKGATE-AUTHORIZATION-CONSUMED" {
				t.Fatalf("late attempt on process %d: %+v", i, a)
			}
		}
	}
	if n := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions"); n != rounds {
		t.Fatalf("%d consumptions for %d single-use authorizations", n, rounds)
	}
	if out, err := fx.verifyStore(db, []string{filepath.Join(anchors, "anchors-0.jsonl"), filepath.Join(anchors, "anchors-1.jsonl"), filepath.Join(anchors, "anchors-2.jsonl")}, 0); err != nil {
		t.Fatalf("store verify: %v\n%s", err, out)
	}
}

// max_uses = 3: exactly three distinct attempts win, whatever process they hit.
func TestMultiUseAuthorizationAcrossProcesses(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	ps := fx.cluster(t, 3, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), t.TempDir(), "")
	fx.evaluate(t, ps[0])
	id := fx.issue(t, ps[0], "run-multi", 3)
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for c := 0; c < 24; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			<-start
			if a := consume(ps[c%3], id, "run-multi", attempt("multi", c)); a.Code == 200 && !a.Replay {
				wins.Add(1)
			}
		}(c)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 3 {
		t.Fatalf("%d winners with max_uses=3", wins.Load())
	}
	if n := countRows(t, openDB(t, db), "SELECT COUNT(DISTINCT use_number) FROM authorization_consumptions WHERE authorization_id = $1", id); n != 3 {
		t.Fatalf("%d distinct use numbers", n)
	}
}

// kill -9 of skgate processes while clients consume: no authorization is consumed twice and none is lost. The invariant, per authorization:
// exactly one attempt id receives a success (first answer or replay), and it is the attempt id in the database.
func TestKillNineMidConsumeNeverDoubleConsumesNorLosesState(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	anchors := t.TempDir()
	ps := fx.cluster(t, 3, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), anchors, "")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)

	const rounds, clients = 8, 24
	for r := 0; r < rounds; r++ {
		run := fmt.Sprintf("run-kill-%d", r)
		id := fx.issue(t, ps[(r+1)%3], run, 1)
		victim := ps[r%3]
		var wg sync.WaitGroup
		start := make(chan struct{})
		var mu sync.Mutex
		successes := map[string]bool{}
		for c := 0; c < clients; c++ {
			wg.Add(1)
			go func(c int) {
				defer wg.Done()
				<-start
				at := attempt(fmt.Sprintf("kill%d", r), c)
				// the first try goes to the victim so that some requests are in flight when it dies; retries go round-robin over the live ones
				a := consume(victim, id, run, at)
				if !a.conclusive() {
					var live []*proc
					for _, p := range ps {
						if p != victim {
							live = append(live, p)
						}
					}
					a = consumeUntilConclusive(live, c, id, run, at, 30*time.Second)
				}
				if a.Code == 200 {
					mu.Lock()
					successes[at] = true
					mu.Unlock()
				} else if a.Code != 409 {
					t.Errorf("round %d client %d: no definitive answer: %+v", r, c, a)
				}
			}(c)
		}
		close(start)
		time.Sleep(time.Duration(2+r*3) * time.Millisecond) // a different moment each round
		victim.kill9()
		wg.Wait()
		var dbAttempt string
		n := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions WHERE authorization_id = $1", id)
		if n != 1 {
			t.Fatalf("round %d: authorization consumed %d times (every client got a definitive answer, so exactly one use must exist)", r, n)
		}
		_ = d.QueryRow("SELECT attempt_id FROM authorization_consumptions WHERE authorization_id = $1", id).Scan(&dbAttempt)
		// a consumption that committed while its answer died with the process is reported to the owner's retry: successes are exactly {dbAttempt}
		if len(successes) != 1 || !successes[dbAttempt] {
			t.Fatalf("round %d: successes %v but the database has attempt %q", r, successes, dbAttempt)
		}
		// restart the victim: state is intact and the winner still replays
		victim.mustStart()
		if a := consume(victim, id, run, dbAttempt); a.Code != 200 || !a.Replay {
			t.Fatalf("round %d: winner's retry after restart: %+v", r, a)
		}
	}
	// the whole history is consistent, anchors included (an anchor is written before an answer is released, so none can be ahead of the database)
	files := []string{}
	for i := 0; i < 3; i++ {
		files = append(files, filepath.Join(anchors, fmt.Sprintf("anchors-%d.jsonl", i)))
	}
	if out, err := fx.verifyStore(db, files, 0); err != nil {
		t.Fatalf("store verify after the kills: %v\n%s", err, out)
	}
}

// pg_terminate_backend: the database drops every connection of the processes in the middle of consumptions (what a failover or a proxy reset
// looks like to the application). Clients retry with the same attempt id.
func TestConnectionTerminationMidConsume(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	ps := fx.cluster(t, 3, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), t.TempDir(), "")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)
	admin := openDB(t, "postgres")
	stop := make(chan struct{})
	var killer sync.WaitGroup
	killer.Add(1)
	go func() {
		defer killer.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(15 * time.Millisecond):
			}
			_, _ = admin.Exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", db)
		}
	}()
	const rounds, clients = 6, 20
	for r := 0; r < rounds; r++ {
		run := fmt.Sprintf("run-term-%d", r)
		var id string
		for try := 0; try < 50 && id == ""; try++ {
			code, b := call(ps[0], authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": fx.decID, "run_id": run, "commands": []string{"echo"}})
			if code == 201 || code == 200 {
				id = extractID(string(b))
			}
		}
		if id == "" {
			t.Fatal("could not issue under connection loss")
		}
		successes := map[string]bool{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for c := 0; c < clients; c++ {
			wg.Add(1)
			go func(c int) {
				defer wg.Done()
				at := attempt(fmt.Sprintf("term%d", r), c)
				a := consumeUntilConclusive(ps, c, id, run, at, 60*time.Second)
				if a.Code == 200 {
					mu.Lock()
					successes[at] = true
					mu.Unlock()
				} else if a.Code != 409 {
					t.Errorf("client %d: %+v", c, a)
				}
			}(c)
		}
		wg.Wait()
		if len(successes) != 1 {
			t.Fatalf("round %d: %d attempts succeeded: %v", r, len(successes), successes)
		}
	}
	close(stop)
	killer.Wait()
	if n := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions"); n != rounds {
		t.Fatalf("%d consumptions, want %d", n, rounds)
	}
	if out, err := fx.verifyStore(db, nil, 0); err != nil {
		t.Fatalf("store verify: %v\n%s", err, out)
	}
}

func extractID(body string) string {
	const k = `"authorization_id":"`
	i := strings.Index(body, k)
	if i < 0 {
		return ""
	}
	rest := body[i+len(k):]
	return rest[:strings.Index(rest, `"`)]
}
