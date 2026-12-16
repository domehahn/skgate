package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	digA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	envP = "production"
)

// backend is one storage engine under test. reopen simulates a restart: a brand-new handle on the same persistent data.
type backend struct {
	name   string
	open   func(t *testing.T) (st Store, reopen func() Store)
	skipIf func() string
}

func fileBackend() backend {
	return backend{name: "file", open: func(t *testing.T) (Store, func() Store) {
		dir := t.TempDir()
		mk := func() Store {
			s, err := NewFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		return mk(), mk
	}}
}

// postgresBackend starts a real PostgreSQL in docker (once per test binary). It is skipped, with an explicit message, only if docker is unavailable.
func postgresBackend() backend {
	return backend{name: "postgres", open: func(t *testing.T) (Store, func() Store) {
		dsn := pgDSN(t)
		// a fresh database per test so tests do not see each other
		admin, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer admin.Close()
		name := fmt.Sprintf("t_%d", time.Now().UnixNano())
		if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
			t.Fatal(err)
		}
		dbDSN := strings.Replace(dsn, "/postgres?", "/"+name+"?", 1)
		mk := func() Store {
			st, err := NewStore("postgres", "", dbDSN)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.(*SQLStore).db.Close() })
			return st
		}
		return mk(), mk
	}}
}

var (
	pgOnce sync.Once
	pgBase string
	pgSkip string
)

func pgDSN(t *testing.T) string {
	t.Helper()
	pgOnce.Do(func() {
		if _, err := exec.LookPath("docker"); err != nil {
			pgSkip = "SKIPPED: docker is not installed, the PostgreSQL tests cannot run"
			return
		}
		if err := exec.Command("docker", "info").Run(); err != nil {
			pgSkip = "SKIPPED: the docker daemon is not reachable, the PostgreSQL tests cannot run"
			return
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			pgSkip = "SKIPPED: no free port: " + err.Error()
			return
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		name := fmt.Sprintf("skgate-pg-%d", os.Getpid())
		out, err := exec.Command("docker", "run", "--rm", "-d", "--name", name, "--label", "adp.test.project=adp", "--label", fmt.Sprintf("adp.test.run-id=skgate-%d", os.Getpid()), "--label", "adp.test.lifecycle=ephemeral", "--tmpfs", "/var/lib/postgresql/data", "-p", fmt.Sprintf("127.0.0.1:%d:5432", port),
			"-e", "POSTGRES_PASSWORD=skgate-test-pw", "postgres:16").CombinedOutput()
		if err != nil {
			pgSkip = "SKIPPED: could not start postgres:16: " + strings.TrimSpace(string(out))
			return
		}
		pgBase = fmt.Sprintf("postgres://postgres:skgate-test-pw@127.0.0.1:%d/postgres?sslmode=disable", port)
		pgContainer = name
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			db, err := sql.Open("postgres", pgBase)
			if err == nil {
				if db.Ping() == nil {
					_ = db.Close()
					return
				}
				_ = db.Close()
			}
			time.Sleep(500 * time.Millisecond)
		}
		pgSkip = "SKIPPED: postgres did not become ready in 60s"
	})
	if pgSkip != "" {
		t.Skip(pgSkip)
	}
	return pgBase
}

var pgContainer string

func TestMain(m *testing.M) {
	code := m.Run()
	if pgContainer != "" {
		_ = exec.Command("docker", "rm", "-f", "-v", pgContainer).Run()
	}
	os.Exit(code)
}

func backends() []backend { return []backend{fileBackend(), postgresBackend()} }

func newAuth(id, run string, uses int, exp time.Time) Authorization {
	return Authorization{ID: id, DecisionID: "dec-1", ArtifactDigest: digA, Environment: envP, RunID: run, Commands: []string{"git"}, MaxUses: uses,
		IssuedAt: time.Now().UTC().Truncate(time.Second), ExpiresAt: exp.UTC().Truncate(time.Second), IssuedBy: "t", Envelope: []byte(`{"payloadType":"x"}`)}
}

func in(id, run, attempt string) ConsumeInput {
	return ConsumeInput{AuthorizationID: id, RunID: run, AttemptID: attempt, ArtifactDigest: digA, Environment: envP, ConsumedBy: "runner", Now: time.Now().UTC()}
}

func eachBackend(t *testing.T, f func(t *testing.T, st Store, reopen func() Store)) {
	for _, b := range backends() {
		t.Run(b.name, func(t *testing.T) {
			st, reopen := b.open(t)
			f(t, st, reopen)
		})
	}
}

func TestConsumeOnceThenRefused(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		if _, ex, err := st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour))); err != nil || ex {
			t.Fatalf("save: %v existing=%v", err, ex)
		}
		r, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		if err != nil || r.Replay || r.Consumption.UseNumber != 1 {
			t.Fatalf("first consume: %+v %v", r, err)
		}
		if _, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000002")); !errors.Is(err, ErrAuthorizationExhausted) {
			t.Fatalf("a second attempt of a single-use authorization: %v", err)
		}
	})
}

func TestConsumeIsIdempotentForTheSameAttempt(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
		first, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		if err != nil {
			t.Fatal(err)
		}
		again, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		if err != nil || !again.Replay || again.Consumption.UseNumber != first.Consumption.UseNumber || !again.Consumption.ConsumedAt.Equal(first.Consumption.ConsumedAt) {
			t.Fatalf("retry of the same attempt must return the same consumption: %+v %v", again, err)
		}
	})
}

func TestOtherRunAndBindingMismatchAreRefusedWithoutConsuming(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
		if _, err := st.ConsumeAuthorization(in("a1", "run-2", "attempt-0000000001")); !errors.Is(err, ErrAuthorizationRunMismatch) {
			t.Fatalf("other run: %v", err)
		}
		bad := in("a1", "run-1", "attempt-0000000001")
		bad.ArtifactDigest = "sha256:" + strings.Repeat("b", 64)
		if _, err := st.ConsumeAuthorization(bad); !errors.Is(err, ErrAuthorizationBinding) {
			t.Fatalf("other digest: %v", err)
		}
		bad = in("a1", "run-1", "attempt-0000000001")
		bad.Environment = "staging"
		if _, err := st.ConsumeAuthorization(bad); !errors.Is(err, ErrAuthorizationBinding) {
			t.Fatalf("other environment: %v", err)
		}
		if _, err := st.ConsumeAuthorization(in("nope", "run-1", "attempt-0000000001")); !errors.Is(err, ErrAuthorizationNotFound) {
			t.Fatalf("unknown id: %v", err)
		}
		// none of the refusals spent the single use
		if _, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001")); err != nil {
			t.Fatalf("a refused consume must not spend the use: %v", err)
		}
	})
}

func TestExpiredIsRefused(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Minute)))
		late := in("a1", "run-1", "attempt-0000000001")
		late.Now = time.Now().Add(2 * time.Minute)
		if _, err := st.ConsumeAuthorization(late); !errors.Is(err, ErrAuthorizationExpired) {
			t.Fatalf("expired: %v", err)
		}
	})
}

func TestOneAuthorizationPerRun(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		a := newAuth("a1", "run-1", 1, time.Now().Add(time.Hour))
		_, _, _ = st.SaveAuthorization(a)
		got, existing, err := st.SaveAuthorization(newAuth("a2", "run-1", 1, time.Now().Add(time.Hour)))
		if err != nil || !existing || got.ID != "a1" {
			t.Fatalf("a second authorization for the same run must return the first: %+v existing=%v err=%v", got, existing, err)
		}
		if _, err := st.GetAuthorization("a2"); !errors.Is(err, ErrAuthorizationNotFound) {
			t.Fatalf("the duplicate was stored: %v", err)
		}
	})
}

// Of N parallel consumers with distinct attempt ids and max_uses=K, exactly K win.
func TestParallelConsumersOnlyMaxUsesWin(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		// Many short rounds: the first rounds warm the connection pool, the later ones really overlap in the database.
		const rounds, goroutines, maxUses = 25, 24, 3
		for r := 0; r < rounds; r++ {
			id, run := fmt.Sprintf("a%d", r), fmt.Sprintf("run-%d", r)
			_, _, _ = st.SaveAuthorization(newAuth(id, run, maxUses, time.Now().Add(time.Hour)))
			var wins, exhausted, other atomic.Int32
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < goroutines; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					_, err := st.ConsumeAuthorization(in(id, run, fmt.Sprintf("attempt-%d-%013d", r, i)))
					switch {
					case err == nil:
						wins.Add(1)
					case errors.Is(err, ErrAuthorizationExhausted):
						exhausted.Add(1)
					default:
						other.Add(1)
						t.Errorf("round %d: unexpected: %v", r, err)
					}
				}(i)
			}
			close(start)
			wg.Wait()
			if wins.Load() != maxUses || exhausted.Load() != goroutines-maxUses || other.Load() != 0 {
				t.Fatalf("round %d: wins=%d exhausted=%d other=%d, want %d winners", r, wins.Load(), exhausted.Load(), other.Load(), maxUses)
			}
		}
	})
}

// The same attempt id from many goroutines is one consumption (idempotent), and all of them see the same use number.
func TestParallelRetriesOfOneAttemptConsumeOnce(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
		var replays, firsts atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-same-000000"))
				if err != nil {
					t.Errorf("retry failed: %v", err)
					return
				}
				if r.Replay {
					replays.Add(1)
				} else {
					firsts.Add(1)
				}
			}()
		}
		wg.Wait()
		if firsts.Load() != 1 || replays.Load() != 15 {
			t.Fatalf("firsts=%d replays=%d, want exactly one first consumption", firsts.Load(), replays.Load())
		}
	})
}

func TestConsumptionSurvivesRestart(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, reopen func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
		if _, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001")); err != nil {
			t.Fatal(err)
		}
		st2 := reopen() // restart
		if _, err := st2.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000002")); !errors.Is(err, ErrAuthorizationExhausted) {
			t.Fatalf("after a restart a spent authorization must stay spent: %v", err)
		}
		r, err := st2.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		if err != nil || !r.Replay {
			t.Fatalf("after a restart the retry of the recorded attempt must replay: %+v %v", r, err)
		}
	})
}

func TestRevokedOrQuarantinedArtifactCannotBeConsumed(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 2, time.Now().Add(time.Hour)))
		if err := st.Revoke(Revocation{Digest: digA, Environment: envP, RevokedBy: "admin"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001")); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("revoked: %v", err)
		}
	})
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 2, time.Now().Add(time.Hour)))
		if _, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001")); err != nil {
			t.Fatal(err)
		}
		if err := st.Quarantine(Quarantine{Digest: digA, Environment: envP, QuarantinedBy: "sec"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001")); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("a quarantined artifact must not replay: %v", err)
		}
	})
}

// Revocation race: consumers run while an admin revokes. Linearizability: once Revoke has returned, no consume may succeed, and every consume
// that succeeded finished before Revoke returned.
func TestRevocationRace(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, _ func() Store) {
		const n = 40
		for i := 0; i < n; i++ {
			_, _, _ = st.SaveAuthorization(newAuth(fmt.Sprintf("a%d", i), fmt.Sprintf("run-%d", i), 1, time.Now().Add(time.Hour)))
		}
		var revokedAt atomic.Int64 // unix nano when Revoke returned; 0 = not yet
		var wg sync.WaitGroup
		var lateWins atomic.Int32
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				_, err := st.ConsumeAuthorization(in(fmt.Sprintf("a%d", i), fmt.Sprintf("run-%d", i), fmt.Sprintf("attempt-%016d", i)))
				done := time.Now().UnixNano()
				if err == nil {
					if r := revokedAt.Load(); r != 0 && done > r {
						lateWins.Add(1)
					}
				} else if !errors.Is(err, ErrAuthorizationRevoked) {
					t.Errorf("unexpected: %v", err)
				}
			}(i)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(time.Millisecond)
			if err := st.Revoke(Revocation{Digest: digA, Environment: envP, RevokedBy: "admin"}); err != nil {
				t.Errorf("revoke: %v", err)
			}
			revokedAt.Store(time.Now().UnixNano())
		}()
		close(start)
		wg.Wait()
		if lateWins.Load() != 0 {
			t.Fatalf("%d consumptions succeeded after Revoke had returned", lateWins.Load())
		}
		// and afterwards nothing can be consumed
		if _, err := st.ConsumeAuthorization(in("a0", "run-0", "attempt-after-0000000")); !errors.Is(err, ErrAuthorizationRevoked) {
			t.Fatalf("after revocation: %v", err)
		}
	})
}

func TestCompleteRecordsReceiptOnce(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, reopen func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
		_, _ = st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		if err := st.CompleteAuthorization("a1", "attempt-0000000001", "SUCCESS", "sha256:r", time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := st.CompleteAuthorization("a1", "attempt-0000000001", "FAILED", "sha256:x", time.Now()); err == nil {
			t.Fatal("a receipt was recorded twice")
		}
		if err := st.CompleteAuthorization("a1", "attempt-unknown-0000", "SUCCESS", "", time.Now()); err == nil {
			t.Fatal("completed an attempt that never consumed")
		}
		r, err := reopen().ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		if err != nil || r.Consumption.Result != "SUCCESS" || r.Consumption.ReceiptDigest != "sha256:r" {
			t.Fatalf("receipt not persisted: %+v %v", r, err)
		}
	})
}

func TestBackupRestoreKeepsTheConsumptionLedger(t *testing.T) {
	eachBackend(t, func(t *testing.T, st Store, reopen func() Store) {
		_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
		_, _ = st.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000001"))
		b, err := st.Backup()
		if err != nil {
			t.Fatal(err)
		}
		st2, _ := backends()[0].open(t) // restore into a fresh file store
		if err := st2.Restore(b); err != nil {
			t.Fatal(err)
		}
		if _, err := st2.ConsumeAuthorization(in("a1", "run-1", "attempt-0000000002")); !errors.Is(err, ErrAuthorizationExhausted) {
			t.Fatalf("a restore re-opened a spent authorization: %v", err)
		}
	})
}

// Real separate processes (not goroutines) race for the file store: flock must make exactly one win.
func TestFileStoreAcrossProcesses(t *testing.T) {
	if os.Getenv("SKGATE_STORE_HELPER_DIR") != "" {
		return
	}
	dir := t.TempDir()
	st, _ := NewFileStore(dir)
	_, _, _ = st.SaveAuthorization(newAuth("a1", "run-1", 1, time.Now().Add(time.Hour)))
	const procs = 6
	outs := make(chan string, procs)
	var wg sync.WaitGroup
	for i := 0; i < procs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperConsumeProcess$")
			cmd.Env = append(os.Environ(), "SKGATE_STORE_HELPER_DIR="+dir, fmt.Sprintf("SKGATE_STORE_HELPER_ATTEMPT=attempt-%016d", i))
			out, _ := cmd.CombinedOutput()
			for _, l := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(l, "RESULT:") {
					outs <- l
				}
			}
		}(i)
	}
	wg.Wait()
	close(outs)
	wins := 0
	total := 0
	for l := range outs {
		total++
		if l == "RESULT:won" {
			wins++
		}
	}
	if total != procs || wins != 1 {
		t.Fatalf("processes reporting=%d winners=%d, want %d reporting and exactly 1 winner", total, wins, procs)
	}
}

func TestHelperConsumeProcess(t *testing.T) {
	dir := os.Getenv("SKGATE_STORE_HELPER_DIR")
	if dir == "" {
		t.Skip("helper process only")
	}
	st, err := NewFileStore(dir)
	if err != nil {
		fmt.Println("RESULT:error", err)
		return
	}
	_, err = st.ConsumeAuthorization(in("a1", "run-1", os.Getenv("SKGATE_STORE_HELPER_ATTEMPT")))
	switch {
	case err == nil:
		fmt.Println("RESULT:won")
	case errors.Is(err, ErrAuthorizationExhausted):
		fmt.Println("RESULT:lost")
	default:
		fmt.Println("RESULT:error", err)
	}
}

func TestUnquarantineIsAtomicAndKeepsOthers(t *testing.T) {
	st, _ := NewFileStore(t.TempDir())
	_ = st.Quarantine(Quarantine{ID: "q1", Digest: digA, Environment: envP, QuarantinedBy: "s"})
	_ = st.Quarantine(Quarantine{ID: "q2", Digest: "sha256:" + strings.Repeat("c", 64), Environment: envP, QuarantinedBy: "s"})
	if err := st.Unquarantine("q1"); err != nil {
		t.Fatal(err)
	}
	q, _ := st.GetQuarantines("")
	if len(q) != 1 || q[0].ID != "q2" {
		t.Fatalf("quarantines after unquarantine: %+v", q)
	}
	ents, _ := os.ReadDir(st.dataDir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".rewrite-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}
