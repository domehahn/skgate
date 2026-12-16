package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/contract"
)

func newSigner(t *testing.T) *contract.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := contract.NewSigner(priv, "t")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pgStore(t *testing.T) *SQLStore {
	t.Helper()
	st, _ := postgresBackend().open(t)
	return st.(*SQLStore)
}

func consumeN(t *testing.T, st Store, prefix string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		id, run := fmt.Sprintf("%s-%d", prefix, i), fmt.Sprintf("run-%s-%d", prefix, i)
		if _, _, err := st.SaveAuthorization(newAuth(id, run, 1, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConsumeAuthorization(in(id, run, fmt.Sprintf("attempt-%s-%010d", prefix, i))); err != nil {
			t.Fatal(err)
		}
	}
}

func verify(t *testing.T, st *SQLStore, s *contract.Signer, minEpoch int64, anchors ...string) IntegrityReport {
	t.Helper()
	as, err := ReadAnchors(s.PublicKey(), anchors...)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := st.VerifyIntegrity(IntegrityOptions{Pub: s.PublicKey(), MinEpoch: minEpoch, Anchors: as})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func mustHave(t *testing.T, rep IntegrityReport, substr string) {
	t.Helper()
	if len(rep.Problems) == 0 {
		t.Fatalf("no problem reported, want one containing %q", substr)
	}
	for _, p := range rep.Problems {
		if strings.Contains(p, substr) {
			return
		}
	}
	t.Fatalf("problems %v do not mention %q", rep.Problems, substr)
}

func TestChainGrowsPerConsumptionNotPerReplay(t *testing.T) {
	st, s := pgStore(t), newSigner(t)
	consumeN(t, st, "g", 3)
	// a replay of an attempt appends nothing
	if r, err := st.ConsumeAuthorization(in("g-0", "run-g-0", "attempt-g-0000000000")); err != nil || !r.Replay || r.Chain.Seq != 3 {
		t.Fatalf("replay: %+v %v", r, err)
	}
	rep := verify(t, st, s, 0)
	if rep.Entries != 3 || rep.Head != 3 || len(rep.Problems) != 0 {
		t.Fatalf("%+v", rep)
	}
	// a refused consume appends nothing either
	if _, err := st.ConsumeAuthorization(in("g-0", "run-g-0", "attempt-g-0000000099")); !errors.Is(err, ErrAuthorizationExhausted) {
		t.Fatal(err)
	}
	if h, _ := st.ChainHead(); h.Seq != 3 {
		t.Fatalf("head %+v", h)
	}
}

// Host control for the detection tests below: the same database, untouched, verifies clean with the same anchors.
func TestAnchorsAndChainOfAnUntouchedDatabaseAreClean(t *testing.T) {
	st, s := pgStore(t), newSigner(t)
	af := filepath.Join(t.TempDir(), "anchors")
	g := NewGuard(st, NewAnchorer(af, s))
	for i := 0; i < 4; i++ {
		id, run := fmt.Sprintf("c-%d", i), fmt.Sprintf("run-c-%d", i)
		_, _, _ = g.SaveAuthorization(newAuth(id, run, 1, time.Now().Add(time.Hour)))
		if _, err := g.ConsumeAuthorization(in(id, run, fmt.Sprintf("attempt-c-%010d", i))); err != nil {
			t.Fatal(err)
		}
	}
	rep := verify(t, st, s, 0, af)
	if rep.Anchors != 4 || len(rep.Problems) != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestPlainDeleteOfTheLogIsRefusedByTheDatabase(t *testing.T) {
	st := pgStore(t)
	consumeN(t, st, "d", 1)
	if _, err := st.db.Exec("DELETE FROM consumption_log"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.db.Exec("UPDATE consumption_log SET run_id = 'x'"); err == nil {
		t.Fatal("update of the log was allowed")
	}
}

func adminDisableTrigger(t *testing.T, st *SQLStore) {
	t.Helper()
	if _, err := st.db.Exec("ALTER TABLE consumption_log DISABLE TRIGGER consumption_log_no_change"); err != nil {
		t.Fatal(err)
	}
}

// A database administrator resets spent state. Without an anchor outside the database this is invisible only if the administrator also rewrites
// the log consistently; the cases below are exactly what the verifier does and does not catch.
func TestResetOfConsumptionStateIsDetected(t *testing.T) {
	mk := func(t *testing.T) (*SQLStore, *contract.Signer, string) {
		st, s := pgStore(t), newSigner(t)
		af := filepath.Join(t.TempDir(), "anchors")
		g := NewGuard(st, NewAnchorer(af, s))
		for i := 0; i < 3; i++ {
			id, run := fmt.Sprintf("r-%d", i), fmt.Sprintf("run-r-%d", i)
			_, _, _ = g.SaveAuthorization(newAuth(id, run, 1, time.Now().Add(time.Hour)))
			if _, err := g.ConsumeAuthorization(in(id, run, fmt.Sprintf("attempt-r-%010d", i))); err != nil {
				t.Fatal(err)
			}
		}
		return st, s, af
	}
	t.Run("consumption row deleted, log untouched", func(t *testing.T) {
		st, s, _ := mk(t)
		if _, err := st.db.Exec("DELETE FROM authorization_consumptions WHERE authorization_id = 'r-1'"); err != nil {
			t.Fatal(err)
		}
		mustHave(t, verify(t, st, s, 0), "spent authorizations reset")
		// the authorization is consumable again (this is the attack) ...
		if _, err := st.ConsumeAuthorization(in("r-1", "run-r-1", "attempt-r-zzzzzzzzzz")); err != nil {
			t.Fatal(err)
		}
		// ... and the second use is in the log and the table, so only the earlier use is missing: still detected through the duplicated use number
		rep := verify(t, st, s, 0)
		if len(rep.Problems) == 0 {
			t.Fatal("a reset followed by a new use went undetected")
		}
	})
	t.Run("newest entries removed from the table and the log, anchor outside", func(t *testing.T) {
		st, s, af := mk(t)
		adminDisableTrigger(t, st)
		if _, err := st.db.Exec("DELETE FROM consumption_log WHERE seq = 3; DELETE FROM authorization_consumptions WHERE authorization_id = 'r-2'"); err != nil {
			t.Fatal(err)
		}
		if rep := verify(t, st, s, 0); len(rep.Problems) != 0 {
			t.Fatalf("without anchors this consistent truncation is invisible by design, got %v", rep.Problems)
		}
		mustHave(t, verify(t, st, s, 0, af), "database is behind")
	})
	t.Run("log rewritten consistently, anchor outside", func(t *testing.T) {
		st, s, af := mk(t)
		adminDisableTrigger(t, st)
		// the administrator forges entry 2 (another attempt id) and recomputes every hash after it
		if _, err := st.db.Exec("UPDATE consumption_log SET attempt_id = 'forged-attempt-00000' WHERE seq = 2; UPDATE authorization_consumptions SET attempt_id = 'forged-attempt-00000' WHERE authorization_id = 'r-1'"); err != nil {
			t.Fatal(err)
		}
		rows, _ := st.db.Query("SELECT seq, epoch, authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by FROM consumption_log ORDER BY seq")
		var all []ChainEntry
		for rows.Next() {
			var e ChainEntry
			_ = rows.Scan(&e.Seq, &e.Epoch, &e.AuthorizationID, &e.AttemptID, &e.RunID, &e.UseNumber, &e.ConsumedAt, &e.ConsumedBy)
			e.ConsumedAt = e.ConsumedAt.UTC()
			all = append(all, e)
		}
		rows.Close()
		prev := GenesisHash
		for _, e := range all {
			e.PrevHash = prev
			e.EntryHash = hashEntry(e)
			prev = e.EntryHash
			if _, err := st.db.Exec("UPDATE consumption_log SET prev_hash = $2, entry_hash = $3 WHERE seq = $1", e.Seq, e.PrevHash, e.EntryHash); err != nil {
				t.Fatal(err)
			}
		}
		if rep := verify(t, st, s, 0); len(rep.Problems) != 0 {
			t.Fatalf("a consistently rewritten log verifies on its own (that is why anchors exist): %v", rep.Problems)
		}
		mustHave(t, verify(t, st, s, 0, af), "different history")
	})
	t.Run("entry content edited without recomputing", func(t *testing.T) {
		st, s, _ := mk(t)
		adminDisableTrigger(t, st)
		_, _ = st.db.Exec("UPDATE consumption_log SET consumed_by = 'someone-else' WHERE seq = 2")
		mustHave(t, verify(t, st, s, 0), "hash does not match")
	})
	t.Run("entry in the middle removed", func(t *testing.T) {
		st, s, _ := mk(t)
		adminDisableTrigger(t, st)
		_, _ = st.db.Exec("DELETE FROM consumption_log WHERE seq = 2")
		mustHave(t, verify(t, st, s, 0), "chain gap")
	})
	t.Run("consumption row inserted behind skgate's back", func(t *testing.T) {
		st, s, _ := mk(t)
		_, err := st.db.Exec(`INSERT INTO authorization_consumptions (authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by) VALUES ('r-0','sneaky-attempt-0000','run-r-0',2,now(),'x')`)
		if err != nil {
			t.Fatal(err)
		}
		mustHave(t, verify(t, st, s, 0), "has no log entry")
	})
}

func TestAnchorFileTamperingIsRefused(t *testing.T) {
	st, s := pgStore(t), newSigner(t)
	af := filepath.Join(t.TempDir(), "anchors")
	g := NewGuard(st, NewAnchorer(af, s))
	_, _, _ = g.SaveAuthorization(newAuth("a", "run-a", 1, time.Now().Add(time.Hour)))
	if _, err := g.ConsumeAuthorization(in("a", "run-a", "attempt-a-0000000001")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(af)
	if _, err := ReadAnchors(s.PublicKey(), af); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(af, []byte(strings.Replace(string(b), `"seq":1`, `"seq":0`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAnchors(s.PublicKey(), af); err == nil {
		t.Fatal("an edited anchor was accepted")
	}
	_ = os.WriteFile(af, b, 0o600)
	if _, err := ReadAnchors(newSigner(t).PublicKey(), af); err == nil {
		t.Fatal("an anchor of another key was accepted")
	}
}

// The restore scenario: an old backup comes back after authorizations were spent. The anchor catches it, the signed epoch closes it.
func TestRestoredOldBackupCannotResurrectSpentAuthorizations(t *testing.T) {
	st, s := pgStore(t), newSigner(t)
	af := filepath.Join(t.TempDir(), "anchors")
	g := NewGuard(st, NewAnchorer(af, s))
	save := func(id string) {
		if _, _, err := g.SaveAuthorization(newAuth(id, "run-"+id, 1, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
	}
	save("old")
	if _, err := g.ConsumeAuthorization(in("old", "run-old", "attempt-old-000000001")); err != nil {
		t.Fatal(err)
	}
	dump, err := st.Backup() // the "old dump"
	if err != nil {
		t.Fatal(err)
	}
	save("spent-later")
	if _, err := g.ConsumeAuthorization(in("spent-later", "run-spent-later", "attempt-later-00000001")); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, st, s, 0, af); len(rep.Problems) != 0 {
		t.Fatalf("host control: %v", rep.Problems)
	}

	// Disaster or attack: the old dump is restored. The authorization "spent-later" does not exist in it ...
	if err := st.Restore(dump); err != nil {
		t.Fatal(err)
	}
	// 1. the anchor outside the database says the database knew 2 consumptions and now has 1
	mustHave(t, verify(t, st, s, 0, af), "database is behind")
	// 2. the guard latches and refuses to consume
	g.SetFailure("test")
	if _, err := g.ConsumeAuthorization(in("old", "run-old", "attempt-old-000000002")); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("guard: %v", err)
	}
	g.SetFailure("")

	// Resurrection, in the case the dump DID contain the authorization (restored while still unspent in the dump):
	// "old" is spent in this dump, but an authorization issued after a dump and consumed before it is not representable; the case that matters
	// is one that was unspent in the dump and spent afterwards, so rebuild it: put the unspent authorization back, as a dump taken earlier has it.
	_, _, _ = st.SaveAuthorization(newAuth("spent-later", "run-spent-later", 1, time.Now().Add(time.Hour).Add(-time.Minute)))
	// without the epoch it is consumable a second time: THIS is the resurrection
	if _, err := st.ConsumeAuthorization(in("spent-later", "run-spent-later", "attempt-evil-0000000001")); err != nil {
		t.Fatalf("the resurrection scenario did not reproduce: %v", err)
	}

	// The operator's procedure after a restore: bump the signed epoch. Everything issued before it is dead, whatever the restored data says.
	before := time.Now()
	time.Sleep(10 * time.Millisecond)
	e, err := st.BumpEpoch(s, time.Now())
	if err != nil || e.Epoch != 1 {
		t.Fatalf("bump: %+v %v", e, err)
	}
	_ = before
	for _, id := range []string{"old", "spent-later"} {
		if _, err := st.ConsumeAuthorization(in(id, "run-"+id, "attempt-after-bump-000"+id[:3])); !errors.Is(err, ErrAuthorizationBeforeEpoch) {
			t.Fatalf("%s after the bump: %v", id, err)
		}
	}
	// the old anchors belong to the previous epoch now; the database is consistent again
	if rep := verify(t, st, s, 1, af); len(rep.Problems) != 0 {
		t.Fatalf("after the bump: %v", rep.Problems)
	}
	// new work is fine
	time.Sleep(1100 * time.Millisecond)
	save2 := newAuth("fresh", "run-fresh", 1, time.Now().Add(time.Hour))
	if _, _, err := st.SaveAuthorization(save2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeAuthorization(in("fresh", "run-fresh", "attempt-fresh-0000001")); err != nil {
		t.Fatalf("a fresh authorization after the bump: %v", err)
	}
}

func TestMinEpochFloorAndEpochForgery(t *testing.T) {
	st, s := pgStore(t), newSigner(t)
	// no epoch row: epoch 0, fine without a floor, refused with one
	if rep := verify(t, st, s, 0); len(rep.Problems) != 0 {
		t.Fatalf("%v", rep.Problems)
	}
	mustHave(t, verify(t, st, s, 1), "behind the configured minimum")
	if _, err := st.BumpEpoch(s, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rep := verify(t, st, s, 1); len(rep.Problems) != 0 || rep.Epoch != 1 {
		t.Fatalf("%+v", rep)
	}
	// an administrator raises the number without the key
	if _, err := st.db.Exec("UPDATE store_epoch SET epoch = 7"); err != nil {
		t.Fatal(err)
	}
	mustHave(t, verify(t, st, s, 0), "not signed by the decision key")
	// ... or back-dates the effective time to make old authorizations consumable again
	if _, err := st.db.Exec("UPDATE store_epoch SET epoch = 1, effective_at = '2000-01-01'"); err != nil {
		t.Fatal(err)
	}
	mustHave(t, verify(t, st, s, 0), "not signed by the decision key")
	// ... or signs with a key of its own
	other := newSigner(t)
	if _, err := st.db.Exec("DELETE FROM store_epoch"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BumpEpoch(other, time.Now()); err != nil {
		t.Fatal(err)
	}
	mustHave(t, verify(t, st, s, 0), "not signed by the decision key")
	// and deleting the record drops the epoch to 0: the floor catches it
	_, _ = st.db.Exec("DELETE FROM store_epoch")
	mustHave(t, verify(t, st, s, 1), "behind the configured minimum")
}

func TestGuardLatchesOnAFindingButNotOnACheckThatCouldNotRun(t *testing.T) {
	g := NewGuard(nil, nil)
	if !isFinding(&IntegrityError{Problems: []string{"x"}}) || isFinding(errors.New("connection refused")) {
		t.Fatal("isFinding")
	}
	g.SetFailure("chain gap")
	if err := g.Ping(); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("ping: %v", err)
	}
	if _, err := g.ConsumeAuthorization(ConsumeInput{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("consume: %v", err)
	}
}

func TestAnchorIsWrittenBeforeTheAnswerAndUnwritableAnchorWithholdsIt(t *testing.T) {
	st, s := pgStore(t), newSigner(t)
	dir := t.TempDir()
	af := filepath.Join(dir, "anchors")
	g := NewGuard(st, NewAnchorer(af, s))
	_, _, _ = g.SaveAuthorization(newAuth("w", "run-w", 1, time.Now().Add(time.Hour)))
	if _, err := g.ConsumeAuthorization(in("w", "run-w", "attempt-w-0000000001")); err != nil {
		t.Fatal(err)
	}
	as, err := ReadAnchors(s.PublicKey(), af)
	if err != nil || len(as) != 1 || as[0].Seq != 1 {
		t.Fatalf("anchors %+v %v", as, err)
	}
	// the anchor target is unwritable: the answer is withheld, the use is committed, and the retry replays it and writes the anchor then
	_, _, _ = g.SaveAuthorization(newAuth("w2", "run-w2", 1, time.Now().Add(time.Hour)))
	bad := NewGuard(st, NewAnchorer(filepath.Join(dir, "no-such-dir", "anchors"), s))
	if _, err := bad.ConsumeAuthorization(in("w2", "run-w2", "attempt-w2-000000001")); err == nil {
		t.Fatal("answered although the anchor could not be written")
	}
	if _, err := g.ConsumeAuthorization(in("w2", "run-w2", "attempt-w2-000000001")); err != nil {
		t.Fatal(err)
	}
	as, _ = ReadAnchors(s.PublicKey(), af)
	if len(as) != 2 || as[1].Seq != 2 {
		t.Fatalf("anchors after the retry: %+v", as)
	}
}
