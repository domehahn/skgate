package store

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/domehahn/skgate/internal/contract"
)

// Store integrity (docs/STORE_INTEGRITY.md). Two independent mechanisms make a restored OLD database, or a database administrator who resets
// consumption state, detectable:
//
//   - the signed store epoch: a monotonic counter signed with the decision key. A restore procedure raises it; an authorization issued before the
//     epoch took effect is refused at consumption, so a restored dump cannot resurrect a spent single-use authorization. The operator pins the
//     lowest acceptable epoch (--min-epoch) outside the database; skgate refuses to serve when the database is behind it.
//   - the hash-chained consumption log, anchored outside the database: every consumption appends an entry whose hash covers the previous one, and
//     skgate writes a signed anchor (epoch, sequence number, head hash) to an anchor file / log line before it answers. A database that is behind
//     the newest anchor, or whose history differs from an anchored hash, is refused.
//
// Neither can stop a database administrator (see the "limits" section of the document); both make the reset visible.

const (
	chainLockKey = 7240002 // advisory lock that serialises appends to the log (taken after the digest lock and the authorization row lock)

	// GenesisHash is the prev_hash of entry 1.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	epochDomain  = "epoch/v1"
	anchorDomain = "anchor/v1"
)

// EpochState is the signed store epoch. Epoch 0 with a zero EffectiveAt is the state of a database that never had one.
type EpochState struct {
	Epoch       int64     `json:"epoch"`
	EffectiveAt time.Time `json:"effective_at"`
	KeyID       string    `json:"key_id,omitempty"`
	Signature   string    `json:"signature,omitempty"`
}

func epochStatement(epoch int64, effective time.Time) []byte {
	return []byte(fmt.Sprintf("epoch=%d\neffective_at=%d", epoch, effective.UTC().UnixMicro()))
}

// ChainEntry is one row of consumption_log.
type ChainEntry struct {
	Seq             int64     `json:"seq"`
	Epoch           int64     `json:"epoch"`
	AuthorizationID string    `json:"authorization_id"`
	AttemptID       string    `json:"attempt_id"`
	RunID           string    `json:"run_id"`
	UseNumber       int       `json:"use_number"`
	ConsumedAt      time.Time `json:"consumed_at"`
	ConsumedBy      string    `json:"consumed_by"`
	PrevHash        string    `json:"prev_hash"`
	EntryHash       string    `json:"entry_hash"`
}

// hashEntry is the chain function: sha256 over the previous hash and a canonical JSON array of the entry's fields.
func hashEntry(e ChainEntry) string {
	b, _ := json.Marshal([]any{"skgate-chain/v1", e.PrevHash, e.Seq, e.Epoch, e.AuthorizationID, e.AttemptID, e.RunID, e.UseNumber, e.ConsumedAt.UTC().UnixMicro(), e.ConsumedBy})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ChainHead is the newest entry (Seq 0 and the genesis hash for an empty log).
type ChainHead struct {
	Seq   int64  `json:"seq"`
	Epoch int64  `json:"epoch"`
	Hash  string `json:"hash"`
}

// Anchor is a statement, signed with the decision key and kept OUTSIDE the database, that at the time the log had this head.
type Anchor struct {
	Version int    `json:"v"`
	Epoch   int64  `json:"epoch"`
	Seq     int64  `json:"seq"`
	Head    string `json:"head"`
	At      string `json:"at"`
	KeyID   string `json:"key_id"`
	Sig     string `json:"sig"`
}

func anchorStatement(a Anchor) []byte {
	return []byte(fmt.Sprintf("v=%d\nepoch=%d\nseq=%d\nhead=%s\nat=%s", a.Version, a.Epoch, a.Seq, a.Head, a.At))
}

// NewAnchor builds and signs the anchor of a head.
func NewAnchor(h ChainHead, at time.Time, signer *contract.Signer) (Anchor, error) {
	a := Anchor{Version: 1, Epoch: h.Epoch, Seq: h.Seq, Head: h.Hash, At: at.UTC().Format(time.RFC3339), KeyID: signer.KeyID()}
	sig, err := signer.SignStatement(anchorDomain, anchorStatement(a))
	if err != nil {
		return Anchor{}, fmt.Errorf("sign anchor: %w", err)
	}
	a.Sig = base64.StdEncoding.EncodeToString(sig)
	return a, nil
}

// Anchorer appends signed anchors to a file (one JSON object per line, O_APPEND, fsync). Several skgate processes may share one file; the file
// belongs on storage the database administrator cannot write (append-only / WORM volume, or shipped off the host).
type Anchorer struct {
	mu     sync.Mutex
	path   string
	signer *contract.Signer
	now    func() time.Time
}

func NewAnchorer(path string, signer *contract.Signer) *Anchorer {
	return &Anchorer{path: path, signer: signer, now: time.Now}
}

// Write records the anchor durably; it returns only once the line is on disk.
func (a *Anchorer) Write(h ChainHead) (Anchor, error) {
	an, err := NewAnchor(h, a.now(), a.signer)
	if err != nil {
		return Anchor{}, err
	}
	line, _ := json.Marshal(an)
	line = append(line, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return an, fmt.Errorf("anchor file: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return an, fmt.Errorf("anchor file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return an, fmt.Errorf("anchor file: %w", err)
	}
	return an, nil
}

// ReadAnchors loads every anchor line of the files and verifies its signature. A line that is not a valid anchor of this key is an error: an
// anchor file somebody edited must not be silently ignored.
func ReadAnchors(pub ed25519.PublicKey, paths ...string) ([]Anchor, error) {
	var out []Anchor
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("anchor file: %w", err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		line := 0
		for sc.Scan() {
			line++
			txt := strings.TrimSpace(sc.Text())
			if txt == "" {
				continue
			}
			var a Anchor
			if err := json.Unmarshal([]byte(txt), &a); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("anchor file %s line %d: %w", p, line, err)
			}
			sig, err := base64.StdEncoding.DecodeString(a.Sig)
			if err != nil || a.Version != 1 || !contract.VerifyStatement(pub, anchorDomain, anchorStatement(a), sig) {
				_ = f.Close()
				return nil, fmt.Errorf("anchor file %s line %d: signature does not verify (file edited, or another key)", p, line)
			}
			out = append(out, a)
		}
		err = sc.Err()
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Integrity is implemented by the PostgreSQL store.
type Integrity interface {
	Epoch() (EpochState, error)
	BumpEpoch(signer *contract.Signer, now time.Time) (EpochState, error)
	ChainHead() (ChainHead, error)
	// VerifyIntegrity runs every check of docs/STORE_INTEGRITY.md and returns the problems found (empty means consistent).
	VerifyIntegrity(IntegrityOptions) (IntegrityReport, error)
}

// IntegrityOptions configure VerifyIntegrity. Pub is the decision public key (it verifies the epoch record and the anchors).
type IntegrityOptions struct {
	Pub      ed25519.PublicKey
	MinEpoch int64
	Anchors  []Anchor
}

// IntegrityReport is the result of a verification.
type IntegrityReport struct {
	Epoch    int64    `json:"epoch"`
	Head     int64    `json:"head_seq"`
	Entries  int64    `json:"entries"`
	Anchors  int      `json:"anchors_checked"`
	Problems []string `json:"problems,omitempty"`
}

func (r IntegrityReport) Err() error {
	if len(r.Problems) == 0 {
		return nil
	}
	return &IntegrityError{Problems: r.Problems}
}

// IntegrityError is a finding of the integrity check (as opposed to a check that could not run).
type IntegrityError struct{ Problems []string }

func (e *IntegrityError) Error() string {
	return "store integrity check failed: " + strings.Join(e.Problems, "; ")
}

// ErrAuthorizationBeforeEpoch refuses an authorization issued before the current store epoch took effect.
var ErrAuthorizationBeforeEpoch = errors.New("execution authorization was issued before the current store epoch (the database was restored or reset after it was issued)")

type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func readEpoch(q queryer) (EpochState, error) {
	var e EpochState
	err := q.QueryRow(`SELECT epoch, effective_at, key_id, signature FROM store_epoch WHERE id = 1`).Scan(&e.Epoch, &e.EffectiveAt, &e.KeyID, &e.Signature)
	if errors.Is(err, sql.ErrNoRows) {
		return EpochState{}, nil
	}
	if err != nil {
		return EpochState{}, err
	}
	e.EffectiveAt = e.EffectiveAt.UTC()
	return e, nil
}

func readHead(q queryer) (ChainHead, error) {
	h := ChainHead{Hash: GenesisHash}
	err := q.QueryRow(`SELECT seq, epoch, entry_hash FROM consumption_log ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Epoch, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return ChainHead{Hash: GenesisHash}, nil
	}
	return h, err
}

// appendChain appends the consumption to the log inside tx. The caller holds the chain lock.
func appendChain(tx *sql.Tx, epoch int64, c Consumption) (ChainHead, error) {
	if _, err := tx.Exec("SELECT pg_advisory_xact_lock($1)", chainLockKey); err != nil {
		return ChainHead{}, err
	}
	head, err := readHead(tx)
	if err != nil {
		return ChainHead{}, err
	}
	e := ChainEntry{Seq: head.Seq + 1, Epoch: epoch, AuthorizationID: c.AuthorizationID, AttemptID: c.AttemptID, RunID: c.RunID, UseNumber: c.UseNumber,
		ConsumedAt: c.ConsumedAt.UTC().Truncate(time.Microsecond), ConsumedBy: c.ConsumedBy, PrevHash: head.Hash}
	e.EntryHash = hashEntry(e)
	if _, err := tx.Exec(`INSERT INTO consumption_log (seq, epoch, authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by, prev_hash, entry_hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		e.Seq, e.Epoch, e.AuthorizationID, e.AttemptID, e.RunID, e.UseNumber, e.ConsumedAt, e.ConsumedBy, e.PrevHash, e.EntryHash); err != nil {
		return ChainHead{}, err
	}
	return ChainHead{Seq: e.Seq, Epoch: e.Epoch, Hash: e.EntryHash}, nil
}

func (s *SQLStore) Epoch() (EpochState, error) { return readEpoch(s.db) }

func (s *SQLStore) ChainHead() (ChainHead, error) {
	h, err := readHead(s.db)
	if err != nil {
		return h, err
	}
	// the head's epoch is the store's current epoch even when the newest entry is older
	if e, err := readEpoch(s.db); err == nil && e.Epoch > h.Epoch {
		h.Epoch = e.Epoch
	}
	return h, nil
}

// BumpEpoch raises the epoch by one, effective now, signed with the decision key. After it no authorization issued earlier can be consumed.
// Run it right after every restore of the database from a backup.
func (s *SQLStore) BumpEpoch(signer *contract.Signer, now time.Time) (EpochState, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return EpochState{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("SELECT pg_advisory_xact_lock($1)", chainLockKey); err != nil {
		return EpochState{}, err
	}
	cur, err := readEpoch(tx)
	if err != nil {
		return EpochState{}, err
	}
	next := EpochState{Epoch: cur.Epoch + 1, EffectiveAt: now.UTC().Truncate(time.Microsecond), KeyID: signer.KeyID()}
	esig, err := signer.SignStatement(epochDomain, epochStatement(next.Epoch, next.EffectiveAt))
	if err != nil {
		return EpochState{}, fmt.Errorf("sign epoch: %w", err)
	}
	next.Signature = base64.StdEncoding.EncodeToString(esig)
	if _, err := tx.Exec(`INSERT INTO store_epoch (id, epoch, effective_at, key_id, signature) VALUES (1,$1,$2,$3,$4)
ON CONFLICT (id) DO UPDATE SET epoch = EXCLUDED.epoch, effective_at = EXCLUDED.effective_at, key_id = EXCLUDED.key_id, signature = EXCLUDED.signature`,
		next.Epoch, next.EffectiveAt, next.KeyID, next.Signature); err != nil {
		return EpochState{}, err
	}
	if err := tx.Commit(); err != nil {
		return EpochState{}, err
	}
	return next, nil
}

func (s *SQLStore) VerifyIntegrity(o IntegrityOptions) (IntegrityReport, error) {
	var rep IntegrityReport
	bad := func(f string, a ...any) { rep.Problems = append(rep.Problems, fmt.Sprintf(f, a...)) }

	// One snapshot for all reads: a consumption that commits meanwhile must not look like a mismatch.
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback() }()

	ep, err := readEpoch(tx)
	if err != nil {
		return rep, err
	}
	rep.Epoch = ep.Epoch
	if ep.Epoch > 0 || ep.Signature != "" {
		sig, derr := base64.StdEncoding.DecodeString(ep.Signature)
		if derr != nil || !contract.VerifyStatement(o.Pub, epochDomain, epochStatement(ep.Epoch, ep.EffectiveAt), sig) {
			bad("the epoch record is not signed by the decision key (edited, or written by another key)")
		}
	}
	if ep.Epoch < o.MinEpoch {
		bad("database epoch %d is behind the configured minimum %d (an old database was restored without raising the epoch)", ep.Epoch, o.MinEpoch)
	}

	rows, err := tx.Query(`SELECT seq, epoch, authorization_id, attempt_id, run_id, use_number, consumed_at, consumed_by, prev_hash, entry_hash FROM consumption_log ORDER BY seq`)
	if err != nil {
		return rep, err
	}
	prev, want := GenesisHash, int64(1)
	hashAt := map[int64]string{0: GenesisHash}
	epochAt := map[int64]int64{}
	logged := map[string]ChainEntry{}
	var lastEpoch int64
	for rows.Next() {
		var e ChainEntry
		if err := rows.Scan(&e.Seq, &e.Epoch, &e.AuthorizationID, &e.AttemptID, &e.RunID, &e.UseNumber, &e.ConsumedAt, &e.ConsumedBy, &e.PrevHash, &e.EntryHash); err != nil {
			rows.Close()
			return rep, err
		}
		e.ConsumedAt = e.ConsumedAt.UTC()
		switch {
		case e.Seq != want:
			bad("chain gap: expected entry %d, found %d (entries deleted)", want, e.Seq)
			want = e.Seq
		case e.PrevHash != prev:
			bad("entry %d does not link to entry %d", e.Seq, e.Seq-1)
		}
		if hashEntry(e) != e.EntryHash {
			bad("entry %d: hash does not match its content (row edited)", e.Seq)
		}
		if e.Epoch < lastEpoch {
			bad("entry %d: epoch decreases (%d after %d)", e.Seq, e.Epoch, lastEpoch)
		}
		lastEpoch = e.Epoch
		prev, want = e.EntryHash, e.Seq+1
		hashAt[e.Seq], epochAt[e.Seq] = e.EntryHash, e.Epoch
		logged[e.AuthorizationID+"\x00"+e.AttemptID] = e
		rep.Head, rep.Entries = e.Seq, rep.Entries+1
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return rep, err
	}
	rows.Close()
	if lastEpoch > ep.Epoch {
		bad("the log contains epoch %d entries but the store epoch is %d", lastEpoch, ep.Epoch)
	}

	// The log and the consumption table must describe the same set of uses.
	crows, err := tx.Query(`SELECT authorization_id, attempt_id, use_number FROM authorization_consumptions`)
	if err != nil {
		return rep, err
	}
	seen := 0
	for crows.Next() {
		var a, at string
		var n int
		if err := crows.Scan(&a, &at, &n); err != nil {
			crows.Close()
			return rep, err
		}
		seen++
		if e, ok := logged[a+"\x00"+at]; !ok {
			bad("consumption %s/%s has no log entry (inserted behind skgate's back)", a, at)
		} else if e.UseNumber != n {
			bad("consumption %s/%s: use number differs from the log", a, at)
		}
	}
	if err := crows.Err(); err != nil {
		crows.Close()
		return rep, err
	}
	crows.Close()
	if int64(seen) < rep.Entries {
		bad("%d consumptions are logged but only %d exist in the consumption table (rows deleted: spent authorizations reset)", rep.Entries, seen)
	}

	for _, a := range o.Anchors {
		rep.Anchors++
		switch {
		case a.Epoch > ep.Epoch:
			bad("anchor of epoch %d is newer than the database epoch %d (the database is older than the anchor)", a.Epoch, ep.Epoch)
		case a.Epoch < ep.Epoch:
			// superseded by a signed epoch bump (a legitimate restore); its authorizations cannot be consumed any more
		case a.Seq > rep.Head:
			bad("anchor %d (epoch %d) is ahead of the database head %d: the database is behind what skgate acknowledged (old dump restored, or entries removed)", a.Seq, a.Epoch, rep.Head)
		case a.Seq == 0:
			// nothing to compare
		case hashAt[a.Seq] != a.Head:
			bad("anchor %d (epoch %d): the database has a different history at that position (log rewritten)", a.Seq, a.Epoch)
		case epochAt[a.Seq] != a.Epoch:
			bad("anchor %d: epoch differs from the log", a.Seq)
		}
	}
	return rep, nil
}
