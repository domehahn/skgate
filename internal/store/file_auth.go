package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/fsutil"
)

// syncDir makes a file creation / rename durable (a real directory fsync on unix; see fsutil.SyncDir for Windows).
func syncDir(dir string) error { return fsutil.SyncDir(dir) }

// rewriteNDJSON atomically replaces path: write a temp file in the same directory, fsync, rename, fsync the directory. A crash leaves either the
// old or the new file, never a truncated one (the previous remove-then-append could lose every quarantine on a crash, which fails open).
func rewriteNDJSON[T any](path string, items []T) error {
	var buf bytes.Buffer
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rewrite-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func (fs *FileStore) GetDecision(id string) (admission.Decision, bool, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	decs, err := readNDJSON[admission.Decision](fs.decisions)
	if err != nil {
		return admission.Decision{}, false, err
	}
	for _, d := range decs {
		if d.DecisionID == id {
			return d, true, nil
		}
	}
	return admission.Decision{}, false, nil
}

func (fs *FileStore) SaveAuthorization(a Authorization) (Authorization, bool, error) {
	unlock, err := fs.lockWrite()
	if err != nil {
		return Authorization{}, false, err
	}
	defer unlock()
	if a.ID == "" || a.RunID == "" {
		return Authorization{}, false, fmt.Errorf("authorization needs an id and a run_id")
	}
	all, err := readNDJSON[Authorization](fs.auths)
	if err != nil {
		return Authorization{}, false, err
	}
	for _, e := range all {
		if e.ID == a.ID {
			return Authorization{}, false, fmt.Errorf("authorization id %q already exists", a.ID)
		}
		if e.RunID == a.RunID && e.Environment == a.Environment && e.Tenant == a.Tenant {
			return e, true, nil
		}
	}
	return a, false, fs.appendDurable(fs.auths, a)
}

// appendDurable appends one line, fsyncs the file and, when the file was just created, its directory.
func (fs *FileStore) appendDurable(path string, v any) error {
	_, statErr := os.Stat(path)
	if err := appendNDJSON(path, v); err != nil {
		return err
	}
	if os.IsNotExist(statErr) {
		return syncDir(filepath.Dir(path))
	}
	return nil
}

func (fs *FileStore) GetAuthorization(id string) (Authorization, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	all, err := readNDJSON[Authorization](fs.auths)
	if err != nil {
		return Authorization{}, err
	}
	for _, e := range all {
		if e.ID == id {
			return e, nil
		}
	}
	return Authorization{}, ErrAuthorizationNotFound
}

func (fs *FileStore) ConsumeAuthorization(in ConsumeInput) (ConsumeResult, error) {
	unlock, err := fs.lockWrite()
	if err != nil {
		return ConsumeResult{}, err
	}
	defer unlock()
	auths, err := readNDJSON[Authorization](fs.auths)
	if err != nil {
		return ConsumeResult{}, err
	}
	var a *Authorization
	for i := range auths {
		if auths[i].ID == in.AuthorizationID {
			a = &auths[i]
			break
		}
	}
	if a == nil {
		return ConsumeResult{}, ErrAuthorizationNotFound
	}
	if in.AttemptID == "" || in.RunID == "" {
		return ConsumeResult{}, fmt.Errorf("run_id and attempt_id are required")
	}
	if !in.Now.Before(a.ExpiresAt) {
		return ConsumeResult{}, ErrAuthorizationExpired
	}
	if a.RunID != in.RunID {
		return ConsumeResult{}, ErrAuthorizationRunMismatch
	}
	if a.ArtifactDigest != in.ArtifactDigest || a.Environment != in.Environment {
		return ConsumeResult{}, ErrAuthorizationBinding
	}
	// Revocation and quarantine are read inside the same critical section as the consumption, and Revoke/Quarantine take the same lock: a
	// consume that returns success happened before any revocation that returned later.
	revs, err := readNDJSON[Revocation](fs.revocations)
	if err != nil {
		return ConsumeResult{}, fmt.Errorf("revocation state unavailable: %w", err)
	}
	ids := append([]string{a.ArtifactDigest}, in.ExtraRevocationIDs...)
	for _, r := range revs {
		if slices.Contains(ids, r.Digest) && envApplies(r.Environment, a.Environment) && TenantApplies(r.Tenant, a.Tenant) {
			return ConsumeResult{}, ErrAuthorizationRevoked
		}
	}
	quars, err := readNDJSON[Quarantine](fs.quarantines)
	if err != nil {
		return ConsumeResult{}, fmt.Errorf("quarantine state unavailable: %w", err)
	}
	for _, q := range quars {
		if slices.Contains(ids, q.Digest) && envApplies(q.Environment, a.Environment) && TenantApplies(q.Tenant, a.Tenant) {
			return ConsumeResult{}, ErrAuthorizationRevoked
		}
	}
	all, err := readNDJSON[Consumption](fs.consumes)
	if err != nil {
		return ConsumeResult{}, err
	}
	var mine []Consumption
	for _, c := range all {
		if c.AuthorizationID == a.ID {
			mine = append(mine, c)
		}
	}
	for _, c := range mine {
		if c.AttemptID == in.AttemptID {
			return ConsumeResult{Authorization: *a, Consumption: c, Replay: true}, nil
		}
	}
	if len(mine) >= a.MaxUses {
		return ConsumeResult{}, ErrAuthorizationExhausted
	}
	c := Consumption{AuthorizationID: a.ID, AttemptID: in.AttemptID, RunID: in.RunID, UseNumber: len(mine) + 1, ConsumedAt: in.Now.UTC().Truncate(time.Microsecond), ConsumedBy: in.ConsumedBy}
	if err := fs.appendDurable(fs.consumes, c); err != nil {
		return ConsumeResult{}, fmt.Errorf("record consumption: %w", err)
	}
	return ConsumeResult{Authorization: *a, Consumption: c}, nil
}

func (fs *FileStore) CompleteAuthorization(authorizationID, attemptID, result, receiptDigest string, now time.Time) error {
	unlock, err := fs.lockWrite()
	if err != nil {
		return err
	}
	defer unlock()
	all, err := readNDJSON[Consumption](fs.consumes)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(c Consumption) bool { return c.AuthorizationID == authorizationID && c.AttemptID == attemptID })
	if i < 0 {
		return ErrAuthorizationNotFound
	}
	if all[i].CompletedAt != nil {
		return fmt.Errorf("attempt %q of authorization %q is already completed", attemptID, authorizationID)
	}
	t := now.UTC()
	all[i].CompletedAt, all[i].Result, all[i].ReceiptDigest = &t, result, receiptDigest
	return rewriteNDJSON(fs.consumes, all)
}
