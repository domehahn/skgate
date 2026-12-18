package store

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/pkg/revfeed"
)

type FileStore struct {
	mu          sync.RWMutex
	dataDir     string
	decisions   string
	promotions  string
	revocations string
	quarantines string
	auths       string
	consumes    string
	events      string
	lockPath    string
}

func NewFileStore(dataDir string) (*FileStore, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	return &FileStore{
		dataDir:     dataDir,
		decisions:   filepath.Join(dataDir, "decisions.ndjson"),
		promotions:  filepath.Join(dataDir, "promotions.ndjson"),
		revocations: filepath.Join(dataDir, "revocations.ndjson"),
		quarantines: filepath.Join(dataDir, "quarantines.ndjson"),
		auths:       filepath.Join(dataDir, "authorizations.ndjson"),
		consumes:    filepath.Join(dataDir, "consumptions.ndjson"),
		events:      filepath.Join(dataDir, "revocation_events.ndjson"),
		lockPath:    filepath.Join(dataDir, ".store.lock"),
	}, nil
}

// lockWrite serialises a read-modify-write section against every goroutine AND every process using this data directory (flock on .store.lock).
// A failure to lock is returned, never ignored: the caller must refuse.
func (fs *FileStore) lockWrite() (func(), error) {
	fs.mu.Lock()
	f, err := os.OpenFile(fs.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fs.mu.Unlock()
		return nil, fmt.Errorf("store lock: %w", err)
	}
	if err := flockFile(f, true); err != nil {
		_ = f.Close()
		fs.mu.Unlock()
		return nil, fmt.Errorf("store lock: %w", err)
	}
	return func() { funlockFile(f); _ = f.Close(); fs.mu.Unlock() }, nil
}

func (fs *FileStore) Ping() error {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if _, err := os.Stat(fs.dataDir); err != nil {
		return fmt.Errorf("data directory unavailable: %w", err)
	}
	probe := filepath.Join(fs.dataDir, ".ping-probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return fmt.Errorf("data directory write check failed: %w", err)
	}
	_ = os.Remove(probe)
	return nil
}

func (fs *FileStore) SaveDecision(d admission.Decision) error {
	unlock, lerr := fs.lockWrite()
	if lerr != nil {
		return lerr
	}
	defer unlock()
	if d.DecisionID == "" {
		return fmt.Errorf("decision has no decision_id")
	}
	existing, err := readNDJSON[admission.Decision](fs.decisions)
	if err != nil {
		return err
	}
	for _, e := range existing {
		if e.DecisionID == d.DecisionID {
			return fmt.Errorf("decision_id %q already exists: decision ids are unique", d.DecisionID)
		}
	}
	return appendNDJSON(fs.decisions, d)
}

func (fs *FileStore) GetDecisions() ([]admission.Decision, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return readNDJSON[admission.Decision](fs.decisions)
}

func (fs *FileStore) Promote(p Promotion) error {
	unlock, lerr := fs.lockWrite()
	if lerr != nil {
		return lerr
	}
	defer unlock()

	if p.DecisionID == "" {
		return fmt.Errorf("promotion requires a valid decision_id proving prior ALLOW admission decision")
	}

	decs, err := readNDJSON[admission.Decision](fs.decisions)
	if err != nil {
		return fmt.Errorf("read decisions for promotion check: %w", err)
	}

	var validDecision *admission.Decision
	for _, d := range decs {
		if d.DecisionID == p.DecisionID {
			validDecision = &d
			break
		}
	}

	if validDecision == nil {
		return fmt.Errorf("decision_id %q not found in decision store", p.DecisionID)
	}
	if validDecision.Decision != admission.Allow {
		return fmt.Errorf("decision_id %q is %s, promotion requires ALLOW decision", p.DecisionID, validDecision.Decision)
	}
	if validDecision.Subject.Digest != p.Digest {
		return fmt.Errorf("decision digest %s mismatch promotion digest %s", validDecision.Subject.Digest, p.Digest)
	}
	if validDecision.Environment != p.Environment {
		return fmt.Errorf("decision environment %s mismatch promotion environment %s", validDecision.Environment, p.Environment)
	}
	if validDecision.Tenant != p.Tenant {
		return fmt.Errorf("decision tenant %q mismatch promotion tenant %q", validDecision.Tenant, p.Tenant)
	}
	if !validDecision.ExpiresAt.IsZero() && time.Now().After(validDecision.ExpiresAt) {
		return fmt.Errorf("decision_id %q has expired at %s", p.DecisionID, validDecision.ExpiresAt.Format(time.RFC3339))
	}

	// Check revocation status for promotion target digest and environment
	allRevs, err := readNDJSON[Revocation](fs.revocations)
	if err != nil {
		return fmt.Errorf("read revocations for promotion check: %w", err)
	}
	for _, r := range allRevs {
		if r.Digest == p.Digest && envApplies(r.Environment, p.Environment) && TenantApplies(r.Tenant, p.Tenant) {
			return fmt.Errorf("digest %s is revoked in environment %q, promotion denied", p.Digest, p.Environment)
		}
	}

	// Check quarantine status for promotion target digest and environment
	allQuars, err := readNDJSON[Quarantine](fs.quarantines)
	if err != nil {
		return fmt.Errorf("read quarantines for promotion check: %w", err)
	}
	for _, q := range allQuars {
		if q.Digest == p.Digest && envApplies(q.Environment, p.Environment) && TenantApplies(q.Tenant, p.Tenant) {
			return fmt.Errorf("digest %s is quarantined in environment %q, promotion denied", p.Digest, p.Environment)
		}
	}

	if p.ID == "" {
		p.ID = newID("promo")
	}
	if p.PromotedAt.IsZero() {
		p.PromotedAt = time.Now().UTC()
	}
	return appendNDJSON(fs.promotions, p)
}

func (fs *FileStore) GetPromotions(env string) ([]Promotion, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	all, err := readNDJSON[Promotion](fs.promotions)
	if err != nil {
		return nil, err
	}
	if env == "" {
		return all, nil
	}
	var filtered []Promotion
	for _, item := range all {
		if item.Environment == env {
			filtered = append(filtered, item)
		}
	}
	return filtered, nil
}

func (fs *FileStore) Revoke(r Revocation) error {
	unlock, lerr := fs.lockWrite()
	if lerr != nil {
		return lerr
	}
	defer unlock()
	if r.ID == "" {
		r.ID = newID("rev")
	}
	if r.RevokedAt.IsZero() {
		r.RevokedAt = time.Now().UTC()
	}
	if err := fs.appendEventsLocked(revokeEvent(r)); err != nil {
		return err
	}
	return appendNDJSON(fs.revocations, r)
}

func (fs *FileStore) GetRevocations(env string) ([]Revocation, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	all, err := readNDJSON[Revocation](fs.revocations)
	if err != nil {
		return nil, err
	}
	if env == "" {
		return all, nil
	}
	var filtered []Revocation
	for _, item := range all {
		if item.Environment == env {
			filtered = append(filtered, item)
		}
	}
	return filtered, nil
}

func (fs *FileStore) IsRevoked(digest, env string) (bool, error) {
	return fs.IsRevokedFor(digest, env, "")
}

func (fs *FileStore) IsRevokedFor(digest, env, tenant string) (bool, error) {
	// All revocations, not those filtered to env: a revocation without an environment applies to every environment (as in SQLStore.IsRevoked).
	revs, err := fs.GetRevocations("")
	if err != nil {
		return false, err
	}
	for _, r := range revs {
		if r.Digest == digest && envApplies(r.Environment, env) && TenantApplies(r.Tenant, tenant) {
			return true, nil
		}
	}
	return false, nil
}

func (fs *FileStore) Quarantine(q Quarantine) error {
	unlock, lerr := fs.lockWrite()
	if lerr != nil {
		return lerr
	}
	defer unlock()
	if q.ID == "" {
		q.ID = newID("quar")
	}
	if q.QuarantinedAt.IsZero() {
		q.QuarantinedAt = time.Now().UTC()
	}
	if err := fs.appendEventsLocked(quarantineEvent(q)); err != nil {
		return err
	}
	return appendNDJSON(fs.quarantines, q)
}

func (fs *FileStore) GetQuarantines(env string) ([]Quarantine, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	all, err := readNDJSON[Quarantine](fs.quarantines)
	if err != nil {
		return nil, err
	}
	if env == "" {
		return all, nil
	}
	var filtered []Quarantine
	for _, item := range all {
		if item.Environment == "" || item.Environment == env {
			filtered = append(filtered, item)
		}
	}
	return filtered, nil
}

func (fs *FileStore) IsQuarantined(digest, env string) (bool, error) {
	return fs.IsQuarantinedFor(digest, env, "")
}

func (fs *FileStore) IsQuarantinedFor(digest, env, tenant string) (bool, error) {
	quars, err := fs.GetQuarantines("")
	if err != nil {
		return false, err
	}
	for _, q := range quars {
		if q.Digest == digest && envApplies(q.Environment, env) && TenantApplies(q.Tenant, tenant) {
			return true, nil
		}
	}
	return false, nil
}

func (fs *FileStore) Unquarantine(id string) error { return fs.UnquarantineFor(id, "") }

func (fs *FileStore) UnquarantineFor(id, tenant string) error {
	unlock, lerr := fs.lockWrite()
	if lerr != nil {
		return lerr
	}
	defer unlock()
	all, err := readNDJSON[Quarantine](fs.quarantines)
	if err != nil {
		return err
	}
	var remaining []Quarantine
	var lifted []revfeed.Event
	now := time.Now()
	for _, q := range all {
		if (q.ID != id && q.Digest != id) || (tenant != "" && q.Tenant != tenant) {
			remaining = append(remaining, q)
		} else {
			lifted = append(lifted, unquarantineEvent(q, now))
		}
	}
	if err := fs.appendEventsLocked(lifted...); err != nil {
		return err
	}
	return rewriteNDJSON(fs.quarantines, remaining)
}

func (fs *FileStore) Backup() ([]byte, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	decs, err := readNDJSON[admission.Decision](fs.decisions)
	if err != nil {
		return nil, fmt.Errorf("read decisions for backup: %w", err)
	}
	proms, err := readNDJSON[Promotion](fs.promotions)
	if err != nil {
		return nil, fmt.Errorf("read promotions for backup: %w", err)
	}
	revs, err := readNDJSON[Revocation](fs.revocations)
	if err != nil {
		return nil, fmt.Errorf("read revocations for backup: %w", err)
	}
	quars, err := readNDJSON[Quarantine](fs.quarantines)
	if err != nil {
		return nil, fmt.Errorf("read quarantines for backup: %w", err)
	}

	auths, err := readNDJSON[Authorization](fs.auths)
	if err != nil {
		return nil, fmt.Errorf("read authorizations for backup: %w", err)
	}
	cons, err := readNDJSON[Consumption](fs.consumes)
	if err != nil {
		return nil, fmt.Errorf("read consumptions for backup: %w", err)
	}
	evs, err := readNDJSON[revfeed.Event](fs.events)
	if err != nil {
		return nil, fmt.Errorf("read revocation events for backup: %w", err)
	}
	backup := BackupData{
		SchemaVersion:    "1.0.0",
		ExportedAt:       time.Now().UTC(),
		Decisions:        decs,
		Promotions:       proms,
		Revocations:      revs,
		Quarantines:      quars,
		Authorizations:   auths,
		Consumptions:     cons,
		RevocationEvents: evs,
	}
	return json.MarshalIndent(backup, "", "  ")
}

func (fs *FileStore) Restore(data []byte) error {
	unlock, lerr := fs.lockWrite()
	if lerr != nil {
		return lerr
	}
	defer unlock()

	var backup BackupData
	if err := json.Unmarshal(data, &backup); err != nil {
		return fmt.Errorf("unmarshal backup data: %w", err)
	}
	if err := checkChain(backup.RevocationEvents); err != nil {
		return err // checked before anything is removed: a refused backup leaves the store as it was
	}

	_ = os.Remove(fs.decisions)
	_ = os.Remove(fs.promotions)
	_ = os.Remove(fs.revocations)
	_ = os.Remove(fs.quarantines)
	_ = os.Remove(fs.auths)
	_ = os.Remove(fs.consumes)
	_ = os.Remove(fs.events)
	if err := rewriteNDJSON(fs.events, backup.RevocationEvents); err != nil {
		return err
	}
	for _, a := range backup.Authorizations {
		if err := appendNDJSON(fs.auths, a); err != nil {
			return err
		}
	}
	for _, c := range backup.Consumptions {
		if err := appendNDJSON(fs.consumes, c); err != nil {
			return err
		}
	}

	for _, d := range backup.Decisions {
		if err := appendNDJSON(fs.decisions, d); err != nil {
			return err
		}
	}
	for _, p := range backup.Promotions {
		if err := appendNDJSON(fs.promotions, p); err != nil {
			return err
		}
	}
	for _, r := range backup.Revocations {
		if err := appendNDJSON(fs.revocations, r); err != nil {
			return err
		}
	}
	for _, q := range backup.Quarantines {
		if err := appendNDJSON(fs.quarantines, q); err != nil {
			return err
		}
	}
	return nil
}

func appendNDJSON(path string, v any) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func readNDJSON[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var items []T
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var item T
		if err := json.Unmarshal(line, &item); err != nil {
			return nil, fmt.Errorf("parse line in %s: %w", path, err)
		}
		items = append(items, item)
	}
	return items, scanner.Err()
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}
