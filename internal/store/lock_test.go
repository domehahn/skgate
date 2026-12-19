package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The cross-process lock is real on every supported platform (flock on unix, LockFileEx on Windows): a second handle on the lock file blocks
// while the first holds it and gets it once the first releases it. Two handles behave like two processes for both primitives.
func TestStoreLockExcludesASecondHandleUntilReleased(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".store.lock")
	open := func() *os.File {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	a, b := open(), open()
	if err := flockFile(a, true); err != nil {
		t.Fatalf("first lock: %v", err)
	}
	got := make(chan error, 1)
	go func() { got <- flockFile(b, true) }()
	select {
	case err := <-got:
		t.Fatalf("second handle got the exclusive lock while the first held it (err=%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	funlockFile(a)
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("second lock after release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second handle never got the lock after the first released it")
	}
	funlockFile(b)
}
