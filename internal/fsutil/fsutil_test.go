package fsutil_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/fsutil/fsutiltest"
)

// A file created by CreatePrivate passes CheckPrivate; widened for others (chmod 644 on unix, an Everyone-read ACE on Windows) it is refused.
func TestCreatePrivatePassesAndWidenedAccessIsRefused(t *testing.T) {
	f := filepath.Join(t.TempDir(), "secret")
	if err := fsutil.WritePrivateFile(f, []byte("s3cret")); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.CheckPrivate(f); err != nil {
		t.Fatalf("owner-only file refused: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(f); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o, want 600", st.Mode().Perm())
		}
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "s3cret" {
		t.Fatalf("content %q %v", b, err)
	}
	if err := fsutiltest.GrantOthersRead(f); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.CheckPrivate(f); err == nil {
		t.Fatal("a file readable by others passed CheckPrivate")
	}
}

// CreatePrivate never overwrites an existing file (a key is never silently replaced), and CheckPrivate refuses what is not a regular file.
func TestCreatePrivateRefusesExistingAndCheckRefusesNonFiles(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "k")
	if err := fsutil.WritePrivateFile(f, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.WritePrivateFile(f, []byte("two")); err == nil {
		t.Fatal("existing file overwritten")
	}
	if b, _ := os.ReadFile(f); string(b) != "one" {
		t.Fatalf("content changed to %q", b)
	}
	if err := fsutil.CheckPrivate(dir); err == nil {
		t.Fatal("a directory passed CheckPrivate")
	}
	if err := fsutil.CheckPrivate(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing file passed CheckPrivate")
	}
}

// SyncDir succeeds on a directory (a real fsync on unix, a checked no-op on Windows) and fails on a missing one: the durability step is never
// silently skipped for a path that does not exist.
func TestSyncDir(t *testing.T) {
	dir := t.TempDir()
	if err := fsutil.SyncDir(dir); err != nil {
		t.Fatalf("SyncDir on a directory: %v", err)
	}
	if err := fsutil.SyncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("SyncDir on a missing directory succeeded")
	}
}
