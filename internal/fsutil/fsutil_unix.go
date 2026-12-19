//go:build !windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
)

// SyncDir fsyncs dir so that a file created or renamed in it survives a crash.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// CheckPrivate refuses path unless it is a regular file with no group or other permission bits.
func CheckPrivate(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("must not be readable by group or others (mode %o); use chmod 600", st.Mode().Perm())
	}
	return nil
}

// CreatePrivate creates path for writing with mode 0600; it fails if path exists.
func CreatePrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	// umask can only clear bits, but be explicit: the key is never created wider than 0600.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}
