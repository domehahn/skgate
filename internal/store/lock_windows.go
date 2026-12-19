//go:build windows

package store

import (
	"os"

	"golang.org/x/sys/windows"
)

// flockFile takes an exclusive (or shared) lock on the first byte of f with LockFileEx, blocking until it is granted. Like flock on unix it
// serialises every process (and every handle) that uses the same data directory, not only goroutines of this one; the lock is released by
// funlockFile or when the handle is closed (also when the process dies).
func flockFile(f *os.File, exclusive bool) error {
	var flags uint32
	if exclusive {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	ol := new(windows.Overlapped)
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, ol)
}

func funlockFile(f *os.File) {
	ol := new(windows.Overlapped)
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
