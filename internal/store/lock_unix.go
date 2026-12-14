//go:build unix

package store

import (
	"os"
	"syscall"
)

// flockFile takes an exclusive (or shared) advisory lock on f, blocking until it is granted. It serialises every process that uses the same
// data directory, not only goroutines of this one.
func flockFile(f *os.File, exclusive bool) error {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if err != syscall.EINTR {
			return err
		}
	}
}

func funlockFile(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
