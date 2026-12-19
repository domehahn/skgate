//go:build !unix && !windows

package store

import (
	"errors"
	"os"
)

// The file store needs cross-process locking; without it consumption could not be made atomic, so it refuses to operate (fail closed).
func flockFile(f *os.File, exclusive bool) error {
	return errors.New("the file store requires cross-process file locks (unix flock or Windows LockFileEx), which this platform lacks; use --storage postgres")
}

func funlockFile(f *os.File) {}
