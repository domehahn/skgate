//go:build !unix

package store

import (
	"errors"
	"os"
)

// The file store needs cross-process locking; without it consumption could not be made atomic, so it refuses to operate (fail closed).
func flockFile(f *os.File, exclusive bool) error {
	return errors.New("the file store requires a unix platform (cross-process file locks); use --storage postgres")
}

func funlockFile(f *os.File) {}
