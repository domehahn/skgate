package fsutil

import "os"

// WritePrivateFile creates path with CreatePrivate (owner-only, never overwriting) and writes data to it. A partial file is removed on error.
func WritePrivateFile(path string, data []byte) error {
	f, err := CreatePrivate(path)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
