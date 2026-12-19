//go:build !windows

// Package fsutiltest lets tests widen a secret file's access the way a careless operator would, on each platform, so that the refusal of
// fsutil.CheckPrivate is exercised for real on unix and on Windows alike.
package fsutiltest

import "os"

// GrantOthersRead makes path readable by group and others (mode 0644).
func GrantOthersRead(path string) error { return os.Chmod(path, 0o644) }
