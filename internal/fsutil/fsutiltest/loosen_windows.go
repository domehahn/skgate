//go:build windows

// Package fsutiltest lets tests widen a secret file's access the way a careless operator would, on each platform, so that the refusal of
// fsutil.CheckPrivate is exercised for real on unix and on Windows alike.
package fsutiltest

import "golang.org/x/sys/windows"

// GrantOthersRead replaces path's DACL with one that also lets Everyone (S-1-1-0) read it.
func GrantOthersRead(path string) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + tu.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
