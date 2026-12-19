//go:build windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SyncDir is a no-op on Windows: a directory handle cannot be fsynced there (FlushFileBuffers on it is refused with "Access is denied"). The
// callers fsync the file itself before the rename, so a crash can lose the rename but never leave a torn file; the rename's own durability rests on
// NTFS metadata journaling.
func SyncDir(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// trustedSIDs are the principals besides the file's owner that may hold an allow entry on a private file: the user running skgate, SYSTEM and
// BUILTIN\Administrators (who can take ownership of any file anyway, like root on unix).
func trustedSIDs() ([]*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("current user: %w", err)
	}
	sys, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	adm, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	return []*windows.SID{tu.User.Sid, sys, adm}, nil
}

// CheckPrivate refuses path unless it is a regular file whose DACL grants access only to its owner, the current user, SYSTEM and
// BUILTIN\Administrators. A NULL DACL (everyone has full access) and any ACE type it cannot interpret are refused (fail closed).
func CheckPrivate(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the file's security descriptor: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read the file's owner: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read the file's DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("has a NULL DACL (everyone has full access); restrict it to the owner, e.g. icacls <file> /inheritance:r /grant:r %USERNAME%:F")
	}
	trusted, err := trustedSIDs()
	if err != nil {
		return err
	}
	if owner != nil {
		trusted = append(trusted, owner)
	}
	var others []string
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d: %w", i, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue // applies to children only, not to this file
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("has an ACE of type %d that is not understood; restrict the ACL to the owner", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		ok := false
		for _, t := range trusted {
			if sid.Equals(t) {
				ok = true
				break
			}
		}
		if !ok {
			others = append(others, sid.String())
		}
	}
	if len(others) > 0 {
		return fmt.Errorf("is accessible to %s besides its owner; restrict its ACL to the owner, e.g. icacls <file> /inheritance:r /grant:r %%USERNAME%%:F", strings.Join(others, ", "))
	}
	return nil
}

// CreatePrivate creates path for writing with a protected DACL that grants full access to the current user and SYSTEM only (no inherited
// entries); it fails if path exists. The security descriptor is applied by CreateFile itself, so the file never exists with a wider ACL.
func CreatePrivate(path string) (*os.File, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("current user: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + tu.User.Sid.String() + ")(A;;FA;;;SY)")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
