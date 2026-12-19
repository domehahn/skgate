// Package fsutil holds the platform-specific file primitives skgate's durability and key-custody guarantees rest on:
//
//   - SyncDir makes a file creation or rename durable by fsyncing the containing directory. On unix this is a real fsync of the directory; Windows
//     has no directory fsync, so there it is a no-op and the rename's durability rests on NTFS metadata journaling (weaker: a crash right after the
//     rename may still lose it, never leave a torn file, because the file itself was fsynced before the rename).
//   - CheckPrivate refuses a secret file (a private key, a token) that anyone but its owner can read. On unix that is the mode check
//     (no group/other bits at all). Windows has no 0600 mode, so there it inspects the file's DACL: only the owner, the user running skgate,
//     SYSTEM and BUILTIN\Administrators may hold an allow entry; a NULL DACL or any other allow entry is refused.
//   - CreatePrivate creates a new secret file (never overwrites): mode 0600 on unix, a protected DACL granting only the current user and SYSTEM on
//     Windows (applied at creation, so there is no moment with an inherited ACL).
package fsutil
