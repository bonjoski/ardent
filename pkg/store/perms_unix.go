//go:build !windows

package store

import (
	"fmt"
	"os"
	"syscall"
)

func verifyOwnershipAndPerms(p string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %q has overly permissive mode %04o (expected 0700)", ErrUnsafeStorePath, p, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("%w: %q owned by uid %d (expected %d)", ErrUnsafeStorePath, p, st.Uid, os.Getuid())
		}
	}
	return nil
}
