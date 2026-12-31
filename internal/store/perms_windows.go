//go:build windows

package store

import "os"

func verifyOwnershipAndPerms(_ string, _ os.FileInfo) error {
	return nil
}
