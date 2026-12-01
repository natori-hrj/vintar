//go:build windows

package localfs

import (
	"os"
	"path/filepath"
	"syscall"
)

// renameDirNoReplace atomically renames oldName to newName within parent only
// when newName does not already exist. MoveFileW does not set
// MOVEFILE_REPLACE_EXISTING and fails atomically on any existing target.
func renameDirNoReplace(parent *os.Root, oldName, newName string) error {
	from, err := syscall.UTF16PtrFromString(filepath.Join(parent.Name(), oldName))
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(filepath.Join(parent.Name(), newName))
	if err != nil {
		return err
	}
	return syscall.MoveFile(from, to)
}
