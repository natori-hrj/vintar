//go:build darwin

package localfs

import (
	"os"

	"golang.org/x/sys/unix"
)

// renameDirNoReplace atomically renames oldName to newName within parent only
// when newName does not already exist (including as an empty directory).
func renameDirNoReplace(parent *os.Root, oldName, newName string) error {
	dir, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()

	raw, err := dir.SyscallConn()
	if err != nil {
		return err
	}
	var renameErr error
	if err := raw.Control(func(fd uintptr) {
		renameErr = unix.RenameatxNp(int(fd), oldName, int(fd), newName, unix.RENAME_EXCL)
	}); err != nil {
		return err
	}
	return renameErr
}
