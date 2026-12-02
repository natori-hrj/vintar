//go:build windows

package localfs

import (
	"os"

	"golang.org/x/sys/windows"
)

const (
	windowsPtrSize = 4 << (^uintptr(0) >> 63)
	// sizeof(windows.OBJECT_ATTRIBUTES): 24 on 32-bit, 48 on 64-bit.
	windowsObjectAttributesSize = 6 * windowsPtrSize
)

// renameDirNoReplace atomically renames oldName to newName relative to parent's
// opened directory handle only when newName does not already exist. Using
// NtCreateFile + NtSetInformationFile(FileRenameInformation, ReplaceIfExists=0)
// keeps the operation independent of the process working directory and prevents
// replacing any existing target (including an empty directory or reparse point).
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
	objectName, err := windows.NewNTUnicodeString(oldName)
	if err != nil {
		return err
	}

	var renameErr error
	if err := raw.Control(func(fd uintptr) {
		parentHandle := windows.Handle(fd)
		oa := &windows.OBJECT_ATTRIBUTES{
			Length:        windowsObjectAttributesSize,
			RootDirectory: parentHandle,
			ObjectName:    objectName,
		}
		var (
			h    windows.Handle
			iosb windows.IO_STATUS_BLOCK
		)
		err := windows.NtCreateFile(
			&h,
			windows.SYNCHRONIZE|windows.DELETE,
			oa,
			&iosb,
			nil,
			0,
			windows.FILE_SHARE_DELETE|windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			windows.FILE_OPEN,
			windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
			0,
			0,
		)
		if err != nil {
			renameErr = ntStatusError(err)
			return
		}
		defer windows.CloseHandle(h)

		infoBuf, err := encodeWindowsFileRenameInfo(uint64(parentHandle), newName, windowsPtrSize)
		if err != nil {
			renameErr = err
			return
		}
		err = windows.NtSetInformationFile(
			h,
			&iosb,
			&infoBuf[0],
			uint32(len(infoBuf)),
			windows.FileRenameInformation,
		)
		if err != nil {
			renameErr = ntStatusError(err)
		}
	}); err != nil {
		return err
	}
	return renameErr
}

func ntStatusError(err error) error {
	if st, ok := err.(windows.NTStatus); ok {
		return st.Errno()
	}
	return err
}
