package localfs

import (
	"os"
	"syscall"
)

const readFlags = os.O_RDONLY | syscall.FILE_FLAG_OPEN_REPARSE_POINT

func isSymlinkLoop(error) bool { return false }

func ordinary(info os.FileInfo) bool {
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func singleLink(file *os.File, _ os.FileInfo) (bool, error) {
	handle := syscall.Handle(file.Fd())
	kind, err := syscall.GetFileType(handle)
	if err != nil || kind != syscall.FILE_TYPE_DISK {
		return false, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return false, err
	}
	return info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
		info.NumberOfLinks == 1, nil
}

// os.FileInfo exposes LastWriteTime on Windows, checked by SameSnapshot.
func sameChangeTime(os.FileInfo, os.FileInfo) bool { return true }
