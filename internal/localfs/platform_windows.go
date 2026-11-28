package localfs

import (
	"os"
	"syscall"
)

const readFlags = os.O_RDONLY | syscall.FILE_FLAG_OPEN_REPARSE_POINT

func ordinary(info os.FileInfo) bool {
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && attrs.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func singleLink(file *os.File, _ os.FileInfo) bool {
	handle := syscall.Handle(file.Fd())
	kind, err := syscall.GetFileType(handle)
	var info syscall.ByHandleFileInformation
	return err == nil && kind == syscall.FILE_TYPE_DISK &&
		syscall.GetFileInformationByHandle(handle, &info) == nil &&
		info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
		info.NumberOfLinks == 1
}

// os.FileInfo exposes LastWriteTime on Windows, checked by SameSnapshot.
func sameChangeTime(os.FileInfo, os.FileInfo) bool { return true }
