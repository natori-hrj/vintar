//go:build linux || darwin

package localfs

import (
	"os"
	"syscall"
)

// O_NONBLOCK keeps a replacement FIFO from blocking before f.Stat.
const readFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW

func ordinary(info os.FileInfo) bool {
	return info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0
}

func singleLink(_ *os.File, info os.FileInfo) bool {
	return info.Sys().(*syscall.Stat_t).Nlink == 1
}
