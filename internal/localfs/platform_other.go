//go:build !linux && !darwin && !windows

package localfs

import "os"

const readFlags = os.O_RDONLY

func ordinary(os.FileInfo) bool { return false }

func singleLink(*os.File, os.FileInfo) bool { return false }

func sameChangeTime(os.FileInfo, os.FileInfo) bool { return false }
