//go:build !linux && !darwin && !windows

package localfs

import "os"

const readFlags = os.O_RDONLY

func isSymlinkLoop(error) bool { return false }

func ordinary(os.FileInfo) bool { return false }

func singleLink(*os.File, os.FileInfo) (bool, error) { return false, nil }

func sameChangeTime(os.FileInfo, os.FileInfo) bool { return false }
