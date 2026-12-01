//go:build !linux && !darwin && !windows

package localfs

import "os"

func renameDirNoReplace(*os.Root, string, string) error {
	return errPublish
}
