//go:build linux || darwin

package localfs

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestInputReadErrorPreservesFilesystemCause(t *testing.T) {
	for _, tc := range []struct {
		cause       error
		operational bool
	}{
		{syscall.ELOOP, false},
		{syscall.EIO, true},
	} {
		t.Run(tc.cause.Error(), func(t *testing.T) {
			pathErr := &os.PathError{Op: "open", Path: "input.json", Err: tc.cause}
			err := inputReadError(pathErr)
			var got *os.PathError
			if errors.Is(err, ErrReadIO) != tc.operational ||
				!errors.Is(err, tc.cause) || !errors.As(err, &got) || got != pathErr {
				t.Errorf("inputReadError(%v) = %v; want operational=%v and original cause", pathErr, err, tc.operational)
			}
		})
	}
}
