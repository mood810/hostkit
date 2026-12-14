//go:build unix

package buffer

import (
	"os"
	"syscall"
)

func openAppendNoFollow0600(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
}

func openReadNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func openCreateExclusiveNoFollow0600(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
}

func checkPermissions(mode os.FileMode) error {
	if mode.Perm()&0o077 != 0 {
		return ErrLoosePermissions
	}
	return nil
}
