//go:build !unix

package buffer

import "os"

func openAppendNoFollow0600(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
}

func openReadNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

func openCreateExclusiveNoFollow0600(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

func checkPermissions(_ os.FileMode) error {
	return nil
}
