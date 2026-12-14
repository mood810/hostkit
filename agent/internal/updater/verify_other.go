//go:build !linux

package updater

import (
	"errors"
	"os"
)

func verifyPlatformBinary(data []byte) error {
	if len(data) < 4 {
		return errors.New("binary payload too small")
	}
	return nil
}

func openTempExec(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o755)
}
