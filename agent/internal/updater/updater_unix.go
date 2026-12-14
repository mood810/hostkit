//go:build unix

package updater

import (
	"os"
	"syscall"
)

func openUnixExecTemp(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o755)
}
