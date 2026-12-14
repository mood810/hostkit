//go:build !unix

package updater

import "os"

func openUnixExecTemp(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o755)
}
