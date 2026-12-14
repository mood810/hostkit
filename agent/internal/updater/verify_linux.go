//go:build linux

package updater

import "os"

func verifyPlatformBinary(data []byte) error {
	return VerifyELF(data)
}

func openTempExec(path string) (*os.File, error) {
	// Keep 0755 permission enforcement + symlink protection (O_NOFOLLOW via syscall in linux).
	return openUnixExecTemp(path)
}
