//go:build unix

package main

import (
	"errors"
	"io/fs"
	"syscall"
)

func fileOwner(fi fs.FileInfo) (int, int, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid), true
	}
	return -1, -1, false
}

func isReadOnlyFSError(err error) bool {
	return errors.Is(err, syscall.EROFS)
}
