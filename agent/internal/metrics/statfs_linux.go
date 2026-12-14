//go:build linux

package metrics

import "syscall"

// Statfs reads filesystem counters with the statfs(2) system call.
func Statfs(path string) (FSUsage, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return FSUsage{}, err
	}
	return FSUsage{Blocks: s.Blocks, BFree: s.Bfree, BAvail: s.Bavail, BlockSize: uint64(s.Bsize)}, nil
}
