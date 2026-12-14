//go:build !linux

package metrics

import "errors"

// Statfs is only implemented on Linux.
func Statfs(string) (FSUsage, error) { return FSUsage{}, errors.New("statfs: unsupported platform") }
