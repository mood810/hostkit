//go:build !unix

package main

import "io/fs"

func fileOwner(fs.FileInfo) (int, int, bool) { return -1, -1, false }

func isReadOnlyFSError(error) bool { return false }
