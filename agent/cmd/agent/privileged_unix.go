//go:build unix

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

// setCmdCredential makes a directly executed command run as uid/gid with no
// supplementary groups.
func setCmdCredential(cmd *exec.Cmd, uid, gid int) error {
	if uid < 0 || gid < 0 {
		return errors.New("invalid uid/gid")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	return nil
}
