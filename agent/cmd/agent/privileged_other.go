//go:build !unix

package main

import (
	"errors"
	"os/exec"
)

func setCmdCredential(*exec.Cmd, int, int) error {
	return errors.New("running commands as another user is not supported on this platform")
}
