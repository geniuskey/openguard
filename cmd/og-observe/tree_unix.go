//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// killTree makes a timed-out step stop the whole process group, not only
// its first process: a child left behind would keep the output pipes open.
func killTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
