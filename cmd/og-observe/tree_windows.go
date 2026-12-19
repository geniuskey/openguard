package main

import (
	"os/exec"
	"strconv"
)

// killTree makes a timed-out step stop the whole process tree (taskkill /T),
// not only its first process: a child left behind would keep the output
// pipes open.
func killTree(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
}
