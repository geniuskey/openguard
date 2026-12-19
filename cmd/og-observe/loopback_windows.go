//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// runRemote runs the remote shell with the shim's standard streams and
// returns its exit code. Without argv the command line goes to cmd.exe as
// Windows OpenSSH passes it to its default shell: unparsed.
func runRemote(r *loopbackRemote, argv []string, remote string) int {
	var cmd *exec.Cmd
	if argv != nil {
		cmd = exec.Command(argv[0], argv[1:]...)
	} else {
		comspec := os.Getenv("ComSpec")
		if comspec == "" {
			comspec = `C:\Windows\System32\cmd.exe`
		}
		cmd = exec.Command(comspec)
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /c ` + remote}
	}
	cmd.Dir = r.home
	cmd.Env = r.env()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "openguard-observer: loopback remote %s: %v\n", r.label, err)
		return 255
	}
	return 0
}
