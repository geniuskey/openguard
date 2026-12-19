//go:build !windows

package sandbox

import "os/exec"

// killTree: host processes run only on the Windows host executor.
func killTree(cmd *exec.Cmd) {}

// KillUnder is only needed on the Windows host executor.
func KillUnder(dir string) string { return "" }
