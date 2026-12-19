package sandbox

import (
	"os/exec"
	"strconv"
	"strings"
)

// killTree makes a cancelled host process stop with its whole process tree.
func killTree(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
}

// KillUnder stops every process whose executable lies under dir (programs
// under test and the shims copied next to them), so nothing from one
// observation outlives it.
func KillUnder(dir string) string {
	ps := "$d = '" + strings.ReplaceAll(dir, "'", "''") + "'; " +
		"Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith($d, [System.StringComparison]::OrdinalIgnoreCase) } | " +
		"ForEach-Object { $_.ProcessName + ' ' + $_.Id; Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }"
	out, _ := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps).CombinedOutput()
	return strings.TrimSpace(string(out))
}
