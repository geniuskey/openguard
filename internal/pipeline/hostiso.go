package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// HostIsolationFacts describes the boundary of the host executor.
type HostIsolationFacts struct {
	OS       string            `json:"os"`
	Profiles map[string]string `json:"firewall_profiles"`
	Probes   map[string]string `json:"probes"`
	Image    string            `json:"runner_image,omitempty"`
	Summary  string            `json:"summary"`
}

var lookPath = exec.LookPath

// HostIsolation checks that this host may run untrusted builds and
// programs directly. All of the following must hold, otherwise it returns
// an error and the caller must report the work as not verified:
//
//   - the host declares itself disposable (OPENGUARD_EPHEMERAL_HOST=1,
//     set only by CI jobs on single-use VMs, never on a workstation);
//   - on Windows: every firewall profile is enabled with outbound traffic
//     blocked by default (sandbox/windows/isolate.ps1);
//   - direct outbound connections from this process fail.
func HostIsolation(ctx context.Context) (*HostIsolationFacts, error) {
	f := &HostIsolationFacts{OS: runtime.GOOS + "/" + runtime.GOARCH, Profiles: map[string]string{}, Probes: map[string]string{}}
	if os.Getenv("OPENGUARD_EPHEMERAL_HOST") != "1" {
		return f, errors.New("OPENGUARD_EPHEMERAL_HOST=1 is not set: the host executor runs untrusted code directly and is only allowed on a disposable VM")
	}
	if v := os.Getenv("ImageOS"); v != "" {
		f.Image = v + " " + os.Getenv("ImageVersion")
	}
	if runtime.GOOS != "windows" {
		return f, fmt.Errorf("the host executor is implemented for Windows only (this is %s)", runtime.GOOS)
	}
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultOutboundAction | ForEach-Object { '{0} {1} {2}' -f $_.Name,$_.Enabled,$_.DefaultOutboundAction }").CombinedOutput()
	if err != nil {
		return f, fmt.Errorf("reading firewall profiles: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 3 {
			continue
		}
		f.Profiles[parts[0]] = parts[1] + " outbound=" + parts[2]
		if parts[1] != "True" || parts[2] != "Block" {
			return f, fmt.Errorf("firewall profile %s is not enabled with outbound Block (%s); run sandbox/windows/isolate.ps1 first", parts[0], f.Profiles[parts[0]])
		}
	}
	if len(f.Profiles) == 0 {
		return f, errors.New("no firewall profiles found")
	}
	for _, addr := range []string{"1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443"} {
		conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			f.Probes[addr] = "CONNECTED"
			return f, fmt.Errorf("outbound probe to %s connected: the network is not blocked for programs started here", addr)
		}
		f.Probes[addr] = "blocked (" + shortErr(err) + ")"
	}
	f.Summary = "disposable VM, Windows Firewall outbound default Block on all profiles; probes to 1.1.1.1:443, 8.8.8.8:53 and an IPv6 address failed"
	return f, nil
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return clip(s, 80)
}

// recordHostIsolation stores the checked facts in run.json.
func (c *Ctx) recordHostIsolation(f *HostIsolationFacts) {
	for k, v := range f.flat() {
		c.Run.Manifest.Host["host_executor."+k] = v
	}
	_ = c.Run.Save()
}

// flat renders the facts as strings.
func (f *HostIsolationFacts) flat() map[string]string {
	m := map[string]string{"host_os": f.OS, "runner_image": f.Image, "summary": f.Summary}
	b, _ := json.Marshal(f.Profiles)
	m["firewall_profiles"] = string(b)
	b, _ = json.Marshal(f.Probes)
	m["probes"] = string(b)
	return m
}
