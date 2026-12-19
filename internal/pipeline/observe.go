package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// ObserveRecord is stages/observe/record.json.
type ObserveRecord struct {
	Primary      string            `json:"primary_environment"`
	Environments []string          `json:"environments"`
	Runs         []ObserveRunIndex `json:"runs"`
}

// ObserveRunIndex points at one observation.json.
type ObserveRunIndex struct {
	Environment string `json:"environment"`
	Subject     string `json:"subject"`
	Path        string `json:"path"`
	Error       string `json:"error,omitempty"`
}

// Observe runs the recipe's scenario on the original (primary environment)
// and on the build (every environment of the target). Nothing reaches the
// network: containers have no network device, the Windows VM blocks
// outbound traffic, the Linux VM has no route out.
func Observe(c *Ctx) error {
	if !c.Run.StageOK("collect") {
		return fmt.Errorf("collect has not completed in this run")
	}
	t := c.Recipe.Target
	rec := ObserveRecord{Environments: t.Environments}
	if len(t.Environments) > 0 {
		rec.Primary = t.Environments[0]
	}
	var checks []model.Check
	for i, id := range t.Environments {
		env, err := c.environment(id)
		if err != nil {
			return err
		}
		subjects := []string{"hardened"}
		if i == 0 {
			subjects = []string{"original", "hardened"}
		}
		for _, subj := range subjects {
			obs := c.observeOne(env, subj)
			path := filepath.Join(c.Run.Path(filepath.FromSlash(obs.RawDir)), "observation.json")
			_ = fsutil.WriteJSON(path, obs)
			rec.Runs = append(rec.Runs, ObserveRunIndex{Environment: env.ID, Subject: subj, Path: c.Run.Rel(path), Error: obs.Error})
			for _, ck := range c.dynamicChecks(obs) {
				if ck.Conditions == nil {
					ck.Conditions = map[string]string{}
				}
				ck.Conditions["environment"] = env.ID
				if i > 0 {
					ck.Required = ck.Required && ck.ID != "stability.resources"
				}
				checks = append(checks, ck)
			}
		}
	}
	if err := fsutil.WriteJSON(c.Run.Path("stages", "observe", "record.json"), rec); err != nil {
		return err
	}
	return c.writeChecks("observe", checks)
}

// observeOne prepares the program files and runs the scenario in one
// environment. Failures are recorded in the observation, never hidden.
func (c *Ctx) observeOne(env Environment, subject string) *Observation {
	obs := &Observation{Subject: subject, Environment: env.ID, EnvKind: env.Kind, Spawned: map[string]int{}, Resources: map[string]string{}}
	out := c.Run.Path("stages", "observe", env.ID, subject)
	_ = os.RemoveAll(out)
	_ = os.MkdirAll(out, 0o777)
	_ = os.Chmod(out, 0o777)
	obs.RawDir = c.Run.Rel(out)
	payload := c.Run.Path("stages", "observe", env.ID, subject+"-bin")
	bin, err := c.preparePayload(subject, payload)
	if err != nil {
		obs.Error = err.Error()
		return obs
	}
	obs.BinarySHA256, _, _ = fsutil.SHA256File(bin)
	idle := c.IdleSeconds
	if idle == 0 {
		idle = c.Recipe.Dynamic.IdleSeconds
	}
	if idle == 0 {
		idle = 45
	}
	c.logf("observe: %s on %s (%s)", subject, env.ID, env.Description)
	switch env.Kind {
	case "container":
		err = c.observeContainer(env, subject, payload, out, idle, obs)
	case "host":
		err = c.observeHost(env, subject, payload, out, idle, obs)
	case "vm":
		err = c.observeVM(env, subject, payload, out, idle, obs)
	default:
		err = fmt.Errorf("unsupported environment kind %q", env.Kind)
	}
	if err != nil {
		obs.Error = err.Error()
		c.Run.Note("observe", "%s/%s: %v", env.ID, subject, err)
	}
	c.parseObservation(obs, out)
	return obs
}

// preparePayload copies the program (and the files that ship with it) into
// dir, executable. It returns the program path.
func (c *Ctx) preparePayload(subject, dir string) (string, error) {
	t := c.Recipe.Target
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := filepath.Base(t.Artifact)
	switch subject {
	case "original":
		a, bin, ok := c.originalBinary()
		if !ok {
			return "", fmt.Errorf("no upstream release asset for %s", t.Platform)
		}
		if t.OriginalMember != "" {
			if err := fsutil.CopyTree(c.originalDir(), dir); err != nil {
				return "", err
			}
			bin = filepath.Join(dir, filepath.FromSlash(t.OriginalMember))
			name = filepath.Base(bin)
		} else if err := fsutil.CopyFile(c.Run.Path("inputs", "release", a.Name), filepath.Join(dir, name), 0o555); err != nil {
			return "", err
		}
	case "hardened":
		if !c.Run.StageOK("build") {
			return "", fmt.Errorf("build has not completed in this run")
		}
		if err := fsutil.CopyFile(c.hardenedBinary(), filepath.Join(dir, name), 0o555); err != nil {
			return "", err
		}
		for _, extra := range t.Ship {
			src := c.Run.Path("stages", "build", "out", filepath.FromSlash(extra))
			if err := fsutil.CopyTree(src, filepath.Join(dir, filepath.FromSlash(extra))); err != nil {
				if err2 := fsutil.CopyFile(src, filepath.Join(dir, filepath.FromSlash(extra)), 0o555); err2 != nil {
					return "", fmt.Errorf("copying %s: %v", extra, err)
				}
			}
		}
	}
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			switch {
			case info.IsDir():
				_ = os.Chmod(p, 0o755)
			case runtime.GOOS == "windows":
				// a read-only file could not be removed afterwards
				_ = os.Chmod(p, 0o755)
			default:
				_ = os.Chmod(p, 0o555)
			}
		}
		return nil
	})
	return filepath.Join(dir, name), nil
}

// observeContainer runs the scenario in a container of a Linux environment.
func (c *Ctx) observeContainer(env Environment, subject, payload, out string, idle int, obs *Observation) error {
	img, err := c.observerImage("observe", env)
	if err != nil {
		return fmt.Errorf("observer image: %w", err)
	}
	obs.Image = c.Run.Manifest.Images["observer."+env.ID]
	t := c.Recipe.Target
	obs.Conditions = map[string]string{
		"environment": env.Description,
		"network":     "none (no interface except loopback)",
		"egress":      "curl/wget/ssh/scp/sftp/nc/telnet replaced by the og-observe recording shim; git network subcommands refused, local ones forwarded",
		"tracing":     "strace -f (execve, connect, bind, listen, sendto, sendmsg)",
		"user":        "uid 1000, all capabilities dropped, no-new-privileges, read-only rootfs, tmpfs /tmp (noexec) and /og/remote (loopback SSH remotes)",
		"limits":      "1 GiB memory, 2 CPUs, 256 processes",
		"idle":        strconv.Itoa(idle) + "s with no input after startup",
		"test_data":   "fresh empty HOME; no real accounts, credentials, user files or networks attached",
	}
	spec := sandbox.Spec{Name: "og-observe-" + env.ID + "-" + subject, Image: img, Platform: t.DockerPlatform(),
		Command: []string{"/bin/bash", "/og/scenario.sh"},
		Env: map[string]string{"OG_IDLE_SECONDS": strconv.Itoa(idle), "OG_OUT": "/og/out", "OG_STRACE": "1",
			"OG_BIN": "/og/bin/" + filepath.Base(t.Artifact), "OG_OBSERVE": "/opt/og/og-observe", "OG_SHIMS": "/opt/og/shims",
			"OG_LOOPBACK_ROOT": "/og/remote"},
		Mounts: []sandbox.Mount{
			{Source: payload, Target: "/og/bin", ReadOnly: true},
			{Source: filepath.Join(c.Recipe.Dir, t.Dynamic), Target: "/og/scenario.sh", ReadOnly: true},
			{Source: out, Target: "/og/out"},
		},
		// /tmp is noexec; loopback remotes (og-observe) install programs and run them
		Memory: "1g", CPUs: "2", PIDs: 256, TmpfsSize: "512m", ExecTmpfs: "/og/remote",
		Timeout: time.Duration(idle+300) * time.Second}
	if subject == "original" && t.OriginalMember == "" {
		spec.Env["OG_BIN"] = "/og/bin/" + filepath.Base(t.Artifact)
	}
	if k, err := sandbox.Output(c.Context, sandbox.Spec{Name: "og-uname-" + env.ID, Image: img, Platform: t.DockerPlatform(),
		Entrypoint: &noEntrypoint, Command: []string{"uname", "-r"}, Timeout: time.Minute}); err == nil {
		obs.Conditions["kernel"] = strings.TrimSpace(k) + " (host kernel shared by the container)"
	}
	return c.container("observe", spec, c.Run.Path("stages", "observe", "logs", env.ID+"-"+subject+".log"))
}

// observeHost runs the scenario directly on the isolated Windows VM.
func (c *Ctx) observeHost(env Environment, subject, payload, out string, idle int, obs *Observation) error {
	iso, err := HostIsolation(c.Context)
	if err != nil {
		return fmt.Errorf("not run: %w", err)
	}
	c.recordHostIsolation(iso)
	t := c.Recipe.Target
	shim, err := observeShimPath()
	if err != nil {
		return err
	}
	// Rust's Command on Windows looks in the program's own directory first,
	// so the shims go next to the program; a second copy on PATH catches
	// tools started by shells inside the program (workload).
	shims := filepath.Join(filepath.Dir(payload), subject+"-shims")
	_ = os.RemoveAll(shims)
	_ = os.MkdirAll(shims, 0o755)
	cfg, _ := json.Marshal(map[string]string{"out": out})
	for _, d := range []string{payload, shims} {
		for _, tool := range []string{"curl", "wget", "ssh", "scp", "sftp", "git"} {
			if err := fsutil.CopyFile(shim, filepath.Join(d, tool+".exe"), 0o755); err != nil {
				return err
			}
		}
		_ = os.WriteFile(filepath.Join(d, "og-observe.json"), cfg, 0o644)
	}
	home := filepath.Join(filepath.Dir(payload), subject+"-home")
	_ = os.RemoveAll(home)
	_ = os.MkdirAll(home, 0o755)
	// Loopback SSH remotes (og-observe) get a short root: installers on a
	// Windows "remote" build paths that pass MAX_PATH under the run directory.
	loop := filepath.Join(filepath.VolumeName(payload)+string(filepath.Separator), "og", "lb-"+subject)
	_ = os.RemoveAll(loop)
	obs.Image = "host"
	obs.Conditions = map[string]string{
		"environment": env.Description,
		"network":     iso.Summary,
		"egress":      "curl/wget/ssh/scp/sftp/git replaced by the og-observe recording shim next to the program and first on PATH; git network subcommands refused, local ones forwarded",
		"tracing":     "Windows security audit: process creation (4688, with command line), Filtering Platform connections (5156 allowed, 5157 blocked); DNS client log (3006)",
		"idle":        strconv.Itoa(idle) + "s with no input after startup",
		"test_data":   "fresh empty HOME, XDG config/state directories and working directory; no real accounts, credentials or user files",
		"runner":      iso.Image,
	}
	lf, _ := sandbox.OpenLog(c.Run.Path("stages", "observe", "logs", env.ID+"-"+subject+".log"))
	defer lf.Close()
	rec, err := sandbox.RunHost(c.Context, sandbox.HostSpec{Name: "og-observe-" + env.ID + "-" + subject,
		Command: scriptCommand(filepath.Join(c.Recipe.Dir, t.Dynamic)),
		Env: map[string]string{"OG_IDLE_SECONDS": strconv.Itoa(idle), "OG_OUT": out, "OG_BIN": filepath.Join(payload, filepath.Base(t.Artifact)),
			"OG_OBSERVE": shim, "OG_SHIMS": shims, "OG_HOME": home, "OG_LOOPBACK_ROOT": loop},
		Dir: home, Timeout: time.Duration(idle+600) * time.Second, Stdout: lf, Stderr: lf, Isolation: iso.Summary})
	// Nothing started from the payload or the shims may outlive the run.
	for _, d := range []string{filepath.Dir(payload), loop} {
		if left := sandbox.KillUnder(d); left != "" {
			rec.Note = strings.TrimSpace(rec.Note + " stopped after the scenario: " + strings.ReplaceAll(left, "\r\n", ", "))
			fmt.Fprintf(lf, "\nopenguard: stopped leftover processes: %s\n", left)
		}
	}
	c.Run.AddContainer("observe", rec)
	if err != nil {
		return err
	}
	// The program ran with the VM's (administrator) rights: an observation
	// is only valid if the isolation was still in place when it ended.
	if _, err := HostIsolation(c.Context); err != nil {
		return fmt.Errorf("host isolation no longer holds after the scenario: %w", err)
	}
	return nil
}

// observeShimPath finds og-observe(.exe): $OPENGUARD_OBSERVE, or next to
// the engine binary.
func observeShimPath() (string, error) {
	if p := os.Getenv("OPENGUARD_OBSERVE"); p != "" && fsutil.Exists(p) {
		return p, nil
	}
	exe, err := os.Executable()
	if err == nil {
		for _, n := range []string{"og-observe.exe", "og-observe"} {
			p := filepath.Join(filepath.Dir(exe), n)
			if fsutil.Exists(p) {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("og-observe not found: build it next to openguard (go build -o bin/ ./cmd/...) or set OPENGUARD_OBSERVE")
}

// --- Windows event parsing ------------------------------------------------------

// winEvent is one line of windows-events.jsonl written by the scenario.
type winEvent struct {
	Log  string            `json:"log"`
	ID   int               `json:"id"`
	Time string            `json:"time"`
	PID  int               `json:"pid"`
	Data map[string]string `json:"data"`
}

func parseWinPID(s string) int {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		n, _ := strconv.ParseInt(s[2:], 16, 64)
		return int(n)
	}
	n, _ := strconv.Atoi(s)
	return n
}

// parseWindowsObservation adds process, connection and DNS events from the
// Windows logs, limited to the process tree of the program under test.
func (c *Ctx) parseWindowsObservation(obs *Observation, out string) {
	events := jsonLines[winEvent](filepath.Join(out, "windows-events.jsonl"))
	type proc struct {
		exe  string
		ppid int
	}
	procs := map[int]proc{}
	for _, e := range events {
		if e.ID == 4688 {
			procs[parseWinPID(e.Data["NewProcessId"])] = proc{exe: e.Data["NewProcessName"], ppid: parseWinPID(e.Data["ProcessId"])}
		}
	}
	// the tree: every process with a self ancestor (or itself self)
	inTree := func(pid int) bool {
		for i := 0; i < 16 && pid > 0; i++ {
			p, ok := procs[pid]
			if !ok {
				return false
			}
			if c.isSelf(p.exe) {
				return true
			}
			pid = p.ppid
		}
		return false
	}
	for pid, p := range procs {
		if inTree(pid) {
			obs.Spawned[p.exe]++
		}
	}
	for _, e := range events {
		switch e.ID {
		case 5156, 5157:
			pid := parseWinPID(e.Data["ProcessID"])
			app := e.Data["Application"]
			if !inTree(pid) && !c.isSelf(app) {
				continue
			}
			// %%14593 = outbound; inbound accepts are listeners, reported from snapshots
			if dir := e.Data["Direction"]; dir != "" && dir != "%%14593" {
				continue
			}
			res := "permitted"
			if e.ID == 5157 {
				res = "blocked"
			}
			fam := "AF_INET"
			if strings.Contains(e.Data["DestAddress"], ":") {
				fam = "AF_INET6"
			}
			obs.InetSockets = append(obs.InetSockets, SocketEvent{Log: "windows-events.jsonl", PID: pid, Exe: app, Time: e.Time,
				Call: "connect", Family: fam, Address: e.Data["DestAddress"] + ":" + e.Data["DestPort"], Result: res})
		case 3006:
			pid := e.PID
			if !inTree(pid) {
				continue
			}
			exe := procs[pid].exe
			obs.DNSQueries = append(obs.DNSQueries, DNSQuery{Time: e.Time, PID: pid, Exe: exe, Name: e.Data["QueryName"], Self: c.isSelf(exe)})
		}
	}
	// listeners and named pipes from the scenario's snapshots
	var snap struct {
		Listeners []struct {
			Proto   string `json:"proto"`
			Address string `json:"address"`
			Port    int    `json:"port"`
			PID     int    `json:"pid"`
		} `json:"listeners"`
		Pipes  []string `json:"pipes"`
		Server struct {
			PeakWorkingSet int64 `json:"peak_working_set"`
			WorkingSet     int64 `json:"working_set"`
			Threads        int   `json:"threads"`
		} `json:"server"`
	}
	if fsutil.ReadJSON(filepath.Join(out, "snapshots", "idle.json"), &snap) == nil {
		for _, l := range snap.Listeners {
			obs.IPListeners = append(obs.IPListeners, fmt.Sprintf("%s %s:%d pid %d (idle)", l.Proto, l.Address, l.Port, l.PID))
		}
		for _, p := range snap.Pipes {
			obs.UnixListeners = append(obs.UnixListeners, SocketEvent{Log: "snapshots/idle.json", Family: "pipe", Address: p, Call: "listen"})
		}
		if snap.Server.PeakWorkingSet > 0 {
			obs.Resources["peak_memory_kb"] = strconv.FormatInt(snap.Server.PeakWorkingSet/1024, 10)
			obs.Resources["memory_kb"] = strconv.FormatInt(snap.Server.WorkingSet/1024, 10)
			obs.Resources["threads"] = strconv.Itoa(snap.Server.Threads)
		}
	}
}
