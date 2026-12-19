package pipeline

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// Attempt is one recorded attempt to start a network-capable program.
type Attempt struct {
	Time        string   `json:"time"`
	Tool        string   `json:"tool"`
	Subcommand  string   `json:"subcommand,omitempty"`
	Argv        []string `json:"argv"`
	Phase       string   `json:"phase"`
	Trigger     string   `json:"trigger"` // automatic | user | workload
	Origin      string   `json:"origin"`  // self | workload
	Parent      string   `json:"parent"`
	Destination string   `json:"destination"`
	Outcome     string   `json:"outcome"`
	Ancestry    []struct {
		PID  int      `json:"pid"`
		Exe  string   `json:"exe"`
		Argv []string `json:"argv"`
	} `json:"ancestry"`
}

// SocketEvent is one socket syscall from strace.
type SocketEvent struct {
	Log     string `json:"log"`
	PID     int    `json:"pid"`
	Exe     string `json:"exe"`
	Time    string `json:"time"`
	Call    string `json:"call"`
	Family  string `json:"family"`
	Address string `json:"address"`
	Result  string `json:"result"`
}

type Functional struct {
	Check  string `json:"check"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

type Step struct {
	Step  string   `json:"step"`
	Phase string   `json:"phase"`
	RC    int      `json:"rc"`
	Start string   `json:"start"`
	End   string   `json:"end"`
	Argv  []string `json:"argv"`
}

type ExpectationResult struct {
	ID       string           `json:"id"`
	Subject  string           `json:"subject"`
	Describe string           `json:"describe"`
	Status   string           `json:"status"` // held | violated | not_verified
	Count    int              `json:"matching_attempts"`
	Evidence []model.Evidence `json:"evidence,omitempty"`
}

// Observation is the parsed outcome of one dynamic scenario run.
type Observation struct {
	Subject       string              `json:"subject"`
	BinarySHA256  string              `json:"binary_sha256"`
	Image         string              `json:"image"`
	Conditions    map[string]string   `json:"conditions"`
	Phases        []map[string]string `json:"phases"`
	Attempts      []Attempt           `json:"egress_attempts"`
	InetSockets   []SocketEvent       `json:"ip_socket_syscalls"`
	UnixListeners []SocketEvent       `json:"unix_listeners"`
	IPListeners   []string            `json:"ip_listeners"`
	Spawned       map[string]int      `json:"spawned_executables"`
	Functional    []Functional        `json:"functional"`
	Steps         []Step              `json:"steps"`
	FilesChanged  []string            `json:"files_changed"`
	Resources     map[string]string   `json:"resources"`
	RawDir        string              `json:"raw_dir"`
	Error         string              `json:"error,omitempty"`
}

// observerImage builds (or reuses) the observer image.
func (c *Ctx) observerImage(stage string) (string, error) {
	dir := filepath.Join(c.RepoRoot, "sandbox", "observer")
	digest, _, err := fsutil.TreeDigest(dir)
	if err != nil {
		return "", err
	}
	tag := "openguard/observer:" + digest[:12]
	if _, err := sandbox.Docker(c.Context, "image", "inspect", tag); err != nil {
		lf, _ := sandbox.OpenLog(c.Run.Path("stages", stage, "logs", "observer-image.log"))
		defer lf.Close()
		if _, err := sandbox.BuildImage(c.Context, tag, filepath.Join(dir, "Dockerfile"), dir, lf); err != nil {
			return "", err
		}
	}
	id, _ := sandbox.Docker(c.Context, "image", "inspect", "--format", "{{.Id}}", tag)
	c.Run.Manifest.Images["observer"] = tag + "@" + strings.TrimSpace(id)
	c.Run.Manifest.Inputs["observer.dockerfile_tree"] = digest
	return tag, nil
}

// runDynamic executes the recipe's scenario against one binary.
func (c *Ctx) runDynamic(stage, subject, binary string) (*Observation, error) {
	obs := &Observation{Subject: subject, Spawned: map[string]int{}, Resources: map[string]string{}}
	if c.Recipe.Dynamic.Script == "" {
		return obs, fmt.Errorf("recipe has no dynamic scenario")
	}
	img, err := c.observerImage(stage)
	if err != nil {
		return obs, fmt.Errorf("observer image: %w", err)
	}
	obs.Image = c.Run.Manifest.Images["observer"]
	obs.BinarySHA256, _, _ = fsutil.SHA256File(binary)
	out := c.Run.Path("stages", stage, "dynamic", subject)
	_ = os.RemoveAll(out)
	_ = os.MkdirAll(out, 0o777)
	_ = os.Chmod(out, 0o777)
	obs.RawDir = c.Run.Rel(out)
	// Inputs are stored read-only and non-executable on the host; give the
	// container its own executable copy (the host never runs it).
	exe := c.Run.Path("stages", stage, "dynamic", subject+"-bin", filepath.Base(c.Recipe.Target.Artifact))
	_ = os.RemoveAll(filepath.Dir(exe))
	if err := fsutil.CopyFile(binary, exe, 0o555); err != nil {
		return obs, err
	}
	binary = exe
	idle := c.IdleSeconds
	if idle == 0 {
		idle = c.Recipe.Dynamic.IdleSeconds
	}
	if idle == 0 {
		idle = 45
	}
	script := filepath.Join(c.Recipe.Dir, c.Recipe.Dynamic.Script)
	spec := sandbox.Spec{Name: "og-dynamic-" + subject, Image: img,
		Command: []string{"/og/scenario.sh"},
		Env:     map[string]string{"OG_IDLE_SECONDS": strconv.Itoa(idle), "OG_OUT": "/og/out"},
		Mounts: []sandbox.Mount{
			{Source: binary, Target: "/og/bin/" + filepath.Base(c.Recipe.Target.Artifact), ReadOnly: true},
			{Source: script, Target: "/og/scenario.sh", ReadOnly: true},
			{Source: out, Target: "/og/out"},
		},
		Memory: "1g", CPUs: "2", PIDs: 256, TmpfsSize: "512m",
		Timeout: time.Duration(idle+300) * time.Second}
	obs.Conditions = map[string]string{
		"network":   "none (no interface except loopback)",
		"egress":    "curl/wget/ssh/scp/sftp/nc/telnet replaced by recording shims; git network subcommands refused, local ones forwarded",
		"tracing":   "strace -f (execve, connect, bind, listen, sendto, sendmsg)",
		"user":      "uid 1000, all capabilities dropped, no-new-privileges, read-only rootfs, tmpfs /tmp",
		"limits":    "1 GiB memory, 2 CPUs, 256 processes",
		"idle":      strconv.Itoa(idle) + "s with no input after startup",
		"test_data": "fresh empty HOME; no real accounts, credentials, user files or networks attached",
	}
	runErr := c.container(stage, spec, c.Run.Path("stages", stage, "logs", "dynamic-"+subject+".log"))
	if runErr != nil {
		obs.Error = runErr.Error()
	}
	c.parseObservation(obs, out)
	_ = fsutil.WriteJSON(filepath.Join(out, "observation.json"), obs)
	return obs, runErr
}

var (
	reStraceLine = regexp.MustCompile(`^(\d+)\s+(\d\d:\d\d:\d\d\.\d+)\s+(\w+)\((.*)\)\s+=\s+(.*)$`)
	reFamily     = regexp.MustCompile(`sa_family=(AF_\w+)`)
	reSunPath    = regexp.MustCompile(`sun_path=(@?"[^"]*")`)
	reInet       = regexp.MustCompile(`sin6?_port=htons\((\d+)\).*?(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")`)
	reExecve     = regexp.MustCompile(`^execve\("([^"]+)"`)
)

func (c *Ctx) parseObservation(obs *Observation, out string) {
	self := map[string]bool{}
	for _, s := range c.Recipe.Dynamic.SelfBinaries {
		self[s] = true
	}
	trigger := map[string]string{}
	for _, p := range c.Recipe.Dynamic.Phases {
		trigger[p.ID] = p.Trigger
	}
	for _, a := range jsonLines[Attempt](filepath.Join(out, "egress-attempts.jsonl")) {
		a.Origin = "workload"
		if len(a.Ancestry) > 0 {
			a.Parent = a.Ancestry[0].Exe
			if self[a.Ancestry[0].Exe] {
				a.Origin = "self"
			}
		}
		a.Destination = destination(a)
		a.Trigger = trigger[a.Phase]
		if a.Origin == "workload" {
			a.Trigger = "workload"
		}
		if a.Trigger == "" {
			a.Trigger = "unknown"
		}
		obs.Attempts = append(obs.Attempts, a)
	}
	obs.Phases = jsonLines[map[string]string](filepath.Join(out, "phases.jsonl"))
	obs.Functional = jsonLines[Functional](filepath.Join(out, "functional.jsonl"))
	obs.Steps = jsonLines[Step](filepath.Join(out, "steps.jsonl"))

	logs, _ := filepath.Glob(filepath.Join(out, "strace", "*.log"))
	sort.Strings(logs)
	for _, lp := range logs {
		pidExe := map[int]string{}
		f, err := os.Open(lp)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			m := reStraceLine.FindStringSubmatch(sc.Text())
			if m == nil {
				continue
			}
			pid, _ := strconv.Atoi(m[1])
			call, args, res := m[3], m[4], m[5]
			if call == "execve" {
				if em := reExecve.FindStringSubmatch(call + "(" + args); em != nil && strings.HasPrefix(res, "0") {
					pidExe[pid] = em[1]
					if filepath.Base(lp) == "server.log" || true {
						obs.Spawned[em[1]]++
					}
				}
				continue
			}
			fam := ""
			if fm := reFamily.FindStringSubmatch(args); fm != nil {
				fam = fm[1]
			}
			ev := SocketEvent{Log: filepath.Base(lp), PID: pid, Exe: pidExe[pid], Time: m[2], Call: call, Family: fam, Result: res}
			switch fam {
			case "AF_INET", "AF_INET6":
				if im := reInet.FindStringSubmatch(args); im != nil {
					addr := im[2]
					if addr == "" {
						addr = im[3]
					}
					ev.Address = addr + ":" + im[1]
				}
				obs.InetSockets = append(obs.InetSockets, ev)
			case "AF_UNIX":
				if call == "bind" {
					if sm := reSunPath.FindStringSubmatch(args); sm != nil {
						ev.Address = strings.Trim(sm[1], `"`)
					}
					obs.UnixListeners = append(obs.UnixListeners, ev)
				}
			}
		}
		f.Close()
	}
	// IP listeners from /proc/net snapshots (state 0A = LISTEN for TCP).
	for _, fam := range []string{"tcp", "tcp6", "udp", "udp6"} {
		for _, tag := range []string{"idle", "final"} {
			data, err := os.ReadFile(filepath.Join(out, "snapshots", tag+".net."+fam))
			if err != nil {
				continue
			}
			for i, line := range strings.Split(string(data), "\n") {
				fields := strings.Fields(line)
				if i == 0 || len(fields) < 4 {
					continue
				}
				if strings.HasPrefix(fam, "tcp") && fields[3] != "0A" {
					continue
				}
				obs.IPListeners = append(obs.IPListeners, fmt.Sprintf("%s %s %s (%s)", fam, fields[1], fields[3], tag))
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(out, "files-changed.txt")); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if l != "" {
				obs.FilesChanged = append(obs.FilesChanged, l)
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(out, "snapshots", "idle.server-status.txt")); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok {
				obs.Resources[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
}

func destination(a Attempt) string {
	for _, arg := range a.Argv {
		if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "git@") || strings.HasPrefix(arg, "ssh://") {
			return arg
		}
	}
	if a.Tool == "ssh" || a.Tool == "scp" || a.Tool == "sftp" {
		for _, arg := range a.Argv {
			if !strings.HasPrefix(arg, "-") {
				return "ssh:" + arg
			}
		}
	}
	if a.Tool == "git" {
		return "git " + a.Subcommand + " (remote configured in repository)"
	}
	return "(no URL in arguments)"
}

// evaluateExpectations checks the recipe's expectations against observations.
func (c *Ctx) evaluateExpectations(obs map[string]*Observation) []ExpectationResult {
	var res []ExpectationResult
	for _, e := range c.Recipe.Dynamic.Expectations {
		r := ExpectationResult{ID: e.ID, Subject: e.Subject, Describe: e.Describe}
		o := obs[e.Subject]
		if o == nil || (o.Error != "" && len(o.Phases) == 0) {
			r.Status = "not_verified"
			res = append(res, r)
			continue
		}
		if e.Rule == "output_contains" {
			dir := c.Run.Path(filepath.FromSlash(o.RawDir), "steps")
			text := ""
			for _, ext := range []string{".out", ".err"} {
				b, _ := os.ReadFile(filepath.Join(dir, e.Step+ext))
				text += string(b)
			}
			ranStep := false
			for _, st := range o.Steps {
				if st.Step == e.Step {
					ranStep = true
				}
			}
			switch {
			case !ranStep:
				r.Status = "not_verified"
				r.Evidence = []model.Evidence{{Kind: "note", Note: "step " + e.Step + " did not run"}}
			case strings.Contains(text, e.Contains):
				r.Status, r.Count = "held", 1
				r.Evidence = []model.Evidence{{Kind: "log", Path: o.RawDir + "/steps/" + e.Step + ".out|.err", Note: clip(strings.TrimSpace(text), 200)}}
			default:
				r.Status = "violated"
				r.Evidence = []model.Evidence{{Kind: "log", Path: o.RawDir + "/steps/" + e.Step + ".out|.err", Note: "expected text not found; got: " + clip(strings.TrimSpace(text), 200)}}
			}
			res = append(res, r)
			continue
		}
		phases := map[string]bool{}
		for _, p := range e.Phases {
			phases[p] = true
		}
		// every listed phase must actually have run
		ran := map[string]bool{}
		for _, p := range o.Phases {
			ran[p["phase"]] = true
		}
		missing := []string{}
		for p := range phases {
			if !ran[p] {
				missing = append(missing, p)
			}
		}
		for _, a := range o.Attempts {
			if len(phases) > 0 && !phases[a.Phase] {
				continue
			}
			if e.Origin != "any" && e.Origin != "" && a.Origin != e.Origin {
				continue
			}
			if e.Match != "" && !strings.Contains(strings.Join(a.Argv, " "), e.Match) {
				continue
			}
			r.Count++
			r.Evidence = append(r.Evidence, model.Evidence{Kind: "event", Path: o.RawDir + "/egress-attempts.jsonl",
				Ref: a.Time, Note: fmt.Sprintf("[%s] %s %s", a.Phase, a.Tool, a.Destination)})
		}
		// direct IP sockets by the program itself also count as attempts
		if e.Origin == "self" || e.Origin == "any" {
			for _, s := range o.InetSockets {
				if c.isSelfExe(s.Exe) {
					r.Count++
					r.Evidence = append(r.Evidence, model.Evidence{Kind: "event", Path: o.RawDir + "/strace/" + s.Log, Ref: s.Time,
						Note: fmt.Sprintf("%s %s %s = %s", s.Call, s.Family, s.Address, s.Result)})
				}
			}
		}
		switch {
		case len(missing) > 0:
			sort.Strings(missing)
			r.Status = "not_verified"
			r.Evidence = append(r.Evidence, model.Evidence{Kind: "note", Note: "phases did not run: " + strings.Join(missing, ", ")})
		case e.Rule == "no_attempts" && r.Count == 0, e.Rule == "attempts" && r.Count > 0:
			r.Status = "held"
		default:
			r.Status = "violated"
		}
		res = append(res, r)
	}
	return res
}

func (c *Ctx) isSelfExe(exe string) bool {
	for _, s := range c.Recipe.Dynamic.SelfBinaries {
		if s == exe {
			return true
		}
	}
	return false
}

// dynamicChecks converts an observation into report checks.
func (c *Ctx) dynamicChecks(o *Observation) []model.Check {
	raw := []string{o.RawDir}
	cond := o.Conditions
	if o.Error != "" && len(o.Phases) == 0 {
		return []model.Check{{ID: "network.dynamic_self_egress", Area: "network", Subject: o.Subject, Required: true,
			Title: "Outbound connection attempts by the program itself (observed)", Result: model.Failed, Error: o.Error, Conditions: cond}}
	}
	var checks []model.Check

	// self egress, grouped by destination+trigger
	self := model.Check{ID: "network.dynamic_self_egress", Area: "network", Subject: o.Subject, Required: true,
		Title: "Outbound connection attempts by the program itself (observed)", Conditions: cond, RawOutputs: raw}
	type key struct{ dest, trigger string }
	groups := map[key][]Attempt{}
	order := []key{}
	for _, a := range o.Attempts {
		if a.Origin != "self" {
			continue
		}
		k := key{a.Destination, a.Trigger}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], a)
	}
	for _, k := range order {
		as := groups[k]
		phases := map[string]bool{}
		var ev []model.Evidence
		for _, a := range as {
			phases[a.Phase] = true
			ev = append(ev, model.Evidence{Kind: "event", Path: o.RawDir + "/egress-attempts.jsonl", Ref: a.Time,
				Note: fmt.Sprintf("[%s] %s %s", a.Phase, a.Tool, strings.Join(a.Argv, " "))})
		}
		pl := keys(phases)
		sev := model.SevLow
		title := fmt.Sprintf("%s via %s, user-initiated (%s)", k.dest, as[0].Tool, strings.Join(pl, ", "))
		if k.trigger == "automatic" {
			sev = model.SevMedium
			title = fmt.Sprintf("%s via %s, automatic with no user action (%s)", k.dest, as[0].Tool, strings.Join(pl, ", "))
		}
		self.Findings = append(self.Findings, model.Finding{ID: "egress." + k.trigger + "." + hostOf(k.dest), Title: title,
			Severity: sev, Category: "network", Basis: "dynamic", Evidence: ev,
			Recommendation: "Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call."})
	}
	for _, s := range o.InetSockets {
		if c.isSelfExe(s.Exe) {
			self.Findings = append(self.Findings, model.Finding{ID: "egress.socket." + s.Address, Severity: model.SevMedium, Basis: "dynamic",
				Title:    fmt.Sprintf("direct %s %s to %s = %s", s.Family, s.Call, s.Address, s.Result),
				Evidence: []model.Evidence{{Kind: "event", Path: o.RawDir + "/strace/" + s.Log, Ref: s.Time}}})
		}
	}
	if len(self.Findings) > 0 {
		self.Result = model.Detected
	} else {
		self.Result = model.NotDetected
		self.Summary = "no egress attempt by the program itself in any phase"
	}
	self.Severity = maxSeverity(self.Findings)
	self.Limits = []string{
		"Attempts are recorded where the program starts a network tool and where it opens IP sockets itself (strace). The sandbox has no network, so attempts fail: 'attempted' never means 'connected'.",
		"Request contents beyond the command line (TLS payloads, headers set by the tool) were not observed.",
		"Only the scripted phases ran; code paths behind other inputs, timers longer than the idle window, or the interactive TUI client were not exercised.",
	}
	checks = append(checks, self)

	// workload egress
	wl := model.Check{ID: "network.dynamic_workload_egress", Area: "network", Subject: o.Subject,
		Title: "Connection attempts by programs run inside the tool (workload, reported separately)", Conditions: cond, RawOutputs: raw}
	for _, a := range o.Attempts {
		if a.Origin != "workload" {
			continue
		}
		wl.Findings = append(wl.Findings, model.Finding{ID: "workload." + hostOf(a.Destination), Severity: model.SevInfo, Basis: "dynamic",
			Title:          fmt.Sprintf("%s by %s (%s)", a.Destination, filepath.Base(a.Parent), a.Phase),
			Evidence:       []model.Evidence{{Kind: "event", Path: o.RawDir + "/egress-attempts.jsonl", Ref: a.Time}},
			Recommendation: "Traffic of shells and agents started in a pane is theirs, not the host program's; restrict it with OS or network policy."})
	}
	if len(wl.Findings) > 0 {
		wl.Result = model.Detected
	} else {
		wl.Result = model.NotDetected
	}
	wl.Severity = maxSeverity(wl.Findings)
	checks = append(checks, wl)

	// listeners
	ls := model.Check{ID: "remote.listeners", Area: "remote", Subject: o.Subject, Title: "Listening sockets",
		Conditions: cond, RawOutputs: raw}
	var ev []model.Evidence
	for _, u := range o.UnixListeners {
		ev = append(ev, model.Evidence{Kind: "event", Path: o.RawDir + "/strace/" + u.Log, Ref: u.Time, Note: "unix " + u.Address})
	}
	for _, l := range o.IPListeners {
		ev = append(ev, model.Evidence{Kind: "event", Note: l})
	}
	if len(o.IPListeners) > 0 {
		ls.Result, ls.Severity = model.Detected, model.SevMedium
		ls.Findings = []model.Finding{{ID: "listen.ip", Title: fmt.Sprintf("%d IP listener(s)", len(o.IPListeners)), Severity: model.SevMedium, Basis: "dynamic", Evidence: ev}}
	} else {
		ls.Result = model.NotDetected
		ls.Summary = fmt.Sprintf("no TCP/UDP listener; %d local (unix-domain) socket(s) bound for IPC", len(o.UnixListeners))
		if len(ev) > 0 {
			ls.Findings = []model.Finding{{ID: "listen.unix", Title: "local IPC sockets (kept)", Severity: model.SevInfo, Basis: "dynamic", Evidence: capEvidence(ev, 10)}}
		}
	}
	checks = append(checks, ls)

	// processes
	pr := model.Check{ID: "system.processes", Area: "system", Subject: o.Subject, Title: "Programs started during the scenario",
		Result: model.NotApplicable, Conditions: cond, RawOutputs: raw}
	exes := keys(o.Spawned)
	pr.Summary = strings.Join(exes, ", ")
	checks = append(checks, pr)

	// files
	fc := model.Check{ID: "system.files_written", Area: "system", Subject: o.Subject, Title: "Files created or modified (fresh HOME)",
		Result: model.NotApplicable, Conditions: cond, RawOutputs: []string{o.RawDir + "/files-changed.txt"}}
	var fev []model.Evidence
	for _, f := range o.FilesChanged {
		fev = append(fev, model.Evidence{Kind: "file", Note: f})
	}
	if len(fev) > 0 {
		fc.Findings = []model.Finding{{ID: "files.written", Title: fmt.Sprintf("%d file(s)", len(fev)), Severity: model.SevInfo, Basis: "dynamic", Evidence: capEvidence(fev, 30)}}
	}
	fc.Limits = []string{"Only /tmp (which holds HOME) is writable in the sandbox; attempts to write elsewhere fail and are not listed."}
	checks = append(checks, fc)

	// functional
	fn := model.Check{ID: "stability.functional", Area: "stability", Subject: o.Subject, Required: true,
		Title: "Functional test failures", Conditions: cond, RawOutputs: []string{o.RawDir + "/functional.jsonl"}}
	req := map[string]bool{}
	for _, r := range c.Recipe.Dynamic.Functional {
		req[r] = true
	}
	passed, failed := 0, 0
	seen := map[string]bool{}
	for _, f := range o.Functional {
		seen[f.Check] = true
		if f.Result == "pass" {
			passed++
			continue
		}
		failed++
		sev := model.SevLow
		if req[f.Check] {
			sev = model.SevHigh
		}
		fn.Findings = append(fn.Findings, model.Finding{ID: "functional." + f.Check, Title: f.Check + ": " + f.Detail, Severity: sev, Basis: "dynamic"})
	}
	for r := range req {
		if !seen[r] {
			failed++
			fn.Findings = append(fn.Findings, model.Finding{ID: "functional." + r, Title: r + ": did not run", Severity: model.SevHigh, Basis: "dynamic"})
		}
	}
	if failed > 0 {
		fn.Result = model.Detected
	} else if passed > 0 {
		fn.Result = model.NotDetected
	} else {
		fn.Result = model.NotVerified
	}
	fn.Severity = maxSeverity(fn.Findings)
	fn.Summary = fmt.Sprintf("%d passed, %d failed", passed, failed)
	checks = append(checks, fn)

	// resources
	if len(o.Resources) > 0 {
		checks = append(checks, model.Check{ID: "stability.resources", Area: "stability", Subject: o.Subject,
			Title: "Server memory/threads after idle", Result: model.NotApplicable, Conditions: cond,
			Summary: fmt.Sprintf("VmHWM %s, VmRSS %s, threads %s", o.Resources["VmHWM"], o.Resources["VmRSS"], o.Resources["Threads"])})
	}
	return checks
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hostOf(dest string) string {
	d := dest
	for _, p := range []string{"https://", "http://", "ssh://", "ssh:", "git@"} {
		d = strings.TrimPrefix(d, p)
	}
	if i := strings.IndexAny(d, "/:? "); i >= 0 {
		d = d[:i]
	}
	if d == "" {
		return "unknown"
	}
	return d
}
