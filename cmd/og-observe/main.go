// Command og-observe is the recording shim and scenario helper used inside
// OpenGuard's dynamic-analysis sandboxes, on Linux and Windows alike.
//
// It is a multi-call binary:
//
//   - Installed as curl, wget, ssh, scp, sftp, nc, ncat or telnet (a symlink
//     on Linux, a copy named curl.exe and so on on Windows), it records who
//     tried to start the tool, with which arguments and in which scenario
//     phase, and then refuses: the real tool never runs.
//   - Installed as ssh or scp, it does the same, except for hosts named
//     *.og-loopback: those are answered by a loopback remote inside the
//     sandbox (see loopback.go), so remote features can be tested offline.
//   - Installed as git, it records every call, refuses the subcommands that
//     use the network and runs the real git for local ones (status,
//     rev-parse, worktree, ...).
//   - Called as og-observe <helper>, it offers the few helpers the scenario
//     scripts need (phase markers, steps with timeouts, functional results,
//     JSON lookups), so the scripts need no Python, jq or PowerShell-specific
//     process handling.
//
// It writes only into the scenario's output directory, which it finds in
// $OG_OUT or, if the program under test cleared its environment, in
// og-observe.json next to the executable. Nothing leaves the sandbox.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var refusedTools = map[string]int{
	// exit codes mimic a resolution or connection failure of each tool
	"curl": 6, "wget": 4, "ssh": 255, "scp": 255, "sftp": 255,
	"nc": 1, "ncat": 1, "telnet": 1,
}

var gitNetworkSubcommands = map[string]bool{
	"clone": true, "fetch": true, "pull": true, "push": true, "ls-remote": true,
	"submodule": true, "remote-https": true, "remote-http": true,
}

func main() {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
	switch {
	case name == "git":
		os.Exit(gitShim(os.Args[1:]))
	case name == "ssh":
		if dest, command, ok := parseSSH(os.Args[1:]); ok {
			if label, ok := loopbackHost(dest); ok {
				os.Exit(sshLoopback(label, os.Args[1:], command))
			}
		}
		os.Exit(refuse(name, os.Args[1:]))
	case name == "scp":
		if code, ok := scpLoopback(os.Args[1:]); ok {
			os.Exit(code)
		}
		os.Exit(refuse(name, os.Args[1:]))
	default:
		if _, ok := refusedTools[name]; ok {
			os.Exit(refuse(name, os.Args[1:]))
		}
	}
	if len(os.Args) < 2 {
		usage()
	}
	os.Exit(helper(os.Args[1], os.Args[2:]))
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: og-observe <helper> ...
  phase NAME                       mark the current scenario phase
  step NAME [-t SECONDS] -- CMD..  run CMD, keep stdout/stderr, record exit code
  check NAME pass|fail DETAIL      record a functional result
  find-key FILE KEY                print the last string value of KEY in a JSON file
  json-args ARG...                 print the arguments as a JSON array
  self-test                        print what the shim would record, then exit`)
	os.Exit(2)
}

// --- output location ---------------------------------------------------------

type config struct {
	Out string `json:"out"`
}

func outDir() string {
	if d := os.Getenv("OG_OUT"); d != "" {
		return d
	}
	if exe, err := os.Executable(); err == nil {
		var c config
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "og-observe.json")); err == nil && json.Unmarshal(b, &c) == nil && c.Out != "" {
			return c.Out
		}
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.TempDir(), "og-out")
	}
	return "/og/out"
}

func currentPhase(out string) string {
	b, err := os.ReadFile(filepath.Join(out, "phase"))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func appendJSON(path string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func stamp() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z") }

// --- shims -----------------------------------------------------------------

// Event is one line of egress-attempts.jsonl or git-local.jsonl. The engine
// parses these files (internal/pipeline.Attempt).
type Event struct {
	Time       string   `json:"time"`
	Tool       string   `json:"tool"`
	Subcommand string   `json:"subcommand,omitempty"`
	Argv       []string `json:"argv"`
	Phase      string   `json:"phase"`
	PID        int      `json:"pid"`
	Ancestry   []Proc   `json:"ancestry"`
	Outcome    string   `json:"outcome"`
}

// Proc is one ancestor of the shim process, nearest first.
type Proc struct {
	PID  int      `json:"pid"`
	Exe  string   `json:"exe"`
	Argv []string `json:"argv"`
}

func refuse(tool string, args []string) int {
	out := outDir()
	appendJSON(filepath.Join(out, "egress-attempts.jsonl"), Event{
		Time: stamp(), Tool: tool, Argv: args, Phase: currentPhase(out), PID: os.Getpid(),
		Ancestry: ancestry(os.Getppid(), 8), Outcome: "refused_by_shim",
	})
	fmt.Fprintf(os.Stderr, "openguard-observer: %s blocked (network disabled in analysis sandbox)\n", tool)
	if code, ok := refusedTools[tool]; ok {
		return code
	}
	return 255
}

func gitSubcommand(args []string) string {
	skip := false
	for _, a := range args {
		if skip {
			skip = false
			continue
		}
		switch a {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env":
			skip = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func gitShim(args []string) int {
	out := outDir()
	sub := gitSubcommand(args)
	ev := Event{Time: stamp(), Tool: "git", Subcommand: sub, Argv: args, Phase: currentPhase(out), PID: os.Getpid(),
		Ancestry: ancestry(os.Getppid(), 2)}
	if gitNetworkSubcommands[sub] {
		ev.Outcome = "refused_by_shim"
		appendJSON(filepath.Join(out, "egress-attempts.jsonl"), ev)
		fmt.Fprintf(os.Stderr, "openguard-observer: git %s blocked (network disabled in analysis sandbox)\n", sub)
		return 128
	}
	ev.Outcome = "forwarded_local"
	appendJSON(filepath.Join(out, "git-local.jsonl"), ev)
	real := realGit()
	if real == "" {
		fmt.Fprintln(os.Stderr, "openguard-observer: real git not found")
		return 127
	}
	// Local git commands only, but never let one wait for a prompt or run
	// forever inside the scenario.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, real, args...)
	killTree(cmd)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_ASKPASS=", "SSH_ASKPASS=")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return 127
	}
	return 0
}

// realGit finds git on PATH, skipping the directory this shim lives in.
func realGit() string {
	self, _ := os.Executable()
	selfDir, _ := filepath.Abs(filepath.Dir(self))
	name := "git"
	if runtime.GOOS == "windows" {
		name = "git.exe"
	}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		abs, _ := filepath.Abs(d)
		if d == "" || strings.EqualFold(abs, selfDir) {
			continue
		}
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			if isShim(p, self) {
				continue // another link to, or copy of, this shim
			}
			return p
		}
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{"/usr/bin/git", "/bin/git"} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

// isShim reports whether p is this shim: a link to it (Linux) or a byte copy
// of it (Windows, where the shims are copies named git.exe, curl.exe, ...).
func isShim(p, self string) bool {
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	rs, err := filepath.EvalSymlinks(self)
	if err != nil {
		rs = self
	}
	a, errA := os.Stat(rp)
	b, errB := os.Stat(rs)
	if errA != nil || errB != nil {
		return false
	}
	if os.SameFile(a, b) {
		return true
	}
	if a.Size() != b.Size() {
		return false
	}
	x, errA := os.ReadFile(rp)
	y, errB := os.ReadFile(rs)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// --- helpers for scenario scripts ---------------------------------------------

func helper(name string, args []string) int {
	out := outDir()
	switch name {
	case "phase":
		if len(args) != 1 {
			usage()
		}
		_ = os.MkdirAll(out, 0o755)
		// write and rename, so a shim reading the phase never sees an empty file
		tmp := filepath.Join(out, "phase.tmp")
		if os.WriteFile(tmp, []byte(args[0]+"\n"), 0o644) == nil {
			_ = os.Rename(tmp, filepath.Join(out, "phase"))
		}
		appendJSON(filepath.Join(out, "phases.jsonl"), map[string]string{"phase": args[0], "time": stamp()})
		return 0
	case "check":
		if len(args) != 3 {
			usage()
		}
		appendJSON(filepath.Join(out, "functional.jsonl"), map[string]string{"check": args[0], "result": args[1], "detail": args[2]})
		return 0
	case "step":
		return step(out, args)
	case "find-key":
		if len(args) != 2 {
			usage()
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return 1
		}
		var v any
		if json.Unmarshal(b, &v) != nil {
			return 1
		}
		found := ""
		walk(v, args[1], &found)
		if found == "" {
			return 1
		}
		fmt.Println(found)
		return 0
	case "json-args":
		b, _ := json.Marshal(args)
		fmt.Println(string(b))
		return 0
	case "self-test":
		b, _ := json.MarshalIndent(Event{Time: stamp(), Tool: "self-test", Argv: args, Phase: currentPhase(out),
			PID: os.Getpid(), Ancestry: ancestry(os.Getppid(), 8)}, "", "  ")
		fmt.Println(string(b))
		fmt.Println("out:", out)
		return 0
	}
	usage()
	return 2
}

func walk(v any, key string, found *string) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // deterministic: the last match in key order wins
		for _, k := range keys {
			x := t[k]
			if s, ok := x.(string); ok && k == key {
				*found = s
			}
			walk(x, key, found)
		}
	case []any:
		for _, x := range t {
			walk(x, key, found)
		}
	}
}

// Step is one line of steps.jsonl (internal/pipeline.Step).
type Step struct {
	Step  string   `json:"step"`
	Phase string   `json:"phase"`
	RC    int      `json:"rc"`
	Start string   `json:"start"`
	End   string   `json:"end"`
	Argv  []string `json:"argv"`
}

// step runs a command with a timeout, storing stdout and stderr in
// steps/NAME.out and .err. With OG_STRACE=1 on Linux the command runs under
// strace, logging to strace/NAME.log.
func step(out string, args []string) int {
	if len(args) < 3 {
		usage()
	}
	name := args[0]
	timeout := 60
	rest := args[1:]
	if rest[0] == "-t" && len(rest) > 2 {
		timeout, _ = strconv.Atoi(rest[1])
		rest = rest[2:]
	}
	// "--" is optional: some shells drop it when calling native programs.
	if rest[0] == "--" {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		usage()
	}
	argv := rest
	_ = os.MkdirAll(filepath.Join(out, "steps"), 0o755)
	cmdArgv := argv
	if runtime.GOOS == "linux" && os.Getenv("OG_STRACE") == "1" {
		_ = os.MkdirAll(filepath.Join(out, "strace"), 0o755)
		cmdArgv = append([]string{"strace", "-f", "-tt", "-qq", "-s", "256",
			"-e", "trace=execve,connect,bind,listen,sendto,sendmsg",
			"-o", filepath.Join(out, "strace", name+".log")}, argv...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cmdArgv[0], cmdArgv[1:]...)
	killTree(cmd)
	// A background child can keep the pipes open after the step's process
	// has exited (or been killed): stop waiting for them after a while.
	cmd.WaitDelay = 10 * time.Second
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	start := stamp()
	rc := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		switch {
		case errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil:
			rc = cmd.ProcessState.ExitCode()
			se.WriteString("\nopenguard-observer: the step exited but a child kept its output open\n")
		case ctx.Err() != nil:
			rc = 124
			se.WriteString("\nopenguard-observer: step timed out\n")
		case errors.As(err, &ee):
			rc = ee.ExitCode()
		default:
			rc = 127
			se.WriteString("\nopenguard-observer: " + err.Error() + "\n")
		}
	}
	_ = os.WriteFile(filepath.Join(out, "steps", name+".out"), so.Bytes(), 0o644)
	_ = os.WriteFile(filepath.Join(out, "steps", name+".err"), se.Bytes(), 0o644)
	appendJSON(filepath.Join(out, "steps.jsonl"), Step{Step: name, Phase: currentPhase(out), RC: rc, Start: start, End: stamp(), Argv: argv})
	return rc
}
