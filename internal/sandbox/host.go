package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// HostSpec is one process run directly on the host. It is only used by the
// "host" executor, on a disposable VM whose network the engine has checked
// is blocked (see HostIsolation); the VM, not a container, is the boundary.
type HostSpec struct {
	Name    string
	Command []string
	Env     map[string]string // added to a minimal inherited environment
	Dir     string
	Timeout time.Duration
	Stdout  io.Writer
	Stderr  io.Writer
	// Isolation describes the boundary, for the record (e.g. "ephemeral VM, outbound firewall: block").
	Isolation string
}

// RunHost runs a host process and returns its record.
func RunHost(ctx context.Context, s HostSpec) (Record, error) {
	rec := Record{Name: s.Name, Image: "host", Command: s.Command, Network: s.Isolation, User: currentUser(),
		Limits: map[string]string{"timeout": s.Timeout.String()}, Started: time.Now().UTC().Format(time.RFC3339)}
	if len(s.Command) == 0 {
		return rec, errors.New("empty command")
	}
	if s.Timeout == 0 {
		s.Timeout = time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Command[0], s.Command[1:]...)
	cmd.Dir = s.Dir
	env := ScrubEnv(os.Environ())
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+s.Env[k])
	}
	cmd.Env = env
	tail := &limitedBuffer{buf: &bytes.Buffer{}, max: 64 << 10}
	// A log that cannot be written must not stop the process or hide its
	// output: the tail is always kept.
	cmd.Stdout = io.MultiWriter(tail, tolerant{WriterOrDiscard(s.Stdout)})
	cmd.Stderr = io.MultiWriter(tail, tolerant{WriterOrDiscard(s.Stderr)})
	// A background child (a server the scenario started) can inherit the
	// output pipes and keep them open after the process itself has exited;
	// stop waiting for them after a grace period.
	cmd.WaitDelay = 30 * time.Second
	killTree(cmd)
	start := time.Now()
	err := cmd.Run()
	rec.Duration = time.Since(start).Round(time.Second).String()
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		rec.Note = "exited 0; a child process still held its output open and was left to the caller to stop"
		err = nil
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			rec.ExitCode = ee.ExitCode()
		} else {
			rec.ExitCode = -1
		}
		if ctx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("timed out after %s", s.Timeout)
		}
		rec.Error = err.Error() + "\n" + lastLines(tail.buf.String(), 15)
		return rec, fmt.Errorf("host process %s exited %d (%v): %s", s.Name, rec.ExitCode, err, strings.TrimSpace(lastLines(tail.buf.String(), 8)))
	}
	return rec, nil
}

func currentUser() string {
	for _, k := range []string{"USERNAME", "USER"} {
		if v := os.Getenv(k); v != "" {
			return "host user (" + k + " set)"
		}
	}
	return "host user"
}

var secretEnv = regexp.MustCompile(`(?i)(token|secret|passw|credential|private|apikey|api_key|_key$|^actions_|^github_token$|^gh_|^ssh_auth_sock$|^aws_|^azure_|^google_application)`)

// ScrubEnv drops variables that may carry credentials (CI tokens, cloud
// keys, agent sockets) before an untrusted program inherits the
// environment.
func ScrubEnv(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if secretEnv.MatchString(k) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// tolerant ignores write errors of the wrapped writer.
type tolerant struct{ w io.Writer }

func (t tolerant) Write(p []byte) (int, error) {
	if t.w != nil {
		_, _ = t.w.Write(p)
	}
	return len(p), nil
}
