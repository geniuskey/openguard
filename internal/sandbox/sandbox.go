// Package sandbox runs untrusted work in throw-away containers.
//
// Defaults are deny-first: no network, every Linux capability dropped,
// no-new-privileges, read-only root filesystem, an unprivileged user, and
// limits on memory, CPU and process count. Only the directories a stage
// needs are mounted, never the whole host home or the repository. Network
// is enabled only for stages that declare it (dependency fetch, database
// download) and that choice is written to the run record.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Mount is a bind mount or named volume.
type Mount struct {
	Source   string // host path, or volume name when Volume is true
	Target   string
	ReadOnly bool
	Volume   bool
}

// Spec describes one container run.
type Spec struct {
	Name      string
	Image     string
	Command   []string
	Env       map[string]string
	Mounts    []Mount
	Network   bool   // false = --network none
	User      string // default 1000:1000
	Memory    string // default 2g
	CPUs      string // default 2
	PIDs      int    // default 512
	TmpfsSize string // default 1g
	TmpfsExec bool
	// ExecTmpfs, if set, mounts one more tmpfs at this path that allows
	// executing files (for example a loopback remote's installed program)
	// while /tmp stays noexec.
	ExecTmpfs  string
	WritableFS bool // default read-only rootfs
	Timeout    time.Duration
	Workdir    string
	Entrypoint *string // nil = image default; "" clears it
	Platform   string  // docker --platform, e.g. linux/amd64; empty = host default
	Stdout     io.Writer
	Stderr     io.Writer
}

// Record is what the run manifest keeps about a container run.
type Record struct {
	Name     string            `json:"name"`
	Image    string            `json:"image"`
	Command  []string          `json:"command"`
	Network  string            `json:"network"`
	User     string            `json:"user"`
	Limits   map[string]string `json:"limits"`
	Mounts   []string          `json:"mounts"`
	Started  string            `json:"started"`
	Duration string            `json:"duration"`
	ExitCode int               `json:"exit_code"`
	Error    string            `json:"error,omitempty"`
	Note     string            `json:"note,omitempty"`
}

// Args builds the docker run argument list for a spec.
func (s Spec) Args() []string {
	user := s.User
	if user == "" {
		user = "1000:1000"
	}
	mem := s.Memory
	if mem == "" {
		mem = "2g"
	}
	cpus := s.CPUs
	if cpus == "" {
		cpus = "2"
	}
	pids := s.PIDs
	if pids == 0 {
		pids = 512
	}
	tmp := s.TmpfsSize
	if tmp == "" {
		tmp = "1g"
	}
	tmpOpts := "rw,nosuid,nodev,size=" + tmp
	// Docker mounts --tmpfs noexec unless "exec" is given explicitly.
	if s.TmpfsExec {
		tmpOpts += ",exec"
	} else {
		tmpOpts += ",noexec"
	}
	args := []string{"run", "--rm", "--init",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", fmt.Sprint(pids),
		"--memory", mem, "--memory-swap", mem,
		"--cpus", cpus,
		"--user", user,
		"--tmpfs", "/tmp:" + tmpOpts,
		"--label", "openguard=1",
	}
	if s.ExecTmpfs != "" {
		args = append(args, "--tmpfs", s.ExecTmpfs+":rw,nosuid,nodev,exec,mode=1777,size="+tmp)
	}
	if s.Name != "" {
		args = append(args, "--name", s.Name)
	}
	if !s.WritableFS {
		args = append(args, "--read-only")
	}
	if !s.Network {
		args = append(args, "--network", "none")
	}
	if s.Workdir != "" {
		args = append(args, "--workdir", s.Workdir)
	}
	if s.Entrypoint != nil {
		args = append(args, "--entrypoint", *s.Entrypoint)
	}
	if s.Platform != "" {
		args = append(args, "--platform", s.Platform)
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		args = append(args, "-e", k+"="+s.Env[k])
	}
	for _, m := range s.Mounts {
		if m.Volume {
			opt := fmt.Sprintf("type=volume,src=%s,dst=%s", m.Source, m.Target)
			if m.ReadOnly {
				opt += ",readonly"
			}
			args = append(args, "--mount", opt)
			continue
		}
		opt := fmt.Sprintf("type=bind,src=%s,dst=%s", m.Source, m.Target)
		if m.ReadOnly {
			opt += ",readonly"
		} else if st, err := os.Stat(m.Source); err == nil && st.IsDir() {
			// The container user (uid 1000) is not the host user on every
			// Linux host: writable work directories must be writable for it.
			_ = os.Chmod(m.Source, 0o777)
		}
		args = append(args, "--mount", opt)
	}
	args = append(args, s.Image)
	return append(args, s.Command...)
}

// Run executes the spec and returns its record. A non-zero exit is reported
// in the record and as an error.
func Run(ctx context.Context, s Spec) (Record, error) {
	if s.Timeout == 0 {
		s.Timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	rec := Record{Name: s.Name, Image: s.Image, Command: s.Command, User: s.User,
		Network: "none", Started: time.Now().UTC().Format(time.RFC3339),
		Limits: map[string]string{"memory": s.Memory, "cpus": s.CPUs, "pids": fmt.Sprint(s.PIDs), "timeout": s.Timeout.String()}}
	if rec.User == "" {
		rec.User = "1000:1000"
	}
	if s.Network {
		rec.Network = "bridge (egress enabled for this stage)"
	}
	for _, m := range s.Mounts {
		mode := "rw"
		if m.ReadOnly {
			mode = "ro"
		}
		kind := "bind"
		if m.Volume {
			kind = "volume"
		}
		rec.Mounts = append(rec.Mounts, fmt.Sprintf("%s:%s:%s (%s)", m.Source, m.Target, mode, kind))
	}
	cmd := exec.CommandContext(ctx, "docker", s.Args()...)
	var errBuf bytes.Buffer
	cmd.Stdout = s.Stdout
	if s.Stderr != nil {
		cmd.Stderr = io.MultiWriter(s.Stderr, &limitedBuffer{buf: &errBuf, max: 4096})
	} else {
		cmd.Stderr = &limitedBuffer{buf: &errBuf, max: 4096}
	}
	start := time.Now()
	err := cmd.Run()
	rec.Duration = time.Since(start).Round(time.Second).String()
	if ctx.Err() == context.DeadlineExceeded {
		_ = exec.Command("docker", "rm", "-f", s.Name).Run()
		rec.ExitCode = -1
		rec.Error = "timeout after " + s.Timeout.String()
		return rec, errors.New(rec.Error)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			rec.ExitCode = ee.ExitCode()
		} else {
			rec.ExitCode = -1
		}
		rec.Error = strings.TrimSpace(lastLines(errBuf.String(), 6))
		if rec.Error == "" {
			rec.Error = err.Error()
		}
		return rec, fmt.Errorf("container %s exited %d: %s", s.Name, rec.ExitCode, rec.Error)
	}
	return rec, nil
}

// Output runs a short command in a sandbox and returns stdout.
func Output(ctx context.Context, s Spec) (string, error) {
	var out bytes.Buffer
	s.Stdout = &out
	_, err := Run(ctx, s)
	return out.String(), err
}

// Docker runs a plain docker CLI command (image inspect, volume ...).
func Docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// EnsureVolume creates a named volume owned by uid:gid (so an unprivileged
// container user can write to it).
func EnsureVolume(ctx context.Context, name, helperImage, owner string) error {
	if _, err := Docker(ctx, "volume", "create", "--label", "openguard=1", name); err != nil {
		return err
	}
	_, err := Docker(ctx, "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN",
		"--mount", "type=volume,src="+name+",dst=/v", helperImage, "chown", owner, "/v")
	return err
}

// RemoveVolume deletes a named volume, ignoring "not found".
func RemoveVolume(ctx context.Context, name string) {
	_, _ = Docker(ctx, "volume", "rm", "-f", name)
}

// BuildImage builds an image from a Dockerfile and returns its image id.
func BuildImage(ctx context.Context, tag, dockerfile, contextDir string, log io.Writer) (string, error) {
	return BuildImageOpts(ctx, BuildOpts{Tag: tag, Dockerfile: dockerfile, Context: contextDir}, log)
}

// BuildOpts describes an image build.
type BuildOpts struct {
	Tag, Dockerfile, Context string
	Platform                 string            // e.g. linux/amd64
	Args                     map[string]string // --build-arg
}

// BuildImageOpts builds an image and returns its id.
func BuildImageOpts(ctx context.Context, o BuildOpts, log io.Writer) (string, error) {
	args := []string{"build", "-t", o.Tag, "-f", o.Dockerfile}
	if o.Platform != "" {
		args = append(args, "--platform", o.Platform)
	}
	keys := make([]string, 0, len(o.Args))
	for k := range o.Args {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		args = append(args, "--build-arg", k+"="+o.Args[k])
	}
	cmd := exec.CommandContext(ctx, "docker", append(args, o.Context)...)
	cmd.Stdout = log
	cmd.Stderr = log
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker build %s: %w", o.Tag, err)
	}
	id, err := Docker(ctx, "image", "inspect", "--format", "{{.Id}}", o.Tag)
	return strings.TrimSpace(id), err
}

// ImageRef resolves an image to "name@sha256:..." if it has a repo digest,
// else returns its local image id.
func ImageRef(ctx context.Context, image string) string {
	out, err := Docker(ctx, "image", "inspect", "--format", "{{range .RepoDigests}}{{.}} {{end}}|{{.Id}}", image)
	if err != nil {
		return image + " (not present locally)"
	}
	parts := strings.SplitN(strings.TrimSpace(out), "|", 2)
	digests := strings.Fields(parts[0])
	if len(digests) > 0 {
		return digests[0]
	}
	if len(parts) == 2 {
		return image + "@" + parts[1]
	}
	return image
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.buf.Write(p)
	if l.buf.Len() > l.max*2 {
		b := l.buf.Bytes()
		keep := append([]byte(nil), b[len(b)-l.max:]...)
		l.buf.Reset()
		l.buf.Write(keep)
	}
	return len(p), nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// WriterOrDiscard returns w or io.Discard.
func WriterOrDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// OpenLog opens (appends) a log file.
func OpenLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
}
