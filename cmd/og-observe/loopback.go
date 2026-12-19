package main

// Loopback remotes: a stand-in for an SSH server inside the sandbox.
//
// A program under test that offers remote work over SSH (herdr --remote) can
// only be exercised end to end if something answers on the other side, and
// the sandbox has no network. When the ssh shim is asked to reach a host
// whose name ends in ".og-loopback", it records the attempt like any other
// and then runs the remote command here, the way sshd would: through a login
// shell, in a separate home directory and with a clean environment, with the
// standard streams passed through. Nothing leaves the sandbox.
//
// The first label of the host name chooses the remote:
//
//	linux-x86_64.og-loopback    a POSIX shell whose uname reports Linux x86_64
//	linux-aarch64.og-loopback   ... Linux aarch64
//	any other label             this machine's own platform and shell
//	                            (/bin/sh, or cmd.exe as Windows OpenSSH uses)
//
// Each label has its own home directory, so "same" and "same-2" are two
// different hosts. scp to a loopback host copies into that home.
//
// A different platform is only reported, not emulated: it is enough to make
// the program take the code path it uses for such hosts (for herdr, fetching
// a release binary for that platform).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const loopbackSuffix = ".og-loopback"

// sshFlagsWithArg are the ssh options that take a value (OpenSSH getopt
// string "1246ab:c:e:fgi:kl:m:no:p:qstvxyACD:E:F:GI:J:KL:MNO:P:Q:R:S:TVw:W:XYy").
const sshFlagsWithArg = "bcDEeFIiJLlmOoPpQRSWw"

// parseSSH splits an ssh command line into destination and remote command.
// Like OpenSSH, it also takes options that follow the destination
// (ssh -T host -n cmd): option parsing stops at the first word after the
// destination that is not an option, or at "--".
func parseSSH(args []string) (dest string, command []string, ok bool) {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			if dest == "" && i < len(args) {
				dest = args[i]
				i++
			}
			break
		}
		if len(a) < 2 || a[0] != '-' {
			if dest != "" {
				break
			}
			dest = a
			i++
			continue
		}
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(sshFlagsWithArg, a[j]) >= 0 {
				if j == len(a)-1 {
					i++ // value is the next argument
				}
				break
			}
		}
		i++
	}
	if dest == "" {
		return "", nil, false
	}
	if i > len(args) {
		i = len(args)
	}
	return dest, args[i:], true
}

// loopbackHost returns the label of a loopback destination
// ("user@same.og-loopback", "ssh://same.og-loopback:22", ...).
func loopbackHost(dest string) (string, bool) {
	h := strings.TrimPrefix(dest, "ssh://")
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	h = strings.ToLower(h)
	if !strings.HasSuffix(h, loopbackSuffix) {
		return "", false
	}
	label := strings.TrimSuffix(h, loopbackSuffix)
	if label == "" || strings.ContainsAny(label, `/\.`) {
		return "", false
	}
	return label, true
}

// fakePlatform returns the uname -s / uname -m a loopback label reports, or
// ok=false for the machine's own platform.
func fakePlatform(label string) (osName, arch string, ok bool) {
	osPart, archPart, found := strings.Cut(label, "-")
	if !found || osPart != "linux" {
		return "", "", false
	}
	switch archPart {
	case "x86_64", "aarch64":
		return "Linux", archPart, true
	}
	return "", "", false
}

type loopbackRemote struct {
	label, root, home, run, fakeBin string
	posix                           bool // run commands with a POSIX sh (else the native Windows shell)
}

func loopbackRoot() string {
	if d := os.Getenv("OG_LOOPBACK_ROOT"); d != "" {
		return d
	}
	return filepath.Join(os.TempDir(), "og-loopback")
}

func newLoopbackRemote(label string) (*loopbackRemote, error) {
	root := filepath.Join(loopbackRoot(), label)
	r := &loopbackRemote{label: label, root: root, home: filepath.Join(root, "home"), run: filepath.Join(root, "run")}
	for _, d := range []string{r.home, r.run} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	r.posix = runtime.GOOS != "windows"
	if osName, arch, ok := fakePlatform(label); ok {
		r.posix = true
		r.fakeBin = filepath.Join(root, "fakebin")
		if err := os.MkdirAll(r.fakeBin, 0o755); err != nil {
			return nil, err
		}
		script := fmt.Sprintf(`#!/bin/sh
# og-observe loopback remote %q: report another platform.
case "$1" in
  -s) echo %s ;;
  -m) echo %s ;;
  "") echo %s ;;
  *) for u in /usr/bin/uname /bin/uname; do [ -x "$u" ] && exec "$u" "$@"; done; exit 1 ;;
esac
`, label, osName, arch, osName)
		if err := os.WriteFile(filepath.Join(r.fakeBin, "uname"), []byte(script), 0o755); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// env is the environment a fresh SSH login would get: nothing from the
// caller except PATH (so the shims keep recording), the terminal type, the
// user name and, on Windows, the variables the system needs. PSModulePath is
// left out on purpose: inherited from PowerShell 7 it makes Windows
// PowerShell 5.1 load modules it cannot use (Expand-Archive fails).
func (r *loopbackRemote) env() []string {
	env := []string{"PATH=" + strings.Join(r.path(), string(os.PathListSeparator)), "HOME=" + r.home, "OG_LOOPBACK_REMOTE=" + r.label}
	for _, k := range []string{"USER", "LOGNAME", "LANG", "TERM", "OG_OUT", "OG_LOOPBACK_ROOT"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "NUMBER_OF_PROCESSORS",
			"PROCESSOR_ARCHITECTURE", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
			"ProgramData", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "OS"} {
			if v, ok := os.LookupEnv(k); ok {
				env = append(env, k+"="+v)
			}
		}
		tmp := filepath.Join(r.root, "tmp")
		_ = os.MkdirAll(tmp, 0o700)
		env = append(env, "USERPROFILE="+r.home, "APPDATA="+filepath.Join(r.home, "AppData", "Roaming"),
			"LOCALAPPDATA="+filepath.Join(r.home, "AppData", "Local"), "TEMP="+tmp, "TMP="+tmp)
	} else {
		env = append(env, "SHELL=/bin/sh", "XDG_RUNTIME_DIR="+r.run, "TMPDIR="+filepath.Join(r.root, "tmp"))
		_ = os.MkdirAll(filepath.Join(r.root, "tmp"), 0o700)
	}
	return env
}

// path is the remote's PATH: the fake platform tools, the observer shims (so
// the remote's own network tools are still recorded) and the system
// directories. Nothing else from the caller: a herdr the client can see must
// not count as installed on the "remote" (on Windows the caller's PATH can
// even carry another subject's install, added to the user's registry PATH).
func (r *loopbackRemote) path() []string {
	var p []string
	if r.fakeBin != "" {
		p = append(p, r.fakeBin)
	}
	if d := os.Getenv("OG_SHIMS"); d != "" {
		p = append(p, d)
	} else if self, err := exec.LookPath(filepath.Base(os.Args[0])); err == nil {
		p = append(p, filepath.Dir(self)) // the shim directory, as found on the caller's PATH
	}
	if runtime.GOOS != "windows" {
		return append(p, "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
	}
	if r.fakeBin != "" {
		if sh := posixShell(); sh != "" {
			p = append(p, filepath.Dir(sh))
		}
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return append(p, filepath.Join(root, "System32"), root, filepath.Join(root, "System32", "Wbem"),
		filepath.Join(root, "System32", "WindowsPowerShell", "v1.0"), filepath.Join(root, "System32", "OpenSSH"))
}

// posixShell finds sh: /bin/sh, or on Windows the sh of Git for Windows.
func posixShell() string {
	if runtime.GOOS != "windows" {
		return "/bin/sh"
	}
	if p := os.Getenv("OG_LOOPBACK_SH"); p != "" {
		return p
	}
	// usr\bin\sh.exe is the MSYS shell itself; bin\sh.exe is a launcher that
	// puts Git's own usr\bin first on PATH, ahead of a fake uname.
	for _, p := range []string{`C:\Program Files\Git\usr\bin\sh.exe`, `C:\Program Files\Git\bin\sh.exe`} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// sshLoopback records the attempt and runs the remote command locally.
func sshLoopback(label string, args, command []string) int {
	out := outDir()
	appendJSON(filepath.Join(out, "egress-attempts.jsonl"), Event{
		Time: stamp(), Tool: "ssh", Argv: args, Phase: currentPhase(out), PID: os.Getpid(),
		Ancestry: ancestry(os.Getppid(), 8), Outcome: "loopback_remote",
	})
	r, err := newLoopbackRemote(label)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openguard-observer: loopback remote %s: %v\n", label, err)
		return 255
	}
	// Like sshd, the remote command is the arguments joined with spaces and
	// given to the login shell; with none, ssh would start a login shell.
	remote := strings.Join(command, " ")
	if r.posix {
		sh := posixShell()
		if sh == "" {
			fmt.Fprintln(os.Stderr, "openguard-observer: loopback remote needs a POSIX sh (Git for Windows) and none was found")
			return 255
		}
		argv := []string{sh, "-l"}
		if remote != "" {
			argv = []string{sh, "-c", remote}
		}
		return runRemote(r, argv, "")
	}
	return runRemote(r, nil, remote)
}

// scpLoopback handles scp whose target is a loopback host ("host:path" or
// "scp://host/path"): the local sources are copied into that remote. It
// returns ok=false when the command line names no loopback target.
func scpLoopback(args []string) (code int, ok bool) {
	var operands []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			for j := 1; j < len(a); j++ {
				if strings.IndexByte("cDFiJloPSX", a[j]) >= 0 {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		operands = append(operands, a)
	}
	if len(operands) < 2 {
		return 0, false
	}
	target := operands[len(operands)-1]
	var host, path string
	if rest, found := strings.CutPrefix(target, "scp://"); found {
		h, p, _ := strings.Cut(rest, "/")
		host, path = h, p
		if dec, err := urlUnescape(path); err == nil {
			path = dec
		}
	} else {
		h, p, found := strings.Cut(target, ":")
		if !found || len(h) < 2 {
			return 0, false
		}
		host, path = h, p
	}
	label, isLoop := loopbackHost(host)
	if !isLoop {
		return 0, false
	}
	out := outDir()
	appendJSON(filepath.Join(out, "egress-attempts.jsonl"), Event{
		Time: stamp(), Tool: "scp", Argv: args, Phase: currentPhase(out), PID: os.Getpid(),
		Ancestry: ancestry(os.Getppid(), 8), Outcome: "loopback_remote",
	})
	r, err := newLoopbackRemote(label)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openguard-observer: loopback remote %s: %v\n", label, err)
		return 1, true
	}
	dst := filepath.FromSlash(path)
	if !filepath.IsAbs(dst) {
		dst = filepath.Join(r.home, dst)
	}
	sources := operands[:len(operands)-1]
	for _, src := range sources {
		to := dst
		if st, err := os.Stat(dst); (err == nil && st.IsDir()) || len(sources) > 1 {
			to = filepath.Join(dst, filepath.Base(src))
		}
		if err := copyFile(src, to); err != nil {
			fmt.Fprintf(os.Stderr, "scp: %v\n", err)
			return 1, true
		}
	}
	return 0, true
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

// urlUnescape decodes %XX escapes (scp:// paths).
func urlUnescape(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", err
			}
			b.WriteByte(byte(v))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}
