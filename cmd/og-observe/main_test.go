package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsShim(t *testing.T) {
	d := t.TempDir()
	self := filepath.Join(d, "og-observe")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(self, []byte("shim-bytes"), 0o755))
	cp := filepath.Join(d, "copy", "git.exe")
	must(os.MkdirAll(filepath.Dir(cp), 0o755))
	must(os.WriteFile(cp, []byte("shim-bytes"), 0o755))
	real := filepath.Join(d, "real", "git.exe")
	must(os.MkdirAll(filepath.Dir(real), 0o755))
	must(os.WriteFile(real, []byte("real-git!!"), 0o755)) // same size, other bytes
	link := filepath.Join(d, "git")
	must(os.Symlink(self, link))

	if !isShim(cp, self) {
		t.Error("a byte copy of the shim was not recognised")
	}
	if !isShim(link, self) {
		t.Error("a link to the shim was not recognised")
	}
	if isShim(real, self) {
		t.Error("a different program with the same name and size was taken for the shim")
	}
}

func TestParseSSH(t *testing.T) {
	cases := []struct {
		args    []string
		dest    string
		command []string
	}{
		{[]string{"-T", "same.og-loopback", "/bin/sh -s"}, "same.og-loopback", []string{"/bin/sh -s"}},
		{[]string{"-o", "BatchMode=yes", "-oConnectTimeout=5", "-F", "/x/cfg", "-T", "u@h.og-loopback", "a", "b"}, "u@h.og-loopback", []string{"a", "b"}},
		{[]string{"-p22", "-n", "-T", "host"}, "host", []string{}},
		{[]string{"-Ttn", "-i", "key", "host", "cmd"}, "host", []string{"cmd"}},
		{[]string{"--", "host", "cmd"}, "host", []string{"cmd"}},
		{[]string{"-T", "h.og-loopback", "-n", "printf x"}, "h.og-loopback", []string{"printf x"}},
		{[]string{"-T", "h", "-o", "A=b", "cmd", "-n"}, "h", []string{"cmd", "-n"}},
	}
	for _, c := range cases {
		dest, command, ok := parseSSH(c.args)
		if !ok || dest != c.dest || strings.Join(command, "|") != strings.Join(c.command, "|") {
			t.Errorf("parseSSH(%q) = %q %q %v; want %q %q", c.args, dest, command, ok, c.dest, c.command)
		}
	}
	if _, _, ok := parseSSH([]string{"-o", "X=1"}); ok {
		t.Error("no destination must not parse")
	}
}

func TestLoopbackHost(t *testing.T) {
	for in, want := range map[string]string{
		"same.og-loopback": "same", "user@linux-x86_64.og-loopback": "linux-x86_64",
		"ssh://u@same.og-loopback:2222": "same", "SAME.OG-LOOPBACK": "same",
	} {
		if got, ok := loopbackHost(in); !ok || got != want {
			t.Errorf("loopbackHost(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"example.com", "og-loopback", ".og-loopback", "a.b.og-loopback", "evil.og-loopback.example.com"} {
		if got, ok := loopbackHost(in); ok {
			t.Errorf("loopbackHost(%q) = %q; want not loopback", in, got)
		}
	}
	if o, a, ok := fakePlatform("linux-x86_64"); !ok || o != "Linux" || a != "x86_64" {
		t.Errorf("fakePlatform linux-x86_64 = %q %q %v", o, a, ok)
	}
	if _, _, ok := fakePlatform("same"); ok {
		t.Error("same must use the real platform")
	}
}

func TestSCPLoopback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OG_OUT", filepath.Join(dir, "out"))
	t.Setenv("OG_LOOPBACK_ROOT", filepath.Join(dir, "loop"))
	_ = os.MkdirAll(filepath.Join(dir, "out"), 0o755)
	src := filepath.Join(dir, "pkg.zip")
	if err := os.WriteFile(src, []byte("zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := scpLoopback([]string{"-F", "/x", src, "example.com:/tmp/x"}); ok {
		t.Fatal("a real host must not be handled")
	}
	code, ok := scpLoopback([]string{"-P", "22", src, "win.og-loopback:inst/herdr.zip"})
	if !ok || code != 0 {
		t.Fatalf("scpLoopback = %d, %v", code, ok)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "loop", "win", "home", "inst", "herdr.zip")); err != nil || string(b) != "zip" {
		t.Fatalf("copied file: %q, %v", b, err)
	}
	abs := filepath.ToSlash(filepath.Join(dir, "abs", "a b.zip"))
	if code, ok := scpLoopback([]string{src, "scp://win.og-loopback/" + strings.ReplaceAll(strings.TrimPrefix(abs, "/"), " ", "%20")}); !ok || code != 0 {
		t.Fatalf("scp:// form = %d, %v", code, ok)
	}
}
