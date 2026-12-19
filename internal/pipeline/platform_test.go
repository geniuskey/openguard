package pipeline

import (
	"archive/tar"
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geniuskey/openguard/internal/recipe"
)

func selfCtx(names ...string) *Ctx {
	return &Ctx{Recipe: &recipe.Recipe{Dynamic: recipe.Dynamic{SelfNames: names}}}
}

func TestIsSelf(t *testing.T) {
	c := selfCtx("herdr")
	for _, s := range []string{"/og/bin/herdr", `C:\run\bin\herdr.exe`, `\device\harddiskvolume2\x\HERDR.EXE`, "herdr"} {
		if !c.isSelf(s) {
			t.Errorf("%q should be self", s)
		}
	}
	for _, s := range []string{"", "/usr/bin/bash", `C:\Windows\System32\curl.exe`, "herdr-helper"} {
		if c.isSelf(s) {
			t.Errorf("%q should not be self", s)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:80": true, "[::1]:443": true, "127.5.0.1:1": true,
		"10.0.0.1:443": false, "[2606:4700::1111]:443": false, "93.184.216.34:443": false} {
		if isLoopback(addr) != want {
			t.Errorf("isLoopback(%s) != %v", addr, want)
		}
	}
}

func TestPhaseAt(t *testing.T) {
	o := &Observation{Phases: []map[string]string{
		{"phase": "startup", "time": "2026-12-19T01:00:00.000000Z"},
		{"phase": "idle", "time": "2026-12-19T01:00:10.000000Z"},
		{"phase": "cmd-update", "time": "2026-12-19T01:01:00.000000Z"},
	}}
	cases := map[string]string{
		"2026-12-19T01:00:05.000000Z": "startup",
		"2026-12-19T01:00:30.000000Z": "idle",
		"2026-12-19T01:02:00.000000Z": "cmd-update",
		"01:00:11.123456":             "idle", // strace time of day
		"2026-12-19T00:59:59.000000Z": "",
	}
	for ts, want := range cases {
		if got := phaseAt(o, ts); got != want {
			t.Errorf("phaseAt(%s) = %q, want %q", ts, got, want)
		}
	}
}

func TestUnzipDataRefusesTraversal(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, entries map[string]string) string {
		p := filepath.Join(dir, name)
		f, _ := os.Create(p)
		zw := zip.NewWriter(f)
		for n, body := range entries {
			w, _ := zw.Create(n)
			_, _ = w.Write([]byte(body))
		}
		zw.Close()
		f.Close()
		return p
	}
	good := mk("good.zip", map[string]string{"herdr.exe": "MZ", "conpty/conpty.dll": "MZ"})
	m, err := unzipData(good, filepath.Join(dir, "good"))
	if err != nil || len(m) != 2 || m["conpty/conpty.dll"] == "" {
		t.Fatalf("good zip: %v %v", m, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "good", "herdr.exe")); st.Mode()&0o111 != 0 {
		t.Fatal("extracted files must not be executable on the host")
	}
	for _, bad := range []string{"../evil", "/abs", `C:\x`, "a/../../b"} {
		p := mk("bad.zip", map[string]string{bad: "x"})
		if _, err := unzipData(p, filepath.Join(dir, "bad")); err == nil {
			t.Errorf("member %q accepted", bad)
		}
	}
}

func TestExtractTarData(t *testing.T) {
	dir := t.TempDir()
	mk := func(entries []tar.Header, body string) string {
		p := filepath.Join(dir, "x.tar")
		f, _ := os.Create(p)
		tw := tar.NewWriter(f)
		for _, h := range entries {
			h := h
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(body))
			}
			_ = tw.WriteHeader(&h)
			if h.Typeflag == tar.TypeReg {
				_, _ = tw.Write([]byte(body))
			}
		}
		tw.Close()
		// a raw disk is zero-padded after the archive
		_, _ = f.Write(make([]byte, 8192))
		f.Close()
		return p
	}
	p := mk([]tar.Header{{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}, {Name: "./steps/a.out", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "./link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}, "hello")
	out := filepath.Join(dir, "out")
	n, err := extractTarData(p, out, 1<<20)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := os.Lstat(filepath.Join(out, "link")); err == nil {
		t.Fatal("symlink from the guest was created")
	}
	p = mk([]tar.Header{{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644}}, "x")
	if _, err := extractTarData(p, filepath.Join(dir, "out2"), 1<<20); err == nil {
		t.Fatal("path traversal accepted")
	}
	p = mk([]tar.Header{{Name: "big", Typeflag: tar.TypeReg, Mode: 0o644}}, strings.Repeat("x", 4096))
	if _, err := extractTarData(p, filepath.Join(dir, "out3"), 1024); err == nil {
		t.Fatal("size limit not enforced")
	}
}

func TestParseWindowsObservation(t *testing.T) {
	dir := t.TempDir()
	lines := []string{
		// runner shell starts herdr; herdr starts curl (shimmed) and pwsh; pwsh starts curl
		`{"log":"Security","id":4688,"time":"2026-12-19T01:00:00.000000Z","pid":4,"data":{"NewProcessId":"0x100","NewProcessName":"C:\\run\\bin\\herdr.exe","ProcessId":"0x50"}}`,
		`{"log":"Security","id":4688,"time":"2026-12-19T01:00:01.000000Z","pid":4,"data":{"NewProcessId":"0x200","NewProcessName":"C:\\Program Files\\PowerShell\\7\\pwsh.exe","ProcessId":"0x100"}}`,
		`{"log":"Security","id":4688,"time":"2026-12-19T01:00:02.000000Z","pid":4,"data":{"NewProcessId":"0x300","NewProcessName":"C:\\Windows\\System32\\svchost.exe","ProcessId":"0x4"}}`,
		// blocked outbound connection by herdr itself, by the workload, and by an unrelated process
		`{"log":"Security","id":5157,"time":"2026-12-19T01:00:03.000000Z","pid":4,"data":{"ProcessID":"256","Application":"\\device\\harddiskvolume2\\run\\bin\\herdr.exe","Direction":"%%14593","DestAddress":"104.21.1.1","DestPort":"443"}}`,
		`{"log":"Security","id":5157,"time":"2026-12-19T01:00:04.000000Z","pid":4,"data":{"ProcessID":"512","Application":"\\device\\harddiskvolume2\\pwsh.exe","Direction":"%%14593","DestAddress":"1.2.3.4","DestPort":"80"}}`,
		`{"log":"Security","id":5156,"time":"2026-12-19T01:00:05.000000Z","pid":4,"data":{"ProcessID":"768","Application":"\\device\\x\\svchost.exe","Direction":"%%14593","DestAddress":"168.63.129.16","DestPort":"53"}}`,
		// inbound accept on loopback (IPC) is not egress
		`{"log":"Security","id":5156,"time":"2026-12-19T01:00:06.000000Z","pid":4,"data":{"ProcessID":"256","Application":"herdr.exe","Direction":"%%14592","DestAddress":"127.0.0.1","DestPort":"5000"}}`,
		`{"log":"DNS-Client","id":3006,"time":"2026-12-19T01:00:07.000000Z","pid":256,"data":{"QueryName":"herdr.dev"}}`,
		`{"log":"DNS-Client","id":3006,"time":"2026-12-19T01:00:08.000000Z","pid":768,"data":{"QueryName":"pipelines.actions.githubusercontent.com"}}`,
	}
	_ = os.WriteFile(filepath.Join(dir, "windows-events.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "snapshots"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "snapshots", "idle.json"), []byte(`{"listeners":[],"pipes":["\\\\.\\pipe\\herdr-123"],"server":{"peak_working_set":20480,"working_set":10240,"threads":7}}`), 0o644)
	c := selfCtx("herdr")
	o := &Observation{Spawned: map[string]int{}, Resources: map[string]string{}}
	c.parseWindowsObservation(o, dir)
	if len(o.InetSockets) != 2 {
		t.Fatalf("want 2 outbound sockets from the herdr tree, got %+v", o.InetSockets)
	}
	self := 0
	for _, s := range o.InetSockets {
		if c.isSelfExe(s.Exe) {
			self++
			if s.Result != "blocked" || s.Address != "104.21.1.1:443" {
				t.Errorf("self socket %+v", s)
			}
		}
	}
	if self != 1 {
		t.Errorf("want 1 socket by herdr itself, got %d", self)
	}
	if len(o.DNSQueries) != 1 || !o.DNSQueries[0].Self || o.DNSQueries[0].Name != "herdr.dev" {
		t.Errorf("dns %+v", o.DNSQueries)
	}
	if len(o.UnixListeners) != 1 || o.Resources["peak_memory_kb"] != "20" || o.Resources["threads"] != "7" {
		t.Errorf("snapshot not read: %+v %+v", o.UnixListeners, o.Resources)
	}
}

func TestRewritePinned(t *testing.T) {
	r := &recipe.Recipe{Name: "Herdr", Upstream: recipe.Upstream{Tag: "v0.9.5", Version: "0.9.5", Commit: strings.Repeat("a", 40),
		Release: []recipe.ReleaseAsset{{Name: "herdr-linux-x86_64", SHA256: strings.Repeat("1", 64)}, {Name: "herdr-windows-x86_64.zip", SHA256: strings.Repeat("2", 64)}}}}
	in := "upstream:\n  tag: v0.9.5\n  commit: " + strings.Repeat("a", 40) + "\n  version: 0.9.5\n" +
		"    url: https://github.com/x/y/releases/download/v0.9.5/herdr-linux-x86_64\n    sha256: " + strings.Repeat("1", 64) +
		"\n    sha256: " + strings.Repeat("2", 64) + "\nnotice: This is herdr 0.9.5 rebuilt\nzig: 0.16.0\n"
	out := rewritePinned(in, r, "0.9.6", "v0.9.6", strings.Repeat("b", 40), map[string]string{"herdr-linux-x86_64": strings.Repeat("3", 64)})
	for _, want := range []string{"tag: v0.9.6", "commit: " + strings.Repeat("b", 40), "version: 0.9.6", "/download/v0.9.6/",
		"sha256: " + strings.Repeat("3", 64), "UNKNOWN-fill-in", "herdr 0.9.6 rebuilt", "zig: 0.16.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}
