package pipeline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/geniuskey/openguard/internal/model"
)

func TestSegmentRe(t *testing.T) {
	cases := []struct {
		name, sym string
		want      bool
	}{
		{"rollbar", "_ZN5herdr2ui9scrollbar23render_scrollbar_buffer17hdc9db7afd7fa1aafE", false},
		{"rollbar", "_ZN7rollbar6client4send17h0000000000000000E", true},
		{"sentry", "parse_running_mmaps9MapsEntry", false},
		{"sentry", "sentry_capture_event", true},
		{"sentry", "_ZN6sentry4core7capture17h0E", true},
		{"hyper", "_ZN5herdr6client9hyperlink4open17h0E", false},
		{"hyper", "_ZN5hyper6client4conn17h0E", true},
		{"segment", "_ZN20unicode_segmentation4word17h0E", false},
	}
	for _, c := range cases {
		if got := segmentRe(c.name).MatchString(c.sym); got != c.want {
			t.Errorf("segmentRe(%q).Match(%q) = %v, want %v", c.name, c.sym, got, c.want)
		}
	}
}

func TestCheckGuard(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "a.rs")
	src := "fn other() {}\n\npub fn self_update(x: u32) -> u32 {\n    if !cfg!(test) {\n        return crate::openguard_offline::disabled(\"x\");\n    }\n    x\n}\n\nfn after() { openguard_offline::disabled }\n"
	if err := os.WriteFile(f, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, line, _ := checkGuard(f, "self_update", "openguard_offline::disabled"); st != "held" || line != 3 {
		t.Fatalf("held case: %s line %d", st, line)
	}
	if st, _, _ := checkGuard(f, "other", "openguard_offline::disabled"); st != "violated" {
		t.Fatalf("guard text in a later function must not count, got %s", st)
	}
	f2 := filepath.Join(dir, "b.rs")
	_ = os.WriteFile(f2, []byte("fn tricky() {\n    let s = \"}\"; let c = '}';\n    // }\n    openguard_offline::disabled(\"t\");\n}\n"), 0o644)
	if st, _, _ := checkGuard(f2, "tricky", "openguard_offline::disabled"); st != "held" {
		t.Fatalf("braces in strings/comments: %s", st)
	}
	if st, _, _ := checkGuard(f, "missing", "x"); st != "violated" {
		t.Fatalf("missing function: %s", st)
	}
	if st, _, _ := checkGuard(filepath.Join(dir, "nope.rs"), "f", "x"); st != "not_verified" {
		t.Fatalf("missing file: %s", st)
	}
}

func TestDestinationAndHost(t *testing.T) {
	a := Attempt{Tool: "curl", Argv: []string{"-sfL", "--retry", "3", "https://herdr.dev/latest.json"}}
	if d := destination(a); d != "https://herdr.dev/latest.json" || hostOf(d) != "herdr.dev" {
		t.Fatalf("curl: %q %q", d, hostOf(d))
	}
	s := Attempt{Tool: "ssh", Argv: []string{"-o", "BatchMode=yes", "user@build-host"}}
	// "-o" is followed by its value; the first non-flag argument is the value, which is acceptable for v0.1
	if d := destination(s); d == "" {
		t.Fatal("ssh destination empty")
	}
	g := Attempt{Tool: "git", Subcommand: "fetch"}
	if d := destination(g); d == "" {
		t.Fatal("git destination empty")
	}
}

func TestSummarizeCargoTests(t *testing.T) {
	out := "test result: ok. 120 passed; 0 failed; 2 ignored; 0 measured\n" +
		"test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured\n"
	if got := summarizeCargoTests(out); got != "123 passed, 1 failed, 2 ignored" {
		t.Fatal(got)
	}
	if got := summarizeCargoTests("nothing"); got != "no test summary found" {
		t.Fatal(got)
	}
}

func TestReservedHost(t *testing.T) {
	for _, h := range []string{"example.com", "a.example.org", "x.test", "localhost", "foo.invalid", ""} {
		if !reservedHost(h) {
			t.Errorf("%q should be reserved", h)
		}
	}
	for _, h := range []string{"herdr.dev", "github.com"} {
		if reservedHost(h) {
			t.Errorf("%q should not be reserved", h)
		}
	}
}

func TestMaxSeverity(t *testing.T) {
	fs := []model.Finding{{Severity: model.SevLow}, {Severity: model.SevHigh}, {Severity: model.SevInfo}}
	if maxSeverity(fs) != model.SevHigh {
		t.Fatal(maxSeverity(fs))
	}
}
