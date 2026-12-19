package recipe

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func herdr(t *testing.T) *Recipe {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	r, err := Load(filepath.Join(root, "recipes", "herdr", "0.9.5"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHerdrRecipeLoads(t *testing.T) {
	r := herdr(t)
	if got := strings.Join(r.Platforms(), ","); got != "linux/x86_64,linux/aarch64,windows/x86_64" {
		t.Fatalf("platforms %s", got)
	}
	if len(r.Profiles["offline"].Patches) == 0 {
		t.Fatal("offline profile has no patches")
	}
}

func TestSelectTarget(t *testing.T) {
	r := herdr(t)
	if err := r.SelectTarget(""); err == nil {
		t.Fatal("a multi-target recipe must require --target")
	}
	if err := r.SelectTarget("windows/x86_64"); err != nil {
		t.Fatal(err)
	}
	if r.Target.Executor != "host" || r.Target.OS() != "windows" || r.Target.OriginalMember != "herdr.exe" {
		t.Fatalf("windows target: %+v", r.Target)
	}
	if in := r.ExtraInputsFor("windows/x86_64"); len(in) != 1 || in[0].Name != "conpty.nupkg" {
		t.Fatalf("extra inputs for windows: %+v", in)
	}
	if in := r.ExtraInputsFor("linux/x86_64"); len(in) != 0 {
		t.Fatalf("linux must not get the ConPTY package: %+v", in)
	}
	if err := r.SelectTarget("linux/aarch64"); err != nil {
		t.Fatal(err)
	}
	if r.Target.DockerPlatform() != "linux/arm64" {
		t.Fatalf("docker platform %s", r.Target.DockerPlatform())
	}
	if err := r.SelectTarget("macos/aarch64"); err == nil {
		t.Fatal("unknown platform accepted")
	}
}

func TestValidateRejects(t *testing.T) {
	r := &Recipe{Schema: SchemaV2, ID: "x", Upstream: Upstream{Repo: "http://insecure", Commit: "v1.0", Tag: "v1", Version: "1"},
		License: License{SPDX: "MIT"}, Targets: []Target{{Platform: "linux/x86_64", Artifact: "a", Executor: "podman"}},
		Profiles: map[string]Profile{"p": {Policies: []PolicyItem{{ID: "A", Status: "applied", Reason: "r"}}}}}
	errs := strings.Join(r.Validate(), "\n")
	for _, want := range []string{"https URL", "40-hex", "distribution.name", "must name their patches", "executor"} {
		if !strings.Contains(errs, want) {
			t.Errorf("expected error containing %q in:\n%s", want, errs)
		}
	}
}
