package recipe

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHerdrRecipeLoads(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	r, err := Load(filepath.Join(root, "recipes", "herdr", "0.9.5"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Target.Platform() != "linux/aarch64" || len(r.Profiles["offline"].Patches) == 0 {
		t.Fatalf("unexpected recipe: %+v", r.Target)
	}
}

func TestValidateRejects(t *testing.T) {
	r := &Recipe{Schema: SchemaV1, ID: "x", Upstream: Upstream{Repo: "http://insecure", Commit: "v1.0", Tag: "v1", Version: "1"},
		License: License{SPDX: "MIT"}, Target: Target{OS: "linux", Arch: "x", Artifact: "a"},
		Profiles: map[string]Profile{"p": {Policies: []PolicyItem{{ID: "A", Status: "applied", Reason: "r"}}}}}
	errs := strings.Join(r.Validate(), "\n")
	for _, want := range []string{"https URL", "40-hex", "distribution.name", "must name their patches"} {
		if !strings.Contains(errs, want) {
			t.Errorf("expected error containing %q in:\n%s", want, errs)
		}
	}
}
