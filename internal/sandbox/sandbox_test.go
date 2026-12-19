package sandbox

import (
	"strings"
	"testing"
)

func TestArgsDefaults(t *testing.T) {
	a := strings.Join(Spec{Name: "t", Image: "img", Command: []string{"true"}}.Args(), " ")
	for _, want := range []string{"--network none", "--cap-drop ALL", "no-new-privileges", "--read-only", "--user 1000:1000", "noexec", "--pids-limit"} {
		if !strings.Contains(a, want) {
			t.Errorf("default args lack %q: %s", want, a)
		}
	}
}

func TestArgsExecTmpfsAndNetwork(t *testing.T) {
	a := strings.Join(Spec{Name: "t", Image: "img", TmpfsExec: true, Network: true}.Args(), " ")
	if !strings.Contains(a, ",exec") || strings.Contains(a, "noexec") {
		t.Errorf("TmpfsExec must add exec explicitly (docker defaults to noexec): %s", a)
	}
	if strings.Contains(a, "--network none") {
		t.Errorf("Network=true must not pass --network none: %s", a)
	}
}

func TestScrubEnv(t *testing.T) {
	in := []string{"PATH=/bin", "HOME=/h", "GITHUB_TOKEN=x", "ACTIONS_RUNTIME_TOKEN=y", "ACTIONS_ID_TOKEN_REQUEST_URL=z",
		"AWS_SECRET_ACCESS_KEY=k", "SSH_AUTH_SOCK=/s", "NPM_TOKEN=n", "OG_OUT=/o", "RUNNER_TEMP=/t", "MY_API_KEY=a"}
	got := strings.Join(ScrubEnv(in), " ")
	if got != "PATH=/bin HOME=/h OG_OUT=/o RUNNER_TEMP=/t" {
		t.Fatalf("got %s", got)
	}
}
