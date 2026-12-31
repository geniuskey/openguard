package pipeline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// Environment is a place where a build is observed running.
type Environment struct {
	ID          string
	Kind        string // container | vm | host
	OS          string // linux | windows
	Base        string // container: base image, pinned by digest (multi-arch index)
	Arches      []string
	Description string
	Limits      []string
}

// Environments known to this engine version. Recipes refer to them by id.
var Environments = map[string]Environment{
	"debian-12": {ID: "debian-12", Kind: "container", OS: "linux",
		Base:        "debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e",
		Description: "Debian 12 (bookworm) user space in a container",
		Limits:      []string{"A container shares the host's kernel: this covers the distribution's user space (libraries, git, shell), not its kernel."}},
	"ubuntu-22.04": {ID: "ubuntu-22.04", Kind: "container", OS: "linux",
		Base:        "ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f",
		Description: "Ubuntu 22.04 LTS user space in a container",
		Limits:      []string{"A container shares the host's kernel: this covers Ubuntu 22.04's user space, not its 5.15 kernel."}},
	"rhel-8.10": {ID: "rhel-8.10", Kind: "container", OS: "linux",
		Base:        "registry.access.redhat.com/ubi8/ubi:8.10@sha256:b3e51e125e462d1a989d314f9011a7eb7a2269d7c0018fad354762963d22a4bd",
		Description: "Red Hat Enterprise Linux 8.10 user space (Red Hat Universal Base Image 8.10) in a container",
		Limits:      []string{"A container shares the host's kernel: this covers RHEL 8.10's user space, not its 4.18 kernel (see the rocky-8.10-vm environment)."}},
	"rocky-8.10-vm": {ID: "rocky-8.10-vm", Kind: "vm", OS: "linux", Arches: []string{"x86_64"},
		Description: "Rocky Linux 8.10 virtual machine (kernel 4.18, the RHEL 8.10 kernel line), no network",
		Limits:      []string{"Rocky Linux is rebuilt from RHEL sources; it is not Red Hat's own build.", "Runs only on a Linux x86_64 host with KVM (the GitHub ubuntu runner); elsewhere it is reported as not run."}},
	"windows": {ID: "windows", Kind: "host", OS: "windows",
		Description: "The disposable Windows VM the engine runs on, outbound traffic blocked by Windows Firewall",
		Limits:      []string{"The VM is a CI runner image (Windows Server), not a Windows 10/11 desktop.", "Processes of the CI runner itself keep network access; DNS lookups through the system resolver are logged, not blocked.", "The build and the program run with the runner account's administrator rights, so code that sets out to undo the firewall could do so; the engine re-checks the isolation after each run and rejects the run if it changed, but it cannot see a change that was reverted before the check."}},
}

// environment returns an environment usable for the selected target.
func (c *Ctx) environment(id string) (Environment, error) {
	e, ok := Environments[id]
	if !ok {
		return e, fmt.Errorf("unknown environment %q", id)
	}
	if e.OS != c.Recipe.Target.OS() {
		return e, fmt.Errorf("environment %s is for %s, target is %s", id, e.OS, c.Recipe.Target.Platform)
	}
	if len(e.Arches) > 0 {
		ok := false
		for _, a := range e.Arches {
			if a == c.Recipe.Target.Arch() {
				ok = true
			}
		}
		if !ok {
			return e, fmt.Errorf("environment %s supports %s only", id, strings.Join(e.Arches, ", "))
		}
	}
	return e, nil
}

// observerImage builds (or reuses) the observer image for a container
// environment and the target's architecture.
func (c *Ctx) observerImage(stage string, env Environment) (string, error) {
	ctxDir, digest, err := c.observerContext()
	if err != nil {
		return "", err
	}
	plat := c.Recipe.Target.DockerPlatform()
	tag := fmt.Sprintf("openguard/observer-%s:%s-%s", env.ID, digest[:12], strings.ReplaceAll(plat, "/", "-"))
	if _, err := sandbox.Docker(c.Context, "image", "inspect", tag); err != nil {
		c.logf("%s: building observer image %s", stage, tag)
		lf, _ := sandbox.OpenLog(c.Run.Path("stages", stage, "logs", "observer-"+env.ID+".log"))
		defer lf.Close()
		if _, err := sandbox.BuildImageOpts(c.Context, sandbox.BuildOpts{Tag: tag, Dockerfile: filepath.Join(ctxDir, "Dockerfile"),
			Context: ctxDir, Platform: plat, Args: map[string]string{"BASE_IMAGE": env.Base}}, lf); err != nil {
			return "", err
		}
		c.pruneImages(stage, tag)
	}
	id, _ := sandbox.Docker(c.Context, "image", "inspect", "--format", "{{.Id}}", tag)
	c.Run.Manifest.Images["observer."+env.ID] = tag + "@" + strings.TrimSpace(id)
	c.Run.Manifest.Inputs["observer.context"] = digest
	return tag, nil
}

// observerContext assembles the observer build context: the Dockerfile and
// install script from sandbox/observer plus the og-observe source.
func (c *Ctx) observerContext() (string, string, error) {
	tmp := filepath.Join(c.CacheDir, "observer-context.tmp")
	_ = os.RemoveAll(tmp)
	if err := fsutil.CopyTree(filepath.Join(c.RepoRoot, "sandbox", "observer"), tmp); err != nil {
		return "", "", err
	}
	if err := copyShimSource(c.RepoRoot, filepath.Join(tmp, "shim")); err != nil {
		return "", "", err
	}
	digest, _, err := fsutil.TreeDigest(tmp)
	if err != nil {
		return "", "", err
	}
	dir := filepath.Join(c.CacheDir, "observer-context", digest[:16])
	if !fsutil.Exists(dir) {
		_ = os.MkdirAll(filepath.Dir(dir), 0o755)
		if err := os.Rename(tmp, dir); err != nil {
			return "", "", err
		}
	} else {
		_ = os.RemoveAll(tmp)
	}
	return dir, digest, nil
}

// copyShimSource copies cmd/og-observe as a standalone module (it uses the
// standard library only).
func copyShimSource(repo, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(repo, "cmd", "og-observe", "*.go"))
	if len(files) == 0 {
		return fmt.Errorf("og-observe source not found under %s", repo)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if err := fsutil.CopyFile(f, filepath.Join(dst, filepath.Base(f)), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dst, "go.mod"), []byte("module og-observe\n\ngo 1.23\n"), 0o644)
}
