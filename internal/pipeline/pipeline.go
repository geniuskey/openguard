// Package pipeline implements the OpenGuard stages: collect, analyze,
// harden, fetch, build, observe, verify, report and bundle. Each stage reads what earlier
// stages wrote into the run directory and writes its own outputs and a
// checks.json; nothing is passed in memory between stages, so any stage can
// be re-run on its own and every intermediate result stays on disk as
// evidence.
package pipeline

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/recipe"
	"github.com/geniuskey/openguard/internal/run"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// EngineVersion is stamped into every run and report.
const EngineVersion = "0.1.0-dev"

// Ctx is shared by all stages of one run.
type Ctx struct {
	Context  context.Context
	Recipe   *recipe.Recipe
	Profile  string
	Run      *run.Run
	RepoRoot string // OpenGuard checkout: observer image, semgrep rules
	CacheDir string // shared download/DB cache (work/cache)
	Log      io.Writer
	Jobs     int
	// Options
	IdleSeconds int
	RefreshDBs  bool
}

func (c *Ctx) logf(format string, a ...any) {
	fmt.Fprintf(c.Log, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

// ProfileDef returns the selected profile.
func (c *Ctx) ProfileDef() (recipe.Profile, error) {
	p, ok := c.Recipe.Profiles[c.Profile]
	if !ok {
		names := []string{}
		for k := range c.Recipe.Profiles {
			names = append(names, k)
		}
		return p, fmt.Errorf("recipe %s has no profile %q (have: %s)", c.Recipe.ID, c.Profile, strings.Join(names, ", "))
	}
	return p, nil
}

// StageFunc runs one stage.
type StageFunc func(*Ctx) error

// Registry maps stage names to implementations.
var Registry = map[string]StageFunc{
	"collect": Collect,
	"analyze": Analyze,
	"harden":  Harden,
	"fetch":   Fetch,
	"build":   BuildStage,
	"observe": Observe,
	"verify":  Verify,
	"report":  Report,
	"bundle":  Bundle,
}

// RunStage executes a stage with bookkeeping.
func RunStage(c *Ctx, name string) error {
	fn, ok := Registry[name]
	if !ok {
		return fmt.Errorf("unknown stage %q", name)
	}
	c.Run.Stage(name)
	_ = c.Run.Save()
	c.logf("stage %s: start", name)
	err := fn(c)
	c.Run.Finish(name, err)
	if err != nil {
		c.logf("stage %s: FAILED: %v", name, err)
	} else {
		c.logf("stage %s: ok", name)
	}
	return err
}

// container runs a sandbox spec, logging to the stage log and recording it
// in the run manifest.
func (c *Ctx) container(stage string, s sandbox.Spec, logPath string) error {
	if s.Name == "" {
		s.Name = fmt.Sprintf("og-%s-%s-%d", stage, c.Run.Manifest.ID, time.Now().UnixNano()%100000)
	}
	s.Name = strings.ToLower(strings.ReplaceAll(s.Name, "_", "-"))
	var lf *os.File
	if logPath != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		f, err := sandbox.OpenLog(logPath)
		if err == nil {
			lf = f
			defer lf.Close()
			if s.Stdout == nil {
				s.Stdout = lf
			}
			if s.Stderr == nil {
				s.Stderr = lf
			}
		}
	}
	rec, err := sandbox.Run(c.Context, s)
	c.Run.AddContainer(stage, rec)
	return err
}

// writeChecks stores a stage's checks.
func (c *Ctx) writeChecks(stage string, checks []model.Check) error {
	return fsutil.WriteJSON(c.Run.Path("stages", stage, "checks.json"), checks)
}

// readChecks loads a stage's checks (empty if the stage never ran).
func (c *Ctx) readChecks(stage string) []model.Check {
	var checks []model.Check
	_ = fsutil.ReadJSON(c.Run.Path("stages", stage, "checks.json"), &checks)
	return checks
}

// git runs git on the host with hooks and credential helpers disabled. It
// only ever fetches and checks out; nothing from the repository runs.
func git(ctx context.Context, dir string, args ...string) (string, error) {
	base := []string{"-c", "core.hooksPath=/dev/null", "-c", "credential.helper=", "-c", "protocol.file.allow=never",
		"-c", "advice.detachedHead=false", "-c", "core.fsmonitor=false",
		// No detached background gc/maintenance: it would still be writing
		// into .git while collect removes it and digests the tree.
		"-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.writeCommitGraph=false"}
	cmd := exec.CommandContext(ctx, "git", append(base, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_LFS_SKIP_SMUDGE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// sourceDir is the pristine upstream checkout.
func (c *Ctx) sourceDir() string { return c.Run.Path("inputs", "source") }

// originalBinary is the upstream build of the selected target: the release
// asset itself, or the member extracted from it when it is an archive.
func (c *Ctx) originalBinary() (recipe.ReleaseAsset, string, bool) {
	t := c.Recipe.Target
	a, ok := c.Recipe.Asset(t.Original)
	if !ok {
		return a, "", false
	}
	if t.OriginalMember != "" {
		return a, filepath.Join(c.originalDir(), filepath.FromSlash(t.OriginalMember)), true
	}
	return a, c.Run.Path("inputs", "release", a.Name), true
}

// originalDir holds the extracted archive of the original (all members, as
// upstream ships them), or just the asset.
func (c *Ctx) originalDir() string {
	t := c.Recipe.Target
	if t.OriginalMember != "" {
		return c.Run.Path("inputs", "release", t.Original+".d")
	}
	return c.Run.Path("inputs", "release")
}

// hardenedBinary is the build output.
func (c *Ctx) hardenedBinary() string {
	return c.Run.Path("stages", "build", "out", filepath.Base(c.Recipe.Target.Artifact))
}

// isSelf reports whether an executable path or name is the program under
// test (dynamic.self_names, compared without directory and .exe suffix).
func (c *Ctx) isSelf(exe string) bool {
	if exe == "" {
		return false
	}
	base := strings.ToLower(exe)
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".exe")
	for _, n := range c.Recipe.Dynamic.SelfNames {
		if strings.ToLower(n) == base {
			return true
		}
	}
	return false
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
