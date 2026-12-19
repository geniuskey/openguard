package pipeline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// FetchRecord is stages/fetch/record.json.
type FetchRecord struct {
	CacheKey   string `json:"cache_key"`
	CacheDir   string `json:"cache_dir"` // under work/cache/deps
	DepsDigest string `json:"deps_digest"`
	Image      string `json:"image"`
	Network    string `json:"network"`
	Reused     bool   `json:"reused_cache"`
}

// Fetch downloads build dependencies with network enabled, in a container,
// for every target alike (dependency sources do not depend on the target).
// The recipe's fetch script may only download: it never builds or runs
// project code. The result is keyed by the lockfile and the fetch inputs.
func Fetch(c *Ctx) error {
	if !c.Run.StageOK("harden") {
		return fmt.Errorf("harden has not completed in this run")
	}
	r := c.Recipe
	rec := FetchRecord{Network: "enabled for the fetch container only (downloads with pinned versions and hashes)"}
	keyParts := []string{}
	for _, f := range []string{"Cargo.lock"} {
		if s, _, err := fsutil.SHA256File(filepath.Join(c.sourceDir(), f)); err == nil {
			keyParts = append(keyParts, s)
		}
	}
	for _, f := range []string{r.Build.Fetch, "zig-packages.txt"} {
		if s, _, err := fsutil.SHA256File(filepath.Join(r.Dir, f)); err == nil {
			keyParts = append(keyParts, s)
		}
	}
	rec.CacheKey = fsutil.SHA256Bytes([]byte(strings.Join(keyParts, "|")))[:16]
	rec.CacheDir = r.ID + "-" + rec.CacheKey
	deps := filepath.Join(c.CacheDir, "deps", rec.CacheDir)
	if fsutil.Exists(filepath.Join(deps, ".complete")) {
		rec.Reused = true
		c.logf("fetch: reusing dependency cache %s", rec.CacheDir)
	} else {
		if r.Build.Fetch == "" {
			return fmt.Errorf("recipe has no build.fetch script")
		}
		tag, ref, _, _, err := c.builderImage("fetch", r.Build.FetchBuilder, "")
		if err != nil {
			return err
		}
		rec.Image = ref
		c.Run.Manifest.Images["fetch"] = ref
		_ = os.RemoveAll(deps)
		_ = os.MkdirAll(deps, 0o777)
		_ = os.Chmod(deps, 0o777)
		c.logf("fetch: downloading dependencies (network enabled; downloads only)")
		err = c.container("fetch", sandbox.Spec{Name: "og-fetch", Image: tag, Network: true,
			Command: []string{"/og/recipe/" + r.Build.Fetch},
			Mounts: []sandbox.Mount{{Source: c.sourceDir(), Target: "/og/src", ReadOnly: true},
				{Source: deps, Target: "/og/cache"}, {Source: r.Dir, Target: "/og/recipe", ReadOnly: true}},
			TmpfsSize: "3g", TmpfsExec: true, Memory: "4g", CPUs: "4", Timeout: 30 * time.Minute},
			c.Run.Path("stages", "fetch", "logs", "fetch.log"))
		if err != nil {
			return fmt.Errorf("fetch: %w", err)
		}
		_ = os.WriteFile(filepath.Join(deps, ".complete"), []byte(now()), 0o644)
	}
	var err error
	rec.DepsDigest, _, err = fsutil.TreeDigest(deps, ".complete")
	if err != nil {
		return err
	}
	c.Run.Manifest.Inputs["build.deps_digest"] = rec.DepsDigest
	_ = c.Run.Save()
	return fsutil.WriteJSON(c.Run.Path("stages", "fetch", "record.json"), rec)
}

// scriptCommand returns how to run a recipe script on this host.
func scriptCommand(path string) []string {
	if strings.HasSuffix(strings.ToLower(path), ".ps1") {
		shell := "pwsh"
		if _, err := lookPath("pwsh"); err != nil {
			shell = "powershell"
		}
		return []string{shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path}
	}
	return []string{"bash", path}
}
