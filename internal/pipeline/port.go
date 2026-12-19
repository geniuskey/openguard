package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/recipe"
)

// PortOptions describes a recipe port to a new upstream version.
type PortOptions struct {
	Version  string
	Tag      string            // default "v" + Version
	Commit   string            // default: resolved from the tag with git ls-remote
	Assets   map[string]string // asset name -> sha256; missing ones are looked up on GitHub
	CacheDir string
	Log      func(string, ...any)
}

// PortResult is what a port found; it is also written to PORT.md.
type PortResult struct {
	Dir        string
	Commit     string
	Assets     map[string]string // name -> sha256 ("" = unknown)
	Patches    []PortCheck
	Evidence   []PortCheck
	Guards     []PortCheck
	OldVersion []string // lines of recipe.yaml still naming the old version
}

// PortCheck is one item a reviewer has to look at.
type PortCheck struct {
	Item   string
	OK     bool
	Detail string
}

// PortRecipe copies a reviewed recipe directory to a new upstream version
// and replays its patches on the new source. It changes nothing else: every
// patch that no longer applies, every evidence line and every guard is
// listed for a person to check. The new recipe is not reviewed until that
// person says so; the engine's gate holds until then anyway.
func PortRecipe(ctx context.Context, from *recipe.Recipe, o PortOptions) (*PortResult, error) {
	if o.Tag == "" {
		o.Tag = "v" + o.Version
	}
	log := o.Log
	if log == nil {
		log = func(string, ...any) {}
	}
	dst := filepath.Join(filepath.Dir(from.Dir), o.Version)
	if fsutil.Exists(dst) {
		return nil, fmt.Errorf("%s already exists", dst)
	}
	res := &PortResult{Dir: dst, Commit: o.Commit, Assets: map[string]string{}}
	if res.Commit == "" {
		log("resolving %s in %s", o.Tag, from.Upstream.Repo)
		c, err := lsRemoteTag(ctx, from.Upstream.Repo, o.Tag)
		if err != nil {
			return nil, err
		}
		res.Commit = c
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(res.Commit) {
		return nil, fmt.Errorf("commit %q is not a full SHA-1", res.Commit)
	}
	gh := githubDigests(ctx, from.Upstream.Repo, o.Tag)
	for _, a := range from.Upstream.Release {
		sum := o.Assets[a.Name]
		if sum == "" {
			sum = gh[a.Name]
		}
		res.Assets[a.Name] = sum
	}

	// new source tree, patches replayed with git apply --check
	src := filepath.Join(o.CacheDir, "port", from.ID+"-"+o.Version)
	_ = os.RemoveAll(src)
	log("fetching %s at %s", from.Upstream.Repo, res.Commit)
	if err := shallowCheckout(ctx, from.Upstream.Repo, res.Commit, src); err != nil {
		return nil, err
	}
	defer os.RemoveAll(src)
	names := make([]string, 0, len(from.Profiles))
	for n := range from.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	// Evidence points at upstream code: read it before any patch is applied.
	for _, pn := range names {
		for _, it := range from.Profiles[pn].Policies {
			for _, e := range it.Evidence {
				res.Evidence = append(res.Evidence, evidenceLine(src, it.ID, e.Path, e.Line, e.Note))
			}
		}
	}
	seen := map[string]bool{}
	for _, pn := range names {
		prof := from.Profiles[pn]
		for _, p := range prof.Patches {
			if seen[p] {
				continue
			}
			seen[p] = true
			out, err := gitApply(src, "--check", filepath.Join(from.Dir, p))
			chk := PortCheck{Item: p, OK: err == nil, Detail: "applies cleanly"}
			if err != nil {
				chk.Detail = clip(out, 600)
			} else if _, err := gitApply(src, filepath.Join(from.Dir, p)); err != nil {
				chk.OK, chk.Detail = false, "check passed but apply failed"
			}
			res.Patches = append(res.Patches, chk)
		}
		for _, it := range prof.Policies {
			for _, g := range it.StaticGuards {
				st, line, detail := checkGuard(filepath.Join(src, g.File), g.Function, g.Contains)
				res.Guards = append(res.Guards, PortCheck{Item: fmt.Sprintf("%s %s:%s contains %s", it.ID, g.File, g.Function, g.Contains),
					OK: st == "held", Detail: fmt.Sprintf("%s (line %d) %s", st, line, detail)})
			}
		}
	}

	// copy the recipe directory and rewrite the pinned identity
	if err := fsutil.CopyTree(from.Dir, dst); err != nil {
		return nil, err
	}
	yp := filepath.Join(dst, "recipe.yaml")
	data, err := os.ReadFile(yp)
	if err != nil {
		return nil, err
	}
	text := rewritePinned(string(data), from, o.Version, o.Tag, res.Commit, res.Assets)
	if err := os.WriteFile(yp, []byte(text), 0o644); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	for n := 1; sc.Scan(); n++ {
		if strings.Contains(sc.Text(), from.Upstream.Version) {
			res.OldVersion = append(res.OldVersion, fmt.Sprintf("%d: %s", n, strings.TrimSpace(sc.Text())))
		}
	}
	if err := os.WriteFile(filepath.Join(dst, "PORT.md"), []byte(res.markdown(from, o)), 0o644); err != nil {
		return nil, err
	}
	return res, nil
}

// rewritePinned replaces version, tag, commit, asset URLs and digests in the
// recipe text, keeping comments and layout.
func rewritePinned(s string, from *recipe.Recipe, version, tag, commit string, assets map[string]string) string {
	up := from.Upstream
	s = strings.ReplaceAll(s, up.Commit, commit)
	s = regexp.MustCompile(`(?m)^(\s*tag:\s*)`+regexp.QuoteMeta(up.Tag)+`\s*$`).ReplaceAllString(s, "${1}"+tag)
	s = regexp.MustCompile(`(?m)^(\s*version:\s*)"?`+regexp.QuoteMeta(up.Version)+`"?\s*$`).ReplaceAllString(s, "${1}"+version)
	s = strings.ReplaceAll(s, "/download/"+up.Tag+"/", "/download/"+tag+"/")
	for _, a := range up.Release {
		sum := assets[a.Name]
		if sum == "" {
			sum = "UNKNOWN-fill-in-from-the-release"
		}
		s = strings.Replace(s, a.SHA256, sum, 1)
	}
	s = strings.ReplaceAll(s, strings.ToLower(from.Name)+" "+up.Version, strings.ToLower(from.Name)+" "+version)
	return s
}

func evidenceLine(src, id, path string, line int, note string) PortCheck {
	item := fmt.Sprintf("%s %s:%d (%s)", id, path, line, note)
	data, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(path)))
	if err != nil {
		return PortCheck{Item: item, Detail: "file no longer exists"}
	}
	if line <= 0 {
		return PortCheck{Item: item, OK: true, Detail: "file exists (no line given)"}
	}
	lines := strings.Split(string(data), "\n")
	if line > len(lines) {
		return PortCheck{Item: item, Detail: fmt.Sprintf("file has only %d lines", len(lines))}
	}
	return PortCheck{Item: item, Detail: "now: " + clip(strings.TrimSpace(lines[line-1]), 160)}
}

func (r *PortResult) markdown(from *recipe.Recipe, o PortOptions) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# Port of the %s recipe from %s to %s\n\n", from.Name, from.Upstream.Version, o.Version)
	w("Generated by `openguard recipe port` on %s. **Not reviewed.** Delete this file once every item below is resolved and the analysis in ANALYSIS.md has been redone for %s.\n\n", time.Now().UTC().Format("2006-01-02"), o.Version)
	w("- Tag `%s`, commit `%s`\n", o.Tag, r.Commit)
	for _, a := range from.Upstream.Release {
		v := r.Assets[a.Name]
		if v == "" {
			v = "**unknown — fill in**"
		}
		w("- Asset `%s`: %s\n", a.Name, v)
	}
	sec := func(title string, items []PortCheck, okWord string) {
		w("\n## %s\n\n", title)
		if len(items) == 0 {
			w("None.\n")
			return
		}
		for _, c := range items {
			mark := "TODO"
			if c.OK {
				mark = okWord
			}
			w("- [%s] %s — %s\n", mark, c.Item, strings.ReplaceAll(c.Detail, "\n", " "))
		}
	}
	sec("Patches (git apply --check on the new source)", r.Patches, "ok")
	sec("Static guards (on the new source with the patches applied)", r.Guards, "ok")
	sec("Evidence lines (check each still points at the right code; update line numbers)", r.Evidence, "check")
	w("\n## Lines that still name %s\n\n", from.Upstream.Version)
	if len(r.OldVersion) == 0 {
		w("None.\n")
	}
	for _, l := range r.OldVersion {
		w("- `%s`\n", l)
	}
	w("\n## Still to do by hand\n\n- Redo the upstream analysis (new network paths, new features) and update ANALYSIS.md.\n- Check builder images, toolchain versions and zig-packages.txt against the new upstream release workflow and build.zig.zon.\n- Run the pipeline for every target and review the reports.\n")
	return b.String()
}

func lsRemoteTag(ctx context.Context, repo, tag string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "-c", "core.hooksPath="+os.DevNull, "ls-remote", repo, "refs/tags/"+tag, "refs/tags/"+tag+"^{}")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git ls-remote %s %s: %v", repo, tag, err)
	}
	commit := ""
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		if strings.HasSuffix(f[1], "^{}") || commit == "" {
			commit = f[0]
		}
	}
	if commit == "" {
		return "", fmt.Errorf("tag %s not found in %s", tag, repo)
	}
	return commit, nil
}

// githubDigests reads asset digests from the public GitHub release metadata.
// They are only a starting point: collect re-verifies every download.
func githubDigests(ctx context.Context, repo, tag string) map[string]string {
	out := map[string]string{}
	m := regexp.MustCompile(`^https://github\.com/([^/]+)/([^/]+?)(\.git)?/?$`).FindStringSubmatch(repo)
	if m == nil {
		return out
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/tags/%s", m[1], m[2], tag), nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "openguard")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	var rel struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&rel) != nil {
		return out
	}
	for _, a := range rel.Assets {
		if strings.HasPrefix(a.Digest, "sha256:") {
			out[a.Name] = strings.TrimPrefix(a.Digest, "sha256:")
		}
	}
	return out
}

// shallowCheckout fetches one commit into dir without running hooks or
// filters from the repository.
func shallowCheckout(ctx context.Context, repo, commit, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	run := func(args ...string) error {
		base := []string{"-c", "core.hooksPath=" + os.DevNull, "-c", "gc.auto=0", "-c", "maintenance.auto=false",
			"-c", "protocol.file.allow=never", "-c", "core.symlinks=false"}
		cmd := exec.CommandContext(ctx, "git", append(base, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir), "GIT_LFS_SKIP_SMUDGE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, clip(string(out), 300))
		}
		return nil
	}
	for _, a := range [][]string{{"init", "-q"}, {"remote", "add", "origin", repo}, {"fetch", "-q", "--depth", "1", "origin", commit}, {"checkout", "-q", "FETCH_HEAD"}} {
		if err := run(a...); err != nil {
			return err
		}
	}
	return nil
}
