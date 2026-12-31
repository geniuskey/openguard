package pipeline

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// BuildInfo is stages/build/buildinfo.json.
type BuildInfo struct {
	BuilderImage      string            `json:"builder_image"`
	BuilderBase       string            `json:"builder_base_image"`
	BuilderDockerfile string            `json:"builder_dockerfile_sha256"`
	DepsCacheKey      string            `json:"deps_cache_key"`
	DepsDigest        string            `json:"deps_digest"`
	SourceDateEpoch   int64             `json:"source_date_epoch"`
	Env               map[string]string `json:"env"`
	Network           map[string]string `json:"network"`
	Started           string            `json:"started"`
	Duration          string            `json:"duration"`
	Output            model.Artifact    `json:"output"`
	UnitTests         string            `json:"unit_tests,omitempty"`
	Toolchain         string            `json:"toolchain"`
	Executor          string            `json:"executor"`
	Shipped           []model.Artifact  `json:"shipped,omitempty"`
}

// builderImage builds (or reuses) an image from a recipe Dockerfile for a
// docker platform ("" = the host's). The tag carries the Dockerfile digest.
func (c *Ctx) builderImage(stage, dockerfile, platform string) (tag, ref, dfSum, base string, err error) {
	df := filepath.Join(c.Recipe.Dir, dockerfile)
	dfSum, _, err = fsutil.SHA256File(df)
	if err != nil {
		return
	}
	if b, rerr := os.ReadFile(df); rerr == nil {
		if m := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindSubmatch(b); m != nil {
			base = string(m[1])
		}
	}
	suffix := "native"
	if platform != "" {
		suffix = strings.ReplaceAll(platform, "/", "-")
	}
	tag = fmt.Sprintf("openguard/builder-%s:%s-%s", c.Recipe.ID, dfSum[:12], suffix)
	if _, ierr := sandbox.Docker(c.Context, "image", "inspect", tag); ierr != nil {
		c.logf("%s: building image %s", stage, tag)
		lf, _ := sandbox.OpenLog(c.Run.Path("stages", stage, "logs", "builder-image.log"))
		_, err = sandbox.BuildImageOpts(c.Context, sandbox.BuildOpts{Tag: tag, Dockerfile: df, Context: c.Recipe.Dir, Platform: platform}, lf)
		lf.Close()
		if err != nil {
			return
		}
		c.pruneImages(stage, tag)
	}
	id, _ := sandbox.Docker(c.Context, "image", "inspect", "--format", "{{.Id}}", tag)
	ref = tag + "@" + strings.TrimSpace(id)
	return
}

// buildInContainer runs the recipe's build script in the builder image for
// the target platform, with no network.
func (c *Ctx) buildInContainer(info *BuildInfo, env map[string]string, src, deps, out string, timeout time.Duration, logPath string) error {
	r, t := c.Recipe, c.Recipe.Target
	tag, ref, dfSum, base, err := c.builderImage("build", t.Builder, t.DockerPlatform())
	if err != nil {
		return err
	}
	info.BuilderImage, info.BuilderDockerfile, info.BuilderBase = ref, dfSum, base
	c.Run.Manifest.Images["builder"] = ref
	c.Run.Manifest.Inputs["builder.dockerfile"] = dfSum
	vol := "og-target-" + strings.ToLower(c.Run.Manifest.ID)
	if err := sandbox.EnsureVolume(c.Context, vol, Images["debian"], "1000:1000"); err != nil {
		return err
	}
	defer sandbox.RemoveVolume(c.Context, vol)
	mem, cpus := r.Build.Memory, r.Build.CPUs
	if mem == "" {
		mem = "6g"
	}
	if cpus == "" {
		cpus = strconv.Itoa(c.Jobs)
	}
	c.logf("build: compiling %s (network none)", t.Platform)
	info.Network["build"] = "none"
	return c.container("build", sandbox.Spec{Name: "og-build", Image: tag, Env: env, Platform: t.DockerPlatform(),
		Command: []string{"/og/recipe/" + t.Script},
		Mounts: []sandbox.Mount{{Source: src, Target: "/og/src"}, {Source: deps, Target: "/og/cache", ReadOnly: true},
			{Source: vol, Target: "/og/target", Volume: true}, {Source: out, Target: "/og/out"},
			{Source: r.Dir, Target: "/og/recipe", ReadOnly: true}},
		TmpfsSize: "4g", TmpfsExec: true, Memory: mem, CPUs: cpus, PIDs: 4096, Timeout: timeout}, logPath)
}

// buildOnHost runs the build script directly on a disposable VM whose
// outbound network the engine has verified to be blocked.
func (c *Ctx) buildOnHost(info *BuildInfo, env map[string]string, src, deps, out string, timeout time.Duration, logPath string) error {
	r, t := c.Recipe, c.Recipe.Target
	iso, err := HostIsolation(c.Context)
	if err != nil {
		info.Network["build"] = "not isolated"
		return fmt.Errorf("host executor refused: %w", err)
	}
	c.recordHostIsolation(iso)
	info.Network["build"] = iso.Summary
	info.BuilderImage = "host: " + iso.Summary
	target, work := c.Run.Path("stages", "build", "target"), c.Run.Path("stages", "build", "work")
	if root := c.shortBuildRoot(); root != "" {
		target, work = filepath.Join(root, "t"), filepath.Join(root, "w")
		defer os.RemoveAll(root)
	}
	_ = os.MkdirAll(target, 0o755)
	defer os.RemoveAll(target)
	env["OG_SRC"], env["OG_CACHE"], env["OG_OUT"], env["OG_TARGET_DIR"] = src, deps, out, target
	env["OG_RECIPE"], env["OG_EXTRA"] = r.Dir, c.Run.Path("inputs", "extra")
	env["OG_WORK"] = work
	_ = os.MkdirAll(env["OG_WORK"], 0o755)
	defer os.RemoveAll(env["OG_WORK"])
	lf, _ := sandbox.OpenLog(logPath)
	defer lf.Close()
	c.logf("build: compiling %s on the isolated host (%s)", t.Platform, iso.Summary)
	rec, err := sandbox.RunHost(c.Context, sandbox.HostSpec{Name: "og-build", Command: scriptCommand(filepath.Join(r.Dir, t.Script)),
		Env: env, Dir: src, Timeout: timeout, Stdout: lf, Stderr: lf, Isolation: iso.Summary})
	c.Run.AddContainer("build", rec)
	if err != nil {
		return err
	}
	// The build ran with the VM's (administrator) rights: check that the
	// isolation is still in place afterwards, or the build is not trusted.
	if _, err := HostIsolation(c.Context); err != nil {
		info.Network["build"] = "isolation changed during the build"
		return fmt.Errorf("host isolation no longer holds after the build: %w", err)
	}
	return nil
}

// BuildStage builds the patched source with no network: in a container
// (docker executor) or directly on a disposable, firewalled VM (host
// executor, Windows).
func BuildStage(c *Ctx) error {
	if !c.Run.StageOK("harden") {
		return fmt.Errorf("harden has not completed in this run")
	}
	if !c.Run.StageOK("fetch") {
		return fmt.Errorf("fetch has not completed in this run")
	}
	r := c.Recipe
	t := r.Target
	start := time.Now()
	info := BuildInfo{Env: map[string]string{}, Network: map[string]string{}, Started: now(), Executor: t.Executor}
	var rec CollectRecord
	if err := fsutil.ReadJSON(c.Run.Path("stages", "collect", "record.json"), &rec); err != nil {
		return err
	}
	info.SourceDateEpoch = rec.CommitTime
	var fr FetchRecord
	if err := fsutil.ReadJSON(c.Run.Path("stages", "fetch", "record.json"), &fr); err != nil {
		return err
	}
	deps := filepath.Join(c.CacheDir, "deps", fr.CacheDir)
	if !fsutil.Exists(filepath.Join(deps, ".complete")) {
		return fmt.Errorf("dependency cache %s is missing (run the fetch stage on this machine, or copy work/cache along with the run)", fr.CacheDir)
	}
	if d, _, _ := fsutil.TreeDigest(deps, ".complete"); d != fr.DepsDigest {
		return fmt.Errorf("dependency cache %s changed since fetch (digest %s, fetch recorded %s)", fr.CacheDir, d, fr.DepsDigest)
	}
	info.DepsCacheKey, info.DepsDigest = fr.CacheKey, fr.DepsDigest
	info.Network["fetch"] = fr.Network

	out := c.Run.Path("stages", "build", "out")
	_ = os.RemoveAll(out)
	_ = os.MkdirAll(out, 0o777)
	_ = os.Chmod(out, 0o777)
	src := c.Run.Path("stages", "build", "source")
	if root := c.shortBuildRoot(); root != "" {
		src = filepath.Join(root, "src")
	}
	_ = os.RemoveAll(src)
	if err := fsutil.CopyTree(c.Run.Path("stages", "harden", "source"), src); err != nil {
		return err
	}
	_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			_ = os.Chmod(p, 0o777)
		}
		return nil
	})
	env := map[string]string{"SOURCE_DATE_EPOCH": strconv.FormatInt(rec.CommitTime, 10), "OG_JOBS": strconv.Itoa(c.Jobs), "OG_TRIPLE": t.Triple}
	for k, v := range r.Build.Env {
		env[k] = v
	}
	if r.Build.RunTests {
		env["OG_RUN_TESTS"] = "1"
	}
	for k, f := range map[string]string{"build.script": t.Script, "build.toolchain": t.Toolchain} {
		if f != "" {
			if sum, _, err := fsutil.SHA256File(filepath.Join(r.Dir, f)); err == nil {
				c.Run.Manifest.Inputs[k] = sum
			}
		}
	}
	timeout := time.Duration(r.Build.TimeoutMins) * time.Minute
	if timeout == 0 {
		timeout = 90 * time.Minute
	}
	var err error
	logPath := c.Run.Path("stages", "build", "logs", "build.log")
	switch t.Executor {
	case "host":
		err = c.buildOnHost(&info, env, src, deps, out, timeout, logPath)
	default:
		err = c.buildInContainer(&info, env, src, deps, out, timeout, logPath)
	}
	info.Env = env
	info.Duration = time.Since(start).Round(time.Second).String()
	var checks []model.Check
	bc := model.Check{ID: "build.reproduce", Area: "provenance", Subject: "hardened", Required: true,
		Title: "Isolated build failed", RawOutputs: []string{"stages/build/logs/build.log"},
		Conditions: map[string]string{"network": info.Network["build"], "builder": info.BuilderImage, "executor": t.Executor}}
	artifact := c.hardenedBinary()
	if err != nil || !fsutil.Exists(artifact) {
		bc.Result, bc.Severity = model.Detected, model.SevHigh
		msg := "artifact missing"
		if err != nil {
			msg = err.Error()
		}
		bc.Findings = []model.Finding{{ID: "build.failed", Title: msg, Severity: model.SevHigh, Basis: "dynamic"}}
		_ = fsutil.WriteJSON(c.Run.Path("stages", "build", "buildinfo.json"), info)
		_ = c.writeChecks("build", []model.Check{bc})
		return fmt.Errorf("build: %s", msg)
	}
	_ = os.Chmod(artifact, 0o555)
	sum, size, _ := fsutil.SHA256File(artifact)
	info.Output = model.Artifact{Name: filepath.Base(artifact), Path: c.Run.Rel(artifact), SHA256: sum, Size: size, Role: "hardened_build"}
	c.Run.Manifest.Outputs["build."+filepath.Base(artifact)] = sum
	for _, extra := range t.Ship {
		p := filepath.Join(out, filepath.FromSlash(extra))
		if !fsutil.Exists(p) {
			return fmt.Errorf("build output lacks %s (targets.ship)", extra)
		}
		d, n, _ := fsutil.TreeDigest(p)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			d, _, _ = fsutil.SHA256File(p)
			n = 1
		}
		c.Run.Manifest.Outputs["build.ship."+extra] = d
		info.Shipped = append(info.Shipped, model.Artifact{Name: extra, Path: c.Run.Rel(p), SHA256: d, Size: int64(n), Role: "shipped_with_build"})
	}
	tc, _ := os.ReadFile(filepath.Join(out, "toolchain.txt"))
	info.Toolchain = strings.TrimSpace(string(tc))
	bc.Result = model.NotDetected
	bc.Summary = fmt.Sprintf("%s sha256 %s (%d bytes) in %s", info.Output.Name, sum, size, info.Duration)
	checks = append(checks, bc)
	// Build-time network attempts (blocked) are evidence worth surfacing.
	if logb, err := os.ReadFile(c.Run.Path("stages", "build", "logs", "build.log")); err == nil {
		if n := strings.Count(string(logb), "NameServerFailure"); n > 0 {
			checks = append(checks, model.Check{ID: "build.network_attempts", Area: "supply_chain", Subject: "hardened",
				Title: "Build tried to reach the network", Result: model.Detected, Severity: model.SevLow,
				Findings: []model.Finding{{ID: "build.dns", Severity: model.SevLow, Basis: "dynamic",
					Title: fmt.Sprintf("%d name-resolution failures in the build log (blocked)", n)}}})
		}
	}
	if r.Build.RunTests {
		rc, _ := os.ReadFile(filepath.Join(out, "unit-tests.rc"))
		tests, _ := os.ReadFile(filepath.Join(out, "unit-tests.txt"))
		info.UnitTests = summarizeCargoTests(string(tests))
		tc := model.Check{ID: "stability.unit_tests", Area: "stability", Subject: "hardened", Required: true,
			Title: "Upstream unit test failures (modules touched by the patches)", RawOutputs: []string{"stages/build/out/unit-tests.txt"},
			Summary: info.UnitTests,
			Limits:  []string{"The offline guards are compiled out under cfg(test) so these tests exercise the unchanged upstream logic; the offline behaviour itself is verified dynamically."}}
		switch strings.TrimSpace(string(rc)) {
		case "0":
			tc.Result = model.NotDetected
		case "":
			tc.Result = model.NotVerified
		default:
			// Until a person has decided whether a failure comes from the
			// patches or from the sandbox, it holds the gate.
			tc.Result, tc.Severity = model.Detected, model.SevHigh
			var ev []model.Evidence
			for _, m := range regexp.MustCompile(`(?m)^test (\S+) \.\.\. FAILED$`).FindAllStringSubmatch(string(tests), 20) {
				ev = append(ev, model.Evidence{Kind: "test", Path: "stages/build/out/unit-tests.txt", Ref: m[1]})
			}
			tc.Findings = []model.Finding{{ID: "unit_tests.failed", Title: info.UnitTests, Severity: model.SevHigh, Basis: "dynamic", Evidence: ev,
				Recommendation: "Check whether each failure comes from the patches or from the build sandbox; fix, or record an exception."}}
		}
		checks = append(checks, tc)
	}
	// License inventory of everything vendored into the build.
	checks = append(checks, c.licenseInventory(deps))
	_ = c.Run.Save()
	if err := fsutil.WriteJSON(c.Run.Path("stages", "build", "buildinfo.json"), info); err != nil {
		return err
	}
	return c.writeChecks("build", checks)
}

func summarizeCargoTests(s string) string {
	re := regexp.MustCompile(`test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored`)
	ms := re.FindAllStringSubmatch(s, -1)
	if len(ms) == 0 {
		return "no test summary found"
	}
	p, f, ig := 0, 0, 0
	for _, m := range ms {
		a, _ := strconv.Atoi(m[2])
		b, _ := strconv.Atoi(m[3])
		d, _ := strconv.Atoi(m[4])
		p, f, ig = p+a, f+b, ig+d
	}
	return fmt.Sprintf("%d passed, %d failed, %d ignored", p, f, ig)
}

// Crate is one vendored dependency.
type Crate struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	License      string   `json:"license"`
	Repository   string   `json:"repository,omitempty"`
	LicenseFiles []string `json:"license_files"`
}

var reTomlKV = regexp.MustCompile(`(?m)^(name|version|license|license-file|repository)\s*=\s*"([^"]*)"`)

// licenseInventory reads each vendored crate's manifest and license files.
func (c *Ctx) licenseInventory(deps string) model.Check {
	ck := model.Check{ID: "license.inventory", Area: "license", Subject: "hardened", Required: true,
		Title: "Dependency licenses needing review before redistribution"}
	vendor := filepath.Join(deps, "vendor")
	entries, err := os.ReadDir(vendor)
	if err != nil {
		ck.Result, ck.Error = model.NotVerified, "no vendored dependency directory: "+err.Error()
		return ck
	}
	var crates []Crate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(vendor, e.Name())
		b, err := os.ReadFile(filepath.Join(dir, "Cargo.toml"))
		if err != nil {
			continue
		}
		cr := Crate{}
		// [package] table only: stop at the next table header
		pkg := string(b)
		if i := strings.Index(pkg, "[package]"); i >= 0 {
			pkg = pkg[i+9:]
			if j := regexp.MustCompile(`(?m)^\[`).FindStringIndex(pkg); j != nil {
				pkg = pkg[:j[0]]
			}
		}
		for _, m := range reTomlKV.FindAllStringSubmatch(pkg, -1) {
			switch m[1] {
			case "name":
				cr.Name = m[2]
			case "version":
				cr.Version = m[2]
			case "license":
				cr.License = m[2]
			case "license-file":
				if cr.License == "" {
					cr.License = "SEE " + m[2]
				}
			case "repository":
				cr.Repository = m[2]
			}
		}
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			u := strings.ToUpper(f.Name())
			if strings.HasPrefix(u, "LICENSE") || strings.HasPrefix(u, "LICENCE") || strings.HasPrefix(u, "COPYING") || strings.HasPrefix(u, "NOTICE") || strings.HasPrefix(u, "UNLICENSE") {
				cr.LicenseFiles = append(cr.LicenseFiles, f.Name())
			}
		}
		crates = append(crates, cr)
	}
	sort.Slice(crates, func(i, j int) bool { return crates[i].Name+crates[i].Version < crates[j].Name+crates[j].Version })
	raw := c.Run.Path("stages", "build", "licenses.json")
	_ = fsutil.WriteJSON(raw, crates)
	ck.RawOutputs = []string{c.Run.Rel(raw)}
	counts := map[string]int{}
	var review []model.Evidence
	noFiles := 0
	for _, cr := range crates {
		counts[cr.License]++
		up := strings.ToUpper(cr.License)
		if cr.License == "" || strings.HasPrefix(cr.License, "SEE ") || strings.Contains(up, "GPL") || strings.Contains(up, "MPL") ||
			strings.Contains(up, "EPL") || strings.Contains(up, "CDDL") || strings.Contains(up, "SSPL") || strings.Contains(up, "BUSL") {
			review = append(review, model.Evidence{Kind: "file", Path: "vendor/" + cr.Name + "-" + cr.Version + "/Cargo.toml", Note: cr.License})
		}
		if len(cr.LicenseFiles) == 0 {
			noFiles++
		}
	}
	lic := keys(counts)
	summary := []string{}
	for _, l := range lic {
		summary = append(summary, fmt.Sprintf("%s ×%d", l, counts[l]))
	}
	ck.Summary = fmt.Sprintf("%d crates: %s", len(crates), strings.Join(summary, "; "))
	if len(review) > 0 {
		ck.Result, ck.Severity = model.Detected, model.SevMedium
		ck.Findings = append(ck.Findings, model.Finding{ID: "license.review", Title: fmt.Sprintf("%d crate(s) with copyleft, file-based or missing license declarations", len(review)),
			Severity: model.SevMedium, Basis: "static", Evidence: review,
			Recommendation: "Confirm the obligations (notices, source offer for MPL-covered files) before any redistribution."})
	} else {
		ck.Result = model.NotDetected
	}
	if noFiles > 0 {
		ck.Findings = append(ck.Findings, model.Finding{ID: "license.no_text", Severity: model.SevLow, Basis: "static",
			Title: fmt.Sprintf("%d crate(s) ship no license text file; notices must be produced from the SPDX expression", noFiles)})
		if ck.Result == model.NotDetected {
			ck.Result, ck.Severity = model.Detected, model.SevLow
		}
	}
	ck.Limits = []string{"Covers Rust crates vendored by cargo. Zig packages and vendored C/Zig sources (libghostty-vt, highway, wuffs, zlib, uucode ...) are listed in the build record but their licenses are not parsed automatically."}
	return ck
}

// shortBuildRoot is a short directory for host builds on Windows, where
// deep cargo and zig paths under the run directory would pass the 260
// character path limit. Empty elsewhere.
func (c *Ctx) shortBuildRoot() string {
	if c.Recipe.Target.Executor != "host" || runtime.GOOS != "windows" {
		return ""
	}
	return filepath.Join(filepath.VolumeName(c.Run.Dir)+string(filepath.Separator), "og", "b")
}
