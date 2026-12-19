package pipeline

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
}

// BuildStage fetches dependencies (network on, nothing executed) and then
// builds the patched source in a container with no network.
func BuildStage(c *Ctx) error {
	if !c.Run.StageOK("harden") {
		return fmt.Errorf("harden has not completed in this run")
	}
	r := c.Recipe
	start := time.Now()
	info := BuildInfo{Env: map[string]string{}, Network: map[string]string{}, Started: now()}
	var rec CollectRecord
	if err := fsutil.ReadJSON(c.Run.Path("stages", "collect", "record.json"), &rec); err != nil {
		return err
	}
	info.SourceDateEpoch = rec.CommitTime

	// 1. Builder image from the recipe's Dockerfile (base pinned by digest).
	df := filepath.Join(r.Dir, r.Images.Builder)
	dfSum, _, err := fsutil.SHA256File(df)
	if err != nil {
		return err
	}
	info.BuilderDockerfile = dfSum
	if b, err := os.ReadFile(df); err == nil {
		if m := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindSubmatch(b); m != nil {
			info.BuilderBase = string(m[1])
		}
	}
	tag := fmt.Sprintf("openguard/builder-%s:%s", r.ID, dfSum[:12])
	if _, err := sandbox.Docker(c.Context, "image", "inspect", tag); err != nil {
		c.logf("build: building builder image %s", tag)
		lf, _ := sandbox.OpenLog(c.Run.Path("stages", "build", "logs", "builder-image.log"))
		_, err := sandbox.BuildImage(c.Context, tag, df, r.Dir, lf)
		lf.Close()
		if err != nil {
			return err
		}
	}
	id, _ := sandbox.Docker(c.Context, "image", "inspect", "--format", "{{.Id}}", tag)
	info.BuilderImage = tag + "@" + strings.TrimSpace(id)
	c.Run.Manifest.Images["builder"] = info.BuilderImage
	c.Run.Manifest.Inputs["builder.dockerfile"] = dfSum

	// 2. Fetch: dependency cache keyed by lockfile + recipe fetch inputs.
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
	key := fsutil.SHA256Bytes([]byte(strings.Join(keyParts, "|")))[:16]
	info.DepsCacheKey = key
	deps := filepath.Join(c.CacheDir, "deps", r.ID+"-"+key)
	if !fsutil.Exists(filepath.Join(deps, ".complete")) {
		_ = os.RemoveAll(deps)
		_ = os.MkdirAll(deps, 0o777)
		c.logf("build: fetching dependencies (network enabled; downloads only)")
		err := c.container("build", sandbox.Spec{Name: "og-fetch", Image: tag, Network: true,
			Command: []string{"/og/recipe/" + r.Build.Fetch},
			Mounts: []sandbox.Mount{{Source: c.sourceDir(), Target: "/og/src", ReadOnly: true},
				{Source: deps, Target: "/og/cache"}, {Source: r.Dir, Target: "/og/recipe", ReadOnly: true}},
			TmpfsSize: "3g", TmpfsExec: true, Memory: "4g", CPUs: "4", Timeout: 30 * time.Minute},
			c.Run.Path("stages", "build", "logs", "fetch.log"))
		if err != nil {
			return fmt.Errorf("fetch: %w", err)
		}
		_ = os.WriteFile(filepath.Join(deps, ".complete"), []byte(now()), 0o644)
	}
	info.Network["fetch"] = "enabled (cargo vendor --locked, zig fetch with pinned hashes)"
	info.DepsDigest, _, _ = fsutil.TreeDigest(deps, ".complete")
	c.Run.Manifest.Inputs["build.deps_digest"] = info.DepsDigest
	_ = c.Run.Save()

	// 3. Build with no network into a fresh target volume.
	out := c.Run.Path("stages", "build", "out")
	_ = os.RemoveAll(out)
	_ = os.MkdirAll(out, 0o777)
	_ = os.Chmod(out, 0o777)
	src := c.Run.Path("stages", "build", "source")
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
	vol := "og-target-" + strings.ToLower(c.Run.Manifest.ID)
	if err := sandbox.EnsureVolume(c.Context, vol, Images["debian"], "1000:1000"); err != nil {
		return err
	}
	defer sandbox.RemoveVolume(c.Context, vol)
	env := map[string]string{"SOURCE_DATE_EPOCH": strconv.FormatInt(rec.CommitTime, 10), "OG_JOBS": strconv.Itoa(c.Jobs)}
	for k, v := range r.Build.Env {
		env[k] = v
	}
	if r.Build.RunTests {
		env["OG_RUN_TESTS"] = "1"
	}
	info.Env = env
	mem, cpus := r.Build.Memory, r.Build.CPUs
	if mem == "" {
		mem = "6g"
	}
	if cpus == "" {
		cpus = strconv.Itoa(c.Jobs)
	}
	timeout := time.Duration(r.Build.TimeoutMins) * time.Minute
	if timeout == 0 {
		timeout = 90 * time.Minute
	}
	c.logf("build: compiling (network none)")
	err = c.container("build", sandbox.Spec{Name: "og-build", Image: tag, Env: env,
		Command: []string{"/og/recipe/" + r.Build.Script},
		Mounts: []sandbox.Mount{{Source: src, Target: "/og/src"}, {Source: deps, Target: "/og/cache", ReadOnly: true},
			{Source: vol, Target: "/og/target", Volume: true}, {Source: out, Target: "/og/out"},
			{Source: r.Dir, Target: "/og/recipe", ReadOnly: true}},
		TmpfsSize: "4g", TmpfsExec: true, Memory: mem, CPUs: cpus, PIDs: 4096, Timeout: timeout},
		c.Run.Path("stages", "build", "logs", "build.log"))
	info.Network["build"] = "none"
	info.Duration = time.Since(start).Round(time.Second).String()
	var checks []model.Check
	bc := model.Check{ID: "build.reproduce", Area: "provenance", Subject: "hardened", Required: true,
		Title: "Isolated build failed", RawOutputs: []string{"stages/build/logs/build.log"},
		Conditions: map[string]string{"network": "none", "builder": info.BuilderImage}}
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
