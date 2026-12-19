package pipeline

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
)

// Bundle assembles the distribution bundle: the built file together with its
// licences, notices, patches, corresponding source, build recipe, SBOMs,
// reports and checksums. It is written locally only. Publication is a
// separate, human decision; when the gate is "hold" the bundle says so in
// DISTRIBUTION_STATUS.txt and must not be published.
func Bundle(c *Ctx) error {
	if !c.Run.StageOK("report") {
		return fmt.Errorf("report has not completed in this run")
	}
	var doc ReportDoc
	if err := fsutil.ReadJSON(c.Run.Path("stages", "report", "report.json"), &doc); err != nil {
		return err
	}
	r := c.Recipe
	name := fmt.Sprintf("%s-%s-%s-%s-%s", r.Distribution.Name, r.Upstream.Version, c.Profile, r.Target.OS(), r.Target.Arch())
	dir := c.Run.Path("bundle", name)
	_ = os.RemoveAll(c.Run.Path("bundle"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	cp := func(src, rel string, mode os.FileMode) error {
		if err := fsutil.CopyFile(src, filepath.Join(dir, rel), mode); err != nil {
			return fmt.Errorf("bundle %s: %w", rel, err)
		}
		return nil
	}
	// 1. the built file
	if err := cp(c.hardenedBinary(), filepath.Base(r.Target.Artifact), 0o755); err != nil {
		return err
	}
	// files that ship next to it (for example the ConPTY host on Windows)
	for _, extra := range r.Target.Ship {
		src := c.Run.Path("stages", "build", "out", filepath.FromSlash(extra))
		if err := fsutil.CopyTree(src, filepath.Join(dir, filepath.FromSlash(extra))); err != nil {
			if err := cp(src, filepath.FromSlash(extra), 0o755); err != nil {
				return err
			}
		}
	}
	// 2. upstream licence files, unmodified
	for _, lf := range r.License.Files {
		if err := cp(filepath.Join(c.sourceDir(), lf), filepath.Join("licenses", "upstream", lf), 0o644); err != nil {
			return err
		}
	}
	if err := cp(filepath.Join(c.sourceDir(), r.License.Files[0]), "LICENSE", 0o644); err != nil {
		return err
	}
	// 3. third-party notices from the vendored dependencies
	if err := c.writeNotices(filepath.Join(dir, "THIRD_PARTY_NOTICES.md")); err != nil {
		return err
	}
	// 4. patches and corresponding source
	if err := cp(c.Run.Path("stages", "harden", "PATCHES.diff"), "PATCHES.diff", 0o644); err != nil {
		return err
	}
	prof, _ := c.ProfileDef()
	for _, p := range prof.Patches {
		if err := cp(filepath.Join(r.Dir, p), filepath.Join("patches", filepath.Base(p)), 0o644); err != nil {
			return err
		}
	}
	srcTar := filepath.Join(dir, "source", name+"-src.tar.gz")
	if err := tarGz(c.Run.Path("stages", "harden", "source"), srcTar, name+"-src", c.sourceEpoch()); err != nil {
		return err
	}
	// 5. build recipe and environment
	for _, f := range []string{r.Target.Builder, r.Build.FetchBuilder, r.Build.Fetch, r.Target.Toolchain, r.Target.Script, "zig-packages.txt", "recipe.yaml"} {
		if f == "" || !fsutil.Exists(filepath.Join(r.Dir, f)) {
			continue
		}
		if err := cp(filepath.Join(r.Dir, f), filepath.Join("build", filepath.Base(f)), 0o644); err != nil {
			return err
		}
	}
	for _, f := range []string{"buildinfo.json", "licenses.json"} {
		_ = cp(c.Run.Path("stages", "build", f), filepath.Join("build", f), 0o644)
	}
	for _, f := range []string{"toolchain.txt", "builder-packages.txt", "unit-tests.txt"} {
		_ = cp(c.Run.Path("stages", "build", "out", f), filepath.Join("build", f), 0o644)
	}
	if err := fsutil.WriteFile(filepath.Join(dir, "BUILD.md"), []byte(c.buildMarkdown(&doc, name))); err != nil {
		return err
	}
	// 6. SBOMs
	_ = cp(c.Run.Path("stages", "verify", "raw", "sbom-hardened.cdx.json"), "sbom/binary.cdx.json", 0o644)
	_ = cp(c.Run.Path("stages", "analyze", "raw", "sbom-source.cdx.json"), "sbom/source.cdx.json", 0o644)
	// 7. reports
	for _, f := range []string{"SECURITY_REPORT.md", "report.json", "NETWORK_REPORT.json"} {
		if err := cp(c.Run.Path("stages", "report", f), f, 0o644); err != nil {
			return err
		}
	}
	upstream := map[string]any{"repo": r.Upstream.Repo, "tag": r.Upstream.Tag, "commit": r.Upstream.Commit,
		"version": r.Upstream.Version, "license": r.License.SPDX, "source_digest": doc.Upstream.SourceDigest,
		"release_assets": doc.Upstream.Assets}
	_ = fsutil.WriteJSON(filepath.Join(dir, "UPSTREAM.json"), upstream)
	if err := fsutil.WriteFile(filepath.Join(dir, "OPENGUARD_CHANGES.md"), []byte(c.changesMarkdown(&doc, prof.Patches))); err != nil {
		return err
	}
	status := fmt.Sprintf("gate: %s\n\n", doc.Gate.Status)
	for _, reason := range doc.Gate.Reasons {
		status += "- " + reason + "\n"
	}
	status += "\nThis bundle was produced locally by OpenGuard. It is not approved for publication until a human review is recorded.\n"
	_ = fsutil.WriteFile(filepath.Join(dir, "DISTRIBUTION_STATUS.txt"), []byte(status))

	// 8. provenance statement (unsigned) and checksums
	if err := c.writeProvenance(dir, &doc, name); err != nil {
		return err
	}
	sums, err := writeSums(dir)
	if err != nil {
		return err
	}
	bsum := fsutil.SHA256Bytes(sums)
	c.Run.Manifest.Outputs["bundle.SHA256SUMS"] = bsum
	_ = c.Run.Save()
	c.logf("bundle: %s", c.Run.Rel(dir))
	return nil
}

func (c *Ctx) sourceEpoch() time.Time {
	var col CollectRecord
	if fsutil.ReadJSON(c.Run.Path("stages", "collect", "record.json"), &col) == nil && col.CommitTime > 0 {
		return time.Unix(col.CommitTime, 0).UTC()
	}
	return time.Unix(0, 0).UTC()
}

// tarGz writes a deterministic tarball (sorted names, fixed times, no owners).
func tarGz(root, dst, prefix string, mtime time.Time) error {
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == "target" || d.Name() == ".zig-cache" || d.Name() == "zig-pkg" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() || d.Type()&fs.ModeSymlink != 0 {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	_ = os.MkdirAll(filepath.Dir(dst), 0o755)
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	gz.ModTime = mtime
	tw := tar.NewWriter(gz)
	for _, p := range files {
		rel, _ := filepath.Rel(root, p)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		hdr := &tar.Header{Name: prefix + "/" + filepath.ToSlash(rel), ModTime: mtime, Format: tar.FormatPAX, Mode: 0o644}
		if info.Mode().Perm()&0o111 != 0 {
			hdr.Mode = 0o755
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			link, _ := os.Readlink(p)
			hdr.Typeflag, hdr.Linkname, hdr.Mode = tar.TypeSymlink, link, 0o777
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			continue
		}
		hdr.Typeflag, hdr.Size = tar.TypeReg, info.Size()
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, in)
		in.Close()
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func writeSums(dir string) ([]byte, error) {
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "SHA256SUMS" {
			return err
		}
		sum, _, err := fsutil.SHA256File(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		lines = append(lines, sum+"  "+filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i][66:] < lines[j][66:] })
	data := []byte(strings.Join(lines, "\n") + "\n")
	return data, os.WriteFile(filepath.Join(dir, "SHA256SUMS"), data, 0o644)
}

// writeNotices concatenates every vendored crate's licence files.
func (c *Ctx) writeNotices(dst string) error {
	var crates []Crate
	_ = fsutil.ReadJSON(c.Run.Path("stages", "build", "licenses.json"), &crates)
	var bi BuildInfo
	_ = fsutil.ReadJSON(c.Run.Path("stages", "build", "buildinfo.json"), &bi)
	vendor := filepath.Join(c.CacheDir, "deps", c.Recipe.ID+"-"+bi.DepsCacheKey, "vendor")
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Third-party notices\n\n%s (%s) is built from %s and links the components below.\n\n", c.Recipe.Distribution.Name, c.Recipe.Upstream.Version, c.Recipe.Upstream.Repo)
	fmt.Fprintf(&b, "Generated by OpenGuard from the vendored dependency tree used for this build. Licence texts are reproduced from each package as distributed; where a package ships no licence file, only its SPDX expression is listed and the standard text of that licence applies.\n\n")
	c.writeVendoredNotices(&b, filepath.Join(c.CacheDir, "deps", c.Recipe.ID+"-"+bi.DepsCacheKey, "zig-pkg"))
	fmt.Fprintf(&b, "## Rust crates (%d)\n\n| Crate | Version | Licence | Repository |\n|---|---|---|---|\n", len(crates))
	for _, cr := range crates {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", cr.Name, cr.Version, cr.License, cr.Repository)
	}
	b.WriteString("\n## Licence texts\n\n")
	for _, cr := range crates {
		if len(cr.LicenseFiles) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s %s\n\n", cr.Name, cr.Version)
		for _, lf := range cr.LicenseFiles {
			data, err := os.ReadFile(filepath.Join(vendor, cr.Name+"-"+cr.Version, lf))
			if err != nil {
				fmt.Fprintf(&b, "_%s: not readable (%v)_\n\n", lf, err)
				continue
			}
			fmt.Fprintf(&b, "`%s`\n\n```text\n%s\n```\n\n", lf, strings.TrimSpace(string(data)))
		}
	}
	return fsutil.WriteFile(dst, b.Bytes())
}

// licenceFileRE matches the licence and notice files copied into the notices.
var licenceFileRE = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|unlicense)([-._].*)?$`)

// licenceFiles lists the licence files at the top of dir, sorted.
func licenceFiles(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && licenceFileRE.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// writeVendoredNotices adds the licence texts of third-party code that is not
// a Rust crate: directories vendored in the upstream source (license.vendored)
// and the Zig packages pinned in zig-packages.txt, read from the fetch cache.
// A package without a licence file is listed as such; nothing is guessed.
func (c *Ctx) writeVendoredNotices(b *bytes.Buffer, zigPkg string) {
	r := c.Recipe
	type comp struct{ name, origin, dir string }
	var comps []comp
	for _, v := range r.License.Vendored {
		comps = append(comps, comp{v, "vendored in the upstream source", filepath.Join(c.sourceDir(), filepath.FromSlash(v))})
	}
	if data, err := os.ReadFile(filepath.Join(r.Dir, "zig-packages.txt")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) != 3 || strings.HasPrefix(f[0], "#") {
				continue
			}
			comps = append(comps, comp{f[0], "Zig package " + f[1], filepath.Join(zigPkg, f[2])})
		}
	}
	if len(comps) == 0 {
		return
	}
	fmt.Fprintf(b, "## Vendored and Zig components (%d)\n\n", len(comps))
	b.WriteString("Fetched or vendored for the build. Zig marks some packages lazy; a lazy package that the build never requests is fetched but not compiled into the binary. The list is therefore a superset of what the binary contains.\n\n")
	b.WriteString("| Component | Origin | Licence files |\n|---|---|---|\n")
	files := map[string][]string{}
	for _, cp := range comps {
		lf := licenceFiles(cp.dir)
		files[cp.name] = lf
		desc := strings.Join(lf, ", ")
		if !fsutil.Exists(cp.dir) {
			desc = "_not available in this run_"
		} else if len(lf) == 0 {
			desc = "_none in the package_"
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", cp.name, cp.origin, desc)
	}
	b.WriteString("\n")
	for _, cp := range comps {
		for _, lf := range files[cp.name] {
			data, err := os.ReadFile(filepath.Join(cp.dir, lf))
			if err != nil {
				fmt.Fprintf(b, "_%s/%s: not readable (%v)_\n\n", cp.name, lf, err)
				continue
			}
			fmt.Fprintf(b, "### %s: `%s`\n\n```text\n%s\n```\n\n", cp.name, lf, strings.TrimSpace(string(data)))
		}
	}
}

func (c *Ctx) changesMarkdown(d *ReportDoc, patches []string) string {
	r := c.Recipe
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# %s %s — %s\n\n", r.Distribution.Name, r.Upstream.Version, d.Profile.Title)
	w("%s\n\n", strings.TrimSpace(r.Distribution.Notice))
	w("- Upstream: %s, tag `%s`, commit `%s`\n- Upstream licence: %s\n- Platform: %s\n\n", r.Upstream.Repo, r.Upstream.Tag, r.Upstream.Commit, r.License.SPDX, r.Target.Platform)
	w("## Changes made to the upstream source\n\nAll changes are in `PATCHES.diff` (also split per item in `patches/`). The modified files carry the change in place; `source/` holds the complete modified source.\n\n")
	for _, p := range d.Policies {
		w("### %s — %s\n\n- Status: %s (static: %s, dynamic: %s)\n- Why: %s\n", p.ID, p.Title, p.Status, p.StaticCheck, p.DynamicCheck, p.Reason)
		if p.FeatureImpact != "" {
			w("- What you lose: %s\n", p.FeatureImpact)
		}
		if p.Alternative != "" {
			w("- Instead: %s\n", p.Alternative)
		}
		w("\n")
	}
	if len(d.Profile.Changes) > 0 {
		w("## Feature changes\n\n")
		for _, x := range d.Profile.Changes {
			w("- %s\n", x)
		}
		w("\n")
	}
	if len(d.Profile.Constraints) > 0 {
		w("## Constraints and residual risk\n\n")
		for _, x := range d.Profile.Constraints {
			w("- %s\n", x)
		}
		w("\n")
	}
	w("## Updates\n\nThis build never updates itself. Watch the OpenGuard catalog entry for a re-reviewed build when upstream publishes a fix; until then, apply security updates by replacing the file with a newer reviewed build.\n\n")
	w("## Reporting problems\n\nProblems with this build (not with upstream Herdr): see SECURITY.md in the OpenGuard repository. Do not report issues in this build to the upstream project.\n\n")
	w("> %s\n", d.Disclaimer)
	return b.String()
}

func (c *Ctx) buildMarkdown(d *ReportDoc, name string) string {
	var bi BuildInfo
	_ = fsutil.ReadJSON(c.Run.Path("stages", "build", "buildinfo.json"), &bi)
	r := c.Recipe
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# How %s was built\n\n", name)
	w("| | |\n|---|---|\n| Upstream commit | `%s` (%s) |\n| Patched source digest | `%s` |\n", r.Upstream.Commit, r.Upstream.Tag, d.Run.Inputs["harden.patched_source_digest"])
	w("| Builder image | `%s` |\n| Builder base | `%s` |\n| Builder Dockerfile sha256 | `%s` |\n", bi.BuilderImage, bi.BuilderBase, bi.BuilderDockerfile)
	w("| Dependencies | cache key `%s`, tree digest `%s` |\n| SOURCE_DATE_EPOCH | %d |\n| Network | fetch: %s; build: %s |\n", bi.DepsCacheKey, bi.DepsDigest, bi.SourceDateEpoch, bi.Network["fetch"], bi.Network["build"])
	w("| Output | `%s` sha256 `%s` |\n| Duration | %s |\n", bi.Output.Name, bi.Output.SHA256, bi.Duration)
	if bi.UnitTests != "" {
		w("| Upstream unit tests (touched modules) | %s |\n", bi.UnitTests)
	}
	w("\nToolchain:\n\n```text\n%s\n```\n\n", bi.Toolchain)
	w("## Steps\n\n1. Check out `%s` at the commit above (hooks disabled) and verify the tag still resolves to it.\n", r.Upstream.Repo)
	w("2. Apply `patches/*` in order with `git apply` (they must apply without fuzz).\n")
	w("3. Run `build/%s` **with network** in a container from `build/%s` to vendor Rust crates (`cargo vendor --locked`) and fetch the Zig packages in `build/zig-packages.txt` (each hash compared with the upstream `build.zig.zon`). Nothing from the project is executed in this step.\n", filepath.Base(r.Build.Fetch), filepath.Base(r.Build.FetchBuilder))
	if r.Target.Executor == "host" {
		w("4. On a fresh, disposable %s VM: install the pinned toolchain with `build/%s`, then block outbound traffic (OpenGuard's `sandbox/windows/isolate.ps1`; the engine verifies the firewall state and that a direct connection fails).\n", r.Target.OS(), filepath.Base(r.Target.Toolchain))
		w("5. Run `build/%s` on that VM with the network blocked.\n\n", filepath.Base(r.Target.Script))
	} else {
		w("4. Build the builder image from `build/%s` for `%s` (base image pinned by digest, Zig pinned by SHA-256).\n", filepath.Base(r.Target.Builder), r.Target.DockerPlatform())
		w("5. Run `build/%s` **with `--network none`**, as uid 1000 with all capabilities dropped, a read-only root filesystem and a fresh target volume.\n\n", filepath.Base(r.Target.Script))
	}
	w("With OpenGuard: `openguard run %s --target %s --profile %s`.\n\nBit-for-bit reproducibility is not claimed unless stated in the report.\n", d.Recipe.Path, r.Target.Platform, d.Profile.ID)
	return b.String()
}

// writeProvenance writes an unsigned in-toto statement (SLSA provenance v1
// predicate) describing how the artifact was produced.
func (c *Ctx) writeProvenance(dir string, d *ReportDoc, name string) error {
	var bi BuildInfo
	_ = fsutil.ReadJSON(c.Run.Path("stages", "build", "buildinfo.json"), &bi)
	r := c.Recipe
	deps := []map[string]any{
		{"uri": "git+" + r.Upstream.Repo + "@refs/tags/" + r.Upstream.Tag, "digest": map[string]string{"gitCommit": r.Upstream.Commit}},
		{"uri": "openguard-recipe:" + d.Recipe.Path, "digest": map[string]string{"sha256": d.Recipe.SHA256}},
		{"uri": "builder:" + r.Target.Executor + ":" + r.Target.Builder + r.Target.Script, "digest": map[string]string{"sha256": firstNonEmpty(bi.BuilderDockerfile, c.Run.Manifest.Inputs["build.script"])}},
		{"uri": "vendored-dependencies", "digest": map[string]string{"sha256": bi.DepsDigest}},
	}
	for k, v := range d.Run.Inputs {
		if strings.HasPrefix(k, "patch.") {
			deps = append(deps, map[string]any{"uri": "patch:" + strings.TrimPrefix(k, "patch."), "digest": map[string]string{"sha256": v}})
		}
	}
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": bi.Output.Name, "digest": map[string]string{"sha256": bi.Output.SHA256}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":            "https://github.com/geniuskey/openguard/buildtypes/recipe/v1",
				"externalParameters":   map[string]any{"recipe": d.Recipe.Path, "profile": c.Profile, "target": r.Target.Triple},
				"internalParameters":   map[string]any{"builderImage": bi.BuilderImage, "env": bi.Env, "network": bi.Network},
				"resolvedDependencies": deps,
			},
			"runDetails": map[string]any{
				"builder":  map[string]any{"id": "openguard-local/" + EngineVersion},
				"metadata": map[string]any{"invocationId": c.Run.Manifest.ID, "startedOn": bi.Started},
			},
		},
		"_openguard_note": "UNSIGNED. This statement is produced on a local machine and carries no signature; it documents, it does not attest.",
	}
	return fsutil.WriteJSON(filepath.Join(dir, "provenance.intoto.json"), stmt)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
