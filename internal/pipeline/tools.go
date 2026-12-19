package pipeline

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/sandbox"
)

// Scanner images. Pinned by digest; bump deliberately and record why.
// Each one runs with --network none except during an explicit DB refresh.
var Images = map[string]string{
	"syft":     "anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03",
	"osv":      "ghcr.io/google/osv-scanner@sha256:ac5adadd5ad1bedcb2b09b68f7955084237754dbcc2cb77220fdb05d3d71cb7e",
	"semgrep":  "semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40",
	"clamav":   "clamav/clamav-debian@sha256:e079692100c1c8b4d615dcecf9f198f192193cd384c66575680859823868676a",
	"debian":   "debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e",
	"observer": "openguard/observer:local", // built from sandbox/observer
}

func (c *Ctx) toolVersion(name string, cmd ...string) string {
	out, err := sandbox.Output(c.Context, sandbox.Spec{Name: "og-version-" + name + fmt.Sprint(time.Now().UnixNano()%100000),
		Image: Images[name], Command: cmd, Timeout: 2 * time.Minute,
		Env: map[string]string{"HOME": "/tmp", "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off", "SYFT_CHECK_FOR_APP_UPDATE": "false"}})
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(out)
}

// --- Semgrep -------------------------------------------------------------

type semgrepOut struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Message  string            `json:"message"`
			Lines    string            `json:"lines"`
			Metadata map[string]string `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Message string `json:"message"`
		Path    string `json:"path"`
	} `json:"errors"`
	Paths struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

// runSemgrep scans dir with the local rule set and returns a check.
func (c *Ctx) runSemgrep(stage, subject, dir string) model.Check {
	ck := model.Check{ID: "static.semgrep", Area: "static", Subject: subject, Required: true,
		Title: "Code patterns: network tools, shells, privilege, clipboard, env secrets, dynamic loading"}
	rules := filepath.Join(c.RepoRoot, "rules", "semgrep")
	raw := c.Run.Path("stages", stage, "raw", "semgrep-"+subject+".json")
	_ = os.MkdirAll(filepath.Dir(raw), 0o755)
	f, err := os.Create(raw)
	if err != nil {
		ck.Result, ck.Error = model.Failed, err.Error()
		return ck
	}
	args := []string{"semgrep", "scan", "--metrics=off", "--disable-version-check", "--config", "/rules",
		"--json", "--quiet", "--exclude", "target", "--exclude", "zig-pkg"}
	for _, ex := range c.Recipe.Analysis.SourceExclude {
		args = append(args, "--exclude", ex)
	}
	args = append(args, "/src")
	err = c.container(stage, sandbox.Spec{Name: "og-semgrep-" + subject, Image: Images["semgrep"], Command: args,
		Env:    map[string]string{"HOME": "/tmp", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
		Mounts: []sandbox.Mount{{Source: dir, Target: "/src", ReadOnly: true}, {Source: rules, Target: "/rules", ReadOnly: true}},
		Memory: "4g", CPUs: "4", Timeout: 30 * time.Minute, Stdout: f}, c.Run.Path("stages", stage, "logs", "semgrep.log"))
	f.Close()
	ck.Tool = &model.Tool{Name: "semgrep", Version: c.toolVersion("semgrep", "semgrep", "--version", "--disable-version-check"), Image: Images["semgrep"]}
	ck.RawOutputs = []string{c.Run.Rel(raw)}
	ck.Conditions = map[string]string{"rules": "rules/semgrep (local only)", "metrics": "off", "network": "none"}
	var out semgrepOut
	if jerr := fsutil.ReadJSON(raw, &out); jerr != nil {
		ck.Result = model.Failed
		ck.Error = fmt.Sprintf("semgrep output unreadable: %v (container: %v)", jerr, err)
		return ck
	}
	byRule := map[string][]model.Evidence{}
	ruleMsg := map[string]string{}
	ruleSev := map[string]model.Severity{}
	ruleArea := map[string]string{}
	for _, r := range out.Results {
		id := strings.TrimPrefix(r.CheckID, "rules.")
		rel := strings.TrimPrefix(r.Path, "/src/")
		byRule[id] = append(byRule[id], model.Evidence{Kind: "file", Path: rel, Line: r.Start.Line,
			Note: strings.TrimSpace(firstLine(r.Extra.Lines))})
		ruleMsg[id] = r.Extra.Message
		ruleSev[id] = model.Severity(r.Extra.Metadata["og_severity"])
		ruleArea[id] = r.Extra.Metadata["area"]
	}
	ids := make([]string, 0, len(byRule))
	for id := range byRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ev := byRule[id]
		prod, test := splitTestEvidence(ev)
		title := fmt.Sprintf("%s: %d site(s) in product code, %d in test code", id, len(prod), len(test))
		sev := ruleSev[id]
		if sev == "" {
			sev = model.SevUnknown
		}
		if len(prod) == 0 {
			sev = model.SevInfo
		}
		ck.Findings = append(ck.Findings, model.Finding{ID: id, Title: title, Severity: sev, Category: ruleArea[id],
			Basis: "static", Evidence: capEvidence(append(prod, test...), 40),
			Recommendation: genericMessage(ruleMsg[id])})
	}
	ck.Result = model.NotDetected
	if len(ck.Findings) > 0 {
		ck.Result = model.Detected
	}
	ck.Severity = maxSeverity(ck.Findings)
	ck.Summary = fmt.Sprintf("%d matches across %d rules; %d file(s) scanned", len(out.Results), len(ids), len(out.Paths.Scanned))
	if len(out.Errors) > 0 {
		ck.Limits = append(ck.Limits, fmt.Sprintf("%d file(s) could not be fully parsed (first: %s)", len(out.Errors), firstLine(out.Errors[0].Message)))
	}
	if err != nil && len(out.Results) == 0 {
		ck.Result, ck.Error = model.Failed, err.Error()
	}
	return ck
}

// --- Syft (SBOM) -----------------------------------------------------------

func (c *Ctx) runSyft(stage, subject, target string, isFile bool) model.Check {
	ck := model.Check{ID: "supply_chain.sbom", Area: "supply_chain", Subject: subject, Required: true,
		Title: "Software bill of materials (CycloneDX)"}
	raw := c.Run.Path("stages", stage, "raw", "sbom-"+subject+".cdx.json")
	_ = os.MkdirAll(filepath.Dir(raw), 0o755)
	f, err := os.Create(raw)
	if err != nil {
		ck.Result, ck.Error = model.Failed, err.Error()
		return ck
	}
	mountTarget, scan := "/src", "dir:/src"
	if isFile {
		mountTarget, scan = "/subject/"+filepath.Base(target), "file:/subject/"+filepath.Base(target)
	}
	err = c.container(stage, sandbox.Spec{Name: "og-syft-" + subject, Image: Images["syft"],
		Command: []string{scan, "-o", "cyclonedx-json", "-q"},
		Env:     map[string]string{"HOME": "/tmp", "SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_CACHE_DIR": "/tmp/syft-cache"},
		Mounts:  []sandbox.Mount{{Source: target, Target: mountTarget, ReadOnly: true}},
		Memory:  "4g", CPUs: "4", Timeout: 20 * time.Minute, Stdout: f}, c.Run.Path("stages", stage, "logs", "syft.log"))
	f.Close()
	ck.Tool = &model.Tool{Name: "syft", Version: firstLineMatching(c.toolVersion("syft", "version"), "Version:"), Image: Images["syft"]}
	ck.RawOutputs = []string{c.Run.Rel(raw)}
	ck.Conditions = map[string]string{"network": "none", "update_check": "disabled"}
	var bom struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
			Purl    string `json:"purl"`
		} `json:"components"`
	}
	if jerr := fsutil.ReadJSON(raw, &bom); jerr != nil || err != nil {
		ck.Result = model.Failed
		ck.Error = fmt.Sprintf("syft: %v %v", err, jerr)
		return ck
	}
	ecos := map[string]int{}
	for _, comp := range bom.Components {
		eco := "other"
		if strings.HasPrefix(comp.Purl, "pkg:") {
			eco = strings.SplitN(strings.TrimPrefix(comp.Purl, "pkg:"), "/", 2)[0]
		}
		ecos[eco]++
	}
	ck.Result = model.NotApplicable // inventory, not a detection
	ck.Summary = fmt.Sprintf("%d components %v", len(bom.Components), ecos)
	if isFile && len(bom.Components) <= 1 {
		ck.Limits = append(ck.Limits, "The binary embeds no dependency metadata (no cargo-auditable section), so the binary SBOM cannot list compiled-in crates; use the source SBOM and the build's vendored dependency list.")
	}
	return ck
}

// --- OSV-Scanner (known vulnerabilities, offline DB) ------------------------

// refreshOSV downloads the crates.io OSV database into the shared cache.
// The network-enabled container only sees a one-line probe lockfile, never
// project data.
func (c *Ctx) refreshOSV(stage string) (string, error) {
	dbDir := filepath.Join(c.CacheDir, "osv")
	zipPath := filepath.Join(dbDir, "osv-scalibr", "crates.io", "all.zip")
	if st, err := os.Stat(zipPath); err == nil && !c.RefreshDBs && time.Since(st.ModTime()) < 24*time.Hour {
		return dbDir, nil
	}
	probe := filepath.Join(c.CacheDir, "osv-probe")
	_ = os.MkdirAll(probe, 0o755)
	// A single well-known public crate: enough for the scanner to fetch the
	// crates.io database, and it reveals nothing about the analysed project.
	_ = os.WriteFile(filepath.Join(probe, "Cargo.lock"), []byte("version = 3\n\n[[package]]\nname = \"libc\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"), 0o644)
	_ = os.MkdirAll(dbDir, 0o755)
	c.logf("analyze: refreshing OSV crates.io database (network enabled for this container only)")
	err := c.container(stage, sandbox.Spec{Name: "og-osv-dbrefresh", Image: Images["osv"], Network: true, User: hostUser(),
		Command: []string{"scan", "source", "--offline-vulnerabilities", "--download-offline-databases",
			"-L", "/probe/Cargo.lock", "--format", "json"},
		Env:     map[string]string{"HOME": "/tmp", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db"},
		Mounts:  []sandbox.Mount{{Source: probe, Target: "/probe", ReadOnly: true}, {Source: dbDir, Target: "/db"}},
		Timeout: 15 * time.Minute}, c.Run.Path("stages", stage, "logs", "osv-dbrefresh.log"))
	if !fsutil.Exists(zipPath) {
		return "", fmt.Errorf("OSV database not available after refresh: %v", err)
	}
	return dbDir, nil
}

func (c *Ctx) runOSV(stage, subject, srcDir string, lockfiles []string) model.Check {
	ck := model.Check{ID: "supply_chain.known_vulnerabilities", Area: "supply_chain", Subject: subject, Required: true,
		Title: "Known vulnerabilities in locked dependencies (OSV, offline database)"}
	ck.Tool = &model.Tool{Name: "osv-scanner", Image: Images["osv"]}
	dbDir, err := c.refreshOSV(stage)
	if err != nil {
		ck.Result, ck.Error = model.NotVerified, err.Error()
		return ck
	}
	zipPath := filepath.Join(dbDir, "osv-scalibr", "crates.io", "all.zip")
	ck.Tool.DBVersion, ck.Tool.DBUpdated = osvDBInfo(zipPath)
	ck.Tool.Version = strings.TrimSpace(strings.TrimPrefix(firstLineMatching(c.toolVersion("osv", "--version"), "osv-scanner version"), ":"))
	raw := c.Run.Path("stages", stage, "raw", "osv-"+subject+".json")
	f, _ := os.Create(raw)
	args := []string{"scan", "source", "--offline", "--offline-vulnerabilities", "--format", "json", "--all-packages"}
	for _, l := range lockfiles {
		args = append(args, "-L", "/src/"+l)
	}
	err = c.container(stage, sandbox.Spec{Name: "og-osv-" + subject, Image: Images["osv"], Command: args, User: hostUser(),
		Env:     map[string]string{"HOME": "/tmp", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db"},
		Mounts:  []sandbox.Mount{{Source: srcDir, Target: "/src", ReadOnly: true}, {Source: dbDir, Target: "/db", ReadOnly: true}},
		Timeout: 15 * time.Minute, Stdout: f}, c.Run.Path("stages", stage, "logs", "osv.log"))
	f.Close()
	ck.RawOutputs = []string{c.Run.Rel(raw)}
	ck.Conditions = map[string]string{"network": "none", "mode": "--offline --offline-vulnerabilities", "lockfiles": strings.Join(lockfiles, ",")}
	var out struct {
		Results []struct {
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID       string   `json:"id"`
					Summary  string   `json:"summary"`
					Aliases  []string `json:"aliases"`
					Severity []struct {
						Type  string `json:"type"`
						Score string `json:"score"`
					} `json:"severity"`
					DatabaseSpecific map[string]any `json:"database_specific"`
					Affected         []struct {
						EcosystemSpecific map[string]any `json:"ecosystem_specific"`
						DatabaseSpecific  map[string]any `json:"database_specific"`
					} `json:"affected"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	// osv-scanner exits 1 when vulnerabilities are found; judge by output.
	if jerr := fsutil.ReadJSON(raw, &out); jerr != nil {
		ck.Result, ck.Error = model.Failed, fmt.Sprintf("osv output unreadable: %v (container: %v)", jerr, err)
		return ck
	}
	pkgs := 0
	for _, res := range out.Results {
		for _, p := range res.Packages {
			pkgs++
			for _, v := range p.Vulnerabilities {
				sev := osvSeverity(v.DatabaseSpecific, v.Affected)
				title := fmt.Sprintf("%s %s@%s: %s", v.ID, p.Package.Name, p.Package.Version, v.Summary)
				ck.Findings = append(ck.Findings, model.Finding{ID: v.ID, Title: title, Severity: sev, Category: "vulnerability",
					Basis: "static", Evidence: []model.Evidence{{Kind: "raw", Path: c.Run.Rel(raw), Ref: v.ID, Note: strings.Join(v.Aliases, ", ")}},
					Recommendation: "Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is."})
			}
		}
	}
	ck.Severity = maxSeverity(ck.Findings)
	if len(ck.Findings) > 0 {
		ck.Result = model.Detected
	} else {
		ck.Result = model.NotDetected
	}
	ck.Summary = fmt.Sprintf("%d locked packages checked, %d advisories matched", pkgs, len(ck.Findings))
	ck.Limits = append(ck.Limits, "Covers packages pinned in the listed lockfiles only. Vendored C/Zig code (e.g. libghostty-vt and its Zig packages) is not matched against any advisory database.")
	return ck
}

func osvSeverity(db map[string]any, affected []struct {
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	DatabaseSpecific  map[string]any `json:"database_specific"`
}) model.Severity {
	if s, ok := db["severity"].(string); ok {
		switch strings.ToLower(s) {
		case "critical":
			return model.SevCritical
		case "high":
			return model.SevHigh
		case "moderate", "medium":
			return model.SevMedium
		case "low":
			return model.SevLow
		}
	}
	// RustSec "informational" advisories (unmaintained, unsound ...)
	for _, a := range affected {
		if inf, ok := a.EcosystemSpecific["affects"]; ok && inf != nil {
			_ = inf
		}
		if v, ok := a.DatabaseSpecific["informational"].(string); ok && v != "" {
			return model.SevInfo
		}
	}
	return model.SevUnknown
}

func osvDBInfo(zipPath string) (string, string) {
	st, err := os.Stat(zipPath)
	if err != nil {
		return "", ""
	}
	sum, _, _ := fsutil.SHA256File(zipPath)
	// Zip entry timestamps in the OSV export are not meaningful; use the
	// newest "modified" field of the advisories themselves.
	latest := time.Time{}
	if zr, err := zip.OpenReader(zipPath); err == nil {
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			var e struct {
				Modified time.Time `json:"modified"`
			}
			if json.NewDecoder(io.LimitReader(rc, 4<<20)).Decode(&e) == nil && e.Modified.After(latest) {
				latest = e.Modified
			}
			rc.Close()
		}
		zr.Close()
	}
	updated := "downloaded " + st.ModTime().UTC().Format(time.RFC3339)
	if !latest.IsZero() {
		updated = latest.UTC().Format(time.RFC3339) + " (newest advisory); " + updated
	}
	return "crates.io all.zip sha256:" + sum[:16], updated
}

// noEntrypoint clears an image's entrypoint script so the command runs directly.
var noEntrypoint = ""

// --- ClamAV ---------------------------------------------------------------

func (c *Ctx) refreshClamAV(stage string) (string, error) {
	dbDir := filepath.Join(c.CacheDir, "clamav")
	_ = os.MkdirAll(dbDir, 0o755)
	marker := filepath.Join(dbDir, "daily.cld")
	if !fsutil.Exists(marker) {
		marker = filepath.Join(dbDir, "daily.cvd")
	}
	if st, err := os.Stat(marker); err == nil && !c.RefreshDBs && time.Since(st.ModTime()) < 24*time.Hour {
		return dbDir, nil
	}
	c.logf("analyze: refreshing ClamAV signatures (network enabled for this container only)")
	conf := filepath.Join(c.CacheDir, "freshclam.conf")
	_ = os.WriteFile(conf, []byte("DatabaseDirectory /db\nDatabaseMirror database.clamav.net\nForeground yes\nLogTime yes\n"), 0o644)
	err := c.container(stage, sandbox.Spec{Name: "og-freshclam", Image: Images["clamav"], Network: true, Entrypoint: &noEntrypoint,
		Command: []string{"freshclam", "--config-file=/conf/freshclam.conf", "--datadir=/db", "--stdout"},
		Mounts:  []sandbox.Mount{{Source: dbDir, Target: "/db"}, {Source: conf, Target: "/conf/freshclam.conf", ReadOnly: true}},
		Memory:  "2g", Timeout: 20 * time.Minute}, c.Run.Path("stages", stage, "logs", "freshclam.log"))
	if !fsutil.Exists(filepath.Join(dbDir, "main.cvd")) && !fsutil.Exists(filepath.Join(dbDir, "main.cld")) {
		return "", fmt.Errorf("ClamAV database not available: %v", err)
	}
	return dbDir, nil
}

func (c *Ctx) runClamAV(stage, subject, target string) model.Check {
	ck := model.Check{ID: "binary.malware_signatures", Area: "binary", Subject: subject, Required: true,
		Title: "Known-malware signatures (ClamAV)"}
	ck.Tool = &model.Tool{Name: "clamav", Image: Images["clamav"]}
	dbDir, err := c.refreshClamAV(stage)
	if err != nil {
		ck.Result, ck.Error = model.NotVerified, err.Error()
		return ck
	}
	raw := c.Run.Path("stages", stage, "raw", "clamav-"+subject+".txt")
	f, _ := os.Create(raw)
	st, _ := os.Stat(target)
	mountT := "/scan"
	if st != nil && !st.IsDir() {
		mountT = "/scan/" + filepath.Base(target)
	}
	err = c.container(stage, sandbox.Spec{Name: "og-clamscan-" + subject, Image: Images["clamav"], Entrypoint: &noEntrypoint,
		Command: []string{"clamscan", "--database=/db", "--recursive", "--infected", "--max-filesize=200M", "--max-scansize=800M", "--stdout", mountT},
		Mounts:  []sandbox.Mount{{Source: dbDir, Target: "/db", ReadOnly: true}, {Source: target, Target: mountT, ReadOnly: true}},
		Memory:  "3g", Timeout: 30 * time.Minute, Stdout: f}, c.Run.Path("stages", stage, "logs", "clamscan.log"))
	f.Close()
	ck.RawOutputs = []string{c.Run.Rel(raw)}
	ck.Conditions = map[string]string{"network": "none", "options": "--recursive --max-filesize=200M"}
	text, _ := os.ReadFile(raw)
	ck.Tool.Version, ck.Tool.DBVersion, ck.Tool.DBUpdated = clamInfo(c, dbDir)
	infected := regexp.MustCompile(`(?m)^(.+): (.+) FOUND$`).FindAllStringSubmatch(string(text), -1)
	scanned := regexp.MustCompile(`Scanned files: (\d+)`).FindStringSubmatch(string(text))
	for _, m := range infected {
		ck.Findings = append(ck.Findings, model.Finding{ID: "clamav." + m[2], Title: m[2] + " in " + strings.TrimPrefix(m[1], "/scan/"),
			Severity: model.SevHigh, Basis: "static", Evidence: []model.Evidence{{Kind: "raw", Path: c.Run.Rel(raw), Ref: m[2]}},
			Recommendation: "Hold distribution; confirm whether this is a true or false positive before any further step."})
	}
	switch {
	case len(infected) > 0:
		ck.Result, ck.Severity = model.Detected, model.SevHigh
	case err != nil && len(scanned) == 0:
		ck.Result, ck.Error = model.Failed, err.Error()
	default:
		ck.Result = model.NotDetected
		if len(scanned) > 1 {
			ck.Summary = "no signature matched; files scanned: " + scanned[1]
		}
	}
	ck.Limits = append(ck.Limits, "Signature matching finds known malware only; it says nothing about unknown or targeted code.")
	return ck
}

func clamInfo(c *Ctx, dbDir string) (version, db, updated string) {
	out, err := sandbox.Output(c.Context, sandbox.Spec{Name: fmt.Sprintf("og-clamver-%d", time.Now().UnixNano()%100000), Image: Images["clamav"], Entrypoint: &noEntrypoint,
		Command: []string{"clamscan", "--version", "--database=/db"},
		Mounts:  []sandbox.Mount{{Source: dbDir, Target: "/db", ReadOnly: true}}, Timeout: 2 * time.Minute})
	if err != nil {
		return "unknown", "", ""
	}
	// "ClamAV 1.5.5/28211/Mon Dec 14 06:24:55 2026"
	parts := strings.SplitN(strings.TrimSpace(out), "/", 3)
	if len(parts) == 3 {
		return parts[0], "daily " + parts[1], parts[2]
	}
	return strings.TrimSpace(out), "", ""
}

// --- helpers ----------------------------------------------------------------

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func firstLineMatching(s, prefix string) string {
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(l, prefix))
		}
	}
	return firstLine(strings.TrimSpace(s))
}

func genericMessage(m string) string {
	return regexp.MustCompile(`\$[A-Z]+`).ReplaceAllString(m, "…")
}

func isTestPath(p string) bool {
	p = filepath.ToSlash(p)
	return strings.Contains(p, "/tests/") || strings.HasPrefix(p, "tests/") || strings.HasSuffix(p, "_tests.rs") ||
		strings.HasSuffix(p, "/tests.rs") || strings.HasSuffix(p, "_test.rs") || strings.Contains(p, "/test_support") ||
		strings.Contains(p, ".test.") || strings.HasPrefix(p, "scripts/test_")
}

func splitTestEvidence(ev []model.Evidence) (prod, test []model.Evidence) {
	for _, e := range ev {
		if isTestPath(e.Path) {
			e.Note = strings.TrimSpace("[test] " + e.Note)
			test = append(test, e)
		} else {
			prod = append(prod, e)
		}
	}
	return
}

func capEvidence(ev []model.Evidence, n int) []model.Evidence {
	if len(ev) <= n {
		return ev
	}
	out := append([]model.Evidence(nil), ev[:n]...)
	return append(out, model.Evidence{Kind: "note", Note: fmt.Sprintf("… %d more in the raw output", len(ev)-n)})
}

func maxSeverity(fs []model.Finding) model.Severity {
	best := model.Severity("")
	for _, f := range fs {
		if model.SeverityRank(f.Severity) > model.SeverityRank(best) || best == "" {
			best = f.Severity
		}
	}
	return best
}

// jsonLines decodes a JSON-lines file.
func jsonLines[T any](path string) []T {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var v T
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

// hostUser is the container user for tools whose output the engine itself
// reads back from a shared cache: on a Linux host, the host's own uid and
// gid (non-root), so the files they write stay readable for the engine
// (the OSV scanner creates its database directories 0700). Elsewhere the
// default container user is kept (Docker Desktop maps ownership itself).
func hostUser() string {
	if runtime.GOOS == "linux" && os.Getuid() > 0 {
		return fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	}
	return ""
}
