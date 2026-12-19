package pipeline

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/recipe"
)

const ReportSchema = "openguard.report/v1"

// Disclaimer is printed at the top of every human-readable report.
const Disclaimer = "This report records what was checked, how, and what was found. It does not certify the software as safe, free of malware or vulnerabilities, leak-proof, or fit for any organisation's use. \"Not detected\" means a check ran and found nothing; it is not a guarantee. Profiles are not official security grades."

type ReportDoc struct {
	Schema       string              `json:"schema"`
	Generated    string              `json:"generated"`
	Engine       string              `json:"engine"`
	Disclaimer   string              `json:"disclaimer"`
	Run          ReportRun           `json:"run"`
	Recipe       ReportRecipe        `json:"recipe"`
	Upstream     ReportUpstream      `json:"upstream"`
	Distribution recipe.Distribution `json:"distribution"`
	Target       ReportTarget        `json:"target"`
	Profile      ReportProfile       `json:"profile"`
	Isolation    map[string]string   `json:"isolation"`
	Stages       []map[string]string `json:"stages"`
	Gate         model.Gate          `json:"gate"`
	Policies     []model.PolicyItem  `json:"policies"`
	Expectations []ExpectationResult `json:"expectations"`
	Comparison   []Comparison        `json:"comparison"`
	Checks       []model.Check       `json:"checks"`
	Artifacts    []model.Artifact    `json:"artifacts"`
	Exceptions   []model.Exception   `json:"exceptions"`
	Limitations  []string            `json:"limitations"`
	ReviewBy     string              `json:"review_by,omitempty"`
}

type ReportRun struct {
	ID      string            `json:"id"`
	Inputs  map[string]string `json:"inputs"`
	Images  map[string]string `json:"images"`
	Outputs map[string]string `json:"outputs"`
}

type ReportRecipe struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type ReportUpstream struct {
	Repo         string           `json:"repo"`
	Tag          string           `json:"tag"`
	TagSignature string           `json:"tag_signature"`
	Commit       string           `json:"commit"`
	Version      string           `json:"version"`
	License      string           `json:"license"`
	SourceDigest string           `json:"source_digest"`
	Assets       []model.Artifact `json:"release_assets"`
}

type ReportTarget struct {
	Platform string `json:"platform"`
	Triple   string `json:"triple"`
}

type ReportProfile struct {
	ID          string               `json:"id"`
	Title       string               `json:"title"`
	Description string               `json:"description"`
	Network     recipe.NetworkPolicy `json:"network_policy"`
	Changes     []string             `json:"feature_changes"`
	Constraints []string             `json:"constraints"`
}

// Report assembles report.json, SECURITY_REPORT.md and NETWORK_REPORT.json.
func Report(c *Ctx) error {
	doc, err := c.buildReport()
	if err != nil {
		return err
	}
	dir := c.Run.Path("stages", "report")
	if err := fsutil.WriteJSON(filepath.Join(dir, "report.json"), doc); err != nil {
		return err
	}
	if err := fsutil.WriteFile(filepath.Join(dir, "SECURITY_REPORT.md"), []byte(renderMarkdown(doc))); err != nil {
		return err
	}
	return fsutil.WriteJSON(filepath.Join(dir, "NETWORK_REPORT.json"), c.networkReport(doc))
}

func (c *Ctx) buildReport() (*ReportDoc, error) {
	r := c.Recipe
	prof, err := c.ProfileDef()
	if err != nil {
		return nil, err
	}
	var col CollectRecord
	_ = fsutil.ReadJSON(c.Run.Path("stages", "collect", "record.json"), &col)
	rsum, _, _ := fsutil.SHA256File(r.Path)
	doc := &ReportDoc{Schema: ReportSchema, Generated: time.Now().UTC().Format(time.RFC3339), Engine: "openguard " + EngineVersion,
		Disclaimer: Disclaimer,
		Run:        ReportRun{ID: c.Run.Manifest.ID, Inputs: c.Run.Manifest.Inputs, Images: c.Run.Manifest.Images, Outputs: c.Run.Manifest.Outputs},
		Recipe:     ReportRecipe{ID: r.ID, Name: r.Name, Path: fsutil.Rel(c.RepoRoot, r.Path), SHA256: rsum},
		Upstream: ReportUpstream{Repo: r.Upstream.Repo, Tag: r.Upstream.Tag, TagSignature: col.TagSigned, Commit: r.Upstream.Commit,
			Version: r.Upstream.Version, License: r.License.SPDX, SourceDigest: col.SourceDigest, Assets: col.ReleaseAssets},
		Distribution: r.Distribution,
		Target:       ReportTarget{Platform: r.Target.Platform(), Triple: r.Target.Triple},
		Profile: ReportProfile{ID: c.Profile, Title: prof.Title, Description: prof.Description, Network: prof.Network,
			Changes: prof.Changes, Constraints: prof.Constraints},
		Isolation: c.Run.Manifest.Host, ReviewBy: r.Review.ReviewBy}
	for _, s := range c.Run.Manifest.Stages {
		doc.Stages = append(doc.Stages, map[string]string{"name": s.Name, "status": s.Status, "error": s.Error})
	}
	for _, st := range []string{"collect", "analyze", "harden", "build", "verify"} {
		doc.Checks = append(doc.Checks, c.readChecks(st)...)
	}
	var vr VerifyRecord
	_ = fsutil.ReadJSON(c.Run.Path("stages", "verify", "record.json"), &vr)
	doc.Expectations, doc.Comparison = vr.Expectations, vr.Comparison
	var hr HardenRecord
	_ = fsutil.ReadJSON(c.Run.Path("stages", "harden", "record.json"), &hr)
	doc.Policies = c.policyItems(prof, hr, vr)
	for _, e := range r.Review.Exceptions {
		doc.Exceptions = append(doc.Exceptions, model.Exception(e))
	}
	var bi BuildInfo
	if fsutil.ReadJSON(c.Run.Path("stages", "build", "buildinfo.json"), &bi) == nil && bi.Output.SHA256 != "" {
		doc.Artifacts = append(doc.Artifacts, bi.Output)
	}
	doc.Artifacts = append(doc.Artifacts, col.ReleaseAssets...)
	doc.Limitations = c.limitations(doc)
	doc.Gate = gate(doc, r)
	return doc, nil
}

// policyItems merges the recipe's decisions with what the run verified.
func (c *Ctx) policyItems(prof recipe.Profile, hr HardenRecord, vr VerifyRecord) []model.PolicyItem {
	exp := map[string]ExpectationResult{}
	for _, e := range vr.Expectations {
		exp[e.ID] = e
	}
	hardenOK := c.Run.StageOK("harden")
	var out []model.PolicyItem
	for _, it := range prof.Policies {
		pi := model.PolicyItem{ID: it.ID, Title: it.Title, Policy: it.Policy, Reason: it.Reason, Patches: it.Patches,
			FeatureImpact: it.FeatureImpact, Alternative: it.Alternative,
			StaticCheck: "not_applicable", DynamicCheck: "not_applicable"}
		for _, e := range it.Evidence {
			pi.Evidence = append(pi.Evidence, model.Evidence{Kind: "file", Path: e.Path, Line: e.Line, Note: e.Note})
		}
		// static: guards for this item
		guards, violated := 0, 0
		for _, g := range hr.Guards {
			if g.Policy == it.ID {
				guards++
				if g.Status != "held" {
					violated++
				}
			}
		}
		if guards > 0 {
			pi.StaticCheck = "verified"
			if violated > 0 {
				pi.StaticCheck = "violated"
			}
		} else if it.Status == "applied" && !hardenOK {
			pi.StaticCheck = "not_verified"
		}
		// dynamic: expectations
		notes := []string{}
		if len(it.Verify) > 0 {
			pi.DynamicCheck = "verified"
			for _, v := range it.Verify {
				e, ok := exp[v]
				switch {
				case !ok || e.Status == "not_verified":
					if pi.DynamicCheck == "verified" {
						pi.DynamicCheck = "not_verified"
					}
					notes = append(notes, v+": not verified")
				case e.Status == "violated":
					pi.DynamicCheck = "violated"
					notes = append(notes, fmt.Sprintf("%s: violated (%d attempt(s))", v, e.Count))
				default:
					notes = append(notes, v+": held")
				}
			}
		} else if it.Status == "applied" {
			pi.DynamicCheck = "not_verified"
			notes = append(notes, "no dynamic scenario covers this item")
		}
		pi.DynamicNote = strings.Join(notes, "; ")
		switch it.Status {
		case "not_applied":
			pi.Status = model.PolicyNotApplied
		case "exception":
			pi.Status = model.PolicyException
		default:
			switch {
			case !hardenOK:
				pi.Status = model.PolicyFailed
			case pi.StaticCheck == "violated" || pi.DynamicCheck == "violated":
				pi.Status = model.PolicyFailed
			case pi.StaticCheck == "not_verified" || pi.DynamicCheck == "not_verified":
				pi.Status = model.PolicyNotVerified
			default:
				pi.Status = model.PolicyApplied
			}
		}
		out = append(out, pi)
	}
	return out
}

func (c *Ctx) limitations(doc *ReportDoc) []string {
	l := []string{
		"Target scope: " + doc.Target.Platform + " only. Other operating systems, architectures and versions are separate builds and have not been analysed.",
		"Dynamic analysis covers the scripted phases in one isolated container run; untested inputs, long-running timers and the interactive TUI client path may behave differently.",
		"Isolation: Docker containers on the Docker Desktop Linux VM (separate kernel from the host). Containers share that VM kernel with each other; this is weaker than a dedicated VM per run.",
		"The build is not claimed to be bit-for-bit reproducible; only digests of inputs and outputs are recorded. Reproducibility has to be shown by comparing two independent runs.",
		"Static matches are possibilities, dynamic observations are what happened under the recorded conditions; neither proves absence of behaviour.",
	}
	for _, ck := range doc.Checks {
		if ck.Result == model.NotVerified || ck.Result == model.Failed {
			msg := fmt.Sprintf("%s [%s] %s: %s", ck.ID, ck.Subject, ck.Result, ck.Title)
			if ck.Error != "" {
				msg += " — " + clip(ck.Error, 200)
			}
			l = append(l, msg)
		}
	}
	return l
}

// gate decides hold vs ready_for_review. It never approves.
func gate(doc *ReportDoc, r *recipe.Recipe) model.Gate {
	g := model.Gate{Status: "ready_for_review"}
	today := time.Now().UTC().Format("2006-01-02")
	excepted := map[string]bool{}
	for _, e := range doc.Exceptions {
		if e.Expires >= today {
			excepted[e.Check] = true
		}
	}
	hold := func(f string, a ...any) { g.Status = "hold"; g.Reasons = append(g.Reasons, fmt.Sprintf(f, a...)) }
	for _, s := range doc.Stages {
		if s["status"] != "ok" && s["name"] != "report" && s["name"] != "bundle" {
			hold("stage %s is %s", s["name"], s["status"])
		}
	}
	for _, ck := range doc.Checks {
		relevant := ck.Subject != "original" || ck.Area == "provenance"
		if !relevant || excepted[ck.ID] {
			continue
		}
		if ck.Required && (ck.Result == model.Failed || ck.Result == model.NotVerified) {
			hold("required check %s (%s) is %s", ck.ID, ck.Subject, ck.Result)
		}
		for _, f := range ck.Findings {
			if f.Patched || excepted[f.ID] {
				continue
			}
			switch {
			case model.SeverityRank(f.Severity) >= model.SeverityRank(model.SevHigh):
				hold("unresolved %s finding %s in %s (%s)", f.Severity, f.ID, ck.ID, ck.Subject)
			case f.Severity == model.SevUnknown:
				// Unknown is not low: a person must rate it (or record an exception).
				hold("finding %s in %s (%s) has no severity rating and needs human triage", f.ID, ck.ID, ck.Subject)
			}
		}
	}
	for _, p := range doc.Policies {
		if p.Status == model.PolicyFailed || p.Status == model.PolicyNotVerified {
			hold("policy %s is %s", p.ID, p.Status)
		}
	}
	if strings.TrimSpace(r.License.Redistribution) == "" {
		hold("licence and trademark review for redistribution has not been recorded in the recipe")
	}
	if r.Review.ReviewBy != "" && r.Review.ReviewBy < today {
		hold("review date %s has passed", r.Review.ReviewBy)
	}
	g.Reasons = append(g.Reasons, "human review of this report, the patches and the residual risks has not been recorded (required before any publication)")
	return g
}

// NetworkReport is NETWORK_REPORT.json.
type NetworkReport struct {
	Schema       string                  `json:"schema"`
	Generated    string                  `json:"generated"`
	Program      string                  `json:"program"`
	Profile      string                  `json:"profile"`
	Policy       recipe.NetworkPolicy    `json:"declared_policy"`
	Subjects     map[string]*Observation `json:"subjects"`
	Expectations []ExpectationResult     `json:"expectations"`
	Limits       []string                `json:"limits"`
}

func (c *Ctx) networkReport(doc *ReportDoc) NetworkReport {
	nr := NetworkReport{Schema: "openguard.network-report/v1", Generated: doc.Generated,
		Program: fmt.Sprintf("%s %s (%s)", c.Recipe.Name, c.Recipe.Upstream.Version, doc.Target.Platform), Profile: c.Profile,
		Policy: doc.Profile.Network, Subjects: map[string]*Observation{}, Expectations: doc.Expectations}
	for subj, stage := range map[string]string{"original": "analyze", "hardened": "verify"} {
		var o Observation
		if fsutil.ReadJSON(c.Run.Path("stages", stage, "dynamic", subj, "observation.json"), &o) == nil {
			nr.Subjects[subj] = &o
		}
	}
	nr.Limits = []string{
		"'egress_attempts' are attempts to start network tools, refused by recording shims in a container without network. They show intent and destination, not successful connections or transferred data.",
		"'ip_socket_syscalls' come from strace of every process in the scenario; with no network interface, any such call fails.",
		"Origin 'self' means the program under test started the tool directly; 'workload' means a shell or agent running inside it did.",
	}
	return nr
}

// --- Markdown ---------------------------------------------------------------

func renderMarkdown(d *ReportDoc) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	title := fmt.Sprintf("%s %s — %s profile — %s", d.Recipe.Name, d.Upstream.Version, d.Profile.Title, d.Target.Platform)
	w("# OpenGuard security report: %s\n\n", title)
	w("> %s\n\n", d.Disclaimer)
	w("| | |\n|---|---|\n")
	w("| Distribution gate | **%s** |\n", strings.ToUpper(d.Gate.Status))
	w("| Build name | %s |\n", d.Distribution.Name)
	w("| Upstream | %s, tag `%s` → commit `%s` (tag signature: %s) |\n", d.Upstream.Repo, d.Upstream.Tag, d.Upstream.Commit, d.Upstream.TagSignature)
	w("| Upstream licence | %s |\n", d.Upstream.License)
	for _, a := range d.Artifacts {
		w("| %s | `%s` sha256 `%s` (%d bytes) |\n", roleLabel(a.Role), a.Name, a.SHA256, a.Size)
	}
	w("| Run | `%s`, engine %s, generated %s |\n", d.Run.ID, d.Engine, d.Generated)
	w("| Recipe | `%s` sha256 `%s` |\n", d.Recipe.Path, short(d.Recipe.SHA256))
	if d.ReviewBy != "" {
		w("| Re-review due | %s |\n", d.ReviewBy)
	}
	w("\n**Why the gate says %s:**\n\n", d.Gate.Status)
	for _, r := range d.Gate.Reasons {
		w("- %s\n", r)
	}

	w("\n## 1. What this build changes\n\n%s\n\n", d.Profile.Description)
	w("| ID | Item | Status | Static check | Dynamic check | Patches |\n|---|---|---|---|---|---|\n")
	for _, p := range d.Policies {
		w("| %s | %s | **%s** | %s | %s | %s |\n", p.ID, p.Title, p.Status, p.StaticCheck, p.DynamicCheck, strings.Join(baseNames(p.Patches), "<br>"))
	}
	w("\n")
	for _, p := range d.Policies {
		w("**%s — %s** (%s)\n\n", p.ID, p.Title, p.Status)
		w("- Reason: %s\n", p.Reason)
		for _, e := range p.Evidence {
			w("- Evidence: `%s:%d` %s\n", e.Path, e.Line, e.Note)
		}
		if p.FeatureImpact != "" {
			w("- Feature impact: %s\n", p.FeatureImpact)
		}
		if p.Alternative != "" {
			w("- Alternative for users: %s\n", p.Alternative)
		}
		if p.DynamicNote != "" {
			w("- Verification: %s\n", p.DynamicNote)
		}
		w("\n")
	}
	if len(d.Profile.Changes) > 0 {
		w("Feature changes:\n\n")
		for _, x := range d.Profile.Changes {
			w("- %s\n", x)
		}
		w("\n")
	}
	if len(d.Profile.Constraints) > 0 {
		w("Constraints of this build:\n\n")
		for _, x := range d.Profile.Constraints {
			w("- %s\n", x)
		}
		w("\n")
	}

	w("## 2. Original vs. this build\n\nSame scenario, same sandbox, same conditions (see §5).\n\n")
	w("| Aspect | Original (upstream release) | This build |\n|---|---|---|\n")
	for _, r := range d.Comparison {
		mark := ""
		if r.Changed {
			mark = " ◆"
		}
		w("| %s%s | %s | %s |\n", r.Aspect, mark, mdCell(r.Original), mdCell(r.Hardened))
	}
	w("\n◆ = differs.\n\n")

	w("## 3. Network\n\nDeclared policy for this profile:\n\n")
	w("- External: %s\n- Internal network: %s\n- Local / IPC: %s\n- User-initiated (kept): %s\n\n",
		listOrNone(d.Profile.Network.External), listOrNone(d.Profile.Network.Internal), listOrNone(d.Profile.Network.Local), listOrNone(d.Profile.Network.UserInitiated))
	w("Expectations checked against the observations:\n\n| Expectation | Subject | Status | Matching attempts | Meaning |\n|---|---|---|---|---|\n")
	for _, e := range d.Expectations {
		w("| %s | %s | **%s** | %d | %s |\n", e.ID, e.Subject, e.Status, e.Count, e.Describe)
	}
	w("\nFull per-attempt data: `NETWORK_REPORT.json`.\n\n")

	w("## 4. Checks\n\nResults: `detected` = the check found what it looks for (read the title), `not_detected` = it ran and found nothing, `failed` / `not_verified` = no conclusion, `not_applicable` = inventory or not relevant.\n\n")
	w("| Check | Subject | Result | Severity | Summary |\n|---|---|---|---|---|\n")
	checks := append([]model.Check(nil), d.Checks...)
	sort.SliceStable(checks, func(i, j int) bool { return areaRank(checks[i].Area) < areaRank(checks[j].Area) })
	for _, ck := range checks {
		sum := ck.Summary
		if ck.Error != "" {
			sum = "error: " + ck.Error
		}
		if sum == "" && len(ck.Findings) > 0 {
			sum = fmt.Sprintf("%d finding(s)", len(ck.Findings))
		}
		w("| `%s` %s | %s | %s | %s | %s |\n", ck.ID, mdCell(ck.Title), ck.Subject, ck.Result, ck.Severity, mdCell(clip(sum, 220)))
	}
	w("\n### Findings\n\n")
	for _, ck := range checks {
		if len(ck.Findings) == 0 {
			continue
		}
		w("#### `%s` (%s)\n\n", ck.ID, ck.Subject)
		for _, f := range ck.Findings {
			w("- **[%s, %s]** %s\n", f.Severity, f.Basis, mdCell(f.Title))
			for i, e := range f.Evidence {
				if i >= 8 {
					w("  - … %d more evidence item(s) in report.json\n", len(f.Evidence)-8)
					break
				}
				w("  - %s\n", evidenceText(e))
			}
			if f.Recommendation != "" {
				w("  - Recommendation: %s\n", f.Recommendation)
			}
			if f.ResidualRisk != "" {
				w("  - Residual risk: %s\n", f.ResidualRisk)
			}
		}
		for _, l := range ck.Limits {
			w("- _Limit:_ %s\n", l)
		}
		w("\n")
	}

	w("## 5. Environment, tools and conditions\n\n")
	w("| Item | Value |\n|---|---|\n")
	for _, k := range keys(d.Isolation) {
		w("| host: %s | %s |\n", k, d.Isolation[k])
	}
	for _, k := range keys(d.Run.Images) {
		w("| image: %s | `%s` |\n", k, d.Run.Images[k])
	}
	seen := map[string]bool{}
	for _, ck := range d.Checks {
		if ck.Tool == nil || seen[ck.Tool.Name] {
			continue
		}
		seen[ck.Tool.Name] = true
		w("| tool: %s | %s; image `%s`", ck.Tool.Name, ck.Tool.Version, ck.Tool.Image)
		if ck.Tool.DBVersion != "" {
			w("; DB %s, updated %s", ck.Tool.DBVersion, ck.Tool.DBUpdated)
		}
		w(" |\n")
	}
	for _, ck := range d.Checks {
		if ck.ID == "network.dynamic_self_egress" && ck.Subject == "hardened" {
			for _, k := range keys(ck.Conditions) {
				w("| dynamic: %s | %s |\n", k, ck.Conditions[k])
			}
		}
	}
	w("\nInput digests:\n\n")
	for _, k := range keys(d.Run.Inputs) {
		w("- `%s`: `%s`\n", k, d.Run.Inputs[k])
	}

	w("\n## 6. Limitations and items without a conclusion\n\n")
	for _, l := range d.Limitations {
		w("- %s\n", l)
	}
	w("\n## 7. Reproduce\n\n```sh\nopenguard run %s --profile %s\n```\n\nThe run directory keeps every raw tool output referenced above. Compare `run.json` input digests between runs; identical inputs should give the same check results, while byte-identical binaries are only claimed where two runs actually matched.\n", d.Recipe.Path, d.Profile.ID)
	return b.String()
}

func roleLabel(r string) string {
	switch r {
	case "hardened_build":
		return "This build"
	case "upstream_release":
		return "Upstream release asset"
	}
	return r
}

func baseNames(ps []string) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, "`"+filepath.Base(p)+"`")
	}
	return out
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, "; ")
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}

func evidenceText(e model.Evidence) string {
	parts := []string{}
	if e.Path != "" {
		p := "`" + e.Path
		if e.Line > 0 {
			p += fmt.Sprintf(":%d", e.Line)
		}
		parts = append(parts, p+"`")
	}
	if e.Ref != "" {
		parts = append(parts, "ref `"+clip(e.Ref, 80)+"`")
	}
	if e.Note != "" {
		parts = append(parts, mdCell(clip(e.Note, 200)))
	}
	return e.Kind + ": " + strings.Join(parts, " — ")
}

func areaRank(a string) int {
	for i, x := range []string{"provenance", "static", "supply_chain", "binary", "network", "data", "system", "remote", "stability", "license"} {
		if x == a {
			return i
		}
	}
	return 99
}
