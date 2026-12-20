// Package catalog turns finished runs into catalog records and renders the
// static catalog site. The site is plain HTML and CSS: no JavaScript, no
// external fonts, scripts or images, no analytics. Binaries are linked only
// for records whose review status is "approved"; nothing in this package
// uploads or publishes anything.
package catalog

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
	"github.com/geniuskey/openguard/internal/pipeline"
	"gopkg.in/yaml.v3"
)

const RecordSchema = "openguard.catalog-record/v2"

//go:embed templates/*.html templates/*.css templates/*.svg
var templates embed.FS

const repoURL = "https://github.com/geniuskey/openguard"

type Record struct {
	Schema    string                  `json:"schema"`
	EntryID   string                  `json:"entry_id"` // program-version-profile-platform
	RunID     string                  `json:"run_id"`
	Program   string                  `json:"program"`
	ProgramID string                  `json:"program_id"`
	Summary   string                  `json:"summary"`
	Upstream  pipeline.ReportUpstream `json:"upstream"`
	Platform  string                  `json:"platform"`
	// Environments the build was observed running in (OS distributions,
	// Windows VM) and whether each run happened.
	Environments []pipeline.ReportEnvironment `json:"environments"`
	Profile      pipeline.ReportProfile       `json:"profile"`
	Distribution string                       `json:"distribution_name"`
	AnalysedAt   string                       `json:"analysed_at"`
	ReviewBy     string                       `json:"review_by,omitempty"`
	Engine       string                       `json:"engine"`
	// Review status: review_pending | approved | rejected | revoked | superseded
	Status       string                       `json:"status"`
	StatusNote   string                       `json:"status_note,omitempty"`
	Gate         model.Gate                   `json:"gate"`
	Policies     []model.PolicyItem           `json:"policies"`
	Comparison   []pipeline.Comparison        `json:"comparison"`
	Expectations []pipeline.ExpectationResult `json:"expectations"`
	Counts       map[string]int               `json:"check_counts"`
	Checks       []CheckLine                  `json:"checks"`
	Artifacts    []model.Artifact             `json:"artifacts"`
	Limitations  []string                     `json:"limitations"`
	Reports      map[string]string            `json:"reports"` // name -> path relative to catalog root
	Download     *Download                    `json:"download"`
	Disclaimer   string                       `json:"disclaimer"`
}

type CheckLine struct {
	ID       string `json:"id"`
	Area     string `json:"area"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Result   string `json:"result"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

type Download struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// Review is catalog/reviews/<entry>/<run>.yaml, written by a person.
type Review struct {
	Decision     string `yaml:"decision"` // approved | rejected | revoked
	Reviewer     string `yaml:"reviewer"`
	Date         string `yaml:"date"`
	Note         string `yaml:"note"`
	DownloadURL  string `yaml:"download_url"`
	LicenseCheck string `yaml:"license_and_trademark_check"`
}

// Usage is catalog/usage/<program>-<version>.yaml, written by a person:
// how to use the builds of one program version. Shown on the entry pages and
// put into the release notes.
type Usage struct {
	Title    string         `yaml:"title"`
	Sections []UsageSection `yaml:"sections"`
}

type UsageSection struct {
	Title string `yaml:"title"`
	Text  string `yaml:"text"`
	Code  string `yaml:"code"`
}

// LoadUsage reads the usage file of a program version in a language:
// <program>-<version>.<lang>.yaml, or <program>-<version>.yaml for the
// default language and as the fallback. nil when there is none.
func LoadUsage(catalogDir, programID, version, lang string) (*Usage, error) {
	base := filepath.Join(catalogDir, "usage", programID+"-"+version)
	data, err := os.ReadFile(base + "." + lang + ".yaml")
	if os.IsNotExist(err) {
		data, err = os.ReadFile(base + ".yaml")
	}
	if os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var u Usage
	if err := yaml.Unmarshal(data, &u); err != nil {
		return nil, fmt.Errorf("usage %s-%s: %w", programID, version, err)
	}
	return &u, nil
}

// Markdown renders the usage for release notes.
func (u *Usage) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n", u.Title)
	for _, s := range u.Sections {
		fmt.Fprintf(&b, "\n### %s\n\n%s\n", s.Title, strings.TrimSpace(s.Text))
		if c := strings.TrimRight(s.Code, "\n"); c != "" {
			fmt.Fprintf(&b, "\n```\n%s\n```\n", c)
		}
	}
	return b.String()
}

// Add copies a run's reports into the catalog and writes its record.
func Add(runDir, catalogDir string) (string, error) {
	var doc pipeline.ReportDoc
	if err := fsutil.ReadJSON(filepath.Join(runDir, "stages", "report", "report.json"), &doc); err != nil {
		return "", fmt.Errorf("run has no report (run the report stage first): %w", err)
	}
	entry := fmt.Sprintf("%s-%s-%s-%s", doc.Recipe.ID, doc.Upstream.Version, doc.Profile.ID, strings.ReplaceAll(doc.Target.Platform, "/", "-"))
	rec := Record{Schema: RecordSchema, EntryID: entry, RunID: doc.Run.ID, Program: doc.Recipe.Name, ProgramID: doc.Recipe.ID,
		Upstream: doc.Upstream, Platform: doc.Target.Platform, Environments: doc.Environments, Profile: doc.Profile, Distribution: doc.Distribution.Name,
		AnalysedAt: doc.Generated, ReviewBy: doc.ReviewBy, Engine: doc.Engine, Status: "review_pending",
		Gate: doc.Gate, Policies: doc.Policies, Comparison: doc.Comparison, Expectations: doc.Expectations,
		Counts: map[string]int{}, Artifacts: doc.Artifacts, Limitations: doc.Limitations, Disclaimer: doc.Disclaimer,
		Reports: map[string]string{}}
	for _, ck := range doc.Checks {
		rec.Counts[string(ck.Result)]++
		sum := ck.Summary
		if ck.Error != "" {
			sum = "error: " + ck.Error
		}
		rec.Checks = append(rec.Checks, CheckLine{ID: ck.ID, Area: ck.Area, Subject: ck.Subject, Title: ck.Title,
			Result: string(ck.Result), Severity: string(ck.Severity), Summary: sum})
	}
	repDir := filepath.Join(catalogDir, "reports", entry, doc.Run.ID)
	for _, f := range []string{"SECURITY_REPORT.md", "report.json", "NETWORK_REPORT.json"} {
		if err := fsutil.CopyFile(filepath.Join(runDir, "stages", "report", f), filepath.Join(repDir, f), 0o644); err != nil {
			return "", err
		}
		rec.Reports[f] = filepath.ToSlash(filepath.Join("reports", entry, doc.Run.ID, f))
	}
	if sums, err := os.ReadFile(firstGlob(filepath.Join(runDir, "bundle", "*", "SHA256SUMS"))); err == nil {
		_ = fsutil.WriteFile(filepath.Join(repDir, "SHA256SUMS"), sums)
		rec.Reports["SHA256SUMS"] = filepath.ToSlash(filepath.Join("reports", entry, doc.Run.ID, "SHA256SUMS"))
	}
	path := filepath.Join(catalogDir, "records", entry, doc.Run.ID+".json")
	return path, fsutil.WriteJSON(path, rec)
}

func firstGlob(p string) string {
	m, _ := filepath.Glob(p)
	if len(m) == 0 {
		return p
	}
	return m[0]
}

// Entry groups the runs of one entry id, newest first.
type Entry struct {
	ID      string
	Latest  Record
	History []Record
	Expired bool
}

// Load reads all records and applies human review files.
func Load(catalogDir string) ([]Entry, error) {
	byEntry := map[string][]Record{}
	paths, _ := filepath.Glob(filepath.Join(catalogDir, "records", "*", "*.json"))
	for _, p := range paths {
		var r Record
		if err := fsutil.ReadJSON(p, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		applyReview(catalogDir, &r)
		byEntry[r.EntryID] = append(byEntry[r.EntryID], r)
	}
	var entries []Entry
	today := time.Now().UTC().Format("2006-01-02")
	for id, rs := range byEntry {
		sort.Slice(rs, func(i, j int) bool { return rs[i].RunID > rs[j].RunID })
		for i := 1; i < len(rs); i++ {
			if rs[i].Status == "review_pending" || rs[i].Status == "approved" {
				rs[i].Status = "superseded"
			}
		}
		e := Entry{ID: id, Latest: rs[0], History: rs, Expired: rs[0].ReviewBy != "" && rs[0].ReviewBy < today}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries, nil
}

func applyReview(catalogDir string, r *Record) {
	p := filepath.Join(catalogDir, "reviews", r.EntryID, r.RunID+".yaml")
	data, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var rv Review
	if yaml.Unmarshal(data, &rv) != nil {
		return
	}
	switch rv.Decision {
	case "approved":
		if r.Gate.Status == "hold" {
			r.Status = "review_pending"
			r.StatusNote = "a review file says approved, but the run's gate is hold; resolve the gate first"
			return
		}
		r.Status = "approved"
		r.StatusNote = fmt.Sprintf("approved by %s on %s. %s", rv.Reviewer, rv.Date, rv.Note)
		if rv.DownloadURL != "" {
			for _, a := range r.Artifacts {
				if a.Role == "hardened_build" {
					r.Download = &Download{URL: rv.DownloadURL, SHA256: a.SHA256}
				}
			}
		}
	case "rejected", "revoked":
		r.Status = rv.Decision
		r.StatusNote = fmt.Sprintf("%s by %s on %s. %s", rv.Decision, rv.Reviewer, rv.Date, rv.Note)
		r.Download = nil
	}
}

// Group is the entries of one program version and profile, shown together
// on the index page (one row per platform).
type Group struct {
	Program  string
	Version  string
	Commit   string
	Repo     string
	License  string
	Profile  pipeline.ReportProfile
	Entries  []Entry
	Download string // release page, when every listed build links the same one
}

func groupEntries(entries []Entry) []Group {
	var groups []Group
	idx := map[string]int{}
	for _, e := range entries {
		r := e.Latest
		key := r.ProgramID + "\x00" + r.Upstream.Version + "\x00" + r.Profile.ID
		i, ok := idx[key]
		if !ok {
			i = len(groups)
			idx[key] = i
			groups = append(groups, Group{Program: r.Program, Version: r.Upstream.Version, Commit: r.Upstream.Commit,
				Repo: r.Upstream.Repo, License: r.Upstream.License, Profile: r.Profile})
		}
		groups[i].Entries = append(groups[i].Entries, e)
	}
	for i := range groups {
		dl := ""
		for j, e := range groups[i].Entries {
			u := ""
			if e.Latest.Download != nil {
				u = e.Latest.Download.URL
			}
			if j == 0 {
				dl = u
			} else if u != dl {
				dl = ""
			}
		}
		groups[i].Download = dl
	}
	return groups
}

// Build renders the static site, once per language: the default language at
// the site root, every other one under /<lang>/. baseURL (e.g.
// https://openguard.euiyun.com) is optional; when set, canonical and
// alternate-language links, /sitemap.xml and /robots.txt are written as well.
func Build(catalogDir, outDir, baseURL string) error {
	baseURL = strings.TrimRight(baseURL, "/")
	entries, err := Load(catalogDir)
	if err != nil {
		return err
	}
	// link is the href of a page of one language, from a page whose way back
	// to the site root is root. path is "" for the home page or e.g.
	// "entries/<id>". Deployed (baseURL set), the host serves pages without
	// ".html" and redirects the .html form; local builds keep file names
	// that work when opened from disk.
	link := func(lang, root, path string) string {
		if baseURL != "" {
			return "/" + prefix(lang) + path
		}
		if path == "" {
			path = "index"
		}
		return root + prefix(lang) + path + ".html"
	}
	canon := func(lang, path string) string {
		if baseURL == "" {
			return ""
		}
		return baseURL + "/" + prefix(lang) + path
	}
	type alt struct{ Lang, Name, Href, Canonical string }
	// head is the data of the shared page header.
	head := func(lang, title, root, path string) map[string]any {
		var alts []alt
		for _, l := range languages {
			alts = append(alts, alt{l, tr(l, "lang.name"), link(l, root, path), canon(l, path)})
		}
		return map[string]any{"Lang": lang, "Title": title, "Root": root, "Home": link(lang, root, ""),
			"Canonical": canon(lang, path), "Default": canon(languages[0], path), "Alts": alts}
	}
	common := template.FuncMap{
		"short": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
		"join":  strings.Join,
		"lower": strings.ToLower,
		"date": func(s string) string {
			if len(s) >= 10 {
				return s[:10]
			}
			return s
		},
		"resultClass": func(s string) string { return "r-" + strings.ReplaceAll(s, "_", "-") },
		"base":        filepath.Base,
		"add":         func(a, b int) int { return a + b },
		"repo":        func() string { return repoURL },
		"applied": func(r Record) int {
			n := 0
			for _, p := range r.Policies {
				if p.Status == "applied" {
					n++
				}
			}
			return n
		},
		"held": func(r Record) int {
			n := 0
			for _, x := range r.Expectations {
				if x.Status == "held" {
					n++
				}
			}
			return n
		},
		"observed": func(r Record) int {
			n := 0
			for _, x := range r.Environments {
				if x.Status == "observed" {
					n++
				}
			}
			return n
		},
	}
	css, _ := templates.ReadFile("templates/style.css")
	if err := os.MkdirAll(filepath.Join(outDir, "entries"), 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(outDir, "style.css"), css, 0o644)
	icon, _ := templates.ReadFile("templates/favicon.svg")
	_ = os.WriteFile(filepath.Join(outDir, "favicon.svg"), icon, 0o644)
	gen := time.Now().UTC().Format(time.RFC3339)
	groups := groupEntries(entries)
	for _, lang := range languages {
		lang := lang
		funcs := template.FuncMap{}
		for k, v := range common {
			funcs[k] = v
		}
		for k, v := range langFuncs(lang) {
			funcs[k] = v
		}
		funcs["head"] = func(title, root, path string) map[string]any { return head(lang, title, root, path) }
		funcs["link"] = func(root, path string) string { return link(lang, root, path) }
		funcs["howto"] = func() string { return repoURL + "/blob/main/docs/" + tr(lang, "doc.how") }
		t, err := template.New("").Funcs(funcs).ParseFS(templates, "templates/*.html")
		if err != nil {
			return err
		}
		render := func(name, file string, data any) error {
			var b bytes.Buffer
			if err := t.ExecuteTemplate(&b, name, data); err != nil {
				return err
			}
			return fsutil.WriteFile(filepath.Join(outDir, filepath.FromSlash(prefix(lang)+file)), b.Bytes())
		}
		// way back to the site root from a page of this language
		root := strings.Repeat("../", strings.Count(prefix(lang), "/"))
		if err := render("index.html", "index.html", map[string]any{"Groups": groups, "Generated": gen, "Root": root}); err != nil {
			return err
		}
		for _, e := range entries {
			usage, err := LoadUsage(catalogDir, e.Latest.ProgramID, e.Latest.Upstream.Version, lang)
			if err != nil {
				return err
			}
			if err := render("entry.html", "entries/"+e.ID+".html", map[string]any{"E": e, "R": e.Latest, "Usage": usage, "Generated": gen, "Root": root + "../"}); err != nil {
				return err
			}
		}
	}
	notFound := `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'">
<title>Not found · OpenGuard Catalog</title><link rel="stylesheet" href="/style.css"></head>
<body><main class="wrap">`
	for _, l := range languages {
		notFound += fmt.Sprintf(`<h1 lang="%s">%s</h1><p lang="%s"><a href="/%s">%s</a></p>`, l, tr(l, "notfound"), l, prefix(l), tr(l, "site.title"))
	}
	notFound += "</main></body></html>\n"
	if err := fsutil.WriteFile(filepath.Join(outDir, "404.html"), []byte(notFound)); err != nil {
		return err
	}
	// reports are served as static files next to the pages
	if err := fsutil.CopyTree(filepath.Join(catalogDir, "reports"), filepath.Join(outDir, "reports")); err != nil {
		return err
	}
	// machine-readable index
	idx := []map[string]any{}
	for _, e := range entries {
		idx = append(idx, map[string]any{"entry": e.ID, "status": e.Latest.Status, "gate": e.Latest.Gate.Status,
			"run": e.Latest.RunID, "record": e.Latest, "expired": e.Expired})
	}
	if err := fsutil.WriteJSON(filepath.Join(outDir, "catalog.json"), map[string]any{"schema": "openguard.catalog/v1", "generated": gen, "entries": idx}); err != nil {
		return err
	}
	if baseURL == "" {
		return nil
	}
	var sm strings.Builder
	sm.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n")
	url := func(path, lastmod string) {
		for _, l := range languages {
			fmt.Fprintf(&sm, "  <url><loc>%s</loc><lastmod>%s</lastmod>", canon(l, path), lastmod)
			for _, a := range languages {
				fmt.Fprintf(&sm, "<xhtml:link rel=\"alternate\" hreflang=\"%s\" href=\"%s\"/>", a, canon(a, path))
			}
			fmt.Fprintf(&sm, "<xhtml:link rel=\"alternate\" hreflang=\"x-default\" href=\"%s\"/></url>\n", canon(languages[0], path))
		}
	}
	url("", gen[:10])
	for _, e := range entries {
		lm := e.Latest.AnalysedAt
		if len(lm) >= 10 {
			lm = lm[:10]
		}
		url("entries/"+e.ID, lm)
	}
	sm.WriteString("</urlset>\n")
	if err := fsutil.WriteFile(filepath.Join(outDir, "sitemap.xml"), []byte(sm.String())); err != nil {
		return err
	}
	return fsutil.WriteFile(filepath.Join(outDir, "robots.txt"), []byte("Sitemap: "+baseURL+"/sitemap.xml\n"))
}
