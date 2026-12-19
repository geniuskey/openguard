// Package recipe loads and validates OpenGuard recipes: the declarative,
// reviewed description of how one upstream version is collected, analysed,
// hardened, built and verified. The engine never invents patches; every
// change it applies comes from a recipe file a human reviewed.
package recipe

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const SchemaV1 = "openguard.recipe/v1"

type Recipe struct {
	Schema       string             `yaml:"schema" json:"schema"`
	ID           string             `yaml:"id" json:"id"`
	Name         string             `yaml:"name" json:"name"`
	Summary      string             `yaml:"summary" json:"summary"`
	Upstream     Upstream           `yaml:"upstream" json:"upstream"`
	License      License            `yaml:"license" json:"license"`
	Distribution Distribution       `yaml:"distribution" json:"distribution"`
	Target       Target             `yaml:"target" json:"target"`
	Images       Images             `yaml:"images" json:"images"`
	Build        Build              `yaml:"build" json:"build"`
	Profiles     map[string]Profile `yaml:"profiles" json:"profiles"`
	Analysis     Analysis           `yaml:"analysis" json:"analysis"`
	Dynamic      Dynamic            `yaml:"dynamic" json:"dynamic"`
	Review       Review             `yaml:"review" json:"review"`

	// Dir is the directory holding recipe.yaml; paths in the recipe are
	// relative to it. Path is recipe.yaml itself.
	Dir  string `yaml:"-" json:"-"`
	Path string `yaml:"-" json:"-"`
}

type Upstream struct {
	Repo     string         `yaml:"repo" json:"repo"`
	Tag      string         `yaml:"tag" json:"tag"`
	Commit   string         `yaml:"commit" json:"commit"`
	Version  string         `yaml:"version" json:"version"`
	Homepage string         `yaml:"homepage" json:"homepage,omitempty"`
	Release  []ReleaseAsset `yaml:"release_assets" json:"release_assets"`
}

type ReleaseAsset struct {
	Name     string `yaml:"name" json:"name"`
	URL      string `yaml:"url" json:"url"`
	SHA256   string `yaml:"sha256" json:"sha256"`
	Platform string `yaml:"platform" json:"platform"`
	// Analyze marks the asset used as the "original" subject.
	Analyze bool `yaml:"analyze" json:"analyze"`
}

type License struct {
	SPDX           string   `yaml:"spdx" json:"spdx"`
	Files          []string `yaml:"files" json:"files"`                   // upstream files shipped with a build
	Redistribution string   `yaml:"redistribution" json:"redistribution"` // human statement; empty = not reviewed
	Trademark      string   `yaml:"trademark" json:"trademark"`
}

type Distribution struct {
	Name   string `yaml:"name" json:"name"`
	Notice string `yaml:"notice" json:"notice"`
}

type Target struct {
	OS       string `yaml:"os" json:"os"`
	Arch     string `yaml:"arch" json:"arch"`
	Triple   string `yaml:"triple" json:"triple"`
	Artifact string `yaml:"artifact" json:"artifact"` // path of the built file inside the build output dir
}

func (t Target) Platform() string { return t.OS + "/" + t.Arch }

type Images struct {
	Builder  string `yaml:"builder" json:"builder"`   // Dockerfile, relative to recipe dir
	Observer string `yaml:"observer" json:"observer"` // Dockerfile dir, relative to repo root
}

type Build struct {
	Fetch       string            `yaml:"fetch" json:"fetch"` // script run with network
	Script      string            `yaml:"script" json:"script"`
	Env         map[string]string `yaml:"env" json:"env"`
	RunTests    bool              `yaml:"run_tests" json:"run_tests"`
	Memory      string            `yaml:"memory" json:"memory"`
	CPUs        string            `yaml:"cpus" json:"cpus"`
	TimeoutMins int               `yaml:"timeout_minutes" json:"timeout_minutes"`
}

type Profile struct {
	Title       string        `yaml:"title" json:"title"`
	Description string        `yaml:"description" json:"description"`
	Patches     []string      `yaml:"patches" json:"patches"`
	Policies    []PolicyItem  `yaml:"policies" json:"policies"`
	Network     NetworkPolicy `yaml:"network" json:"network"`
	Changes     []string      `yaml:"feature_changes" json:"feature_changes"`
	Constraints []string      `yaml:"constraints" json:"constraints"`
}

// PolicyItem is the recipe author's decision for one policy item.
type PolicyItem struct {
	ID            string     `yaml:"id" json:"id"`
	Title         string     `yaml:"title" json:"title"`
	Policy        string     `yaml:"policy" json:"policy"`
	Status        string     `yaml:"status" json:"status"` // applied | not_applied | exception
	Reason        string     `yaml:"reason" json:"reason"`
	Patches       []string   `yaml:"patches" json:"patches"`
	Evidence      []Evidence `yaml:"evidence" json:"evidence"`
	FeatureImpact string     `yaml:"feature_impact" json:"feature_impact"`
	Alternative   string     `yaml:"alternative" json:"alternative"`
	// Verify names expectations (dynamic.expectations ids) that must hold.
	Verify []string `yaml:"verify" json:"verify"`
	// RemovedCalls lists source call sites (file:function) that must be
	// unreachable after patching; checked statically.
	StaticGuards []StaticGuard `yaml:"static_guards" json:"static_guards"`
}

type StaticGuard struct {
	File     string `yaml:"file" json:"file"`
	Function string `yaml:"function" json:"function"`
	Contains string `yaml:"contains" json:"contains"` // text that must appear in the function body after patching
}

type Evidence struct {
	Path string `yaml:"path" json:"path"`
	Line int    `yaml:"line" json:"line"`
	Note string `yaml:"note" json:"note"`
}

// NetworkPolicy is the explicit list of communication the profile permits.
type NetworkPolicy struct {
	External      []string `yaml:"external" json:"external"`
	Internal      []string `yaml:"internal" json:"internal"`
	Local         []string `yaml:"local" json:"local"`
	UserInitiated []string `yaml:"user_initiated" json:"user_initiated"`
}

type Analysis struct {
	SemgrepRules     string   `yaml:"semgrep_rules" json:"semgrep_rules"` // dir relative to repo root
	SourceExclude    []string `yaml:"source_exclude" json:"source_exclude"`
	TelemetrySymbols []string `yaml:"telemetry_symbols" json:"telemetry_symbols"`
	Notes            string   `yaml:"notes" json:"notes"` // human-written analysis notes (markdown, relative to recipe dir)
}

type Dynamic struct {
	Script       string        `yaml:"script" json:"script"`
	IdleSeconds  int           `yaml:"idle_seconds" json:"idle_seconds"`
	SelfBinaries []string      `yaml:"self_binaries" json:"self_binaries"` // exe paths that count as the program itself
	Phases       []Phase       `yaml:"phases" json:"phases"`
	Expectations []Expectation `yaml:"expectations" json:"expectations"`
	Functional   []string      `yaml:"functional_required" json:"functional_required"`
}

type Phase struct {
	ID          string `yaml:"id" json:"id"`
	Description string `yaml:"description" json:"description"`
	Trigger     string `yaml:"trigger" json:"trigger"` // automatic | user | workload | none
}

// Expectation is a rule over the observed egress attempts.
type Expectation struct {
	ID       string   `yaml:"id" json:"id"`
	Subject  string   `yaml:"subject" json:"subject"` // original | hardened
	Origin   string   `yaml:"origin" json:"origin"`   // self | workload | any
	Phases   []string `yaml:"phases" json:"phases"`
	Rule     string   `yaml:"rule" json:"rule"`                   // no_attempts | attempts | output_contains
	Match    string   `yaml:"match" json:"match"`                 // substring of the argv; empty = any
	Step     string   `yaml:"step" json:"step,omitempty"`         // output_contains: scenario step name
	Contains string   `yaml:"contains" json:"contains,omitempty"` // output_contains: expected text
	Describe string   `yaml:"describe" json:"describe"`
}

type Review struct {
	ReviewBy   string      `yaml:"review_by" json:"review_by"` // date the analysis should be redone
	Exceptions []Exception `yaml:"exceptions" json:"exceptions"`
}

type Exception struct {
	Check   string `yaml:"check" json:"check"`
	Owner   string `yaml:"owner" json:"owner"`
	Reason  string `yaml:"reason" json:"reason"`
	Scope   string `yaml:"scope" json:"scope"`
	Expires string `yaml:"expires" json:"expires"`
}

var (
	reCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reID     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

// Load reads and validates a recipe.
func Load(path string) (*Recipe, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(abs); err == nil && st.IsDir() {
		abs = filepath.Join(abs, "recipe.yaml")
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	var r Recipe
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("%s: %w", abs, err)
	}
	r.Dir = filepath.Dir(abs)
	r.Path = abs
	if errs := r.Validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%s: invalid recipe:\n  - %s", abs, strings.Join(errs, "\n  - "))
	}
	return &r, nil
}

// Validate returns every problem found, not only the first.
func (r *Recipe) Validate() []string {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if r.Schema != SchemaV1 {
		add("schema must be %q", SchemaV1)
	}
	if !reID.MatchString(r.ID) {
		add("id %q must match %s", r.ID, reID)
	}
	if !strings.HasPrefix(r.Upstream.Repo, "https://") {
		add("upstream.repo must be an https URL")
	}
	if !reCommit.MatchString(r.Upstream.Commit) {
		add("upstream.commit must be a full 40-hex commit id (tags alone are not trusted)")
	}
	if r.Upstream.Version == "" || r.Upstream.Tag == "" {
		add("upstream.version and upstream.tag are required")
	}
	analyzed := 0
	for i, a := range r.Upstream.Release {
		if !reSHA256.MatchString(a.SHA256) {
			add("upstream.release_assets[%d].sha256 must be 64 lowercase hex", i)
		}
		if !strings.HasPrefix(a.URL, "https://") {
			add("upstream.release_assets[%d].url must be https", i)
		}
		if a.Analyze {
			analyzed++
		}
	}
	if analyzed > 1 {
		add("at most one release asset may set analyze: true")
	}
	if r.License.SPDX == "" {
		add("license.spdx is required")
	}
	if r.Distribution.Name == "" {
		add("distribution.name is required (builds must not use the upstream product name alone)")
	}
	if r.Target.OS == "" || r.Target.Arch == "" || r.Target.Artifact == "" {
		add("target.os, target.arch and target.artifact are required")
	}
	for _, p := range []string{r.Images.Builder, r.Build.Fetch, r.Build.Script, r.Dynamic.Script} {
		if p == "" {
			continue
		}
		if filepath.IsAbs(p) || strings.Contains(p, "..") {
			add("path %q must be relative to the recipe directory", p)
			continue
		}
		if _, err := os.Stat(filepath.Join(r.Dir, p)); err != nil {
			add("missing file %s", p)
		}
	}
	expIDs := map[string]bool{}
	for _, e := range r.Dynamic.Expectations {
		expIDs[e.ID] = true
		switch e.Rule {
		case "no_attempts", "attempts":
		case "output_contains":
			if e.Step == "" || e.Contains == "" {
				add("expectation %s: output_contains needs step and contains", e.ID)
			}
		default:
			add("expectation %s: rule must be no_attempts, attempts or output_contains", e.ID)
		}
		if e.Subject != "original" && e.Subject != "hardened" {
			add("expectation %s: subject must be original or hardened", e.ID)
		}
	}
	for name, p := range r.Profiles {
		for _, patch := range p.Patches {
			if _, err := os.Stat(filepath.Join(r.Dir, patch)); err != nil {
				add("profile %s: missing patch %s", name, patch)
			}
		}
		for _, item := range p.Policies {
			switch item.Status {
			case "applied", "not_applied", "exception":
			default:
				add("profile %s: policy %s: status must be applied, not_applied or exception", name, item.ID)
			}
			if item.Reason == "" {
				add("profile %s: policy %s: reason is required", name, item.ID)
			}
			if item.Status == "applied" && len(item.Patches) == 0 {
				add("profile %s: policy %s: applied items must name their patches", name, item.ID)
			}
			for _, v := range item.Verify {
				if !expIDs[v] {
					add("profile %s: policy %s: unknown expectation %s", name, item.ID, v)
				}
			}
		}
	}
	for _, ex := range r.Review.Exceptions {
		if ex.Owner == "" || ex.Reason == "" || ex.Scope == "" || ex.Expires == "" {
			add("exception for %s needs owner, reason, scope and expires", ex.Check)
		}
	}
	return errs
}
