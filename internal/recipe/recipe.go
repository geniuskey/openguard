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
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// SchemaV2 is the current recipe schema. v2 replaced the single `target`
// of v1 with a list of `targets`, one per platform.
const SchemaV2 = "openguard.recipe/v2"

type Recipe struct {
	Schema       string             `yaml:"schema" json:"schema"`
	ID           string             `yaml:"id" json:"id"`
	Name         string             `yaml:"name" json:"name"`
	Summary      string             `yaml:"summary" json:"summary"`
	Upstream     Upstream           `yaml:"upstream" json:"upstream"`
	License      License            `yaml:"license" json:"license"`
	Distribution Distribution       `yaml:"distribution" json:"distribution"`
	Targets      []Target           `yaml:"targets" json:"targets"`
	ExtraInputs  []ExtraInput       `yaml:"extra_inputs" json:"extra_inputs,omitempty"`
	Build        Build              `yaml:"build" json:"build"`
	Profiles     map[string]Profile `yaml:"profiles" json:"profiles"`
	Analysis     Analysis           `yaml:"analysis" json:"analysis"`
	Dynamic      Dynamic            `yaml:"dynamic" json:"dynamic"`
	Review       Review             `yaml:"review" json:"review"`

	// Target is the target selected for this run (SelectTarget).
	Target Target `yaml:"-" json:"-"`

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
}

// ExtraInput is another pinned download a build needs (for example a
// signed vendor package that upstream also bundles). It is fetched in the
// collect stage, verified, and given to the build read-only.
type ExtraInput struct {
	Name      string   `yaml:"name" json:"name"`
	URL       string   `yaml:"url" json:"url"`
	SHA256    string   `yaml:"sha256" json:"sha256"`
	License   string   `yaml:"license" json:"license"`
	Platforms []string `yaml:"platforms" json:"platforms"` // empty = all targets
}

type License struct {
	SPDX           string   `yaml:"spdx" json:"spdx"`
	Files          []string `yaml:"files" json:"files"`                   // upstream files shipped with a build
	Redistribution string   `yaml:"redistribution" json:"redistribution"` // human statement; empty = not reviewed
	Trademark      string   `yaml:"trademark" json:"trademark"`
	// Vendored lists directories of the upstream source that hold third-party
	// code compiled into the build; their licence files go into the notices.
	Vendored []string `yaml:"vendored" json:"vendored,omitempty"`
}

type Distribution struct {
	Name   string `yaml:"name" json:"name"`
	Notice string `yaml:"notice" json:"notice"`
}

// Target is one platform a recipe builds and verifies.
type Target struct {
	Platform string `yaml:"platform" json:"platform"` // os/arch, e.g. linux/x86_64
	Triple   string `yaml:"triple" json:"triple"`
	Artifact string `yaml:"artifact" json:"artifact"` // file name of the built program in the build output dir
	// Original is the release asset of the upstream build for this platform;
	// OriginalMember the file inside it when the asset is a zip archive.
	Original       string `yaml:"original" json:"original"`
	OriginalMember string `yaml:"original_member" json:"original_member,omitempty"`
	// Executor is where build and observe run: "docker" (a container per
	// step, any host) or "host" (directly on a disposable, network-isolated
	// VM; required for Windows).
	Executor  string `yaml:"executor" json:"executor"`
	Builder   string `yaml:"builder" json:"builder,omitempty"`     // Dockerfile (docker executor)
	Toolchain string `yaml:"toolchain" json:"toolchain,omitempty"` // host executor: script that installs pinned tools, run before isolation
	Script    string `yaml:"build" json:"build"`                   // build script
	Dynamic   string `yaml:"dynamic" json:"dynamic"`               // scenario script
	// Environments the build is observed in. The first is the primary one,
	// where the original is observed too and the comparison is made.
	Environments []string `yaml:"environments" json:"environments"`
	// Ship lists further files or directories from the build output that
	// belong next to the artifact in the bundle.
	Ship []string `yaml:"ship" json:"ship,omitempty"`
}

// OS and Arch split Platform.
func (t Target) OS() string   { os, _, _ := strings.Cut(t.Platform, "/"); return os }
func (t Target) Arch() string { _, a, _ := strings.Cut(t.Platform, "/"); return a }

// DockerPlatform maps the target architecture to a docker --platform value.
func (t Target) DockerPlatform() string {
	switch t.Arch() {
	case "x86_64", "amd64":
		return "linux/amd64"
	case "aarch64", "arm64":
		return "linux/arm64"
	}
	return ""
}

// SelectTarget picks the target for a run. An empty platform is accepted
// only when the recipe has exactly one target.
func (r *Recipe) SelectTarget(platform string) error {
	if platform == "" {
		if len(r.Targets) == 1 {
			r.Target = r.Targets[0]
			return nil
		}
		return fmt.Errorf("recipe %s has %d targets; choose one with --target (%s)", r.ID, len(r.Targets), strings.Join(r.Platforms(), ", "))
	}
	for _, t := range r.Targets {
		if t.Platform == platform {
			r.Target = t
			return nil
		}
	}
	return fmt.Errorf("recipe %s has no target %q (have: %s)", r.ID, platform, strings.Join(r.Platforms(), ", "))
}

// Platforms lists the recipe's target platforms.
func (r *Recipe) Platforms() []string {
	var out []string
	for _, t := range r.Targets {
		out = append(out, t.Platform)
	}
	return out
}

// Asset returns the release asset with the given name.
func (r *Recipe) Asset(name string) (ReleaseAsset, bool) {
	for _, a := range r.Upstream.Release {
		if a.Name == name {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}

// ExtraInputsFor lists the extra inputs used by a platform.
func (r *Recipe) ExtraInputsFor(platform string) []ExtraInput {
	var out []ExtraInput
	for _, e := range r.ExtraInputs {
		if len(e.Platforms) == 0 {
			out = append(out, e)
			continue
		}
		for _, p := range e.Platforms {
			if p == platform {
				out = append(out, e)
			}
		}
	}
	return out
}

type Build struct {
	Fetch        string            `yaml:"fetch" json:"fetch"`                 // script run with network, in a container (all targets)
	FetchBuilder string            `yaml:"fetch_builder" json:"fetch_builder"` // Dockerfile of the image fetch runs in
	Env          map[string]string `yaml:"env" json:"env"`
	RunTests     bool              `yaml:"run_tests" json:"run_tests"`
	Memory       string            `yaml:"memory" json:"memory"`
	CPUs         string            `yaml:"cpus" json:"cpus"`
	TimeoutMins  int               `yaml:"timeout_minutes" json:"timeout_minutes"`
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
	IdleSeconds int `yaml:"idle_seconds" json:"idle_seconds"`
	// SelfNames are executable names (without .exe) that count as the
	// program itself; anything they start is attributed to it.
	SelfNames    []string      `yaml:"self_names" json:"self_names"`
	Phases       []Phase       `yaml:"phases" json:"phases"`
	Expectations []Expectation `yaml:"expectations" json:"expectations"`
	Functional   []string      `yaml:"functional_required" json:"functional_required"`
	// FunctionalPlatforms limits some required functional checks to the
	// targets where the feature exists (check name -> platforms).
	FunctionalPlatforms map[string][]string `yaml:"functional_platforms" json:"functional_platforms,omitempty"`
}

// FunctionalRequired lists the functional checks required on a platform.
func (d Dynamic) FunctionalRequired(platform string) []string {
	var out []string
	for _, f := range d.Functional {
		if ps, ok := d.FunctionalPlatforms[f]; ok && !slices.Contains(ps, platform) {
			continue
		}
		out = append(out, f)
	}
	return out
}

type Phase struct {
	ID          string `yaml:"id" json:"id"`
	Description string `yaml:"description" json:"description"`
	Trigger     string `yaml:"trigger" json:"trigger"` // automatic | user | workload | none
}

// Expectation is a rule over the observed egress attempts.
type Expectation struct {
	ID      string   `yaml:"id" json:"id"`
	Subject string   `yaml:"subject" json:"subject"` // original | hardened
	Origin  string   `yaml:"origin" json:"origin"`   // self | workload | any
	Phases  []string `yaml:"phases" json:"phases"`
	Rule    string   `yaml:"rule" json:"rule"`   // no_attempts | attempts | output_contains
	Match   string   `yaml:"match" json:"match"` // substring of the argv; empty = any
	// ExceptTools leaves out attempts by these tools, for phases where one
	// (ssh to the host the user named) is the feature under test.
	ExceptTools []string `yaml:"except_tools" json:"except_tools,omitempty"`
	Step        string   `yaml:"step" json:"step,omitempty"`         // output_contains: scenario step name
	Contains    string   `yaml:"contains" json:"contains,omitempty"` // output_contains: expected text
	Describe    string   `yaml:"describe" json:"describe"`
	// Platforms limits the expectation to some targets (empty = all).
	Platforms []string `yaml:"platforms" json:"platforms,omitempty"`
}

// AppliesTo reports whether the expectation applies to a platform.
func (e Expectation) AppliesTo(platform string) bool {
	if len(e.Platforms) == 0 {
		return true
	}
	for _, p := range e.Platforms {
		if p == platform {
			return true
		}
	}
	return false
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
	if r.Schema != SchemaV2 {
		add("schema must be %q", SchemaV2)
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
	for i, a := range r.Upstream.Release {
		if !reSHA256.MatchString(a.SHA256) {
			add("upstream.release_assets[%d].sha256 must be 64 lowercase hex", i)
		}
		if !strings.HasPrefix(a.URL, "https://") {
			add("upstream.release_assets[%d].url must be https", i)
		}
	}
	for i, e := range r.ExtraInputs {
		if e.Name == "" || strings.ContainsAny(e.Name, `/\`) {
			add("extra_inputs[%d].name must be a plain file name", i)
		}
		if !reSHA256.MatchString(e.SHA256) {
			add("extra_inputs[%d].sha256 must be 64 lowercase hex", i)
		}
		if !strings.HasPrefix(e.URL, "https://") {
			add("extra_inputs[%d].url must be https", i)
		}
	}
	if r.License.SPDX == "" {
		add("license.spdx is required")
	}
	if r.Distribution.Name == "" {
		add("distribution.name is required (builds must not use the upstream product name alone)")
	}
	if len(r.Targets) == 0 {
		add("at least one target is required")
	}
	checkPath := func(p string) {
		if p == "" {
			return
		}
		if filepath.IsAbs(p) || strings.Contains(p, "..") {
			add("path %q must be relative to the recipe directory", p)
			return
		}
		if _, err := os.Stat(filepath.Join(r.Dir, p)); err != nil {
			add("missing file %s", p)
		}
	}
	checkPath(r.Build.Fetch)
	checkPath(r.Build.FetchBuilder)
	if r.Build.Fetch != "" && r.Build.FetchBuilder == "" {
		add("build.fetch needs build.fetch_builder (the image fetch runs in)")
	}
	seen := map[string]bool{}
	for i, t := range r.Targets {
		if t.OS() == "" || t.Arch() == "" || t.Artifact == "" || t.Script == "" || t.Dynamic == "" {
			add("targets[%d]: platform (os/arch), artifact, build and dynamic are required", i)
		}
		if seen[t.Platform] {
			add("targets[%d]: duplicate platform %s", i, t.Platform)
		}
		seen[t.Platform] = true
		if _, ok := r.Asset(t.Original); t.Original != "" && !ok {
			add("targets[%d]: original %q is not a release asset", i, t.Original)
		}
		switch t.Executor {
		case "docker":
			if t.Builder == "" {
				add("targets[%d]: the docker executor needs a builder Dockerfile", i)
			}
		case "host":
		default:
			add("targets[%d]: executor must be docker or host", i)
		}
		if len(t.Environments) == 0 {
			add("targets[%d]: at least one environment is required", i)
		}
		for _, p := range []string{t.Builder, t.Toolchain, t.Script, t.Dynamic} {
			checkPath(p)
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
