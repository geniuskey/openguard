// Package model holds the data types shared by the engine, the reports and
// the catalog. JSON field names are part of the public report format
// (schemas/report.schema.json); change them only with a schema version bump.
package model

// Result is the outcome of one analysis check. There is deliberately no
// "pass", "clean" or "safe": not finding something is reported as
// NotDetected, and anything that could not be run is NotVerified or Failed.
type Result string

const (
	Detected      Result = "detected"
	NotDetected   Result = "not_detected"
	Failed        Result = "failed"
	NotVerified   Result = "not_verified"
	NotApplicable Result = "not_applicable"
)

// PolicyStatus is the state of one hardening policy item for one build.
type PolicyStatus string

const (
	PolicyApplied     PolicyStatus = "applied"
	PolicyNotApplied  PolicyStatus = "not_applied"
	PolicyNotVerified PolicyStatus = "not_verified"
	PolicyFailed      PolicyStatus = "failed"
	PolicyException   PolicyStatus = "exception"
)

// Severity of a finding. Unknown is used when a tool reports no severity.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
	SevUnknown  Severity = "unknown"
)

// SeverityRank orders severities for sorting and gating.
func SeverityRank(s Severity) int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

// Evidence points at the material a statement rests on.
type Evidence struct {
	Kind string `json:"kind"`           // file | raw | event | log | symbol | url
	Path string `json:"path,omitempty"` // repo-relative source path or run-relative raw output path
	Line int    `json:"line,omitempty"`
	Ref  string `json:"ref,omitempty"` // event id, rule id, symbol name ...
	Note string `json:"note,omitempty"`
}

// Finding is one thing a check found.
type Finding struct {
	ID             string     `json:"id"`
	Title          string     `json:"title"`
	Severity       Severity   `json:"severity"`
	Category       string     `json:"category,omitempty"`
	Basis          string     `json:"basis"` // static (possible) | dynamic (observed)
	Evidence       []Evidence `json:"evidence,omitempty"`
	Recommendation string     `json:"recommendation,omitempty"`
	Patched        bool       `json:"patched"`
	PatchRef       string     `json:"patch_ref,omitempty"`
	ResidualRisk   string     `json:"residual_risk,omitempty"`
}

// Tool identifies the exact scanner used.
type Tool struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Image     string `json:"image,omitempty"` // container image reference pinned by digest
	DBVersion string `json:"db_version,omitempty"`
	DBUpdated string `json:"db_updated,omitempty"`
}

// Check is one analysis step applied to one subject.
type Check struct {
	ID         string            `json:"id"`
	Area       string            `json:"area"`    // provenance | static | supply_chain | binary | network | data | system | remote | stability | license
	Subject    string            `json:"subject"` // source | original | hardened
	Title      string            `json:"title"`
	Result     Result            `json:"result"`
	Severity   Severity          `json:"severity,omitempty"` // highest finding severity
	Required   bool              `json:"required"`           // a failed/unverified required check holds distribution
	Tool       *Tool             `json:"tool,omitempty"`
	Conditions map[string]string `json:"conditions,omitempty"`
	RawOutputs []string          `json:"raw_outputs,omitempty"`
	Findings   []Finding         `json:"findings,omitempty"`
	Summary    string            `json:"summary,omitempty"`
	Error      string            `json:"error,omitempty"`
	Limits     []string          `json:"limits,omitempty"`
}

// PolicyItem records what was decided and done for one hardening policy.
type PolicyItem struct {
	ID       string       `json:"id"`
	Title    string       `json:"title"`
	Policy   string       `json:"policy"` // policy family from docs/policies.md
	Status   PolicyStatus `json:"status"`
	Reason   string       `json:"reason"`
	Patches  []string     `json:"patches,omitempty"`
	Evidence []Evidence   `json:"evidence,omitempty"`
	// Verification outcomes: verified | violated | not_verified | not_applicable
	StaticCheck   string `json:"static_verification"`
	DynamicCheck  string `json:"dynamic_verification"`
	DynamicNote   string `json:"dynamic_note,omitempty"`
	FeatureImpact string `json:"feature_impact,omitempty"`
	Alternative   string `json:"alternative,omitempty"`
}

// Exception is an explicit, expiring acceptance of a gating problem.
type Exception struct {
	Check   string `json:"check"`
	Owner   string `json:"owner"`
	Reason  string `json:"reason"`
	Scope   string `json:"scope"`
	Expires string `json:"expires"` // YYYY-MM-DD
}

// Artifact is a file with its digest.
type Artifact struct {
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Role   string `json:"role,omitempty"` // upstream_release | hardened_build | report | sbom ...
}

// Gate is the distribution decision support. The engine can only ever say
// "hold" or "ready_for_review"; publication needs a recorded human review.
type Gate struct {
	Status  string   `json:"status"` // hold | ready_for_review | approved
	Reasons []string `json:"reasons"`
}
