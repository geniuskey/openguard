// Package run manages one pipeline run: its directory layout and the run
// manifest (run.json) that records every input digest, every container
// invocation and the state of every stage, so a run can be traced and
// compared with a later run of the same inputs.
package run

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/sandbox"
)

const SchemaV2 = "openguard.run/v2"

// Stages in pipeline order.
var Stages = []string{"collect", "analyze", "harden", "fetch", "build", "observe", "verify", "report", "bundle"}

type Manifest struct {
	Schema     string            `json:"schema"`
	ID         string            `json:"id"`
	Recipe     string            `json:"recipe"`
	RecipePath string            `json:"recipe_path"`
	Profile    string            `json:"profile"`
	Platform   string            `json:"platform"`
	Engine     string            `json:"engine"`
	Created    string            `json:"created"`
	Host       map[string]string `json:"host"`
	// Inputs are digests of everything that determines the outcome.
	Inputs map[string]string `json:"inputs"`
	// Images actually used, pinned by digest or local image id.
	Images map[string]string `json:"images"`
	Stages []StageRecord     `json:"stages"`
	// Outputs are digests of the produced artifacts.
	Outputs map[string]string `json:"outputs"`
}

type StageRecord struct {
	Name       string           `json:"name"`
	Status     string           `json:"status"` // ok | failed | skipped
	Started    string           `json:"started"`
	Finished   string           `json:"finished"`
	Error      string           `json:"error,omitempty"`
	Containers []sandbox.Record `json:"containers,omitempty"`
	Notes      []string         `json:"notes,omitempty"`
}

// Run is an open run directory.
type Run struct {
	Dir      string
	Manifest *Manifest
}

// New creates a run directory under base.
func New(base, recipeID, profile, platform, engine string) (*Run, error) {
	id := time.Now().UTC().Format("20060102T150405Z")
	dir := filepath.Join(base, fmt.Sprintf("%s-%s-%s", recipeID, profile, sanitize(platform)), id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	_ = host // the host name is not recorded: run records may be published
	m := &Manifest{Schema: SchemaV2, ID: id, Recipe: recipeID, Profile: profile, Platform: platform,
		Engine: engine, Created: time.Now().UTC().Format(time.RFC3339),
		Host: map[string]string{}, Inputs: map[string]string{}, Images: map[string]string{},
		Outputs: map[string]string{}}
	r := &Run{Dir: dir, Manifest: m}
	return r, r.Save()
}

// Open loads an existing run directory.
func Open(dir string) (*Run, error) {
	// Bind mounts need absolute paths.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	var m Manifest
	if err := fsutil.ReadJSON(filepath.Join(dir, "run.json"), &m); err != nil {
		return nil, err
	}
	return &Run{Dir: dir, Manifest: &m}, nil
}

func (r *Run) Save() error { return fsutil.WriteJSON(filepath.Join(r.Dir, "run.json"), r.Manifest) }

// Path joins elements under the run directory.
func (r *Run) Path(elem ...string) string { return filepath.Join(append([]string{r.Dir}, elem...)...) }

// Rel returns p relative to the run directory.
func (r *Run) Rel(p string) string { return fsutil.Rel(r.Dir, p) }

// Stage starts (or restarts) a stage record and returns it.
// StageOrder is the pipeline order; run.json lists stages in this order.
var StageOrder = []string{"collect", "analyze", "harden", "fetch", "build", "observe", "verify", "report", "bundle"}

func stageIndex(name string) int {
	for i, n := range StageOrder {
		if n == name {
			return i
		}
	}
	return len(StageOrder)
}

// Stage starts (or restarts) the record of a stage. A re-run replaces the
// earlier record of the same stage and is noted in it.
func (r *Run) Stage(name string) *StageRecord {
	rec := StageRecord{Name: name, Status: "running", Started: time.Now().UTC().Format(time.RFC3339)}
	for i := range r.Manifest.Stages {
		if r.Manifest.Stages[i].Name == name {
			old := r.Manifest.Stages[i]
			rec.Notes = append(rec.Notes, fmt.Sprintf("re-run; previous attempt started %s ended %s: %s", old.Started, old.Status, firstLine(old.Error)))
			r.Manifest.Stages = append(r.Manifest.Stages[:i], r.Manifest.Stages[i+1:]...)
			break
		}
	}
	pos := len(r.Manifest.Stages)
	for i, s := range r.Manifest.Stages {
		if stageIndex(s.Name) > stageIndex(name) {
			pos = i
			break
		}
	}
	r.Manifest.Stages = append(r.Manifest.Stages, StageRecord{})
	copy(r.Manifest.Stages[pos+1:], r.Manifest.Stages[pos:])
	r.Manifest.Stages[pos] = rec
	return &r.Manifest.Stages[pos]
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// Finish closes the most recent record of a stage.
func (r *Run) Finish(name string, err error) {
	for i := len(r.Manifest.Stages) - 1; i >= 0; i-- {
		s := &r.Manifest.Stages[i]
		if s.Name != name {
			continue
		}
		s.Finished = time.Now().UTC().Format(time.RFC3339)
		if err != nil {
			s.Status = "failed"
			s.Error = err.Error()
		} else {
			s.Status = "ok"
		}
		break
	}
	_ = r.Save()
}

// AddContainer appends a container record to the named stage.
func (r *Run) AddContainer(stage string, rec sandbox.Record) {
	for i := len(r.Manifest.Stages) - 1; i >= 0; i-- {
		if r.Manifest.Stages[i].Name == stage {
			r.Manifest.Stages[i].Containers = append(r.Manifest.Stages[i].Containers, rec)
			break
		}
	}
	_ = r.Save()
}

// Note appends a note to the named stage.
func (r *Run) Note(stage, format string, a ...any) {
	for i := len(r.Manifest.Stages) - 1; i >= 0; i-- {
		if r.Manifest.Stages[i].Name == stage {
			r.Manifest.Stages[i].Notes = append(r.Manifest.Stages[i].Notes, fmt.Sprintf(format, a...))
			break
		}
	}
	_ = r.Save()
}

// StageOK reports whether a stage has completed successfully.
func (r *Run) StageOK(name string) bool {
	for i := len(r.Manifest.Stages) - 1; i >= 0; i-- {
		if r.Manifest.Stages[i].Name == name {
			return r.Manifest.Stages[i].Status == "ok"
		}
	}
	return false
}

// StageStatus returns the last status of a stage, or "not_run".
func (r *Run) StageStatus(name string) string {
	for i := len(r.Manifest.Stages) - 1; i >= 0; i-- {
		if r.Manifest.Stages[i].Name == name {
			return r.Manifest.Stages[i].Status
		}
	}
	return "not_run"
}

func sanitize(s string) string {
	out := []rune{}
	for _, c := range s {
		if c == '/' || c == ' ' || c == ':' {
			c = '-'
		}
		out = append(out, c)
	}
	return string(out)
}
