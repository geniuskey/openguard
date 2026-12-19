package pipeline

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
)

// HardenRecord is stages/harden/record.json.
type HardenRecord struct {
	Profile       string           `json:"profile"`
	Patches       []model.Artifact `json:"patches"`
	PatchedDigest string           `json:"patched_source_digest"`
	Guards        []GuardResult    `json:"static_guards"`
	DiffStat      string           `json:"diffstat"`
}

type GuardResult struct {
	Policy   string `json:"policy"`
	File     string `json:"file"`
	Function string `json:"function"`
	Contains string `json:"contains"`
	Status   string `json:"status"` // held | violated | not_verified
	Line     int    `json:"line,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Harden applies the profile's reviewed patch series to a copy of the
// pristine source. Patches must apply cleanly (git apply --check); there is
// no fuzzy matching and no automatic patch generation.
func Harden(c *Ctx) error {
	if !c.Run.StageOK("collect") {
		return fmt.Errorf("collect has not completed in this run")
	}
	prof, err := c.ProfileDef()
	if err != nil {
		return err
	}
	dst := c.Run.Path("stages", "harden", "source")
	_ = os.RemoveAll(dst)
	if err := fsutil.CopyTree(c.sourceDir(), dst); err != nil {
		return err
	}
	rec := HardenRecord{Profile: c.Profile}
	var series bytes.Buffer
	for _, p := range prof.Patches {
		pp := filepath.Join(c.Recipe.Dir, p)
		sum, size, err := fsutil.SHA256File(pp)
		if err != nil {
			return err
		}
		rec.Patches = append(rec.Patches, model.Artifact{Name: filepath.Base(p), Path: p, SHA256: sum, Size: size, Role: "patch"})
		c.Run.Manifest.Inputs["patch."+filepath.Base(p)] = sum
		if out, err := gitApply(dst, "--check", pp); err != nil {
			return fmt.Errorf("patch %s does not apply cleanly: %s", p, out)
		}
		if out, err := gitApply(dst, pp); err != nil {
			return fmt.Errorf("patch %s: %s", p, out)
		}
		// Positive confirmation: the reverse patch must now apply, i.e. the
		// change is really present in the tree.
		if out, err := gitApply(dst, "--reverse", "--check", pp); err != nil {
			return fmt.Errorf("patch %s reported success but is not present in the tree: %s", p, out)
		}
		b, _ := os.ReadFile(pp)
		series.Write(b)
		if !bytes.HasSuffix(b, []byte("\n")) {
			series.WriteByte('\n')
		}
		c.logf("harden: applied %s", filepath.Base(p))
	}
	if err := fsutil.WriteFile(c.Run.Path("stages", "harden", "PATCHES.diff"), series.Bytes()); err != nil {
		return err
	}
	// diffstat of pristine vs patched, computed independently of the patch files
	stat, _ := exec.Command("git", "diff", "--no-index", "--stat=120", c.sourceDir(), dst).CombinedOutput()
	rec.DiffStat = strings.TrimSpace(strings.ReplaceAll(string(stat), c.Run.Dir+"/", ""))
	rec.PatchedDigest, _, _ = fsutil.TreeDigest(dst)
	if pristine, _, _ := fsutil.TreeDigest(c.sourceDir()); len(prof.Patches) > 0 && pristine == rec.PatchedDigest {
		return fmt.Errorf("patched tree is identical to the pristine source although %d patch(es) were applied", len(prof.Patches))
	}
	c.Run.Manifest.Inputs["harden.patched_source_digest"] = rec.PatchedDigest

	// Static guards: each applied policy item names the functions that must
	// now refuse; check the patched text really contains the guard.
	for _, item := range prof.Policies {
		for _, g := range item.StaticGuards {
			gr := GuardResult{Policy: item.ID, File: g.File, Function: g.Function, Contains: g.Contains}
			gr.Status, gr.Line, gr.Note = checkGuard(filepath.Join(dst, g.File), g.Function, g.Contains)
			rec.Guards = append(rec.Guards, gr)
		}
	}
	var checks []model.Check
	gc := model.Check{ID: "harden.static_guards", Area: "static", Subject: "hardened", Required: true,
		Title: "Patched functions missing their refusal guard", RawOutputs: []string{"stages/harden/record.json"}}
	for _, g := range rec.Guards {
		if g.Status != "held" {
			gc.Findings = append(gc.Findings, model.Finding{ID: "guard." + g.Policy + "." + g.Function, Severity: model.SevHigh, Basis: "static",
				Title: fmt.Sprintf("%s: %s in %s: %s", g.Policy, g.Function, g.File, g.Note)})
		}
	}
	switch {
	case len(rec.Guards) == 0:
		gc.Result = model.NotApplicable
	case len(gc.Findings) > 0:
		gc.Result, gc.Severity = model.Detected, model.SevHigh
	default:
		gc.Result = model.NotDetected
		gc.Summary = fmt.Sprintf("%d guarded function(s) checked", len(rec.Guards))
	}
	checks = append(checks, gc)
	_ = c.Run.Save()
	if err := fsutil.WriteJSON(c.Run.Path("stages", "harden", "record.json"), rec); err != nil {
		return err
	}
	return c.writeChecks("harden", checks)
}

// gitApply runs `git apply` as a plain patch tool. GIT_CEILING_DIRECTORIES
// stops git from discovering an enclosing repository (such as the OpenGuard
// checkout holding work/): inside a repository, git apply silently skips
// paths outside the current subdirectory and still exits 0.
func gitApply(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=/dev/null", "apply", "--whitespace=nowarn"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// checkGuard finds `fn <name>` in a source file and checks that the text up
// to the next top-level item contains the guard string.
func checkGuard(path, fn, contains string) (string, int, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "not_verified", 0, "file missing"
	}
	re := regexp.MustCompile(`(?m)^[ \t]*(pub(\([a-z]+\))?[ \t]+)?(async[ \t]+)?fn[ \t]+` + regexp.QuoteMeta(fn) + `\b`)
	loc := re.FindIndex(data)
	if loc == nil {
		return "violated", 0, "function not found"
	}
	line := bytes.Count(data[:loc[0]], []byte("\n")) + 1
	body := functionBody(data[loc[0]:])
	if body == nil {
		return "violated", line, "function body not found"
	}
	if !bytes.Contains(body, []byte(contains)) {
		return "violated", line, "guard text not found in function body"
	}
	return "held", line, ""
}

// functionBody returns the text from the start of src up to the brace that
// closes the first top-level block. It skips string, char and comment
// contents well enough for guard checks; it is not a Rust parser.
func functionBody(src []byte) []byte {
	depth, opened := 0, false
	for i := 0; i < len(src); i++ {
		switch c := src[i]; {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := bytes.Index(src[i+2:], []byte("*/"))
			if end < 0 {
				return nil
			}
			i += end + 3
		case c == '"':
			for i++; i < len(src) && src[i] != '"'; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case c == '\'' && i+2 < len(src) && (src[i+2] == '\'' || src[i+1] == '\\'):
			// char literal like '{' or '\n' (lifetimes like 'a are left alone)
			for i++; i < len(src) && src[i] != '\''; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case c == '{':
			depth++
			opened = true
		case c == '}':
			depth--
			if opened && depth == 0 {
				return src[:i+1]
			}
		case c == ';' && !opened:
			return nil // declaration without a body
		}
	}
	return nil
}
