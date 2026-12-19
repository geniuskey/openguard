package pipeline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
)

// Comparison is one row of the original-vs-hardened table.
type Comparison struct {
	Aspect   string `json:"aspect"`
	Original string `json:"original"`
	Hardened string `json:"hardened"`
	Changed  bool   `json:"changed"`
}

// VerifyRecord is stages/verify/record.json.
type VerifyRecord struct {
	Expectations []ExpectationResult `json:"expectations"`
	Comparison   []Comparison        `json:"comparison"`
}

// Verify re-checks the built file statically, evaluates the recipe's
// expectations against the observations of the observe stage, and compares
// the original with the build.
func Verify(c *Ctx) error {
	if !c.Run.StageOK("build") {
		return fmt.Errorf("build has not completed in this run")
	}
	if !c.Run.StageOK("observe") {
		return fmt.Errorf("observe has not completed in this run")
	}
	bin := c.hardenedBinary()
	var checks []model.Check
	raw := c.Run.Path("stages", "verify", "raw")
	_ = os.MkdirAll(raw, 0o755)

	c.logf("verify: clamav (hardened build)")
	checks = append(checks, c.runClamAV("verify", "hardened", bin))
	c.logf("verify: binary symbols, imports and strings (hardened build)")
	var biH *BinaryIndicators
	if bi, err := scanBinary(bin, c.Recipe.Analysis.TelemetrySymbols); err != nil {
		checks = append(checks, model.Check{ID: "binary.format", Area: "binary", Subject: "hardened", Result: model.Failed, Error: err.Error()})
	} else {
		biH = bi
		p := filepath.Join(raw, "binary-hardened.json")
		_ = fsutil.WriteJSON(p, bi)
		checks = append(checks, binaryIndicatorChecks("hardened", bi, c.Run.Rel(p))...)
	}
	c.logf("verify: syft (hardened build)")
	checks = append(checks, c.runSyft("verify", "hardened", bin, true))
	c.logf("verify: semgrep on the patched source")
	checks = append(checks, c.runSemgrep("verify", "hardened", c.Run.Path("stages", "harden", "source")))

	// Observations from the observe stage.
	var orec ObserveRecord
	if err := fsutil.ReadJSON(c.Run.Path("stages", "observe", "record.json"), &orec); err != nil {
		return err
	}
	var all []*Observation
	var obsO, obsH *Observation
	for _, ri := range orec.Runs {
		var o Observation
		if err := fsutil.ReadJSON(c.Run.Path(filepath.FromSlash(ri.Path)), &o); err != nil {
			continue
		}
		all = append(all, &o)
		if o.Environment == orec.Primary {
			if o.Subject == "original" {
				obsO = &o
			} else {
				obsH = &o
			}
		}
	}
	obs := map[string]*Observation{"original": obsO, "hardened": obsH}
	rec := VerifyRecord{Expectations: c.evaluateExpectations(all, orec.Primary)}
	ec := model.Check{ID: "network.expectations", Area: "network", Subject: "hardened", Required: true,
		Title: "Recipe network expectations violated or unverified", RawOutputs: []string{"stages/verify/record.json"}}
	held := 0
	for _, e := range rec.Expectations {
		switch e.Status {
		case "held":
			held++
		case "violated":
			ec.Findings = append(ec.Findings, model.Finding{ID: "expectation." + e.ID, Severity: model.SevHigh, Basis: "dynamic",
				Title: fmt.Sprintf("%s (%s, %s): %s — %d matching attempt(s)", e.ID, e.Subject, e.Environment, e.Describe, e.Count), Evidence: e.Evidence})
		default:
			ec.Findings = append(ec.Findings, model.Finding{ID: "expectation." + e.ID, Severity: model.SevMedium, Basis: "dynamic",
				Title: fmt.Sprintf("%s (%s, %s): not verified", e.ID, e.Subject, e.Environment), Evidence: e.Evidence})
		}
	}
	if len(ec.Findings) > 0 {
		ec.Result = model.Detected
	} else if held > 0 {
		ec.Result = model.NotDetected
	} else {
		ec.Result = model.NotVerified
	}
	ec.Severity = maxSeverity(ec.Findings)
	ec.Summary = fmt.Sprintf("%d of %d expectations held", held, len(rec.Expectations))
	checks = append(checks, ec)

	// Side-by-side comparison.
	var biO BinaryIndicators
	_ = fsutil.ReadJSON(c.Run.Path("stages", "analyze", "raw", "binary-original.json"), &biO)
	rec.Comparison = compare(c, obs["original"], obsH, &biO, biH)
	if err := fsutil.WriteJSON(c.Run.Path("stages", "verify", "record.json"), rec); err != nil {
		return err
	}
	return c.writeChecks("verify", checks)
}

func compare(c *Ctx, o, h *Observation, bo, bh *BinaryIndicators) []Comparison {
	var rows []Comparison
	add := func(aspect, a, b string) {
		rows = append(rows, Comparison{Aspect: aspect, Original: a, Hardened: b, Changed: a != b})
	}
	_, origPath, _ := c.originalBinary()
	so, zo, _ := fsutil.SHA256File(origPath)
	sh, zh, _ := fsutil.SHA256File(c.hardenedBinary())
	add("File", fmt.Sprintf("upstream release, %d bytes, sha256 %s…", zo, short(so)), fmt.Sprintf("OpenGuard build, %d bytes, sha256 %s…", zh, short(sh)))
	if o == nil || h == nil {
		add("Dynamic scenario", runState(o), runState(h))
		return rows
	}
	phaseSet := map[string]bool{}
	for _, p := range c.Recipe.Dynamic.Phases {
		phaseSet[p.ID] = true
	}
	for _, p := range c.Recipe.Dynamic.Phases {
		add("Own egress attempts — "+p.ID, attemptsIn(o, p.ID, "self"), attemptsIn(h, p.ID, "self"))
	}
	add("Workload (pane) egress attempts", attemptsIn(o, "", "workload"), attemptsIn(h, "", "workload"))
	add("Direct IP sockets opened by the program", fmt.Sprint(countSelfSockets(c, o)), fmt.Sprint(countSelfSockets(c, h)))
	add("IP listeners", fmt.Sprint(len(o.IPListeners)), fmt.Sprint(len(h.IPListeners)))
	add("Local IPC endpoints (unix sockets / named pipes)", fmt.Sprint(len(o.UnixListeners)), fmt.Sprint(len(h.UnixListeners)))
	add("DNS lookups by the program", fmt.Sprint(countSelfDNS(o)), fmt.Sprint(countSelfDNS(h)))
	add("Functional checks", funcSummary(o), funcSummary(h))
	add("Server peak memory after idle (kB)", o.Resources["peak_memory_kb"], h.Resources["peak_memory_kb"])
	add("Files written in fresh HOME", fmt.Sprint(len(o.FilesChanged)), fmt.Sprint(len(h.FilesChanged)))
	for _, st := range []string{"cmd_update", "cmd_manifests", "cmd_plugin", "cmd_version"} {
		add("Command "+st+" (exit code, first line)", stepSummary(c, o, st), stepSummary(c, h, st))
	}
	if bo != nil && bh != nil {
		add("URL hosts embedded in binary", hostList(bo.Hosts), hostList(bh.Hosts))
		add("Telemetry SDK symbols", fmt.Sprint(len(bo.SymbolHits)), fmt.Sprint(len(bh.SymbolHits)))
	}
	return rows
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func runState(o *Observation) string {
	if o == nil {
		return "not run"
	}
	if o.Error != "" {
		return "error: " + o.Error
	}
	return "ran"
}

func attemptsIn(o *Observation, phase, origin string) string {
	dests := map[string]int{}
	for _, a := range o.Attempts {
		if (phase == "" || a.Phase == phase) && a.Origin == origin {
			dests[a.Tool+" "+a.Destination]++
		}
	}
	if len(dests) == 0 {
		return "none"
	}
	parts := []string{}
	for _, k := range keys(dests) {
		parts = append(parts, fmt.Sprintf("%s ×%d", k, dests[k]))
	}
	return strings.Join(parts, "; ")
}

func countSelfSockets(c *Ctx, o *Observation) int {
	n := 0
	for _, s := range o.InetSockets {
		if c.isSelfExe(s.Exe) && !isLoopback(s.Address) {
			n++
		}
	}
	return n
}

func funcSummary(o *Observation) string {
	p, f := 0, 0
	for _, x := range o.Functional {
		if x.Result == "pass" {
			p++
		} else {
			f++
		}
	}
	return fmt.Sprintf("%d passed, %d failed", p, f)
}

func countSelfDNS(o *Observation) int {
	n := 0
	for _, q := range o.DNSQueries {
		if q.Self {
			n++
		}
	}
	return n
}

func stepSummary(c *Ctx, o *Observation, step string) string {
	rc := "not run"
	for _, s := range o.Steps {
		if s.Step == step {
			rc = fmt.Sprintf("exit %d", s.RC)
		}
	}
	dir := c.Run.Path(filepath.FromSlash(o.RawDir), "steps")
	text := ""
	for _, ext := range []string{".err", ".out"} {
		if b, err := os.ReadFile(filepath.Join(dir, step+ext)); err == nil && strings.TrimSpace(string(b)) != "" {
			text = firstLine(strings.TrimSpace(string(b)))
			break
		}
	}
	if text != "" {
		return rc + ": " + clip(text, 110)
	}
	return rc
}

func hostList(h map[string]int) string {
	if len(h) == 0 {
		return "none"
	}
	return strings.Join(keys(h), ", ")
}
