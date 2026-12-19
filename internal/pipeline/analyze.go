package pipeline

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
)

// Analyze records the original state: static analysis of the pinned source,
// supply-chain checks, and static + dynamic analysis of the upstream release
// binary. Nothing is changed in this stage.
func Analyze(c *Ctx) error {
	if !c.Run.StageOK("collect") {
		return fmt.Errorf("collect has not completed in this run")
	}
	src := c.sourceDir()
	var checks []model.Check
	rawDir := c.Run.Path("stages", "analyze", "raw")
	_ = os.MkdirAll(rawDir, 0o755)

	// Built-in source indicators.
	c.logf("analyze: source indicators")
	ind, err := scanSourceIndicators(src, c.Recipe.Analysis.SourceExclude)
	if err != nil {
		checks = append(checks, model.Check{ID: "network.endpoints_in_source", Area: "network", Subject: "source", Result: model.Failed, Error: err.Error(), Required: true})
	} else {
		raw := filepath.Join(rawDir, "indicators-source.json")
		_ = fsutil.WriteJSON(raw, ind)
		checks = append(checks, sourceIndicatorChecks(c, ind, c.Run.Rel(raw))...)
	}

	// Semgrep with local rules.
	c.logf("analyze: semgrep (local rules, no network)")
	checks = append(checks, c.runSemgrep("analyze", "source", src))

	// SBOM of the source tree.
	c.logf("analyze: syft source SBOM")
	checks = append(checks, c.runSyft("analyze", "source", src, false))

	// Known vulnerabilities from lockfiles.
	c.logf("analyze: osv-scanner (offline database)")
	locks := []string{}
	for _, l := range []string{"Cargo.lock", "package-lock.json", "go.sum", "poetry.lock", "uv.lock", "pnpm-lock.yaml", "yarn.lock"} {
		if fsutil.Exists(filepath.Join(src, l)) {
			locks = append(locks, l)
		}
	}
	if len(locks) == 0 {
		checks = append(checks, model.Check{ID: "supply_chain.known_vulnerabilities", Area: "supply_chain", Subject: "source",
			Required: true, Result: model.NotVerified, Title: "Known vulnerabilities in locked dependencies", Error: "no supported lockfile at the repository root"})
	} else {
		checks = append(checks, c.runOSV("analyze", "source", src, locks))
	}

	// Malware signatures over the source tree and the release binary.
	c.logf("analyze: clamav (source tree)")
	checks = append(checks, c.runClamAV("analyze", "source", src))

	asset, bin, ok := c.originalBinary()
	if !ok {
		checks = append(checks, model.Check{ID: "binary.original", Area: "binary", Subject: "original", Result: model.NotApplicable,
			Title: "No upstream release binary selected for analysis"})
	} else {
		c.logf("analyze: clamav (%s)", asset.Name)
		checks = append(checks, c.runClamAV("analyze", "original", bin))
		c.logf("analyze: ELF symbols and strings (%s)", asset.Name)
		if bi, err := scanELF(bin, c.Recipe.Analysis.TelemetrySymbols); err != nil {
			checks = append(checks, model.Check{ID: "binary.format", Area: "binary", Subject: "original", Result: model.Failed, Error: err.Error()})
		} else {
			raw := filepath.Join(rawDir, "elf-original.json")
			_ = fsutil.WriteJSON(raw, bi)
			checks = append(checks, binaryIndicatorChecks("original", bi, c.Run.Rel(raw))...)
		}
		c.logf("analyze: syft (%s)", asset.Name)
		checks = append(checks, c.runSyft("analyze", "original", bin, true))

		// Dynamic: the original as users download it.
		c.logf("analyze: dynamic scenario on the original binary (isolated, no network)")
		obs, err := c.runDynamic("analyze", "original", bin)
		if err != nil {
			c.Run.Note("analyze", "dynamic run (original) reported: %v", err)
		}
		checks = append(checks, c.dynamicChecks(obs)...)
	}
	return c.writeChecks("analyze", checks)
}
