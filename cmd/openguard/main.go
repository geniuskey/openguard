// Command openguard is the OpenGuard engine CLI.
//
//	openguard doctor                       check that isolation is available
//	openguard validate <recipe>            validate a recipe
//	openguard run <recipe> --target P      run the pipeline (all or some stages)
//	openguard recipe port <dir> <version>  start the next upstream version's recipe
//	openguard stage <name> --run <dir>     re-run one stage of an existing run
//	openguard catalog add <run-dir>        add a finished run to the catalog
//	openguard catalog build                render the static catalog site
//
// OpenGuard never publishes anything: it has no upload, release or deploy
// command, holds no tokens or signing keys, and sends no telemetry.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/geniuskey/openguard/internal/catalog"
	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/pipeline"
	"github.com/geniuskey/openguard/internal/recipe"
	"github.com/geniuskey/openguard/internal/run"
	"github.com/geniuskey/openguard/internal/sandbox"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "doctor":
		err = cmdDoctor(ctx, os.Args[2:])
	case "validate":
		err = cmdValidate(os.Args[2:])
	case "run":
		err = cmdRun(ctx, os.Args[2:])
	case "stage":
		err = cmdStage(ctx, os.Args[2:])
	case "recipe":
		err = cmdRecipe(ctx, os.Args[2:])
	case "catalog":
		err = cmdCatalog(os.Args[2:])
	case "version", "--version", "-V":
		fmt.Println("openguard", pipeline.EngineVersion)
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "openguard:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `openguard — inspect before you trust, harden before you distribute

usage:
  openguard doctor
  openguard validate <recipe.yaml|dir>
  openguard run <recipe.yaml|dir> --target PLATFORM [--profile NAME] [--stages a,b,...] [--work DIR] [--idle SECONDS] [--jobs N] [--refresh-dbs]
  openguard stage <name> --run <run-dir> [--work DIR]
  openguard recipe port <recipe-dir> <new-version> --tag TAG --commit SHA [--asset NAME=SHA256 ...]
  openguard catalog add <run-dir> [--catalog DIR]
  openguard catalog build [--catalog DIR] [--out DIR]
  openguard version

stages: collect, analyze, harden, fetch, build, observe, verify, report, bundle
platforms: linux/x86_64, linux/aarch64, windows/x86_64 (as the recipe lists them)
`)
}

// needsContainers reports whether a stage runs untrusted work in
// containers for this target (and so requires a working, verified
// container isolation). Host and VM executors check their own isolation.
func needsContainers(r *recipe.Recipe, stage string) bool {
	switch stage {
	case "analyze", "fetch", "verify":
		return true
	case "build":
		return r.Target.Executor != "host"
	case "observe":
		for _, id := range r.Target.Environments {
			if e, ok := pipeline.Environments[id]; ok && e.Kind == "container" {
				return true
			}
		}
	}
	return false
}

// repoRoot finds the OpenGuard checkout (directory holding go.mod and sandbox/).
func repoRoot() (string, error) {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "sandbox", "observer", "Dockerfile")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("run openguard from inside the OpenGuard repository (sandbox/observer not found)")
		}
		dir = parent
	}
}

// Isolation describes the container runtime as found.
type Isolation struct {
	OK      bool
	Facts   map[string]string
	Problem string
}

func checkIsolation(ctx context.Context) Isolation {
	iso := Isolation{Facts: map[string]string{}}
	out, err := sandbox.Docker(ctx, "info", "--format", "{{.ServerVersion}}|{{.OperatingSystem}}|{{.KernelVersion}}|{{.OSType}}/{{.Architecture}}|{{.NCPU}}|{{.MemTotal}}|{{json .SecurityOptions}}")
	if err != nil {
		iso.Problem = "docker is not available: " + err.Error()
		return iso
	}
	f := strings.SplitN(strings.TrimSpace(out), "|", 7)
	if len(f) == 7 {
		iso.Facts["runtime"] = "docker " + f[0]
		iso.Facts["runtime_os"] = f[1]
		iso.Facts["kernel"] = f[2]
		iso.Facts["platform"] = f[3]
		iso.Facts["cpus"] = f[4]
		iso.Facts["memory_bytes"] = f[5]
		iso.Facts["security_options"] = f[6]
		iso.Facts["vm_boundary"] = "unknown"
		if strings.Contains(f[1], "Docker Desktop") || strings.Contains(f[2], "linuxkit") || strings.Contains(f[2], "orbstack") {
			iso.Facts["vm_boundary"] = "yes (containers run in a Linux VM separate from the host OS)"
		} else if runtime.GOOS == "linux" {
			iso.Facts["vm_boundary"] = "no (containers share the host kernel)"
		}
	}
	iso.Facts["host_os"] = runtime.GOOS + "/" + runtime.GOARCH
	// Prove that --network none leaves nothing but loopback: no other
	// interface is up and there is no IPv4 route or non-loopback IPv6 route.
	// (Down tunnel fallback devices such as gre0/sit0 exist in every network
	// namespace and carry no traffic.)
	script := `up=""; for i in /sys/class/net/*; do n=${i##*/}; f=$(cat $i/flags); [ "$n" != lo ] && [ $(( f & 1 )) -eq 1 ] && up="$up $n"; done; ` +
		`r4=$(tail -n +2 /proc/net/route | wc -l); r6=$(grep -vc ' lo$' /proc/net/ipv6_route); echo "up:${up:- none} ipv4_routes:$r4 ipv6_routes_non_lo:$r6"`
	probe, err := sandbox.Output(ctx, sandbox.Spec{Name: fmt.Sprintf("og-doctor-%d", time.Now().UnixNano()%100000),
		Image: pipeline.Images["debian"], Command: []string{"sh", "-c", script}, Timeout: 2 * time.Minute})
	if err != nil {
		iso.Problem = "could not start an isolated test container (pull " + pipeline.Images["debian"] + "): " + err.Error()
		return iso
	}
	probe = strings.TrimSpace(probe)
	iso.Facts["network_none_probe"] = probe
	if probe != "up: none ipv4_routes:0 ipv6_routes_non_lo:0" {
		iso.Problem = "--network none did not isolate the container: " + probe
		return iso
	}
	iso.OK = true
	return iso
}

func cmdDoctor(ctx context.Context, args []string) error {
	iso := checkIsolation(ctx)
	for _, k := range []string{"runtime", "runtime_os", "kernel", "platform", "cpus", "memory_bytes", "vm_boundary", "network_none_probe", "security_options", "host_os"} {
		if v, ok := iso.Facts[k]; ok {
			fmt.Printf("%-24s %s\n", k, v)
		}
	}
	for name, img := range pipeline.Images {
		if name == "observer" {
			continue
		}
		state := "present"
		if _, err := sandbox.Docker(ctx, "image", "inspect", img); err != nil {
			state = "missing (will be pulled on first use)"
		}
		fmt.Printf("image %-18s %s — %s\n", name, img, state)
	}
	if !iso.OK {
		return fmt.Errorf("isolation unavailable: %s — dynamic analysis and builds will not run (they are reported as not verified)", iso.Problem)
	}
	fmt.Println("isolation: OK (container runs with no network interface except loopback)")
	return nil
}

func cmdValidate(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: openguard validate <recipe>")
	}
	r, err := recipe.Load(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("%s: valid (%s %s, %d profile(s), targets %s)\n", r.Path, r.Name, r.Upstream.Version, len(r.Profiles), strings.Join(r.Platforms(), ", "))
	return nil
}

type runFlags struct {
	profile, stages, work, target string
	idle, jobs                    int
	refresh                       bool
}

func parseRunFlags(name string, args []string) (*runFlags, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	f := &runFlags{}
	fs.StringVar(&f.profile, "profile", "offline", "policy profile")
	fs.StringVar(&f.target, "target", "", "target platform, e.g. linux/x86_64 (required when the recipe has several)")
	fs.StringVar(&f.stages, "stages", strings.Join(run.Stages, ","), "comma-separated stages")
	fs.StringVar(&f.work, "work", "work", "work directory (runs and caches)")
	fs.IntVar(&f.idle, "idle", 0, "idle seconds in the dynamic scenario (0 = recipe default)")
	fs.IntVar(&f.jobs, "jobs", 6, "parallel build jobs")
	fs.BoolVar(&f.refresh, "refresh-dbs", false, "refresh vulnerability and malware databases even if fresh")
	// allow flags after the positional argument
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, nil, err
		}
		args = fs.Args()
		if len(args) > 0 {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	return f, pos, nil
}

func newCtx(ctx context.Context, r *recipe.Recipe, rr *run.Run, f *runFlags, root string) *pipeline.Ctx {
	work, _ := filepath.Abs(f.work)
	return &pipeline.Ctx{Context: ctx, Recipe: r, Profile: f.profile, Run: rr, RepoRoot: root,
		CacheDir: filepath.Join(work, "cache"), Log: os.Stderr, Jobs: f.jobs, IdleSeconds: f.idle, RefreshDBs: f.refresh}
}

func cmdRun(ctx context.Context, args []string) error {
	f, pos, err := parseRunFlags("run", args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: openguard run <recipe> [flags]")
	}
	root, err := repoRoot()
	if err != nil {
		return err
	}
	r, err := recipe.Load(pos[0])
	if err != nil {
		return err
	}
	if err := r.SelectTarget(f.target); err != nil {
		return err
	}
	if _, ok := r.Profiles[f.profile]; !ok {
		return fmt.Errorf("recipe has no profile %q", f.profile)
	}
	iso := checkIsolation(ctx)
	work, _ := filepath.Abs(f.work)
	rr, err := run.New(filepath.Join(work, "runs"), r.ID+"-"+r.Upstream.Version, f.profile, r.Target.Platform, pipeline.EngineVersion)
	if err != nil {
		return err
	}
	for k, v := range iso.Facts {
		rr.Manifest.Host[k] = v
	}
	rr.Manifest.Host["isolation_ok"] = fmt.Sprint(iso.OK)
	if iso.Problem != "" {
		rr.Manifest.Host["isolation_problem"] = iso.Problem
	}
	rsum := mustSum(r.Path)
	rr.Manifest.Inputs["recipe"] = rsum
	rr.Manifest.RecipePath = filepath.ToSlash(fsutil.Rel(root, r.Path))
	_ = rr.Save()
	fmt.Fprintf(os.Stderr, "run directory: %s\n", rr.Dir)
	c := newCtx(ctx, r, rr, f, root)
	stages := strings.Split(f.stages, ",")
	var firstErr error
	for _, s := range stages {
		s = strings.TrimSpace(s)
		if needsContainers(r, s) && !iso.OK {
			rr.Stage(s)
			rr.Finish(s, fmt.Errorf("not run: isolation unavailable (%s)", iso.Problem))
			fmt.Fprintf(os.Stderr, "stage %s: NOT RUN — isolation unavailable; reported as not verified\n", s)
			if firstErr == nil {
				firstErr = errors.New("isolation unavailable")
			}
			continue
		}
		if err := pipeline.RunStage(c, s); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("stage %s: %w", s, err)
			// The report and bundle stages still run so failures are written
			// down; other stages depend on their predecessors and are skipped.
			if s != "report" && s != "bundle" {
				for _, rest := range stages {
					if rest == "report" {
						_ = pipeline.RunStage(c, "report")
					}
				}
				break
			}
		}
	}
	fmt.Fprintf(os.Stderr, "\nrun directory: %s\n", rr.Dir)
	if fileExists(rr.Path("stages", "report", "SECURITY_REPORT.md")) {
		fmt.Fprintf(os.Stderr, "report:        %s\n", rr.Path("stages", "report", "SECURITY_REPORT.md"))
	}
	return firstErr
}

func cmdStage(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("stage", flag.ContinueOnError)
	runDir := fs.String("run", "", "run directory")
	work := fs.String("work", "work", "work directory")
	idle := fs.Int("idle", 0, "idle seconds")
	jobs := fs.Int("jobs", 6, "build jobs")
	if len(args) < 1 {
		return errors.New("usage: openguard stage <name> --run <dir>")
	}
	name := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *runDir == "" {
		return errors.New("--run is required")
	}
	root, err := repoRoot()
	if err != nil {
		return err
	}
	rr, err := run.Open(*runDir)
	if err != nil {
		return err
	}
	r, err := recipe.Load(filepath.Join(root, filepath.FromSlash(rr.Manifest.RecipePath)))
	if err != nil {
		return fmt.Errorf("locate recipe for %s: %w", rr.Manifest.Recipe, err)
	}
	if err := r.SelectTarget(rr.Manifest.Platform); err != nil {
		return err
	}
	if needsContainers(r, name) {
		if iso := checkIsolation(ctx); !iso.OK {
			rr.Stage(name)
			rr.Finish(name, fmt.Errorf("not run: isolation unavailable (%s)", iso.Problem))
			return fmt.Errorf("stage %s not run: isolation unavailable (%s)", name, iso.Problem)
		}
	}
	if mustSum(r.Path) != rr.Manifest.Inputs["recipe"] {
		fmt.Fprintln(os.Stderr, "warning: the recipe changed since this run started; recording the new digest")
		rr.Manifest.Inputs["recipe"] = mustSum(r.Path)
	}
	c := newCtx(ctx, r, rr, &runFlags{profile: rr.Manifest.Profile, work: *work, idle: *idle, jobs: *jobs}, root)
	return pipeline.RunStage(c, name)
}

func cmdCatalog(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: openguard catalog add|build|usage ...")
	}
	fs := flag.NewFlagSet("catalog", flag.ContinueOnError)
	dir := fs.String("catalog", "catalog", "catalog directory")
	out := fs.String("out", "site", "output directory for the static site")
	baseURL := fs.String("base-url", "", "public URL of the site (adds canonical links, sitemap.xml, robots.txt)")
	switch args[0] {
	case "add":
		if len(args) < 2 {
			return errors.New("usage: openguard catalog add <run-dir>")
		}
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		p, err := catalog.Add(args[1], *dir)
		if err != nil {
			return err
		}
		fmt.Println("record:", p)
		return nil
	case "build":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := catalog.Build(*dir, *out, *baseURL); err != nil {
			return err
		}
		abs, _ := filepath.Abs(filepath.Join(*out, "index.html"))
		fmt.Println("site:", abs)
		return nil
	case "usage":
		if len(args) < 3 {
			return errors.New("usage: openguard catalog usage <program-id> <version>  (prints catalog/usage/<program>-<version>.yaml as Markdown)")
		}
		if err := fs.Parse(args[3:]); err != nil {
			return err
		}
		u, err := catalog.LoadUsage(*dir, args[1], args[2], "en")
		if err != nil || u == nil {
			return err
		}
		fmt.Print(u.Markdown())
		return nil
	}
	return fmt.Errorf("unknown catalog command %q", args[0])
}

func mustSum(p string) string {
	s, _, err := fsutil.SHA256File(p)
	if err != nil {
		return "unreadable"
	}
	return s
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func cmdRecipe(ctx context.Context, args []string) error {
	if len(args) < 1 || args[0] != "port" {
		return errors.New("usage: openguard recipe port <recipe-dir> <new-version> [--tag TAG] [--commit SHA] [--asset NAME=SHA256 ...] [--work DIR]")
	}
	fs := flag.NewFlagSet("recipe port", flag.ContinueOnError)
	tag := fs.String("tag", "", "upstream tag (default v<version>)")
	commit := fs.String("commit", "", "commit the tag must resolve to (default: resolved with git ls-remote)")
	work := fs.String("work", "work", "work directory")
	assets := map[string]string{}
	fs.Func("asset", "NAME=SHA256 of a release asset (default: GitHub release metadata)", func(v string) error {
		n, s, ok := strings.Cut(v, "=")
		if !ok {
			return errors.New("want NAME=SHA256")
		}
		assets[n] = strings.ToLower(s)
		return nil
	})
	var pos []string
	rest := args[1:]
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	if len(pos) != 2 {
		return errors.New("usage: openguard recipe port <recipe-dir> <new-version>")
	}
	from, err := recipe.Load(pos[0])
	if err != nil {
		return err
	}
	w, _ := filepath.Abs(*work)
	res, err := pipeline.PortRecipe(ctx, from, pipeline.PortOptions{Version: pos[1], Tag: *tag, Commit: *commit, Assets: assets,
		CacheDir: filepath.Join(w, "cache"), Log: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "port: "+f+"\n", a...) }})
	if err != nil {
		return err
	}
	failed := 0
	for _, p := range res.Patches {
		state := "ok"
		if !p.OK {
			state = "DOES NOT APPLY"
			failed++
		}
		fmt.Printf("patch %-60s %s\n", p.Item, state)
	}
	for _, g := range res.Guards {
		if !g.OK {
			fmt.Printf("guard %s: %s\n", g.Item, g.Detail)
		}
	}
	for n, s := range res.Assets {
		if s == "" {
			fmt.Printf("asset %s: digest unknown, fill it in\n", n)
		}
	}
	fmt.Printf("\nnew recipe: %s (see PORT.md there; not reviewed)\n", res.Dir)
	if failed > 0 {
		return fmt.Errorf("%d patch(es) do not apply to %s; rework them by hand", failed, pos[1])
	}
	return nil
}
