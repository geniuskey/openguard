package pipeline

import (
	"bufio"
	"bytes"
	"debug/elf"
	"debug/pe"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/geniuskey/openguard/internal/fsutil"
	"github.com/geniuskey/openguard/internal/model"
)

// Built-in, dependency-free scanners. They read files as data on the host
// (nothing is executed) and keep their full output as raw evidence.

var (
	reURL       = regexp.MustCompile(`https?://[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d+)?(?:/[A-Za-z0-9._~%!$&'()*+,;=:@/\-?#]*)?`)
	reTelemetry = regexp.MustCompile(`(?i)\b(telemetry|analytics|sentry|posthog|mixpanel|amplitude|segment\.io|datadog|bugsnag|rollbar|crashpad|breakpad|opentelemetry|otlp|plausible\.io|google-analytics|gtag)\b`)
)

// secretPatterns are high-signal credential formats only.
var secretPatterns = map[string]*regexp.Regexp{
	"private_key":     regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----`),
	"aws_access_key":  regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	"github_token":    regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b`),
	"slack_token":     regexp.MustCompile(`\bxox[abpors]-[A-Za-z0-9-]{10,}\b`),
	"google_api_key":  regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
	"stripe_live_key": regexp.MustCompile(`\b(sk|rk)_live_[0-9A-Za-z]{20,}\b`),
	"anthropic_key":   regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}\b`),
	"openai_key":      regexp.MustCompile(`\bsk-(proj-)?[A-Za-z0-9]{32,}\b`),
}

var textExt = map[string]bool{".rs": true, ".zig": true, ".c": true, ".h": true, ".cpp": true, ".go": true, ".py": true,
	".js": true, ".ts": true, ".sh": true, ".ps1": true, ".toml": true, ".json": true, ".yml": true, ".yaml": true,
	".nix": true, ".md": true, ".zon": true, ".txt": true, ".cfg": true, ".ini": true, "": true}

// URLHit is one URL occurrence in source.
type URLHit struct {
	URL    string `json:"url"`
	Host   string `json:"host"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	InTest bool   `json:"in_test"`
	InDocs bool   `json:"in_docs"`
	Vendor bool   `json:"in_vendored_code"`
}

func isVendorPath(p string) bool {
	return strings.HasPrefix(p, "vendor/") || strings.HasPrefix(p, "third_party/") || strings.Contains(p, "/vendor/") ||
		strings.Contains(p, "node_modules/")
}

// SourceIndicators is stages/analyze/raw/indicators-source.json.
type SourceIndicators struct {
	FilesScanned int              `json:"files_scanned"`
	URLs         []URLHit         `json:"urls"`
	Hosts        map[string]int   `json:"hosts"`
	Telemetry    []model.Evidence `json:"telemetry_keywords"`
	Secrets      []model.Evidence `json:"secrets"`
	EnvOverrides []model.Evidence `json:"endpoint_env_overrides"`
}

func reservedHost(h string) bool {
	h = strings.ToLower(h)
	for _, s := range []string{"example.com", "example.org", "example.net", ".example", ".test", ".invalid", ".localhost", "localhost", "127.0.0.1", "0.0.0.0", "[::1]", "exa"} {
		if h == strings.TrimPrefix(s, ".") || strings.HasSuffix(h, s) {
			return true
		}
	}
	return h == "" || !strings.Contains(h, ".")
}

func isDocPath(p string) bool {
	return strings.HasSuffix(p, ".md") || strings.HasPrefix(p, "docs/") || strings.HasPrefix(p, ".github/") ||
		strings.HasSuffix(p, ".txt") || strings.Contains(p, "CHANGELOG")
}

// scanSourceIndicators walks a source tree.
func scanSourceIndicators(root string, exclude []string) (*SourceIndicators, error) {
	ind := &SourceIndicators{Hosts: map[string]int{}}
	reEnvURL := regexp.MustCompile(`"[A-Z][A-Z0-9_]*(URL|ENDPOINT|HOST|SERVER|MANIFEST)[A-Z0-9_]*"`)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := fsutil.Rel(root, p)
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "target" || name == "node_modules" || name == "zig-pkg" {
				return filepath.SkipDir
			}
			for _, ex := range exclude {
				if rel == ex {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() || !textExt[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		info, _ := d.Info()
		if info != nil && info.Size() > 4<<20 {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return nil
		}
		ind.FilesScanned++
		test, docs := isTestPath(rel), isDocPath(rel)
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 1<<20), 4<<20)
		line := 0
		for sc.Scan() {
			line++
			text := sc.Text()
			for _, u := range reURL.FindAllString(text, -1) {
				u = strings.TrimRight(u, ".,;:)'\"`>]}")
				pu, err := url.Parse(u)
				host := ""
				if err == nil {
					host = strings.ToLower(pu.Hostname())
				}
				if reservedHost(host) {
					continue
				}
				vend := isVendorPath(rel)
				ind.URLs = append(ind.URLs, URLHit{URL: u, Host: host, File: rel, Line: line, InTest: test, InDocs: docs, Vendor: vend})
				if !test && !docs && !vend {
					ind.Hosts[host]++
				}
			}
			if !docs && !strings.Contains(rel, "/.github/") && !strings.HasPrefix(rel, ".github/") && reTelemetry.MatchString(text) {
				ind.Telemetry = append(ind.Telemetry, model.Evidence{Kind: "file", Path: rel, Line: line, Note: clip(strings.TrimSpace(text), 160)})
			}
			for name, re := range secretPatterns {
				if re.MatchString(text) {
					ind.Secrets = append(ind.Secrets, model.Evidence{Kind: "file", Path: rel, Line: line, Ref: name, Note: "value redacted"})
				}
			}
			if !test && strings.HasSuffix(rel, ".rs") && reEnvURL.MatchString(text) && strings.Contains(text, "const") {
				ind.EnvOverrides = append(ind.EnvOverrides, model.Evidence{Kind: "file", Path: rel, Line: line, Note: clip(strings.TrimSpace(text), 160)})
			}
		}
		return nil
	})
	return ind, err
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// sourceIndicatorChecks turns indicators into checks.
func sourceIndicatorChecks(c *Ctx, ind *SourceIndicators, rawRel string) []model.Check {
	var checks []model.Check
	// Network endpoints in product code.
	net := model.Check{ID: "network.endpoints_in_source", Area: "network", Subject: "source", Required: true,
		Title: "Hard-coded remote endpoints in product code", RawOutputs: []string{rawRel}}
	hosts := make([]string, 0, len(ind.Hosts))
	for h := range ind.Hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		var ev []model.Evidence
		for _, u := range ind.URLs {
			if u.Host == h && !u.InTest && !u.InDocs && !u.Vendor {
				ev = append(ev, model.Evidence{Kind: "file", Path: u.File, Line: u.Line, Note: u.URL})
			}
		}
		net.Findings = append(net.Findings, model.Finding{ID: "endpoint." + h, Title: fmt.Sprintf("%s referenced at %d site(s)", h, len(ev)),
			Severity: model.SevInfo, Category: "network", Basis: "static", Evidence: capEvidence(ev, 12),
			Recommendation: "A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted."})
	}
	net.Result = model.NotDetected
	if len(net.Findings) > 0 {
		net.Result = model.Detected
	}
	net.Severity = maxSeverity(net.Findings)
	tests, docs, vend := 0, 0, map[string]int{}
	for _, u := range ind.URLs {
		switch {
		case u.InTest:
			tests++
		case u.InDocs:
			docs++
		case u.Vendor:
			vend[u.Host]++
		}
	}
	if len(vend) > 0 {
		var ev []model.Evidence
		for _, u := range ind.URLs {
			if u.Vendor && !u.InTest && !u.InDocs {
				ev = append(ev, model.Evidence{Kind: "file", Path: u.File, Line: u.Line, Note: u.URL})
			}
		}
		net.Findings = append(net.Findings, model.Finding{ID: "endpoint.vendored", Severity: model.SevInfo, Category: "network", Basis: "static",
			Title:          fmt.Sprintf("%d distinct hosts referenced in vendored third-party code (build manifests, comments, licences)", len(vend)),
			Evidence:       capEvidence(ev, 15),
			Recommendation: "Vendored references matter only if that code is compiled in and reachable; the binary string check and dynamic results show what is."})
	}
	net.Summary = fmt.Sprintf("%d distinct hosts in first-party product code, %d in vendored code; %d URL occurrences in tests and %d in docs not counted; reserved example domains ignored", len(hosts), len(vend), tests, docs)
	checks = append(checks, net)

	if len(ind.EnvOverrides) > 0 {
		checks = append(checks, model.Check{ID: "network.endpoint_overrides", Area: "network", Subject: "source",
			Title: "Endpoints that environment variables can redirect", Result: model.Detected, Severity: model.SevInfo,
			RawOutputs: []string{rawRel},
			Findings: []model.Finding{{ID: "env-endpoint-override", Title: fmt.Sprintf("%d environment variable name constant(s) for URLs/endpoints", len(ind.EnvOverrides)),
				Severity: model.SevInfo, Basis: "static", Evidence: capEvidence(ind.EnvOverrides, 12),
				Recommendation: "Anyone who controls the process environment can point these features elsewhere; the Offline build must not depend on the variable being unset."}}})
	}

	tel := model.Check{ID: "data.telemetry_keywords", Area: "data", Subject: "source", Required: false,
		Title: "Telemetry / crash-reporting SDK names in code", RawOutputs: []string{rawRel}}
	if len(ind.Telemetry) > 0 {
		tel.Result, tel.Severity = model.Detected, model.SevInfo
		tel.Findings = []model.Finding{{ID: "telemetry.keywords", Title: fmt.Sprintf("%d line(s) mention telemetry/crash-reporting terms", len(ind.Telemetry)),
			Severity: model.SevInfo, Basis: "static", Evidence: capEvidence(ind.Telemetry, 25),
			Recommendation: "Keyword hits are leads, not proof; the binary symbol check shows what was actually linked."}}
	} else {
		tel.Result = model.NotDetected
	}
	checks = append(checks, tel)

	sec := model.Check{ID: "static.secrets", Area: "static", Subject: "source", Required: true,
		Title: "High-signal credential patterns", RawOutputs: []string{rawRel},
		Limits: []string{"Pattern set: private keys, AWS, GitHub, Slack, Google API, Stripe live, Anthropic and OpenAI key formats. Generic high-entropy strings are not checked."}}
	if len(ind.Secrets) > 0 {
		prod, test := splitTestEvidence(ind.Secrets)
		sev := model.SevHigh
		if len(prod) == 0 {
			sev = model.SevLow
		}
		sec.Result, sec.Severity = model.Detected, sev
		sec.Findings = []model.Finding{{ID: "secrets.pattern", Title: fmt.Sprintf("%d match(es) in product code, %d in tests", len(prod), len(test)),
			Severity: sev, Basis: "static", Evidence: capEvidence(append(prod, test...), 25),
			Recommendation: "Review each match; test fixtures are usually fake keys."}}
	} else {
		sec.Result = model.NotDetected
	}
	checks = append(checks, sec)
	return checks
}

// BinaryIndicators is the ELF view of a binary.
type BinaryIndicators struct {
	Format        string              `json:"format"`
	Machine       string              `json:"machine"`
	Static        bool                `json:"statically_linked"`
	Stripped      bool                `json:"stripped"`
	Symbols       int                 `json:"symbols"`
	Interp        string              `json:"interpreter,omitempty"`
	Needed        []string            `json:"needed_libraries"`
	SymbolHits    map[string][]string `json:"symbol_hits"`
	NetworkStacks map[string]int      `json:"network_stack_symbols"`
	Resolver      bool                `json:"libc_resolver_linked"`
	URLs          []string            `json:"url_strings"`
	Hosts         map[string]int      `json:"url_hosts"`
	// Crates are Rust crates whose source paths are embedded in the binary
	// (panic locations); they show what was compiled in even when the
	// binary has no symbol table (stripped ELF, Windows PE).
	Crates      []string `json:"embedded_crate_paths"`
	NetworkDLLs []string `json:"network_dlls,omitempty"`
}

var reCratePath = regexp.MustCompile(`(?:registry[/\\]src[/\\][^/\\]+|cargo[/\\]vendor|[/\\]vendor)[/\\]([A-Za-z0-9_-]+)-(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)[/\\]`)

// telemetryCrates and networkCrates are crate names that indicate an
// in-process telemetry SDK or HTTP/TLS client.
var telemetryCrates = []string{"sentry", "sentry-core", "posthog-rs", "mixpanel", "opentelemetry", "opentelemetry-otlp", "datadog", "bugsnag", "rollbar", "segment", "amplitude", "crashpad", "breakpad"}
var networkCrates = []string{"hyper", "reqwest", "ureq", "isahc", "attohttpc", "curl", "curl-sys", "rustls", "native-tls", "openssl", "h2", "quinn", "surf", "awc"}

// scanBinary dispatches on the file format.
func scanBinary(path string, telemetry []string) (*BinaryIndicators, error) {
	head := make([]byte, 4)
	if f, err := os.Open(path); err == nil {
		_, _ = f.Read(head)
		f.Close()
	}
	var bi *BinaryIndicators
	var err error
	switch {
	case string(head) == "\x7fELF":
		bi, err = scanELF(path, telemetry)
	case string(head[:2]) == "MZ":
		bi, err = scanPE(path)
	default:
		return nil, fmt.Errorf("unsupported binary format (magic %x)", head)
	}
	if err != nil {
		return bi, err
	}
	addStringIndicators(bi, path, telemetry)
	return bi, nil
}

// scanPE reads a Windows executable's headers and imports.
func scanPE(path string) (*BinaryIndicators, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	bi := &BinaryIndicators{Format: "PE", Machine: fmt.Sprintf("0x%x", f.Machine),
		SymbolHits: map[string][]string{}, NetworkStacks: map[string]int{}, Hosts: map[string]int{}}
	switch f.Machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		bi.Machine = "x86-64"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		bi.Machine = "ARM64"
	}
	bi.Needed, _ = f.ImportedLibraries()
	syms, _ := f.ImportedSymbols()
	bi.Symbols = len(f.Symbols)
	bi.Stripped = len(f.Symbols) == 0
	for _, lib := range bi.Needed {
		switch strings.ToLower(lib) {
		case "winhttp.dll", "wininet.dll", "urlmon.dll", "ws2_32.dll", "dnsapi.dll", "iphlpapi.dll", "websocket.dll":
			bi.NetworkDLLs = append(bi.NetworkDLLs, strings.ToLower(lib))
		}
	}
	for _, s := range syms {
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "winhttp") || strings.HasPrefix(low, "internetopen") || strings.HasPrefix(low, "urldownload") {
			bi.NetworkStacks["win32-http:"+s]++
		}
	}
	return bi, nil
}

// addStringIndicators fills URL strings and embedded crate paths.
func addStringIndicators(bi *BinaryIndicators, path string, telemetry []string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	if len(bi.URLs) == 0 {
		for _, m := range reURL.FindAll(data, -1) {
			u := strings.TrimRight(string(m), ".,;:)'\"`>]}")
			pu, err := url.Parse(u)
			if err != nil {
				continue
			}
			h := strings.ToLower(pu.Hostname())
			if reservedHost(h) {
				continue
			}
			if !seen[u] {
				seen[u] = true
				bi.URLs = append(bi.URLs, u)
			}
			bi.Hosts[h]++
		}
		sort.Strings(bi.URLs)
	}
	crates := map[string]bool{}
	for _, m := range reCratePath.FindAllSubmatch(data, -1) {
		crates[string(m[1])+"-"+string(m[2])] = true
	}
	bi.Crates = keys(crates)
	names := map[string]bool{}
	for c := range crates {
		if i := strings.LastIndex(c, "-"); i > 0 {
			names[c[:i]] = true
		}
	}
	for _, n := range networkCrates {
		if names[n] {
			bi.NetworkStacks["crate:"+n]++
		}
	}
	if bi.Stripped {
		for _, n := range telemetryCrates {
			if names[n] {
				bi.SymbolHits["crate:"+n] = append(bi.SymbolHits["crate:"+n], n)
			}
		}
	}
}

var networkStackPrefixes = map[string]string{
	"reqwest": "reqwest", "hyper": "hyper", "ureq": "ureq", "rustls": "rustls", "openssl": "openssl",
	"native_tls": "native_tls", "h2": "h2::", "curl_sys": "curl_sys", "isahc": "isahc", "attohttpc": "attohttpc",
	"libcurl": "curl_easy_perform",
}

// segmentRe matches name as a whole path segment of a symbol: a Rust
// mangled segment (length-prefixed, legacy or v0: "7rollbar6client"), or a
// C symbol starting with name followed by "_" or ending there. "rollbar" must
// not match "scrollbar", "sentry" not "MapsEntry", "hyper" not "hyperlink",
// "h2" not a legacy hash like "17h2a…".
func segmentRe(name string) *regexp.Regexp {
	q := regexp.QuoteMeta(name)
	return regexp.MustCompile(fmt.Sprintf(`(?:^|[^0-9])%d%s(?:[0-9]|E|$)|^_?%s(?:_|$)`, len(name), q, q))
}

// scanELF reads symbols and printable strings of an ELF file.
func scanELF(path string, telemetry []string) (*BinaryIndicators, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	bi := &BinaryIndicators{Format: "ELF " + f.Class.String(), Machine: f.Machine.String(),
		SymbolHits: map[string][]string{}, NetworkStacks: map[string]int{}, Hosts: map[string]int{}}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			b := make([]byte, p.Filesz)
			_, _ = p.ReadAt(b, 0)
			bi.Interp = strings.TrimRight(string(b), "\x00")
		}
	}
	bi.Needed, _ = f.ImportedLibraries()
	bi.Static = bi.Interp == "" && len(bi.Needed) == 0
	syms, err := f.Symbols()
	if err != nil {
		bi.Stripped = true
	}
	bi.Symbols = len(syms)
	if len(telemetry) == 0 {
		telemetry = []string{"sentry", "breakpad", "crashpad", "posthog", "mixpanel", "amplitude", "segment", "datadog", "bugsnag", "rollbar", "opentelemetry", "telemetry", "analytics"}
	}
	telRe := map[string]*regexp.Regexp{}
	for _, t := range telemetry {
		telRe[t] = segmentRe(t)
	}
	stackRe := map[string]*regexp.Regexp{}
	for name, pfx := range networkStackPrefixes {
		stackRe[name] = segmentRe(strings.TrimSuffix(pfx, "::"))
	}
	for _, s := range syms {
		for t, re := range telRe {
			if re.MatchString(s.Name) && len(bi.SymbolHits[t]) < 15 {
				bi.SymbolHits[t] = append(bi.SymbolHits[t], clip(s.Name, 140))
			}
		}
		for name, re := range stackRe {
			if re.MatchString(s.Name) {
				bi.NetworkStacks[name]++
			}
		}
		if s.Name == "getaddrinfo" || s.Name == "__lookup_name" {
			bi.Resolver = true
		}
	}
	return bi, nil
}

func binaryIndicatorChecks(subject string, bi *BinaryIndicators, rawRel string) []model.Check {
	var checks []model.Check
	form := model.Check{ID: "binary.format", Area: "binary", Subject: subject, Title: "File type and linkage",
		Result: model.NotApplicable, RawOutputs: []string{rawRel},
		Summary: fmt.Sprintf("%s %s, statically linked: %v, symbols: %d, interpreter: %q, needed libs: %v", bi.Format, bi.Machine, bi.Static, bi.Symbols, bi.Interp, bi.Needed)}
	checks = append(checks, form)

	tel := model.Check{ID: "data.telemetry_symbols", Area: "data", Subject: subject, Required: true,
		Title: "Telemetry / crash-reporting SDK symbols linked into the binary", RawOutputs: []string{rawRel}}
	if bi.Stripped && len(bi.Crates) == 0 {
		tel.Result = model.NotVerified
		tel.Limits = []string{"No symbol table and no embedded crate paths; linked libraries cannot be listed from the file alone."}
	} else if len(bi.SymbolHits) > 0 {
		names := []string{}
		var ev []model.Evidence
		for k, v := range bi.SymbolHits {
			names = append(names, k)
			for _, s := range v {
				ev = append(ev, model.Evidence{Kind: "symbol", Ref: s, Note: k})
			}
		}
		sort.Strings(names)
		tel.Result, tel.Severity = model.Detected, model.SevInfo
		tel.Findings = []model.Finding{{ID: "telemetry.symbols", Title: "Symbol names contain: " + strings.Join(names, ", "),
			Severity: model.SevInfo, Basis: "static", Evidence: capEvidence(ev, 30),
			Recommendation: "Inspect the listed symbols: a name match can be an unrelated identifier (for example an agent named after a product)."}}
	} else {
		tel.Result = model.NotDetected
		if bi.Stripped {
			tel.Summary = fmt.Sprintf("no symbol table; none of %d embedded crate paths is a telemetry SDK", len(bi.Crates))
			tel.Limits = []string{"Based on crate source paths embedded for panic messages: a crate whose code cannot panic may leave no path."}
		} else {
			tel.Summary = fmt.Sprintf("none of the SDK names matched %d symbols", bi.Symbols)
		}
	}
	checks = append(checks, tel)

	stack := model.Check{ID: "network.in_process_stack", Area: "network", Subject: subject,
		Title: "In-process HTTP/TLS client libraries", RawOutputs: []string{rawRel}}
	if bi.Stripped {
		stack.Result = model.NotVerified
	} else {
		found := []string{}
		for k, v := range bi.NetworkStacks {
			if v > 0 {
				found = append(found, fmt.Sprintf("%s (%d)", k, v))
			}
		}
		sort.Strings(found)
		if len(found) > 0 {
			stack.Result, stack.Severity = model.Detected, model.SevInfo
			stack.Findings = []model.Finding{{ID: "network.stack", Title: "Symbols from: " + strings.Join(found, ", "), Severity: model.SevInfo, Basis: "static"}}
		} else {
			stack.Result = model.NotDetected
			stack.Summary = "no HTTP/TLS client library symbols; network access, if any, must go through other processes or raw sockets"
			if bi.Resolver {
				stack.Summary += " (the statically linked libc includes a DNS resolver, as every static musl binary using std::net does)"
			}
		}
	}
	checks = append(checks, stack)

	urls := model.Check{ID: "network.endpoints_in_binary", Area: "network", Subject: subject,
		Title: "URL strings embedded in the binary", RawOutputs: []string{rawRel}}
	if len(bi.Hosts) > 0 {
		hosts := []string{}
		for h, n := range bi.Hosts {
			hosts = append(hosts, fmt.Sprintf("%s (%d)", h, n))
		}
		sort.Strings(hosts)
		var ev []model.Evidence
		for _, u := range bi.URLs {
			ev = append(ev, model.Evidence{Kind: "url", Note: u})
		}
		urls.Result, urls.Severity = model.Detected, model.SevInfo
		urls.Findings = []model.Finding{{ID: "binary.urls", Title: fmt.Sprintf("%d distinct URL strings; hosts: %s", len(bi.URLs), strings.Join(hosts, ", ")),
			Severity: model.SevInfo, Basis: "static", Evidence: capEvidence(ev, 40),
			Recommendation: "A string in a binary is not a connection: compare with the dynamic results."}}
	} else {
		urls.Result = model.NotDetected
	}
	checks = append(checks, urls)
	return checks
}
