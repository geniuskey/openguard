# Development plan

## Where v0.1 stands

| Work order item | State in v0.1 |
|---|---|
| Repository survey | The repository started empty. Engine, docs, schemas, rules and the Herdr recipe were created from scratch |
| Docs (README, SECURITY, CONTRIBUTING, LICENSE, architecture, plan) | Done |
| Schemas for recipe, report, run manifest, catalog record | Done (`schemas/`) |
| Local CLI | Done: `doctor`, `validate`, `run`, `stage`, `catalog add/build` |
| Herdr original analysis | Done: `recipes/herdr/0.9.5/ANALYSIS.md`, plus each run's analyze stage |
| Offline recipe with evidence-based patches | Done: 6 patches, 4 documented "not applied" decisions |
| Isolated build | Done: Docker, network off, pinned toolchain |
| Verification (static and dynamic, original vs build) | Done for linux/aarch64 |
| Bundle with licences, notices, patches, source, BUILD.md, SBOM, SHA256SUMS | Done (unsigned) |
| Test catalog | Done: static site generated locally, not deployed |
| Traceability across repeated runs | Three recorded runs (20261219T012024Z, …012649Z, …013146Z) from the same pinned inputs built byte-identical binaries (sha256 `038cd8a1…f0ef`), including after an unrelated change to the builder image. Observed on one host only; not tested on a second machine |
| Publication | **Not done, by design.** Needs human review, licence and trademark confirmation, and explicit approval |

## MVP target and why

**Herdr 0.9.5, linux/aarch64 (musl, static), Offline profile.**

The work order suggested looking at Windows first, after checking upstream
support and the available isolation. Findings:

- Upstream ships `herdr-windows-x86_64.zip`, so Windows is supported.
- The analysis host is macOS arm64 with Docker Desktop. It has no Windows VM,
  and Docker Desktop on macOS cannot run Windows containers. x86_64 emulation
  of a Windows guest is not available here.
- Docker Desktop provides Linux containers on aarch64, inside a VM separate
  from the host. Upstream publishes `herdr-linux-aarch64`, built for
  `aarch64-unknown-linux-musl` by its release workflow, so the MVP can compare
  the exact upstream file with an OpenGuard rebuild of the same target.

So the MVP runs end to end on the platform where isolation actually
exists, and Windows is the first follow-up target (see v0.2). The Windows code
paths that matter for an Offline profile were still read and noted: the
PowerShell `-ExecutionPolicy Bypass` installer used by self-update, WMI and
WinRT notifications. The OG-OFF-02 refusal sits in the platform-independent
`self_update` function, which also covers the Windows installer path. That
coverage is a static argument until a Windows run verifies it.

## Isolation environments

| Environment | Status | Use |
|---|---|---|
| Docker Desktop (macOS/Windows host), Linux containers | **Used in v0.1** | Linux analysis and builds. Separate VM from the host, shared kernel between containers |
| Docker Engine on a dedicated Linux host | Supported by the same code | Containers share the host kernel; use a dedicated machine with no access to internal networks |
| One disposable VM per run (Firecracker or Lima on Linux/macOS) | Planned v0.2 | Stronger boundary for dynamic analysis of untrusted binaries |
| Windows VM per run (Hyper-V or a cloud Windows worker) with Sysmon / Procmon and an internal-only network | Planned v0.2 | Windows dynamic analysis and builds |
| Controlled egress network (sink DNS/HTTP that records requests, never forwards) | Planned v0.2 | Observe request contents (headers, paths) without reaching the internet |

Never run analysis on a daily-use PC that has access to company networks,
real accounts or personal files. `doctor` refuses dynamic analysis and builds
when isolation can't be shown.

## Tool decisions (v0.1)

| Need | Tool | Mode | Licence | Network behaviour handled |
|---|---|---|---|---|
| SBOM | Syft 1.58 | container, `--network none` | Apache-2.0 | update check disabled |
| Known vulnerabilities | OSV-Scanner 2.8 | `--offline --offline-vulnerabilities`, local DB | Apache-2.0 | DB refreshed separately with a dummy lockfile. Project data never reaches osv.dev |
| Static patterns | Semgrep CE 1.189 | local rules only | LGPL-2.1 (engine) | `--metrics=off`, version check off, no registry |
| Malware signatures | ClamAV 1.5 | `clamscan` with local DB | GPL-2.0 | `freshclam` in its own container. Scans run without network |
| Binary symbols and strings | built in (`debug/elf`) | host, read-only parse | — | none |
| Endpoint and secret indicators | built in | host, read-only | — | none |
| Process and network observation | strace 6.1 + shims | observer container | LGPL-2.1+ / MIT | n/a |

Deferred: Trivy (overlaps with OSV and Syft for this target), YARA (no curated
rule set chosen yet), tshark (needs the controlled egress network), and
Sysmon/Procmon (Windows workers).

The scanners run as separate containers and are invoked as processes, not
linked. Their licences therefore don't affect OpenGuard's MIT licence, but
bundles never include them.

## Roadmap

Priorities, not dates.

### v0.1: one complete case (this release)
- Herdr 0.9.5 Offline on linux/aarch64: collect → analyze → harden → build
  → verify → report → bundle, local catalog.

### v0.2: stronger dynamic analysis
- Per-run disposable VM workers. Windows worker with Sysmon/ETW, file,
  registry and process capture.
- Controlled egress network that captures DNS, TLS SNI and HTTP request
  metadata, so reports can show exactly what would have been sent.
- Drive the interactive TUI under a pseudo-terminal. Run longer idle windows
  for periodic timers (or accelerate time).
- Run the Herdr recipe for windows/x86_64.
- Signed tag/commit verification, GitHub artifact attestation checks.

### v0.3: more recipes, public catalog, provenance
- Second and third recipes (ideally a Node/Electron app and a Python CLI, to
  test the recipe model's generality).
- Licence text extraction for non-Cargo components (Zig/C vendored code).
- Signed bundles (Sigstore keyless or an offline key held outside the analysis
  path) and SLSA provenance from a separate build worker.
- Publish the static catalog after trademark/name review.

### v0.4: monitoring
- Watch upstream releases and OSV/RustSec advisories for every catalog
  entry, re-run, and mark entries stale, revoked or superseded.
- Expiry of review dates and exceptions enforced in the catalog.

### v1.0
- Policy profiles as reusable building blocks, community recipe contributions
  with review workflow, multi-platform build and verification.
- Optional local LLM to assist analysis (suggestions only; every patch reviewed
  by a person; upstream text never executed as instructions).

## Open questions for a human

1. **Name.** "OpenGuard" collides with existing security projects. Pick or
   confirm the name before any public launch.
2. **Herdr redistribution.** Apache-2.0 allows modified redistribution with
   notices, but the name "Herdr" is not licensed. Before publishing a binary,
   ask the Herdr project about naming (`openguard-herdr` is the current
   placeholder), and confirm the licences of the vendored Zig/C components.
3. **Remote attach (OG-OFF-04).** It is verified statically only. Decide
   whether to add an SSH test target to the scenario or to accept this item
   with an exception.
4. **Hosting.** `openguard.euiyun.com` as a static site. Decide whether
   binaries are hosted there, on GitHub Releases, or not at all (reports only).
