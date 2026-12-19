# Development plan

## Where v0.1 stood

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
| Traceability across repeated runs | linux/aarch64: byte-identical builds (`038cd8a1…f0ef`) in every run compared, locally and on a GitHub arm64 runner. linux/x86_64 and windows/x86_64 are not yet byte-reproducible (see Platforms); every run still records its inputs and the hash of what it analysed |
| Publication | **Not done, by design.** Needs human review, licence and trademark confirmation, and explicit approval |

## Platforms (v0.2)

| Target | Build | Observed in | Where it runs |
|---|---|---|---|
| linux/x86_64 | static musl, container | Ubuntu 22.04, RHEL 8.10 (UBI), Debian 12 containers; Rocky Linux 8.10 KVM guest | GitHub `ubuntu-24.04` runner |
| linux/aarch64 | static musl, container | Ubuntu 22.04, RHEL 8.10 (UBI), Debian 12 containers | GitHub `ubuntu-24.04-arm` runner, or any arm64 Docker host (the v0.1 runs used Docker Desktop on macOS) |
| windows/x86_64 | MSVC, static CRT, upstream's signed ConPTY files next to `herdr.exe` | the disposable Windows Server 2022 VM itself | GitHub `windows-2022` runner (`OPENGUARD_EPHEMERAL_HOST=1`) |

Herdr's static musl binaries do not depend on the distribution's C library,
so Ubuntu 22.04 and RHEL 8.10 differ mainly in what the program runs
(shells, git) and, for RHEL, in the 4.18 kernel, which the Rocky Linux VM
covers on x86_64. There is no aarch64 VM environment yet: GitHub's arm64
runners do not offer KVM.

Reproducibility so far (2026-12-19), compared run by run:

- **linux/aarch64:** `038cd8a1…f0ef` in every run compared, both locally
  (Docker Desktop) and on GitHub's arm64 runner.
- **linux/x86_64:** `6db53ea8…3121` in five of six CI runs. The other run,
  from the same inputs, produced `6509954d…8a96`.
  - The file size is the same, and 1,624 bytes differ.
  - The only differences are the numbers in Zig's anonymous symbol names
    (`__anon_768259` against `__anon_768261`).
  - The likely cause is that the Zig compiler numbers these symbols in a
    different order between runs. That has not been confirmed.
  - The next things to try are a single-threaded Zig build, or stripping
    those local symbols.
- **windows/x86_64:** every CI run produced a different `herdr.exe`
  (`3236a93e…`, `bd8519e7…`, `1d2e054c…`, `33cd0375…`, `68fcb6c3…`).
  - The likely causes are MSVC linker timestamps and debug paths, plus the
    same Zig symbol naming.
  - The next thing to try is `/Brepro` with a path-independent PDB.

Until repeat runs match, reports for x86_64 and Windows claim traceability
only: pinned inputs, a recorded build, and the hash of the file actually
analysed and shipped. They do not claim a byte-for-byte reproducible build.

Windows desktop editions (10/11) are not covered: the CI VM runs Windows
Server 2022. Interactive TUI use on Windows (the ConPTY path) is exercised
only through panes started by the headless server.

## Isolation environments

| Environment | Status | Use |
|---|---|---|
| Docker Desktop (macOS/Windows host), Linux containers | Used for local runs | Linux analysis and builds. Separate VM from the host, shared kernel between containers |
| Docker Engine on a disposable CI runner | **Used in CI (v0.2)** | Linux analysis, builds and observation. Containers share the runner's kernel; the runner is destroyed after the job |
| QEMU/KVM guest without a network device | **Used in CI (v0.2)** for Rocky Linux 8.10 | Kernel-level coverage of the RHEL 8 line |
| Disposable Windows VM with Windows Firewall outbound Block and audit logging | **Used in CI (v0.2)** | Windows builds and observation |
| Controlled egress network (sink DNS/HTTP that records requests, never forwards) | Planned | Observe request contents (headers, paths) without reaching the internet |

Never run analysis on a daily-use PC that has access to company networks,
real accounts or personal files. `doctor` refuses container stages when
isolation can't be shown, and the host executor refuses to run anywhere but
a disposable VM it has checked.

## Version management

- **No fork.** Each upstream version gets its own recipe directory
  (`recipes/herdr/0.9.5/`) with the reviewed patch series. A reviewed
  directory is not edited again; the next version is a new directory, and
  the diff between the two shows what changed in the port.
- `openguard recipe port recipes/herdr/0.9.5 0.9.6` copies the directory,
  pins the new tag, commit and release digests, replays every patch with
  `git apply --check`, re-checks the static guards and lists every evidence
  line for review in `PORT.md`. It never edits a patch.
- Only stable upstream releases are followed; previews are ignored. The
  newest stable version is the one maintained; older entries stay in the
  catalog as superseded. A release that fixes a security problem is ported
  first, and affected builds are revoked.
- The daily **Upstream monitor** workflow opens an issue for each new stable
  release with the port command. It changes nothing by itself.
- Builds are named `<distribution> <upstream version>-og.<n>`; `n` increases
  when the recipe changes for the same upstream version.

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

### v0.2: platforms and automation (in progress)
- Recipes with several targets: linux/x86_64, linux/aarch64, windows/x86_64.
  Observation in Ubuntu 22.04, RHEL 8.10, Debian 12 and a Rocky Linux 8.10
  VM; Windows build and observation on a firewalled disposable VM.
- CI pipeline on GitHub-hosted runners, separated provenance signing,
  upstream release monitor, `recipe port`.
- Still open: file and registry capture on Windows (Sysmon/ETW).
- Controlled egress network that captures DNS, TLS SNI and HTTP request
  metadata, so reports can show exactly what would have been sent.
- Drive the interactive TUI under a pseudo-terminal. Run longer idle windows
  for periodic timers (or accelerate time).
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
