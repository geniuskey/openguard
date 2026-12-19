# Architecture

## Components

| Component | Where | Role |
|---|---|---|
| **Engine** | `cmd/openguard`, `internal/` | Go CLI. Loads recipes, runs stages, writes evidence, reports and bundles |
| **Recipes** | `recipes/<program>/<version>/` | Reviewed, declarative description of one upstream version and its profiles |
| **Sandbox** | `internal/sandbox` | Runs every untrusted step in a throw-away container with deny-first defaults |
| **Observer** | `sandbox/observer/` | Container image for dynamic analysis: strace plus recording egress shims |
| **Scanners** | pinned images (`internal/pipeline/tools.go`) | Syft, OSV-Scanner, Semgrep (local rules in `rules/semgrep/`), ClamAV |
| **Catalog** | `internal/catalog`, `catalog/` | Records of finished runs, human review files, static site generator |
| **Schemas** | `schemas/` | JSON Schemas for recipes, reports, run manifests and catalog records |

## Language choice

The engine is written in **Go**:

- **One static binary, no runtime.** It runs on air-gapped machines and in CI
  without an interpreter or package downloads, and cross-compiles for
  linux/macOS/windows on amd64/arm64.
- **Ecosystem fit.** Syft, OSV-Scanner and Trivy are Go tools, so a later
  in-process integration stays possible. In v0.1 they run as pinned
  containers anyway.
- **The standard library covers the needs:** SHA-256, tar/gzip/zip, ELF
  parsing (`debug/elf`, memory-safe, used to read untrusted binaries without
  executing them), JSON, HTTP and HTML templates. The only third-party
  dependency is `gopkg.in/yaml.v3`.

Alternatives considered: Python is quicker to prototype but needs a runtime
and dependency management on every analysis host. Rust gives the same
single-binary benefit but slows iteration on what is mostly orchestration.

## Pipeline

Each stage reads only what earlier stages wrote to the run directory and
writes its own outputs plus `checks.json`. Stages can be re-run alone
(`openguard stage <name> --run <dir>`).

| Stage | Network | Executes untrusted code? | Output |
|---|---|---|---|
| collect | host: `git ls-remote`, shallow fetch of the pinned commit, asset download | no (git hooks disabled; files are hashed and read, never run) | `inputs/source`, `inputs/release/*`, `stages/collect/record.json` |
| analyze | scanners: none. DB refresh containers: yes, with a dummy input only | release binary, in the observer only | SBOM, OSV, Semgrep, ClamAV, ELF and indicator outputs; original dynamic observation |
| harden | none | no (`git apply --check` then `git apply`) | patched source copy, `PATCHES.diff`, static guard results |
| build | fetch container: yes, downloads only (`cargo vendor --locked`, hash-pinned `zig fetch`). Build container: **none** | yes, inside the build container | built artifact, toolchain record, unit test log, licence inventory |
| verify | none | built artifact, in the observer only | ClamAV/ELF/SBOM of the build, Semgrep of the patched source, hardened dynamic observation, expectations, comparison |
| report | none | no | `report.json`, `SECURITY_REPORT.md`, `NETWORK_REPORT.json`, distribution gate |
| bundle | none | no | distribution bundle with `SHA256SUMS` and an unsigned provenance statement |

`openguard catalog add|build` is separate and is never run by `run`.

## Isolation

Every container is started by `internal/sandbox` with:

```
--network none            (unless the stage is a declared download step)
--cap-drop ALL --security-opt no-new-privileges
--read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=…   (exec only for build scratch)
--user 1000:1000 --pids-limit … --memory … --memory-swap … --cpus …
--init --rm --label openguard=1
```

Only the directories a step needs are mounted, read-only where possible.
The host home directory, the repository and the Docker socket are never
mounted. `openguard doctor` checks that a `--network none` container has
nothing but loopback: no other interface up, and no IPv4 route or
non-loopback IPv6 route. If that check fails, `analyze`, `build` and
`verify` are not run, and the run is reported as not verified.

**Strength and limits.** On Docker Desktop (macOS/Windows), containers run in
a Linux VM, which separates them from the host OS. Containers share that VM's
kernel with each other and with anything else running in Docker Desktop. On a
Linux host, containers share the host kernel. Container isolation is weaker
than a dedicated VM per run, and the report says so. The planned v0.2
analysis workers use one disposable VM per run (Firecracker / Lima / Hyper-V
per target OS).

**Separation of duties.** The engine has no publish command and needs no
token or key. Signing and publishing happen elsewhere, by a person, with
separate credentials.

## Dynamic observation

The observer container runs the recipe's `scripts/dynamic.sh`:

1. Network tools (`curl`, `wget`, `ssh`, `scp`, `sftp`, `nc`, `ncat`,
   `telnet`) are replaced on `PATH` by `egress-shim`. It records the argument
   list, the current scenario phase and the process ancestry, then exits with
   an error. The tool never runs.
2. `git` is replaced by `git-shim`, which refuses and records
   `clone/fetch/pull/push/ls-remote` and forwards local subcommands to the
   real git.
3. Every process runs under `strace -f`, which records `execve`, `connect`,
   `bind`, `listen`, `sendto` and `sendmsg`. Any direct `AF_INET`/`AF_INET6`
   socket call is caught this way, including from code that doesn't use
   the tools above.
4. `/proc/net/*` and `ps` snapshots record listeners and processes.
   Files changed under the fresh `HOME` are listed at the end.

The engine parses this into `observation.json`. Each attempt is attributed:

- **self**: the program under test started the tool (its direct parent is one
  of the recipe's `self_binaries`);
- **workload**: a shell, agent or plugin running inside the program did.

Each attempt gets a **trigger** from its phase: *automatic* (startup/idle),
*user* (an explicit command) or *workload*.

The sandbox has no network, so every attempt fails. Reports say "attempted",
never "connected". What the request would have sent is inferred from the
argument list only.

**Expectations** in the recipe turn observations into pass/fail statements:
`attempts` / `no_attempts` (filtered by subject, origin, phases and an argv
substring) and `output_contains` (a scenario step's output). Each negative
expectation on the hardened build is paired with a positive control on the
original.

## Results vocabulary

| Check result | Meaning |
|---|---|
| `detected` | The check found what its title describes |
| `not_detected` | The check ran and found nothing (not a guarantee) |
| `failed` | The check could not complete |
| `not_verified` | The check was not run, or its preconditions were missing |
| `not_applicable` | Inventory, or not relevant to this subject |

Policy item status: `applied`, `not_applied` (with reason), `not_verified`,
`failed`, `exception` (needs owner, reason, scope and expiry).
Static and dynamic verification of each item are reported separately.

## Distribution gate

`report` computes the gate. It is `hold` if any of these is true:

- a stage failed or did not run;
- a required check on the build, the source or provenance is `failed` or
  `not_verified`;
- a high or critical finding is unpatched and not covered by an unexpired
  exception;
- a policy item is `failed` or `not_verified`;
- no licence/trademark review is recorded in the recipe;
- the recipe's review date has passed.

Otherwise the gate is `ready_for_review`. It is never `approved`: approval
is a human review file in the catalog.

## Traceability

`run.json` records the digest of every input: recipe, patches, upstream
commit, source tree, release asset, builder Dockerfile, dependency tree and
observer image. It also records the images used, every container invocation
with its network mode, mounts and limits, and every output digest. Two runs
can be compared input by input. Bit-for-bit equality of outputs is
reported only when it was actually observed.

## Data formats

- `schemas/recipe.schema.json`: `openguard.recipe/v1`
- `schemas/report.schema.json`: `openguard.report/v1`
- `schemas/run.schema.json`: `openguard.run/v1`
- `schemas/catalog-record.schema.json`: `openguard.catalog-record/v1`

Reports carry no presentation markup. The Markdown report and the catalog
site are both rendered from `report.json`.
