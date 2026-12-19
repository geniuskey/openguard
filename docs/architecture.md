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
(`openguard stage <name> --run <dir>`), also on another machine: that is
how a Windows build is made (see below).

A run is for one **target platform** of a recipe (`--target linux/x86_64`,
`linux/aarch64` or `windows/x86_64`). Each target has its own build, its own
report and its own catalog entry.

| Stage | Network | Executes untrusted code? | Output |
|---|---|---|---|
| collect | host: `git ls-remote`, shallow fetch of the pinned commit, asset downloads | no (git hooks disabled; files are hashed and read, never run; zip archives are unpacked as non-executable data with path checks) | `inputs/source`, `inputs/release/*`, `inputs/extra/*`, `stages/collect/record.json` |
| analyze | scanners: none. DB refresh containers: yes, with a dummy input only | no | SBOM, OSV, Semgrep, ClamAV, ELF/PE and indicator outputs for the source and the upstream build |
| harden | none | no (`git apply --check` then `git apply`) | patched source copy, `PATCHES.diff`, static guard results |
| fetch | fetch container only: downloads (`cargo vendor --locked`, hash-pinned `zig fetch`) | no project code | dependency cache shared by all targets, keyed by lockfile and fetch inputs |
| build | **none** (container `--network none`, or a firewalled Windows VM) | yes, inside the build sandbox | built artifact (and files shipped with it), toolchain record, unit test log, licence inventory |
| observe | **none** | the upstream build and the new build, in each environment of the target | one `observation.json` per environment and subject |
| verify | none | no | ClamAV/ELF/PE/SBOM of the build, Semgrep of the patched source, expectations per environment, comparison |
| report | none | no | `report.json`, `SECURITY_REPORT.md`, `NETWORK_REPORT.json`, distribution gate |
| bundle | none | no | distribution bundle with `SHA256SUMS` and an unsigned provenance statement |

`openguard catalog add|build` is separate and is never run by `run`.

## Targets and environments

| Target | Build | Observed in |
|---|---|---|
| linux/x86_64 | container, `rust:1.96.1` image for amd64, static musl binary | Ubuntu 22.04, RHEL 8.10 (UBI 8.10), Debian 12 containers; Rocky Linux 8.10 KVM guest |
| linux/aarch64 | container, `rust:1.96.1` image for arm64, static musl binary | Ubuntu 22.04, RHEL 8.10 (UBI 8.10), Debian 12 containers |
| windows/x86_64 | disposable Windows Server 2022 VM (GitHub `windows-2022` runner), MSVC, static CRT | the same VM |

**Containers cover user space, not kernels.** A container uses the host's
kernel, so the Ubuntu 22.04 and RHEL 8.10 containers test those
distributions' libraries, shells and git, not their kernels. The Rocky
Linux 8.10 guest (the RHEL 8 kernel line, 4.18) covers that kernel for
x86_64. Rocky Linux is rebuilt from RHEL sources; it is not Red Hat's own
build, and the report says so.

The first environment of a target is its **primary** one: the upstream build
is observed there too, and the original/build comparison is made there.
Every expectation about the build is checked in every environment; the
report keeps the result per environment and a policy item takes the worst.

## Isolation

### Containers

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
non-loopback IPv6 route. If that check fails, stages that use containers
are not run, and the run is reported as not verified.

On Docker Desktop (macOS/Windows), containers run in a Linux VM, which
separates them from the host OS. On a Linux host (CI runners), containers
share the host kernel. Container isolation is weaker than a VM per run, and
the report says which applied.

### Linux VM (rocky-8.10-vm)

`sandbox/vm/prepare-rocky.sh` turns the official Rocky Linux 8.10 cloud
image (pinned by SHA-256) into an observation image once, with network,
installing only distribution packages (strace, git) and a boot-time runner.
Each observation then boots a throwaway copy-on-write overlay under QEMU/KVM
with **no network device at all**. The program, scenario and observer go in
on a read-only raw disk (a tar archive); results come back as a tar archive
on a second raw disk, which the engine unpacks as data (no links, devices or
`..`, size-limited). No host directory is shared with the guest.

### Windows (host executor)

Windows programs cannot run in the Linux containers, so a Windows target is
built and observed directly on a disposable VM: the GitHub `windows-2022`
runner, which exists for one job and is then destroyed. Nothing of the
user's is on it.

1. The pinned toolchain is installed while the network is open
   (`windows-toolchain.ps1`: rustup toolchain, Zig archive checked against
   its published SHA-256). No project code runs before step 2.
2. `sandbox/windows/isolate.ps1` turns every firewall profile on with
   outbound **Block**, disables every existing outbound allow rule, and
   allows outbound traffic only for:
   - the CI runner's own processes (`Runner.*`);
   - GitHub's job daemon (`provjobd`);
   - the cloud VM agent;
   - DNS from the DNS client service.

   The runner and GitHub's agents need this access to stay in contact
   with GitHub.
   - Microsoft Defender's cloud lookups and automatic sample submission
     are turned off, so no analysed file is uploaded anywhere.
   - The work directories are excluded from Defender's real-time
     scanning. With the network blocked, each new executable from the
     build otherwise waits for a cloud verdict that never arrives.
   - Two CI builds stalled until this was in place. A diagnostic run
     (`windows-isolation-diagnostic.yml`) showed that the runner itself
     stays connected through the block. It turns on auditing of
   process creation (4688, with command lines) and of Windows Filtering
   Platform connections (5156 permitted, 5157 blocked), and the DNS client
   log (3006).
3. The engine refuses the host executor unless `OPENGUARD_EPHEMERAL_HOST=1`
   is set (CI only), every firewall profile is on with outbound Block, and
   its own test connections to three addresses fail.
   It runs the same check again after the build and after each
   observation, and rejects the result if the isolation has changed.

Remaining exposure, stated in every Windows report:

- Name lookups through the system resolver reach the runner's DNS server.
  They are logged, not blocked.
- The runner's own processes keep network access.
- The job runs as the runner's administrator account, so the build and
  the program under test run with administrator rights. This setup
  protects against a program's ordinary network behaviour. It does not
  protect against code that deliberately tries to undo the firewall.
  - The re-check after each run catches a change that is still in place.
  - It cannot catch a change that was reverted before the check.
  - The containers on Linux and the VM have no such gap.

The fetch stage runs on Linux; its dependency cache and the patched source
are handed to the Windows job as a workflow artifact, and its digest is
re-checked before the build. The built files come back the same way for
verify, report and bundle, which run on Linux.

### Separation of duties

The engine has no publish command and needs no token or key. In CI the
analysis and build jobs get a read-only token and no secrets. Build
provenance is signed only by a separate job that runs no project code, only
when a person starts the workflow on `main` and asks for it. Publishing
binaries and catalog entries is a human decision with separate credentials.

## Dynamic observation

The recipe's scenario (`dynamic.sh` on Linux, `dynamic.ps1` on Windows)
runs the same phases everywhere. Observation uses one small Go program,
`og-observe` (`cmd/og-observe`), which needs nothing else in the
environment (RHEL 8 has Python 3.6 only; Windows has no POSIX tools):

1. **Shims.** Copies or links of `og-observe` named `curl`, `wget`, `ssh`,
   `scp`, `sftp`, `nc`, `ncat`, `telnet` record the argument list, the
   current scenario phase and the process ancestry, then fail. The real tool
   never runs. Named `git`, it refuses network subcommands
   (`clone/fetch/pull/push/ls-remote/submodule/remote-http*`) and forwards
   local ones to the real git. On Linux the shims come first on `PATH`; on
   Windows they also sit next to the program, because Windows looks in the
   program's own directory first.
   Named `ssh` or `scp`, they make one exception: hosts named
   `*.og-loopback` are **loopback remotes**. The attempt is still recorded
   (outcome `loopback_remote`), and the remote command then runs inside the
   same sandbox the way sshd would run it: through `/bin/sh` (Linux) or
   `cmd.exe` (Windows, as Windows OpenSSH does), in a separate home directory
   per host label, with a clean environment and the standard streams passed
   through; `scp` copies into that home. A label `linux-x86_64` or
   `linux-aarch64` makes `uname` report that platform instead of the real
   one (on Windows those commands run in Git for Windows' MSYS `sh`). This lets a scenario exercise SSH features (herdr's `--remote`
   install and attach) end to end with no network. It is a stand-in, not an
   sshd: no authentication, host keys or SSH protocol are involved,
   another platform is only reported, not emulated, and the remote shares
   the machine's process list (a program that looks for its own running
   processes on the "remote" will find the local ones).
2. **System-level records.** Linux: every process runs under `strace -f`
   (`execve`, `connect`, `bind`, `listen`, `sendto`, `sendmsg`), so a direct
   `AF_INET`/`AF_INET6` socket call is caught even from code that uses no
   tool. Windows: process creation and Filtering Platform events give every
   connection attempt of the program's process tree with its result, and
   the DNS client log gives name lookups.
3. **Snapshots** of listeners (`/proc/net/*`; `Get-NetTCPConnection`,
   named pipes on Windows), processes and memory. Files changed under the
   fresh `HOME` / config directories are listed at the end.
4. Helper commands (`og-observe phase|step|check|find-key`) write the phase
   markers, per-step outputs and functional checks.

The engine parses this into `observation.json`. Each attempt is attributed:

- **self**: the program under test started the tool or opened the
  connection (matched by file name: the recipe's `dynamic.self_names`);
- **workload**: a shell, agent or plugin running inside the program did.

Each attempt gets a **trigger** from its phase: *automatic* (startup/idle),
*user* (an explicit command) or *workload*. Socket and DNS events are
placed in a phase by their time stamps. Loopback connections (local IPC)
are not egress.

Outbound traffic is blocked everywhere, so every attempt fails. Reports say
"attempted", never "connected". What a request would have sent is inferred
from the argument list only.

**Expectations** in the recipe turn observations into pass/fail statements:
`attempts` / `no_attempts` (filtered by subject, origin, phases and an argv
substring) and `output_contains` (a scenario step's output). Each negative
expectation on the hardened build is paired with a positive control on the
original. An expectation can be limited to some platforms.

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
commit, source tree, release asset, extra inputs, builder Dockerfile or
build script, toolchain script, dependency tree, observer image and VM
image. It also records the images used, every container, VM and host
invocation with its network mode, mounts and limits, and every output
digest. Two runs
can be compared input by input. Bit-for-bit equality of outputs is
reported only when it was actually observed.

## Data formats

- `schemas/recipe.schema.json`: `openguard.recipe/v2`
- `schemas/report.schema.json`: `openguard.report/v2`
- `schemas/run.schema.json`: `openguard.run/v2`
- `schemas/catalog-record.schema.json`: `openguard.catalog-record/v2`

Reports carry no presentation markup. The Markdown report and the catalog
site are both rendered from `report.json`.
