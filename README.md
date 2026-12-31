# OpenGuard

> Inspect before you trust. Harden before you distribute.

OpenGuard takes one specific version of a piece of open-source software, and
then:

- pins it to an exact commit and file hash;
- analyses the source, its dependencies and the released binary;
- records what the original actually does on the network, on disk and with
  processes, in an isolated sandbox;
- applies a small, reviewed patch set for a policy profile (for example
  *Offline*);
- rebuilds it from source with no network;
- re-checks the result side by side with the original;
- writes down everything: what was checked, with which tool version and
  database date, what was found, what was changed, what could not be checked.

The goal is that anyone can see how a particular binary was analysed,
changed and built, what is still unknown, and redo it.

OpenGuard is **not** an antivirus, a certification or a guarantee. A clean
result means a check ran and found nothing under recorded conditions. It is
never a promise of safety. See [Limits](#limits).

**Status: v0.1 (MVP).** One complete reference recipe:
[Herdr 0.9.5, Offline profile, linux/aarch64](recipes/herdr/0.9.5/).

[한국어 안내](README.ko.md)

## What you get

For each run, a directory under `work/runs/` holding every raw tool output,
plus:

| File | What it is |
|---|---|
| `SECURITY_REPORT.md` | Human-readable report: gate status, changes, original-vs-build comparison, all checks and findings with evidence, tools and conditions, limits |
| `report.json` | The same, for machines ([schema](schemas/report.schema.json)) |
| `NETWORK_REPORT.json` | Every observed egress attempt and socket, split into *the program itself* and *workloads it runs* |
| `bundle/<name>/` | Built file, LICENSE, THIRD_PARTY_NOTICES, PATCHES.diff, patched source tarball, BUILD.md and build inputs, SBOMs, reports, unsigned provenance statement, SHA256SUMS |
| `run.json` | Digest of every input (recipe, patches, source, images, dependencies) and output, plus every container invocation with its isolation settings |

And a static catalog site (`openguard catalog build`) that shows the
status, gate, review date and reports of each entry, in English and Korean
(`/` and `/ko/`). Binaries are linked only after a recorded human review.

## Quick start

Requirements: Docker (Docker Desktop on macOS/Windows, or Docker Engine on
Linux), Go ≥ 1.23, git, and about 5 GB of disk space for images and caches.
After building a new builder or observer image, OpenGuard keeps the previous
one and removes older ones.

```sh
go build -o bin/ ./cmd/...                               # openguard and og-observe
./bin/openguard doctor                                   # is isolation available?
./bin/openguard validate recipes/herdr/0.9.5
./bin/openguard run recipes/herdr/0.9.5 --target linux/aarch64 --profile offline
./bin/openguard catalog add work/runs/herdr-0.9.5-offline-linux-aarch64/<run-id>
./bin/openguard catalog build && open site/index.html
```

Locally, use the target that matches your Docker host's architecture
(emulated builds are very slow). The other targets run in CI:
the **Pipeline** workflow builds linux/x86_64 (plus a Rocky Linux 8.10 VM),
linux/aarch64 and windows/x86_64 on disposable GitHub-hosted runners and
uploads the reports and bundles as workflow artifacts. The Windows target
only runs on a disposable VM (see
[docs/architecture.md](docs/architecture.md#windows-host-executor)).

When upstream releases a new version (the **Upstream monitor** workflow
opens an issue), start the next recipe from the reviewed one:

```sh
./bin/openguard recipe port recipes/herdr/0.9.5 0.9.6    # writes recipes/herdr/0.9.6 and PORT.md
```

On first use, the scanner images are pulled and the OSV and ClamAV
databases are downloaded. Only those download containers get network
access, and they never see project data.

Run a single stage again on an existing run:

```sh
./bin/openguard stage verify --run work/runs/herdr-0.9.5-offline-linux-aarch64/<run-id>
```

The public catalog at <https://openguard.euiyun.com> is generated from the
committed `catalog/` directory. A maintainer deploys it by hand:

```sh
./bin/openguard catalog build --base-url https://openguard.euiyun.com
npx wrangler deploy        # static-assets Worker, see wrangler.jsonc
```

### Publishing a build

Binaries are published only as GitHub releases of this repository (tags like
`herdr-v0.9.5-og.1`), and only the exact bundles a CI run produced:

1. Run the **Pipeline** workflow on `main` with `attest: true`. Its separate
   signing job attests the programs in the bundles.
2. A person reviews each target's report, patches and residual risks, and
   commits `catalog/reviews/<entry>/<run-id>.yaml` with `decision: approved`
   and `download_url: https://github.com/geniuskey/openguard/releases/tag/<tag>`
   (see [catalog/README.md](catalog/README.md)).
3. Run the **Release** workflow with the Pipeline run ID and the tag. It
   checks the run, every bundle's checksums, attestation, gate and review
   file, then signs the archives and creates the release as a draft.
   A person checks the draft and publishes it.
4. Rebuild and deploy the catalog so the entries show the download link.

## How it works

```
collect ─► analyze ─► harden ─► fetch ─► build ─► observe ─► verify ─► report ─► bundle
 pin       source,    reviewed  deps     no-net   original   expect-   gate      licences,
 commit,   deps,      patches   only,    rebuild  and build  ations,   hold/     notices,
 tag,      upstream   only      pinned            in each    compare   ready     source, sums
 assets    binary                                 environment
```

One run is one target platform (`linux/x86_64`, `linux/aarch64`,
`windows/x86_64`). The catalog is separate and updated by hand.

- **Recipes** (`recipes/<program>/<version>/recipe.yaml`) are the reviewed,
  declarative description of one version: upstream pins, the builder, the
  patch series per profile, the policy decision for each item with source
  evidence, the dynamic scenario and its expectations.
  [Schema](schemas/recipe.schema.json).
- **The engine** (`cmd/openguard`, Go, one static binary) runs every untrusted
  step in a throw-away container with no network, all capabilities dropped, a
  read-only root filesystem and resource limits. Existing tools do the
  scanning: Syft (SBOM), OSV-Scanner (known vulnerabilities, offline
  database), Semgrep (local rules only, metrics off) and ClamAV. A recording
  observer runs the dynamic analysis.
- **The dynamic observer** runs the original and the build in every
  environment of the target (Ubuntu 22.04, RHEL 8.10, Debian 12, a Rocky
  Linux 8.10 VM, Windows). It replaces `curl`, `wget`, `ssh` and the networked
  `git` subcommands with shims that record who tried what, then refuse, and
  records socket calls (`strace` on Linux, Windows Filtering Platform audit
  events on Windows). Attempts are attributed either to the program
  itself or to the shells and agents it hosts. Positive controls in each
  recipe prove the observer can see the original's traffic, so a clean result
  for the hardened build means something.
- **The gate** can only say `hold` or `ready_for_review`. Anything failed,
  unverified, high-severity or unreviewed keeps it on `hold`. Publication
  always needs a person.

The rules behind these decisions (which programs, what may be changed, when
a result counts, who publishes): [docs/how-it-works.md](docs/how-it-works.md).
Details: [docs/architecture.md](docs/architecture.md). Plan and roadmap:
[docs/development-plan.md](docs/development-plan.md). Policies and profiles:
[docs/policies.md](docs/policies.md).

## Limits

- No guarantee of absence of malware, vulnerabilities or data leaks, and no
  statement about fitness for any organisation's use. Using a build at work
  still requires your organisation's own approval process.
- Profiles (Original Analysis, Privacy, Offline, Hardened) describe intent and
  what was verified. They are not security grades.
- Only the platform in the recipe is covered. Other OS/architecture
  combinations are separate builds with separate results.
- Dynamic analysis observes the scripted scenario only.
- Isolation is container-based. On Docker Desktop the containers run in a
  Linux VM separate from the host, but they share that VM's kernel.
- Byte-for-byte reproducible builds are claimed only where two runs were
  actually compared and matched.
- OpenGuard builds are not official releases of the upstream projects and
  must not be presented as such.

## Privacy of OpenGuard itself

OpenGuard sends no telemetry. It uploads nothing to analysis services, and
results stay in your work directory. Network use is limited to cloning the
pinned upstream commit, downloading the pinned release asset, pulling pinned
container images, fetching dependencies during the build's fetch step, and
refreshing the OSV and ClamAV databases. The run record lists each of these.

## Name

"OpenGuard" is a working name. Other security projects use the same name, so
trademark and confusion risk must be reviewed before any global public launch.

## Licence

OpenGuard is MIT-licensed ([LICENSE](LICENSE)). Software analysed or rebuilt
with it keeps its own licence. Every bundle carries the upstream licence,
third-party notices and the corresponding source of its changes.
