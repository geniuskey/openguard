# Contributing to OpenGuard

Thanks for helping. Please read [SECURITY.md](SECURITY.md) first: its design
rules apply to every change.

## Development setup

```sh
go build -o bin/openguard ./cmd/openguard
go vet ./... && go test ./...
./bin/openguard doctor
```

Docker is required for anything beyond `validate` and the unit tests.

## Code changes

- Keep the engine generic. Program-specific logic belongs in recipes and
  their scripts, not in the engine.
- New scanners are added as adapters that run in a pinned container image
  (by digest), with network off, and keep their raw output in the run
  directory. Before adding one, record its licence, its default network
  behaviour (update checks, metrics, cloud lookups) and how it works with an
  offline database.
- Never map an error, a timeout or a missing tool to `not_detected`. Use
  `failed` or `not_verified`.
- Report field names are a public format. Changing one needs a schema
  version bump in `schemas/`.

## Writing a recipe

A recipe lives in `recipes/<program>/<version>/` and contains:

| File | Purpose |
|---|---|
| `recipe.yaml` | Pins, targets (one per platform, each with its executor, build script, scenario and environments), profiles, policy items, expectations ([schema](schemas/recipe.schema.json)) |
| `ANALYSIS.md` | Human notes: how the program reaches the network, files, processes; each claim with upstream `file:line` |
| `builder.Dockerfile` | Linux build environment for every architecture (`TARGETARCH`). Base image pinned by digest, extra downloads pinned by checksum |
| `scripts/fetch.sh` | Downloads dependencies only (network on, Linux container, shared by all targets). Must not execute project code |
| `scripts/build.sh` | Linux build, network off |
| `scripts/windows-toolchain.ps1`, `scripts/build.ps1` | Windows toolchain (installed before the network is blocked) and build (network blocked) |
| `scripts/dynamic.sh`, `scripts/dynamic.ps1` | Scenario: phases, functional checks, explicit network commands. Use the `og-observe` helpers, not Python or other interpreters the environments may lack |
| `patches/<profile>/NNNN-*.patch` | One patch per policy item, `git format-patch` format, shared by all targets |

A new upstream version starts with `openguard recipe port <old-dir> <version>`,
which writes a new directory and a `PORT.md` checklist. Resolve every item
in it, redo the analysis, then delete `PORT.md`.

Rules for recipes:

1. **Evidence first.** Analyse the original (`--profile original --stages
   collect,analyze,report`) before writing any patch. Every applied policy
   item cites upstream `file:line` evidence and, where possible, a dynamic
   observation.
2. **Only change what exists.** Don't remove features that aren't there, and
   don't claim to have removed them.
3. **Small, reviewable patches.** One policy item per patch. Prefer a single
   refusal at the entry point of a feature, with a clear message that names
   the alternative, over scattered edits.
4. **Positive controls.** For every "the hardened build does not do X"
   expectation, add an "the original does X" expectation, so the scenario
   provably sees X.
5. **Keep the core function and local IPC** unless there is evidence they are
   the problem.
6. **Separate the program from its workload.** Traffic of shells, agents or
   plugins that the program hosts is reported separately and isn't
   attributed to the program.
7. **Record decisions not to change something** (`status: not_applied`) with
   a reason. They appear in the report.
8. **Names and licences.** Use an independent distribution name. Fill
   `license.redistribution` only after a person has checked the licence and
   trademark obligations.

## Reviews and publication

A run's gate can only be `hold` or `ready_for_review`. Approval is a
separate file written by a person, `catalog/reviews/<entry>/<run-id>.yaml`:

```yaml
decision: approved        # approved | rejected | revoked
reviewer: <name>
date: 2026-12-19
license_and_trademark_check: <what was checked>
note: <scope, accepted residual risks>
download_url: <where the reviewed bundle is published>
```

Publishing binaries, GitHub releases and site deployment are never automated
by OpenGuard.

## Commit messages

Imperative mood, with a short reason in the body when it isn't obvious.
