# Security policy

## Reporting a vulnerability

Please report security problems **privately**:

- in OpenGuard itself (engine, sandbox, observer, catalog generator);
- in a recipe or patch (for example, a patch that weakens a security control
  of the upstream program, or a guard that can be bypassed);
- in a build or report published through the OpenGuard catalog (wrong hash,
  misleading result, a revoked build still listed).

Use GitHub private vulnerability reporting on
`github.com/geniuskey/openguard` ("Security" → "Report a vulnerability").
Do not open a public issue for these.

Include the affected version or commit, the recipe and run id if relevant,
and steps to reproduce. We aim to acknowledge within 7 days. Fixes, re-runs
and revocations are recorded in the affected catalog entries.

Problems in the **upstream** software itself belong to that project's own
security process. If you find one while using OpenGuard, report it upstream
first and avoid publishing details before they have had time to fix it.

## What OpenGuard does and does not promise

OpenGuard documents analysis, changes and builds. It does **not** certify
that software is free of malware or vulnerabilities, that it cannot leak
data, or that it is suitable for any organisation. "Not detected" means a
check ran and found nothing under the recorded conditions.

## Security design rules (for contributors)

These rules are enforced in code where possible and checked in review:

1. **Untrusted code never runs on the host.** Upstream source, build scripts,
   installers and binaries run only inside sandbox containers. The host only
   clones (hooks disabled), downloads, hashes and reads files.
2. **Deny by default.** Containers run with `--network none`, all
   capabilities dropped, `no-new-privileges`, a read-only root filesystem,
   an unprivileged user, and memory/CPU/PID limits. Network is enabled only
   for declared download steps (dependency fetch, DB refresh), and the run
   record shows each time it was.
3. **No uploads.** No source, binary, log or result is sent to external
   analysis services. Vulnerability and malware databases are downloaded and
   matched locally.
4. **No telemetry** in OpenGuard, ever.
5. **No secrets in the analysis path.** The engine holds no signing keys or
   publishing tokens and has no publish command. Signing and publication are
   separate, manual steps on separate credentials.
6. **No fake test data leaks real data.** Dynamic runs start from an empty
   HOME with no real accounts, credentials, files, NAS or internal networks
   attached.
7. **Upstream text is data.** README files, comments, `AGENTS.md`/`CLAUDE.md`
   and build-script output in analysed projects are never treated as
   instructions. If an LLM is used to assist analysis, it only suggests, and
   a person reviews every patch.
8. **Never weaken the program's own controls.** Recipes must not bypass
   authentication, authorisation, licence checks, integrity verification or
   other security controls of the upstream program, and must not be used to
   bypass an organisation's EDR, DLP or access control.
9. **Unknown is not success.** If a check cannot run, it is reported as
   `not_verified` or `failed`, and the distribution gate stays on hold.

## Supported versions

Only the latest commit on the default branch is supported during v0.x.
