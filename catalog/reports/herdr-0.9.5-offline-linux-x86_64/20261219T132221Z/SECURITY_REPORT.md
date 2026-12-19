# OpenGuard security report: Herdr 0.9.5 — Offline profile — linux/x86_64

> This report records what was checked, how, and what was found. It does not certify the software as safe, free of malware or vulnerabilities, leak-proof, or fit for any organisation's use. "Not detected" means a check ran and found nothing; it is not a guarantee. Profiles are not official security grades.

| | |
|---|---|
| Distribution gate | **READY_FOR_REVIEW** |
| Build name | openguard-herdr |
| Upstream | https://github.com/herdrdev/herdr, tag `v0.9.5` → commit `2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01` (tag signature: none) |
| Upstream licence | Apache-2.0 |
| This build | `herdr` sha256 `6db53ea80b047ad7c05f90aa6222a720c33646c62bb5b34a03e25dc111293121` (29959592 bytes) |
| Upstream release asset | `herdr-linux-x86_64` sha256 `14d9e8bc8b4a9e0118d77c32266f76d461f09b40342eb23752960bd89f59929d` (30285672 bytes) |
| Run | `20261219T132221Z`, engine openguard 0.1.0-dev, generated 2026-12-19T13:40:33Z |
| Recipe | `recipes/herdr/0.9.5/recipe.yaml` sha256 `8be65213f48d4c36` |

**Why the gate says ready_for_review:**

- human review of this report, the patches and the residual risks has not been recorded (required before any publication)

## 1. What this build changes

Herdr makes no network request of its own. Background version and agent-manifest checks are off, and the commands that would download from herdr.dev, GitHub or Homebrew refuse with an explanation. Terminal management, the local IPC sockets and SSH remote attach to a host the user names are kept. Programs that users run inside panes (shells, coding agents) are not restricted by this build.

| ID | Item | Status | Static check | Dynamic check | Patches |
|---|---|---|---|---|---|
| OG-OFF-00 | Identify the build as unofficial | **applied** | verified | verified | `0001-og-off-00-build-notice.patch` |
| OG-OFF-01 | Background version check and agent-manifest refresh disabled | **applied** | not_applicable | verified | `0002-og-off-01-background-checks.patch` |
| OG-OFF-02 | Self-update refused | **applied** | verified | verified | `0003-og-off-02-self-update.patch` |
| OG-OFF-03 | Agent-detection manifest downloads refused | **applied** | verified | verified | `0004-og-off-03-agent-manifests.patch` |
| OG-OFF-04 | Remote attach does not download release binaries | **applied** | verified | verified | `0005-og-off-04-remote-asset-download.patch` |
| OG-OFF-05 | Plugin install/update from GitHub refused | **applied** | verified | verified | `0006-og-off-05-github-plugin-install.patch` |
| OG-OFF-N1 | Telemetry and crash reporting | **not_applied** | not_applicable | not_applicable |  |
| OG-OFF-N2 | SSH remote attach | **not_applied** | not_applicable | not_applicable |  |
| OG-OFF-N3 | Local IPC sockets | **not_applied** | not_applicable | not_applicable |  |
| OG-OFF-N4 | Agent integrations write into other tools' config files | **not_applied** | not_applicable | not_applicable |  |

**OG-OFF-00 — Identify the build as unofficial** (applied)

- Reason: A modified build must not be mistaken for an official Herdr release (Apache-2.0 §4(b), trademark caution).
- Verification: hardened-version-notice: held

**OG-OFF-01 — Background version check and agent-manifest refresh disabled** (applied)

- Reason: At start and every 30 minutes the server fetches https://herdr.dev/latest.json (or the Homebrew formula API) and https://herdr.dev/agent-detection/index.toml plus per-agent manifests without user action. Observed dynamically in the upstream build. The manifests change how agents are detected at run time (remote configuration).
- Evidence: `src/app/mod.rs:85` AppPolicy::PRODUCTION background_updates: true
- Evidence: `src/app/mod.rs:101` AppPolicy::HANDOFF_REPLACEMENT background_updates: true
- Evidence: `src/app/mod.rs:42` AUTO_UPDATE_CHECK_INTERVAL = 30 min
- Evidence: `src/app/mod.rs:591` version check thread spawned at startup
- Evidence: `src/app/mod.rs:599` manifest check thread spawned at startup
- Evidence: `src/config/model.rs:43` update.version_check defaults to true
- Evidence: `src/config/model.rs:44` update.manifest_check defaults to true
- Evidence: `src/update.rs:25` STABLE_UPDATE_MANIFEST_URL
- Evidence: `src/detect/manifest_update.rs:16` DEFAULT_CATALOG_URL
- Feature impact: No update notices or release notes; agent-detection rules are those built into this binary.
- Alternative for users: Upstream users can already set [update] version_check = false and manifest_check = false; this build enforces it regardless of config.
- Verification: original-background-contacts-herdr-dev: held; hardened-no-background-egress: held

**OG-OFF-02 — Self-update refused** (applied)

- Reason: `herdr update` (and `herdr update channel set`) downloads an upstream binary and replaces the running one; on Windows it runs a bundled PowerShell installer with -ExecutionPolicy Bypass. That would silently swap this reviewed build for an unreviewed one.
- Evidence: `src/update.rs:2109` self_update
- Evidence: `src/update.rs:645` curl download of the release asset
- Evidence: `src/update.rs:756` Windows: powershell -ExecutionPolicy Bypass installer
- Evidence: `src/cli.rs:219` channel set calls self_update
- Evidence: `src/update.rs:336` fetch_json_manifest (shared by update checks)
- Evidence: `src/update.rs:579` check_homebrew_latest
- Feature impact: The binary cannot update itself.
- Alternative for users: Replace the file with a newer reviewed build (see SHA256SUMS of that build).
- Verification: original-update-contacts-herdr-dev: held; hardened-update-no-egress: held; hardened-update-refuses: held

**OG-OFF-03 — Agent-detection manifest downloads refused** (applied)

- Reason: The manual command `herdr server update-agent-manifests` reaches the same download path as the background refresh.
- Evidence: `src/detect/manifest_update.rs:235` check_and_update
- Evidence: `src/detect/manifest_update.rs:509` fetch_text via curl, overridable by HERDR_AGENT_DETECTION_MANIFEST_CATALOG_URL
- Evidence: `src/cli/server.rs:108` manual command
- Feature impact: New agents or changed agent UIs released after 0.9.5 may be detected less accurately.
- Alternative for users: A newer reviewed build ships newer built-in manifests.
- Verification: original-manifests-contacts-herdr-dev: held; hardened-manifests-no-egress: held; hardened-manifests-refuses: held

**OG-OFF-04 — Remote attach does not download release binaries** (applied)

- Reason: When the remote host lacks a matching herdr and differs in platform, remote attach downloads a release binary listed in herdr.dev/latest.json (SHA-256 check is optional in the code) and installs it on that host over SSH.
- Evidence: `src/remote/attach.rs:1459` Windows remote install downloads when no override package
- Evidence: `src/remote/attach.rs:2446` download_release_asset
- Evidence: `src/remote/attach.rs:2517` remote_release_asset fetches the manifest
- Feature impact: herdr --remote keeps working. A Linux host of the client's own platform is still seeded from the local binary, as upstream does. For any other host, point HERDR_REMOTE_BINARY at the OpenGuard build for that host (the Linux binary, or for a Windows host the bundle's herdr-windows-x86_64.zip) or install herdr there first.
- Alternative for users: HERDR_REMOTE_BINARY=<OpenGuard build for the remote platform> herdr --remote host
- Verification: original-remote-download-contacts-herdr-dev: held; hardened-remote-no-egress: held; hardened-remote-download-refuses: held

**OG-OFF-05 — Plugin install/update from GitHub refused** (applied)

- Reason: `herdr plugin install owner/repo` clones a GitHub repository and the plugin then runs code inside herdr. Downloading code at run time is outside the Offline profile.
- Evidence: `src/cli/plugin.rs:197` plugin_install
- Evidence: `src/cli/plugin.rs:224` plugin_update
- Evidence: `src/cli/plugin.rs:1095` run_git: fetch from github.com
- Feature impact: No installing or updating plugins from GitHub by name.
- Alternative for users: Review a plugin checkout yourself and use `herdr plugin link <path>`.
- Verification: original-plugin-uses-git: held; hardened-plugin-no-egress: held; hardened-plugin-refuses: held

**OG-OFF-N1 — Telemetry and crash reporting** (not_applied)

- Reason: Nothing to remove: no telemetry or crash-reporting code was found in herdr, no SDK symbols are linked, and the binary contains no HTTP/TLS client. The vendored Ghostty tree includes Sentry/Breakpad packages, but they are lazy Zig dependencies the lib-vt build never requests: the build succeeds with the network disabled and without them fetched.
- Evidence: `vendor/libghostty-vt/build.zig.zon:0` sentry and breakpad declared lazy in pkg/*/build.zig.zon

**OG-OFF-N2 — SSH remote attach** (not_applied)

- Reason: Core feature, started only by the user with an explicit host (`--remote`). It connects only to that host, which may be on an internal network.
- Evidence: `src/remote/attach.rs:758` ssh to the user-supplied target

**OG-OFF-N3 — Local IPC sockets** (not_applied)

- Reason: The client/server split and the CLI API depend on two local endpoints in the user's config directory (unix-domain sockets on Linux, named pipes on Windows); no TCP/UDP listener exists (observed).

**OG-OFF-N4 — Agent integrations write into other tools' config files** (not_applied)

- Reason: `herdr integration install` edits hook configuration of Claude Code, Codex and others. It runs only when the user asks and writes local files; documented, not changed.

Feature changes:

- No 'update available' notices or release notes from herdr.dev.
- `herdr update` and `herdr update channel set` refuse; replace the binary with a newer reviewed build instead.
- Agent detection uses the manifests compiled into the binary; `herdr server update-agent-manifests` refuses.
- `herdr plugin install` / `plugin update` from GitHub refuse; `herdr plugin link <path>` for a local checkout works.
- Remote attach no longer downloads a herdr binary for the remote host; install it there yourself or set HERDR_REMOTE_BINARY.
- `herdr --version` prints an extra line identifying this unofficial build.

Constraints of this build:

- Previously cached remote agent-detection manifests in the herdr state directory (from an upstream install) are still read; delete ~/.local/state/herdr/agent-detection to rely only on built-in manifests.
- Shells and coding agents started inside herdr keep whatever network access the system gives them; restrict them with OS or network policy.
- Without self-update, security fixes arrive only as new reviewed builds: watch the catalog entry.
- Each platform is a separate build with its own report; a platform is covered only where its report says so.

## 2. Original vs. this build

Same scenario, same sandbox, same conditions (see §5).

| Aspect | Original (upstream release) | This build |
|---|---|---|
| File ◆ | upstream release, 30285672 bytes, sha256 14d9e8bc8b4a9e01… | OpenGuard build, 29959592 bytes, sha256 6db53ea80b047ad7… |
| Own egress attempts — startup ◆ | curl https://herdr.dev/agent-detection/index.toml ×1; curl https://herdr.dev/latest.json ×1 | none |
| Own egress attempts — idle | none | none |
| Own egress attempts — functional | none | none |
| Own egress attempts — workload | none | none |
| Own egress attempts — cmd-update ◆ | curl https://herdr.dev/latest.json ×1 | none |
| Own egress attempts — cmd-manifests ◆ | curl https://herdr.dev/agent-detection/index.toml ×1 | none |
| Own egress attempts — cmd-plugin ◆ | git git fetch (remote configured in repository) ×1 | none |
| Own egress attempts — cmd-version | none | none |
| Own egress attempts — remote-seed ◆ | curl https://herdr.dev/agent-detection/index.toml ×1; curl https://herdr.dev/latest.json ×1; ssh ssh:same.og-loopback ×13 | ssh ssh:same.og-loopback ×13 |
| Own egress attempts — remote-download ◆ | curl https://herdr.dev/latest.json ×1; ssh ssh:linux-aarch64.og-loopback ×6 | ssh ssh:linux-aarch64.og-loopback ×6 |
| Own egress attempts — remote-override ◆ | curl https://herdr.dev/agent-detection/index.toml ×1; curl https://herdr.dev/latest.json ×1; ssh ssh:linux-aarch64.og-loopback ×12 | ssh ssh:linux-aarch64.og-loopback ×12 |
| Own egress attempts — shutdown | none | none |
| Workload (pane) egress attempts | curl https://workload-probe.openguard.invalid/ ×1 | curl https://workload-probe.openguard.invalid/ ×1 |
| Direct IP sockets opened by the program | 0 | 0 |
| IP listeners | 0 | 0 |
| Local IPC endpoints (unix sockets / named pipes) | 8 | 8 |
| DNS lookups by the program | 0 | 0 |
| Functional checks | 12 passed, 0 failed | 12 passed, 0 failed |
| Server peak memory after idle (kB) ◆ | 17072 | 16872 |
| Files written in fresh HOME ◆ | 8 | 7 |
| Command cmd_update (exit code, first line) ◆ | exit 1: checking stable channel for updates... | exit 1: self-update is disabled in this OpenGuard Offline build of herdr (unofficial; not published by the Herdr proje… |
| Command cmd_manifests (exit code, first line) ◆ | exit 1: openguard-observer: curl blocked (network disabled in analysis sandbox) | exit 1: failed to update agent detection manifests: downloading agent-detection manifests is disabled in this OpenGuar… |
| Command cmd_plugin (exit code, first line) ◆ | exit 1: git failed with status exit status: 128: openguard-observer: git fetch blocked (network disabled in analysis s… | exit 1: installing plugins from GitHub is disabled in this OpenGuard Offline build of herdr (unofficial; not published… |
| Command cmd_version (exit code, first line) | exit 0: herdr 0.9.5 | exit 0: herdr 0.9.5 |
| URL hosts embedded in binary ◆ | dbus.freedesktop.org, formulae.brew.sh, github.com, herdr.dev, json-schema.org, sw.kovidgoyal.net, www.freedesktop.org | dbus.freedesktop.org, github.com, herdr.dev, json-schema.org, sw.kovidgoyal.net, www.freedesktop.org |
| Telemetry SDK symbols | 0 | 0 |

◆ = differs.

## 3. Network

Declared policy for this profile:

- External: none
- Internal network: none
- Local / IPC: unix-domain sockets herdr.sock and herdr-client.sock in the herdr config directory (Linux), named pipes on Windows (client/server and API)
- User-initiated (kept): ssh to the host given with --remote (remote attach); no binary download; git, run by herdr for local repository status and worktrees (local operations); browser opened via xdg-open/open for a link the user clicks

Where the build was observed:

| Environment | Kind | Subjects | Status | Notes |
|---|---|---|---|---|
| ubuntu-22.04 | container | original, hardened | **observed** | Ubuntu 22.04 LTS user space in a container (primary: the upstream build was observed here too) |
| rhel-8.10 | container | hardened | **observed** | Red Hat Enterprise Linux 8.10 user space (Red Hat Universal Base Image 8.10) in a container |
| debian-12 | container | hardened | **observed** | Debian 12 (bookworm) user space in a container |
| rocky-8.10-vm | vm | hardened | **observed** | Rocky Linux 8.10 virtual machine (kernel 4.18, the RHEL 8.10 kernel line), no network |

Expectations checked against each observation:

| Expectation | Subject | Environment | Status | Matching attempts | Meaning |
|---|---|---|---|---|---|
| original-background-contacts-herdr-dev | original | ubuntu-22.04 | **held** | 2 | control: the upstream build contacts herdr.dev on its own at startup |
| original-update-contacts-herdr-dev | original | ubuntu-22.04 | **held** | 1 | control: upstream `herdr update` fetches the release manifest |
| original-manifests-contacts-herdr-dev | original | ubuntu-22.04 | **held** | 1 | control: upstream manifest update fetches the catalog |
| original-plugin-uses-git | original | ubuntu-22.04 | **held** | 1 | control: upstream plugin install runs a networked git command |
| workload-traffic-observed | hardened | ubuntu-22.04 | **held** | 1 | control: traffic from a shell in a pane is seen and attributed to the workload, not to herdr |
| workload-traffic-observed | hardened | rhel-8.10 | **held** | 1 | control: traffic from a shell in a pane is seen and attributed to the workload, not to herdr |
| workload-traffic-observed | hardened | debian-12 | **held** | 1 | control: traffic from a shell in a pane is seen and attributed to the workload, not to herdr |
| workload-traffic-observed | hardened | rocky-8.10-vm | **held** | 1 | control: traffic from a shell in a pane is seen and attributed to the workload, not to herdr |
| hardened-no-background-egress | hardened | ubuntu-22.04 | **held** | 0 | no egress attempt by herdr itself without an explicit network command |
| hardened-no-background-egress | hardened | rhel-8.10 | **held** | 0 | no egress attempt by herdr itself without an explicit network command |
| hardened-no-background-egress | hardened | debian-12 | **held** | 0 | no egress attempt by herdr itself without an explicit network command |
| hardened-no-background-egress | hardened | rocky-8.10-vm | **held** | 0 | no egress attempt by herdr itself without an explicit network command |
| hardened-update-no-egress | hardened | ubuntu-22.04 | **held** | 0 | `herdr update` makes no network attempt |
| hardened-update-no-egress | hardened | rhel-8.10 | **held** | 0 | `herdr update` makes no network attempt |
| hardened-update-no-egress | hardened | debian-12 | **held** | 0 | `herdr update` makes no network attempt |
| hardened-update-no-egress | hardened | rocky-8.10-vm | **held** | 0 | `herdr update` makes no network attempt |
| hardened-update-refuses | hardened | ubuntu-22.04 | **held** | 1 | `herdr update` explains that self-update is disabled |
| hardened-update-refuses | hardened | rhel-8.10 | **held** | 1 | `herdr update` explains that self-update is disabled |
| hardened-update-refuses | hardened | debian-12 | **held** | 1 | `herdr update` explains that self-update is disabled |
| hardened-update-refuses | hardened | rocky-8.10-vm | **held** | 1 | `herdr update` explains that self-update is disabled |
| hardened-manifests-no-egress | hardened | ubuntu-22.04 | **held** | 0 | manifest update makes no network attempt |
| hardened-manifests-no-egress | hardened | rhel-8.10 | **held** | 0 | manifest update makes no network attempt |
| hardened-manifests-no-egress | hardened | debian-12 | **held** | 0 | manifest update makes no network attempt |
| hardened-manifests-no-egress | hardened | rocky-8.10-vm | **held** | 0 | manifest update makes no network attempt |
| hardened-manifests-refuses | hardened | ubuntu-22.04 | **held** | 1 | manifest update explains that downloads are disabled |
| hardened-manifests-refuses | hardened | rhel-8.10 | **held** | 1 | manifest update explains that downloads are disabled |
| hardened-manifests-refuses | hardened | debian-12 | **held** | 1 | manifest update explains that downloads are disabled |
| hardened-manifests-refuses | hardened | rocky-8.10-vm | **held** | 1 | manifest update explains that downloads are disabled |
| hardened-plugin-no-egress | hardened | ubuntu-22.04 | **held** | 0 | plugin install from GitHub makes no network attempt |
| hardened-plugin-no-egress | hardened | rhel-8.10 | **held** | 0 | plugin install from GitHub makes no network attempt |
| hardened-plugin-no-egress | hardened | debian-12 | **held** | 0 | plugin install from GitHub makes no network attempt |
| hardened-plugin-no-egress | hardened | rocky-8.10-vm | **held** | 0 | plugin install from GitHub makes no network attempt |
| hardened-plugin-refuses | hardened | ubuntu-22.04 | **held** | 1 | plugin install explains the local alternative |
| hardened-plugin-refuses | hardened | rhel-8.10 | **held** | 1 | plugin install explains the local alternative |
| hardened-plugin-refuses | hardened | debian-12 | **held** | 1 | plugin install explains the local alternative |
| hardened-plugin-refuses | hardened | rocky-8.10-vm | **held** | 1 | plugin install explains the local alternative |
| original-remote-download-contacts-herdr-dev | original | ubuntu-22.04 | **held** | 1 | control: upstream remote attach to an other-platform host without herdr fetches the release manifest |
| hardened-remote-no-egress | hardened | ubuntu-22.04 | **held** | 0 | remote attach makes no network attempt besides ssh to the host given with --remote (client and remote server alike) |
| hardened-remote-no-egress | hardened | rhel-8.10 | **held** | 0 | remote attach makes no network attempt besides ssh to the host given with --remote (client and remote server alike) |
| hardened-remote-no-egress | hardened | debian-12 | **held** | 0 | remote attach makes no network attempt besides ssh to the host given with --remote (client and remote server alike) |
| hardened-remote-no-egress | hardened | rocky-8.10-vm | **held** | 0 | remote attach makes no network attempt besides ssh to the host given with --remote (client and remote server alike) |
| hardened-remote-download-refuses | hardened | ubuntu-22.04 | **held** | 1 | remote attach to an other-platform host explains that the download is disabled and how to supply a binary |
| hardened-remote-download-refuses | hardened | rhel-8.10 | **held** | 1 | remote attach to an other-platform host explains that the download is disabled and how to supply a binary |
| hardened-remote-download-refuses | hardened | debian-12 | **held** | 1 | remote attach to an other-platform host explains that the download is disabled and how to supply a binary |
| hardened-remote-download-refuses | hardened | rocky-8.10-vm | **held** | 1 | remote attach to an other-platform host explains that the download is disabled and how to supply a binary |
| hardened-version-notice | hardened | ubuntu-22.04 | **held** | 1 | `--version` identifies the build as unofficial |
| hardened-version-notice | hardened | rhel-8.10 | **held** | 1 | `--version` identifies the build as unofficial |
| hardened-version-notice | hardened | debian-12 | **held** | 1 | `--version` identifies the build as unofficial |
| hardened-version-notice | hardened | rocky-8.10-vm | **held** | 1 | `--version` identifies the build as unofficial |

Full per-attempt data: `NETWORK_REPORT.json`.

## 4. Checks

Results: `detected` = the check found what it looks for (read the title), `not_detected` = it ran and found nothing, `failed` / `not_verified` = no conclusion, `not_applicable` = inventory or not relevant.

| Check | Subject | Result | Severity | Summary |
|---|---|---|---|---|
| `provenance.tag` Upstream tag does not resolve to the pinned commit | source | not_detected |  | v0.9.5 -> 2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01 |
| `provenance.commit` Checked-out commit differs from the pinned commit | source | not_detected |  | HEAD = 2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01 |
| `provenance.tag_signature` Upstream tag carries no signature | source | detected | low | 1 finding(s) |
| `provenance.release_asset` Release asset digest differs from the pinned SHA-256 | original | not_detected |  | herdr-linux-x86_64 sha256 14d9e8bc8b4a9e0118d77c32266f76d461f09b40342eb23752960bd89f59929d |
| `provenance.asset_signature` Detached signature / build attestation for the release asset | original | not_verified |  | No signature material is checked by this engine version; the digest is verified against the recipe pin only. |
| `build.reproduce` Isolated build failed | hardened | not_detected |  | herdr sha256 6db53ea80b047ad7c05f90aa6222a720c33646c62bb5b34a03e25dc111293121 (29959592 bytes) in 9m3s |
| `static.secrets` High-signal credential patterns | source | not_detected |  |  |
| `static.semgrep` Code patterns: network tools, shells, privilege, clipboard, env secrets, dynamic loading | source | detected | low | 109 matches across 7 rules; 413 file(s) scanned |
| `harden.static_guards` Patched functions missing their refusal guard | hardened | not_detected |  | 8 guarded function(s) checked |
| `static.semgrep` Code patterns: network tools, shells, privilege, clipboard, env secrets, dynamic loading | hardened | detected | low | 109 matches across 7 rules; 414 file(s) scanned |
| `supply_chain.sbom` Software bill of materials (CycloneDX) | source | not_applicable |  | 421 components map[cargo:294 github:99 other:28] |
| `supply_chain.known_vulnerabilities` Known vulnerabilities in locked dependencies (OSV, offline database) | source | detected | low | 294 locked packages checked, 13 advisories matched |
| `supply_chain.sbom` Software bill of materials (CycloneDX) | original | not_applicable |  | 0 components map[] |
| `supply_chain.sbom` Software bill of materials (CycloneDX) | hardened | not_applicable |  | 0 components map[] |
| `binary.malware_signatures` Known-malware signatures (ClamAV) | source | not_detected |  | no signature matched; files scanned: 2954 |
| `binary.malware_signatures` Known-malware signatures (ClamAV) | original | not_detected |  | no signature matched; files scanned: 1 |
| `binary.format` File type and linkage | original | not_applicable |  | ELF ELFCLASS64 EM_X86_64, statically linked: true, symbols: 54939, interpreter: "", needed libs: [] |
| `binary.malware_signatures` Known-malware signatures (ClamAV) | hardened | not_detected |  | no signature matched; files scanned: 1 |
| `binary.format` File type and linkage | hardened | not_applicable |  | ELF ELFCLASS64 EM_X86_64, statically linked: true, symbols: 54602, interpreter: "", needed libs: [] |
| `network.endpoints_in_source` Hard-coded remote endpoints in product code | source | detected | info | 11 distinct hosts in first-party product code, 105 in vendored code; 22 URL occurrences in tests and 406 in docs not counted; reserved example domains ignored |
| `network.endpoint_overrides` Endpoints that environment variables can redirect | source | detected | info | 1 finding(s) |
| `network.in_process_stack` In-process HTTP/TLS client libraries | original | not_detected |  | no HTTP/TLS client library symbols; network access, if any, must go through other processes or raw sockets (the statically linked libc includes a DNS resolver, as every static musl binary using std::net does) |
| `network.endpoints_in_binary` URL strings embedded in the binary | original | detected | info | 1 finding(s) |
| `network.dynamic_self_egress` Outbound connection attempts by the program itself (observed) | original (ubuntu-22.04) | detected | medium | 7 finding(s) |
| `network.dynamic_workload_egress` Connection attempts by programs run inside the tool (workload, reported separately) | original (ubuntu-22.04) | detected | info | 1 finding(s) |
| `network.dynamic_self_egress` Outbound connection attempts by the program itself (observed) | hardened (ubuntu-22.04) | detected | low | 2 finding(s) |
| `network.dynamic_workload_egress` Connection attempts by programs run inside the tool (workload, reported separately) | hardened (ubuntu-22.04) | detected | info | 1 finding(s) |
| `network.dynamic_self_egress` Outbound connection attempts by the program itself (observed) | hardened (rhel-8.10) | detected | low | 2 finding(s) |
| `network.dynamic_workload_egress` Connection attempts by programs run inside the tool (workload, reported separately) | hardened (rhel-8.10) | detected | info | 1 finding(s) |
| `network.dynamic_self_egress` Outbound connection attempts by the program itself (observed) | hardened (debian-12) | detected | low | 2 finding(s) |
| `network.dynamic_workload_egress` Connection attempts by programs run inside the tool (workload, reported separately) | hardened (debian-12) | detected | info | 1 finding(s) |
| `network.dynamic_self_egress` Outbound connection attempts by the program itself (observed) | hardened (rocky-8.10-vm) | detected | low | 2 finding(s) |
| `network.dynamic_workload_egress` Connection attempts by programs run inside the tool (workload, reported separately) | hardened (rocky-8.10-vm) | detected | info | 1 finding(s) |
| `network.in_process_stack` In-process HTTP/TLS client libraries | hardened | not_detected |  | no HTTP/TLS client library symbols; network access, if any, must go through other processes or raw sockets (the statically linked libc includes a DNS resolver, as every static musl binary using std::net does) |
| `network.endpoints_in_binary` URL strings embedded in the binary | hardened | detected | info | 1 finding(s) |
| `network.expectations` Recipe network expectations violated or unverified | hardened | not_detected |  | 49 of 49 expectations held |
| `data.telemetry_keywords` Telemetry / crash-reporting SDK names in code | source | detected | info | 1 finding(s) |
| `data.telemetry_symbols` Telemetry / crash-reporting SDK symbols linked into the binary | original | not_detected |  | none of the SDK names matched 54939 symbols |
| `data.telemetry_symbols` Telemetry / crash-reporting SDK symbols linked into the binary | hardened | not_detected |  | none of the SDK names matched 54602 symbols |
| `system.processes` Programs started during the scenario | original (ubuntu-22.04) | not_applicable |  | /bin/bash, /bin/sh, /og/bin/herdr, /og/remote/linux-aarch64/fakebin/uname, /og/remote/linux-aarch64/home/.local/bin/herdr, /og/remote/same/home/.local/bin/herdr, /opt/og/shims/curl, /opt/og/shims/git, /opt/og/shims/ssh, … |
| `system.files_written` Files created or modified (fresh HOME) | original (ubuntu-22.04) | not_applicable |  | 1 finding(s) |
| `system.processes` Programs started during the scenario | hardened (ubuntu-22.04) | not_applicable |  | /bin/bash, /bin/sh, /og/bin/herdr, /og/remote/linux-aarch64/fakebin/uname, /og/remote/linux-aarch64/home/.local/bin/herdr, /og/remote/same/home/.local/bin/herdr, /opt/og/shims/curl, /opt/og/shims/ssh, /usr/bin/chmod, /us… |
| `system.files_written` Files created or modified (fresh HOME) | hardened (ubuntu-22.04) | not_applicable |  | 1 finding(s) |
| `system.processes` Programs started during the scenario | hardened (rhel-8.10) | not_applicable |  | /bin/bash, /bin/sh, /og/bin/herdr, /og/remote/linux-aarch64/fakebin/uname, /og/remote/linux-aarch64/home/.local/bin/herdr, /og/remote/same/home/.local/bin/herdr, /opt/og/shims/curl, /opt/og/shims/ssh, /usr/bin/chmod, /us… |
| `system.files_written` Files created or modified (fresh HOME) | hardened (rhel-8.10) | not_applicable |  | 1 finding(s) |
| `system.processes` Programs started during the scenario | hardened (debian-12) | not_applicable |  | /bin/bash, /bin/sh, /og/bin/herdr, /og/remote/linux-aarch64/fakebin/uname, /og/remote/linux-aarch64/home/.local/bin/herdr, /og/remote/same/home/.local/bin/herdr, /opt/og/shims/curl, /opt/og/shims/ssh, /usr/bin/chmod, /us… |
| `system.files_written` Files created or modified (fresh HOME) | hardened (debian-12) | not_applicable |  | 1 finding(s) |
| `system.processes` Programs started during the scenario | hardened (rocky-8.10-vm) | not_applicable |  | /bin/bash, /bin/sh, /og/bin/herdr, /og/shims/curl, /og/shims/ssh, /tmp/og-loopback/linux-aarch64/fakebin/uname, /tmp/og-loopback/linux-aarch64/home/.local/bin/herdr, /tmp/og-loopback/same/home/.local/bin/herdr, /usr/bin/… |
| `system.files_written` Files created or modified (fresh HOME) | hardened (rocky-8.10-vm) | not_applicable |  | 1 finding(s) |
| `remote.listeners` Listening sockets | original (ubuntu-22.04) | not_detected |  | no TCP/UDP listener; 8 local IPC endpoint(s) (unix-domain sockets or named pipes) |
| `remote.listeners` Listening sockets | hardened (ubuntu-22.04) | not_detected |  | no TCP/UDP listener; 8 local IPC endpoint(s) (unix-domain sockets or named pipes) |
| `remote.listeners` Listening sockets | hardened (rhel-8.10) | not_detected |  | no TCP/UDP listener; 8 local IPC endpoint(s) (unix-domain sockets or named pipes) |
| `remote.listeners` Listening sockets | hardened (debian-12) | not_detected |  | no TCP/UDP listener; 8 local IPC endpoint(s) (unix-domain sockets or named pipes) |
| `remote.listeners` Listening sockets | hardened (rocky-8.10-vm) | detected | medium | 1 finding(s) |
| `stability.unit_tests` Upstream unit test failures (modules touched by the patches) | hardened | not_detected |  | 268 passed, 0 failed, 0 ignored |
| `stability.functional` Functional test failures | original (ubuntu-22.04) | not_detected |  | 12 passed, 0 failed |
| `stability.resources` Server memory/threads after idle | original (ubuntu-22.04) | not_applicable |  | peak memory 17072 kB, memory 17072 kB, threads 4 |
| `stability.functional` Functional test failures | hardened (ubuntu-22.04) | not_detected |  | 12 passed, 0 failed |
| `stability.resources` Server memory/threads after idle | hardened (ubuntu-22.04) | not_applicable |  | peak memory 16872 kB, memory 16872 kB, threads 4 |
| `stability.functional` Functional test failures | hardened (rhel-8.10) | not_detected |  | 12 passed, 0 failed |
| `stability.resources` Server memory/threads after idle | hardened (rhel-8.10) | not_applicable |  | peak memory 16872 kB, memory 16872 kB, threads 4 |
| `stability.functional` Functional test failures | hardened (debian-12) | not_detected |  | 12 passed, 0 failed |
| `stability.resources` Server memory/threads after idle | hardened (debian-12) | not_applicable |  | peak memory 16868 kB, memory 16868 kB, threads 4 |
| `stability.functional` Functional test failures | hardened (rocky-8.10-vm) | not_detected |  | 12 passed, 0 failed |
| `stability.resources` Server memory/threads after idle | hardened (rocky-8.10-vm) | not_applicable |  | peak memory 15892 kB, memory 15892 kB, threads 4 |
| `license.inventory` Dependency licenses needing review before redistribution | hardened | detected | medium | 294 crates: (MIT OR Apache-2.0) AND Unicode-3.0 ×1; (MIT OR Apache-2.0) AND Unicode-DFS-2016 ×1; 0BSD ×2; 0BSD OR Apache-2.0 ×1; 0BSD OR MIT OR Apache-2.0 ×1; Apache-2.0 / MIT ×1; Apache-2.0 OR BSL-1.0 ×1; Apache-… |

### Findings

#### `provenance.tag_signature` (source)

- **[low, static]** Release tag v0.9.5 is not signed
  - Recommendation: Provenance rests on the pinned commit id and the asset digest recorded in the recipe, not on a signature.
  - Residual risk: A compromised upstream account could publish a different commit under a new tag; the commit pin protects this recipe but not future versions.

#### `static.semgrep` (source)

- **[info, static]** og.data.clipboard: 13 site(s) in product code, 1 in test code
  - file: `src/platform/linux.rs:925` — requires login
  - file: `src/platform/linux.rs:1811` — requires login
  - file: `src/platform/linux.rs:1942` — requires login
  - file: `src/platform/linux.rs:1943` — requires login
  - file: `src/platform/linux.rs:2069` — requires login
  - file: `src/platform/linux.rs:2121` — requires login
  - file: `src/platform/linux.rs:2122` — requires login
  - file: `src/platform/macos.rs:653` — requires login
  - … 6 more evidence item(s) in report.json
  - Recommendation: Accesses the clipboard ("powershell.exe").
- **[info, static]** og.data.env-read: 12 site(s) in product code, 0 in test code
  - file: `crates/ghostty-vt/build.rs:58` — requires login
  - file: `crates/ghostty-vt/build.rs:85` — requires login
  - file: `crates/ghostty-vt/build.rs:93` — requires login
  - file: `src/client/handshake.rs:36` — requires login
  - file: `src/client/handshake.rs:40` — requires login
  - file: `src/client/image_files.rs:73` — requires login
  - file: `src/detect/manifest_update.rs:502` — requires login
  - file: `src/detect/manifest_update.rs:679` — requires login
  - … 4 more evidence item(s) in report.json
  - Recommendation: Reads environment variable key.
- **[info, static]** og.network.git-subprocess: 16 site(s) in product code, 1 in test code
  - file: `src/app/api.rs:1410` — requires login
  - file: `src/app/api/worktrees.rs:610` — requires login
  - file: `src/app/api/worktrees.rs:962` — requires login
  - file: `src/app/api/worktrees.rs:986` — requires login
  - file: `src/app/git_refresh.rs:299` — requires login
  - file: `src/cli/plugin.rs:1096` — requires login
  - file: `src/cli/plugin.rs:1112` — requires login
  - file: `src/server/notifications.rs:75` — requires login
  - … 9 more evidence item(s) in report.json
  - Recommendation: Starts git; clone/fetch/pull/push reach the network, other subcommands are local.
- **[low, static]** og.network.subprocess-tool: 6 site(s) in product code, 0 in test code
  - file: `src/noninteractive_process.rs:11` — requires login
  - file: `src/platform/windows.rs:714` — requires login
  - file: `src/remote/attach.rs:758` — requires login
  - file: `src/remote/attach.rs:838` — requires login
  - file: `src/remote/attach.rs:844` — requires login
  - file: `src/remote/attach.rs:3050` — requires login
  - Recommendation: Starts a network-capable program ("ssh"); outbound connections may leave through it.
- **[low, static]** og.supply.ps-download-exec: 5 site(s) in product code, 0 in test code
  - file: `scripts/windows_install_conpty_package_test.ps1:12` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:12` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:37` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:37` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:184` — requires login
  - Recommendation: PowerShell downloads content (Invoke-WebRequest / Invoke-RestMethod / DownloadFile).
- **[info, static]** og.supply.ps-execution-policy-bypass: 6 site(s) in product code, 2 in test code
  - file: `scripts/windows_arm64_installer_test.ps1:25` — requires login
  - file: `src/integration/command.rs:15` — requires login
  - file: `src/integration/command.rs:45` — requires login
  - file: `src/remote/attach.rs:1176` — requires login
  - file: `src/sound.rs:188` — requires login
  - file: `src/update.rs:758` — requires login
  - file: `src/integration/tests.rs:25` — [test] requires login
  - file: `src/integration/tests.rs:1267` — [test] requires login
  - Recommendation: Runs PowerShell with -ExecutionPolicy Bypass.
- **[info, static]** og.system.shell-exec: 42 site(s) in product code, 5 in test code
  - file: `src/app/api.rs:2346` — requires login
  - file: `src/app/api.rs:2380` — requires login
  - file: `src/app/api/plugins/runtime.rs:372` — requires login
  - file: `src/app/api/plugins/runtime.rs:396` — requires login
  - file: `src/app/api/plugins/runtime.rs:422` — requires login
  - file: `src/detect/mod.rs:2034` — requires login
  - file: `src/detect/mod.rs:2068` — requires login
  - file: `src/detect/mod.rs:2119` — requires login
  - … 33 more evidence item(s) in report.json
  - Recommendation: Runs a command interpreter ("powershell").
- _Limit:_ 1 file(s) could not be fully parsed (first: Syntax error at line /src/src/client/notifications.rs:74:)

#### `static.semgrep` (hardened)

- **[info, static]** og.data.clipboard: 13 site(s) in product code, 1 in test code
  - file: `src/platform/linux.rs:925` — requires login
  - file: `src/platform/linux.rs:1811` — requires login
  - file: `src/platform/linux.rs:1942` — requires login
  - file: `src/platform/linux.rs:1943` — requires login
  - file: `src/platform/linux.rs:2069` — requires login
  - file: `src/platform/linux.rs:2121` — requires login
  - file: `src/platform/linux.rs:2122` — requires login
  - file: `src/platform/macos.rs:653` — requires login
  - … 6 more evidence item(s) in report.json
  - Recommendation: Accesses the clipboard ("powershell.exe").
- **[info, static]** og.data.env-read: 12 site(s) in product code, 0 in test code
  - file: `crates/ghostty-vt/build.rs:58` — requires login
  - file: `crates/ghostty-vt/build.rs:85` — requires login
  - file: `crates/ghostty-vt/build.rs:93` — requires login
  - file: `src/client/handshake.rs:36` — requires login
  - file: `src/client/handshake.rs:40` — requires login
  - file: `src/client/image_files.rs:73` — requires login
  - file: `src/detect/manifest_update.rs:507` — requires login
  - file: `src/detect/manifest_update.rs:684` — requires login
  - … 4 more evidence item(s) in report.json
  - Recommendation: Reads environment variable key.
- **[info, static]** og.network.git-subprocess: 16 site(s) in product code, 1 in test code
  - file: `src/app/api.rs:1410` — requires login
  - file: `src/app/api/worktrees.rs:610` — requires login
  - file: `src/app/api/worktrees.rs:962` — requires login
  - file: `src/app/api/worktrees.rs:986` — requires login
  - file: `src/app/git_refresh.rs:299` — requires login
  - file: `src/cli/plugin.rs:1110` — requires login
  - file: `src/cli/plugin.rs:1126` — requires login
  - file: `src/server/notifications.rs:75` — requires login
  - … 9 more evidence item(s) in report.json
  - Recommendation: Starts git; clone/fetch/pull/push reach the network, other subcommands are local.
- **[low, static]** og.network.subprocess-tool: 6 site(s) in product code, 0 in test code
  - file: `src/noninteractive_process.rs:11` — requires login
  - file: `src/platform/windows.rs:714` — requires login
  - file: `src/remote/attach.rs:758` — requires login
  - file: `src/remote/attach.rs:838` — requires login
  - file: `src/remote/attach.rs:844` — requires login
  - file: `src/remote/attach.rs:3056` — requires login
  - Recommendation: Starts a network-capable program ("ssh"); outbound connections may leave through it.
- **[low, static]** og.supply.ps-download-exec: 5 site(s) in product code, 0 in test code
  - file: `scripts/windows_install_conpty_package_test.ps1:12` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:12` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:37` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:37` — requires login
  - file: `scripts/windows_install_conpty_package_test.ps1:184` — requires login
  - Recommendation: PowerShell downloads content (Invoke-WebRequest / Invoke-RestMethod / DownloadFile).
- **[info, static]** og.supply.ps-execution-policy-bypass: 6 site(s) in product code, 2 in test code
  - file: `scripts/windows_arm64_installer_test.ps1:25` — requires login
  - file: `src/integration/command.rs:15` — requires login
  - file: `src/integration/command.rs:45` — requires login
  - file: `src/remote/attach.rs:1176` — requires login
  - file: `src/sound.rs:188` — requires login
  - file: `src/update.rs:764` — requires login
  - file: `src/integration/tests.rs:25` — [test] requires login
  - file: `src/integration/tests.rs:1267` — [test] requires login
  - Recommendation: Runs PowerShell with -ExecutionPolicy Bypass.
- **[info, static]** og.system.shell-exec: 42 site(s) in product code, 5 in test code
  - file: `src/app/api.rs:2346` — requires login
  - file: `src/app/api.rs:2380` — requires login
  - file: `src/app/api/plugins/runtime.rs:372` — requires login
  - file: `src/app/api/plugins/runtime.rs:396` — requires login
  - file: `src/app/api/plugins/runtime.rs:422` — requires login
  - file: `src/detect/mod.rs:2034` — requires login
  - file: `src/detect/mod.rs:2068` — requires login
  - file: `src/detect/mod.rs:2119` — requires login
  - … 33 more evidence item(s) in report.json
  - Recommendation: Runs a command interpreter ("powershell").
- _Limit:_ 1 file(s) could not be fully parsed (first: Syntax error at line /src/src/client/notifications.rs:74:)

#### `supply_chain.known_vulnerabilities` (source)

- **[info, static]** RUSTSEC-2026-0190 anyhow@1.0.102: Unsoundness in `Error::downcast_mut()`
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0190`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2025-0141 bincode@2.0.1: Bincode is unmaintained
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2025-0141`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0253 lru@0.16.3: Potential use-after-free due to lack of panic safety in `LruCache::pop()`
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0253`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0097 rand@0.8.5: Rand is unsound with a custom logger using `rand::rng()`
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0097` — GHSA-cq8v-f236-94qc
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[low, static]** GHSA-cq8v-f236-94qc rand@0.8.5: Rand is unsound with a custom logger using rand::rng()
  - raw: `stages/analyze/raw/osv-source.json` — ref `GHSA-cq8v-f236-94qc` — RUSTSEC-2026-0097
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0486 rustix@1.1.4: xattr functions mark unwritten bytes as initialized when given a zero-length buffer
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0486` — GHSA-jh2m-fhpj-3vr7
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[unknown, static]** RUSTSEC-2026-0649 serde_json@1.0.151: Deserializing RawValue from Map skips JSON validation
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0649`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[unknown, static]** RUSTSEC-2026-0650 serde_json@1.0.151: Parsing Value from untrusted input can overflow stack
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0650`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[unknown, static]** RUSTSEC-2026-0659 serde_json@1.0.151: Deserialization of `bool` in a map key can produce non-UTF-8 error message
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0659`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0386 tokio@1.50.0: `AsyncFd::new` and related constructors violate I/O safety
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0386`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0371 zbus_names@4.3.4: `zbus_names` is unmaintained
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0371`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0370 zvariant@5.15.0: `zvariant` is unmaintained
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0370`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- **[info, static]** RUSTSEC-2026-0372 zvariant_derive@5.15.0: `zvariant_derive` is unmaintained
  - raw: `stages/analyze/raw/osv-source.json` — ref `RUSTSEC-2026-0372`
  - Recommendation: Check whether the affected code path is reachable in this program; upgrade the dependency in a follow-up recipe if it is.
- _Limit:_ Covers packages pinned in the listed lockfiles only. Vendored C/Zig code (e.g. libghostty-vt and its Zig packages) is not matched against any advisory database.

#### `network.endpoints_in_source` (source)

- **[info, static]** cursor.com referenced at 1 site(s)
  - file: `src/integration/config_edit.rs:296` — https://cursor.com/docs/hooks
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** docs.qoder.com referenced at 1 site(s)
  - file: `src/integration/targets.rs:944` — https://docs.qoder.com/zh/cli/hooks
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** en.wikipedia.org referenced at 2 site(s)
  - file: `src/app/actions.rs:2239` — https://en.wikipedia.org/wiki/Foo_(bar_(baz
  - file: `src/app/actions.rs:2241` — https://en.wikipedia.org/wiki/Foo_(bar_(baz
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** formulae.brew.sh referenced at 1 site(s)
  - file: `src/update.rs:27` — https://formulae.brew.sh/api/formula/herdr.json
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** github.com referenced at 419 site(s)
  - file: `Cargo.toml:8` — https://github.com/herdrdev/herdr
  - file: `crates/ghostty-vt/Cargo.toml:7` — https://github.com/herdrdev/herdr
  - file: `distribution/latest.json:5` — https://github.com/herdrdev/herdr/releases/tag/v0.9.2
  - file: `distribution/latest.json:7` — https://github.com/herdrdev/herdr/releases/download/v0.9.3/herdr-linux-x86_64
  - file: `distribution/latest.json:8` — https://github.com/herdrdev/herdr/releases/download/v0.9.3/herdr-linux-aarch64
  - file: `distribution/latest.json:9` — https://github.com/herdrdev/herdr/releases/download/v0.9.3/herdr-macos-x86_64
  - file: `distribution/latest.json:10` — https://github.com/herdrdev/herdr/releases/download/v0.9.3/herdr-macos-aarch64
  - file: `distribution/latest.json:11` — https://github.com/herdrdev/herdr/releases/download/v0.9.3/herdr-windows-x86_64.zip
  - … 5 more evidence item(s) in report.json
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** herdr.dev referenced at 20 site(s)
  - file: `Cargo.toml:9` — https://herdr.dev
  - file: `distribution/install.ps1:783` — https://herdr.dev/preview.json
  - file: `distribution/install.ps1:785` — https://herdr.dev/latest.json
  - file: `distribution/install.sh:5` — https://herdr.dev/latest.json
  - file: `distribution/install.sh:25` — https://herdr.dev/docs/how-to-work/#work-from-your-phone
  - file: `distribution/install.sh:146` — https://herdr.dev/docs/install/
  - file: `distribution/latest.json:41` — https://herdr.dev/docs/add-herdr-support/
  - file: `distribution/latest.json:303` — https://herdr.dev/docs/configuration/
  - … 5 more evidence item(s) in report.json
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** schemas.microsoft.com referenced at 1 site(s)
  - file: `scripts/package_windows_conpty.py:197` — http://schemas.microsoft.com/packaging/2011/08/nuspec.xsd
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** vt100.net referenced at 2 site(s)
  - file: `crates/ghostty-vt/src/bindings.rs:4778` — https://vt100.net/dec/ek-vt3xx-tp-002.pdf
  - file: `crates/ghostty-vt/src/bindings.rs:4781` — https://vt100.net/dec/ek-vt3xx-tp-002.pdf
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** www.apache.org referenced at 2 site(s)
  - file: `LICENSE:3` — http://www.apache.org/licenses/
  - file: `LICENSE:195` — http://www.apache.org/licenses/LICENSE-2.0
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** www.w3.org referenced at 2 site(s)
  - file: `crates/ghostty-vt/src/bindings.rs:555` — https://www.w3.org/TR/WCAG20/#relativeluminancedef
  - file: `crates/ghostty-vt/src/bindings.rs:4661` — https://www.w3.org/TR/uievents-code
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** ziglang.org referenced at 1 site(s)
  - file: `crates/ghostty-vt/build.rs:106` — https://ziglang.org/download/
  - Recommendation: A reference is not a connection: check the call sites and the dynamic results to see whether and when this host is contacted.
- **[info, static]** 105 distinct hosts referenced in vendored third-party code (build manifests, comments, licences)
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:7` — https://github.com/ghostty-org/ghostty/discussions/6937
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:7` — https://ghostty.org/docs/help#common-issues-and-solutions
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:7` — https://github.com/ghostty-org/ghostty/discussions?discussions_q=
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:7` — https://github.com/ghostty-org/ghostty/issues?q=sort%3Areactions-desc
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:25` — https://docs.asciinema.org/getting-started/
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:27` — https://github.com/ghostty-org/ghostty?tab=readme-ov-file#crash-reports
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:152` — https://github.com/ghostty-org/ghostty/discussions?discussions_q=
  - file: `vendor/libghostty-vt/.github/DISCUSSION_TEMPLATE/issue-triage.yml:152` — https://github.com/ghostty-org/ghostty/issues?q=sort%3Areactions-desc
  - … 8 more evidence item(s) in report.json
  - Recommendation: Vendored references matter only if that code is compiled in and reachable; the binary string check and dynamic results show what is.

#### `network.endpoint_overrides` (source)

- **[info, static]** 2 environment variable name constant(s) for URLs/endpoints
  - file: `src/detect/manifest_update.rs:17` — const CATALOG_URL_ENV: &str = "HERDR_AGENT_DETECTION_MANIFEST_CATALOG_URL";
  - file: `src/platform/macos/bootstrap.rs:7` — const SERVER_CONTEXT_ENV: &str = "HERDR_MACOS_SERVER_CONTEXT";
  - Recommendation: Anyone who controls the process environment can point these features elsewhere; the Offline build must not depend on the variable being unset.

#### `network.endpoints_in_binary` (original)

- **[info, static]** 21 distinct URL strings; hosts: dbus.freedesktop.org (6), formulae.brew.sh (1), github.com (7), herdr.dev (8), json-schema.org (6), sw.kovidgoyal.net (1), www.freedesktop.org (1)
  - url: http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#addressesErrorNameStaticfieldsDynamicunixexec:path=,argv0=
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-busBusName::UniqueBusName::WellKnownOwnedUniqueName
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-busorg.freedesktop.DBusInvalid
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-errorInvalid
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-interfaceInvalid
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-memberOwnedErrorNameInvalid
  - url: https://formulae.brew.sh/api/formula/herdr.jsonfailed
  - … 13 more evidence item(s) in report.json
  - Recommendation: A string in a binary is not a connection: compare with the dynamic results.

#### `network.dynamic_self_egress` (original)

- **[medium, dynamic]** https://herdr.dev/agent-detection/index.toml via curl, automatic with no user action (startup)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:34:45.952176Z` — [startup] curl -sfL --retry 2 --connect-timeout 5 --max-time 15 --max-filesize 262144 https://herdr.dev/agent-detection/index.toml
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[medium, dynamic]** https://herdr.dev/latest.json via curl, automatic with no user action (startup)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:34:45.950035Z` — [startup] curl -sfL --retry 3 --connect-timeout 10 --max-time 20 https://herdr.dev/latest.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** https://herdr.dev/latest.json via curl, user-initiated (cmd-update, remote-download, remote-override, remote-seed)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.556163Z` — [cmd-update] curl -sfL --retry 3 --connect-timeout 10 --max-time 20 https://herdr.dev/latest.json
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.235036Z` — [remote-seed] curl -sfL --retry 3 --connect-timeout 10 --max-time 20 https://herdr.dev/latest.json
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.836441Z` — [remote-download] curl -sfL --retry 3 --connect-timeout 10 --max-time 20 https://herdr.dev/latest.json
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:40.341769Z` — [remote-override] curl -sfL --retry 3 --connect-timeout 10 --max-time 20 https://herdr.dev/latest.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** https://herdr.dev/agent-detection/index.toml via curl, user-initiated (cmd-manifests, remote-override, remote-seed)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.584785Z` — [cmd-manifests] curl -sfL --retry 2 --connect-timeout 5 --max-time 15 --max-filesize 262144 https://herdr.dev/agent-detection/index.toml
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.232831Z` — [remote-seed] curl -sfL --retry 2 --connect-timeout 5 --max-time 15 --max-filesize 262144 https://herdr.dev/agent-detection/index.toml
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:40.340862Z` — [remote-override] curl -sfL --retry 2 --connect-timeout 5 --max-time 15 --max-filesize 262144 https://herdr.dev/agent-detection/index.toml
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** git fetch (remote configured in repository) via git, user-initiated (cmd-plugin)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.697248Z` — [cmd-plugin] git fetch --depth 1 origin HEAD
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** ssh:same.og-loopback via ssh, user-initiated (remote-seed)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.810579Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.847272Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback -n printf ' %s ' 'herdr-remote-output-…
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.874573Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.902716Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.931981Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.959431Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:37.025757Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:37.060186Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-436-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback tee /og/remote/same/home/.local/bin/he…
  - … 5 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** ssh:linux-aarch64.og-loopback via ssh, user-initiated (remote-download, remote-override)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.617390Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-708-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.653673Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-708-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.677074Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-708-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.706846Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-708-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.739275Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-708-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.767572Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-708-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.960908Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-830-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:38.996584Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-830-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - … 10 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- _Limit:_ Attempts are recorded where the program starts a network tool (shims) and where it opens IP sockets itself (strace on Linux, Windows Filtering Platform audit events on Windows). Outbound traffic is blocked, so attempts fail: 'attempted' never means 'connected'.
- _Limit:_ Request contents beyond the command line (TLS payloads, headers set by the tool) were not observed.
- _Limit:_ Only the scripted phases ran; code paths behind other inputs, timers longer than the idle window, or the interactive TUI client were not exercised.

#### `network.dynamic_workload_egress` (original)

- **[info, dynamic]** https://workload-probe.openguard.invalid/ by bash (workload)
  - event: `stages/observe/ubuntu-22.04/original/egress-attempts.jsonl` — ref `2026-12-19T13:35:36.431410Z`
  - Recommendation: Traffic of shells and agents started in a pane is theirs, not the host program's; restrict it with OS or network policy.

#### `network.dynamic_self_egress` (hardened)

- **[low, dynamic]** ssh:same.og-loopback via ssh, user-initiated (remote-seed)
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.864874Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.896823Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback -n printf ' %s ' 'herdr-remote-output-…
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.919982Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.946031Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.972366Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.998833Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:33.082449Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:33.116681Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-388-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback tee /og/remote/same/home/.local/bin/he…
  - … 5 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** ssh:linux-aarch64.og-loopback via ssh, user-initiated (remote-download, remote-override)
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:34.660437Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-648-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:34.695577Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-648-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:34.720122Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-648-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:34.747200Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-648-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:34.773613Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-648-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:34.805604Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-648-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:35.004575Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-764-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:35.035465Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-764-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - … 10 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- _Limit:_ Attempts are recorded where the program starts a network tool (shims) and where it opens IP sockets itself (strace on Linux, Windows Filtering Platform audit events on Windows). Outbound traffic is blocked, so attempts fail: 'attempted' never means 'connected'.
- _Limit:_ Request contents beyond the command line (TLS payloads, headers set by the tool) were not observed.
- _Limit:_ Only the scripted phases ran; code paths behind other inputs, timers longer than the idle window, or the interactive TUI client were not exercised.

#### `network.dynamic_workload_egress` (hardened)

- **[info, dynamic]** https://workload-probe.openguard.invalid/ by bash (workload)
  - event: `stages/observe/ubuntu-22.04/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:36:32.637392Z`
  - Recommendation: Traffic of shells and agents started in a pane is theirs, not the host program's; restrict it with OS or network policy.

#### `network.dynamic_self_egress` (hardened)

- **[low, dynamic]** ssh:same.og-loopback via ssh, user-initiated (remote-seed)
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.362801Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.421592Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback -n printf ' %s ' 'herdr-remote-output-…
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.449008Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.484760Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.553492Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.592037Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.669980Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.721913Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-387-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback tee /og/remote/same/home/.local/bin/he…
  - … 5 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** ssh:linux-aarch64.og-loopback via ssh, user-initiated (remote-download, remote-override)
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.128059Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-639-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.174639Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-639-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.200723Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-639-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.240786Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-639-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.314590Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-639-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.359153Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-639-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.593084Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-751-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:41.640824Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-751-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - … 10 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- _Limit:_ Attempts are recorded where the program starts a network tool (shims) and where it opens IP sockets itself (strace on Linux, Windows Filtering Platform audit events on Windows). Outbound traffic is blocked, so attempts fail: 'attempted' never means 'connected'.
- _Limit:_ Request contents beyond the command line (TLS payloads, headers set by the tool) were not observed.
- _Limit:_ Only the scripted phases ran; code paths behind other inputs, timers longer than the idle window, or the interactive TUI client were not exercised.

#### `network.dynamic_workload_egress` (hardened)

- **[info, dynamic]** https://workload-probe.openguard.invalid/ by bash (workload)
  - event: `stages/observe/rhel-8.10/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:37:39.128566Z`
  - Recommendation: Traffic of shells and agents started in a pane is theirs, not the host program's; restrict it with OS or network policy.

#### `network.dynamic_self_egress` (hardened)

- **[low, dynamic]** ssh:same.og-loopback via ssh, user-initiated (remote-seed)
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:43.862829Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:43.896573Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback -n printf ' %s ' 'herdr-remote-output-…
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:43.919599Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:43.946326Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:43.974453Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:44.001632Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:44.081752Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:44.115407Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-381-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback tee /og/remote/same/home/.local/bin/he…
  - … 5 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** ssh:linux-aarch64.og-loopback via ssh, user-initiated (remote-download, remote-override)
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.646661Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-644-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.681409Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-644-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.706082Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-644-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.734450Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-644-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.765369Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-644-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.794276Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-644-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:45.997146Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-761-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:46.028872Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-761-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr-r…
  - … 10 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- _Limit:_ Attempts are recorded where the program starts a network tool (shims) and where it opens IP sockets itself (strace on Linux, Windows Filtering Platform audit events on Windows). Outbound traffic is blocked, so attempts fail: 'attempted' never means 'connected'.
- _Limit:_ Request contents beyond the command line (TLS payloads, headers set by the tool) were not observed.
- _Limit:_ Only the scripted phases ran; code paths behind other inputs, timers longer than the idle window, or the interactive TUI client were not exercised.

#### `network.dynamic_workload_egress` (hardened)

- **[info, dynamic]** https://workload-probe.openguard.invalid/ by bash (workload)
  - event: `stages/observe/debian-12/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:38:43.639091Z`
  - Recommendation: Traffic of shells and agents started in a pane is theirs, not the host program's; restrict it with OS or network policy.

#### `network.dynamic_self_egress` (hardened)

- **[low, dynamic]** ssh:same.og-loopback via ssh, user-initiated (remote-seed)
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.660770Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.701267Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback -n printf ' %s ' 'herdr-remote-output…
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.723973Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.759924Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.832016Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.866556Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.976193Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:53.025081Z` — [remote-seed] ssh -C -F /tmp/herdr-ssh-9967-0/config -S /tmp/hssh-1000/80ee3efe89364ef05e7686db-%C -o ControlMaster=auto -o ControlPersist=600 -T same.og-loopback tee /tmp/og-loopback/same/home/.local…
  - … 5 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- **[low, dynamic]** ssh:linux-aarch64.og-loopback via ssh, user-initiated (remote-download, remote-override)
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.361158Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-10188-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.399122Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-10188-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr…
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.426893Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-10188-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.458646Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-10188-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.529389Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-10188-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.565380Z` — [remote-download] ssh -C -F /tmp/herdr-ssh-10188-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.790838Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-10280-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback /bin/sh -s
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:54.833733Z` — [remote-override] ssh -C -F /tmp/herdr-ssh-10280-0/config -S /tmp/hssh-1000/407ecceae33c87423fc75fd3-%C -o ControlMaster=auto -o ControlPersist=600 -T linux-aarch64.og-loopback -n printf ' %s ' 'herdr…
  - … 10 more evidence item(s) in report.json
  - Recommendation: Blocked here by the sandbox (attempted, not connected). Decide per policy whether the build should make this call.
- _Limit:_ Attempts are recorded where the program starts a network tool (shims) and where it opens IP sockets itself (strace on Linux, Windows Filtering Platform audit events on Windows). Outbound traffic is blocked, so attempts fail: 'attempted' never means 'connected'.
- _Limit:_ Request contents beyond the command line (TLS payloads, headers set by the tool) were not observed.
- _Limit:_ Only the scripted phases ran; code paths behind other inputs, timers longer than the idle window, or the interactive TUI client were not exercised.

#### `network.dynamic_workload_egress` (hardened)

- **[info, dynamic]** https://workload-probe.openguard.invalid/ by bash (workload)
  - event: `stages/observe/rocky-8.10-vm/hardened/egress-attempts.jsonl` — ref `2026-12-19T13:39:52.474786Z`
  - Recommendation: Traffic of shells and agents started in a pane is theirs, not the host program's; restrict it with OS or network policy.

#### `network.endpoints_in_binary` (hardened)

- **[info, static]** 18 distinct URL strings; hosts: dbus.freedesktop.org (6), github.com (6), herdr.dev (8), json-schema.org (6), sw.kovidgoyal.net (1), www.freedesktop.org (1)
  - url: http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#addressesErrorNameStaticfieldsDynamicunixexec:path=,argv0=
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-busBusName::UniqueBusName::WellKnownOwnedUniqueName
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-busorg.freedesktop.DBusInvalid
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-errorInvalid
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-interfaceInvalid
  - url: https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-memberOwnedErrorNameInvalid
  - url: https://github.com/clap-rs/clap/issues
  - … 10 more evidence item(s) in report.json
  - Recommendation: A string in a binary is not a connection: compare with the dynamic results.

#### `data.telemetry_keywords` (source)

- **[info, static]** 157 line(s) mention telemetry/crash-reporting terms
  - file: `vendor/libghostty-vt/build.zig.zon:86` — .sentry = .{ .path = "./pkg/sentry", .lazy = true },
  - file: `vendor/libghostty-vt/build.zig.zon.json:13` — "name": "breakpad",
  - file: `vendor/libghostty-vt/build.zig.zon.json:14` — "url": "https://deps.files.ghostty.org/breakpad-b99f444ba5f6b98cac261cbb391d8766b34a5918.tar.gz",
  - file: `vendor/libghostty-vt/build.zig.zon.json:108` — "name": "sentry",
  - file: `vendor/libghostty-vt/build.zig.zon.json:109` — "url": "https://deps.files.ghostty.org/sentry-1220446be831adcca918167647c06c7b825849fa3fba5f22da394667974537a9c77e.tar.gz",
  - file: `vendor/libghostty-vt/build.zig.zon.nix:121` — name = "breakpad";
  - file: `vendor/libghostty-vt/build.zig.zon.nix:122` — url = "https://deps.files.ghostty.org/breakpad-b99f444ba5f6b98cac261cbb391d8766b34a5918.tar.gz";
  - file: `vendor/libghostty-vt/build.zig.zon.nix:292` — name = "sentry";
  - … 18 more evidence item(s) in report.json
  - Recommendation: Keyword hits are leads, not proof; the binary symbol check shows what was actually linked.

#### `system.files_written` (original)

- **[info, dynamic]** 8 file(s)
  - file: f 407 /tmp/home/.bash_history
  - file: f 0 /tmp/home/.config/herdr/.plugins.lock
  - file: f 19 /tmp/home/.config/herdr/config.toml
  - file: f 1033 /tmp/home/.config/herdr/herdr-client.log
  - file: f 12136 /tmp/home/.config/herdr/herdr-server.log
  - file: f 2352 /tmp/home/.config/herdr/session-snapshots/session-000000000000000000001797687341223947576-24-0.json
  - file: f 2352 /tmp/home/.config/herdr/session.json
  - file: f 124 /tmp/home/.local/state/herdr/agent-detection/status.toml
- _Limit:_ Only /tmp (which holds HOME) is writable in the sandbox; attempts to write elsewhere fail and are not listed.

#### `system.files_written` (hardened)

- **[info, dynamic]** 7 file(s)
  - file: f 407 /tmp/home/.bash_history
  - file: f 0 /tmp/home/.config/herdr/.plugins.lock
  - file: f 19 /tmp/home/.config/herdr/config.toml
  - file: f 1033 /tmp/home/.config/herdr/herdr-client.log
  - file: f 11657 /tmp/home/.config/herdr/herdr-server.log
  - file: f 2352 /tmp/home/.config/herdr/session-snapshots/session-000000000000000000001797687397256743033-24-0.json
  - file: f 2352 /tmp/home/.config/herdr/session.json
- _Limit:_ Only /tmp (which holds HOME) is writable in the sandbox; attempts to write elsewhere fail and are not listed.

#### `system.files_written` (hardened)

- **[info, dynamic]** 7 file(s)
  - file: f 407 /tmp/home/.bash_history
  - file: f 0 /tmp/home/.config/herdr/.plugins.lock
  - file: f 19 /tmp/home/.config/herdr/config.toml
  - file: f 1033 /tmp/home/.config/herdr/herdr-client.log
  - file: f 11657 /tmp/home/.config/herdr/herdr-server.log
  - file: f 2352 /tmp/home/.config/herdr/session-snapshots/session-000000000000000000001797687464104537319-24-0.json
  - file: f 2352 /tmp/home/.config/herdr/session.json
- _Limit:_ Only /tmp (which holds HOME) is writable in the sandbox; attempts to write elsewhere fail and are not listed.

#### `system.files_written` (hardened)

- **[info, dynamic]** 7 file(s)
  - file: f 407 /tmp/home/.bash_history
  - file: f 0 /tmp/home/.config/herdr/.plugins.lock
  - file: f 19 /tmp/home/.config/herdr/config.toml
  - file: f 1033 /tmp/home/.config/herdr/herdr-client.log
  - file: f 11657 /tmp/home/.config/herdr/herdr-server.log
  - file: f 2352 /tmp/home/.config/herdr/session-snapshots/session-000000000000000000001797687528304254562-24-0.json
  - file: f 2352 /tmp/home/.config/herdr/session.json
- _Limit:_ Only /tmp (which holds HOME) is writable in the sandbox; attempts to write elsewhere fail and are not listed.

#### `system.files_written` (hardened)

- **[info, dynamic]** 19 file(s)
  - file: f 407 /tmp/home/.bash_history
  - file: f 0 /tmp/home/.config/herdr/.plugins.lock
  - file: f 19 /tmp/home/.config/herdr/config.toml
  - file: f 1044 /tmp/home/.config/herdr/herdr-client.log
  - file: f 11682 /tmp/home/.config/herdr/herdr-server.log
  - file: f 2352 /tmp/home/.config/herdr/session-snapshots/session-000000000000000000001797687597176336193-854-0.json
  - file: f 2352 /tmp/home/.config/herdr/session.json
  - file: f 252 /tmp/og-loopback/linux-aarch64/fakebin/uname
  - … 11 more evidence item(s) in report.json
- _Limit:_ Only /tmp (which holds HOME) is writable in the sandbox; attempts to write elsewhere fail and are not listed.

#### `remote.listeners` (original)

- **[info, dynamic]** local IPC sockets (kept)
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:34:45.631244` — AF_UNIX /tmp/home/.config/herdr/herdr.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:34:45.939258` — AF_UNIX /tmp/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:35:37.788678` — AF_UNIX /tmp/herdr-remote-436-same.og-loopback-default.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:35:37.872743` — AF_UNIX /og/remote/same/home/.config/herdr/herdr.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:35:38.230859` — AF_UNIX /og/remote/same/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:35:39.902666` — AF_UNIX /tmp/herdr-remote-830-linux-aarch64.og-loopback-default.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:35:39.986050` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr.sock
  - event: `stages/observe/ubuntu-22.04/original/strace/server.log` — ref `13:35:40.338958` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr-client.sock

#### `remote.listeners` (hardened)

- **[info, dynamic]** local IPC sockets (kept)
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:35:41.844079` — AF_UNIX /tmp/home/.config/herdr/herdr.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:35:42.102987` — AF_UNIX /tmp/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:36:33.752775` — AF_UNIX /tmp/herdr-remote-388-same.og-loopback-default.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:36:33.836258` — AF_UNIX /og/remote/same/home/.config/herdr/herdr.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:36:34.175514` — AF_UNIX /og/remote/same/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:36:35.924617` — AF_UNIX /tmp/herdr-remote-764-linux-aarch64.og-loopback-default.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:36:36.005514` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr.sock
  - event: `stages/observe/ubuntu-22.04/hardened/strace/server.log` — ref `13:36:36.365624` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr-client.sock

#### `remote.listeners` (hardened)

- **[info, dynamic]** local IPC sockets (kept)
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:36:48.301807` — AF_UNIX /tmp/home/.config/herdr/herdr.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:36:48.594327` — AF_UNIX /tmp/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:37:40.448247` — AF_UNIX /tmp/herdr-remote-387-same.og-loopback-default.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:37:40.531127` — AF_UNIX /og/remote/same/home/.config/herdr/herdr.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:37:40.868287` — AF_UNIX /og/remote/same/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:37:42.721518` — AF_UNIX /tmp/herdr-remote-751-linux-aarch64.og-loopback-default.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:37:42.811417` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr.sock
  - event: `stages/observe/rhel-8.10/hardened/strace/server.log` — ref `13:37:43.174348` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr-client.sock

#### `remote.listeners` (hardened)

- **[info, dynamic]** local IPC sockets (kept)
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:37:52.755304` — AF_UNIX /tmp/home/.config/herdr/herdr.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:37:53.081322` — AF_UNIX /tmp/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:38:44.818896` — AF_UNIX /tmp/herdr-remote-381-same.og-loopback-default.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:38:44.899562` — AF_UNIX /og/remote/same/home/.config/herdr/herdr.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:38:45.204426` — AF_UNIX /og/remote/same/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:38:46.971953` — AF_UNIX /tmp/herdr-remote-761-linux-aarch64.og-loopback-default.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:38:47.055385` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr.sock
  - event: `stages/observe/debian-12/hardened/strace/server.log` — ref `13:38:47.376115` — AF_UNIX /og/remote/linux-aarch64/home/.config/herdr/herdr-client.sock

#### `remote.listeners` (hardened)

- **[medium, dynamic]** 8 IP listener(s)
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:01.054733` — AF_UNIX /tmp/home/.config/herdr/herdr.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:01.349661` — AF_UNIX /tmp/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:53.889500` — AF_UNIX /tmp/herdr-remote-9967-same.og-loopback-default.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:53.972978` — AF_UNIX /tmp/og-loopback/same/home/.config/herdr/herdr.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:54.094339` — AF_UNIX /tmp/og-loopback/same/home/.config/herdr/herdr-client.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:55.943897` — AF_UNIX /tmp/herdr-remote-10280-linux-aarch64.og-loopback-default.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:56.029086` — AF_UNIX /tmp/og-loopback/linux-aarch64/home/.config/herdr/herdr.sock
  - event: `stages/observe/rocky-8.10-vm/hardened/strace/server.log` — ref `13:39:56.250044` — AF_UNIX /tmp/og-loopback/linux-aarch64/home/.config/herdr/herdr-client.sock
  - … 8 more evidence item(s) in report.json

#### `license.inventory` (hardened)

- **[medium, static]** 2 crate(s) with copyleft, file-based or missing license declarations
  - file: `vendor/r-efi-5.3.0/Cargo.toml` — MIT OR Apache-2.0 OR LGPL-2.1-or-later
  - file: `vendor/r-efi-6.0.0/Cargo.toml` — MIT OR Apache-2.0 OR LGPL-2.1-or-later
  - Recommendation: Confirm the obligations (notices, source offer for MPL-covered files) before any redistribution.
- **[low, static]** 23 crate(s) ship no license text file; notices must be produced from the SPDX expression
- _Limit:_ Covers Rust crates vendored by cargo. Zig packages and vendored C/Zig sources (libghostty-vt, highway, wuffs, zlib, uucode ...) are listed in the build record but their licenses are not parsed automatically.

## 5. Environment, tools and conditions

| Item | Value |
|---|---|
| host: cpus | 4 |
| host: host_os | linux/amd64 |
| host: isolation_ok | true |
| host: kernel | 7.0.0-1020-azure |
| host: memory_bytes | 16759283712 |
| host: network_none_probe | up: none ipv4_routes:0 ipv6_routes_non_lo:0 |
| host: platform | linux/x86_64 |
| host: runtime | docker 28.0.4 |
| host: runtime_os | Ubuntu 24.04.5 LTS |
| host: security_options | ["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"] |
| host: vm_boundary | no (containers share the host kernel) |
| image: builder | `openguard/builder-herdr:4e709f562fff-linux-amd64@sha256:041031710489bdcbdf1f0230c57279a6281763126cf86beeae13e1e3363f91a9` |
| image: fetch | `openguard/builder-herdr:4e709f562fff-native@sha256:041031710489bdcbdf1f0230c57279a6281763126cf86beeae13e1e3363f91a9` |
| image: observer.debian-12 | `openguard/observer-debian-12:a939f7d9dc34-linux-amd64@sha256:e8740a64a47e3c146bf86a1d2a1614abe202833319d985023fc5fb874921f232` |
| image: observer.rhel-8.10 | `openguard/observer-rhel-8.10:a939f7d9dc34-linux-amd64@sha256:ca3c82b387da95e30cc9a4948f7523c1a662bffc62735aef92e1da55ecd9fa3f` |
| image: observer.ubuntu-22.04 | `openguard/observer-ubuntu-22.04:a939f7d9dc34-linux-amd64@sha256:cc2492ea57e01b4989d1610b12b91240ea3094327f5143a578882921dbdf6c88` |
| image: vm.rocky-8.10-vm | `rocky-8.10-vm.qcow2@sha256:5cd25b51460cbd9b4c2e9a0a85a3e43dd2130bc09007d747847b2547b97ad91a` |
| tool: semgrep | 1.189.0; image `semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40` |
| tool: syft | 1.58.0; image `anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03` |
| tool: osv-scanner | 2.8.0; image `ghcr.io/google/osv-scanner@sha256:ac5adadd5ad1bedcb2b09b68f7955084237754dbcc2cb77220fdb05d3d71cb7e`; DB crates.io all.zip sha256:dada9a256290c9c1, updated 2026-12-18T23:11:22Z (newest advisory); downloaded 2026-12-19T13:23:20Z |
| tool: clamav | ClamAV 1.5.5; image `clamav/clamav-debian@sha256:e079692100c1c8b4d615dcecf9f198f192193cd384c66575680859823868676a`; DB daily 28216, updated Sat Dec 19 06:27:06 2026 |
| ubuntu-22.04: egress | curl/wget/ssh/scp/sftp/nc/telnet replaced by the og-observe recording shim; git network subcommands refused, local ones forwarded |
| ubuntu-22.04: environment | Ubuntu 22.04 LTS user space in a container |
| ubuntu-22.04: idle | 45s with no input after startup |
| ubuntu-22.04: kernel | 7.0.0-1020-azure (host kernel shared by the container) |
| ubuntu-22.04: limits | 1 GiB memory, 2 CPUs, 256 processes |
| ubuntu-22.04: network | none (no interface except loopback) |
| ubuntu-22.04: test_data | fresh empty HOME; no real accounts, credentials, user files or networks attached |
| ubuntu-22.04: tracing | strace -f (execve, connect, bind, listen, sendto, sendmsg) |
| ubuntu-22.04: user | uid 1000, all capabilities dropped, no-new-privileges, read-only rootfs, tmpfs /tmp (noexec) and /og/remote (loopback SSH remotes) |
| rhel-8.10: egress | curl/wget/ssh/scp/sftp/nc/telnet replaced by the og-observe recording shim; git network subcommands refused, local ones forwarded |
| rhel-8.10: environment | Red Hat Enterprise Linux 8.10 user space (Red Hat Universal Base Image 8.10) in a container |
| rhel-8.10: idle | 45s with no input after startup |
| rhel-8.10: kernel | 7.0.0-1020-azure (host kernel shared by the container) |
| rhel-8.10: limits | 1 GiB memory, 2 CPUs, 256 processes |
| rhel-8.10: network | none (no interface except loopback) |
| rhel-8.10: test_data | fresh empty HOME; no real accounts, credentials, user files or networks attached |
| rhel-8.10: tracing | strace -f (execve, connect, bind, listen, sendto, sendmsg) |
| rhel-8.10: user | uid 1000, all capabilities dropped, no-new-privileges, read-only rootfs, tmpfs /tmp (noexec) and /og/remote (loopback SSH remotes) |
| debian-12: egress | curl/wget/ssh/scp/sftp/nc/telnet replaced by the og-observe recording shim; git network subcommands refused, local ones forwarded |
| debian-12: environment | Debian 12 (bookworm) user space in a container |
| debian-12: idle | 45s with no input after startup |
| debian-12: kernel | 7.0.0-1020-azure (host kernel shared by the container) |
| debian-12: limits | 1 GiB memory, 2 CPUs, 256 processes |
| debian-12: network | none (no interface except loopback) |
| debian-12: test_data | fresh empty HOME; no real accounts, credentials, user files or networks attached |
| debian-12: tracing | strace -f (execve, connect, bind, listen, sendto, sendmsg) |
| debian-12: user | uid 1000, all capabilities dropped, no-new-privileges, read-only rootfs, tmpfs /tmp (noexec) and /og/remote (loopback SSH remotes) |
| rocky-8.10-vm: egress | curl/wget/ssh/scp/sftp/nc/telnet replaced by the og-observe recording shim; git network subcommands refused, local ones forwarded |
| rocky-8.10-vm: environment | Rocky Linux 8.10 virtual machine (kernel 4.18, the RHEL 8.10 kernel line), no network |
| rocky-8.10-vm: idle | 45s with no input after startup |
| rocky-8.10-vm: image | rocky-8.10-vm.qcow2 (from https://dl.rockylinux.org/pub/rocky/8.10/images/x86_64/Rocky-8-GenericCloud-Base-8.10-20240528.0.x86_64.qcow2 sha256 e56066c58606191e96184de9a9183a3af33c59bcbd8740d8b10ca054a7a89c14, prepared 2026-12-19T13:22:18Z) |
| rocky-8.10-vm: kernel | 4.18.0-553.el8_10.x86_64 (guest kernel) |
| rocky-8.10-vm: limits | 2 GiB memory, 2 vCPUs (KVM) |
| rocky-8.10-vm: network | none: the VM has no network device (QEMU -nic none) |
| rocky-8.10-vm: test_data | fresh guest user with an empty HOME; no real accounts, credentials, user files or networks attached |
| rocky-8.10-vm: tracing | strace -f inside the guest (execve, connect, bind, listen, sendto, sendmsg) |
| rocky-8.10-vm: user | unprivileged guest user; the guest is a copy-on-write overlay discarded after the run |

Input digests:

- `build.deps_digest`: `f9007243f371dc5b38741d99f5a73f27f53bae4ecdce3556fdb9c5fb7f9fa842`
- `build.script`: `df7e479a25f76e2b483f0e1e7350bc955a31feee3551804d253d7bcefead4e74`
- `builder.dockerfile`: `4e709f562fff2ca1b1bdb62371ce2c0819e3bda7d9f6501e28af2eea4c0ed33d`
- `harden.patched_source_digest`: `e219a19b746e8652a57dfb0cc519a8cce77984fe3f345675e92d4e2412a5494e`
- `observer.context`: `a939f7d9dc34c0ad90429d2eeb6439d374d066f4cec99ae5d0a6d73d7c93f390`
- `patch.0001-og-off-00-build-notice.patch`: `5ce7521fd7e8e1d8c360bbe6636df6f50257ae72bccc11065331e206886e8b0f`
- `patch.0002-og-off-01-background-checks.patch`: `72f087b1722b9a8740005adba8c87b4edc54c3924fa6f1ff7d2a8657ad6ad2e2`
- `patch.0003-og-off-02-self-update.patch`: `6ca4863bf8447e2c71d39fd05cad67f97a210ab6ad5020010c49ec6023b60794`
- `patch.0004-og-off-03-agent-manifests.patch`: `2ef3701db6e3b03d13febb936fece83eb14c35b0ec63caf3383c101a32f3b878`
- `patch.0005-og-off-04-remote-asset-download.patch`: `b9b134791801befc27bbbc3c5859117daacc3c49bc1e247843f45b4d816b1155`
- `patch.0006-og-off-05-github-plugin-install.patch`: `2d583dbbd41eaaf0f5b0fbb5fa9296f8c5673a1eccb18179c81c6ce3d82c0345`
- `recipe`: `8be65213f48d4c36555a6d9ce7fa98dd8aaca16f80aea43036cf3eb3c41ba02a`
- `upstream.asset.herdr-linux-x86_64`: `14d9e8bc8b4a9e0118d77c32266f76d461f09b40342eb23752960bd89f59929d`
- `upstream.commit`: `2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01`
- `upstream.source_digest`: `99fd354f0a1322a588531c0276e780bbc93d71e48d9a0c04cf209f16b8ad9fde`

## 6. Limitations and items without a conclusion

- Target scope: linux/x86_64 only. Other operating systems, architectures and versions are separate builds with their own reports.
- Dynamic analysis covers the scripted phases, run once per environment (ubuntu-22.04, rhel-8.10, debian-12, rocky-8.10-vm); untested inputs, long-running timers and the interactive TUI client path may behave differently.
- Isolation: ubuntu-22.04: container with no network interface (Ubuntu 24.04.5 LTS, kernel 7.0.0-1020-azure); containers share that kernel; rhel-8.10: container with no network interface (Ubuntu 24.04.5 LTS, kernel 7.0.0-1020-azure); containers share that kernel; debian-12: container with no network interface (Ubuntu 24.04.5 LTS, kernel 7.0.0-1020-azure); containers share that kernel; rocky-8.10-vm: QEMU/KVM guest without a network device, discarded after the run
- The build is not claimed to be bit-for-bit reproducible; only digests of inputs and outputs are recorded. Reproducibility has to be shown by comparing two independent runs.
- Static matches are possibilities, dynamic observations are what happened under the recorded conditions; neither proves absence of behaviour.
- ubuntu-22.04: A container shares the host's kernel: this covers Ubuntu 22.04's user space, not its 5.15 kernel.
- rhel-8.10: A container shares the host's kernel: this covers RHEL 8.10's user space, not its 4.18 kernel (see the rocky-8.10-vm environment).
- debian-12: A container shares the host's kernel: this covers the distribution's user space (libraries, git, shell), not its kernel.
- rocky-8.10-vm: Rocky Linux is rebuilt from RHEL sources; it is not Red Hat's own build.
- rocky-8.10-vm: Runs only on a Linux x86_64 host with KVM (the GitHub ubuntu runner); elsewhere it is reported as not run.
- provenance.asset_signature [original] not_verified: Detached signature / build attestation for the release asset

## 7. Reproduce

```sh
openguard run recipes/herdr/0.9.5/recipe.yaml --profile offline
```

The run directory keeps every raw tool output referenced above. Compare `run.json` input digests between runs; identical inputs should give the same check results, while byte-identical binaries are only claimed where two runs actually matched.
