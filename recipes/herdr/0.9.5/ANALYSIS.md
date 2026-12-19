# Herdr 0.9.5: original analysis notes

Human-written notes behind `recipe.yaml`. Line numbers refer to upstream
commit `2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01` (tag `v0.9.5`). Machine
results for each run are in that run's `SECURITY_REPORT.md`. These notes
explain *why* the recipe changes what it changes. When the notes and a run
report disagree, the run report is the record and these notes need updating.

No earlier third-party offline build of Herdr was used as a source for these
patches. Every change below was derived from the upstream source and the
dynamic observations.

## Identity

| | |
|---|---|
| Project | Herdr, "terminal workspace manager for AI coding agents" |
| Repository | https://github.com/herdrdev/herdr (default branch `master`) |
| Licence | Apache-2.0 (`LICENSE`, Cargo `license = "Apache-2.0"`); no `NOTICE` file |
| Tag | `v0.9.5`, annotated, **unsigned** (tag object `7573e821…`, GitHub reports `verified: false`, reason `unsigned`) |
| Commit | `2ecf19a92fc3a7fff75b6ce3655ef04f4625ec01` "release: v0.9.5", 2026-10-14 |
| Language | Rust 1.96.1 (`rust-toolchain.toml`), plus vendored Zig/C `libghostty-vt` built with Zig 0.16.0 |
| Release assets analysed | `herdr-linux-x86_64` (sha256 `14d9e8bc…59929d`), `herdr-linux-aarch64` (`17d7536f…41897c`): static musl ELF, not stripped. `herdr-windows-x86_64.zip` (`d2c6c9c9…ac1cbf`): `herdr.exe` plus Microsoft's signed ConPTY files (`conpty/conpty.dll`, `conpty/{x64,arm64}/OpenConsole.exe`), `conpty/herdr-conpty.json` and the ConPTY licence and notice |
| Upstream release build | `.github/workflows/release.yml`: `cargo build --release --locked --target <triple>`; Linux musl targets on ubuntu (aarch64 cross-linked with `aarch64-linux-gnu-gcc`), Windows on `windows-2022` with `-C target-feature=+crt-static` from `.cargo/config.toml`, then `scripts/package_windows_conpty.ps1` copies the ConPTY files out of the NuGet package pinned in `packaging/windows/conpty.json` and checks their hashes and Microsoft signatures |

## How Herdr reaches the network

Herdr has **no in-process HTTP or TLS client**. `Cargo.toml` has no
reqwest/hyper/ureq/rustls/openssl dependency, and the binary symbol scan
confirms this. All outbound traffic goes through child processes:

| Path | Mechanism | Trigger | Code |
|---|---|---|---|
| Version check | `curl https://herdr.dev/latest.json` (stable), `…/preview.json`, or `https://formulae.brew.sh/api/formula/herdr.json` for Homebrew installs | **Automatic**: at server start, then every 30 min | `src/app/mod.rs:42`, `:585-606`; `src/update.rs:25-27`, `:336`, `:579`, `:2348` |
| Agent-detection manifests | `curl https://herdr.dev/agent-detection/index.toml`, then per-agent manifests; result changes agent detection at run time | **Automatic**: at server start, then every 30 min; also `herdr server update-agent-manifests` | `src/detect/manifest_update.rs:16-17`, `:168`, `:235`, `:509`; `src/cli/server.rs:108` |
| Self-update | curl download of the release asset, SHA-256 verified, then binary replacement; on Windows a bundled PowerShell installer runs with `-ExecutionPolicy Bypass` | `herdr update`, `herdr update channel set` | `src/update.rs:645`, `:731`, `:756`, `:2109`; `src/cli.rs:219` |
| Remote install | curl download of a release binary for the remote's platform (checksum optional in code), copied over SSH | Remote attach when the remote lacks a matching herdr | `src/remote/attach.rs:1459`, `:2446`, `:2475`, `:2517` |
| Remote attach | `ssh <target>` | `herdr --remote <target>` | `src/remote/attach.rs:758`, `:838`, `:3050` |
| Plugins | `git` fetch from `https://github.com/<owner>/<repo>.git`; plugins then run code inside herdr | `herdr plugin install` / `update` | `src/cli/plugin.rs:197`, `:224`, `:1095` |
| Local git | `git status`, `rev-parse`, `worktree` … | Repository status in the UI, worktree commands | `src/workspace/git/*.rs`, `src/worktree.rs` |
| Browser / notifications | `xdg-open`/`open`, `notify-send`/`osascript`/`terminal-notifier` | User clicks a link; agent notifications | `src/platform/{linux,macos}.rs` |

Two config switches already exist upstream: `[update] version_check` and
`manifest_check` (both default `true`, `src/config/model.rs:43-44`). The
endpoint of the manifest catalog can be redirected with the environment
variable `HERDR_AGENT_DETECTION_MANIFEST_CATALOG_URL`.

**Dynamic confirmation (upstream binary, isolated, no network):** within
~0.2 s of server start, herdr itself started
`curl -sfL … https://herdr.dev/latest.json` and
`curl -sfL … --max-filesize 262144 https://herdr.dev/agent-detection/index.toml`.
`herdr update` and `herdr server update-agent-manifests` repeated these,
and `herdr plugin install` ran `git fetch`. strace showed **no AF_INET/AF_INET6
socket** opened by herdr itself.

The request is a plain GET with no body (no `-d`, `--data` or `-H` in the
argument list). It still tells herdr.dev the client's IP address and that a
herdr instance started, every 30 minutes while it runs. The User-Agent is
curl's default, which includes the curl version.

## Telemetry and crash reporting

None found in herdr:

- no analytics/telemetry SDK in `Cargo.toml` or `Cargo.lock`;
- no SDK symbols in the release binary (Sentry, Breakpad, Crashpad, PostHog,
  Segment, Amplitude, Mixpanel, Datadog, Bugsnag, Rollbar, OpenTelemetry);
- keyword hits in source are agent names and log text, not reporting code.

The vendored Ghostty tree (`vendor/libghostty-vt/pkg/`) includes `sentry`
and `breakpad` packages. They are **lazy** Zig dependencies of Ghostty's
full application build. The `-Demit-lib-vt` build that herdr uses never
requests them. Evidence: the OpenGuard build runs with `--network none`
and only the packages in `zig-packages.txt` pre-fetched (uucode, translate_c,
aro, iterm2_themes, highway, zlib, wuffs, pixels), and it succeeds. A request
for an unfetched package fails such a build (observed while assembling the
list: zig reported `NameServerFailure` for each missing package).

## Listening sockets and IPC

The server binds two unix-domain sockets in the config directory,
`herdr.sock` (API) and `herdr-client.sock` (client attach). No TCP or UDP
listener was observed (`/proc/net/{tcp,udp}{,6}` during idle). Both sockets
are needed for the client/server design and the CLI. They are kept.

On Windows the same two endpoints are named pipes: `interprocess`'s
`GenericNamespaced` names built from the same paths (`src/ipc.rs:46`,
`src/session.rs:517`). The Windows scenario lists pipes whose name contains
`herdr` and every TCP/UDP listener of the server's process tree.

## Files

In a fresh HOME the scenario created `~/.config/herdr/{herdr-server.log,
session.json, session-snapshots/…, .plugins.lock}`,
`~/.local/state/herdr/agent-detection/status.toml` (upstream only: the
manifest check writes it) and the pane shell's `.bash_history`.

## Other observations

- `build.rs` prints a `cargo:warning` addressed to AI assistants ("external
  contributor policy … read CONTRIBUTING.md before doing any work"). The
  repository also has `CLAUDE.md` and `AGENTS.md`. OpenGuard treats all of
  these as data. They do not change the analysis or the build.
- `herdr --help` ends with a footer addressed to AI agents that points at
  `https://herdr.dev/llms.txt` and `agent-guide.md`. This is text only and
  makes no request.
- `herdr integration install` writes hook configuration into other tools'
  config directories (Claude Code, Codex, OpenCode …). The user starts it,
  and it only touches local files. It is documented and left unchanged.
- Windows-only process starts, none of them networked: sound playback runs
  `powershell.exe -ExecutionPolicy Bypass` with a fixed Windows Media Player
  script (`src/sound.rs:181`); links open through `ShellExecuteW`
  (`src/platform/windows.rs:2800`); pane shells default to `pwsh.exe` when
  it is on `PATH`, else `powershell.exe` (`src/pane.rs:1866`); plugin
  commands run through `%ComSpec%` (`src/plugin_command.rs:47`). Network
  access on Windows goes through the same `curl`/`git`/`ssh` subprocesses as
  on Linux (`src/noninteractive_process.rs`), so the same patches cover it.
  The Windows observation also records any direct connection the process
  tree attempts (Filtering Platform events), in case a path was missed.
- Observed on Windows Server 2022 in CI (first complete run, 2026-12-19):
  - The upstream `herdr.exe` made the same curl requests to `herdr.dev` as on
    Linux: two at start-up, plus one each for `update` and `manifests`.
    `plugin` ran git.
  - The rebuilt `herdr.exe` made none of these.
  - The Filtering Platform log showed no direct connection by `herdr.exe`
    itself in either build.
  - The pane shell (PowerShell 7) contacted `www.microsoft.com` on port 80;
    the firewall blocked it.
    - Our reading is that this is PowerShell's own update or certificate
      check. It was not verified further.
    - The report attributes it to the workload, not to herdr.
    - It is outside this recipe's scope: herdr starts the user's shell but
      does not control what that shell does.
  - The pane shell did not keep the `PATH` the scenario set: `curl.exe`
    resolved to `System32`. The workload probe therefore names the recording
    shim by its full path.
- Remote attach (`herdr --remote`), read in the code and run against
  og-observe loopback remotes (local run on linux/aarch64, 2026-12-19):
  - Before installing anything, the client asks on the terminal
    (`Install … to "$HOME/.local/bin/herdr"? [Y/n]`, `src/remote/attach.rs:2615`);
    without a terminal it refuses (`:2620`).
  - A Linux host of the client's own platform is seeded from the client
    binary over `ssh … tee` (`:908`, `:1885`); no download. The rebuilt
    client did this, the remote server started, a workspace created on the
    remote showed up in the local client, and a command typed into the local
    client ran in the remote pane shell.
  - For a host of another platform the upstream client fetches
    `https://herdr.dev/latest.json` (`:2517`); the rebuilt client stops with
    "downloading the linux-x86_64 release binary is disabled … set
    HERDR_REMOTE_BINARY …" and makes no request. With `HERDR_REMOTE_BINARY`
    it installs the named file instead (`:1822`).
  - A Windows host always gets a package, never the client binary
    (`local_binary_can_seed_remote`, `:1903`; `prepare_windows_remote_herdr`,
    `:1415`): upstream downloads `herdr-windows-x86_64.zip`, then runs the
    embedded `distribution/install.ps1` with `-LocalPackagePath`, which
    makes no request in that mode (`install.ps1:755`, `:831`). The Windows
    bundle therefore ships the same zip for `HERDR_REMOTE_BINARY`.
  - An upstream herdr installed on the remote makes its own background
    requests there: the seeded upstream server fetched `latest.json` and the
    agent-detection index as soon as it started. A remote installed from the
    rebuilt build made none.

## Not verified for this recipe

- macOS builds. Windows is a recipe target; what its CI run did or could not
  verify is in that run's report, not here.
- Windows desktop editions (10/11): the Windows environment is a Windows
  Server 2022 CI VM.
- The interactive TUI client. The scenario drives the headless server and the
  CLI API, and the client and server share the same `App` start-up code
  (`src/app/mod.rs:585`), but no interactive session was exercised.
- Remote attach (`--remote`) to a real SSH server. The scenario uses
  og-observe's loopback remotes instead (docs/architecture.md): herdr's own
  ssh/scp command lines run against a second home directory on the same
  machine. This exercises herdr's install, server start, bridge and input
  path, but not SSH itself (authentication, host keys, the SSH protocol,
  `ControlMaster` sharing). A host of another platform is only reported by
  `uname`; on Linux the binary installed with `HERDR_REMOTE_BINARY` is the
  client's own, and on Windows no Linux host is attached (the Windows
  download check stops before any install). A loopback Windows host shares
  the VM's process list: herdr's search for running `herdr.exe` processes of
  the same user (`windows_remote_binary_candidate_command`) finds the client
  itself, so a Windows host is only used with `HERDR_REMOTE_BINARY`, where
  herdr installs from the package regardless.
- Timers longer than the idle window (the 30-minute re-check). The patch
  removes the start-up and periodic paths together because both are gated by
  the same `background_updates` policy flag.
