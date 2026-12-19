# Policies and profiles

Policies are things to **investigate** for each program, not a list of
things to strip out. Each recipe records a decision for every policy it
considers: `applied` (with patch and evidence), `not_applied` (with reason),
or `exception` (owner, reason, scope, expiry). The report lists `not_verified`
and `failed` results separately.

## Policy families

| Family | Looks for | Typical means |
|---|---|---|
| Telemetry & crash reporting | analytics SDKs, crash uploaders, usage pings | build feature off, config default, patch the sender out |
| Updates & remote code | self-update, update checks, plugin/manifest downloads, remote config | refuse with a clear message; keep manual updates possible |
| External resources | CDNs, web fonts, images, external APIs used by default | ship local resources, make the endpoint opt-in |
| Network surface | listeners, remote management, discovery | bind to loopback/unix socket, default off |
| Privileges & persistence | admin rights, drivers, services, autostart, scheduled tasks | portable mode, per-user install |
| Data access | credentials, clipboard, environment, sensitive paths, logs/caches | minimise, redact, keep local |
| Processes & dynamic loading | subprocesses, `dlopen`, downloaded binaries | restrict to declared tools |
| Supply chain | lockfiles, vendored deps, known vulnerabilities | pin, update, remove unused |

## Profiles

| Profile | Goal | Changes the program? |
|---|---|---|
| `original` (Original Analysis) | Analyse the upstream build as is | No |
| `privacy` | Minimise collection and sending of personal or usage data | Yes |
| `offline` | Works without internet access. Required localhost/IPC and internal connections are listed | Yes |
| `hardened` | Offline (or an explicit network policy) plus least privilege, file access and supply-chain controls | Yes |

Profiles are **not** security grades or certifications. Builds for different
OS, architecture, version or profile are separate builds with separate
results.

## Rules

- Change only what exists. Every change cites upstream `file:line` and,
  where possible, an observation of the original's behaviour.
- Keep the core function. Prefer refusing at the entry point of a feature,
  with a message that names the alternative, over scattered edits.
- Never bypass authentication, authorisation, licence checks, integrity
  verification or other security controls of the program, and never help
  bypass an organisation's EDR, DLP or access control.
- If disabling automatic updates, the catalog's monitoring and manual update
  procedure must take their place, and the report says so.
- Traffic started by things the program hosts (shells, agents, plugins) is
  a separate subject. A terminal multiplexer cannot and should not decide
  what its users' programs connect to. Report it, and say what the
  environment (firewall, proxy) must do.

## Example: Herdr 0.9.5 Offline

| ID | Item | Decision |
|---|---|---|
| OG-OFF-00 | Build identity | Applied: `--version` and refusal messages name the unofficial build |
| OG-OFF-01 | Background update/manifest checks at startup and every 30 min | Applied: off by default policy |
| OG-OFF-02 | `herdr update`, self-update installer, Homebrew check | Applied: refused with a message |
| OG-OFF-03 | Agent-detection manifest download | Applied: refused; built-in manifests keep working |
| OG-OFF-04 | Download of release binary to a remote host on `--remote` attach | Applied: refused; `HERDR_REMOTE_BINARY` (local file) keeps working. Static verification only |
| OG-OFF-05 | `herdr plugin install/update` from GitHub | Applied: refused; `herdr plugin link <path>` keeps working |
| OG-OFF-N1 | Telemetry / crash reporting | Not applied: none found in source, binary or behaviour |
| OG-OFF-N2 | SSH remote attach (`--remote`) | Not applied: explicit user action to a user-chosen host, often on the internal network |
| OG-OFF-N3 | Local IPC sockets | Not applied: the core function needs them |
| OG-OFF-N4 | Agent integrations (`herdr integration install`) | Not applied: write local files only. Traffic of hosted agents is a workload matter |

Evidence: [recipes/herdr/0.9.5/ANALYSIS.md](../recipes/herdr/0.9.5/ANALYSIS.md).
