# How OpenGuard decides

[한국어](how-it-works.ko.md)

This page explains the rules OpenGuard follows: which programs it takes on,
what it checks, what it is allowed to change, when a result counts, and who
decides that a build may be published. The mechanics are in
[architecture.md](architecture.md); the policy catalogue is in
[policies.md](policies.md).

## The question it answers

OpenGuard does not answer "is this program safe?". Nobody can answer that
honestly for a binary. It answers a narrower question:

> For **this exact version** of this program, on **this platform**: what does
> it do on its own, what did we change, how do we know the change works, and
> what do we still not know?

Every rule below follows from keeping that answer checkable by someone else.

## 1. Which programs

| Rule | Why |
|---|---|
| Open-source tools run by **individuals or small teams** | That is where no security team, signed release process or disclosure policy stands behind the binary. Projects backed by large companies already have those, and are generally out of scope |
| Tools that people in **closed or restricted networks** want, and that have **network behaviour of their own** (update checks, telemetry, plugin or manifest downloads) | Those are the programs that can't be used there as shipped, and where a small reviewed change makes the difference |
| **Stable releases only**, one pinned version at a time | A result is about one exact file. Previews are ignored; a new upstream version is a new recipe |
| Linux x86_64, Linux aarch64 and Windows x86_64, **where upstream supports them** | The target environments run Ubuntu 22.04, RHEL 8.10 and Windows. Each platform is a separate build with its own report |

## 2. Ground rules for every run

1. **Pin everything.** Tag, commit, release asset hashes, container images,
   toolchains and dependencies are fixed and recorded in `run.json`. Two runs
   can be compared input by input.
2. **Never run untrusted code on a real machine.** Builds and program runs
   happen only in throw-away containers with no network, a VM with no
   network device, or a disposable Windows VM whose outbound traffic is
   blocked and checked by the engine first. If isolation can't be shown, the
   step doesn't run.
3. **Upload nothing.** No file under analysis is sent to an online scanner.
   Vulnerability and malware databases are downloaded separately, by
   containers that never see project data. OpenGuard has no telemetry.
4. **Use the program's own evidence.** Every claim in a report points at a
   tool output, a source line or an observation.
5. **Say what wasn't checked.** A check that could not run is
   `not_verified`, never silently skipped.

## 3. What gets looked at

| Subject | How |
|---|---|
| Source | Local Semgrep rules, endpoint and secret indicators, the code paths named in the recipe |
| Dependencies | SBOM (Syft) and known vulnerabilities (OSV-Scanner, offline database) |
| Upstream binary | Symbols, strings, ELF/PE facts, ClamAV, without executing it |
| Behaviour | The original **and** the rebuilt program run the same scripted scenario in every environment of the platform (Ubuntu 22.04, RHEL 8.10, Debian 12 containers; a Rocky Linux 8.10 VM; Windows) |

Behaviour is observed, not assumed:

- Outbound tools (`curl`, `ssh`, networked `git`, …) are replaced by
  recorders that log the attempt and refuse. Socket calls are recorded at
  the system level (`strace` on Linux, Windows Filtering Platform audit on
  Windows), so a program that opens connections itself is caught too.
- Each attempt is attributed: **self** (the program did it) or **workload**
  (a shell or agent running inside the program did). A terminal
  multiplexer is not responsible for what its users' shells connect to;
  that is reported separately.
- Each attempt gets a **trigger**: automatic (at startup or while idle),
  user (an explicit command) or workload.
- Every recipe has **positive controls**: the scenario must see the
  original's traffic. "The build made no request" means something only if
  the same scenario caught the original making one.

## 4. What may be changed

Policies are things to **investigate**, not a list of things to strip out.
For each policy a recipe considers, it records one decision:

| Decision | Requires |
|---|---|
| `applied` | A patch, the upstream `file:line` it addresses, and a check that proves it (static, dynamic or both) |
| `not_applied` | A written reason, e.g. "none found in source, binary or behaviour" |
| `exception` | An owner, a reason, a scope and an expiry date |

What a patch must respect:

- **Change only what exists.** No change without evidence that the
  behaviour is there.
- **Keep the core function.** A build that is "safe" because a main feature
  no longer works is a failed build. When a download path is closed, an
  offline way to do the same thing must exist and be tested. Example: the
  Herdr Offline build refuses to download Herdr onto a remote host, so
  `herdr --remote` instead installs from a local file
  (`HERDR_REMOTE_BINARY`), and the scenario checks that install, attach and
  input still work.
- **Refuse at the entry point, with a message.** Prefer one clear refusal
  that names the alternative over edits scattered through the code.
- **Name the build.** `--version` and refusal messages say this is an
  unofficial build.
- **Never weaken the program's security controls**: authentication,
  authorisation, licence checks, integrity verification. And never help
  anyone get around an organisation's EDR, DLP or access control.

What is deliberately **not** changed:

- connections the user explicitly asks for, to a host the user names (for
  example SSH remote attach, usually to a machine on the same network);
- local IPC the core function needs;
- what workloads inside the program do. The report says what the
  environment (firewall, proxy) must handle instead.

Exceptions are visible, not hidden. For example, the Herdr 0.9.5 recipe keeps
upstream's pinned `serde_json` and records three advisories as exceptions:
each one names the owner, explains why the affected code is not compiled
into this build, and expires on 2027-03-19.

## 5. How a result is judged

| Check result | Meaning |
|---|---|
| `detected` | The check found what its title describes |
| `not_detected` | The check ran and found nothing. **Not a guarantee** |
| `failed` | The check could not complete |
| `not_verified` | The check did not run, or its preconditions were missing |
| `not_applicable` | Inventory, or not relevant to this subject |

Network **expectations** turn observations into pass/fail statements
("the build makes no automatic attempt", "the original does"). Each is
checked in every environment, and a policy item takes the **worst** result
across them. Reports say "attempted", never "connected": outbound traffic
is blocked everywhere.

## 6. The gate

After every run the engine computes a gate with only two values. It is
**`hold`** if any of these is true:

- a stage failed or did not run;
- a required check is `failed` or `not_verified`;
- a high or critical finding is unpatched and not covered by an unexpired
  exception;
- a policy item is `failed` or `not_verified`;
- no licence and trademark review is recorded in the recipe;
- the recipe's review date has passed.

Otherwise it is **`ready_for_review`**. The engine can never say
`approved`.

```mermaid
flowchart LR
  run[Run: collect → … → bundle] --> gate{Gate}
  gate -- hold --> fix[Fix recipe or record exception] --> run
  gate -- ready_for_review --> review[Person reviews report,<br>patches, licences, names]
  review -- rejected --> stop[No binary]
  review -- approved --> rel[Release workflow:<br>re-checks, signs, drafts]
  rel --> pub[Person publishes draft]
  pub --> cat[Catalog links the download]
```

## 7. Who publishes

Approval is a person's decision, written down:

1. A person reads the report, the patches and the residual risks, checks
   the licences and the use of names, and commits a review file
   (`catalog/reviews/<entry>/<run-id>.yaml`) with the decision, the scope
   and any accepted risks.
2. The **Release** workflow refuses unless the CI run is from `main`, its
   provenance was attested by a separate signing job, every bundle's
   checksums match, the gate is `ready_for_review` and a review file says
   `approved`. It then signs the archives and creates a **draft** release.
3. A person checks the draft and publishes it.

The analysis and build jobs never hold a publishing credential. A gate of
`hold` overrides any review file: such a run is never shown as approved.

## 8. After publication

- **No fork.** Each upstream version gets its own recipe directory. A
  reviewed directory is not edited again; `openguard recipe port` starts the
  next version and lists every patch and evidence line to re-check.
- A daily monitor opens an issue for each new stable upstream release.
  Releases with security fixes are ported first.
- Each entry has a re-review date. When it passes, the catalog marks the
  entry overdue and a new run's gate holds.
- Newer runs mark older ones **superseded**. A build found to be wrong is
  **revoked**: it stays in the history, marked prominently, without a
  download link.

## What a result does not mean

- Not a certificate that the software is safe, free of malware or
  vulnerabilities, or fit for any organisation's use. Using a build at work
  still needs your organisation's own approval.
- Profiles (Original Analysis, Privacy, Offline, Hardened) describe intent
  and what was verified. They are not security grades.
- Dynamic analysis covers the scripted scenario only.
- Only the platform and environments in the report are covered.
- Byte-for-byte reproducibility is claimed only where repeated runs were
  compared and matched.
- These are not official releases of the upstream projects.
