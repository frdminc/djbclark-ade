# Rollout hook file (`.ade/rollout.toml`) and `bin/ade-rollout-check`

Created 2026-12-05 (operator request relayed by the Paseo fork-10 lead). The generic rollout procedure is the
[`rollout` skill](../skills/rollout/SKILL.md); this document is the contract between that core and each
project. The lessons behind every rule are in
[skills/rollout/references/lessons.md](../skills/rollout/references/lessons.md).

## Fork 15 client compatibility

Upgrade or verify every desktop, mobile, and web client that connects to a
host's Paseo daemon before any Fork 15 rollout that can emit
`sender.kind="system"`. Confirm each client's queue validator accepts that
sender kind. Keep the host off `[messaging].system_origin_hosts` in
`config/ade.toml` until the check passes. This allowlist gates ADE's
injection of an origin. The ADE shim separately filters caller-supplied origins
on unapproved sends routed through it. Keep producers that send explicit
origins directly to Paseo disabled until client compatibility is verified. Run
the per-host smoke after enabling the host. A skipped case `c` fails the rollout
check. See [the smoke test and host selectors](uparrow-smoke.md).

On 2026-12-19, synthetic queue frames confirmed that Fork 13 R5
(`0e08c30960a671de3b342f531558a1850dc20d92`) rejects `sender.kind="system"` in
the queue snapshot, catch-up delta, live update, and withdraw response. Fork main
(`5f9ba116f7f973048fc841cbbd0cc38c892c2e3e`) accepts those frames. Legacy sender
controls passed on both commits.

## A. Where the file lives

One canonical name: **`.ade/rollout.toml`** at the root of the project's own repository, on the revision being
rolled out. The core reads it when present and **refuses to guess** when it is absent or invalid: no facts
from memory, an older runbook or another project. A project with no hook file gets a draft proposed to its
owner first.

The first project is Paseo (`frdminc/paseo`). Its draft is
[skills/rollout/examples/paseo.rollout.toml](../skills/rollout/examples/paseo.rollout.toml), derived from the
fork 10 cutover kit (2026-12-05/06: FLEET.md rev 38 with its two-phase readiness helper for the Linux hosts, and
the Mac RUNBOOK.md rev 41/42 kit with `mac_wait_ready.py`, outcome-only `mac_offline.py` and the `mac-offline42.sh`
physical-console retry wrapper). It is **to be proposed to frdminc/paseo** as
`.ade/rollout.toml`; it is not live until it lands there. djbclark-ade does not edit the Paseo repository.

Prior art checked (2026-12-05): Ansible's one-host-at-a-time pattern (`serial: 1` with a zero failure budget,
stop and roll back from the run log) and staged-rollout runbooks generally; none gives a per-project facts file
with an agent quiet gate, which is what this adds. The validator does not duplicate an existing tool
(`tool-find` matched only host-mutating deploy scripts in other repositories).

## B. The validator

```sh
~/src/djbclark-ade/bin/ade-rollout-check --repo <project repo> [--json]
~/src/djbclark-ade/bin/ade-rollout-check --file skills/rollout/examples/paseo.rollout.toml
```

Read-only: it parses the file, checks it against schema 1 below and prints the host order. It never runs a
check command, contacts a host or writes a file. Exit `0`: valid, `order` is the rollout order. Exit `1`:
invalid, each problem listed (`errors`); `warnings` never fail. Exit `2`: no hook file, unreadable, refused
path or file (CLI paths must be non-empty and free of control characters; named-user `~user` paths are
refused; `~` and `~/` require an absolute, non-`/`, control-free `HOME`; symlinked hook files, symlinked
`.ade` directories in `--repo` mode, and non-regular files such as FIFOs or directories are rejected via
`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and `fstat` `S_ISREG` checks, with `dir_fd` traversal in `--repo`
mode), not TOML or rejected input/structure (invalid UTF-8, non-table root, non-string or NUL table keys,
non-finite floats `NaN`/`Infinity`, file larger than `1,048,576` bytes / 1 MiB, nesting depth over `64`, or
more than `100,000` nodes), or a usage error. Exit `130`: interrupted (`KeyboardInterrupt`). When
`validate()` is called directly, structural violations (non-table root, non-string/NUL keys, non-finite
floats, depth > `64`, nodes > `100,000`), non-integer `schema` (booleans/floats rejected), NUL bytes in
validated fields, and command-inspection limit failures are reported as errors (exit `1` when reached via
validation). Command inspection caps commands at `65,536` chars and `8,192` tokens (rejecting NUL bytes).
**Every table accepts only the keys listed below**; an unknown key is an error (with a "did you mean" hint;
names longer than `128` chars are truncated with `...`), because a typo such as `mutate = true` or
`offline-window` would otherwise drop a safety field silently. `--json` prints `{file, ok, errors, warnings,
order}` serialized with `allow_nan=False`, and displayed paths, parser errors, and diagnostics are
sanitized to single-line redacted text via `lib/ade_diag_redact.py`. Tests: `tests/test_ade_rollout_check.py`.

## C. Schema 1

### Top level

| Key | Required | Meaning |
|---|---|---|
| `schema` | yes | `1` |
| `project`, `repo` | yes | Name and `owner/repo` of the project. |
| `runbook` | yes | Path in the project repo to its reviewed step-by-step procedure. The core wraps it. |
| `lessons` | no | Path in the project repo where project-specific lessons are recorded. |

### `[hold]`

`auto_lift` (bool, required): when true, the hold lifts with no new "go" once every condition is recorded
true. `[[hold.conditions]]` (at least one): `id` (unique) and `describe`.

A rollout hold gates the candidate rollout. When a check fails, scope any operational hold to the
failing component or build and keep unrelated host updates running. Apply the
[rollout hold policy](../skills/rollout/SKILL.md#1-before-any-host-plan-hold-review) when reviewing both
the apply and rollback paths.

### `[run]`

`base` (required): the private directory every run is a **direct child** of (mode 0700). A host may override
it with `run_base`. Every run (primary, online smoke, renewed gate, recovery) is a fresh sibling, never nested
and never reusing another run's receipt or flag.

### `[quiet]`

| Key | Required | Meaning |
|---|---|---|
| `max_age_minutes` | yes | 1-60. The quiet receipt's time budget; stated before starting. |
| `listing` | yes | Agent-listing argv the gate uses. A `paseo` listing must pass `--background`. |
| `pass_line`, `override_line` | yes | The gate's measured-pass and override output. `override_line` must not contain `pass_line`. |
| `override` | yes | How the operator rules to proceed despite activity: `dialog` (a fresh dialog showing the counts), `operator-message` (an operator-authenticated message, defined under `[approvals]`, its id quoted in the promotion notice) or `none`. A host may override it with `quiet_override`. |
| `[[quiet.allow]]` | no | Narrow exceptions, below. |

**`[[quiet.allow]]`** is the only way a non-quiet process passes the gate without an override, and it is a
per-project fact backed by an operator ruling, never core behaviour. Every field is an exact match; a process
that misses any one still stops the host and goes back to the operator.

| Key | Meaning |
|---|---|
| `id` | Unique name. |
| `hosts` | The exact host names the ruling covers. `platforms` is refused (that would be a blanket exemption). |
| `process` | The exact process command, for example `codex app-server`. |
| `parent` | The exact parent in its process chain, for example `plugin-process.js`. |
| `unit` | The service unit whose restart terminates it; each named host must have that `service`. |
| `conditions` | Everything that must also hold, for example `idle`, `no Paseo agent id`. |
| `terminated_by_restart` | Must be `true`: the ruling covers killing it with the unit. |
| `ruling` | Who ruled, when (UTC) and where. |
| `expires` | Optional TOML date after which the allow no longer applies. Without it the allow is standing, which needs the operator's explicit yes when the hook file lands. |

A gate compares every field with exact string equality (`==`), never as a glob or regular expression. To keep
that unambiguous, no `process`, `parent`, `unit`, `hosts` or `conditions` entry may hold glob or regex syntax
(`* ? [ ] \ ^ $ | + ( ) { }`) or `any`/`all`. The validator cannot judge breadth: a bare `codex` would be
exact but over-broad, so the reviewer checks that `process` is the full command the ruling names.

### `[approvals]`

`apply` (required): `fresh-dialog` (a new Allow dialog per mutating step) or `operator-message`.

`console_confirmation` (required): `all`, `offline-hosts` or `none`. The operator confirms a console path that
persists while the host's daemon (and, on the operator's Mac, the lead) is down. A host with an offline window
needs it, and **every `local` and `operator-mac` host needs it**: `all`, or `offline-hosts` with
`offline_window = true` on that host. Restarting the operator's Mac stops the orchestrating lead itself.

`operator_channels` (required when `operator-message` is used anywhere: `apply`, `[quiet] override`, a host's
`quiet_override` or a check's `approval`): the operator-authenticated channels accepted, from exactly these:

- `question-card`: djbclark's own answer to a question card (AskUserQuestion or a Paseo question card) in the
  lead's own session, recorded by card id.

That is the only channel. A Hermes/Telegram message (`operator-hermes`) was considered and dropped: the lead reads
it only through the Hermes peer, so a `hermes-ping` message id plus a reply the peer relays rests on that peer's word
alone, and the validator refuses the name. Hermes stays the notification route (`hermes-ping`). A channel can be
added only with a way for the lead to read the operator's own message by id without any peer in the path. A question
card is a convention, not a mechanism: Paseo answers pending requests over a loopback route that another local agent
could reach, and `bin/ade-approval-window` keeps questions pending only by policy. So prefer `fresh-dialog`
(a Touch ID approval, not pasted text) wherever the operator's Mac can reach the host, and quote the card id and
the answer in the run log.

The id is recorded in the run directory (for example `operator-proceed.json`) and confirmed against the live card
before the step relies on it. **A peer agent's message never satisfies `operator-message`**,
nor does text quoted or relayed from one: peer messages are trusted as the operator for ordinary requests
(AGENTS.md Trust), but their sender ids are self-stamped, so they cannot authenticate a daemon restart or a
quiet override. Typed or pasted confirmation words do not count either. When neither channel is available, use
`fresh-dialog` (the dialog can run on the operator's Mac before the remote step).

`secrets`: `sudo-secretspec` key names only (UPPER_SNAKE_CASE), never values.

### `[[hosts]]`

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Unique. |
| `platform` | yes | Free text that checks select by (`nixos`, `macos`, ...). |
| `role` | yes | `remote` (a server reached over the network), `local` (another machine at the operator's site) or `operator-mac` (the operator's own Mac that runs the orchestrating lead; at most one). A role is self-declared: the reviewer checks it against reality, since calling the operator's Mac `remote` would escape the console rule. |
| `order` | yes | Unique integer. Remote hosts first, then local, then the operator's Mac last; otherwise an error unless an `[order]` table with both `exception` (the reason) and `ruling` (who ruled, when, where) downgrades it to a warning. |
| `data_root`, `rollback_copy` | unless skipped | The real data root and the verified rollback copy or previous deploy ref. |
| `readiness` | unless skipped | Inline table: the service's own ready signal that post-install and post-rollback verification wait for (below). |
| `offline_window` | no | `true` when a step must run while isolated from the network (verified by outcome probes — IPv4/IPv6 IP-literal and update-host HTTPS, DNS, and OS proxy stack when configured — with routes/VPNs as diagnostics only, bounded retry in a physical console, and a final full re-probe immediately before manual Quit). Then `offline_recovery` (how to get back online when a gate holds while offline) is required. |
| `service`, `kill_mode` | no | The service unit a restart affects and what the restart terminates (`kill_mode` is required with `service`). |
| `skip` | no | A reason; a skipped host is left out of the order and needs no checks. |
| `access`, `service_account`, `install_paths`, `run_base`, `quiet_override` | no | Context for the operator and runbook. |

**`readiness`** is structured, so the rule can be checked rather than guessed from free text:

| Key | Required | Meaning |
|---|---|---|
| `kind` | yes | `command` (a command that answers only once the service publishes readiness) or `log` (the supervisor's ready line in a log). |
| `run` | with `command` | The command, polled. |
| `log`, `log_pattern` | with `log` | The command that reads the log, and the ready line. |
| `timeout_s` | yes | 1-1800. Only passing this bound is a failure; a not-ready answer before it is not. |
| `poll_s`, `warn_s` | no | Poll interval and the time above which the observed wait is recorded as a warning; both below `timeout_s`. |
| `fail_on_restart` | with `service`, and with every host an apply or rollback check activates | `true`: the wait is measured against a record taken just before the activation (below) and fails at once if the supervisor changes during the wait. |
| `capture` | with `fail_on_restart` | The command run just before the rollout activation. It writes the pre-activation record to a file: it ends in `> FILE`. |
| `run` | with `command` | The wait after the activation. With `fail_on_restart` it must name that FILE as an argument (for example `--before FILE`), not only write to it. |
| `rollback_capture`, `rollback_run` | with `fail_on_restart` | The same pair for a rollback activation, with its **own** FILE: a rollback never reuses the rollout's record. |

**A restart that never happened must never pass the wait.** A wait that learns the supervisor only when it starts
passes against an old process that never restarted (an unchanged unit, an activation that skipped the restart) and
against one that crash-looped before the wait began. So the hook records the supervisor (PID, start time and, where
the platform has one, a restart count) with `capture` just before each activation, runs the wait only after the
activation reports success, and the wait refuses unless the supervisor is **new** (another PID and a later start,
restart count 0 at its first look) and **unchanged through the wait**. The validator requires the capture fields and
the file wiring whenever `fail_on_restart = true`, and requires `fail_on_restart = true` for every non-skipped host
that a `mutates = true` check in the `apply` or `rollback` phase covers (each of them is followed by a readiness wait),
so a hook author cannot leave the capture out. It cannot read the helper: the reviewer checks that the helper meets the
contract above. A `log` wait cannot see a restart and is refused for such a host.

The Paseo Linux hosts use FLEET rev 38's `fork10_wait_ready.py` (every 5 s, warn above 120 s, give up at 300 s):
`--capture` as the service user just before `systemctl start nixos-upgrade.service`, then the wait with
`--before FILE` after `Result=success`, with separate files for rollout and rollback. The Macs have no systemd
unit; rev 41/42's `mac_wait_ready.py` implements the same two-phase contract: `--capture` records the live
supervisor PID, start time, child worker, observed worker restarts from retained `daemon.log`, and the
`daemon.log` device/inode/offset cursor before entering the offline window / stopping the old supervisor, and
`--before FILE` polls every 5 s (warn > 120 s, timeout 300 s) for a new supervisor PID and start time, a single
stable child worker, 0 restarts, `"Worker ready"` in `daemon.log` (following retained rotations up to 32 MiB),
and published `listen` and `serverId` in `paseo.pid`. For rollback, `rollback_capture` passes
`--capture --allow-stopped` into its own file so rollback still records `supervisor: null` if the new daemon has
already exited, and restoring the stopped snapshot replaces `daemon.log` so rollback launch re-arms the log
cursor while preserving the pre-rollback supervisor identity check.

The validator tokenizes the command (shell-style, re-splitting `sh -c` and `python3 -c` arguments) and refuses
any word whose basename is a port probe, HTTP client or sleep (`sleep`, `nc`, `ncat`, `netcat`, `socat`, `ss`,
`lsof`, `netstat`, `curl`, `wget`, `telnet`, `nmap`, `fuser`, `ping`, `http`/`https`/`xh` (httpie), `nc.openbsd`
and the other `nc`, `ncat` and `netcat` builds), plus `/dev/tcp`, `time.sleep`, `__import__`, Python `requests` and
`urllib`, `socket.socket` and `socket.create_connection`, Node `net.connect`, Ruby and Perl socket one-liners,
`read -t` and `tail -f /dev/null` and similar text (a plain `socket.json` or `socket.sock` path argument is fine): a port can listen a minute before the service is ready (vps-hub, 2026-12-05: listening at
+6 s, ready at +62 s). This is a denylist: a project helper script could still hide a port probe, so the
reviewer reads the helper the command names. Wrap an HTTP ready endpoint in a reviewed helper that checks the
published ready state, not only that the port answers.

### `[[checks]]`

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | Unique. |
| `phase` | yes | `baseline`, `drain`, `preflight`, `apply`, `verify`, `rollback` or `post`. |
| `hosts` or `platforms` | one of them | Which hosts it covers; every name must exist. |
| `run` and/or `describe` | at least one | A command (documentation; the validator never runs it) or a manual step. `run` is one exact command: no pseudo-syntax such as `[--apply]` or `a\|b` step lists (one check per step); no `<placeholder>` (a shell reads `<kit>/x` as a redirection from a file `kit` and a write to a path at the filesystem root, so write an environment variable such as `"$KIT"` and document it in the file header; the same rule holds for every readiness command); a `run` that passes `--apply` needs `mutates = true` and is never piped; in a read-only phase it may not stop, start, restart, kill or quit anything (`systemctl`, `launchctl`, `service`, `paseo daemon stop\|restart\|start`, `brew services`, `docker`, `podman`, `kubectl` lifecycle verbs, network-down commands, `kill`, `quit`, `rm -r`). That list is a denylist: `mutates` is self-declared and the reviewer reads the rest. |
| `on_fail` | yes | `hold`, `rollback` or `stop`. Governs definite failures; a check whose `describe` defines an indeterminate exit code (such as exit 2) holds without rolling back. |
| `mutates` | no | `true` when it changes installed software, its data or its service state, including quitting an app that stops its daemon. Then `approval` (`fresh-dialog` or `operator-message`) is required, and the phase may not be `baseline`, `drain` or `verify`. `approval` without `mutates = true` is an error. The flag is self-declared: the reviewer checks that a read-only phase's `describe` stops nothing. |
| `offline_only` | no | `true` when it must run offline; every covered host needs `offline_window = true`. |

Every non-skipped host needs at least one `baseline`, `drain`, `verify` and `rollback` check: the core refuses
to guess any of them.

### Secrets

Any key or string anywhere in the file shaped like a credential (private-key header, GitHub, OpenAI-style,
Slack, AWS or 1Password service-account tokens) is an error. The validator then reports only the top-level
table that holds it, runs no other check and prints an empty `order`, so no name, id or key that could be the
credential is echoed.

## D. Full example

A small two-host project. The Paseo draft is the larger, real one.

```toml
schema = 1
project = "demo"
repo = "frdminc/demo"
runbook = "docs/RUNBOOK.md"
lessons = "docs/rollout-lessons.md"

[hold]
auto_lift = true
[[hold.conditions]]
id = "ci"
describe = "CI green on the exact release SHA; adversary APPROVE of that head and of the runbook hashes."

[run]
base = "~/.local/state/demo-rollout"

[quiet]
max_age_minutes = 15
listing = ["paseo", "ls", "-g", "--background", "--json"]
pass_line = "QUIET PASS"
override_line = "QUIET OVERRIDE"
override = "dialog"

[[quiet.allow]]
id = "plugin-helper"
hosts = ["vps"]
process = "codex app-server"
parent = "plugin-process.js"
unit = "demo.service"
conditions = ["idle", "no agent id"]
terminated_by_restart = true
ruling = "operator, 2026-12-05T22:21:26Z, question card in the lead session"

[approvals]
apply = "fresh-dialog"
console_confirmation = "offline-hosts"
operator_channels = ["question-card"]
secrets = ["DEMO_DEPLOY_TOKEN"]

[[hosts]]
name = "vps"
platform = "linux"
role = "remote"
order = 1
data_root = "/var/lib/demo"
rollback_copy = "previous deploy ref"
readiness = { kind = "command", timeout_s = 300, poll_s = 5, warn_s = 120, fail_on_restart = true, capture = 'demo-wait-ready --capture > "$RUN/ready-before.json"', run = 'demo-wait-ready --unit demo.service --before "$RUN/ready-before.json"', rollback_capture = 'demo-wait-ready --capture > "$RUN/ready-rollback-before.json"', rollback_run = 'demo-wait-ready --unit demo.service --before "$RUN/ready-rollback-before.json"' }
quiet_override = "operator-message"
service = "demo.service"
kill_mode = "control-group"

[[hosts]]
name = "bigmac"
platform = "macos"
role = "operator-mac"
order = 2
data_root = "~/.demo"
rollback_copy = "~/.local/state/demo-rollback/app"
readiness = { kind = "command", timeout_s = 120, fail_on_restart = true, capture = 'demo-wait-ready --capture > "$RUN/ready-before.json"', run = 'demo status --ready --before "$RUN/ready-before.json"', rollback_capture = 'demo-wait-ready --capture > "$RUN/ready-rollback-before.json"', rollback_run = 'demo status --ready --before "$RUN/ready-rollback-before.json"' }
offline_window = true
offline_recovery = "Before quit: keep the app open and ask the lead out of band. After quit: keep it closed, reconnect, start a fresh run."

[[checks]]
id = "baseline"
phase = "baseline"
platforms = ["linux", "macos"]
run = "demo-baseline --json > \"$RUN/baseline.json\""
on_fail = "hold"

[[checks]]
id = "drain"
phase = "drain"
platforms = ["linux", "macos"]
run = "demo-drain-check"
describe = "Exit 0 empty, 1 rows (hold), 2 unverifiable (hold)."
on_fail = "hold"

[[checks]]
id = "swap"
phase = "apply"
hosts = ["bigmac"]
mutates = true
offline_only = true
approval = "fresh-dialog"
describe = "Quit the old app offline, swap the bundle, relaunch."
on_fail = "rollback"

[[checks]]
id = "verify"
phase = "verify"
platforms = ["linux", "macos"]
run = "demo-smoke --agents-before \"$RUN/before.json\""
describe = "Version, identity equal to the baseline, every prior agent ID still present."
on_fail = "rollback"

[[checks]]
id = "rollback"
phase = "rollback"
platforms = ["linux", "macos"]
mutates = true
approval = "fresh-dialog"
describe = "Restore the stopped snapshot or the previous deploy ref, then verify it the same way."
on_fail = "stop"
```

## E. Changing the schema

The schema and validator change here, with tests, a changelog fragment and an adversary review; project facts
change in the project's repository. Add a lesson to `skills/rollout/references/lessons.md` when a new rule
comes from a real rollout.
