# selfeval: recurring causes across local operational records (2026-12-06, issue #1297 Step B)

`bin/ade-selfeval` (wrapper) + `bin/ade_selfeval.py` (module). A zero-token, read-only first version: it reads the operational records this
machine already keeps, finds problems that **recur**, and reports a cause only when it is **new** or has **grown**. It names causes, never
items, and never repeats itself. Prior art: the AutoCraft pipeline's self-evaluation step (researched in #1297; ideas only, clean-room).

```
ade-selfeval [--json] [--since 24h] [--prune-after 30d] [--dry-run] [--home DIR]
```

| Flag | Meaning |
|---|---|
| `--home DIR` | home holding `.local/state` (default the real one; tests pass a fake, like `ade-subagent-stalls`) |
| `--json` | machine-readable report (`causes`, `pruned`, `sources`, `exit`, `dry_run`) |
| `--since W` | window for the windowed detectors: `24h` (default), `90m`, `2d`, or a bare number of hours |
| `--prune-after W` | prune quiet causes with no unreported growth after this long: `30d` (default), `14d`, etc. (skipped if any source is unreadable) |
| `--dry-run` | report what a real run would report; create and update nothing |

Exit codes: **0** nothing new or grown; **1** new or grown causes reported; **2** usage error; **3** a source is unreadable (the partial report is
still printed, like `ade-retro`) **or** `causes.json` is corrupt (nothing is written, the file stays byte-identical). Any other failure (a lock or temp file that cannot be written, a full disk) also exits 3 with only the exception type and errno on stderr: a crash is never exit 1.

It never writes anywhere but its own cause state, makes no network call, posts nothing to GitHub, and has no scheduler (see "Later").

Prior art for the silent-success check: gizmax/Sandcastle inspired the pattern.

## I. Inventory: what each source really looks like (bigmac, 2026-12-06)

Read before coding, from the live files (keys and types only; no record text was copied here).

| Source | Path | Observed shape | Used by |
|---|---|---|---|
| Reports | `~/.local/state/agent-reports/<lead-or-session-uuid>/<slice>-report.md` | 3,137 reports in 605 folders. First line `STATUS: working` (1,628), `BLOCKED: <question>` (5) or free text (1,504, finished reports); last line `DONE` (3,046), `AC_DONE:` (6), `BLOCKED:` (1). Reads the first line and, for a completion claim, the final 8 KiB. Report text stays out of evidence. | `blocked-repeat`, `silent-success` |
| `.done` markers | `<report>.done`, `<report>.done.ack`, plus `.done.rN`, `.inbox.md`, `.replies.md`, `.send.log` variants | 2,958 `.done`; 624 `.done.ack`. **Only 73 of 605 folders hold any ack**: the Agent-tool sub-agent folders never do, so an unacked marker there means nothing (a 24 h probe: 163 unacked markers, 3 of them in acking folders). | `done-unacked`, `silent-success` |
| Sub-agent stalls (live) | `ade_subagent_stalls.scan(cfg).stalled` (imported, not reimplemented) | `Stall` objects: `agent_id`, `cls` (class from PR 1307: `progress-stop`, `infra-kill`, `api-error-quota`, `work-failure`), `transcript_mtime`. | `stall-repeat` |
| Stall audit (history) | `~/.local/state/djbclark-ade/subagent-stalls/stall-audit.jsonl` (the directory is `subagent-stalls`, not `stalls`) | Written only by `ade-subagent-stalls --notify`: `{time (…Z), agent_id, report, class, parent, action, detail}`. **Absent on bigmac today** (`--notify` has not run since PR 1307), so it is read when present and a missing file is `absent`, not an error. | `stall-repeat` |
| load-watch incidents | `~/.local/state/load-watch/incidents.jsonl` | 1 record: `{id, t, load1, ncpu, cores, agent, session, sid, cwd, repo, procs[], relayed, brief, dry_run, ack}`. `t` is **naive local time** (no `Z`); `ack` is present once acknowledged (`load-watch ack ID NOTE` rewrites the file). Reader: `incidents()` in `bin/load-watch`. | `incident-lingers` |
| load-watch guard | `~/.local/state/load-watch/guard.jsonl` | 164 records `{t (naive local), label, event, detail}`; events `cooldown`, `re-test`, `passed`, `reset`, `stopped-for-good`, `released`. `detail` is untrusted free text and is never emitted. | `guard-stopped-for-good` |
| approval window | `~/.local/state/djbclark-ade/approval-window/permits.jsonl` | 393 records `{time (…Z), agent, command, decision, provider, request, rule, tool}`. `decision` is `hold` (107; rule `kind:question`: a question card kept pending) or `error` (286; rules `list:daemon answered HTTP 401` ×278, `list:daemon unreachable: URLError` ×8). | `permit-kept-repeat`, `permit-error-repeat` |
| gh write audit | `~/.local/state/djbclark-ade/gh-audit/writes.jsonl` (PR 1307) | 99 records `{time (…Z), id (12 hex), pid, sub (pr\|issue), verb (create\|comment\|close), state, cwd, repo, target, exit?, signal?}`. Per `id`: `started` then `done` (40) or `failed` (8); `refused` (2) stands alone; 1 `started` has no pair yet. `cwd`, `repo` and `target` are not trusted text and are never emitted. | `gh-write-failed-repeat`, `silent-success` |
| Completion notice receipts | `~/.local/state/djbclark-ade/completion-notice/sent.jsonl` | `completion-notice --send` appends `{time_ns, id, report, marker, report_mtime_ns}` for a local report after broker acceptance or Paseo queue admission or delivery. The record carries a message ID hash and a path relative to `agent-reports/`. Added 2026-12-14. The sender uses the launch receipt to recover paths for PR-only notices and custom markers. Workers can also pass `completion-notice --send --done PATH` for a custom marker beside the report. Missing-marker detection covers receipt-backed sends. A NATS `local-buffered` response is queued for later publication and has no acceptance receipt from this invocation. | `silent-success` |
| cloud inbox | `~/.local/state/djbclark-ade/cloud-inbox/inbox.db.unacked-meta.json` (S9 Phase 2, atomic payload-free metadata projection from `ade_cloud_inbox.py`) | Strict JSON `{"version": 1, "updated_at": ..., "truncated": bool, "recent_truncated": bool, "unacked": [{"inbox_id", "received_at", "transport"}, ...]}` (regular non-symlink file, <= 4 MiB; producer serializes dirty-mark + SQLite commit + projection publish under one per-DB `flock` and allocates a dedicated 5,000-row quota to overdue `2 h..7 d` rows ahead of up to 1,000 recent `<2 h` rows so fresh traffic never displaces overdue rows). Time-aware coverage contract: if `inbox.db.unacked-meta.dirty` exists, `inbox.db` exists without a projection, `truncated` is true, or `recent_truncated` is true with `now > updated_at` (or missing `updated_at`), the source is marked `unreadable` (exit 3, instructing `ade-cloud-inbox sync-meta`) while still emitting all visible overdue findings. `payload_json` and sender text are never present or read, and zero SQLite WAL sidecars or temp files are ever written (true zero-write `--dry-run`). Absent until S9 cloud inbox is active. | `cloud-inbox-unacked` |
| sign verify audit | `~/.local/state/djbclark-ade/sign-audit/verify.jsonl` (S9 Phase 0, `ade_sign.append_audit`, last 8 MiB JSONL) | Payload-free JSONL records `{ts, op, ok, failure_class, claimed_key_id, nonce, receiver_scope}` where `ok` is `false` and `op` is in `{"verify-message", "check-approval"}`. Absent until item-24 verification has run. | `sign-verify-failed-repeat` |
| `fleet_drift_repeat` | Fleet drift observed for over 24 h with the latest observation within 45 minutes | `fleet-drift-repeat:<cause>` | Fleet cause and episode start |
| fleet doctor | `~/.local/state/djbclark-ade/fleet-doctor/causes.json` | Host-local drift episodes and observation timestamps. If the file is invalid, move it aside before resuming doctor repairs or notifications. The next run rebuilds the state with fresh episodes. | `fleet_drift_repeat` |

Dropped or deferred, with the reason: **`WAITING:` / `waits.jsonl`** (`docs/wait-kinds.md` is ruled design only; no tool writes it).

## II. Detectors

Each is a pure function `(records, now) -> list[Evidence]`; `Evidence` is `{cause, id, time, line}`. A detector returns nothing below its
threshold. Windowed detectors take `--since` (default 24 h); the others have a fixed window.

| Detector | Rule | Cause key | Evidence id |
|---|---|---|---|
| `stall-repeat` | >= 3 distinct stalled sub-agents of the same class in the window (live `scan()` plus `stall-audit.jsonl`, one entry per agent) | `stall:<class>` | `stall:<agent_id>` |
| `blocked-repeat` | >= 3 reports in the window (`--since`, default 24 h) whose first line is `BLOCKED: <reason>` with the same normalized reason (lower-cased; paths, long hex ids and digits removed; non-letters collapsed) | `blocked:<hash8>` (first 8 hex of SHA-256 of the normalized reason) | `report:<hash12 of path>` |
| `done-unacked` | a `<report>.done` older than 2 h with no `<report>.done.ack` **from this completion round** (an ack older than its marker is a previous round's: a re-tasked worker renames `.done` to `.done.rN` and leaves the old ack; same test as `bin/ade-tidy`), in a folder where this lead acks at least one other marker (`--since` bounds how old) | `done-unacked` | `done:<hash12 of path + marker time>` (each round has its own id) |
| `incident-lingers` | a load-watch incident with no `ack`, aged 1 h to 7 d | `health:load-watch` | `incident:<id>` |
| `guard-stopped-for-good` | a load-watch `guard.jsonl` `stopped-for-good` event in the window (`detail` text is never emitted) | `guard-stopped-for-good:<label>` (label reduced to `[A-Za-z0-9:_.-]`) | `guard:<hash12>` |
| `permit-kept-repeat` | >= 5 **distinct requests** (agent + request + rule; the approval window logs the same pending `hold` on every watch pass: 107 rows were 26 requests on bigmac) with `decision: hold` and the same `rule` in the window | `permit-kept:<rule>` (rule reduced to `[A-Za-z0-9:_.-]`) | `permit:<hash12 of agent, request, rule>` |
| `permit-error-repeat` | >= 3 approval-window `permits.jsonl` records with `decision: error` and the same `rule` in the window (`command`, `request`, `provider`, and `tool` are never emitted) | `permit-error:<rule>` (rule reduced to `[A-Za-z0-9:_.-]`) | `permit-error:<hash12>` |
| `gh-write-failed-repeat` | >= 3 `failed` gh writes of the same `sub`+`verb` in the window | `gh-write-failed:<sub>-<verb>` | `ghwrite:<id>` |
| `silent-success` | After 900 seconds and within `--since`, a GitHub write start lacks a `done` or `failed` with the same ID, a current `.done` marker lacks a finalized report, or an accepted completion notice lacks a `.done` marker. | `silent-success:<kind>` | GitHub write ID or hash of report path and marker timestamp or message ID |
| `cloud-inbox-unacked` | an unacknowledged S9 cloud inbox message aged 2 h to 7 d with valid 24-hex `inbox_id` and allowlisted `transport` (read strictly from `inbox.db.unacked-meta.json`; `payload_json` is never present or read) | `cloud-inbox-unacked` | `cloud-inbox:<inbox_id>` |
| `sign-verify-failed-repeat` | >= 3 failed item-24 verification or approval audit events (`ok: false`, allowlisted `op` in `verify-message` \| `check-approval`) of the same `op` in the window | `sign-verify-failed:<op>` | `sign-audit:<hash12>` |

For the report check, a first line beginning with `STATUS: working` is unfinished even if an older `DONE` remains at the end.
A final `DONE` may be followed by an `AC_DONE:` verdict line. A `BLOCKED:` first line or a `NO-REPORT:` marker
declares an explicit stop and is excluded. The sweep pairs custom markers using local launch or acceptance receipts.
Without an association, it only considers regular `*-report.md.done` files. For a custom marker with no launch receipt,
pass `--done PATH` to record its association. The notice check allows two seconds of timestamp skew. A current marker must
be at least as recent as the recorded report version, and a rotated marker must also date to before acceptance. The detector
reports missing evidence and keeps source records intact.

## III. Cause state contract

`~/.local/state/djbclark-ade/selfeval/causes.json` (directory 0700, file 0600; written atomically: temp file in the directory, `fsync`, `os.replace`,
under an exclusive `flock` on the sidecar `causes.json.lock`; the `ade-nightly-learning` pattern).

```json
{"version": 1, "causes": {"<cause key>": {
  "first_seen": "…Z", "last_seen": "…Z", "distinct_count": 4,
  "last_reported_at": "…Z", "reported_count": 3,
  "evidence": [{"id": "…", "time": "…Z", "line": "…"}]}}}
```

* **Counting.** An evidence `id` already stored is not counted again. Once the list holds 50 entries, a piece older than the oldest kept one (ordered by `(time, id)`) is not counted either. The list keeps the newest 50; `distinct_count` counts every piece ever counted, not the list length.
* **New** = the cause key is not in the state. **Grown** = `distinct_count > reported_count` **and** `last_reported_at` is at least 24 h old. Only new and grown causes are reported; reporting sets `last_reported_at` and snapshots `reported_count`. Growth inside the 24 h is counted, not reported, and is reported on the first run after the 24 h pass, even when the cause no longer fires (the check covers the whole state, not only this run's evidence).
* **Dry run** reads the state (a corrupt one still exits 3), computes the same report in memory, and writes and creates nothing, not even the directory.
* **Corrupt state** (not JSON, wrong version or shape, malformed entry or timestamp, empty file, unreadable): exit 3 before any scan, message on stderr, the file never touched. A human fixes or moves it.
* **Stale-cause pruning.** A cause that did not fire in the current run, has no unreported growth (`distinct_count == reported_count`), and whose `last_seen` is at least `--prune-after` (default `30d`) old is removed from `causes.json` after the 24 h growth check (so unreported growth is always reported before a stale cause is removed). Pruning is skipped when any source is `unreadable` (exit 3), never writes under `--dry-run`, and keeps exit code `0` when no new or grown causes are reported. If a pruned cause fires again later, it is reported as `new`.
* `distinct_count` is exact until a cause holds more than 50 pieces. After that the dedup key (the id) can no longer see an evicted piece, so an item whose evidence time moves later (a report or marker `mtime`, a stall's newest transcript time) can be counted again: a drift upward, never a miss.

## IV. Evidence hygiene

* A line carries **ids and paths only**: agent ids, report and marker paths, hashes, incident and gh-write ids, small enums (`class`, `sub`, `verb`), an exit code. Never a report body or reason, a title, a command, a `cwd`, `repo` or `target` field, or any other free text. A BLOCKED reason enters only as the hash of its normalized form.
* Every stored or emitted line and cause key is run through a scrub anyway (evidence times keep microseconds so the newest-50 order never ties inside a second; the report is written and flushed to stdout before the state records it as reported, so a failed write never silences a cause; the wrapper sets `sys.dont_write_bytecode`, so a run creates no `__pycache__`; a report file that cannot be opened marks `agent-reports` unreadable (exit 3) and the scan goes on; control characters become `?`, so a file name cannot forge a report line or an escape sequence; a record stamped more than a minute in the future is a clock fault and is dropped by every detector): GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), `sk-`, AWS (`AKIA…`, `ASIA…`), NATS NKey seeds (`SA…`/`SO…`/`SU…`/`SC…`/`SN…`/`SX…`), JWT (`eyJ…`; an underscore before a prefix still counts as a boundary) and PEM `-----BEGIN … KEY-----` headers become `[redacted]`.
* Values that name a cause (`class`, `label`, `rule`, `sub`, `verb`) are reduced to `[A-Za-z0-9:_.-]`, bounded and scrubbed; ids from files must match `[0-9A-Za-z][0-9A-Za-z_-]{0,63}`; diagnostic source paths in the output are scrubbed too (the real path is still used to read).
* A JSONL source must be a regular file (a FIFO or device is `unreadable`, never opened) and is read from its last 8 MiB; single malformed lines are skipped and counted; a file whose every line is malformed is `unreadable`.

## V. Tests

`tests/test_ade_selfeval.py`, run with `bgrun ./bin/pytest -q tests/test_ade_selfeval.py`: the relations above (duplicate evidence, the 51st piece, the 24 h gate, stale-cause pruning, byte-identical corrupt state, dry run), hygiene (untrusted report text, token shapes, token-shaped file names never reach output or state), every detector above and below its threshold, an unreadable source (exit 3 with a partial report), a read-only snapshot check over every scanned source, and the wrapper end to end. Mutation checks (2026-12-06, one at a time): removing the id dedup, the older-than-oldest guard, the 24 h gate, the count snapshot, the scrub or the corrupt-state refusal, and lowering a threshold, each fail a test.

## Later (not in this version)

1. A model investigation step: for a reported cause, one bounded read-only agent that reads the evidence paths and answers with a `path:line` rule naming the code or doc that lets the cause recur.
2. Proposing `docs/queue.md` lines or GitHub issues from a reported cause, through the operator (this tool never posts).
3. Scheduling through `bin/ade-sched` (docs/scheduling.md); today it is run by hand.
4. Reading `WAITING:` report lines and `waits.jsonl` once `docs/wait-kinds.md` ships a writer (wait kinds and their Delayed bounds).
