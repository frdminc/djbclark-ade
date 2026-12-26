# NO-REPORT detector (2026-12-04, issue #1287)

`bin/ade-worker-run` writes a **launch receipt**; `bin/ade-no-report-watch` (module `bin/ade_no_report.py`) joins receipts to live
workers and tells the lead when a worker's first turn ended **without calling any tool** and its report stub is untouched. Zero model tokens. It never retries,
archives or edits a worker, and never touches the stub.

## Why

On 2026-12-04 a Codex worker (gpt-6-luna, low effort, 35f8c57d-8a9d-46ee-8e03-b2f1f3a21bd9) ended its first turn after 7 seconds with a
text-only "BLOCKED" answer and zero tool calls. A turn that calls no tool cannot write the report, the done marker or a completion
notice, so the lead's `wait-file` on `donePath` had nothing to observe until its timeout. A footer reminder cannot cover this.
Evidence: `~/.local/state/agent-reports/f6ace2b4-c233-48f4-bf6d-c666685191f9/budget-blocked-report.md` sections III and IV.

## The receipt

After a successful launch `ade-worker-run` writes `~/.local/state/djbclark-ade/no-report/receipts/<agent id>.json`
(`$ADE_NO_REPORT_DIR` overrides the directory; mode 700, files written atomically): worker id, lead, cwd, workspace, slice, report and
done-marker paths, and the identity (device, inode, size) of the stub the launch reserved. A brief-labelled report that did not exist
at launch gets a receipt with `stub: null` ("untouched" then means "still absent"); a labelled report that already holds more than the
stub gets none (nobody's stub to judge, one stderr note). No receipt for `--no-footer`, a failed launch, or a worker stopped for a
claim failure. A receipt that cannot be written is a stderr warning, never a failed launch. The launch JSON is unchanged.

## What the watcher decides

`ade-no-report-watch [scan]` is one pass over every receipt (an advisory lock allows one pass at a time). For a `pending` receipt:

1. Older than `--max-age-h` (48): `expired`.
2. Report state: the stub replaced or rewritten (any change), or the done marker present: `reported`, nothing sent.
3. Read the worker through the loopback daemon (read only): archived: `archived` (the lead's own act). Settled means status `idle`, no
   pending permission or question card, and the timeline is exactly the launch brief (one user message) followed by an answer or
   error with **no tool call at all** and no second page of history. Anything else (`running`, `initializing`, `closed`, `error`, a
   card, no turn yet, a turn that called a tool, a re-task or any later user message) is `busy` and resets the grace clock. A worker
   that used tools and went idle may be waiting on a background job or its lead: the stalls and deadline tools judge that, never this
   one (`DECIDED`, adversary r1 M1). Unreadable daemon: left as it was, judged next run.
4. Settled: the receipt records `idle_since` and the daemon's `updatedAt`; a changed `updatedAt` restarts the clock. After
   `--grace-s` (90) it looks again: stub, marker and a fresh daemon read must all still agree.
5. Then, in order: **create the done marker exclusively** (`O_EXCL`, no symlink) with first line
   `NO-REPORT: worker <id> ended its first turn without calling any tool ...`, so a waiter on `donePath` wakes and reads the
   outcome; a marker that already exists means the worker won (`reported`). The stub is checked once more: a report that appeared
   meanwhile removes our marker when the worker has not touched it (same inode, mtime and text; no `.done` may sit beside a
   half-written report) or empties it when the worker's own `touch` already claimed it, and no notice goes out (`raced`). A marker
   that cannot be written (missing or unwritable directory) is recorded and the notice says so; one bad receipt never stops a pass.
6. **One notice to the lead**, a machine-generated one-paragraph `paseo send --no-wait` through the ADE send guard shim, sent only
   when the lead (or, after a self-handoff, its successor, which the shim redirects to) is `idle` and not archived: a busy lead is
   never interrupted, an archived one never woken. Definitely not sent (busy lead, exit 2): state `marked`, retried each run, and
   re-checked first: a report that appeared meanwhile cancels the notice (`skipped-late-report`). A send that was attempted with an
   unknown result (timeout, other exit code) or a guard refusal is final (`notified`, `notice: "unconfirmed"` / `"refused-by-guard"`),
   as is a crash between `sending` and its record: **at most one notice per launch**; the done marker already carries the outcome.
   The notice is also held (state `marked`, retried) while the lead or its successor has an open permission or question card, or its
   card state cannot be read: a sourceless send would answer the card with the notice text. When a late report cancels the notice,
   our NO-REPORT marker goes too (removed when the worker has not touched it, emptied when its `touch` already claimed it; never
   with `--dry-run`). Residual: the check and the unlink are separate calls, so a worker `touch` landing in that microsecond
   window can lose its marker (r3 LOW-3); the report itself is already written then, and the lead reads it.

State is in the receipt, so a restart or a watcher that attaches after the turn ended replays the same decision (the grace clock
survives; a turn that ended an hour ago is judged on the next pass).

## Decisions worth knowing

- **Waiters see the outcome through the done marker** (`DECIDED`, reversible): waiters already watch `{done}`, and the footer already
  names `NO-REPORT: ...` as a closing class (rule 22). The marker is never created over a worker's own, and the stub stays
  `STATUS: working`. A worker the lead re-tasks later should `rm` the NO-REPORT marker first (`skills/fan-out` re-task rule: rename
  `.done` to `.done.rN`), since `touch` keeps its text.
- Receipts expire after 48 h; a receipt for an agent the daemon does not know stays pending until then.
- `ade-no-report-watch list [--json]` shows every receipt and its state; `scan --dry-run` judges and prints, writes nothing. Options
  belong after the subcommand (`--dry-run scan` is an error; options alone mean `scan`). A receipt in a final state is removed after
  `--prune-days` (14); the log shows warnings and events only (`--verbose` adds one line per open receipt).
- A receipt is only accepted when the done marker sits beside the report and the slice name is a plain slice name.

## Unacked `.done` check (`2026-12-21`, issue #1836)

When a receipt has transitioned to `reported` (the worker wrote its report and `.done`), subsequent `scan` passes also
track regular worker `.done` markers that have no sibling `<done>.ack` (ignoring `NO-REPORT:` markers and symlinks).
If the same `.done` file `(dev, ino, mtime_ns)` stays unacked for at least `--unacked-done-s` seconds (default `1800`,
30 minutes) within `--max-age-h` and the worker is not archived, the watcher sends the lead at most one `UNACKED-DONE`
notice through the same guarded sender (skipped by `--dry-run`). Keying by `(dev, ino, mtime_ns)` lets a later round's
fresh `.done` file re-arm automatically.

## Confirmed Pi caps

For recent launch receipts, the watcher also checks live terminal Pi errors,
including workers that already wrote their reports. It joins receipts with a
batch of raw daemon snapshots and uses only the structured provider error in
`lastError`. A confirmed cap invokes the shared Pi block writer. The receipt
records that the launch's cap was handled without storing the provider error.
See [Pi defaults](pi-defaults.md#c-failure-and-recovery).

The regular `ade-progress scan --yes` reuses its daemon snapshot batch for the
same receipt check. This runs every five minutes via the Linux Progress timer
and the macOS agent sweep. That pass only checks the latch and leaves the
report and notice workflow to the optional no-report watcher. It opens only
receipts for errored Pi workers whose receipt files were modified within the
48-hour window. The optional watcher handles receipt expiration and pruning.

## Install (operator; merging changes nothing live)

The job is inventoried with `chosen = false` in `config/ade.toml`. To run it:

```sh
bin/ade-sched --backend launchd --set "__STATE__=$HOME/.local/state/djbclark-ade/no-report" \
  render config/launchd/com.djbclark.ade-no-report-watch.plist
bin/ade-sched --backend launchd reconcile --yes --name ade-no-report-watch
```

Check with `launchctl print "gui/$(id -u)/com.djbclark.ade-no-report-watch"` and `bin/ade-no-report-watch list`. Roll back with
`bin/ade-sched --backend launchd uninstall com.djbclark.ade-no-report-watch`. The report workflow judges pending receipts when it starts (anything older than 48 h expires).

## Limits

- Detection is by settled state, not by event subscription: the notice arrives about `grace + one interval` (about 2.5 minutes) after
  the turn ends.
- Only workers launched through `ade-worker-run` with a footer have a receipt; a plain `paseo run` has none.
- A worker that ended its turn on a question or a progress-only report is `reported` (its stub changed) and is the lead's to read.
