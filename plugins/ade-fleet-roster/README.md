# ade-fleet-roster: read-only Fleet roster

Paseo **client** plugin (no server half): one `Fleet` sidebar item and screen on the local daemon that sorts
agents into three primary buckets and adds a separate Unread flag. It has no controls: no steer, approve,
archive or send. Track 0 of the dashboard plan (Surface A), 2026-12-13.

## What it shows

1. **Needs Action**: agents in an `error` state (machine-detected) and, only when a fresh host-qualified
   feed exists, stalled agents. Operator blockers are not shown: no verified source exists, so they read
   `unavailable`, never zero.
2. **In Progress / Waiting**: running agents, and idle agents that carry an `ade.wait` label or have a running
   child. The wait reason is one of the ten kinds in `docs/wait-kinds.md`; anything else is shown literally as
   `unknown`.
3. **Idle / Closed**: idle, closed, archived and retired (`ade.retired`) agents. Collapsed by default. An
   actionable child (needs action or unread) of a collapsed parent stays visible under it as a `↳` row and is
   not counted twice.
4. **Unread** is a flag, not a bucket. It is set when an agent's deliverable label (`ade.deliverable`,
   `ade.report` or `ade.pr`, an opaque value) changes after the viewer last looked, and it survives the action
   clearing. A completed turn is never a deliverable. State is local to the viewer (`localStorage` when the
   client has it, else memory); the first snapshot only baselines. Selecting a row or following its link counts
   as looking.

Each agent is counted once, in its single primary bucket. A missing data source reads `unavailable`, not `0`.

## Data (read only, existing sources)

- Paseo agent snapshots: paginated `paseo.agents.list` (pages of 200) plus the live `agents.subscribe` stream,
  coalesced every 250 ms. A failed later page shows a "Partial" warning; a failed feed shows "unavailable".
- Workspace titles: `paseo.workspaces.list`, decoration only.
- Structured labels: `ade.box`, `ade.repo`, `ade.kind`, `ade.wait`, `ade.retired`, `ade.deliverable`,
  `ade.report`, `ade.pr`, `paseo.parent-agent-id`.
- **Native permission and question cards are not read at all.** That is gated behind the Phase 0
  central-questions work (`frdminc/paseo#16`). The screen says plainly that central questions aren't supported yet.
- **Stalls:** `ade-subagent-stalls` has no cheap read-only server source today, so the screen shows
  `Stalls: unavailable`. The model already accepts a feed and only counts entries that are host-qualified,
  parse, and are under five minutes old (`acceptStall`); stale or wrong-host entries are ignored and counted.

## Inert rendering

Every string from agents, labels or GitHub is plain `<Text>`: control, bidi, zero-width and tag characters are
stripped, whitespace collapses, and lengths are clamped (`shared/sanitize.mjs`). Previews keep the head and the
tail of a long title so titles sharing a long prefix stay distinguishable; colliding previews get a short id
suffix. Jump links (`Open agent ›`) are navigation only, use the full validated id (never preview text), and
only appear when the host provides `navigation.openAgent`.

## Layout

`shared/` holds the pure model (`roster-model.mjs`, `sanitize.mjs`, `roster-model.d.mts`) so a future single
dashboard plugin can reuse it. `client/` holds the React Native view and the feed hook. Selection is an id in
state and rows have stable keys, so a refresh keeps selection and scroll position.

## Out of scope

Multi-host (Paseo's host picker selects one host's daemon; the roster never merges hosts), `ade-questions` and
central-question schemas, any ledger or writer, automatic sends.

## Test and typecheck (no install)

```sh
node --test plugins/ade-fleet-roster/shared/roster-model.test.mjs plugins/ade-fleet-roster/shared/sanitize.test.mjs
tsc -p plugins/ade-fleet-roster/tsconfig.json   # needs ~/src/paseo as a sibling checkout
bin/pytest tests/test_ade_fleet_roster_plugin.py  # run under bgrun
```

Installing is a separate, operator-approved step: `paseo plugin install <path>/plugins/ade-fleet-roster`.
