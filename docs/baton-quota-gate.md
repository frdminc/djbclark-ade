# Baton quota gate (`ade-baton-quota-gate`)

A Paseo plugin that refuses Baton `[Handoff writer]` agent creation when the
writer's target pool has no live quota headroom (operator ruling 2026-12-23:
"do it", answering the paseo-baton-side request that a fixed
`grok/grok-4.7` profile alone does not check quota before each launch).

## What it gates

`plugins/ade-baton-quota-gate` registers one server hook, `agent.create.before`
(a throw from the hook fails the creation — public-docs
`reference/plugins.md#agentcreatebefore`). It acts only on creations Baton
itself marks: the exact writer title `[Handoff writer]`
(`paseo-baton` `BATON_WRITER_TITLE`), or the `baton-writer` label/metadata when
the payload carries it. Every other creation passes through untouched.

## The check

For a writer, the hook parses the target provider (Baton passes one combined
`provider/model` string in `config.provider`; the separate `config.model` form
is accepted too), maps provider to vendor with aiuse's own
`semantics.provider_to_vendor` table (`claude` → `anthropic`), and reads
`aiuse --available --json` (20 s timeout). Usable pools are in `available[]`,
exhausted ones in `unavailable[]`, so the gate reads both. The launch is allowed
only when all of these hold:

- the reading has a boolean `fresh` and the `stale_pools`, `available` and
  `unavailable` arrays;
- the target provider is in neither `stale_pools` nor `unavailable[]`;
- the target vendor has at least one `available[]` row, and every such row is
  `fresh`, `usable_now` and has `headroom_above_floor_percent > 0`.

Freshness is judged per target row: the top-level `fresh` flag turns false for
any stale pool, including one the writer does not use.

Fail closed: a missing `aiuse` binary, a non-JSON or incomplete reading, a
timeout, or a writer with no provider all refuse the launch. One strictness to
know about: a provider with any unavailable pool is refused, so a spent prepaid
API balance listed under `codex` refuses `codex` writers until it is topped up
or excluded in aiuse.

The kill switch is `ADE_BATON_QUOTA_GATE=off` in the daemon environment.

## Boundaries

- The gate judges creation only. A writer whose pool dies mid-turn is not
  stopped by it; the operator's preserve-before-archive ruling and Baton's own
  archive-on-failure behavior still govern that case.
- The gate does not touch the Baton profile settings
  (`~/.paseo/plugin-settings/baton/baton.json`), the `paseo-baton` fork source,
  or any installed file outside this repository.

## Tests and install

`node --test server/quota-lib.test.mjs` covers the marker match,
both provider forms, the vendor map, allow/block verdicts, and the hook's
fail-closed paths with an injected `runAiuse`. Install by the normal plugin
path (`paseo plugin install`) on hosts that run the Baton plugin; until
installed, the gate is inert and the fixed profile remains the only
protection.
