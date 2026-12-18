# Advisory quota reminders (2026-11-12)

At every batch boundary the lead runs `python3 bin/quota_nudge.py`.
`python3 bin/route_agent.py show` also prints the reminder. Both reuse the
router's merged `aiuse --available --json` and `paseo usage ls --json` reading;
the existing router environment variables support offline fixtures.

Paseo's native Claude report omits its pool family (verified 2026-11-12), so
the Paseo ingest treats that missing family as `default`. Explicit Claude
families and all other providers still require a matching configured pool.

`config/quota-advisory.toml` owns default thresholds and optional `[pools.ID]`
overrides. Values are percent **remaining**, inclusive at each boundary:
10 or less is critical; 30 or less is conserve; above that is ok. These global
values are the **fallback** (2026-12-05, two Claude accounts): a wrap-up or
handoff costs roughly fixed absolute tokens, so when the pool's account reports
aiuse's price-scaled `floor_percent` (`clamp(reserve_usd / monthly_price * 100,
2, 20)`, see aiuse `docs/json-contract.md` "Headroom floors"), the lines are
`critical = floor * critical_floor_multiple` and `conserve = floor *
conserve_floor_multiple` (config keys `[thresholds]`, 1 and 3): 5 / 15 on the
$200 Max 20x, 20 / 60 on the $20 Pro. An explicit `[pools.ID]` value still wins;
removing the two multiples switches derivation off. The level is judged on the
pool's `remaining`, which is the tightest window (aiuse's headroom is the least
over every window, the Pro account's weekly window included), and the printed
line names the binding window, the account and the lines used.

Two Claude accounts share one aiuse `pool_id`/family and differ only by
`account`. A default `claude` launch runs as the **live login**
(`oauthAccount.emailAddress` in `~/.claude.json`, the field cswap itself reads;
`$CLAUDE_CONFIG_DIR` is ignored because the daemon launches workers on the default login), cross-checked against cswap's
record (`~/.claude-swap-backup/sequence.json`, `activeAccountNumber` and the
slot's `email` only): the record can be stale after an in-session `/login`, so
a disagreement means unknown. `route_agent` lets only the live account's rows
fund the `claude` pool; any other account is listed under `other_accounts` and
printed as "not launchable by default" (`cswap run N` per terminal can use it,
the router does not plan that). An unknown account keeps the old fail-closed
fold (the tightest reading wins). `ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT` is a
fixture override (empty means unknown); never export it in a long-lived shell.
The `--available` path only: the snapshot-file fallback and `excluded[]` still
fold both accounts (closed, never open). Missing,
invalid, future-dated or stale per-pool readings are unknown, never ok. The
maximum age is configured independently of routing. Unknown config prints an
unavailable reminder and does not fail the batch. No daemon, prompt hook,
blocking quota guard or live auto-routing change is installed. The old
`claude/hooks/quota_nudge.py` inspired the level/profile reminder; it remains
unchanged and the deleted guard is not revived.

The operator can explicitly record a spending intention:

```sh
python3 bin/quota_nudge.py --set-profile antigravity \
  --name "use expiring agy headroom" --until 2026-11-13T00:00:00-05:00
python3 bin/quota_nudge.py --set-profile openai \
  --name "OpenAI metered: allowed" --until 2026-11-13T00:00:00-05:00
python3 bin/quota_nudge.py --clear-profile openai
```

`--clear-profile` rejects `--name` and `--until` without changing profile state.

Use the exact pool id from `show`. A profile is visible even if its pool has
no current measurement; that pool stays unknown. Profiles are operator intent,
not grants: they never alter ranks, billing, disabled pools, frontier gates,
Fable settings, Pi acceptance, model/effort, or plan/route eligibility. Even a
profile named "allowed" cannot authorize a dispatch that existing gates reject.

Profiles live outside git at `~/.local/state/ade/spending-profiles.json`
(`ADE_SPENDING_PROFILES` overrides it for fixtures). Timestamps require an
explicit timezone and a future expiry. Every read drops expired or malformed
entries; expiry needs no timer or cleanup write. Set/clear prune old entries
and atomically replace the file. Concurrent operator set/clear commands should
be serialized (last writer wins). Merely reading a reminder writes nothing.
