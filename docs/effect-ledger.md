# Local effect ledger

[Central questions C9, “Receipt is not execution”](central-questions-plan.md#c-minimal-architecture-and-durable-contracts)
requires the action receiver to check current consent and ownership, then durably claim the
specific action before attempting it. [Checkpoint C5](checkpoint.md#c-contract-and-ownership)
requires a stable operation key, durable intent, and separate outcome evidence.
`bin/ade_effect_ledger.py` provides the local storage primitive for both plans.

## Library contract

Use one ledger on a local filesystem per lead ownership chain. Select it with
`EffectLedger(path)` or `ADE_EFFECT_LEDGER_DB`. The default is
`~/.local/state/ade/effect-ledger.sqlite`. A whitespace-only environment setting
is invalid. The first explicit write creates the database at mode `0600`.
Every database open, including read-only inspection, requires a parent directory
owned by the effective user and writable only by that user. Writes serialize with
SQLite `BEGIN IMMEDIATE` in WAL mode with full synchronization.

| Call or outcome | Meaning |
| --- | --- |
| `advance_epoch(owner, epoch)` | Record a lead grant already verified against the authoritative ownership source. Repeating the same pair is harmless. A change requires a higher positive epoch. |
| `claim(effect_key, action_digest, owner, epoch, lease_s)` → `Claim` | The caller may attempt the effect after this call returns. Supply a stable operation key and the canonical action's digest. The first claim binds them permanently. |
| `Claim.commit(result)` or `Claim.fail(error)` | Settle a live claim at its original owner and epoch. Store a JSON outcome. Use `fail` only for a known terminal failure. An ambiguous endpoint response leaves intent unsettled. |
| `Replay.result` | A matching committed key returns its saved result, including JSON null, to the current owner. |
| `EffectBusy` or `EffectUncertain` | A live current claim is busy. An expired or superseded unsettled claim is uncertain and stays held. No second claim is granted. |
| `EffectFailed.error` | A matching key already recorded a terminal failure. |
| `EffectConflict` or `StaleEpoch` | The digest changed, a claim is missing or settled, or the owner and epoch are no longer current. |

The host wall clock supplies lease deadlines. The caller must verify the live lead
grant and consent before admission and arrange any fencing at the effect receiver.
The local epoch blocks ledger writes from a superseded owner once the new grant is
recorded. For uncertain effects, use authoritative endpoint evidence or the endpoint's
own enforced idempotency key. This slice provides no reconciliation writer or live
caller integration. Ledger receipts alone cannot establish exactly-once delivery to
an external system.

## Read-only CLI

Run `bin/ade_effect_ledger.py list` or `bin/ade_effect_ledger.py inspect EFFECT_KEY`.
Use `--db PATH` before the subcommand to override the path. Both commands return JSON
and leave ledger data unchanged. A missing ledger yields `[]` or `null` without
creating a database. `inspect --show-outcome EFFECT_KEY` includes the saved payload.
SQLite may maintain its WAL sidecars while reading. Keep outcome payloads free of
credentials and use the read commands on a trusted local path.

Prior art: gizmax/Sandcastle inspired the claim-and-receipt pattern.
