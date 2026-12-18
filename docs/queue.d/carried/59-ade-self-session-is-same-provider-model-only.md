---
id: 59
status: open
order: 62
---
**ade-self-session is same-provider/model only** (2026-11-15, Plektra work, lead checkpoint B5 (c); tendcf regression 2026-11-17): a Claude -> Pi/Go lead handoff had no transaction, ack or finish guard; `ade_self_session.py` inherits source Provider/Model, so add an explicit validated target provider/model/effort contract and preserve checkpoint, successor identity, acknowledgment/accept/finish and rollback across providers, or document a sanctioned path. Tendcf successor `8df34f34-e780-4fa5-a649-620ce395234a` was created natively with chain/predecessor labels but no self-session record; its attempted predecessor archive apparently archived itself, then Pi exited cleanly. Investigate that target-identity/delivery failure before automatic archive; never wake an archived successor merely to obtain an ack. An explicit pool-selection request is a separate routing capability: preserve family/billing/acceptance/freshness gates, never use a pin to relabel stale cash fresh or bypass unknown funding. Coordinate Carried 65/68 rather than masking the stale operator-console reading with a new envelope.
