### Added

- Added `bin/ade-uparrow-smoke` (per-host "never press up-arrow" gate: a scratch agent must receive an idle peer message, a Class 1 and a Class 3
  message during a long turn, a sourceless send and a human prompt after a Stop, and optionally a cross-host item, with no click; receipt
  `ade.uparrow-smoke.receipt/v1`, exit 0/1/2/3, final `ade-queue-age` scan) and `bin/ade_send_origin.py`, the shared, feature-detected
  `PASEO_SEND_ORIGIN` helper that ADE senders and the `paseo` shim use so scripted sends drain on idle on Paseo Fork 15+ and stay unchanged on
  an older daemon; a marked send queues instead of interrupting by default, is never Stop-held and never un-archives its target (#1634)

### Changed

- Changed `ade-queue-age` to alert on any `held-idle` item (grace now 0, severity `alert`, `ALERT` notices; `--grace 60` restores the old
  threshold) and made the sourceless ADE senders mark their sends with an `ade:<tool>` origin (#1634)
