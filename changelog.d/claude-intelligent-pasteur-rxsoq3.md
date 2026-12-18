### Changed
- `bin/ade-subagent-stalls` gave each stall a class (`progress-stop`, `infra-kill`, `api-error-quota`, `work-failure`),
  sent the parent's resume notice at most once per sub-agent and never after a quota or login death or a second stall,
  added a check-first warning when the last command had a side effect, `--no-resume-send`, and the `stall-audit.jsonl`
  audit (#1307)
- `docs/wait-kinds.md` recorded the operator's rulings (all ten kinds, `WAITING:` as line 2 of a report, a capped and tuned
  `until`, the lead plus the operator notified of a Delayed operator wait) and designed a tuner that adjusts each kind's
  bounds from measured wait times (#1326)
- `docs/wait-kinds.md` settled the review follow-ups of #1327 before implementation: a `crossed` log line, a `cancelled` end
  for archived workers, ends read from the re-check source, deadline kinds held at or above their seed, late-wait notices sent
  through the no-report watcher's sender, `until` required for `quota`, no weekly Delayed count, a `bound_source` log field,
  and operator rulings VIII.6 (the until cap covers `backoff`) and VIII.7 (tuner numbers accepted, with damped steps after a
  reversal) (#1338)

### Added
- `bin/ade-gh-guard` wrote a `started` line before every outward GitHub write and a `done`/`failed` line after it
  (structure only, no body text) to `~/.local/state/djbclark-ade/gh-audit/writes.jsonl` (#1307)
- `docs/wait-kinds.md`, a design for a closed set of wait kinds and an optional `WAITING:` report line, for an operator ruling (#1307)
- An escalation-ladder design section in `docs/dynamic-model-effort.md` and a cause re-check note on queue Carried 67 (#1307)

### Security
- The adversary marker gate and the `gh` shim judged the bodies of `gh pr revert` and `gh pr merge` (`--body`, `-b`,
  `--body-file`, `-F`), so a live APPROVE marker there was refused like any other write (#1322)

### Fixed
- `bin/ade-gh-guard` audited any `gh api graphql` query containing `mutation` (a `#` inside a string no longer hid one),
  held signals from before the `started` line, gave a ^C in the child the default action instead of a traceback, read
  `issue develop -c`/`-l` as switches, and still judged a write from a removed working directory when it named no
  relative file, and refused such a write even with a flag value before its verb (`gh pr -R o/r merge`) (#1322)
- The `gh` write guard (`claude/hooks/adversary_marker_gate.py` and `bin/ade-gh-guard`) now reads the words before a verb the way
  gh does: a value flag, a switch or an empty word there (`gh pr --subject x merge`, `gh pr --squash 5 merge`,
  `gh pr "" comment`) no longer hides a `gh pr` or `gh issue` write from the judgement or the audit (a flag before `api`,
  as in `gh -X POST api ...`, still hides one from the audit: #1345), and a `--` there ends the verb search as in gh, so
  the hook's parser no longer finds a verb gh would never run; a fenced example glued after a verb switch
  (`pr merge -m -b"```..."`) is no longer refused; and a ^C around the signal mask restores the caller's mask and dies of SIGINT
  instead of exiting 130 with signals blocked, also in the unaudited fallback (#1343)
