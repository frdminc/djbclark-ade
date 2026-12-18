---
id: 45
status: done
---
**Bug-fix wave: linear `$((` scan, AND-paired review-bot `check_runs`, and safe derived report basenames** (former Carried 113, 115, 109; 2026-11-26): shared per-`(text, n)` memo table in `claude/hooks/bash_habits_gate.py` `_closing_paren` so `"echo " + "$((" * 2000` finishes in linear time well under 1 s while preserving the 20 s fail-closed time-budget backstop; added optional AND-paired `check_runs = [{name, app}]` matching to `bin/review_bots.py` / `config/review-bots.toml` / `docs/review-boundary.md` and pinned `cursor-bugbot` (`cursor`) and `macroscope` (`macroscopeapp`) so outside workflow jobs cannot spoof `review_bot_pending`; updated `claude/hooks/agent_footer_gate.py` so derived basenames starting with `report`/`summary`/`findings`/`analysis` auto-prefix `task-` instead of denying and prompt-named refused paths report the rejected path, matched word, and safe sibling `Report path:` suggestion.
