### Fixed

- Distinguished the `[routing].plenty_min` eligibility gate from admission floors (`min_headroom` / `reserve_floor`) in `bin/route_adjust.py` (`floors()`, `recovered()`, and `short_reason()`, which now reports `< plenty_min` when `PLENTY_MIN` strictly exceeds the admission floor for a `plenty_kinds` shortfall) and clarified `[routing].plenty_min` in `docs/dated-quota-overrides.md` (Carried 100(L1)) (#1727).
