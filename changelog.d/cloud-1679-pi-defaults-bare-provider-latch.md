### Fixed

- Restricted bare Pi account-pool provider names in `bin/pi_defaults.py` so a confirmed cap latches a service only when `[routing.account_providers.<service>].primary` matches that bare provider name, preventing manual `opencode-go/...` workers from latching `go`. (#1715)
