### Changed

- `skills/steps` rule 3a and orchestration practices item 12: an Antigravity `ask_question` hang is caused by `agy 1.6.0` never sending ACP `elicitation/create`, not by a Paseo build without `elicitationForms` (a name retired in fork 8); agents check `agy --version` and use the text walk unless the version is verified (2026-12-18). (#1586)
