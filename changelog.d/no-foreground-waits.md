### Added

- The habits gate now denies a command that holds the turn waiting (a polling loop, a long `sleep`, a watch command)
  in Claude Code, Codex and Cursor, and in Pi through the new `wait-guard` extension; `bin/ade-wake-when` runs a wait
  detached and messages the calling agent when it ends (#1934)
