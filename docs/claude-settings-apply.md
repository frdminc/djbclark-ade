# claude-settings-apply (st-apply, 2026-11-15)

`bin/ade-settings-apply` (module `bin/ade_settings_apply.py`) merges `agents/claude/settings.json.tmpl` into the live
`~/.claude/settings.json`; `bin/ade-update` runs it (`--check` = dry-run, otherwise `--apply`) in the canonical checkout
when the template and the live file exist. Operator ruling 2026-11-15; lead rulings R1-R6.

1. **Hooks (ADE-owned only).** A hook is matched per event by its script path alone (redirections, `[ ... ]` guards and flags do not
   change it; `graft-hooks.cjs` adds its subcommand). It is ADE-owned, and a template hook with no live twin is added, only when the
   script resolves (symlinks followed) into the djbclark-ade tree and exists; a missing or foreign script (a retired hook) is listed,
   never added. Live wins: a live `|| exit 0` wrapper is kept and no unwrapped
   duplicate is added. A template hook with no live twin is added as its own group. Other hooks (paseo, collie) are never applied.
2. **`permissions.deny`** is a union; no live entry is removed.
3. **Everything else:** a template key path absent from live is added only under `/sandbox`, `/modelSettings` and `/skillOverrides`
   (the `ADD_ABSENT` tuple; `env`, plugins, marketplaces, helpers and the rest are listed, never auto-added, so a deliberate absence
   or an injected template key cannot reach every session). The one opt-in is per key and per direction, named by the caller:
   `--allow-env-add NAME` adds NAME to live's `env` when the template has it and live lacks it (a live file with no `env` block
   gets one holding only the named keys); `--allow-env-remove NAME` removes NAME from live only when the template no longer has
   it (a template that still carries the key removes nothing, so a wrong `--template` cannot drop a live key). Neither changes
   an existing value (a flag flipping `"0"` to `"1"` stays "value differs"); both are repeatable, empty by default, and
   `ade update` passes neither. The `--apply` refusal for a vanishing live key exempts exactly the `/env/NAME` paths that
   `--allow-env-remove` removed. Key names only are printed, never values; the added value is the committed template's, and
   `--apply` does not run the secret scan on it (the template is tracked and reviewed). `sandbox.filesystem.denyRead` is a union like `permissions.deny`. An
   existing live value is never overwritten or removed. A differing scalar (`model`, `deniedMcpServers`) is only listed as
   "template differs, not applied". One branch (`walk` in `merge`) to drop if the add-absent rule is withdrawn.
3b. **Per-model auto-compact window (R2c, 2026-12-05, issue #1301).** A live `modelSettings.<model>.autoCompactWindow` of exactly
   `"auto"` is rewritten to the ADE window: the template's value for that model, else the template's top-level `autoCompactWindow`
   (300000), including models the template does not list. Reason: Claude Code ranks a per-model value above the top-level
   key and `"auto"` means the model's own default (400K on a native 1M model), so the `"auto"` entries Claude Code writes
   itself (its one-time 400k prompt, `/autocompact auto`) overrode the 300k. The template carries `"autoCompactWindow": 300000`
   on every `modelSettings` entry, so a missing key is added by the add-absent rule too. A live top-level `autoCompactWindow` of exactly `"auto"` is rewritten to the template's top-level window the same way (PR 1332, bot findings). A live number, such as `/autocompact
   500k` saved, is a deliberate choice and is only listed ("value differs"). It is the one existing live value the apply
   replaces: `merge(..., rewritten=[...])` returns the paths, `--apply` exempts exactly those from the "key path would disappear"
   refusal, and `--json` reports them under `rewritten`. Key paths only are printed, never values; `ade update` re-applies it.
4. **Dry-run by default**, key paths only (never values), except the full `/sandbox` block when it would be added (it changes Bash
   behaviour for every new session). `--apply` copies live to `settings.json.bak-<UTC stamp>` (mode kept), writes a temp file beside
   and `os.replace`s it onto the realpath, and refuses (exit 1, nothing written) if a live key path would disappear.
5. `--render-template` prints the merged result with the home path as `{{ .home }}`; that is how the template is re-refreshed.
6. `bin/ade-update` reads the template from the committed revision (`git show <target>:...`), never the working tree. An ADE hook
   that differs from live only in matcher or timeout is listed ("live kept"), not changed. The apply re-reads live before the
   replace and aborts if it changed; backups are created exclusively (never overwrite an earlier one).
7. A deliberate deletion in live of an item the rules add (a `skillOverrides` entry, an ADE hook) is re-added on every `ade update`;
   only a differing value opts out. An ADE hook whose template command changes only in its arguments is neither applied nor listed
   (known gap, queue item 40).
8. `--render-template` refuses (exit 1, key paths only) when the merged result holds a secret-shaped key or value, and replaces the
   home path only as a whole path prefix.
