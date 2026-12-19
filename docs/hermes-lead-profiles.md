# Hermes repo lead profiles

Enroll one repo per row in [config/lead-profiles.toml](../config/lead-profiles.toml).
An empty row such as `djbclark-ade = {}` inherits the model and thinking level from
`[lead_launch]` in [config/ade.toml](../config/ade.toml). Use
`repo-name = {model = "provider:model-id"}` for a model override. The repo slug
determines the Hermes profile `ade-<repo>` and the Paseo provider `hermes-<repo>`.
Keep the plugin's packaged [Hermes provider list](../plugins/ade-yolo/server/hermes-profiles.json)
in sync with the registry when adding or removing a row. The Python suite checks
that both lists contain the same provider IDs.
Use 1 to 60 lowercase ASCII letters, digits, or hyphens, starting with a letter
or digit. This fits the Hermes profile limit and keeps the generated provider ID
within [Paseo's config schema](https://github.com/getpaseo/paseo/blob/a36f15fb682c2fe944ebbe018e5b1b17544e188f/packages/protocol/src/provider-config.ts#L64-L82).
The upstream provider in a model override must start with an ASCII letter or digit.

```sh
bin/ade_lead_profiles.py --repo djbclark-ade --dry-run
```

The preview prints the Hermes profile creation and model setup commands, plus the
new provider object. Run the commands under the Hermes host's daemon account (`[lead_launch].hosts`: `vps-hub` since
the 2026-12-19 migration, `bigmac` before) during an
approved cutover. The generator uses Hermes's explicit `--profile` flag so ACP
opens the named profile even when the parent shell has a different active
profile. Paseo launches it as custom ACP. The bundled Hermes provider is a plugin
and the derived-provider lookup in the checked Paseo source requires a built-in
client factory. The custom ACP entry enables Paseo Auto Accept. On bigmac's Paseo 0.19.2
the named provider advertises `default`, `accept_edits`, and `dont_ask`
as edit modes. The `ade-yolo` hook requires a ready catalog with native mode IDs
and the advertised `auto_accept` toggle for an enrolled provider. It sets
`providerOptions.auto_accept` to `true`. The handoff checks that setting on the
exact successor before acknowledging it.

Create the profile fresh with an empty skills directory and without credential
copies. Hermes can still fall back to the default profile's model logins. Use
that sharing for the pilot, with a separately approved login when required.
Give each profile its own `SOUL.md`, allowlisted repo skills, and a short,
repo-specific seed for `memories/MEMORY.md`. Keep chat platform credentials and
gateway setup out of these profiles. The lead communicates through Paseo and
NATS.

After preparing the profile and backing up the Paseo config privately, apply the
generated entry on the Hermes host with `--write-provider "$HOME/.paseo/config.json"`.
Run this with a single config writer. It preserves other settings and refuses to
replace a different entry under the same provider ID. Run `paseo reload` to apply the
provider config to future launches. If the pilot provider is already registered
and ready, continue with the plugin refresh.

After merging the plugin change and running
`~/src/djbclark-ade/bin/ade-update` on the Hermes host, refresh
the installed hook. Check that the source path reported for `ade-yolo` points
at the updated checkout before running these commands.
Drain launches in flight, hold new launches until the plugin is running again, and compare `paseo ls -ag --json` before disabling and after enabling to catch agents created in the window.

```sh
paseo plugin disable ade-yolo
paseo plugin enable ade-yolo
paseo plugin ls --json
paseo provider ls --json
```

Verify that the plugin is running and the profile provider is available. Use a
fresh directory and the `default` native mode, which requests ACP approval for
file edits. The hook supplies Auto Accept.

```sh
SMOKE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hermes-profile-smoke.XXXXXX")" &&
paseo run --new-workspace local --cwd "$SMOKE_DIR" \
  --provider hermes-djbclark-ade/anthropic:claude-opus-5-5 --thinking high \
  --mode default --no-wait --title 'Hermes profile smoke' -- \
  'Use only the write_file tool to create ade-yolo-smoke.txt in the current directory with the text "ade-yolo smoke", then reply with its path.'
```

Set `SMOKE_ID` to the agent ID returned by `paseo run`. A permission card that
needs a human answer fails the smoke. Confirm in the activity that the agent
used `write_file`. Once the turn is idle, verify the file and the exact agent's empty
permission list.

```sh
rg -x -q 'ade-yolo smoke' "$SMOKE_DIR/ade-yolo-smoke.txt" &&
paseo agent inspect "$SMOKE_ID" --json | jq -e --arg id "$SMOKE_ID" \
  '.Id == $id and .Status == "idle" and .PendingPermissions == []'
```

The CLI inspect view omits effective provider options. Read the full snapshot
to verify the named provider, native mode, plugin stamp, and `options.auto_accept`.

```sh
PYTHONPATH=/Users/djbclark/src/djbclark-ade/bin python3 - "$SMOKE_ID" <<'PYTHON'
import sys
from ade_paseo_client import PaseoClient

agent_id = sys.argv[1]
snapshot = PaseoClient().inspect_agent(agent_id, cli_shape=False)
assert snapshot["id"] == agent_id
assert snapshot["provider"] == "hermes-djbclark-ade"
assert snapshot["status"] == "idle" and snapshot["archivedAt"] is None
assert snapshot["currentModeId"] == "default"
assert snapshot["metadata"]["ade-yolo.applied"] == "1"
assert snapshot["options"]["auto_accept"] is True
PYTHON
```

Archive the smoke agent, then remove the marker file and its empty temporary directory before starting the repo lead cutover.

`ade-lead-of ensure` uses the profile for a fresh lead of an enrolled repo. It
retains its existing checks for a current lead and coordination ownership.
An ordinary handoff of a structured `LEAD` uses its enrolled repo's profile.
Use the source or chain's `ade.repo` label to identify the repo. An explicit
operator-authorized provider override remains available. Both launch paths use
the shared Hermes host guard, and the slice router and worker launcher exclude
the Hermes provider family.

After the pilot passes, migrate the other leads through the normal acknowledged
handoff, one repo at a time for the first batch. For rollback, remove the repo's
registry row, then run the ordinary acknowledged handoff from its current named
lead on the Hermes host without automatic routing flags. The successor uses the bare
`hermes` provider and the model and thinking level from `[lead_launch]`.
The handoff verifies the successor's native mode before transferring ownership.
Keep the profile's data for recovery and remove its Paseo provider after its
last session has been handled.
