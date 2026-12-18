# Paseo host RAM on macOS (updated 2026-12-09)

## Choice

| Host | Plugin | Registry id | Notes |
|------|--------|---------------|--------|
| Operator Mac (`bigmac`) | **Resources** | `zedobaia/resources` | Uses `memory_pressure` and Activity Monitor–style footprints. |
| `mac` | **Vitals** | `tomgrin10/vitals` | Observed at `1.0.0` on 2026-12-09; move to at least `1.3.1` in the next fork rollout, then verify the registry check is current. |
| Linux daemons | **Vitals** optional | `tomgrin10/vitals` | Per-agent `/proc` trees; Linux `MemAvailable` is already correct. |

Vitals `1.0.0` on `mac` uses Node `os.freemem()` and can show about 99% used
when `memory_pressure -Q` shows about 57%. The macOS fix shipped upstream in
[tomgrin10/paseo-vitals#19](https://github.com/tomgrin10/paseo-vitals/pull/19)
and [#22](https://github.com/tomgrin10/paseo-vitals/pull/22); the registry offered
`1.3.1` on 2026-12-09. Treat the old reading as stale until that installed plugin
is updated.

Pre-launch admission stays **`bin/load-watch admit`** (`vm_stat` reclaimable memory), not either plugin.

## Install / doctor

Run these commands on the intended host as its Paseo daemon owner, with
`PASEO_HOME` set to that daemon's effective data root and inherited `PASEO_HOST`
and `PASEO_AGENT_ID` unset. Check that the resulting plugin inventory belongs to
that host before updating; stop if the profile cannot be established. The
`vitals` update below is for `mac` during its approved fork rollout.

```bash
paseo plugin add zedobaia/resources   # mac operator default (2026-11-10)
paseo plugin update vitals --check --json  # inspect the installed version and target
paseo plugin update vitals --yes  # during the approved fork rollout on mac
```

`config/install.toml`: `paseo-plugin-resources` chosen; `paseo-plugin-vitals` not chosen (mac).

## App update vs plugin update

Updating **Paseo desktop/daemon** (e.g. 0.16 beta in-app) does **not** reinstall plugins, apply `paseo plugin add` catalog choices, or pull a new vitals npm revision. Plugins change only via:

- `paseo plugin add` / `remove` / `enable` / `disable`
- `paseo plugin update [id]` after the registry pins a new revision

During the next approved fork rollout, run the fork-safe plugin updater on each
host after daemon readiness. It updates non-fork remote plugins and leaves fork
and local directory plugins to their qualified owner paths; the rollout checklist
requires a current readback for every installed plugin. On `mac`, update `vitals`
from `1.0.0` to at least `1.3.1` and verify `paseo plugin update vitals --check --json`
reports no pending update. Keep Resources as the Mac RAM reference and
`load-watch admit` as the launch-admission source.

## Upstream

- Issue: https://github.com/tomgrin10/paseo-vitals/issues/10
- macOS fixes: https://github.com/tomgrin10/paseo-vitals/pull/19 and https://github.com/tomgrin10/paseo-vitals/pull/22
