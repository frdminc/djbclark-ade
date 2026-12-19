### Added

- Added fleet-auto-update phase F2 read-only host inventory (`ade-update-auto --inventory --json`), a secret-free `< 2 KiB` `ade_update` block in `load_watch_fleet.py` health beacons copied from `update-auto.json` without running probes, and an `ade-fleet status versions` / `--versions` view (#1566)
- `ade-update-auto --inventory` and the post-apply snapshot never execute `sudo-ask` or `sudo-secretspec` (a `sudo-ask --version` opened a Touch ID approval dialog): their version comes from the install path (nix store, Homebrew keg) or is `unknown` with the path, a short content hash and the mtime (#1566)
- `update-auto.json` is now read, merged and written under a flock on a sibling `.lock` (a concurrent `--apply` is merged, not overwritten; `--inventory` skips its write and exits 0 when the lock stays held), and a custom `--state-path` directory is never chmodded unless the tool created it (#1566)
- `ade-fleet status versions` treats a received `ade_update` block as untrusted: known keys only, over 16 KiB refused, then the sender's allow-list builder, which now also drops C1, zero-width, bidi and line-separator characters (#1566)
