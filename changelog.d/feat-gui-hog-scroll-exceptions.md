### Added
- `ADE GUI Hog.app` (`macos/gui-hog/UI.swift`, `Model.swift`, `Actions.swift`): added a scrollable middle region (`NSScrollView`) with screen-clamped window height, scroll-position preservation across refreshes, vertical resizing (locked width), per-row **Exclude** buttons, and an **Exceptions…** management sheet (`Choose App…`, manual add, per-entry remove for user exceptions, read-only view of built-in and hard-floor protections) (#1355).
- `bin/gui-hog exceptions {list,add,remove}` and `bin/gui_hog.py`: atomic, flock-locked TOML writer for user-managed `[protected]` exceptions in `~/.config/load-watch/gui-hog.toml` (preserving other overlay tables, failing closed on symlinks or malformed TOML, refusing exit 3 on built-in or hard-floor removals) (#1355).
- `config/gui-hog.toml`: added Karabiner (`org.pqrs.Karabiner` bundle-id prefix and `/Applications/Karabiner-Elements.app`, `/Applications/Karabiner-EventViewer.app`) to built-in `[protected]` (#1355).

### Fixed
- `bin/gui_hog.py` (`parse_lsappinfo`): matched optional trailing status tags like `(in front)` on `lsappinfo list` header lines so the frontmost app no longer overwrites the preceding app's fields under the wrong display name (#1355).
