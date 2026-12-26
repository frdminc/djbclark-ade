### Changed

- `skills/steps` now requires every `/steps` item to be a picklist with a recommended option first, including Cursor `AskQuestion`, and forbids ending a `/steps` turn with a prose recap and no chooser; a skipped card leaves the item pending so the next picklist request shows the chooser again. (#1776)
