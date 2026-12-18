---
id: 64
status: open
order: 67
---
**GUI-hog 3c review leftovers** (2026-11-16, requested by ex-load-gate lead 8ffb0347; [docs/gui-hog-dialog.md](gui-hog-dialog.md) section O2 (h)-(l), PRs 722/729/730 merged): (h) accepted worst case after the O2(l) fix: no sampler thaw tick + no menu-bar item + no open dialog leaves a timed freeze stopped until `gui-hog thaw --all` or Resume; other deferred limits: per-process `ps` thaw stalls and a freeze racing uninstall's thaw/bootout; (i) an external SIGTERM inside `load_entries` can erase the Frozen-list entry (`thaw --all --stopped-apps` remains the recovery); (j) `gui_hog.vet` Force Quit of a stopped root resumes its helpers on the next tick; (k) cosmetic: the dialog's own process can appear under another app's helper name in `app_meta` (its exe name still excludes it); round-6 Low: a test fixture helper started before a timeout can stay blocked on its fifo (test failure path only); unverified but operator-waived 2026-11-15: hand-checking the minimize button's Dock-tile restore.
