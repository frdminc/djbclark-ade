---
name: mac-migration-assistant
description: Prepare for and finish a Mac-to-Mac move with Apple Migration Assistant. Use to recover or verify what was skipped, copied without working, or tied to the old Mac, including Homebrew, sudo-secretspec, Karabiner, privacy grants, services, hardware, and backups.
---

# What Migration Assistant leaves to you

Migration Assistant transfers selected accounts, files, apps, and settings. The destination keeps its own macOS. The selections, software compatibility, and management policy affect the result. Record what the destination actually does before deciding what to reinstall, reauthorize, copy, or rebuild. [Apple’s transfer guide](https://support.apple.com/en-us/102613) · [Transfer categories and summary](https://support.apple.com/guide/mac-help/transfer-information-mac-computer-device-mh27921/mac)

## Before Migration Assistant

> Help me prepare the old and new Macs for Migration Assistant. Inventory what I depend on, verify the backups and recovery access, and give me a checklist of what to restore and test on the new Mac.

1. Identify the source and destination hardware, macOS versions, architectures, accounts and actual UIDs, transfer method, and any destination data to keep. A replacement can have the same hostname and a different identity. Check management requirements before setup and identify a local administrator, a keyboard and pointer that work without remaps, and a way to reach the recovery material independently.
2. Verify a current source backup and a sample restore. Record the transfer snapshot date, destination, available space, and recovery access separately from any credential data. If you use an existing Time Machine snapshot, source changes made later won't affect it.
3. Inventory each required workflow with its config owner, data location, dependencies, host binding, recovery method, and destination test. Include work outside the home directory, external volumes, ignored or unpushed work, symlink targets, running databases, app libraries, privileged services, and scheduled jobs. Use each application's coherent backup or export procedure for active state. Capture counts and paths when useful. Keep private inventories and credential recovery material out of public reports and source control.
4. Capture a Brewfile for each Homebrew installation in use. Record service data and configuration separately. For sudo-secretspec, verify which backend is in use and establish a supported recovery path with the operator before moving it. Read [the dependency and restore checklist](references/restore-checklist.md) for both procedures.
5. If Karabiner is installed, verify the settings backup and basic input, then plan to uninstall it on the source before taking the migration snapshot or starting the live transfer. Use [the Karabiner checklist](references/karabiner.md) for the fallback test, uninstall, and reinstall. Keep the working source recoverable until the destination passes.
6. Identify services with a single writer, scheduler, webhook, hostname, or externally exposed endpoint. Record how to keep the destination inactive until ready and how to hand over or roll back ownership. Get approval before disruptive changes such as stopping the source, disabling protections, uninstalling software, or transferring credentials.

## After Migration Assistant

1. Save the migration summary and inspect it for omissions. Verify local login, input, volumes, and network access. Record the actual short name, UID, architecture, and paths in a single-source per-move fixups ledger (`verified`, `open`, `deferred`, or `closed`), and reconcile source and destination notes before back-to-back moves so stale instructions do not migrate forward. If the source is unavailable or the move already happened, use the backup and saved evidence as the baseline and mark anything you cannot verify.
2. Work through the [restore checklist](references/restore-checklist.md) and the [post-migration leftovers sweep](references/leftovers-sweep.md) for each applicable category. Restore trusted binaries and dependencies before data and jobs. Regrant only the permissions the current app needs. Preserve working destination settings and merge unique data by application or path.
3. Verify actual workflows under the intended account and service context. For each row, record `verified`, `missing`, `indeterminate`, or `skipped by choice` with a test and its result. A plist on disk, a granted permission, an installed package, and a reachable listener each prove only that one fact. Confirm scheduled work from a completed run, including after login or restart where required.
4. Verify a new destination backup and a sample restore. Keep the old Mac and its recovery point available until required workflows pass and any one-owner handoff is confirmed. Track unresolved rows before retiring the source.
