# Karabiner-Elements before and after Migration Assistant

## Before the transfer

1. Record the version, installation method, profiles, and remaps needed for login or navigation. Test a built-in or wired keyboard and pointer with Karabiner quit, including the normal login prompt. Re-enable Karabiner if preparation stops here.
2. Back up the entire `~/.config/karabiner` directory to an independently reachable private backup. Verify `karabiner.json`, custom rule assets, and any referenced scripts. Preserve any symlink targets. If you move the config, Karabiner documents linking the **directory** rather than linking only `karabiner.json`, so file changes are detected.
3. With approval, use Karabiner’s built-in uninstaller before the live transfer or before taking its source snapshot. Keep the verified config backup and confirm basic input afterward. If you are using an existing backup from before removal, plan for a stale installation on the destination.

## After the transfer

1. Sign in and test basic input. If stale installation files cause trouble, use the supported uninstaller before reinstalling. Install a destination-compatible release. Follow its prompts for privileges and extension activation. Restart when requested.
2. Save any destination configuration first. Restore verified profiles and assets, repair user paths, and check device IDs and per-device rules against the destination. Check macOS keyboard modifier mappings separately. Reresolve any `karabiner_cli` or helper path from the current install.
3. Test a real remap, a custom rule, and login after sign-out or restart. An activated driver extension and intact profiles can coexist with a missing virtual keyboard. If no remaps work, use Karabiner EventViewer and the virtual HID readiness logs. See [leftovers-sweep.md](leftovers-sweep.md#3-system-extensions-driverkit-and-input-traps) and [pqrs-org/Karabiner-Elements#4587](https://github.com/pqrs-org/Karabiner-Elements/issues/4587) for `[activated enabled]` CDHash mismatches, `nonRemovableOnlyFromUI` UI-only removal/approval, `ProductID` mismatches, and `ByHost` modifier overrides. Follow the vendor’s supported repair procedure and retain the working input fallback. If a rule breaks input, disable it or restore the saved destination settings.

[Uninstaller](https://karabiner-elements.pqrs.org/docs/manual/operation/uninstall/) · [Configuration path and symlinks](https://karabiner-elements.pqrs.org/docs/manual/misc/configuration-file-path/) · [Installation and permissions](https://karabiner-elements.pqrs.org/docs/getting-started/installation/)
