# Hermes repo lead profiles

Enroll one repo per row in [config/lead-profiles.toml](../config/lead-profiles.toml).
An empty row such as `djbclark-ade = {}` inherits the model and thinking level from
`[lead_launch]` in [config/ade.toml](../config/ade.toml). Use
`repo-name = {model = "provider:model-id"}` for a model override. The repo slug
determines the Hermes profile `ade-<repo>` and the Paseo provider `hermes-<repo>`.
Use lowercase slugs and keep them at most 60 characters to fit Hermes's profile limit.

```sh
bin/ade_lead_profiles.py --repo djbclark-ade --dry-run
```

The preview prints the Hermes profile creation and model setup commands, plus the
new provider object. Run the commands under the bigmac daemon account during an
approved cutover. The generator uses Hermes's explicit `--profile` flag so ACP
opens the named profile even when the parent shell has a different active
profile. Paseo launches it as custom ACP. The bundled Hermes provider is a plugin
and the derived-provider lookup in the checked Paseo source requires a built-in
client factory. The custom ACP entry enables Paseo Auto Accept. The handoff
checks that setting on the exact successor before acknowledging it.

Create the profile fresh with an empty skills directory and without credential
copies. Hermes can still fall back to the default profile's model logins. Use
that sharing for the pilot, with a separately approved login when required.
Give each profile its own `SOUL.md`, allowlisted repo skills, and a short,
repo-specific seed for `memories/MEMORY.md`. Keep chat platform credentials and
gateway setup out of these profiles. The lead communicates through Paseo and
NATS.

After preparing the profile and backing up the Paseo config privately, apply the
generated entry on bigmac with `--write-provider "$HOME/.paseo/config.json"`.
Run this with a single config writer. It preserves other settings and refuses to
replace a different entry under the same provider ID. Run `paseo reload` to apply the
provider config to future launches. Verify provider registration
and launch a disposable smoke session before taking over the repo.

`ade-lead-of ensure` uses the profile for a fresh lead of an enrolled repo. It
retains its existing checks for a current lead and coordination ownership.
An ordinary handoff of a structured `LEAD` uses its enrolled repo's profile.
Use the source or chain's `ade.repo` label to identify the repo. An explicit
operator-authorized provider override remains available. Both launch paths use
the shared Hermes host guard, and the slice router and worker launcher exclude
the Hermes provider family.

After the pilot passes, migrate the other leads through the normal acknowledged
handoff, one repo at a time for the first batch. A rollback removes the registry
row before the next automatic launch and returns lead ownership through the
normal succession procedure. Keep the profile's data for recovery. Remove its
Paseo provider after its last session has been handled.
