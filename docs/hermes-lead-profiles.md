# Hermes repo lead profiles

Enroll one repo per row in [config/lead-profiles.toml](../config/lead-profiles.toml).
An empty row such as `djbclark-ade = {}` inherits the model and thinking level from
`[lead_launch]` in [config/ade.toml](../config/ade.toml). Use
`repo-name = {model = "provider:model-id"}` for a model override. The repo slug
determines the Hermes profile `ade-<repo>` and the Paseo provider `hermes-<repo>`.
Use 1 to 60 lowercase ASCII letters, digits, or hyphens, starting with a letter
or digit. This fits the Hermes profile limit and keeps the generated provider ID
within [Paseo's config schema](https://github.com/getpaseo/paseo/blob/a36f15fb682c2fe944ebbe018e5b1b17544e188f/packages/protocol/src/provider-config.ts#L64-L82).
The upstream provider in a model override must start with an ASCII letter or digit.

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
handoff, one repo at a time for the first batch. For rollback, remove the repo's
registry row, then run the ordinary acknowledged handoff from its current named
lead on bigmac without automatic routing flags. The successor uses the bare
`hermes` provider and the model and thinking level from `[lead_launch]`.
The handoff verifies the successor's native mode before transferring ownership.
Keep the profile's data for recovery and remove its Paseo provider after its
last session has been handled.
