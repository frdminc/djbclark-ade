---
id: 32
status: open
order: 46
---
**One-step install and automatic updates on a new machine, Mac and Linux** (operator, 2026-11-07): an easy way to install
    djbclark-ade with all its dependencies and TUIs (Paseo and its providers' CLIs, the modern-CLI tools, `graft`, `aiuse`,
    skills linked by `skill-everywhere`), and an automatic way to keep it and every dependency current (software tracks
    its latest release, order 8). Start from what exists: `bin/ade-update` (this checkout only), `bin/ade-sched` for the
    schedule, site-djbclark's `skills/setup-modern-cli`, and the decided but unbuilt proposal `docs/history/ade-everywhere-proposal.md`
    (2026-10-20, pre-slim: re-base it on Paseo and the slim-down's tool list). Widened the same day to GitHub setup for a new
    user (the `ade-merge-gate` App), prompt-injection hardening on demand with a daily drift check, one config file
    (`config/ade.toml`), a justfile entry point, and browser-only steps through Grok Bot: the plan is `docs/setup-plan.md`.
    Later operator additions (2026-11-07): S4b manages ADE-owned jobs and checks other owners without taking them over;
    residual (2026-11-10): inventory + `ade-sched list`/`diff` + doctor drift landed (never unload foreign);
    launchd + systemd + cron + paseo schedule reconcile + `jobs.json` ownership ledger write path landed (S4b host backends complete);
    S5a originally accompanied setup, but security implementation is deferred by the 2026-11-08 operator ruling;
    S9 cloud-agent communication Phases 0–3 shipped (PRs #1356, #1357, #1359, #1361, #1375, #1394, #1395, #1397;
    `site-djbclark#357` + live cutover `597cd66`), with `wss://cloud-nats.fiefd.com:443` live on `vps-hub` and dated
    2026-12-10 Phase-1 vendor probes recorded in `docs/s9-cloud-paseo.md` (explicit/opt-in dispatch; S9.4b off).
    Overall and local coordination now share the local lead.
