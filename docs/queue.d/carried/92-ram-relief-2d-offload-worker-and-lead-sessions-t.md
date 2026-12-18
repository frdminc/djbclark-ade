---
id: 92
status: open
order: 2
---
**RAM relief 2d: offload worker and lead sessions to a remote Linux host** (operator via load watcher 63849730, 2026-11-21, Ref ANTIGRAVITY-8h): run worker and lead agents on Hyades or another high-RAM Linux host so bigmac (32 GB) carries mainly the interactive GUI and terminal layer. Design first: the Paseo remote-daemon path, which repos and credentials a remote worker needs (sudo-secretspec, no raw keys), and how CI-first and the claim rules apply there. Related: `docs/s9-cloud-paseo.md`.
