### Security

- `bin/ade_venice_guard.py`, `bin/ade-worker-run`, `libexec/agent-bin/paseo`, `bin/ade-paseo-guard`, `bin/ade_self_session.py`, `bin/paseo-set-model`: enforced the 2026-12-07 operator ruling requiring specific operator approval (`ADE_ALLOW_VENICE=1`, stripped before execing real `paseo`/helpers and refused in `--env`/`-e`) before launching or switching to Venice.ai (`pi/venice*/*`, `venice*`), with an automatic exemption for verified Dann agents (real host/OS-uid `dann`, a real `techno-euphora` git checkout, or a persisted/enrolled Dann role). (#1388)
