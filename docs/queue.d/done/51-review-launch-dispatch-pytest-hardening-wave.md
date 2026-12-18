---
id: 51
status: done
---
**Review-launch, dispatch & pytest hardening wave** (former Carried 112, 74, and [issue 168](https://github.com/djbclark/djbclark-ade/issues/168); 2026-11-28): fixed PR #924 signal-recording LOWs in `bin/review-launch` (daemon-thread `notify_operator` during pause, 5 s `descendants()` loop timeout, `signal.pthread_sigmask` atomic handler swaps, nested `try/finally` stream cleanup in both setup-failure and main `finally` paths, and raising `_on_signal` + slow-notifier regression tests in `tests/test_review_resume.py`); folded the local-validation-before-PR and focused-suite `load-watch ci decide DIR local WHY` carve-out into `docs/dispatch-footer.md` rule 16 and `skills/fan-out/SKILL.md`; fixed `bin/pytest` `command()` to keep `tests/` and `-q` when filter arguments like `-k foo` are passed (closing issue #168).
