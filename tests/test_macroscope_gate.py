"""bin/macroscope-gate: pricing and the balance gate (pure functions; no network, no key)."""
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

_p = str(Path(__file__).resolve().parents[1] / "bin" / "macroscope-gate")
_spec = spec_from_loader("macroscope_gate", SourceFileLoader("macroscope_gate", _p))
mb = module_from_spec(_spec)
_spec.loader.exec_module(mb)


def test_price_has_10kb_minimum_and_10_dollar_cap() -> None:
    assert mb.price(1, "balanced") == 0.5
    assert mb.price(30, "budget") == 0.75
    assert mb.price(10_000, "ultra") == 10.0


def test_frdminc_is_half_as_generous_as_djbclark() -> None:
    dj = {r["mode"]: r for r in mb.plan(50, 30, 1.0)}
    fr = {r["mode"]: r for r in mb.plan(50, 30, 0.5)}
    assert dj["precise"]["allowed"] and not fr["precise"]["allowed"]
    assert fr["precise"]["cap"] == pytest.approx(dj["precise"]["cap"] / 2, abs=1e-3)


def test_modes_fall_away_as_the_balance_falls_and_floor_holds() -> None:
    allowed = lambda bal, kb, sc: [r["mode"] for r in mb.plan(bal, kb, sc) if r["allowed"]]  # noqa: E731
    assert allowed(99.5, 30, 1.0) == ["budget", "balanced", "precise"]
    assert allowed(19.72, 30, 0.5) == ["budget"]
    assert allowed(2.4, 10, 1.0) == []  # the 10% per-review cap binds first; the US$2 floor is a second belt


def test_cli_exit_codes_offline(capsys) -> None:
    assert mb.main(["--workspace", "djbclark", "--kb", "30", "--balance", "99.5"]) == 0
    assert mb.main(["--workspace", "frdminc", "--kb", "30", "--balance", "3"]) == 1
    assert "none" in capsys.readouterr().out


def test_pr_url_is_validated_before_it_reaches_gh() -> None:
    for bad in ("https://x/y/pull/--web", "https://github.com/o/r/issues/3", "--web", "https://github.com/o/r/pull/3/files"):
        with pytest.raises(ValueError):
            mb.pr_kb(bad)


def test_missing_key_after_reexec_fails_instead_of_looping(monkeypatch, capsys) -> None:
    monkeypatch.delenv("MACROSCOPE_API_KEY", raising=False)
    monkeypatch.setenv("MACROSCOPE_GATE_REEXEC", "1")
    assert mb.main(["--workspace", "djbclark", "--kb", "10"]) == 2
    assert "not injected" in capsys.readouterr().err
