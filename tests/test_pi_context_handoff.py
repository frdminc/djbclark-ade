"""Pi context handoff extension and lifecycle decisions after repeated compaction."""

import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_lifecycle  # noqa: E402


def test_pi_context_handoff_extension():
    node = shutil.which("node")
    assert node, "Node is required for Pi extension tests"
    fixture = Path(__file__).with_name("pi_context_handoff.mjs")
    result = subprocess.run(
        [node, "--test", str(fixture)],
        cwd=ROOT,
        env={"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def _route(*_args, **_kwargs):
    return {
        "eligible": True,
        "selected": {"provider": "pi", "model": "cursor/auto", "cost_tier": "standard"},
        "reason": "test route",
    }


def test_repeated_pi_compaction_with_unknown_context_hands_off():
    decision = ade_lifecycle.evaluate_lifecycle(
        work_profile="coordination",
        current_provider="pi",
        current_model="cursor/auto",
        context_ceiling=200_000,
        pi_compaction_count=30,
        pi_tokens_before=463_138,
        standing_role="load-watch-mac",
        route_evaluator=_route,
    )
    assert decision["decision"] == "handoff"
    assert "compacted 30 times" in decision["reason"]


def test_repeated_pi_compaction_without_route_is_not_called_healthy():
    decision = ade_lifecycle.evaluate_lifecycle(
        work_profile="coordination",
        current_provider="pi",
        current_model="cursor/auto",
        pi_compaction_count=3,
        route_evaluator=lambda *_args, **_kwargs: {"eligible": False, "selected": None, "reason": "no route"},
    )
    assert decision["decision"] != "keep_working" or decision["reason_code"] != "healthy-context-keep-working"
    assert decision["context"]["pct"] is None


def test_one_pi_compaction_does_not_force_handoff():
    decision = ade_lifecycle.evaluate_lifecycle(
        work_profile="coordination",
        current_provider="pi",
        current_model="cursor/auto",
        pi_compaction_count=1,
        route_evaluator=_route,
    )
    assert decision["decision"] == "keep_working_context_unknown"


def test_repeated_pi_compaction_overrides_complex_working_knowledge():
    decision = ade_lifecycle.evaluate_lifecycle(
        work_profile="complex_code",
        current_provider="pi",
        current_model="cursor/auto",
        context_tokens=150_000,
        context_ceiling=200_000,
        pi_compaction_count=4,
        pi_tokens_before=210_000,
        route_evaluator=_route,
    )
    assert decision["decision"] == "handoff", decision
    assert "compacted 4 times" in decision["reason"]


def test_repeated_pi_compaction_overrides_fresh_successor_guard():
    decision = ade_lifecycle.evaluate_lifecycle(
        work_profile="coordination",
        current_provider="pi",
        current_model="cursor/auto",
        context_tokens=20_000,
        context_ceiling=200_000,
        pi_compaction_count=3,
        fresh_successor=True,
        route_evaluator=_route,
    )
    assert decision["decision"] == "handoff", decision


def test_cursor_model_cache_supplies_window(tmp_path, monkeypatch):
    cache = tmp_path / ".pi" / "agent"
    cache.mkdir(parents=True)
    (cache / "cursor-models-cache.json").write_text(
        '{"models": [{"id": "auto", "contextWindow": 200000}]}'
    )
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    assert ade_lifecycle._pi_model_ceiling("cursor/auto", None) == 200_000


def test_cursor_model_without_cache_uses_200k_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    assert ade_lifecycle._pi_model_ceiling("cursor/composer-2.5", None) == 200_000
    assert ade_lifecycle._pi_model_ceiling("cursor/unknown-model", None) == 200_000


def test_cursor_model_cache_wins_over_fallback(tmp_path, monkeypatch):
    cache = tmp_path / ".pi" / "agent"
    cache.mkdir(parents=True)
    (cache / "cursor-models-cache.json").write_text(
        '{"models": [{"id": "composer-2.5", "contextWindow": 300000}]}'
    )
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    assert ade_lifecycle._pi_model_ceiling("cursor/composer-2.5", None) == 300_000
