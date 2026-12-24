"""Tests for bin/ade_watch_over_context.py (issue #1842 item 3)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_watch_over_context as woc  # noqa: E402

LEAD_ID = "11111111-1111-4111-8111-111111111111"
SUCC_LEAD_ID = "22222222-2222-4222-8222-222222222222"
WORKER_ID = "33333333-3333-4333-8333-333333333333"
WATCHER_ID = "44444444-4444-4444-8444-444444444444"
PI_ID = "55555555-5555-4555-8555-555555555555"
AGY_ID = "66666666-6666-4666-8666-666666666666"
DEAD_LEAD_ID = "77777777-7777-4777-8777-777777777777"


def _reading(**overrides) -> woc.ContextReading:
    base = dict(
        host="vps-hub",
        agent_id=LEAD_ID,
        agent_name="LEAD djbclark-ade",
        provider="claude/claude-opus-5-5",
        status="ok",
        tokens=150_000,
        ceiling=267_000,
        pct=56.2,
        headroom=117_000,
        size="known",
        reason=None,
        labels={"ade.repo": "djbclark-ade", "ade.box": "LEAD"},
        agent_status="running",
        cwd="/home/djbclark/src/djbclark-ade",
        is_local=True,
    )
    base.update(overrides)
    return woc.ContextReading(**base)


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_load_config_from_repo_ade_toml():
    cfg = woc.load_config(config_path=ROOT / "config" / "ade.toml", include_local=False)
    assert cfg.wall_pct == 88.0
    assert cfg.max_valid_pct == 100.0
    assert cfg.reset_pct == 80.0
    assert cfg.delivery_class == 2
    assert cfg.max_queue_wait_s == 240


def test_load_config_validates_overrides_and_rejects_bad_values(tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(
        "[watch.over_context]\nwall_pct = 85.0\nmax_valid_pct = 100.0\nreset_pct = 75.0\n"
        "delivery_class = 2\nmax_queue_wait_s = 300\n",
        encoding="utf-8",
    )
    cfg = woc.load_config(config_path=good, include_local=False)
    assert cfg.wall_pct == 85.0
    assert cfg.reset_pct == 75.0
    assert cfg.max_queue_wait_s == 300

    bad_class = tmp_path / "bad_class.toml"
    bad_class.write_text("[watch.over_context]\ndelivery_class = 0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="delivery_class"):
        woc.load_config(config_path=bad_class, include_local=False)

    bad_max = tmp_path / "bad_max.toml"
    bad_max.write_text("[watch.over_context]\nmax_valid_pct = 120.0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_valid_pct"):
        woc.load_config(config_path=bad_max, include_local=False)


def test_under_threshold_takes_no_action(tmp_path):
    sent = []
    notified = []
    report = woc.run_over_context_scan(
        [_reading(tokens=200_000, ceiling=267_000, pct=74.9)],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (notified.append(text), (True, "hermes-ping"))[1],
    )
    assert report["errors"] == 0
    assert report["actions"] == []
    assert sent == []
    assert notified == []
    assert _read_jsonl(tmp_path / "audit.jsonl") == []


def test_over_threshold_top_level_lead_sends_soft_steer_handoff_message(tmp_path):
    sent = []
    now = datetime(2026, 12, 21, 4, 0, tzinfo=timezone.utc)
    report = woc.run_over_context_scan(
        [_reading(tokens=240_000, ceiling=267_000, pct=89.9)],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        now=now,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (True, "hermes-ping"),
    )
    assert report["errors"] == 0
    assert len(sent) == 1
    assert sent[0]["target_id"] == LEAD_ID
    assert sent[0]["delivery_class"] == 2
    assert sent[0]["max_queue_wait"] == "240"
    assert "/self-handoff" in sent[0]["message"]
    assert "mid-transaction" in sent[0]["message"]
    assert "89.9%" in sent[0]["message"]
    audit = _read_jsonl(tmp_path / "audit.jsonl")
    assert len(audit) == 1
    assert audit[0]["action"] == "notify_lead_handoff"
    assert audit[0]["target"] == LEAD_ID


def test_over_threshold_standing_watcher_sends_handoff_message(tmp_path):
    sent = []
    watcher = _reading(
        agent_id=WATCHER_ID,
        agent_name="WATCH all",
        provider="antigravity/gemini-4-neon",
        tokens=460_000,
        ceiling=512_000,
        pct=89.8,
        labels={"ade.role": "watch-all"},
    )
    report = woc.run_over_context_scan(
        [watcher],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (True, "hermes-ping"),
    )
    assert report["errors"] == 0
    assert len(sent) == 1
    assert sent[0]["target_id"] == WATCHER_ID
    assert "/self-handoff" in sent[0]["message"]


def test_measured_overflow_triggers_action_when_reading_is_valid(tmp_path):
    sent = []
    r = _reading(tokens=220_000, ceiling=267_000, pct=82.4, measured_overflow=True)
    report = woc.run_over_context_scan(
        [r],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (True, "hermes-ping"),
    )
    assert report["errors"] == 0
    assert len(sent) == 1
    assert "measured overflow" in sent[0]["message"]


def test_over_threshold_worker_notifies_lead_not_worker(tmp_path):
    sent = []
    lead = _reading(agent_id=LEAD_ID, tokens=100_000, ceiling=267_000, pct=37.5)
    worker = _reading(
        agent_id=WORKER_ID,
        agent_name="worker big-refactor",
        provider="antigravity/gemini-4-neon",
        tokens=470_000,
        ceiling=512_000,
        pct=91.8,
        labels={"ade.lead": LEAD_ID, "ade.box": "WORKER", "ade.repo": "djbclark-ade", "slice": "big-refactor"},
    )
    report = woc.run_over_context_scan(
        [lead, worker],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (True, "hermes-ping"),
    )
    assert report["errors"] == 0
    assert len(sent) == 1
    assert sent[0]["target_id"] == LEAD_ID  # lead receives it, NOT worker!
    assert WORKER_ID in sent[0]["message"]
    assert "91.8%" in sent[0]["message"]
    assert "split the remaining work" in sent[0]["message"]
    assert "re-task a fresh worker" in sent[0]["message"]
    assert "rule 15" in sent[0]["message"]
    audit = _read_jsonl(tmp_path / "audit.jsonl")
    assert len(audit) == 1
    assert audit[0]["action"] == "notify_worker_lead"
    assert audit[0]["target"] == LEAD_ID


def test_worker_lead_follows_completed_succession(tmp_path):
    ss_dir = tmp_path / "self-session"
    ss_dir.mkdir()
    phome = tmp_path / ".paseo"
    phome.mkdir()
    (ss_dir / f"handoff-{LEAD_ID}.json").write_text(
        json.dumps({
            "schema_version": 1,
            "kind": "handoff",
            "status": "archived",
            "predecessor": LEAD_ID,
            "successor": SUCC_LEAD_ID,
            "home": str(phome),
            "ack": {"agent_id": SUCC_LEAD_ID},
        }),
        encoding="utf-8",
    )
    sent = []
    succ_lead = _reading(agent_id=SUCC_LEAD_ID, tokens=60_000, ceiling=267_000, pct=22.5)
    worker = _reading(
        agent_id=WORKER_ID,
        tokens=245_000,
        ceiling=267_000,
        pct=91.8,
        labels={"ade.lead": LEAD_ID, "ade.box": "WORKER"},
    )
    report = woc.run_over_context_scan(
        [succ_lead, worker],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path / "state",
        self_session_state_dir=ss_dir,
        paseo_home=phome,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (True, "hermes-ping"),
    )
    assert report["errors"] == 0
    assert len(sent) == 1
    assert sent[0]["target_id"] == SUCC_LEAD_ID


def test_worker_with_dead_lead_pings_instead_of_messaging_worker(tmp_path):
    sent = []
    pings = []
    worker = _reading(
        agent_id=WORKER_ID,
        tokens=245_000,
        ceiling=267_000,
        pct=91.8,
        labels={"ade.lead": DEAD_LEAD_ID, "ade.box": "WORKER"},
    )
    report = woc.run_over_context_scan(
        [worker],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (pings.append(text), (True, "hermes-ping"))[1],
    )
    assert report["errors"] == 0
    assert sent == []
    assert len(pings) == 1
    assert WORKER_ID in pings[0]
    assert "owning lead not live" in pings[0]


def test_unknown_cumulative_and_over_100_never_act_and_report_once(tmp_path):
    sent = []
    pings = []
    unknown_r = _reading(
        agent_id=AGY_ID,
        provider="antigravity/gemini-4-neon",
        status="unreadable",
        tokens=None,
        ceiling=512_000,
        pct=None,
        size="unknown",
        reason="unreadable:antigravity",
    )
    cumulative_r = _reading(
        agent_id=PI_ID,
        provider="pi/cursor/grok-4.7-high",
        status="cumulative-usage",
        tokens=None,
        ceiling=200_000,
        pct=None,
        size="unknown",
        reason="cumulative-usage:cursor-cli",
        cumulative=True,
    )
    over100_r = _reading(
        agent_id=LEAD_ID,
        provider="pi/cursor/grok-4.7-high",
        status="ok",
        tokens=3_036_000,
        ceiling=200_000,
        pct=1518.0,
        size="known",
        measured_overflow=True,  # even with overflow flag, >100% MUST NOT act!
    )

    readings = [unknown_r, cumulative_r, over100_r]
    rep1 = woc.run_over_context_scan(
        readings,
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (pings.append(text), (True, "hermes-ping"))[1],
    )
    assert rep1["errors"] == 0
    assert sent == []  # NEVER act on unknown, cumulative, or >100%!
    assert len(pings) == 1
    assert "cumulative-usage" in pings[0]
    assert "over-100pct" in pings[0]
    assert "unknown" in pings[0]
    audit1 = _read_jsonl(tmp_path / "audit.jsonl")
    assert len(audit1) == 3
    assert {a["problem_kind"] for a in audit1} == {"unknown", "cumulative-usage", "over-100pct"}

    # Second scan: all three measurement problems are deduped (reported once per agent).
    rep2 = woc.run_over_context_scan(
        readings,
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (pings.append(text), (True, "hermes-ping"))[1],
    )
    assert sent == []
    assert len(pings) == 1  # no repeat notice!
    assert len(_read_jsonl(tmp_path / "audit.jsonl")) == 3
    assert all(a["action"] == "deduped_measurement_problem" for a in rep2["actions"])


def test_dedupe_and_hysteresis_reset(tmp_path):
    sent = []

    def do_scan(pct: float, tokens: int, *, status: str = "ok"):
        return woc.run_over_context_scan(
            [_reading(tokens=tokens, ceiling=267_000, pct=pct, status=status)],
            cfg=woc.OverContextConfig(),
            state_dir=tmp_path,
            sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
            notifier=lambda text: (True, "hermes-ping"),
        )

    # First crossing at 89% -> notifies once.
    do_scan(89.0, 237_630)
    assert len(sent) == 1
    assert len(_read_jsonl(tmp_path / "audit.jsonl")) == 1

    # Still over wall at 93% -> deduped.
    rep2 = do_scan(93.0, 248_310)
    assert len(sent) == 1
    assert rep2["actions"][0]["action"] == "deduped_over_context"

    # Drops to 84% (still >= reset_pct 80%) -> still remembers crossing, does not re-fire at 89%.
    do_scan(84.0, 224_280)
    do_scan(89.5, 238_965)
    assert len(sent) == 1

    # Drops below reset_pct (60% < 80%) -> clears crossing; next climb to 90% notifies again!
    do_scan(60.0, 160_200)
    do_scan(90.0, 240_300)
    assert len(sent) == 2
    assert len(_read_jsonl(tmp_path / "audit.jsonl")) == 2


def test_soft_steer_downgrades_to_queue_only_on_pending_card_or_nosteer(tmp_path):
    sent = []
    now = datetime(2026, 12, 21, 4, 0, tzinfo=timezone.utc)
    r_card = _reading(agent_id=LEAD_ID, tokens=245_000, ceiling=267_000, pct=91.8, pending_permissions=1)
    r_lease = _reading(
        agent_id=WATCHER_ID,
        tokens=245_000,
        ceiling=267_000,
        pct=91.8,
        labels={"ade.nosteer_until": "2026-12-21T05:00:00Z"},
    )
    woc.run_over_context_scan(
        [r_card, r_lease],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        now=now,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (True, "hermes-ping"),
    )
    assert len(sent) == 2
    assert all(s["delivery_class"] == 3 and s["max_queue_wait"] == "inf" for s in sent)


def test_dry_run_sends_nothing_and_writes_no_state_or_audit(tmp_path):
    sent = []
    pings = []
    report = woc.run_over_context_scan(
        [_reading(tokens=250_000, ceiling=267_000, pct=93.6)],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        dry_run=True,
        sender=lambda **kw: (sent.append(kw), (True, "queued"))[1],
        notifier=lambda text: (pings.append(text), (True, "hermes-ping"))[1],
    )
    assert report["dry_run"] is True
    assert report["actions"][0]["result"] == "dry-run"
    assert sent == []
    assert pings == []
    assert not (tmp_path / "state.json").exists()
    assert not (tmp_path / "audit.jsonl").exists()


def test_remote_pi_agent_reports_cumulative_or_unknown_never_acts(tmp_path):
    remote_pi_cursor = {
        "id": PI_ID,
        "title": "worker cursor",
        "provider": "pi",
        "model": "cursor/grok-4.7-high",
        "status": "running",
        "lastUsage": {"contextWindowUsedTokens": 3_000_000, "contextWindowMaxTokens": 200_000},
        "labels": {"ade.lead": LEAD_ID},
    }
    reading = woc.read_agent_context(
        remote_pi_cursor, host="bigmac", is_local=False, paseo_home=tmp_path,
        settings={"autoCompactWindow": 300_000},
    )
    cls = woc.classify_reading(reading, woc.OverContextConfig())
    assert cls.verdict == "measurement_problem"
    assert cls.problem_kind == "cumulative-usage"


def test_over_context_worker_with_missing_lead_ping_names_ensure_command(tmp_path):
    pings = []
    worker = _reading(
        agent_id=WORKER_ID,
        agent_name="worker fix",
        tokens=250_000,
        ceiling=267_000,
        pct=93.6,
        labels={"ade.lead": LEAD_ID, "ade.repo": "plektra-djbclark"},
        cwd="/home/djbclark/src/plektra-djbclark",
    )
    report = woc.run_over_context_scan(
        [worker],
        cfg=woc.OverContextConfig(),
        state_dir=tmp_path,
        sender=lambda **kw: (True, "queued"),
        notifier=lambda text: (pings.append(text), (True, "hermes-ping"))[1],
    )
    assert report["errors"] == 0
    assert report["actions"][0]["action"] == "notify_worker_lead_missing_ping"
    assert len(pings) == 1
    assert "ade-lead-of ensure plektra-djbclark --cwd /home/djbclark/src/plektra-djbclark" in pings[0]
