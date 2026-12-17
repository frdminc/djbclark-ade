"""bin/ade_queue_age.py: the read-only queue-age observer (docs/queue-age.md).

Every test injects a fake `run` and a fixed `now`; none calls the real paseo, load-watch or hermes-ping.
"""
from __future__ import annotations

import io
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_queue_age as qa  # noqa: E402

NOW = datetime(2026, 12, 17, 16, 0, 0, tzinfo=timezone.utc).timestamp()
FEATURES_OK = {"features": {"queueReadinessApi": True}}


def iso(age_s: float) -> str:
    return datetime.fromtimestamp(NOW - age_s, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def readiness(running=False, compacting=False, perms=0, reason="idle"):
    return {"isRunning": running, "isCompacting": compacting, "canSteer": False,
            "pendingPermissionsCount": perms, "turnStartedAt": None, "nosteerUntil": None, "steerBlockedReason": reason}


def item(iid="i1", age=500, held=False, cls=None, sender="agent_message", text="hello", seq=1, state="queued"):
    d = {"id": iid, "seq": seq, "enqueuedAt": iso(age), "text": text, "sender": {"kind": sender}, "held": held, "state": state}
    if cls is not None:
        d["deliveryClass"] = cls
    return d


def agent(aid="a1", name="worker", status="idle", archived=None):
    return {"id": aid, "name": name, "status": status, "archivedAt": archived}


class Fake:
    """Records every argv; answers by command shape."""

    def __init__(self, hosts=None, load_watch=None, send_rc=0, hermes_rc=0):
        self.calls: list[list[str]] = []
        self.hosts = hosts or {}  # host -> {"status": dict|None, "agents": list, "queues": {id: dict|None}}
        self.load_watch = load_watch
        self.send_rc = send_rc
        self.hermes_rc = hermes_rc

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        assert isinstance(timeout, float) or isinstance(timeout, int)
        name = Path(argv[0]).name
        if name == "hermes-ping":
            return self.hermes_rc, "", ""
        if name == "load-watch":
            return (0, json.dumps(self.load_watch), "") if self.load_watch is not None else (1, "", "no watcher")
        host = argv[argv.index("--host") + 1] if "--host" in argv else "local"
        h = self.hosts.get(host)
        if h is None:
            return 1, "", "connection refused"
        if argv[1:3] == ["daemon", "status"]:
            return (0, json.dumps(h["status"]), "") if h["status"] is not None else (1, "", "boom")
        if argv[1] == "ls":
            return 0, json.dumps(h["agents"]), ""
        if argv[1:3] == ["agent", "queue"]:
            q = h["queues"].get(argv[3])
            return (0, json.dumps(q), "") if q is not None else (1, "", "AGENT_NOT_FOUND")
        if argv[1] == "send":
            return self.send_rc, "{}", "send failed" if self.send_rc else ""
        raise AssertionError(f"unexpected argv {argv}")

    def sends(self):
        return [c for c in self.calls if len(c) > 1 and c[1] == "send"]

    def pings(self):
        return [c for c in self.calls if Path(c[0]).name == "hermes-ping"]


def world(items, ready=None, status="idle", aid="a1", held=False):
    return {"status": FEATURES_OK, "agents": [agent(aid, status=status)],
            "queues": {aid: {"agentId": aid, "held": held, "readiness": ready, "items": items}}}


def run_main(fake, *argv, state=None):
    out, err = io.StringIO(), io.StringIO()
    args = list(argv)
    if state is not None:
        args += ["--state-file", str(state)]
    code = qa.main(args, run=fake, now=NOW, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def kinds(fake, *argv):
    code, out, _ = run_main(fake, "--json", *argv)
    return code, json.loads(out)


# ---------------------------------------------------------------- classification

def test_held_idle_found_after_grace():
    f = Fake({"local": world([item(age=61, held=True, sender="user")], readiness())})
    code, doc = kinds(f)
    assert code == 1
    assert [x["kind"] for x in doc["findings"]] == ["held-idle"]
    assert doc["findings"][0]["advice"].startswith("needs a human up-arrow click")


@pytest.mark.parametrize("age,expect", [(59, 0), (60, 0), (60.5, 1)])
def test_grace_edge(age, expect):
    f = Fake({"local": world([item(age=age, held=True)], readiness())})
    assert kinds(f)[0] == expect


def test_grace_flag_overrides():
    f = Fake({"local": world([item(age=30, held=True)], readiness())})
    assert kinds(f, "--grace", "10")[0] == 1


@pytest.mark.parametrize("age,expect", [(119, 0), (120, 0), (121, 1)])
def test_stuck_idle_edge(age, expect):
    f = Fake({"local": world([item(age=age)], readiness())})
    code, doc = kinds(f)
    assert code == expect
    if expect:
        assert doc["findings"][0]["kind"] == "stuck-idle"


def test_stuck_idle_not_reported_with_pending_permission():
    f = Fake({"local": world([item(age=900)], readiness(perms=1))})
    assert kinds(f)[0] == 0


def test_idle_item_held_wins_over_stuck():
    f = Fake({"local": world([item(age=900, held=True)], readiness())})
    assert [x["kind"] for x in kinds(f)[1]["findings"]] == ["held-idle"]


@pytest.mark.parametrize("cls,age,expect", [
    (0, 30, 0), (0, 31, 1), (1, 120, 0), (1, 121, 1), (2, 300, 0), (2, 301, 1),
    (3, 1800, 0), (3, 1801, 1), (None, 1800, 0), (None, 1801, 1), (9, 1801, 1)])
def test_aged_running_budgets(cls, age, expect):
    f = Fake({"local": world([item(age=age, cls=cls)], readiness(running=True, reason="tool"), status="running")})
    code, doc = kinds(f)
    assert code == expect
    if expect:
        x = doc["findings"][0]
        assert x["kind"] == "aged-running"
        assert x["context"]["steer_blocked_reason"] == "tool"
        assert x["context"]["pending_permissions"] == 0


def test_aged_running_budget_flags():
    f = Fake({"local": world([item(age=50, cls=0)], readiness(running=True), status="running")})
    assert kinds(f, "--budget-class0", "60")[0] == 0
    assert kinds(f, "--budget-class0", "10")[0] == 1


def test_running_agent_held_item_uses_class_budget_not_held_idle():
    f = Fake({"local": world([item(age=100, held=True, cls=1)], readiness(running=True), status="running")})
    assert kinds(f)[0] == 0


def test_compacting_agent_counts_as_busy():
    f = Fake({"local": world([item(age=500, cls=1)], readiness(compacting=True))})
    assert [x["kind"] for x in kinds(f)[1]["findings"]] == ["aged-running"]


def test_missing_readiness_falls_back_to_ls_status():
    f = Fake({"local": world([item(age=500, cls=1)], None, status="running")})
    assert [x["kind"] for x in kinds(f)[1]["findings"]] == ["aged-running"]


def test_non_queued_state_and_bad_timestamp_ignored():
    bad = item(iid="x", age=999)
    bad["enqueuedAt"] = "garbage"
    f = Fake({"local": world([item(iid="d", age=999, state="delivered"), bad], readiness())})
    assert kinds(f)[0] == 0


def test_archived_agents_skipped():
    w = world([item(age=999)], readiness())
    w["agents"][0]["archivedAt"] = "2026-12-01T00:00:00Z"
    f = Fake({"local": w})
    code, doc = kinds(f)
    assert code == 0
    assert doc["hosts"][0]["agents_checked"] == 0
    assert not [c for c in f.calls if c[1:3] == ["agent", "queue"]]


def test_finding_key_is_host_agent_item():
    f = Fake({"local": world([item(iid="itemX", age=500)], readiness(), aid="agentY")})
    x = kinds(f)[1]["findings"][0]
    assert x["key"] == "local|agentY|itemX"


# ---------------------------------------------------------------- hosts

def test_unavailable_host_is_not_fatal_and_exit_reflects_others():
    f = Fake({"local": world([item(age=500)], readiness())})
    code, doc = kinds(f, "--host", "wss://mac.example:7263")
    assert code == 1
    assert [h["status"] for h in doc["hosts"]] == ["ok", "unavailable"]
    assert "daemon status failed" in doc["hosts"][1]["reason"]


def test_host_without_queue_api_unavailable():
    w = world([item(age=500)], readiness())
    w["status"] = {"features": {"queueReadinessApi": False}}
    f = Fake({"local": w})
    code, doc = kinds(f)
    assert code == 3
    assert doc["hosts"][0]["reason"] == "daemon lacks queueReadinessApi"
    assert not [c for c in f.calls if c[1] == "ls"]


def test_no_host_reachable_exit_3():
    assert kinds(Fake({}))[0] == 3


def test_remote_host_argv_passes_host_flag():
    f = Fake({"local": world([], readiness()), "H": world([], readiness())})
    kinds(f, "--host", "H")
    remote = [c for c in f.calls if "--host" in c]
    assert remote and all(c[c.index("--host") + 1] == "H" for c in remote)
    assert not [c for c in f.calls if "--host" not in c and "H" in c]


def test_no_local_requires_host_and_skips_local():
    f = Fake({"local": world([], readiness())})
    code, _, err = run_main(f, "--no-local")
    assert code == 2 and "no host" in err


def test_every_queue_call_failing_marks_host_unavailable():
    w = world([], readiness())
    w["queues"] = {}
    f = Fake({"local": w})
    code, doc = kinds(f)
    assert code == 3 and doc["hosts"][0]["reason"] == "every agent queue call failed"


def test_every_subprocess_is_argv_list_with_timeout():
    seen = []

    def run(argv, timeout):
        seen.append((argv, timeout))
        return 1, "", "x"

    qa.main(["--timeout", "7"], run=run, now=NOW, stdout=io.StringIO(), stderr=io.StringIO())
    assert seen and all(isinstance(a, list) and t == 7.0 for a, t in seen)


def test_real_run_handles_missing_binary_and_timeout():
    assert qa.real_run(["/nonexistent/ade-queue-age-probe"], 2)[0] == 127
    assert qa.real_run([sys.executable, "-c", "import time; time.sleep(5)"], 0.2)[0] == 124


def test_usage_errors():
    assert run_main(Fake(), "--grace", "-1")[0] == 2
    assert run_main(Fake(), "--bogus")[0] == 2


# ---------------------------------------------------------------- scrub and preview

@pytest.mark.parametrize("secret", [
    "sk-" + "abcdefghijklmnop1234",
    "ghp_" + "A1b2C3d4E5f6G7h8I9j0",
    "xoxb-" + "123456789012-abcdefgh",
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "a" * 16 + "0123456789abcdef" + "b" * 8,
    "Bearer " + "abcdefgh12345678",
    "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkw" + ".sig",
    "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0UvWx",
    "password=hunter2hunter2",
])
def test_scrub_removes_secret_shapes(secret):
    out = qa.preview(f"please use {secret} now")
    assert secret not in out
    assert "[REDACTED]" in out


def test_preview_is_one_line_and_capped():
    text = "line one\n\nline   two " + "word " * 40
    p = qa.preview(text)
    assert "\n" not in p and len(p) <= 60 and p.endswith("...")


def test_preview_scrubs_before_cutting():
    token = "sk-" + "X" * 30
    p = qa.preview("a" * 50 + " " + token)
    assert "sk-" not in p


def test_item_text_never_printed_in_full():
    long = "start " + "secret-ish filler " * 30 + "TAILMARK"
    f = Fake({"local": world([item(age=500, text=long)], readiness())})
    code, out, _ = run_main(f)
    assert "TAILMARK" not in out and "start" in out
    _, doc = kinds(f)
    assert "TAILMARK" not in json.dumps(doc)


# ---------------------------------------------------------------- notify, dedup, dry-run

WATCHER = {"channel": "paseo", "target": "watcher-uuid-1", "name": "WATCH all"}


def stuck_world(*ids):
    return world([item(iid=i, age=500, seq=n + 1) for n, i in enumerate(ids)], readiness())


def test_notify_sends_one_batched_message_to_watcher(tmp_path):
    f = Fake({"local": stuck_world("i1", "i2")}, load_watch=WATCHER)
    st = tmp_path / "state" / "seen.json"
    code, out, _ = run_main(f, "--notify", state=st)
    assert code == 1
    sends = f.sends()
    assert len(sends) == 1
    argv = sends[0]
    assert argv[1:8] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", "watcher-uuid-1"]
    assert argv[8].startswith("ade-queue-age:") and "item=i1" in argv[8] and "item=i2" in argv[8]
    assert not f.pings()
    assert "notified 2" in out


def test_dedup_across_two_runs(tmp_path):
    f = Fake({"local": stuck_world("i1")}, load_watch=WATCHER)
    st = tmp_path / "seen.json"
    run_main(f, "--notify", state=st)
    run_main(f, "--notify", state=st)
    assert len(f.sends()) == 1
    f.hosts["local"] = stuck_world("i1", "i2")
    run_main(f, "--notify", state=st)
    assert len(f.sends()) == 2
    assert "item=i2" in f.sends()[1][8] and "item=i1" not in f.sends()[1][8]


def test_state_file_mode_atomic_and_pruned(tmp_path):
    f = Fake({"local": stuck_world("i1", "i2")}, load_watch=WATCHER)
    st = tmp_path / "d" / "seen.json"
    run_main(f, "--notify", state=st)
    assert stat.S_IMODE(os.stat(st).st_mode) == 0o600
    assert set(json.loads(st.read_text())["seen"]) == {"local|a1|i1|stuck-idle", "local|a1|i2|stuck-idle"}
    assert not [p for p in st.parent.iterdir() if p.suffix == ".tmp"]
    f.hosts["local"] = stuck_world("i2")
    run_main(f, "--notify", state=st)
    assert set(json.loads(st.read_text())["seen"]) == {"local|a1|i2|stuck-idle"}
    f.hosts["local"] = world([], readiness())
    run_main(f, "--notify", state=st)
    assert json.loads(st.read_text())["seen"] == {}


def test_unavailable_host_keys_survive_pruning(tmp_path):
    f = Fake({"local": world([], readiness()), "H": stuck_world("i1")}, load_watch=WATCHER)
    st = tmp_path / "seen.json"
    run_main(f, "--notify", "--host", "H", state=st)
    assert len(f.sends()) == 1
    del f.hosts["H"]  # H goes down
    run_main(f, "--notify", "--host", "H", state=st)
    assert "H|a1|i1|stuck-idle" in json.loads(st.read_text())["seen"]
    f.hosts["H"] = stuck_world("i1")  # and comes back: no second notice
    run_main(f, "--notify", "--host", "H", state=st)
    assert len(f.sends()) == 1


def test_kind_change_notifies_again(tmp_path):
    f = Fake({"local": world([item(iid="i1", age=500, held=True)], readiness())}, load_watch=WATCHER)
    st = tmp_path / "seen.json"
    run_main(f, "--notify", state=st)
    f.hosts["local"] = world([item(iid="i1", age=500, held=False)], readiness())
    run_main(f, "--notify", state=st)
    assert len(f.sends()) == 2


def test_dry_run_writes_and_sends_nothing(tmp_path):
    f = Fake({"local": stuck_world("i1")}, load_watch=WATCHER)
    st = tmp_path / "state" / "seen.json"
    code, out, _ = run_main(f, "--notify", "--dry-run", state=st)
    assert code == 1
    assert not f.sends() and not f.pings()
    assert not st.parent.exists()
    assert "would send" in out
    code, doc = kinds(f, "--notify", "--dry-run", "--state-file", str(st))
    assert doc["notify"]["dryRun"] is True and doc["notify"]["sent"] == 0
    assert not st.parent.exists()


def test_plain_run_touches_no_state_and_sends_nothing(tmp_path):
    f = Fake({"local": stuck_world("i1")}, load_watch=WATCHER)
    st = tmp_path / "seen.json"
    run_main(f, state=st)
    assert not st.exists() and not f.sends() and not f.pings()
    assert not [c for c in f.calls if Path(c[0]).name == "load-watch"]


def test_fallback_to_hermes_ping_without_watcher(tmp_path):
    f = Fake({"local": stuck_world("i1")}, load_watch=None)
    code, out, _ = run_main(f, "--notify", "--hermes-ping", "hermes-ping", state=tmp_path / "s.json")
    assert code == 1
    assert not f.sends()
    pings = f.pings()
    assert len(pings) == 1 and len(pings[0]) == 2
    assert pings[0][1].startswith("djbclark-ade: queue-age 1 new")
    assert "via hermes-ping" in out


def test_fallback_when_watcher_channel_not_paseo_or_send_fails(tmp_path):
    f = Fake({"local": stuck_world("i1")}, load_watch={"channel": "herdr", "target": "x"})
    run_main(f, "--notify", state=tmp_path / "a.json")
    assert not f.sends() and len(f.pings()) == 1
    g = Fake({"local": stuck_world("i1")}, load_watch=WATCHER, send_rc=1)
    run_main(g, "--notify", state=tmp_path / "b.json")
    assert len(g.sends()) == 1 and len(g.pings()) == 1


def test_send_failure_exits_2_and_retries_next_run(tmp_path):
    f = Fake({"local": stuck_world("i1")}, load_watch=WATCHER, send_rc=1, hermes_rc=1)
    st = tmp_path / "seen.json"
    code, _, err = run_main(f, "--notify", state=st)
    assert code == 2 and "hermes-ping failed" in err
    assert json.loads(st.read_text())["seen"] == {}
    f.send_rc = 0
    code, _, _ = run_main(f, "--notify", state=st)
    assert code == 1 and len(f.sends()) == 2


def test_own_notice_is_a_finding_but_never_notified(tmp_path):
    own = item(iid="n1", age=500, held=True, sender="user", text="ade-queue-age: 1 new queued-message finding(s) ...")
    f = Fake({"local": world([own], readiness())}, load_watch=WATCHER)
    code, doc = kinds(f, "--notify", "--state-file", str(tmp_path / "s.json"))
    assert code == 1 and doc["findings"][0]["self_notice"] is True
    assert not f.sends() and not f.pings()


def test_notice_batches_are_capped_and_scrubbed(tmp_path):
    ids = [f"i{n:02d}" for n in range(30)]
    items = [item(iid=i, age=500, seq=n, text="token=" + "q" * 20) for n, i in enumerate(ids)]
    f = Fake({"local": world(items, readiness())}, load_watch=WATCHER)
    run_main(f, "--notify", state=tmp_path / "s.json")
    body = f.sends()[0][8]
    assert body.count("\n- [") == 20 and "and 10 more" in body and "q" * 20 not in body


def test_corrupt_state_warns_and_treated_empty(tmp_path):
    st = tmp_path / "seen.json"
    st.write_text("{not json")
    f = Fake({"local": stuck_world("i1")}, load_watch=WATCHER)
    code, _, err = run_main(f, "--notify", state=st)
    assert code == 1 and "corrupt" in err and len(f.sends()) == 1


# ---------------------------------------------------------------- output and wrapper

def test_table_output_has_full_agent_id_and_no_item_text_beyond_preview():
    f = Fake({"local": world([item(age=500, held=True, sender="user")], readiness(), aid="agent-full-id-1")})
    code, out, _ = run_main(f)
    assert code == 1 and "held-idle" in out and "agent-full-id-1" in out and "KIND" in out


def test_json_schema_keys():
    f = Fake({"local": stuck_world("i1")})
    _, doc = kinds(f)
    assert {"generatedAt", "exit", "thresholds", "hosts", "findings"} <= set(doc)
    assert doc["thresholds"]["classBudgetS"] == {"0": 30.0, "1": 120.0, "2": 300.0}
    assert doc["exit"] == 1


def test_module_never_calls_mutating_paseo_verbs():
    src = (ROOT / "bin" / "ade_queue_age.py").read_text()
    for verb in ("steer", "interrupt", "cancel", "archive", "kill", "permit", "shell=True"):
        assert f'"{verb}"' not in src and f"{verb}=True" not in src


def test_wrapper_is_executable_and_prints_usage():
    import subprocess

    wrapper = ROOT / "bin" / "ade-queue-age"
    assert os.access(wrapper, os.X_OK)
    r = subprocess.run([str(wrapper), "--help"], capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 0 and "queue-age" in r.stdout
