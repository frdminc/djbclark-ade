"""Persistent context-nudge telemetry and prompt/tool event contracts."""
import builtins
import importlib.util
import io
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[1] / "claude/hooks/context_size_nudge.py"


@pytest.fixture
def box(tmp_path, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location("nudge_under_test", HOOK)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    monkeypatch.setattr(hook, "STATE_PATH", tmp_path / "state.json")
    # Default to Paseo mode so existing Paseo-mode assertions stay deterministic in CI (where PASEO_AGENT_ID is unset).
    monkeypatch.setenv("PASEO_AGENT_ID", "11111111-1111-4111-8111-111111111111")
    monkeypatch.delenv("HERDR_ENV", raising=False)
    monkeypatch.delenv("HERDR_PANE_ID", raising=False)
    # The hook reads the compaction window from settings/env (2026-11-21): a scratch 300k one, never the host's.
    monkeypatch.delenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW", raising=False)
    (tmp_path / "settings.json").write_text(json.dumps({"autoCompactWindow": 300_000}))
    monkeypatch.setattr(hook, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setattr(hook, "_session_successor", lambda _: None)
    monkeypatch.setattr(hook, "LOG_PATH", tmp_path / "log.jsonl", raising=False)
    monkeypatch.setattr(hook, "_send_ping", lambda *args: None)
    clock = [1_800_000_000.0]
    # Patching time.time works before the implementation imports time, too.
    monkeypatch.setattr("time.time", lambda: clock[0])
    transcript = tmp_path / "transcript.jsonl"

    def usage(total):
        return json.dumps({"message": {"usage": {"input_tokens": total,
                           "cache_read_input_tokens": 0}}}) + "\n"

    def run(total=90_000, event="UserPromptSubmit", sid="session-1", compact=False, agent_id=None):
        if not transcript.exists():
            transcript.write_text(usage(50_000))
        with transcript.open("a") as stream:
            stream.write(json.dumps({"type": "system", "subtype": "compact_boundary"}) + "\n"
                         if compact else usage(total))
        payload = {"session_id": sid, "hook_event_name": event, "transcript_path": str(transcript)}
        if agent_id is not None:
            payload["agent_id"] = agent_id
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
        hook.main()
        return capsys.readouterr().out

    run.hook = hook
    run.clock = clock
    run.records = lambda: [json.loads(line) for line in hook.LOG_PATH.read_text().splitlines()]
    return run


@pytest.mark.parametrize("total,kinds,level", [
    (90_000, ["early"], 1), (125_000, ["early"], 1), (190_000, ["early", "boundary"], 1),
    (300_000, ["ask", "midtask", "boundary"], 2), (400_000, ["ask", "midtask", "boundary"], 3),
    (190_000, ["boundary"], 0),
])
def test_emitted_nudges_are_logged(box, total, kinds, level):
    # Boundary-only case: seed its floor high enough to avoid early growth.
    seeded = kinds == ["boundary"]
    if seeded:
        box.hook.STATE_PATH.write_text(json.dumps({"session-1": {"baseline": 180_000}}))
    assert box(total)
    records = box.records()
    assert [r["kind"] for r in records] == kinds
    for record in records:
        assert set(record) == {"ts", "session_id", "event", "level", "total", "growth", "kind"}
        assert record["session_id"] == "session-1"
        assert record["event"] == "UserPromptSubmit"
        assert record["level"] == level
        assert record["total"] == total
        assert record["growth"] == total - (180_000 if seeded else 50_000)
        assert datetime.fromisoformat(record["ts"].replace("Z", "+00:00")).utcoffset().total_seconds() == 0


def test_quiet_and_repeated_checks_do_not_log(box):
    assert box(60_000) == ""
    assert not box.hook.LOG_PATH.exists()
    box(90_000)
    before = box.hook.LOG_PATH.read_bytes()
    assert box(91_000) == ""
    assert box.hook.LOG_PATH.read_bytes() == before


def test_log_survives_compaction_and_records_regrowth(box):
    box(90_000)
    original = box.hook.LOG_PATH.read_bytes()
    assert box(compact=True) == ""
    assert box.hook.LOG_PATH.read_bytes() == original
    box(50_000)
    box(90_000)
    assert [r["kind"] for r in box.records()] == ["early", "early"]
    assert box.hook.LOG_PATH.read_bytes().startswith(original)


def test_log_rotates_to_one_backup(box):
    old = b"x" * (2 * 1024 * 1024)
    box.hook.LOG_PATH.write_bytes(old)
    backup = Path(str(box.hook.LOG_PATH) + ".1")
    backup.write_text("previous backup")
    box()
    assert backup.read_bytes() == old
    assert len(box.records()) == 1


def test_append_is_one_os_write_with_append_flag(box, monkeypatch):
    writes, flags = [], []
    real_open, real_write = os.open, os.write

    def opened(path, mode, *args, **kwargs):
        if Path(path) == box.hook.LOG_PATH:
            flags.append(mode)
        return real_open(path, mode, *args, **kwargs)

    def written(fd, data):
        writes.append(data)
        return real_write(fd, data)

    monkeypatch.setattr(os, "open", opened)
    monkeypatch.setattr(os, "write", written)
    box()
    assert len(writes) == 1 and writes[0].endswith(b"\n")
    assert len(writes[0].splitlines()) == 1
    assert flags and flags[0] & os.O_APPEND


def test_posttooluse_json_matches_plain_prompt_messages(box):
    plain = box(300_000, sid="prompt")
    output = box(300_000, event="PostToolUse", sid="tool")
    sentence = ("this reminder runs when a prompt is submitted and between tool rounds "
                f"(at most every {box.hook.POST_TOOL_CHECK_SECONDS} s).")
    assert sentence in plain and "runs only when a prompt is submitted" not in plain
    assert json.loads(output) == {"hookSpecificOutput": {
        "hookEventName": "PostToolUse", "additionalContext": plain.rstrip("\n")}}
    assert plain.startswith("Context is large:")
    assert [r["event"] for r in box.records()] == ["UserPromptSubmit"] * 3 + ["PostToolUse"] * 3


def test_subagent_posttooluse_leaves_the_parents_one_shot_notes_alone(box):
    """A sub-agent's tool call carries the parent's session_id and transcript. It must emit nothing
    and must not stamp level, boundary or the throttle, so the main thread still gets its notes."""
    assert box(300_000, event="PostToolUse", sid="parent", agent_id="sub-1") == ""
    assert box.hook.LOG_PATH.exists() is False
    assert not box.hook.STATE_PATH.exists() or "parent" not in json.loads(box.hook.STATE_PATH.read_text())
    # The very next main-thread event (no agent_id) fires immediately: no throttle slot was spent.
    output = box(300_000, event="PostToolUse", sid="parent")
    assert "Context is large:" in json.loads(output)["hookSpecificOutput"]["additionalContext"]
    assert [r["kind"] for r in box.records()] == ["ask", "midtask", "boundary"]
    # An empty agent_id is the main thread, not a sub-agent.
    assert box(300_000, event="PostToolUse", sid="other", agent_id="") != ""


def test_posttooluse_rate_limit_skips_tail_and_is_session_scoped(box, monkeypatch):
    box(60_000, event="PostToolUse")
    real_tail = box.hook._last_context_tokens
    calls = []
    monkeypatch.setattr(box.hook, "_last_context_tokens", lambda path: calls.append(path) or real_tail(path))
    box.clock[0] += 19
    assert box(90_000, event="PostToolUse") == ""
    assert calls == []
    assert box(90_000, event="PostToolUse", sid="another")
    box.clock[0] += 1
    assert box(90_000, event="PostToolUse")
    assert len(calls) == 2
    box.clock[0] += 20
    assert box(91_000, event="PostToolUse") == ""
    assert len(calls) == 3
    state = json.loads(box.hook.STATE_PATH.read_text())
    assert state["session-1"]["last_check"] == box.clock[0]


def test_prompt_checks_are_not_throttled_by_tool_checks(box):
    box(60_000, event="PostToolUse")
    assert box(90_000).startswith("Context check:")


def test_wall_clock_rollback_does_not_suppress_tool_check(box):
    box(60_000, event="PostToolUse")
    box.clock[0] -= 100
    assert box(90_000, event="PostToolUse")


def test_missing_usage_still_rate_limits_tool_checks(box, monkeypatch):
    calls = []
    monkeypatch.setattr(box.hook, "_last_context_tokens", lambda _: calls.append(1))
    assert box(event="PostToolUse") == ""
    assert box(event="PostToolUse") == ""
    assert calls == [1]


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PostToolUse"])
def test_log_failure_preserves_subprocess_stdout_and_exit(tmp_path, event):
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text("\n".join(json.dumps({"message": {"usage": {
        "cache_read_input_tokens": n}}}) for n in (50_000, 90_000)))
    payload = json.dumps({"session_id": "log-failure", "hook_event_name": event,
                          "transcript_path": str(transcript)})
    outputs = []
    for name, logpath in (("good", tmp_path / "log.jsonl"), ("bad", tmp_path)):
        home = tmp_path / name
        home.mkdir()
        result = subprocess.run([sys.executable, str(HOOK)], input=payload, text=True,
                                capture_output=True, timeout=5,
                                env={**os.environ, "HOME": str(home),
                                     "CONTEXT_NUDGE_LOG_PATH": str(logpath)})
        assert result.returncode == 0 and result.stderr == ""
        outputs.append(result.stdout)
    assert outputs[0] and outputs[0] == outputs[1]
    assert (tmp_path / "log.jsonl").exists()


def test_invalid_json_exits_zero(tmp_path):
    result = subprocess.run([sys.executable, str(HOOK)], input="{", text=True,
                            capture_output=True, timeout=5, env={**os.environ, "HOME": str(tmp_path)})
    assert result.returncode == 0 and result.stdout == result.stderr == ""


@pytest.mark.parametrize("noise,count,expected", [
    ('{"type":"tool_result"}\n', 30_000, 90_000),
    ('{"type":"tool_result"}\n', 150_000, None),
    ('{"cache_read_input_tokens":0}\n', 10_000, None),
    ('{"type":"tool_use","subtype":"compact_boundary"}\n', 10_000, None),
])
def test_posttooluse_tail_cost_bound(box, tmp_path, monkeypatch, capsys, noise, count, expected):
    """Bound candidate validation, even with a tail full of false needle hits.

    Exercise the actual tool-event path. No timing assertion: count validations
    deterministically, including a widened window and a usage beyond the byte cap.
    """
    transcript = tmp_path / "noisy.jsonl"
    transcript.write_text(json.dumps({"message": {"usage": {
        "cache_read_input_tokens": 90_000}}}) + "\n" + noise * count)
    validations, measurements = [], []
    real_usage = box.hook._usage_from_line
    real_tail = box.hook._last_context_tokens

    def usage(line):
        validations.append(line)
        return real_usage(line)

    def tail(path):
        value = real_tail(path)
        measurements.append(value)
        return value

    monkeypatch.setattr(box.hook, "_usage_from_line", usage)
    monkeypatch.setattr(box.hook, "_last_context_tokens", tail)
    monkeypatch.setattr(box.hook, "_first_context_tokens", lambda _: 50_000)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({
        "session_id": "noisy", "hook_event_name": "PostToolUse",
        "transcript_path": str(transcript),
    })))
    box.hook.main()
    capsys.readouterr()
    assert measurements == [expected]
    assert len(validations) <= box.hook._TAIL_REJECT_LIMIT
    if "tool_result" in noise:
        assert len(validations) == (1 if expected else 0)
    else:
        assert len(validations) == box.hook._TAIL_REJECT_LIMIT
    assert json.loads(box.hook.STATE_PATH.read_text())["noisy"]["last_check"] == box.clock[0]


@pytest.mark.parametrize("padding", [200_000, 131_000])
@pytest.mark.parametrize("count", range(41))
def test_newest_usage_straddles_tail_boundary(box, tmp_path, padding, count):
    older = json.dumps({"message": {"usage": {"cache_read_input_tokens": 50_000}}}) + "\n"
    newest = json.dumps({"padding": "x" * padding,
                         "message": {"usage": {"cache_read_input_tokens": 222_000}}}) + "\n"
    noise = json.dumps({"isSidechain": True, "message": {"usage": {
        "cache_read_input_tokens": 1}}}) + "\n"
    data = (older + newest + noise * count).encode()
    boundary = len(data) - 128 * 1024
    # The first window skips this partial record, including its usage needle.
    assert len(older) < boundary < len(older) + len(newest)
    assert data.index(b"cache_read_input_tokens", boundary) < len(older) + len(newest)
    transcript = tmp_path / "straddling.jsonl"
    transcript.write_bytes(data)
    assert box.hook._last_context_tokens(transcript) == 222_000


@pytest.mark.parametrize("count", [32, 40])
def test_widened_tail_does_not_recount_first_window(box, tmp_path, monkeypatch, count):
    # P1: the newest main usage is just outside 128 KiB, with <64 false hits.
    transcript = tmp_path / "widened.jsonl"
    noise = json.dumps({"isSidechain": True, "message": {"usage": {
        "cache_read_input_tokens": 1}}}) + "\n"
    padding = json.dumps({"type": "tool_result", "padding": "x" * 132_000}) + "\n"
    transcript.write_text(json.dumps({"message": {"usage": {
        "cache_read_input_tokens": 123_000}}}) + "\n" + padding + noise * count)
    calls = []
    real_usage = box.hook._usage_from_line
    monkeypatch.setattr(box.hook, "_usage_from_line", lambda line: calls.append(line) or real_usage(line))
    assert box.hook._last_context_tokens(transcript) == 123_000
    assert len(calls) == count + 1 <= 64


@pytest.mark.parametrize("event", ["Stop", "PreToolUse", None, 7, False, [], {}])
def test_unrelated_and_nonstring_events_stay_silent(box, event):
    assert box(400_000, event=event) == ""
    assert not box.hook.STATE_PATH.exists()
    assert not box.hook.LOG_PATH.exists()


def test_new_log_is_private(box):
    previous = os.umask(0)
    try:
        box()
    finally:
        os.umask(previous)
    assert box.hook.LOG_PATH.stat().st_mode & 0o777 == 0o600


def test_missing_usage_does_not_advance_size(box, monkeypatch):
    box(60_000)
    before = json.loads(box.hook.STATE_PATH.read_text())["session-1"]
    observed = []
    real_load = box.hook._load_state

    def loaded():
        state = real_load()
        observed.append(state)
        return state

    monkeypatch.setattr(box.hook, "_load_state", loaded)
    monkeypatch.setattr(box.hook, "_last_context_tokens", lambda _: None)
    assert box(400_000, event="PostToolUse") == ""
    # Inspect the in-memory object too: a later save would persist a bad size.
    assert observed[0]["session-1"]["size"] == before["size"]
    after = json.loads(box.hook.STATE_PATH.read_text())["session-1"]
    assert after["size"] == before["size"] and after["level"] == before["level"]


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="platform has no O_NOFOLLOW")
def test_log_does_not_follow_symlink(box, tmp_path):
    target = tmp_path / "target"
    target.write_text("untouched\n")
    box.hook.LOG_PATH.symlink_to(target)
    assert box()
    assert target.read_text() == "untouched\n"


def test_relative_log_override_uses_default(tmp_path):
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text("\n".join(json.dumps({"message": {"usage": {
        "cache_read_input_tokens": n}}}) for n in (50_000, 90_000)))
    result = subprocess.run([sys.executable, str(HOOK)], text=True, capture_output=True,
                            timeout=5, cwd=tmp_path,
                            input=json.dumps({"session_id": "relative", "transcript_path": str(transcript)}),
                            env={**os.environ, "HOME": str(tmp_path),
                                 "CONTEXT_NUDGE_LOG_PATH": "relative.jsonl"})
    assert result.returncode == 0 and result.stdout and result.stderr == ""
    assert not (tmp_path / "relative.jsonl").exists()
    assert (tmp_path / ".claude/state/context-nudge-log.jsonl").exists()


def test_interleaved_runs_preserve_other_session_flags(box, monkeypatch):
    """A stale B snapshot must not undo A's hard tier, boundary or page."""
    a_loaded, b_loaded, release_a, a_done = (threading.Event() for _ in range(4))
    real_load = box.hook._load_state
    failures = []

    def loaded():
        state = real_load()
        if threading.current_thread().name == "writer-a":
            a_loaded.set()
            assert release_a.wait(1)
        else:
            b_loaded.set()
            assert a_done.wait(1)
        return state

    class Input:
        def read(self):
            return json.dumps({"session_id": threading.current_thread().name,
                               "transcript_path": "unused"})

    monkeypatch.setattr(sys, "stdin", Input())
    monkeypatch.setattr(box.hook, "_load_state", loaded)
    monkeypatch.setattr(box.hook, "_file_size", lambda _: 100)
    monkeypatch.setattr(box.hook, "_first_context_tokens", lambda _: 50_000)
    monkeypatch.setattr(box.hook, "_compaction_floor_since", lambda *args: None)
    monkeypatch.setattr(box.hook, "_last_context_tokens", lambda _: (
        400_000 if threading.current_thread().name == "writer-a" else 90_000))

    def run():
        try:
            box.hook.main()
        except BaseException as exc:  # noqa: BLE001 - worker thread: collect any BaseException for the main thread to assert on
            failures.append(exc)
        finally:
            if threading.current_thread().name == "writer-a":
                a_done.set()

    a = threading.Thread(target=run, name="writer-a")
    b = threading.Thread(target=run, name="writer-b")
    a.start()
    try:
        assert a_loaded.wait(1)
        b.start()
        # With the lock B cannot load until A saves; without it B loads stale.
        b_loaded.wait(0.05)
    finally:
        release_a.set()
        a.join(2)
        if b.ident is not None:
            b.join(2)
    assert not a.is_alive() and not b.is_alive() and not failures
    state = json.loads(box.hook.STATE_PATH.read_text())
    assert state["writer-a"]["level"] == 3  # 2 + (400k - 217k) // 100k; growth no longer counts (2026-11-21)
    assert state["writer-a"]["boundary"] is True
    assert state["writer-a"]["paged"] is True
    assert state["writer-b"]["level"] == 1


def test_concurrent_state_writers_never_share_temporary_file(box, monkeypatch):
    """Both files are opened before long then short writes, exposing O_TRUNC races."""
    opened = threading.Barrier(2)
    long_written = threading.Event()
    real_open = io.open
    failures = []

    class Writer:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def write(self, data):
            opened.wait(timeout=2)
            if threading.current_thread().name == "short":
                assert long_written.wait(2)
            result = self.stream.write(data)
            self.stream.flush()
            if threading.current_thread().name == "long":
                long_written.set()
            return result

    def intercepted(file, mode="r", *args, **kwargs):
        stream = real_open(file, mode, *args, **kwargs)
        return Writer(stream) if mode == "w" else stream

    monkeypatch.setattr(io, "open", intercepted)

    def save(value):
        try:
            box.hook._save_state(value)
        except BaseException as exc:  # noqa: BLE001 - worker thread: collect any BaseException for the main thread to assert on
            failures.append(exc)

    long_state, short_state = {"long": "x" * 1000}, {"short": True}
    threads = [threading.Thread(target=save, args=(value,), name=name)
               for name, value in (("long", long_state), ("short", short_state))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(3)
    assert not any(thread.is_alive() for thread in threads) and not failures
    assert json.loads(box.hook.STATE_PATH.read_text()) in (long_state, short_state)


@pytest.mark.skipif(not getattr(os, "O_NOFOLLOW", 0), reason="O_NOFOLLOW unavailable")
@pytest.mark.parametrize("target_exists", [False, True])
def test_state_lock_does_not_follow_symlink(box, tmp_path, target_exists):
    target = tmp_path / "lock-target"
    if target_exists:
        target.write_bytes(b"untouched")
    box.hook.STATE_PATH.with_suffix(".lock").symlink_to(target)
    assert box(90_000)  # rejected lock still permits a nudge and an atomic save
    assert json.loads(box.hook.STATE_PATH.read_text())["session-1"]["level"] == 1
    if target_exists:
        assert target.read_bytes() == b"untouched"
    else:
        assert not target.exists()


def test_state_temp_sweep_runs_under_lock(box, tmp_path, monkeypatch):
    if box.hook.fcntl is None:
        pytest.skip("flock unavailable")
    monkeypatch.setattr(box.hook, "STATE_PATH", tmp_path / "context-nudges.json")
    old = tmp_path / "context-nudges.json.old.tmp"
    fresh = tmp_path / "context-nudges.json.fresh.tmp"
    threshold = tmp_path / "context-nudges.json.threshold.tmp"
    unrelated = tmp_path / "other.json.old.tmp"
    directory = tmp_path / "context-nudges.json.directory.tmp"
    link = tmp_path / "context-nudges.json.link.tmp"
    for path in (old, fresh, threshold, unrelated):
        path.write_bytes(b"keep unless orphaned")
        age = 86_401 if path != fresh else 60
        if path == threshold:
            age = 86_400
        os.utime(path, (box.clock[0] - age, box.clock[0] - age))
    directory.mkdir()
    link.symlink_to(unrelated)
    real_sweep = box.hook._sweep_state_temps
    calls = []

    def sweep():
        # An independently opened fd cannot acquire the flock during cleanup.
        with box.hook.STATE_PATH.with_suffix(".lock").open("rb") as stream:
            with pytest.raises(BlockingIOError):
                box.hook.fcntl.flock(stream.fileno(), box.hook.fcntl.LOCK_EX | box.hook.fcntl.LOCK_NB)
        calls.append(True)
        real_sweep()

    monkeypatch.setattr(box.hook, "_sweep_state_temps", sweep)
    with box.hook._state_lock():
        assert not old.exists()
    assert calls == [True]
    assert all(path.exists() for path in (fresh, threshold, unrelated, directory))
    assert link.is_symlink()


def test_state_temp_sweep_is_bounded(box, monkeypatch):
    inspected = []

    class Entries:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def __iter__(self):
            for index in range(200):
                inspected.append(index)
                yield type("Entry", (), {"name": "unrelated"})()

    monkeypatch.setattr(os, "scandir", lambda _: Entries())
    with box.hook._state_lock():
        pass
    assert len(inspected) == 128


def test_state_temp_sweep_failure_is_ignored(box, tmp_path, monkeypatch):
    old = tmp_path / "state.json.old.tmp"
    old.write_bytes(b"orphan")
    os.utime(old, (box.clock[0] - 86_401, box.clock[0] - 86_401))
    real_unlink = os.unlink
    attempts = []

    def unlink(path, *args, **kwargs):
        if Path(path) == old:
            attempts.append(path)
            raise PermissionError("cannot remove orphan")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", unlink)
    assert box(90_000)
    assert attempts and old.read_bytes() == b"orphan"
    assert json.loads(box.hook.STATE_PATH.read_text())["session-1"]["level"] == 1


def test_failed_state_replace_unlinks_temporary_file(box, tmp_path, monkeypatch):
    box.hook.STATE_PATH.write_text('{"previous": true}')
    attempts = []

    def replace(source, target):
        attempts.append(Path(source))
        assert Path(source).is_file()
        assert Path(target) == box.hook.STATE_PATH
        raise OSError("simulated failed replace")

    monkeypatch.setattr(os, "replace", replace)
    box.hook._save_state({"new": True})
    assert len(attempts) == 1
    assert not attempts[0].exists()
    assert not list(tmp_path.glob("state.json.*.tmp"))
    assert json.loads(box.hook.STATE_PATH.read_text()) == {"previous": True}


def test_lock_contention_is_nonblocking_and_bounded(box, monkeypatch):
    clock, flags = [0.0], []

    class BusyLock:
        LOCK_EX, LOCK_NB = 2, 4

        @staticmethod
        def flock(fd, operation):
            flags.append(operation)
            assert operation & BusyLock.LOCK_NB
            assert len(flags) <= 22  # also makes a missing timeout fail deterministically
            raise BlockingIOError()

    monkeypatch.setattr(box.hook, "fcntl", BusyLock, raising=False)
    monkeypatch.setattr(box.hook, "_sweep_state_temps", lambda: pytest.fail("sweep without lock"))
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    assert box(90_000)
    assert flags
    assert 0.19 <= clock[0] <= 0.21
    assert json.loads(box.hook.STATE_PATH.read_text())["session-1"]["level"] == 1


def test_missing_fcntl_still_emits_and_saves(box, monkeypatch):
    monkeypatch.setattr(box.hook, "fcntl", None, raising=False)
    assert box(90_000)
    assert json.loads(box.hook.STATE_PATH.read_text())["session-1"]["level"] == 1


def test_hook_imports_without_fcntl(monkeypatch):
    real_import = builtins.__import__

    def without_fcntl(name, *args, **kwargs):
        if name == "fcntl":
            raise ImportError("simulated non-POSIX")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_fcntl)
    spec = importlib.util.spec_from_file_location("nudge_no_fcntl", HOOK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.fcntl is None


@pytest.mark.parametrize("window", [120_000, 150_000, 163_000])
def test_q98_small_window_successor_above_80k_waits_for_growth(box, tmp_path, window):
    """Queue #98 (PR 862 L2): on 114k-163k compaction windows where ask_total clamps to ASK_FLOOR
    (80k), a fresh successor starting above 80k must not immediately re-hand-off on turn 1, and
    must fire once it grows by ASK_MIN_GROWTH."""
    (tmp_path / "settings.json").write_text(json.dumps({"autoCompactWindow": window}))
    transcript = tmp_path / f"successor-{window}.jsonl"

    def usage(total):
        return json.dumps({"message": {"usage": {"input_tokens": total,
                           "cache_read_input_tokens": 0}}}) + "\n"

    def prompt(total, sid):
        with transcript.open("a") as stream:
            stream.write(usage(total))
        payload = {"session_id": sid, "hook_event_name": "UserPromptSubmit",
                   "transcript_path": str(transcript)}
        return payload

    # Turn 1: successor starts at 85k (> 80k), growth = 0 -> silent (no hard or boundary handoff).
    sid = f"succ-{window}"
    transcript.write_text(usage(85_000))
    box.hook.STATE_PATH.unlink(missing_ok=True)
    # Run through box's stdin capture by pointing transcript directly via helper:
    import contextlib
    buf = io.StringIO()
    old_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(json.dumps({
            "session_id": sid, "hook_event_name": "UserPromptSubmit",
            "transcript_path": str(transcript),
        }))
        with contextlib.redirect_stdout(buf):
            box.hook.main()
        assert buf.getvalue() == ""
        assert not box.hook.LOG_PATH.exists()

        # Turn 2: modest growth below ASK_MIN_GROWTH (+10k -> 95k) -> still no handoff.
        buf = io.StringIO()
        sys.stdin = io.StringIO(json.dumps(prompt(85_000 + box.hook.ASK_MIN_GROWTH - 1, sid)))
        with contextlib.redirect_stdout(buf):
            box.hook.main()
        assert buf.getvalue() == ""

        # Turn 3: crosses ASK_MIN_GROWTH -> fires hard + boundary handoff.
        buf = io.StringIO()
        sys.stdin = io.StringIO(json.dumps(prompt(85_000 + box.hook.ASK_MIN_GROWTH, sid)))
        with contextlib.redirect_stdout(buf):
            box.hook.main()
        out = buf.getvalue()
        assert "Context is large:" in out and "At the next task completion" in out
        assert [r["kind"] for r in box.records()] == ["ask", "midtask", "boundary"]
    finally:
        sys.stdin = old_stdin


def test_q98_small_window_low_baseline_still_fires_at_80k_and_300k_window_unchanged(box, tmp_path):
    """A low-floor session on a 150k window still triggers at 80k once grown, and the live 300k
    window keeps its exact 187k boundary / 217k hard thresholds regardless of small growth."""
    (tmp_path / "settings.json").write_text(json.dumps({"autoCompactWindow": 150_000}))
    assert box(80_000, sid="s-low-150k")  # baseline 50k -> growth 30k >= ASK_MIN_GROWTH
    assert [r["kind"] for r in box.records()] == ["ask", "midtask", "boundary"]

    # Restore live 300k window: boundary at 187k and hard at 217k stay unchanged even with <16k growth.
    (tmp_path / "settings.json").write_text(json.dumps({"autoCompactWindow": 300_000}))
    box.hook.STATE_PATH.write_text(json.dumps({
        "s-300k-b": {"baseline": 180_000},
        "s-300k-h": {"baseline": 210_000},
    }))
    out_b = box(187_000, sid="s-300k-b")
    assert "At the next task completion" in out_b and "Context is large:" not in out_b
    out_h = box(217_000, sid="s-300k-h")
    assert "Context is large:" in out_h and "267,000" in out_h


def test_hard_tier_repeats_on_posttooluse_rate_limited_and_on_user_prompt(box):
    """e0d271f5 fix (1): while still at/above hard tier, do not go silent until +100k."""
    out0 = box(219_703, event="PostToolUse", sid="s-repeat")
    assert "Context is large:" in json.loads(out0)["hookSpecificOutput"]["additionalContext"]

    # +25s (> POST_TOOL_CHECK_SECONDS=20, < HARD_REPEAT_SECONDS=60): suppressed.
    box.clock[0] += 25
    assert box(230_000, event="PostToolUse", sid="s-repeat") == ""

    # +60s since initial hard nudge: first PostToolUse ask_repeat fires.
    box.clock[0] += 35
    out1 = box(245_000, event="PostToolUse", sid="s-repeat")
    msg1 = json.loads(out1)["hookSpecificOutput"]["additionalContext"]
    assert "Hard handoff reminder (#1):" in msg1 and "/self-handoff" in msg1
    assert "Context is" not in msg1

    # +60s more and within HANDOFF_RESERVE (<=15k left): escalates to URGENT.
    box.clock[0] += 60
    out2 = box(255_000, event="PostToolUse", sid="s-repeat")
    msg2 = json.loads(out2)["hookSpecificOutput"]["additionalContext"]
    assert "URGENT — imminent auto-compaction (#2):" in msg2 and "12,000 left" in msg2

    # UserPromptSubmit immediately emits ask_repeat (not throttled by HARD_REPEAT_SECONDS).
    box.clock[0] += 5
    out3 = box(260_000, event="UserPromptSubmit", sid="s-repeat")
    assert "URGENT — imminent auto-compaction (#3):" in out3 and "/self-handoff" in out3

    # Wall-clock rollback must not suppress a subsequent PostToolUse ask_repeat.
    box.clock[0] -= 300
    out4 = box(264_000, event="PostToolUse", sid="s-repeat")
    assert "(#4):" in json.loads(out4)["hookSpecificOutput"]["additionalContext"]

    kinds = [r["kind"] for r in box.records()]
    assert kinds == ["ask", "midtask", "boundary", "ask_repeat", "ask_repeat", "ask_repeat", "ask_repeat"]


def test_hard_tier_pages_once_per_climb_on_267k_wall_and_small_dip_does_not_repage(box, monkeypatch):
    """e0d271f5 fix (2): once-per-climb hermes-ping at level >= 2 on a 267k wall."""
    pings = []
    monkeypatch.setattr(box.hook, "_send_ping", lambda msg, cwd=None: pings.append((msg, cwd)))

    # Boundary (189k) does not page.
    assert box(189_295, event="PostToolUse", sid="s-ping")
    assert pings == []

    # Crossing hard tier (219k) pages once.
    box.clock[0] += 30
    assert box(219_703, event="PostToolUse", sid="s-ping")
    assert len(pings) == 1
    assert "acknowledged /self-handoff Step 9 transfer" in pings[0][0]
    assert "/new" not in pings[0][0] and "at its next boundary" not in pings[0][0]
    assert "219k/267k" in pings[0][0]

    # Repeated tool calls at hard tier, small dip (<25%) and re-climb never double-page.
    for size in (235_000, 205_000, 245_000, 264_919):
        box.clock[0] += 65
        box(size, event="PostToolUse", sid="s-ping")
    assert len(pings) == 1


@pytest.mark.parametrize("mode", ["compacted_record", "midturn_boundary", "shrink_no_boundary"])
def test_post_compaction_handoff_due_persists_across_all_compaction_paths(box, tmp_path, monkeypatch, mode):
    """e0d271f5 fix (3): compaction after level >= 2 persists handoff_due, emits directive, and pages once."""
    pings = []
    monkeypatch.setattr(box.hook, "_send_ping", lambda msg, cwd=None: pings.append((msg, cwd)))
    sid = f"s-compact-{mode}"
    transcript = tmp_path / f"{sid}.jsonl"

    def usage(n):
        return json.dumps({"message": {"usage": {"input_tokens": n, "cache_read_input_tokens": 0}}}) + "\n"

    def run_event(event="UserPromptSubmit", session_id=sid):
        import contextlib
        buf = io.StringIO()
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(json.dumps({
                "session_id": session_id, "hook_event_name": event,
                "transcript_path": str(transcript), "cwd": str(tmp_path),
            }))
            with contextlib.redirect_stdout(buf):
                box.hook.main()
            return buf.getvalue()
        finally:
            sys.stdin = old_stdin

    transcript.write_text(usage(50_000) + usage(264_919))
    out0 = run_event("PostToolUse")
    assert "Context is large:" in json.loads(out0)["hookSpecificOutput"]["additionalContext"]
    assert len(pings) == 1  # climb ping at hard tier

    box.clock[0] += 65
    boundary = json.dumps({"type": "system", "subtype": "compact_boundary"}) + "\n"
    if mode == "compacted_record":
        with transcript.open("a") as f:
            f.write(boundary)
        assert run_event("PostToolUse") == ""
        state = json.loads(box.hook.STATE_PATH.read_text())[sid]
        assert state["level"] == 0 and state["handoff_due"]["peak"] == 264_919
        box.clock[0] += 65
        with transcript.open("a") as f:
            f.write(usage(101_000))
    elif mode == "midturn_boundary":
        with transcript.open("a") as f:
            f.write(boundary + usage(101_000) + usage(115_000))
    else:
        with transcript.open("a") as f:
            f.write(usage(101_000))

    # First post-compaction turn: emits post_compact_handoff_due + sends exactly one compaction ping.
    out_post = run_event("UserPromptSubmit")
    assert "Post-compaction handoff due:" in out_post
    assert "264,919" in out_post and "/self-handoff" in out_post
    assert len(pings) == 2
    assert "auto-compacted after missed hard handoff" in pings[1][0]

    # PostToolUse is rate-limited by HARD_REPEAT_SECONDS (60 s), and never double-pages.
    box.clock[0] += 25
    assert run_event("PostToolUse") == ""
    box.clock[0] += 40
    out_tool = run_event("PostToolUse")
    assert "Post-compaction handoff due:" in json.loads(out_tool)["hookSpecificOutput"]["additionalContext"]
    assert len(pings) == 2

    # Another UserPromptSubmit still reminds, still no extra ping.
    out_post2 = run_event("UserPromptSubmit")
    assert "Post-compaction handoff due:" in out_post2
    assert len(pings) == 2

    # Log records post_compact_handoff_due cleanly.
    post_kinds = [r["kind"] for r in box.records() if r["kind"] == "post_compact_handoff_due"]
    assert len(post_kinds) == 3

    # A fresh session_id (/self-handoff or /new) starts with its own transcript and has no handoff_due.
    fresh_transcript = tmp_path / f"fresh-{mode}.jsonl"
    fresh_transcript.write_text(usage(60_000))
    import contextlib
    buf = io.StringIO()
    old_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(json.dumps({
            "session_id": "fresh-successor", "hook_event_name": "UserPromptSubmit",
            "transcript_path": str(fresh_transcript), "cwd": str(tmp_path),
        }))
        with contextlib.redirect_stdout(buf):
            box.hook.main()
        assert buf.getvalue() == ""
    finally:
        sys.stdin = old_stdin
    assert "handoff_due" not in json.loads(box.hook.STATE_PATH.read_text())["fresh-successor"]


def test_sub_hard_compaction_does_not_set_handoff_due_or_page(box, monkeypatch):
    """Manual compaction before reaching level 2 must not fabricate a missed hard handoff."""
    pings = []
    monkeypatch.setattr(box.hook, "_send_ping", lambda msg, cwd=None: pings.append(msg))
    assert box(150_000, sid="s-subhard")
    assert box(compact=True, sid="s-subhard") == ""
    state = json.loads(box.hook.STATE_PATH.read_text())["s-subhard"]
    assert "handoff_due" not in state
    assert box(80_000, sid="s-subhard") == ""
    assert pings == []


def test_legacy_hard_state_without_prior_ping_pages_on_compacted_boundary_once(box, monkeypatch):
    """If pre-fix state had level=2 and paged=False, compacting pages once immediately and does not double-page."""
    pings = []
    monkeypatch.setattr(box.hook, "_send_ping", lambda msg, cwd=None: pings.append(msg))
    box.hook.STATE_PATH.write_text(json.dumps({
        "s-legacy": {"baseline": 71_000, "level": 2, "peak": 264_919, "last": 264_919, "paged": False}
    }))
    assert box(compact=True, sid="s-legacy") == ""
    assert len(pings) == 1
    assert "auto-compacted after missed hard handoff" in pings[0]
    state = json.loads(box.hook.STATE_PATH.read_text())["s-legacy"]
    assert state["handoff_due"]["paged"] is True
    assert state["handoff_due"]["peak"] == 264_919

    # Subsequent post-compaction turn still emits the directive without sending a duplicate ping.
    out = box(101_000, sid="s-legacy")
    assert "Post-compaction handoff due:" in out and "264,919" in out
    assert len(pings) == 1


def test_q122_herdr_posttooluse_and_compaction_flow(box, monkeypatch):
    """Carried #122 Phase 2: Herdr mode emits bin/ade-herdr-handoff OR manual /new + /baton guidance."""
    monkeypatch.delenv("PASEO_AGENT_ID", raising=False)
    monkeypatch.setenv("HERDR_ENV", "1")
    monkeypatch.setenv("HERDR_PANE_ID", "w3H:p10")
    pings = []
    monkeypatch.setattr(box.hook, "_send_ping", lambda msg, cwd=None: pings.append(msg))

    out0 = box(220_000, event="PostToolUse", sid="s-herdr")
    msg0 = json.loads(out0)["hookSpecificOutput"]["additionalContext"]
    assert "Context is large:" in msg0 and "At the next task completion" in msg0
    assert "never hand the operator a /new" not in msg0
    assert "ade-self-session handoff" not in msg0
    assert "bin/ade-herdr-handoff" in msg0 and "`/new` then `/baton <exact Tier 1 pointer>` (or `/baton`)" in msg0
    assert len(pings) == 1 and "Herdr mode" in pings[0]
    assert "bin/ade-herdr-handoff" in pings[0] and "/new + /baton" in pings[0]
    assert "at its next boundary" not in pings[0]

    box.clock[0] += 65
    out1 = box(245_000, event="PostToolUse", sid="s-herdr")
    msg1 = json.loads(out1)["hookSpecificOutput"]["additionalContext"]
    assert "Hard handoff reminder (#1):" in msg1
    assert "never hand the operator a /new" not in msg1
    assert "ade-self-session handoff" not in msg1
    assert "bin/ade-herdr-handoff" in msg1

    box.clock[0] += 65
    assert box(compact=True, event="PostToolUse", sid="s-herdr") == ""
    box.clock[0] += 65
    out2 = box(101_000, event="PostToolUse", sid="s-herdr")
    msg2 = json.loads(out2)["hookSpecificOutput"]["additionalContext"]
    assert "Post-compaction handoff due:" in msg2
    assert "never hand the operator a /new" not in msg2
    assert "ade-self-session handoff" not in msg2
    assert "bin/ade-herdr-handoff" in msg2 and "`/new` then `/baton <exact Tier 1 pointer>` (or `/baton`)" in msg2
    assert len(pings) == 2 and "Herdr mode" in pings[1] and "bin/ade-herdr-handoff" in pings[1]


def test_q122_standalone_posttooluse_and_compaction_flow(box, monkeypatch):
    """Carried #122: standalone non-Paseo / non-Herdr mode keeps local-handoff + manual /new + /baton."""
    monkeypatch.delenv("PASEO_AGENT_ID", raising=False)
    monkeypatch.delenv("HERDR_ENV", raising=False)
    monkeypatch.delenv("HERDR_PANE_ID", raising=False)
    pings = []
    monkeypatch.setattr(box.hook, "_send_ping", lambda msg, cwd=None: pings.append(msg))

    out0 = box(220_000, event="PostToolUse", sid="s-standalone")
    msg0 = json.loads(out0)["hookSpecificOutput"]["additionalContext"]
    assert "Context is large:" in msg0 and "At the next task completion" in msg0
    assert "never hand the operator a /new" not in msg0
    assert "ade-self-session handoff" not in msg0
    assert "ade-herdr-handoff" not in msg0
    assert "skip Step 9" in msg0 and "`/new` then `/baton <exact Tier 1 pointer>` (or `/baton`)" in msg0
    assert len(pings) == 1 and "non-Paseo local mode" in pings[0]
    assert "guided to write local /self-handoff (Steps 0-7) for manual /new + /baton" in pings[0]

    box.clock[0] += 65
    assert box(compact=True, event="PostToolUse", sid="s-standalone") == ""
    box.clock[0] += 65
    out2 = box(101_000, event="PostToolUse", sid="s-standalone")
    msg2 = json.loads(out2)["hookSpecificOutput"]["additionalContext"]
    assert "Post-compaction handoff due:" in msg2
    assert "never hand the operator a /new" not in msg2
    assert "ade-herdr-handoff" not in msg2
    assert "skip Step 9" in msg2 and "`/new` then `/baton <exact Tier 1 pointer>` (or `/baton`)" in msg2
    assert len(pings) == 2 and "non-Paseo local mode" in pings[1] and "/new + /baton" in pings[1]


def test_live_auto_window_is_flagged_once_per_session(box):
    # Operator ruling 2026-12-05: 300k for almost all agents; a live per-model "auto" (Claude Code's own 400k
    # prompt writes it back) is flagged, once per session id, naming the model.
    box.hook.SETTINGS_PATH.write_text(json.dumps({
        "autoCompactWindow": 300_000,
        "modelSettings": {"claude-sonnet-5-5": {"autoCompactWindow": "auto"},
                          "claude-opus-5-5": {"autoCompactWindow": 300_000}}}))
    first = box(50_000)
    assert 'autoCompactWindow "auto"' in first and "claude-sonnet-5-5" in first
    assert "claude-opus-5-5" not in first
    assert "ade-settings-apply --apply" in first
    assert "auto_window" in [r["kind"] for r in box.records()]
    assert 'autoCompactWindow "auto"' not in box(52_000)
    assert 'autoCompactWindow "auto"' in box(50_000, sid="session-2")


def test_top_level_auto_window_is_flagged(box):
    box.hook.SETTINGS_PATH.write_text(json.dumps({"autoCompactWindow": "auto"}))
    out = box(50_000)
    assert "top-level" in out and "ade-settings-apply --apply" in out  # R2c rewrites the top-level key too


def test_numeric_windows_are_not_flagged(box):
    assert 'autoCompactWindow "auto"' not in box(50_000)
    hook = box.hook
    assert hook.auto_window_entries({"autoCompactWindow": 300_000, "modelSettings": {"m": {"autoCompactWindow": 1}}}) == []
    assert hook.auto_window_entries(None) == []
