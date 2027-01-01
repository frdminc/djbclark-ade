"""Tests for claude/hooks/quota_nudge.py contracts, safe I/O, JSON bounds, validation, and sanitizer."""
from __future__ import annotations

import ast
import errno
import fcntl
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOK_PATH = ROOT / "claude" / "hooks" / "quota_nudge.py"

_SPEC = importlib.util.spec_from_file_location("quota_nudge_hook", HOOK_PATH)
assert _SPEC is not None and _SPEC.loader is not None
qn = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(qn)

NOW_ISO = "2026-10-27T16:00:00Z"
FRESH_ISO = "2026-10-27T15:50:00Z"
OLD_45M_ISO = "2026-10-27T15:15:00Z"
STALE_3H_ISO = "2026-10-27T12:00:00Z"
FUTURE_ISO = "2026-10-28T18:00:00Z"
PAST_ISO = "2026-10-27T10:00:00Z"


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _DictSub(dict):
    pass


def _env_for(tmp_path: Path, *, now: str = NOW_ISO, state: Path | None = None, nudges: Path | None = None) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)}
    env["CLAUDE_QUOTA_GUARD_NOW"] = now
    env["CLAUDE_QUOTA_GUARD_STATE"] = str(state if state is not None else tmp_path / "guard.json")
    env["CLAUDE_QUOTA_NUDGE_STATE"] = str(nudges if nudges is not None else tmp_path / "nudges.json")
    return env


def _set_hook_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, now: str = NOW_ISO, state: Path | None = None, nudges: Path | None = None) -> tuple[Path, Path]:
    guard_path = state if state is not None else tmp_path / "guard.json"
    nudge_path = nudges if nudges is not None else tmp_path / "nudges.json"
    monkeypatch.setitem(os.environ, "HOME", str(tmp_path))
    monkeypatch.setitem(os.environ, "CLAUDE_QUOTA_GUARD_NOW", now)
    monkeypatch.setitem(os.environ, "CLAUDE_QUOTA_GUARD_STATE", str(guard_path))
    monkeypatch.setitem(os.environ, "CLAUDE_QUOTA_NUDGE_STATE", str(nudge_path))
    return guard_path, nudge_path


def _run_hook(tmp_path: Path, stdin_data: bytes | str = b'{"session_id":"sess-1"}', *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    payload = stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data
    return subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input=payload,
        capture_output=True,
        env=env if env is not None else _env_for(tmp_path),
        timeout=10,
        check=False,
    )


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


# -- Contract preservation tests -------------------------------------------

def test_constants_match_ade_gates() -> None:
    gates_spec = importlib.util.spec_from_file_location("ade_gates_check", ROOT / "bin" / "ade_gates.py")
    assert gates_spec is not None and gates_spec.loader is not None
    gates = importlib.util.module_from_spec(gates_spec)
    gates_spec.loader.exec_module(gates)
    assert qn.GUARD_STATE_MAX_AGE_S == gates.GUARD_STATE_MAX_AGE_S
    assert qn.LEVELS == ("ok", "watch", "tight", "critical")
    assert qn.MAX_AGE_SECONDS == 7200
    assert qn.MAX_SESSIONS == 200


def test_missing_state_and_ok_level_are_silent_exit_0(tmp_path: Path) -> None:
    res = _run_hook(tmp_path)
    assert res.returncode == 0
    assert res.stdout == b""

    _write_json(tmp_path / "guard.json", {"checked_at": FRESH_ISO, "level": "ok", "advice": "ignored"})
    res2 = _run_hook(tmp_path)
    assert res2.returncode == 0
    assert res2.stdout == b""


def test_level_nudge_once_rise_drop_rise(tmp_path: Path) -> None:
    guard = tmp_path / "guard.json"
    _write_json(guard, {"checked_at": FRESH_ISO, "level": "watch", "advice": "1. Line one.\n2. Line two."})
    r1 = _run_hook(tmp_path)
    assert r1.returncode == 0
    assert r1.stdout.decode("utf-8") == "[quota-guard watch] 1. Line one.\n2. Line two.\n"

    # Same level stays silent.
    assert _run_hook(tmp_path).stdout == b""

    # Rising level speaks again.
    _write_json(guard, {"checked_at": FRESH_ISO, "level": "tight", "advice": "Hand off soon."})
    r2 = _run_hook(tmp_path)
    assert r2.stdout.decode("utf-8") == "[quota-guard tight] Hand off soon.\n"

    # Drop records lower level silently, then rise speaks again.
    _write_json(guard, {"checked_at": FRESH_ISO, "level": "ok", "advice": ""})
    assert _run_hook(tmp_path).stdout == b""
    _write_json(guard, {"checked_at": FRESH_ISO, "level": "watch", "advice": "Back to watch."})
    assert _run_hook(tmp_path).stdout.decode("utf-8") == "[quota-guard watch] Back to watch.\n"


def test_empty_stdin_uses_unknown_session_id(tmp_path: Path) -> None:
    _write_json(tmp_path / "guard.json", {"checked_at": FRESH_ISO, "level": "watch", "advice": "Careful."})
    r = _run_hook(tmp_path, b"   \n")
    assert r.returncode == 0
    assert "[quota-guard watch] Careful." in r.stdout.decode("utf-8")
    nudges = json.loads((tmp_path / "nudges.json").read_text(encoding="utf-8"))
    assert nudges.get("unknown") == "watch"


def test_unreadable_episode_requires_pinged_and_fresh_last(tmp_path: Path) -> None:
    guard = tmp_path / "guard.json"
    # Missing last_unreadable_pinged_at -> silent.
    _write_json(guard, {
        "checked_at": STALE_3H_ISO,
        "level": "ok",
        "unreadable_since": "2026-10-27T14:30:00Z",
        "last_unreadable_at": FRESH_ISO,
    })
    assert _run_hook(tmp_path).stdout == b""

    # Stale last_unreadable_at -> silent.
    _write_json(guard, {
        "checked_at": STALE_3H_ISO,
        "level": "ok",
        "unreadable_since": "2026-10-27T10:00:00Z",
        "last_unreadable_at": STALE_3H_ISO,
        "last_unreadable_pinged_at": STALE_3H_ISO,
    })
    assert _run_hook(tmp_path).stdout == b""

    # Valid pinged episode -> speaks once per session regardless of checked_at age.
    _write_json(guard, {
        "checked_at": STALE_3H_ISO,
        "level": "watch",
        "advice": "stale should not print",
        "unreadable_since": "2026-10-27T14:30:00Z",
        "last_unreadable_at": FRESH_ISO,
        "last_unreadable_pinged_at": "2026-10-27T14:35:00Z",
    })
    r1 = _run_hook(tmp_path)
    assert r1.returncode == 0
    assert r1.stdout.decode("utf-8") == (
        "[quota-guard unreadable] aiuse unreadable since 2026-10-27T14:30:00Z: "
        "check `aiuse --available --json`\n"
    )
    assert _run_hook(tmp_path).stdout == b""


def test_profile_and_frontier_lines_and_freshness_gate(tmp_path: Path) -> None:
    guard = tmp_path / "guard.json"
    _write_json(guard, {
        "checked_at": FRESH_ISO,
        "level": "ok",
        "profile": {"name": "away", "until": FUTURE_ISO},
        "frontier_allowance": {"judged": True, "agent_calls_per_day": 4},
    })
    out = _run_hook(tmp_path).stdout.decode("utf-8")
    assert out.startswith("[gates] away profile active until ")
    assert "at most 4 Agent-tool calls today" in out
    assert "gate-profile clear restores normal routing." in out
    assert _run_hook(tmp_path).stdout == b""

    # Unsafe profile name collapses to "gate"; calls == 0 uses ask phrasing.
    _write_json(guard, {
        "checked_at": FRESH_ISO,
        "level": "ok",
        "profile": {"name": "bad name!", "until": FUTURE_ISO},
        "frontier_allowance": {"judged": True, "agent_calls_per_day": 0},
    })
    out2 = _run_hook(tmp_path, b'{"session_id":"sess-2"}').stdout.decode("utf-8")
    assert out2.startswith("[gates] gate profile active until ")
    assert "no Agent-tool call without asking" in out2

    # Expired profile falls back to standing frontier allowance line.
    _write_json(guard, {
        "checked_at": FRESH_ISO,
        "level": "ok",
        "profile": {"name": "away", "until": PAST_ISO},
        "frontier_allowance": {"judged": True, "agent_calls_per_day": 2},
    })
    out3 = _run_hook(tmp_path, b'{"session_id":"sess-3"}').stdout.decode("utf-8")
    assert out3.startswith("[gates] frontier allowance: Fable 5.2 (frontier) is allowed ")

    # Guard state older than GUARD_STATE_MAX_AGE_S suppresses frontier allowance.
    _write_json(guard, {
        "checked_at": OLD_45M_ISO,
        "level": "ok",
        "profile": {"name": "away", "until": FUTURE_ISO},
        "frontier_allowance": {"judged": True, "agent_calls_per_day": 4},
    })
    out4 = _run_hook(tmp_path, b'{"session_id":"sess-4"}').stdout.decode("utf-8")
    assert "; gate-profile clear restores normal routing\n" in out4
    assert "is allowed" not in out4


def test_lock_contention_prints_nothing_and_writes_nothing(tmp_path: Path) -> None:
    guard = tmp_path / "guard.json"
    nudges = tmp_path / "nudges.json"
    _write_json(guard, {"checked_at": FRESH_ISO, "level": "watch", "advice": "Do not print."})
    lock_path = tmp_path / "nudges.json.lock"
    with open(lock_path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = _run_hook(tmp_path, env=_env_for(tmp_path, state=guard, nudges=nudges))
    assert r.returncode == 0
    assert r.stdout == b""
    assert not nudges.exists()


def test_max_sessions_trim(tmp_path: Path) -> None:
    nudges = tmp_path / "nudges.json"
    _write_json(nudges, {f"old-{i}": "watch" for i in range(qn.MAX_SESSIONS + 5)})
    _write_json(tmp_path / "guard.json", {"checked_at": FRESH_ISO, "level": "watch", "advice": "Trim."})
    r = _run_hook(tmp_path, b'{"session_id":"newest"}')
    assert r.returncode == 0
    data = json.loads(nudges.read_text(encoding="utf-8"))
    assert len(data) == qn.MAX_SESSIONS
    assert "newest" in data


# -- Safe I/O and atomic write tests ---------------------------------------

def test_symlink_and_special_targets_rejected(tmp_path: Path) -> None:
    real_guard = tmp_path / "real-guard.json"
    _write_json(real_guard, {"checked_at": FRESH_ISO, "level": "watch", "advice": "leak"})
    sym_guard = tmp_path / "sym-guard.json"
    sym_guard.symlink_to(real_guard)
    assert _run_hook(tmp_path, env=_env_for(tmp_path, state=sym_guard)).stdout == b""

    # Symlink parent directory rejected on read and write.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    _write_json(real_dir / "guard.json", {"checked_at": FRESH_ISO, "level": "watch", "advice": "symdir"})
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    assert _run_hook(tmp_path, env=_env_for(tmp_path, state=sym_dir / "guard.json")).stdout == b""

    # Symlink nudge target is not overwritten.
    victim = tmp_path / "victim.json"
    victim.write_text('{"keep": "me"}', encoding="utf-8")
    sym_nudge = tmp_path / "sym-nudge.json"
    sym_nudge.symlink_to(victim)
    r = _run_hook(tmp_path, env=_env_for(tmp_path, state=real_guard, nudges=sym_nudge))
    assert r.returncode == 0
    assert victim.read_text(encoding="utf-8") == '{"keep": "me"}'

    # Hardlinked guard file rejected (st_nlink > 1).
    hard_guard = tmp_path / "hard-guard.json"
    os.link(real_guard, hard_guard)
    assert _run_hook(tmp_path, env=_env_for(tmp_path, state=hard_guard)).stdout == b""

    # Symlink lock file rejected (silent exit 0, no target mutation).
    lock_victim = tmp_path / "lock-victim"
    lock_victim.write_text("untouched", encoding="utf-8")
    nudge_ok = tmp_path / "nudge-ok.json"
    (tmp_path / "nudge-ok.json.lock").symlink_to(lock_victim)
    r_lock = _run_hook(tmp_path, env=_env_for(tmp_path, state=tmp_path / "g2.json", nudges=nudge_ok))
    assert r_lock.returncode == 0
    assert r_lock.stdout == b""


def test_fifo_target_does_not_block(tmp_path: Path) -> None:
    fifo = tmp_path / "guard.fifo"
    os.mkfifo(fifo)
    start = time.monotonic()
    r = _run_hook(tmp_path, env=_env_for(tmp_path, state=fifo))
    elapsed = time.monotonic() - start
    assert r.returncode == 0
    assert r.stdout == b""
    assert elapsed < 2.0


def test_atomic_write_permissions_and_fsync_errnos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "state" / "nudges.json"
    qn._atomic_write_json(target, {"s1": "watch"}, qn.MAX_NUDGE_BYTES)
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600
    assert json.loads(target.read_text(encoding="utf-8")) == {"s1": "watch"}

    # Ignorable fsync errnos are tolerated.
    for ignorable in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        def _fail_ignorable(_fd: int, _e: int = ignorable) -> None:
            raise OSError(_e, "unsupported")

        monkeypatch.setattr(os, "fsync", _fail_ignorable)
        qn._atomic_write_json(target, {"s1": "tight"}, qn.MAX_NUDGE_BYTES)
        assert json.loads(target.read_text(encoding="utf-8")) == {"s1": "tight"}

    # Critical fsync errnos (EIO, ENOSPC) MUST be re-raised and leave no leftover tmp files.
    for fatal in (errno.EIO, errno.ENOSPC):
        def _fail_fatal(_fd: int, _e: int = fatal) -> None:
            raise OSError(_e, "disk failure")

        monkeypatch.setattr(os, "fsync", _fail_fatal)
        with pytest.raises(OSError) as exc_info:
            qn._atomic_write_json(target, {"s1": "critical"}, qn.MAX_NUDGE_BYTES)
        assert exc_info.value.errno == fatal
    assert list(target.parent.glob("*.tmp")) == []


def test_bounded_stdin_and_file_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    oversized_file = tmp_path / "big.json"
    oversized_file.write_bytes(b"{" + b" " * (qn.MAX_GUARD_BYTES + 10) + b"}")
    with pytest.raises(ValueError, match="byte limit"):
        qn._read_regular_file_bounded(oversized_file, qn.MAX_GUARD_BYTES)

    bad_utf8 = tmp_path / "bad.json"
    bad_utf8.write_bytes(b'{"a":"\xff"}')
    with pytest.raises(UnicodeDecodeError):
        qn._parse_json_strict(bad_utf8.read_bytes(), max_bytes=qn.MAX_GUARD_BYTES)

    oversized_stdin = b'{"session_id":"' + b"a" * (qn.MAX_STDIN_BYTES + 100) + b'"}'
    _write_json(tmp_path / "guard.json", {"checked_at": FRESH_ISO, "level": "watch", "advice": "No."})
    r = _run_hook(tmp_path, oversized_stdin)
    assert r.returncode == 0
    assert r.stdout == b""

    monkeypatch.setattr(sys, "stdin", io.StringIO('{"session_id":"x"}'))
    assert qn._read_stdin_bounded(qn.MAX_STDIN_BYTES) == '{"session_id":"x"}'
    monkeypatch.setattr(sys, "stdin", io.StringIO("a" * (qn.MAX_STDIN_BYTES + 5)))
    assert qn._read_stdin_bounded(qn.MAX_STDIN_BYTES) is None


# -- Strict iterative O(N) JSON pre-parse tests ----------------------------

@pytest.mark.parametrize("bad_json", [
    '{"a": 1, "a": 2}',
    '{"a": 1, "\\u0061": 2}',
    '{"\\ud83d\\ude00": 1, "\\ud83d\\ude00": 2}',
    '{"x": NaN}',
    '{"x": Infinity}',
    '{"x": -Infinity}',
    '{"x": 1e999}',
    '{"x": 1e309}',
    '{"x": -1e309}',
    '{"x": 1e99999999999}',
    '{"x": "' + "\\uD800" + '"}',
    '{"x": "' + "\\uDFFF" + '"}',
    '{"x": "' + "\\uD800\\u0041" + '"}',
    '{"x": ' + "9" * 65 + '}',
    '{"x": "bad\x00ctrl"}',
    '{"x": "bad\nctrl"}',
    '{"x": 01}',
    '{"x": 1,}',
    '{"x": 1} trailing',
    "[" * 40 + "]" * 40,
])
def test_strict_json_rejects_invalid_and_smuggled_inputs(bad_json: str) -> None:
    with pytest.raises(ValueError):
        qn._parse_json_strict(bad_json, max_bytes=qn.MAX_GUARD_BYTES)


def test_strict_json_raw_lone_surrogate_and_valid_escapes() -> None:
    raw_surrogate = '{"x": "' + "\ud800" + '"}'
    with pytest.raises((ValueError, UnicodeEncodeError)):
        qn._parse_json_strict(raw_surrogate, max_bytes=qn.MAX_GUARD_BYTES)

    # Escaped backslash followed by literal uD800 is valid text, not a surrogate escape.
    parsed = qn._parse_json_strict('{"x": "\\\\uD800", "emoji": "\\ud83d\\ude00", "n": ' + "9" * 64 + "}", max_bytes=4096)
    assert parsed["x"] == "\\uD800"
    assert parsed["emoji"] == "\U0001f600"

    # Node limit enforced iteratively.
    many_nodes = "[" + ",".join(["1"] * (qn.MAX_JSON_NODES + 5)) + "]"
    with pytest.raises(ValueError, match="node limit"):
        qn._prescan_json_strict(many_nodes, max_bytes=qn.MAX_GUARD_BYTES * 2)

    # Deep nesting fails with ValueError, never RecursionError.
    with pytest.raises(ValueError, match="depth limit"):
        qn._prescan_json_strict("[" * 5000 + "]" * 5000, max_bytes=qn.MAX_GUARD_BYTES)


# -- Exact-type, control, HOME, and field validation tests -----------------

@pytest.mark.parametrize("bad_home", [
    "",
    "relative/home",
    " /tmp/space",
    "/tmp/space ",
    "/tmp/../etc",
    "/tmp/bad\x00home",
    "/tmp/bad\thome",
    "/tmp/bad\nhome",
    "/tmp/bad\rhome",
    "/tmp/bad\x1b[31mhome",
    "/tmp/bad\x9b31mhome",
    "/tmp/bad\u200bhome",
    "/tmp/bad\u2028home",
    "/tmp/bad\u2029home",
])
def test_validate_home_rejects_bad_values(monkeypatch: pytest.MonkeyPatch, bad_home: str) -> None:
    monkeypatch.setattr(qn.os, "environ", {**os.environ, "HOME": bad_home})
    assert qn._validate_home() is None


def test_validate_home_accepts_double_dots_inside_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(os.environ, "HOME", "/tmp/a..b")
    assert qn._validate_home() == Path("/tmp/a..b")


def test_validate_paths_reject_dotdot_and_controls(monkeypatch: pytest.MonkeyPatch) -> None:
    assert qn._validate_abs_path("/tmp/a..b/guard.json") == Path("/tmp/a..b/guard.json")
    for bad in ("../guard.json", "/tmp/../guard.json", "/tmp/a\t/guard.json", "/tmp/a\n/guard.json", "/tmp/a\r/guard.json", " /tmp/g", "/tmp/g "):
        assert qn._validate_abs_path(bad) is None
    monkeypatch.setitem(os.environ, "CLAUDE_QUOTA_GUARD_STATE", "/tmp/../evil.json")
    assert qn._state_file() is None


def test_exact_type_and_control_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_hook_env(monkeypatch, tmp_path)
    # _parse rejects subclasses, ints, controls, whitespace padding, and overlong strings.
    assert qn._parse(_StrSub(FRESH_ISO)) is None
    assert qn._parse(1234567890) is None
    assert qn._parse(FRESH_ISO + "\t") is None
    assert qn._parse(FRESH_ISO + "\n") is None
    assert qn._parse(FRESH_ISO + "\r") is None
    assert qn._parse(FRESH_ISO + "\x00") is None
    assert qn._parse("2026-10-27T15:50:00" + "0" * 60 + "Z") is None
    assert qn._parse(FRESH_ISO) is not None

    # _frontier_text rejects subclass bool/int, negative calls, and dict subclass.
    base_st = {
        "checked_at": FRESH_ISO,
        "frontier_allowance": {"judged": True, "agent_calls_per_day": _IntSub(3)},
    }
    assert qn._frontier_text(base_st) is None
    assert qn._frontier_text(_DictSub({"checked_at": FRESH_ISO, "frontier_allowance": {"judged": True, "agent_calls_per_day": 3}})) is None
    assert qn._frontier_text({"checked_at": FRESH_ISO, "frontier_allowance": {"judged": True, "agent_calls_per_day": True}}) is None
    assert qn._frontier_text({"checked_at": FRESH_ISO, "frontier_allowance": {"judged": True, "agent_calls_per_day": -1}}) is None
    assert qn._frontier_text({"checked_at": FRESH_ISO, "frontier_allowance": {"judged": 1, "agent_calls_per_day": 2}}) is None

    # _level_nudge rejects str subclass level/advice.
    nudges: dict[str, str] = {}
    assert qn._level_nudge({"level": _StrSub("watch"), "advice": "hi"}, "s", nudges) is False

    # _unreadable_nudge rejects non-ISO pinged flag.
    assert qn._unreadable_nudge({
        "last_unreadable_pinged_at": True,
        "unreadable_since": FRESH_ISO,
        "last_unreadable_at": FRESH_ISO,
    }, "s", nudges) is False

    # session_id rejects controls, #, non-str, and whitespace padding.
    assert qn._validate_session_id(None) == "unknown"
    assert qn._validate_session_id("") == "unknown"
    assert qn._validate_session_id("valid-uuid-123") == "valid-uuid-123"
    for bad_sid in (123, _StrSub("ok"), "a#profile", "a\tb", "a\nb", "a\rb", "a\x00b", " lead", "trail ", "x" * 257):
        assert qn._validate_session_id(bad_sid) is None

    # _load_nudges drops invalid entries carrying control chars.
    nudge_path = tmp_path / "nudges.json"
    _write_json(nudge_path, {"ok-sid": "watch", "bad\nsid": "watch", "ok2": "bad\x1b[31m"})
    loaded = qn._load_nudges()
    assert loaded == {"ok-sid": "watch"}


# -- Diagnostic sanitizer tests --------------------------------------------

def _secret_samples() -> list[tuple[str, str, str]]:
    """Return (label, input_text, forbidden_secret_fragment) using Gitleaks-safe multi-arg joins."""
    pem_hdr = _join("-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----")
    pem_end = _join("-----END ", "RSA ", "PRIVATE ", "KEY-----")
    pem_pkcs8_hdr = _join("-----BEGIN ", "PRIVATE ", "KEY-----")
    pem_pkcs8_end = _join("-----END ", "PRIVATE ", "KEY-----")
    pem_pgp_hdr = _join("-----BEGIN ", "PGP PRIVATE ", "KEY BLOCK-----")
    pem_pgp_end = _join("-----END ", "PGP PRIVATE ", "KEY BLOCK-----")
    pem_body = _join("MIIE", "owIBAAKCAQEA", "0123456789abcdef" * 4)
    der_blob = _join("MIIE", "pAIBAAKCAQEA", "AbCdEf0123456789" * 4)
    tok_gh = _join("gh", "p_", "A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4")
    tok_sk = _join("s", "k-", "proj-", "AbCdEf0123456789", "XyZ987")
    tok_stripe = _join("sk_", "live_", "51H2aBcDeFgHiJkL", "mNoPqR")
    tok_aws = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    tok_gcp = _join("AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
    tok_ya29 = _join("ya", "29.", "a0AfH6SMBxYz1234567890abcdef")
    tok_slack = _join("xo", "xb-", "1234567890-", "abcdefghijkl")
    tok_slack_hook = _join("https://hooks.slack.", "com/services/", "T00000001/B00000002/", "XxYyZz1234567890")
    tok_disc_wh = _join("https://discord.", "com/api/webhooks/", "123456789012345678/", "AbCdEfGhIjKlMnOpQrStUvWx")
    tok_disc_wh_ptb = _join("https://ptb.discord.", "com/api/v10/webhooks/", "123456789012345678/", "ZyXwVuTsRqPoNmLkJiHgFeDc")
    tok_pypi_age = _join("py", "pi-", "AgEIcHlwaS5vcmc", "AbCdEf0123456789XyZ")
    tok_pypi_gen = _join("py", "pi-", "AbCdEf0123456789", "XyZwVu9876")
    tok_gl = _join("gl", "pat-", "AbCdEf012345", "6789XyZ0")
    tok_hf = _join("h", "f_", "AbCd1234EfGh5678IjKl9012")
    tok_npm = _join("np", "m_", "AbCd1234EfGh5678IjKl9012")
    tok_discord_24 = _join("MTA", "1234567890abcdefGHIJ1", ".G1aB2c.", "dEfGhIjKlMnOpQrStUvWxYz0123")
    tok_discord_26_m = _join("MTA", "1234567890abcdefGHIJ123", ".G1aB2c.", "dEfGhIjKlMnOpQrStUvWxYz0123")
    tok_discord_26_o = _join("OTA", "1234567890abcdefGHIJ123", ".G1aB2c.", "dEfGhIjKlMnOpQrStUvWxYz0123")
    tok_discord_19 = _join("MTA", "1234567890abcdef", ".G1aB2c.", "dEfGhIjKlMnOpQrStUvWxYz012345678")
    tok_mfa = _join("mf", "a.", "AbCdEf0123456789", "_-XyZ9876543210")
    tok_jwt = _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y")
    pw = _join("Sup3r", "S3cr3t", "Val!")
    s_tok = _join("s3cr", "3tZ9x", "Q7mK2p")
    user_pass = _join("al", "ice:", "p4ss", "word")
    ppk_hdr2 = _join("PuTTY-User-", "Key-File-2: ", "ssh-rsa")
    ppk_hdr3 = _join("PuTTY-User-", "Key-File-3: ", "ssh-ed25519")
    ppk_mac = _join("Private-", "MAC: ", "0123456789abcdef0123456789abcdef")
    return [
        ("pem_full", f"{pem_hdr}\n{pem_body}\n{pem_end}", pem_body[:16]),
        ("pem_pkcs8", f"{pem_pkcs8_hdr}\n{pem_body}\n{pem_pkcs8_end}", pem_body[:16]),
        ("pem_trunc", f"{pem_pkcs8_hdr}\nshortb64{s_tok}==\n\nafter ok", s_tok),
        ("pem_pgp", f"{pem_pgp_hdr}\nVersion: GnuPG v2\n\nlQOYBF{s_tok}==\n{pem_pgp_end}", s_tok),
        ("pem_pgp_trunc", f"{pem_pgp_hdr}\nVersion: GnuPG v2\n\nlQOYBF{s_tok}==\n\nafter ok", s_tok),
        ("pem_truncated", f"{pem_hdr}\nshortb64keydata==\n\nafter ok", "shortb64keydata"),
        ("putty_ppk_v2", f"{ppk_hdr2}\nEncryption: none\nPublic-Lines: 1\nAAAApub\nPrivate-Lines: 1\nAAAA{s_tok}==\n{ppk_mac}\nafter ok", s_tok),
        ("putty_ppk_v3", f"{ppk_hdr3}\nEncryption: aes256-cbc\nKey-Derivation: Argon2id\nPrivate-Lines: 1\nAAAA{s_tok}==\n{ppk_mac}", s_tok),
        ("putty_ppk_indented", f"  {ppk_hdr2}\n  Encryption: none\n  Private-Lines: 1\n  AAAA{s_tok}==\n  {ppk_mac}", s_tok),
        ("putty_ppk_partial", f"Private-Lines: 1\nAAAA{s_tok}==\n{ppk_mac}", s_tok),
        ("der_blob", f"key={der_blob}", der_blob[:16]),
        ("hdr_bearer_obsfold", f"Authorization:   Bearer   {pw}\n  continued-seg\nX-Safe: ok", "continued-seg"),
        ("hdr_crlf_multiline", f"Authorization:\r\n  Bearer {pw}\r\nX-Safe: ok", pw),
        ("hdr_goog_key", f"x-goog-api-key:   {pw}", pw),
        ("hdr_goog_sig", f"x-goog-signature: {pw}", pw),
        ("hdr_amz_sig", f"x-amz-signature: {pw}", pw),
        ("hdr_priv_tok", f"private-token: {pw}", pw),
        ("hdr_api_key", f"api-key: {pw}", pw),
        ("hdr_api_key_sp", f"API Key: {s_tok}", s_tok),
        ("hdr_cookie", f"Cookie: sid={pw}; other=1", pw),
        ("hdr_json_escaped", _join('{\\"Authorization\\": \\"Bearer ', pw, '\\"}'), pw),
        ("hdr_quoted_line", f'"Authorization: Bearer {pw}"', pw),
        ("scheme_bearer", f"got Bearer {pw}", pw),
        ("scheme_basic", f"Basic {_join('YWx', 'pY2U6', 'cGFzcw==')}", _join("YWx", "pY2U6")),
        ("scheme_digest", f'Digest username="alice", response="{pw}"', pw),
        ("scheme_hawk", f'Hawk id="a", mac="{pw}"', pw),
        ("scheme_aws4", f"AWS4-HMAC-SHA256 Credential=abc/def, Signature={pw}", pw),
        ("yaml_scalar", f"password: {pw}", pw),
        ("yaml_api_token", f"api_token: {s_tok}", s_tok),
        ("yaml_block", f"secret: |-\n  {pw}\n  line2\nnext: ok", pw),
        ("yaml_block_folded", f"  api_key: >\n    {pw}\n  host: ok", pw),
        ("json_secret", json.dumps({"client_secret": pw}), pw),
        ("json_escaped_secret", _join('\\"refresh_token\\": \\"', pw, '\\"'), pw),
        ("q_otp", f"https://example.com/v?otp={pw}&ok=1", pw),
        ("q_totp", f"https://example.com/v?totp={pw}", pw),
        ("q_auth_code", f"https://example.com/v?auth_code={pw}", pw),
        ("q_hmac", f"https://example.com/v?hmac={pw}", pw),
        ("q_x_goog_sig", f"https://example.com/v?x_goog_sig={pw}", pw),
        ("q_next", f"https://example.com/login?next=https://evil.example/?token={pw}&ok=1", pw),
        ("q_encoded_1x", f"https://example.com/?x=1%26token%3D{pw}%26y=2", pw),
        ("q_encoded_2x", f"https://example.com/?x=1%253Fcode%253D{pw}%2526y=2", pw),
        ("matrix_param", f"https://example.com/app;jsessionid={pw}", pw),
        ("fragment_param", f"https://example.com/cb#access_token={pw}", pw),
        ("url_eq_q_otp", _join("url=https://example.com/auth?otp", "=", s_tok), s_tok),
        ("url_eq_q_token", _join("url=https://example.com/auth?token", "=", s_tok), s_tok),
        ("redirect_eq_q_api_key", _join("redirect=https://example.com/cb?api_key", "=", s_tok), s_tok),
        ("href_eq_q_password", _join("href=https://example.com/v1?password", "=", s_tok, "&x=1"), s_tok),
        ("url_eq_q_token_next", _join("url=https://example.com/v1?token", "=", s_tok, "&next=ok"), s_tok),
        ("url_eq_q_key", _join("url=https://example.com/auth?key", "=", s_tok), s_tok),
        ("url_eq_frag_token", _join("url=https://example.com/auth#access_token", "=", s_tok), s_tok),
        ("url_eq_matrix_jsess", _join("url=https://example.com/app;jsessionid", "=", s_tok), s_tok),
        ("secret_val_with_qmark", _join("password", "=", "Sup3r?", s_tok), s_tok),
        ("bare_otp", f"otp={pw} status=ok", pw),
        ("kv_eq_authorization", f"authorization={s_tok}", s_tok),
        ("kv_eq_authorization_q", f'authorization="{s_tok}"', s_tok),
        ("eq_dbl_slash_token", f"token=//{pw}", pw),
        ("eq_dbl_slash_key", f"key=//{pw}", pw),
        ("eq_dbl_slash_next", f"next=//{pw}", pw),
        ("uri_raw", f"https://{user_pass}@example.com/path", _join("p4ss", "word")),
        ("uri_slash_pw", _join("https://", "al", "ice:p4ss/", "word@example.com/path"), _join("p4", "ss")),
        ("uri_enc_1x", _join("https%3A%2F%2F", "alice%3Ap4ss", "word", "%40example.com%2Fpath"), _join("p4ss", "word")),
        ("uri_enc_2x", _join("https%253A%252F%252F", "alice%253Ap4ss", "word", "%2540example.com"), _join("p4ss", "word")),
        ("uri_json_esc", _join("https:\\/\\/", user_pass, "@example.com\\/p"), _join("p4ss", "word")),
        ("uri_proto_rel", f"//{user_pass}@example.com/p", _join("p4ss", "word")),
        ("bare_userinfo", f"db {user_pass}@db.example.com:5432/app", _join("p4ss", "word")),
        ("smuggle_after", f"Authorization: Bearer {pw} // [REDACTED]", pw),
        ("smuggle_prefix", f"token=[REDACTED]{pw}", pw),
        ("smuggle_dbl_slash_redacted", f"token=//{pw}//[REDACTED]", pw),
        ("smuggle_dbl_bracket", "value [[REDACTED]] here", "[[REDACTED]]"),
        ("dbl_bracket_red", f"token=[[REDACTED]]{s_tok}", s_tok),
        ("red_smug_user_pw", f"https://[REDACTED]:{s_tok}@example.com/a", s_tok),
        ("red_smug_at", f"https://[REDACTED]@{s_tok}@example.com/a", s_tok),
        ("red_smug_at_slash", f"https://[REDACTED]@/{s_tok}@example.com/a", s_tok),
        ("red_smug_pct_at", f"https://[REDACTED]%40{s_tok}@example.com/a", s_tok),
        ("red_smug_rev_at", f"https://{s_tok}@[REDACTED]@example.com/a", s_tok),
        ("red_smug_enc_rev_at", f"https%3A%2F%2F{s_tok}%40[REDACTED]%40example.com%2Fa", s_tok),
        ("red_smug_tok_sp", f"token=[REDACTED] {s_tok}", s_tok),
        ("red_smug_tok_sp_yaml", f"token: [REDACTED] {s_tok}", s_tok),
        ("red_smug_tok_sp_eq", f"token= [REDACTED]{s_tok}", s_tok),
        ("red_smug_tok_sp_pct", f"https://example.com/?token=[REDACTED]%20{s_tok}&x=1", s_tok),
        ("dbl_slash_red_sp_slash", f"//[REDACTED]:{s_tok}/pw@example.com/a", s_tok),
        ("dbl_slash_red_sp_space", f"//[REDACTED] {s_tok}@example.com/a", s_tok),
        ("eq_dbl_slash_red_sp_slash", f"url=//[REDACTED]:{s_tok}/pw@example.com/a", s_tok),
        ("eq_dbl_slash_red_sp_tok", f"token=//[REDACTED] {s_tok}", s_tok),
        ("slash_only_pw_path", f"https://user/{s_tok}@example.com/a", s_tok),
        ("slash_only_pw_empty", f"https:///{s_tok}@example.com/a", s_tok),
        ("slash_only_pw_colon", f"https://{s_tok}:/@example.com/a", s_tok),
        ("slash_only_pw_bare", f"alice:/{s_tok}@example.com", s_tok),
        ("at_slash_bare_uri", f"https://alice@/{s_tok}@example.com/a", s_tok),
        ("at_slash_bare_raw", f"alice@/{s_tok}@example.com", s_tok),
        ("cli_token", f"cmd --token {pw} --ok", pw),
        ("cli_api_key", f"cmd --api-key={pw}", pw),
        ("cli_password", f'cmd --password "{pw}"', pw),
        ("cli_bearer_flag", _join("cu", "rl --oauth2-bearer ", s_tok, " https://example.com"), s_tok),
        ("cli_bearer_generic", _join("cu", "rl --bearer ", s_tok, " https://example.com"), s_tok),
        ("cli_hdr_xapikey_sq", _join("cu", "rl -H 'X-API-Key: ", s_tok, "' https://example.com"), s_tok),
        ("cli_hdr_xapikey_unq", _join("cu", "rl -H X-API-Key:", s_tok, " https://example.com"), s_tok),
        ("cli_hdr_xgoog_dq", _join("cu", 'rl --header "X-Goog-Api-Key: ', s_tok, '" https://example.com'), s_tok),
        ("cli_hdr_xgoog_unq", _join("cu", "rl -H X-Goog-Api-Key:", s_tok, " https://example.com"), s_tok),
        ("cli_user", _join("cu", "rl --user ", user_pass, " https://example.com"), _join("p4ss", "word")),
        ("cli_proxy_user", _join("cu", "rl --proxy-user ", user_pass, " https://example.com"), _join("p4ss", "word")),
        ("cli_short_u", _join("cu", "rl -", "u ", user_pass, " https://example.com"), _join("p4ss", "word")),
        ("cli_short_U", _join("cu", "rl -", "U", user_pass, " https://example.com"), _join("p4ss", "word")),
        ("tok_gh", f"err {tok_gh}", tok_gh),
        ("tok_sk", f"err {tok_sk}", tok_sk),
        ("tok_stripe", f"err {tok_stripe}", tok_stripe),
        ("tok_aws", f"err {tok_aws}", tok_aws),
        ("tok_gcp", f"err {tok_gcp}", tok_gcp),
        ("tok_ya29", f"err {tok_ya29}", tok_ya29),
        ("tok_slack", f"err {tok_slack}", tok_slack),
        ("tok_slack_hook", f"err {tok_slack_hook}", _join("XxYyZz", "1234567890")),
        ("tok_disc_wh", f"err {tok_disc_wh}", _join("AbCdEfGh", "IjKlMnOp")),
        ("tok_disc_wh_ptb", f"err {tok_disc_wh_ptb}", _join("ZyXwVuTs", "RqPoNmLk")),
        ("tok_pypi_age", f"err {tok_pypi_age}", tok_pypi_age),
        ("tok_pypi_gen", f"err {tok_pypi_gen}", tok_pypi_gen),
        ("tok_gl", f"err {tok_gl}", tok_gl),
        ("tok_hf", f"err {tok_hf}", tok_hf),
        ("tok_npm", f"err {tok_npm}", tok_npm),
        ("tok_discord_24", f"err {tok_discord_24}", tok_discord_24),
        ("tok_discord_26_m", f"err {tok_discord_26_m}", tok_discord_26_m),
        ("tok_discord_26_o", f"err {tok_discord_26_o}", tok_discord_26_o),
        ("tok_discord_19", f"err {tok_discord_19}", tok_discord_19),
        ("tok_mfa", f"err {tok_mfa}", tok_mfa),
        ("tok_jwt", f"err {tok_jwt}", tok_jwt),
    ]


def test_sanitizer_redacts_all_vectors_and_is_idempotent() -> None:
    for label, text, secret in _secret_samples():
        once = qn._sanitize_diag(text)
        twice = qn._sanitize_diag(once)
        assert secret not in once, f"{label} leaked secret: {once!r}"
        assert "[REDACTED]" in once, f"{label} missing [REDACTED]: {once!r}"
        assert twice == once, f"{label} not idempotent: {once!r} != {twice!r}"


def test_sanitizer_exact_wave2_regressions() -> None:
    s_tok = _join("s3cr", "3tZ9x", "Q7mK2p")
    assert qn._sanitize_diag(f"token=[[REDACTED]]{s_tok}") == "token=[REDACTED]"
    assert qn._sanitize_diag(f"API Key: {s_tok}") == "API Key: [REDACTED]"
    assert qn._sanitize_diag(f"authorization={s_tok}") == "authorization=[REDACTED]"
    assert qn._sanitize_diag(f"https://[REDACTED]@/{s_tok}@example.com/a") == "https://[REDACTED]@example.com/a"
    assert qn._sanitize_diag(f"error using Bearer {s_tok} for call") == "error using Bearer [REDACTED] for call"
    b64 = _join("YWx", "pY2U6", "cGFzcw==")
    assert qn._sanitize_diag(f"got Basic {b64} failure") == "got Basic [REDACTED] failure"


def test_sanitizer_exact_wave3_url_param_regressions() -> None:
    s_tok = _join("s3cr", "3tZ9x", "Q7mK2p")
    cases = [
        (
            _join("url=https://example.com/auth?otp", "=", s_tok),
            "url=https://example.com/auth?otp=[REDACTED]",
        ),
        (
            _join("url=https://example.com/auth?token", "=", s_tok),
            "url=https://example.com/auth?token=[REDACTED]",
        ),
        (
            _join("redirect=https://example.com/cb?api_key", "=", s_tok),
            "redirect=https://example.com/cb?api_key=[REDACTED]",
        ),
        (
            _join("href=https://example.com/v1?password", "=", s_tok, "&x=1"),
            "href=https://example.com/v1?password=[REDACTED]&x=1",
        ),
        (
            _join("url=https://example.com/v1?token", "=", s_tok, "&next=ok"),
            "url=https://example.com/v1?token=[REDACTED]&next=[REDACTED]",
        ),
        (
            _join("url=https://example.com/auth?key", "=", s_tok),
            "url=https://example.com/auth?key=[REDACTED]",
        ),
        (
            _join("url=https://example.com/auth#access_token", "=", s_tok),
            "url=https://example.com/auth#access_token=[REDACTED]",
        ),
        (
            _join("url=https://example.com/app;jsessionid", "=", s_tok),
            "url=https://example.com/app;jsessionid=[REDACTED]",
        ),
        (
            _join("password", "=", "Sup3r?", s_tok),
            "password=[REDACTED]",
        ),
    ]
    for raw, expected in cases:
        once = qn._sanitize_diag(raw)
        assert once == expected, f"{raw!r} -> {once!r} != {expected!r}"
        assert qn._sanitize_diag(once) == once


def test_sanitizer_strips_ansi_c1_and_controls_preserving_nl_tab() -> None:
    pw = _join("Secr3t", "Tok!")
    raw = f"\x1b]0;title\x07\x1b[31mBe\x1b[0marer \u200b{pw}\x9b32m\tline1\r\n\u202e\u2028line2\x00"
    out = qn._sanitize_diag(raw)
    assert pw not in out
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\u200b" not in out
    assert "\u202e" not in out
    assert "\u2028" not in out
    assert "\x00" not in out
    assert "\tline1\nline2" in out
    assert qn._sanitize_diag(out) == out


@pytest.mark.parametrize("benign", [
    "git@github.com:org/repo.git",
    "https://example.com/path?foo=bar&page=2",
    "url=https://example.com/path?foo=bar&page=2",
    "redirect=https://example.com/cb?page=1&sort=asc",
    "href=https://example.com/v1#section",
    "https://example.com/@alice",
    "https://example.com/@alice/post",
    "https://example.com:8443/@alice",
    "mailto:alice@example.com",
    "exit code=0 status=ok",
    "python -u script.py",
    "adb --user 0",
    "adb --user 0 shell id",
    "git push -u origin main",
    "curl -url=https://example.com",
    "status [REDACTED] ok",
    "hf_model_loader_config_name",
    "npm_config_registry_path",
    "pypi-publish-action-workflow",
    "error using Bearer [REDACTED] for call",
    "got Basic [REDACTED] failure",
    "token=[REDACTED] status=ok",
    "token = status=ok [ok]",
    "https://[REDACTED]@example.com/@alice",
    "1. Claude quota watch: no Fable or Opus Agent-tool sub-agents.\n2. Run `aiuse --available --json`.",
])
def test_sanitizer_preserves_benign_strings(benign: str) -> None:
    assert qn._sanitize_diag(benign) == benign


def test_advice_stdout_is_sanitized_and_bounded(tmp_path: Path) -> None:
    pw = _join("Adv", "Secr3t", "99!")
    guard = tmp_path / "guard.json"
    _write_json(guard, {
        "checked_at": FRESH_ISO,
        "level": "watch",
        "advice": f"\x1b[31mCheck\x1b[0m Authorization: Bearer {pw}\n" + "x" * 5000,
    })
    r = _run_hook(tmp_path)
    out = r.stdout.decode("utf-8")
    assert r.returncode == 0
    assert pw not in out
    assert "\x1b" not in out
    assert "[REDACTED]" in out
    assert len(out) <= len("[quota-guard watch] \n") + qn.MAX_ADVICE_LEN


def test_sanitizer_linear_time_probes() -> None:
    probes = {
        "50k_query": "https://example.com/?" + "a=1&" * 12500,
        "100k_query": "https://example.com/?" + "a=1&" * 25000,
        "https_bare_at_50k": "https://@" * 5555,
        "https_ats_up_4k": "https://" + _join("u:", "p@") * 2000 + "host/path",
        "https_ats_up_8k": "https://" + _join("u:", "p@") * 4000 + "host/path",
        "http_ats_up_4k": "http://" + _join("u:", "p@") * 2000 + "host/path",
        "http_ats_up_8k": "http://" + _join("u:", "p@") * 4000 + "host/path",
        "https_ats_sp_4k": "https://a@b " * 4000,
        "nested_uri_bomb": "https://a:b/" * 4000,
        "nested_uri_bomb_pct": "https://a:b%20/" * 4000,
        "enc_https_bare_at_50k": "https%3A%2F%2F%40" * 2941,
        "enc_https_bare_at_red_50k": "https%3A%2F%2F[REDACTED]%40" * 1851,
        "eq_dbl_open_50k": "a=[[" * 12500,
        "colon_dbl_open_50k": "a:[[" * 12500,
        "50k_cli_u": "-u " * 16666,
        "50k_json_esc": '\\"a\\":\\"b\\",' * 5000,
        "https_repeat_50k": "https://" * 6250,
        "bare_at_50k": "a:" + "@" * 50000,
        "pem_trunc_50k": (_join("-----BEGIN ", "PRIVATE ", "KEY-----") + "\n") * 1500,
        "ansi_50k": "\x1b[0;" * 12500,
        "param_50k": "https://example.com/?" + "token=abc&" * 5000,
        "param_100k": "https://example.com/?" + "token=abc&" * 10000,
        "bearer_50k": "Bearer " + "x" * 50000,
        "redacted_100k": "[[REDACTED]] " * 7500,
        "open_brackets_50k": "[" * 50000 + "[[REDACTED]]",
    }
    for name, payload in probes.items():
        t0 = time.perf_counter()
        res = qn._sanitize_diag(payload)
        elapsed = time.perf_counter() - t0
        limit = 0.08 if "100k" in name or "8k" in name else 0.06
        assert elapsed < limit, f"{name} too slow: {elapsed:.4f}s (limit {limit:.2f}s)"
        assert res == qn._sanitize_diag(res), f"{name} not idempotent"


def test_python310_ast_parse() -> None:
    for path in (HOOK_PATH, Path(__file__)):
        source = path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(path), feature_version=(3, 10))
