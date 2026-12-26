"""Offline unit & shim end-to-end tests for the reversible provider-gated temporary steer workaround."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
SHIM = REPO / "libexec" / "agent-bin" / "paseo"
CLI = BIN / "ade-temp-steer"

if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))
if str(REPO / "claude" / "hooks") not in sys.path:
    sys.path.insert(0, str(REPO / "claude" / "hooks"))

import ade_temp_steer as ts  # noqa: E402

TARGET_CODEX = "11111111-1111-4111-8111-111111111111"
TARGET_AGY = "22222222-2222-4222-8222-222222222222"
TARGET_HERMES = "33333333-3333-4333-8333-333333333333"
TARGET_CLAUDE = "44444444-4444-4444-8444-444444444444"
TARGET_PI = "55555555-5555-4555-8555-555555555555"
SENDER_LEAD = "66666666-6666-4666-8666-666666666666"
SENDER_EXT_REV = "77777777-7777-4777-8777-777777777777"


def test_state_file_lifecycle_hardening_and_allowlist_cap(tmp_path: Path) -> None:
    sf = tmp_path / "state" / "temp-steer.json"
    env = {ts.ENV_STATE_FILE: str(sf)}

    assert ts.is_enabled(env=env)[0] is False
    # NUL byte in state path fails closed (L1).
    assert ts.is_enabled(env={ts.ENV_STATE_FILE: "/tmp/bad\x00path.json"})[0] is False

    ts.write_state(True, reason="test", providers=["claude", "antigravity", "hermes"], env=env)
    assert stat.S_IMODE(sf.stat().st_mode) == 0o600
    enabled, provs, _ = ts.is_enabled(env=env)
    assert enabled is True
    # Antigravity & hermes are NEVER admitted even if requested.
    assert provs == frozenset({"claude"})

    # Escape hatch disables per-call.
    assert ts.is_enabled(env={**env, ts.ENV_DISABLE: "1"})[0] is False

    # Group/world-writable state file fails closed.
    sf.chmod(0o666)
    assert ts.is_enabled(env=env)[0] is False
    sf.chmod(0o600)
    assert ts.is_enabled(env=env)[0] is True

    # Symlink state file fails closed in both reader and CLI writer (L2).
    link = tmp_path / "link.json"
    link.symlink_to(sf)
    assert ts.is_enabled(env={ts.ENV_STATE_FILE: str(link)})[0] is False
    r_bad = subprocess.run([str(CLI), "on"], env={ts.ENV_STATE_FILE: str(link)}, capture_output=True, text=True, check=False)
    assert r_bad.returncode == 1 and "FAIL" in r_bad.stderr

    ts.write_state(False, env=env)
    assert not sf.exists()
    assert ts.is_enabled(env=env)[0] is False


def test_should_promote_to_steer_provider_and_safety_gates(tmp_path: Path) -> None:
    sf = tmp_path / "temp-steer.json"
    env = {ts.ENV_STATE_FILE: str(sf)}
    ts.write_state(True, env=env)

    def mk_rec(provider: str, status: str = "running", pending=None, archived: bool = False, labels=None, tid: str = TARGET_CODEX):
        rec: dict = {
            "Id": tid,
            "Provider": provider,
            "Status": status,
            "Archived": archived,
            "PendingPermissions": [] if pending is None else pending,
        }
        if labels is not None:
            rec["Labels"] = labels
        return rec

    # Eligible providers: claude, codex, pi (bare or provider/model) when running + no pending cards + authenticated sender
    for prov in ("claude", "claude/claude-sonnet-5-5", "codex", "codex/gpt-6-sol", "pi", "pi/opencode-go/model"):
        ok, reason = ts.should_promote_to_steer(
            TARGET_CODEX,
            inspect_fn=lambda _t, p=prov: mk_rec(p),
            labels_fn=lambda _t: {},
            sender_id=SENDER_LEAD,
            env=env,
            now=1700000000.0,
        )
        assert ok is True, (prov, reason)

    # Codex P2 Security: sourceless / unauthenticated wake (no PASEO_AGENT_ID) MUST fail closed to queue.
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: mk_rec("codex"), labels_fn=lambda _t: {}, sender_id="", env=env, now=1700000000.0
    )
    assert ok is False and reason == "unauthenticated_sender"

    # H1: Missing Labels AND labels_fn=None MUST fail closed!
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: mk_rec("codex"), labels_fn=None, sender_id=SENDER_LEAD, env=env, now=1700000000.0
    )
    assert ok is False and reason == "labels_unavailable"

    # H2: Sender with ade.kind=external-review MUST be refused; ordinary lead sender allowed.
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: mk_rec("codex"),
        labels_fn=lambda aid: {"ade.kind": "external-review"} if aid == SENDER_EXT_REV else {},
        sender_id=SENDER_EXT_REV,
        env=env,
        now=1700000000.0,
    )
    assert ok is False and reason == "sender_external_review"

    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: mk_rec("codex"),
        labels_fn=lambda aid: {} if aid in (TARGET_CODEX, SENDER_LEAD) else None,
        sender_id=SENDER_LEAD,
        env=env,
        now=1700000000.0,
    )
    assert ok is True, reason

    # H3: Leading-dash target and missing rec Id fail closed.
    ok, reason = ts.should_promote_to_steer(
        "--help", inspect_fn=lambda _t: mk_rec("codex"), labels_fn=lambda _t: {}, env=env
    )
    assert ok is False and reason == "invalid_target"

    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: mk_rec("codex", tid=""), labels_fn=lambda _t: {}, env=env
    )
    assert ok is False and reason == "missing_target_id"

    # Blocked providers: antigravity, hermes, unknown
    for prov in ("antigravity", "antigravity/gemini-4-neon", "hermes", "unknown", ""):
        ok, _ = ts.should_promote_to_steer(
            TARGET_AGY, inspect_fn=lambda _t, p=prov: mk_rec(p, tid=TARGET_AGY), labels_fn=lambda _t: {}, env=env, now=1700000000.0
        )
        assert ok is False, prov

    # Blocked statuses: idle, closed, error
    for st in ("idle", "closed", "error", "initializing"):
        ok, _ = ts.should_promote_to_steer(
            TARGET_CODEX, inspect_fn=lambda _t, s=st: mk_rec("codex", status=s), labels_fn=lambda _t: {}, env=env
        )
        assert ok is False, st

    # Pending permission / ask_question card blocks
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: mk_rec("codex", pending=[{"id": "req-1"}]),
        labels_fn=lambda _t: {},
        env=env,
    )
    assert ok is False and reason == "pending_permissions"

    # Missing PendingPermissions fails closed
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: {"Id": TARGET_CODEX, "Provider": "codex", "Status": "running", "Archived": False},
        labels_fn=lambda _t: {},
        env=env,
    )
    assert ok is False and reason == "pending_permissions"

    # External reviewer recipient blocks
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: mk_rec("codex"),
        labels_fn=lambda _t: {"ade.kind": "external-review"},
        env=env,
    )
    assert ok is False and reason == "external_review"

    # M1: NaN clock, active, malformed, and empty/whitespace ade.nosteer_until all fail closed; expired allows.
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: mk_rec("codex"),
        labels_fn=lambda _t: {"ade.nosteer_until": "2099-01-01T00:00:00Z"},
        env=env,
        now=float("nan"),
    )
    assert ok is False and reason == "invalid_clock"

    for bad_val in ("2099-01-01T00:00:00Z", "not-a-timestamp", "", "   "):
        ok, reason = ts.should_promote_to_steer(
            TARGET_CODEX,
            inspect_fn=lambda _t: mk_rec("codex"),
            labels_fn=lambda _t, v=bad_val: {"ade.nosteer_until": v},
            env=env,
            now=1700000000.0,
        )
        assert ok is False and reason == "nosteer_until", bad_val

    ok, _ = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: mk_rec("codex"),
        labels_fn=lambda _t: {"ade.nosteer_until": "2020-01-01T00:00:00Z"},
        sender_id=SENDER_LEAD,
        env=env,
        now=1700000000.0,
    )
    assert ok is True


def test_rewrite_send_behavior_to_steer_preserves_operands_last_wins_and_non_send() -> None:
    out, changed = ts.rewrite_send_behavior_to_steer(
        ["send", "--json", "--no-wait", "--behavior", "queue", TARGET_CODEX, "--prompt", "say --behavior queue"]
    )
    assert changed is True
    assert out == ["send", "--json", "--no-wait", "--behavior", "steer", TARGET_CODEX, "--prompt", "say --behavior queue"]

    out2, changed2 = ts.rewrite_send_behavior_to_steer(["agent", "send", "--behavior=queue", TARGET_CODEX, "hi"])
    assert changed2 is True
    assert out2 == ["agent", "send", "--behavior=steer", TARGET_CODEX, "hi"]

    out3, changed3 = ts.rewrite_send_behavior_to_steer(["send", TARGET_CODEX, "hi"])
    assert changed3 is True
    assert out3 == ["send", "--behavior", "steer", TARGET_CODEX, "hi"]

    out4, changed4 = ts.rewrite_send_behavior_to_steer(["send", "--behavior", "interrupt", TARGET_CODEX, "stop"])
    assert changed4 is False
    assert out4 == ["send", "--behavior", "interrupt", TARGET_CODEX, "stop"]

    # M2: Last-flag-wins (`--behavior queue --behavior interrupt` -> effective interrupt, must NOT rewrite).
    out5, changed5 = ts.rewrite_send_behavior_to_steer(
        ["send", "--behavior", "queue", "--behavior", "interrupt", TARGET_CODEX, "stop"]
    )
    assert changed5 is False
    assert out5 == ["send", "--behavior", "queue", "--behavior", "interrupt", TARGET_CODEX, "stop"]

    # M2: Non-`send` commands must NEVER be rewritten.
    for non_send in (["run", "--behavior", "queue", "hi"], ["logs", "send", TARGET_CODEX]):
        out_ns, ch_ns = ts.rewrite_send_behavior_to_steer(non_send)
        assert ch_ns is False and out_ns == non_send

    # M2: `--host send` before actual `send` verb must not insert after host operand.
    out6, changed6 = ts.rewrite_send_behavior_to_steer(["--host", "send", "send", TARGET_CODEX, "hi"])
    assert changed6 is True
    assert out6 == ["--host", "send", "send", "--behavior", "steer", TARGET_CODEX, "hi"]

    out7, changed7 = ts.rewrite_send_behavior_to_steer(["send", TARGET_CODEX, "--", "--behavior", "queue"])
    assert changed7 is True
    assert out7 == ["send", "--behavior", "steer", TARGET_CODEX, "--", "--behavior", "queue"]


def test_cli_and_shim_end_to_end_promotion_ls_labels_and_guardrails(tmp_path: Path) -> None:
    sf = tmp_path / "temp-steer.json"
    log_path = tmp_path / "calls.jsonl"
    agents_path = tmp_path / "agents.json"
    # Note: fake `agent inspect` intentionally OMITS `Labels` (matching real Paseo CLI) so
    # `_labels()` (`paseo ls -g --background --json`) is genuinely exercised end-to-end!
    agents_path.write_text(
        json.dumps(
            {
                TARGET_CODEX: {"Provider": "codex", "Status": "running", "Archived": False, "PendingPermissions": [], "Labels": {}},
                TARGET_AGY: {"Provider": "antigravity", "Status": "running", "Archived": False, "PendingPermissions": [], "Labels": {}},
                TARGET_HERMES: {"Provider": "hermes", "Status": "running", "Archived": False, "PendingPermissions": [], "Labels": {}},
                TARGET_CLAUDE: {
                    "Provider": "claude",
                    "Status": "running",
                    "Archived": False,
                    "PendingPermissions": [{"id": "q1"}],
                    "Labels": {},
                },
                TARGET_PI: {"Provider": "pi", "Status": "running", "Archived": False, "PendingPermissions": [], "Labels": {}},
                SENDER_LEAD: {"Provider": "antigravity", "Status": "running", "Archived": False, "PendingPermissions": [], "Labels": {}},
                SENDER_EXT_REV: {
                    "Provider": "claude",
                    "Status": "running",
                    "Archived": False,
                    "PendingPermissions": [],
                    "Labels": {"ade.kind": "external-review"},
                },
            }
        ),
        encoding="utf-8",
    )
    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys
a = sys.argv[1:]
with pathlib.Path({str(log_path)!r}).open("a", encoding="utf-8") as f:
    f.write(json.dumps(a) + "\\n")
agents = json.loads(pathlib.Path({str(agents_path)!r}).read_text("utf-8"))
if a[:2] == ["agent", "inspect"]:
    # Support both `agent inspect <id> --json` and `agent inspect --json -- <id>`
    tid = a[-1] if "--" in a else a[2]
    rec = agents.get(tid)
    if rec is None:
        sys.exit(1)
    # Deliberately omit Labels to mirror real `paseo agent inspect --json`
    inspect_out = {{k: v for k, v in rec.items() if k != "Labels"}}
    print(json.dumps({{"Id": tid, **inspect_out}}))
    sys.exit(0)
if a[:1] == ["ls"]:
    print(json.dumps([{{"id": k, "labels": v.get("Labels", {{}})}} for k, v in agents.items()]))
    sys.exit(0)
print(json.dumps({{"ok": True}}))
sys.exit(0)
""",
        encoding="utf-8",
    )
    fake_paseo.chmod(0o755)
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "ADE_REAL_PASEO": str(fake_paseo),
        "ADE_PYTHON": sys.executable,
        "PASEO_AGENT_ID": SENDER_LEAD,
        ts.ENV_STATE_FILE: str(sf),
    }

    r_on = subprocess.run([str(CLI), "on"], env=base_env, capture_output=True, text=True, check=False)
    assert r_on.returncode == 0, r_on.stderr
    r_st = subprocess.run([str(CLI), "status", "--json"], env=base_env, capture_output=True, text=True, check=False)
    assert r_st.returncode == 0 and json.loads(r_st.stdout)["enabled"] is True

    # Running Codex & Pi -> promoted queue->steer; verify `ls -g --background --json` and `--` in inspect!
    for tid in (TARGET_CODEX, TARGET_PI):
        log_path.unlink(missing_ok=True)
        p = subprocess.run(
            [str(SHIM), "send", tid, "hello", "--json", "--no-wait", "--behavior", "queue"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p.returncode == 0, p.stderr
        calls = [json.loads(line) for line in log_path.read_text("utf-8").splitlines()]
        send_call = [c for c in calls if c[:1] == ["send"]][-1]
        assert send_call[send_call.index("--behavior") + 1] == "steer"
        assert any(c == ["ls", "-g", "--background", "--json"] for c in calls)
        assert any(c == ["agent", "inspect", "--json", "--", tid] for c in calls)

    # Sourceless wake (missing PASEO_AGENT_ID, e.g. ade-coord NATS/cloud wake) -> stays on queue!
    log_path.unlink(missing_ok=True)
    env_no_sender = {k: v for k, v in base_env.items() if k != "PASEO_AGENT_ID"}
    p_nosend = subprocess.run(
        [str(SHIM), "send", TARGET_CODEX, "wake", "--json", "--no-wait", "--behavior", "queue"],
        env=env_no_sender,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_nosend.returncode == 0, p_nosend.stderr
    calls_ns = [json.loads(line) for line in log_path.read_text("utf-8").splitlines()]
    send_ns = [c for c in calls_ns if c[:1] == ["send"]][-1]
    assert send_ns[send_ns.index("--behavior") + 1] == "queue"

    # External-review sender -> stays on queue even when targeting running Codex (H2)!
    log_path.unlink(missing_ok=True)
    p_ext = subprocess.run(
        [str(SHIM), "send", TARGET_CODEX, "review", "--json", "--no-wait", "--behavior", "queue"],
        env={**base_env, "PASEO_AGENT_ID": SENDER_EXT_REV},
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_ext.returncode == 0, p_ext.stderr
    calls_ext = [json.loads(line) for line in log_path.read_text("utf-8").splitlines()]
    send_ext = [c for c in calls_ext if c[:1] == ["send"]][-1]
    assert send_ext[send_ext.index("--behavior") + 1] == "queue"

    # Antigravity, Hermes, and Claude with pending permission card -> STAY on queue
    for tid in (TARGET_AGY, TARGET_HERMES, TARGET_CLAUDE):
        log_path.unlink(missing_ok=True)
        p = subprocess.run(
            [str(SHIM), "send", tid, "hello", "--json", "--no-wait", "--behavior", "queue"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p.returncode == 0, p.stderr
        calls = [json.loads(line) for line in log_path.read_text("utf-8").splitlines()]
        send_call = [c for c in calls if c[:1] == ["send"]][-1]
        assert send_call[send_call.index("--behavior") + 1] == "queue"

    # Turn off -> Codex stays on queue again
    r_off = subprocess.run([str(CLI), "off"], env=base_env, capture_output=True, text=True, check=False)
    assert r_off.returncode == 0
    log_path.unlink(missing_ok=True)
    p_off = subprocess.run(
        [str(SHIM), "send", TARGET_CODEX, "hello", "--json", "--no-wait", "--behavior", "queue"],
        env=base_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_off.returncode == 0, p_off.stderr
    calls = [json.loads(line) for line in log_path.read_text("utf-8").splitlines()]
    send_call = [c for c in calls if c[:1] == ["send"]][-1]
    assert send_call[send_call.index("--behavior") + 1] == "queue"


def _join(*parts: str) -> str:
    return "".join(parts)


def test_state_file_path_and_env_validation(tmp_path: Path, monkeypatch) -> None:
    from typing import Any
    import pytest

    monkeypatch.setenv("HOME", str(tmp_path / "poison\u2028home"))
    valid_home = tmp_path / "realhome"
    p_exp = ts.state_file_path(env={"HOME": str(valid_home), ts.ENV_STATE_FILE: "~/sub/steer.json"})
    assert p_exp == valid_home / "sub" / "steer.json"

    bad_states: tuple[Any, ...] = (
        "/tmp/bad\x00path.json",
        "/tmp/bad\npath.json",
        "/tmp/bad\x85path.json",
        "/tmp/bad\u2028path.json",
        "/tmp/bad\u2029path.json",
        "/tmp/bad\u202epath.json",
        "/tmp/bad\u200bpath.json",
        "/tmp/bad\ud800path.json",
        "   ",
        "relative/state.json",
        "/tmp/../etc/state.json",
        "~",
        "~otheruser/state.json",
        "/",
        123,
        True,
    )
    for bad_state in bad_states:
        env_bad: Any = {ts.ENV_STATE_FILE: bad_state}
        with pytest.raises(ValueError):
            ts.state_file_path(env=env_bad)
        enabled, provs, path = ts.is_enabled(env=env_bad)
        assert enabled is False and provs == frozenset() and path == ts._INVALID_PATH_SENTINEL

    bad_homes: tuple[Any, ...] = (
        "/tmp/h\x00",
        "/tmp/h\x85",
        "/tmp/h\u2028",
        "/tmp/h\u2029",
        "/tmp/h\u202e",
        "relative-home",
        "/tmp/../other",
        42,
    )
    for bad_home in bad_homes:
        env_bad_h: Any = {"HOME": bad_home}
        with pytest.raises(ValueError):
            ts.state_file_path(env=env_bad_h)
        assert ts.is_enabled(env=env_bad_h)[0] is False

    # Sanitized error message on invalid state path containing ANSI + URI creds.
    secret_tok = _join("Top", "Sec", "ret", "Val", "99")
    bad_uri_path = _join("bad\x1b[31mhttps://op:", secret_tok, "@example.invalid/s.json")
    with pytest.raises(ValueError) as exc_info:
        ts.state_file_path(env={ts.ENV_STATE_FILE: bad_uri_path})
    assert secret_tok not in str(exc_info.value) and "\x1b" not in str(exc_info.value)

    # Non-mapping env and poisoned ENV_DISABLE fail closed.
    bad_env: Any = "not-a-mapping"
    assert ts.is_enabled(env=bad_env)[0] is False
    with pytest.raises(ValueError):
        ts.state_file_path(env=bad_env)
    sf = tmp_path / "ok.json"
    env_ok = {ts.ENV_STATE_FILE: str(sf)}
    ts.write_state(True, env=env_ok)
    assert ts.is_enabled(env={**env_ok, ts.ENV_DISABLE: "0\u2028"})[0] is False
    bad_dis: Any = {**env_ok, ts.ENV_DISABLE: 0}
    assert ts.is_enabled(env=bad_dis)[0] is False


def test_io_hardening_symlinks_fifo_json_and_atomic_write(tmp_path: Path) -> None:
    import pytest

    real_dir = tmp_path / "realdir"
    real_dir.mkdir(mode=0o700)
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(real_dir)
    sf_via_link_dir = link_dir / "state.json"
    assert ts.is_enabled(env={ts.ENV_STATE_FILE: str(sf_via_link_dir)})[0] is False
    with pytest.raises(ValueError):
        ts.write_state(True, env={ts.ENV_STATE_FILE: str(sf_via_link_dir)})
    with pytest.raises(ValueError):
        ts.write_state(False, env={ts.ENV_STATE_FILE: str(sf_via_link_dir)})

    # FIFO (named pipe) never blocks and fails closed in reader/writer.
    fifo = real_dir / "state.fifo"
    os.mkfifo(fifo, 0o600)
    assert ts.is_enabled(env={ts.ENV_STATE_FILE: str(fifo)})[0] is False
    with pytest.raises(ValueError):
        ts.write_state(True, env={ts.ENV_STATE_FILE: str(fifo)})
    with pytest.raises(ValueError):
        ts.write_state(False, env={ts.ENV_STATE_FILE: str(fifo)})

    # Malformed / hostile JSON payloads all fail closed.
    sf = real_dir / "state.json"
    env = {ts.ENV_STATE_FILE: str(sf)}
    bad_payloads = [
        b"",
        b"\xff\xfe\x00",
        b'\xef\xbb\xbf{"enabled": true}',
        b'{"enabled": false, "enabled": true}',
        b'{"enabled": true, "extra": NaN}',
        b'{"enabled": true, "extra": Infinity}',
        b'{"enabled": true, "extra": 1e400}',
        b"[" * 2000 + b"]" * 2000,
        b'{"enabled": true, "providers": "claude"}',
        b'{"enabled": true, "providers": ["claude", 1]}',
        b'{"enabled": true, "providers": ["claude\\u2028"]}',
        b'{"enabled": true, "providers": []}',
        b'{"enabled": 1, "providers": ["claude"]}',
        b" " * (ts.MAX_STATE_BYTES + 1),
    ]
    for payload in bad_payloads:
        sf.write_bytes(payload)
        sf.chmod(0o600)
        assert ts.is_enabled(env=env)[0] is False, payload[:40]

    # Strict write_state type checks and reason sanitization.
    from typing import Any

    bad_enabled: Any = 1
    bad_reason: Any = 123
    bad_provs: Any = ["claude", 7]
    with pytest.raises(ValueError):
        ts.write_state(bad_enabled, env=env)
    with pytest.raises(ValueError):
        ts.write_state(True, reason=bad_reason, env=env)
    with pytest.raises(ValueError):
        ts.write_state(True, providers="claude", env=env)
    with pytest.raises(ValueError):
        ts.write_state(True, providers=bad_provs, env=env)
    with pytest.raises(ValueError):
        ts.write_state(True, providers=["claude\u2028"], env=env)

    secret_val = "SecretInReason77"
    nested = tmp_path / "newparent" / "sub" / "state.json"
    env_nested = {ts.ENV_STATE_FILE: str(nested)}
    ts.write_state(
        True,
        reason=_join("note \x1b[31mhttps://u:", secret_val, "@host/p"),
        providers=iter(["codex"]),
        env=env_nested,
    )
    assert stat.S_IMODE(nested.stat().st_mode) == 0o600
    assert stat.S_IMODE(nested.parent.stat().st_mode) == 0o700
    assert list(nested.parent.glob(".tmp-steer-*")) == []
    saved = json.loads(nested.read_text("utf-8"))
    assert secret_val not in saved["reason"] and "\x1b" not in saved["reason"]
    assert saved["providers"] == ["codex"]

    # Disabling a missing file or missing parent succeeds cleanly.
    ts.write_state(False, env={ts.ENV_STATE_FILE: str(tmp_path / "missing" / "s.json")})
    ts.write_state(False, env=env_nested)
    assert not nested.exists()


def test_should_promote_strict_types_aliases_and_unicode(tmp_path: Path) -> None:
    sf = tmp_path / "s.json"
    env = {ts.ENV_STATE_FILE: str(sf)}
    ts.write_state(True, env=env)

    class DictSub(dict):
        pass

    base = {
        "Id": TARGET_CODEX,
        "Provider": "codex",
        "Status": "running",
        "Archived": False,
        "PendingPermissions": [],
    }

    from typing import Any

    bad_env: Any = "bad"
    assert ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: base, labels_fn=lambda _t: {}, sender_id=SENDER_LEAD, env=bad_env
    ) == (False, "invalid_env")

    bad_nows: tuple[Any, ...] = (True, False, "1700000000", float("nan"), float("inf"), float("-inf"))
    for bad_now in bad_nows:
        ok, reason = ts.should_promote_to_steer(
            TARGET_CODEX,
            inspect_fn=lambda _t: base,
            labels_fn=lambda _t: {},
            sender_id=SENDER_LEAD,
            env=env,
            now=bad_now,
        )
        assert ok is False and reason == "invalid_clock", bad_now

    bad_targets: tuple[Any, ...] = ("", "   ", "-x", "a b", f"{TARGET_CODEX}\x85", f"{TARGET_CODEX}\u2028", 123)
    for bad_target in bad_targets:
        ok, reason = ts.should_promote_to_steer(
            bad_target,
            inspect_fn=lambda _t: base,
            labels_fn=lambda _t: {},
            sender_id=SENDER_LEAD,
            env=env,
            now=1700000000.0,
        )
        assert ok is False and reason == "invalid_target", bad_target

    # Exact dict check rejects dict subclasses.
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: DictSub(base),
        labels_fn=lambda _t: {},
        sender_id=SENDER_LEAD,
        env=env,
        now=1700000000.0,
    )
    assert ok is False and reason == "inspect_missing"

    # Conflicting alias fields fail closed.
    conflicts = [
        ({**base, "id": TARGET_PI}, "missing_target_id"),
        ({**base, "archived": True}, "archived_or_unknown"),
        ({**base, "status": "idle"}, "status:unknown"),
        ({**base, "provider": "hermes"}, "provider_not_steerable:unknown"),
        ({**base, "pendingPermissions": [{"id": "x"}]}, "pending_permissions"),
        ({**base, "Labels": {}, "labels": {"ade.kind": "external-review"}}, "labels_invalid"),
    ]
    for rec, expected_reason in conflicts:
        ok, reason = ts.should_promote_to_steer(
            TARGET_CODEX,
            inspect_fn=lambda _t, r=rec: r,
            labels_fn=lambda _t: {},
            sender_id=SENDER_LEAD,
            env=env,
            now=1700000000.0,
        )
        assert ok is False and reason == expected_reason, (expected_reason, reason)

    # Explicitly malformed Labels fails closed without falling back to labels_fn.
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: {**base, "Labels": {"bad": 123}},
        labels_fn=lambda _t: {},
        sender_id=SENDER_LEAD,
        env=env,
        now=1700000000.0,
    )
    assert ok is False and reason == "labels_invalid"

    # Non-bool Archived and non-str/bad-unicode Status/Provider/sender fail closed.
    assert ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: {**base, "Archived": 0}, labels_fn=lambda _t: {}, sender_id=SENDER_LEAD, env=env
    )[0] is False
    bad_status_rec = {**base, "Status": _join("stopped\x1b[31mhttps://u:SecTok99@h/p")}
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: bad_status_rec, labels_fn=lambda _t: {}, sender_id=SENDER_LEAD, env=env
    )
    assert ok is False and "SecTok99" not in reason and "\x1b" not in reason

    # Case/whitespace variants on ade.kind and ade.nosteer_until + bad timestamps.
    ok, reason = ts.should_promote_to_steer(
        TARGET_CODEX,
        inspect_fn=lambda _t: base,
        labels_fn=lambda _t: {" ADE.KIND ": " External-Review "},
        sender_id=SENDER_LEAD,
        env=env,
        now=1700000000.0,
    )
    assert ok is False and reason == "external_review"
    for bad_ts in ("2020-01-01T00:00:00", "2020-01-01T00:00:00Z\u2028", "0001-01-01T00:00:00Z\x85", "2020-01-01T00:00:00Z\x00"):
        ok, reason = ts.should_promote_to_steer(
            TARGET_CODEX,
            inspect_fn=lambda _t: base,
            labels_fn=lambda _t, v=bad_ts: {"ade.nosteer_until": v},
            sender_id=SENDER_LEAD,
            env=env,
            now=1700000000.0,
        )
        assert ok is False and reason in ("nosteer_until", "label_check_invalid"), (bad_ts, reason)

    # Non-str / bad-unicode sender and DictSub labels_fn return fail closed.
    bad_sender: Any = 123
    assert ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: base, labels_fn=lambda _t: {}, sender_id=bad_sender, env=env
    ) == (False, "unauthenticated_sender")
    assert ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: base, labels_fn=lambda _t: {}, sender_id=f"{SENDER_LEAD}\u2028", env=env
    ) == (False, "invalid_sender")
    assert ts.should_promote_to_steer(
        TARGET_CODEX, inspect_fn=lambda _t: base, labels_fn=lambda _t: DictSub(), sender_id=SENDER_LEAD, env=env
    ) == (False, "label_check_invalid")


def test_default_inspect_and_labels_subprocess_hardening_and_rewrite_guards(tmp_path: Path) -> None:
    from typing import Any
    import pytest

    bad_bins: tuple[Any, ...] = ("", "-paseo", "paseo\u2028", 123)
    for bad_bin in bad_bins:
        with pytest.raises(ValueError):
            ts.default_inspect_and_labels(paseo_bin=bad_bin)
    bad_tos: tuple[Any, ...] = (True, False, 0, -1, float("nan"), float("inf"), 999.0, "5")
    for bad_to in bad_tos:
        with pytest.raises(ValueError):
            ts.default_inspect_and_labels(paseo_bin="paseo", timeout=bad_to)
    with pytest.raises(ValueError):
        ts.default_inspect_and_labels(paseo_bin="paseo", env={"HOME": "/tmp/bad\u2028home"})

    # Test timeout kill, invalid UTF-8 detection, oversized output truncation, and ADE_REAL_PASEO drop.
    fake = tmp_path / "fake-cli"
    fake.write_text(
        f"""#!{sys.executable}
import os, sys, time
mode = os.environ.get("TEST_MODE", "ok")
if mode == "sleep":
    time.sleep(5)
elif mode == "bad_utf8":
    sys.stdout.buffer.write(b'{{"Id":"{TARGET_CODEX}","x":"\\xff"}}')
    sys.stdout.buffer.flush()
elif mode == "big":
    sys.stdout.write("x" * 200000)
    sys.stdout.flush()
elif mode == "dup_key":
    print('{{"Id":"{TARGET_CODEX}","Archived":true,"Archived":false}}')
elif mode == "nan":
    print('{{"Id":"{TARGET_CODEX}","x":NaN}}')
elif mode == "ls_mixed":
    assert "ADE_REAL_PASEO" not in os.environ
    print('[')
    print('  {{"id":"{TARGET_CODEX}","labels":{{"ok":"1"}}}},')
    print('  {{"id":"{TARGET_PI}","labels":{{}}}},')
    print('  {{"id":"{TARGET_PI}","labels":{{"ade.kind":"external-review"}}}},')
    print('  {{"id":"{TARGET_CLAUDE}","Id":"{TARGET_AGY}","labels":{{}}}},')
    print('  {{"id":"{TARGET_HERMES}","labels":{{"bad":123}}}}')
    print(']')
""",
        encoding="utf-8",
    )
    fake.chmod(0o755)

    insp_sleep, _ = ts.default_inspect_and_labels(paseo_bin=str(fake), env={"TEST_MODE": "sleep"}, timeout=0.2)
    assert insp_sleep(TARGET_CODEX) is None

    for mode in ("bad_utf8", "dup_key", "nan"):
        insp_m, lbl_m = ts.default_inspect_and_labels(paseo_bin=str(fake), env={"TEST_MODE": mode}, timeout=2.0)
        assert insp_m(TARGET_CODEX) is None, mode
        assert lbl_m(TARGET_CODEX) is None, mode

    rc, _out, _err, trunc, inv_u = ts._run_bounded_subprocess(
        [str(fake)], env={"TEST_MODE": "big"}, timeout=2.0, max_stdout_bytes=1024
    )
    assert rc is None and trunc is True and inv_u is False

    rc2, out2, _err2, trunc2, inv_u2 = ts._run_bounded_subprocess(
        [str(fake)], env={"TEST_MODE": "bad_utf8"}, timeout=2.0
    )
    assert rc2 == 0 and trunc2 is False and inv_u2 is True and "\ufffd" in out2

    _, lbl_mixed = ts.default_inspect_and_labels(
        paseo_bin=str(fake),
        env={"TEST_MODE": "ls_mixed", "ADE_REAL_PASEO": "/should/be/dropped"},
        timeout=2.0,
    )
    got_codex = lbl_mixed(TARGET_CODEX)
    assert got_codex == {"ok": "1"}
    got_codex["mutated"] = "yes"
    assert lbl_mixed(TARGET_CODEX) == {"ok": "1"}
    # Duplicate ID, conflicting id/Id, and non-str label entries all fail closed.
    assert lbl_mixed(TARGET_PI) is None
    assert lbl_mixed(TARGET_CLAUDE) is None
    assert lbl_mixed(TARGET_AGY) is None
    assert lbl_mixed(TARGET_HERMES) is None

    # rewrite_send_behavior_to_steer refuses alternate --home, non-list/non-str, and bad Unicode behavior values.
    bad_args_str: Any = "send"
    bad_args_elem: Any = ["send", 123]
    assert ts.rewrite_send_behavior_to_steer(["send", "--home", "/other", TARGET_CODEX, "hi"])[1] is False
    assert ts.rewrite_send_behavior_to_steer(bad_args_str)[1] is False
    assert ts.rewrite_send_behavior_to_steer(bad_args_elem)[1] is False
    assert ts.rewrite_send_behavior_to_steer(["send", "--behavior", "queue\u2028", TARGET_CODEX, "hi"])[1] is False


def test_sanitize_diag_secrets_ansi_preserve_idempotency_and_timing() -> None:
    import time

    def sn(x: str) -> str:
        return ts.sanitize_diag(x, limit=None)

    tok = "Z9xQ7mK4vL2pR8wT"
    hex32 = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    hex40 = "0123456789abcdef0123456789abcdef01234567"
    b32_56 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWX"
    pw = "myHiddenVal9"
    pw_at = "S3cr3t!P@ss"
    scheme_b = _join("Bea", "rer ")
    scheme_ba = _join("Ba", "sic ")
    scheme_d = _join("Dig", "est ")
    sigv4_h = _join("AWS4-HMAC-", "SHA256 ")
    aws4_r = _join("aws4_", "request")

    secret_cases = [
        ("uri_std", _join("https://alice:", pw, "@example.invalid/p"), [pw, "alice"]),
        ("uri_user_only", _join("https://", pw, "@example.invalid/p"), [pw]),
        ("uri_empty_user", _join("https://:", pw, "@example.invalid/p"), [pw]),
        ("uri_multi_at", _join("https://alice:", pw_at, "@example.invalid/p"), ["S3cr3t", "P@ss", "alice"]),
        ("uri_postgres", _join("postgres://admin:", pw, "@db.internal:5432/app"), [pw, "admin"]),
        ("uri_redis", _join("redis://:", pw, "@cache:6379/0"), [pw]),
        ("uri_mongo", _join("mongodb+srv://u:", pw, "@cluster.invalid/db"), [pw]),
        ("slash_only_pw1", _join("https://u_secret:/", "@example.invalid/p"), ["u_secret"]),
        ("slash_only_pw2", _join("https://u_secret:///", "@example.invalid/p"), ["u_secret"]),
        ("bslash_pw", _join("https://u_secret:\\", "@example.invalid/p"), ["u_secret"]),
        ("slash_in_pw", _join("https://u_secret:pa/ss", "@example.invalid/@alice"), ["u_secret", "pa/ss"]),
        ("eq_slash_slash", _join("https://h/?next=//u_sec:", pw, "@other/p"), [pw, "u_sec"]),
        ("bare_eq_slash_slash", _join("redirect=//u_sec:", pw, "@other/p"), [pw, "u_sec"]),
        ("q_next_pct1", _join("https://h/?q=1&next=https%3A%2F%2Fu_sec%3A", pw, "%40other%2Fp"), [pw, "u_sec"]),
        ("q_next_pct2", _join("https://h/?q=1&next=https%253A%252F%252Fu_sec%253A", pw, "%2540other%252Fp"), [pw, "u_sec"]),
        ("q_next_pct1_slash_only", "https://h/?q=1&next=https%3A%2F%2Fu_sec%3A%2F%40other%2Fp", ["u_sec"]),
        ("q_next_pct2_slash_only", "https://h/?q=1&next=https%253A%252F%252Fu_sec%253A%252F%2540other%252Fp", ["u_sec"]),
        ("bare_q_next_enc1", _join("q=1%26next=https%3A%2F%2Fu_sec%3A", pw, "%40other"), [pw, "u_sec"]),
        ("bare_q_next_enc2", _join("q=1%26next=https%253A%252F%252Fu_sec%253A", pw, "%2540other"), [pw, "u_sec"]),
        ("bare_q_next_kv1", _join("q=1%26api_key%3D", pw, "%26next%3Dok"), [pw]),
        ("bare_q_next_kv2", _join("q=1%2526api_key%253D", pw, "%2526next%253Dok"), [pw]),
        ("q_next_tok_pct1", _join("https://h/?token=", pw, "%26next=ok"), [pw]),
        ("q_next_tok_pct2", _join("https://h/?token=", pw, "%2526next=ok"), [pw]),
        ("redacted_uri1", _join("https://[REDACTED]:", pw, "@example.invalid/p"), [pw]),
        ("redacted_uri2", _join("https://[REDACTED]", pw, "@example.invalid/p"), [pw]),
        ("redacted_uri3", _join("https://u_sec:", pw, "@[REDACTED]@example.invalid/p"), [pw, "u_sec"]),
        ("redacted_hdr", _join("Authorization: ", scheme_b, "[REDACTED]", pw), [pw]),
        ("redacted_kv", _join("pass", "word", "=[REDACTED]", pw), [pw]),
        ("redacted_dig", _join(scheme_d, "[REDACTED] resp", "onse=", pw), [pw]),
        ("hdr_auth_b", _join("Authorization: ", scheme_b, tok), [tok]),
        ("hdr_proxy_ba", _join("Proxy-Authorization: ", scheme_ba, "dXNlcjpzZWNyZXQ="), ["dXNlcjpzZWNyZXQ="]),
        ("hdr_cookie", _join("Cookie: sid=", pw, "; theme=dark Status: 500"), [pw]),
        ("hdr_set_cookie", _join("Set-Cookie: sess=", pw, "; HttpOnly"), [pw]),
        ("hdr_x_api_key", _join("X-Api-Key: ", tok, " Status: 403"), [tok]),
        ("hdr_private_token", _join("Private-Token: ", tok), [tok]),
        ("scheme_b", _join(scheme_b, tok), [tok]),
        ("scheme_ba", _join(scheme_ba, "dXNlcjpzZWNyZXQ="), ["dXNlcjpzZWNyZXQ="]),
        ("scheme_dig", _join(scheme_d, "user", 'name="alice", non', 'ce="n1", resp', 'onse="', hex32, '"'), [hex32, "n1"]),
        ("scheme_sigv4", _join(sigv4_h, "Cred", "ential=XX/20261221/us-east-1/s3/", aws4_r, ", SignedHeaders=host, Signa", "ture=", hex40), [hex40, aws4_r]),
        ("aws4_scope", _join("AK", "IA", "0123456789AB/20261221/us-east-1/s3/", aws4_r), ["0123456789AB"]),
        ("scheme_aws", _join("AWS ", "AK", "IA123456:", tok), [tok]),
        ("scheme_token", _join("Token ", tok), [tok]),
        ("scheme_ntlm", _join("NTLM ", "TlRMTVNTUAABAAAAB4IIog=="), ["TlRMTVNT"]),
        ("scheme_ansi_split", _join("Bea", "\x1b[31m", "rer ", tok), [tok]),
        ("pem_term", _join("-----", "BEGIN RSA ", "PRIVATE", " KEY", "-----\nnonbase64-body-line\n-----", "END RSA ", "PRIVATE", " KEY", "----- after"), ["nonbase64-body-line"]),
        ("pem_unterm", _join("-----", "BEGIN ", "PRIVATE", " KEY", "-----\nnonbase64-unterm"), ["nonbase64-unterm"]),
        ("openssh_unterm", _join("-----", "BEGIN OPENSSH ", "PRIVATE", " KEY", "-----\nnonbase64-ssh"), ["nonbase64-ssh"]),
        ("pgp_unterm", _join("-----", "BEGIN PGP ", "PRIVATE", " KEY", " BLOCK-----\nnonbase64-pgp"), ["nonbase64-pgp"]),
        ("putty_key", _join("PuTTY-User-Key-File-3: ssh-ed25519 ", pw), [pw]),
        ("jwt", _join("eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxMjM0In0.", "sigXYZ1234"), ["sigXYZ1234"]),
        ("gh_classic", _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUv12"), ["AbCdEfGhIjKlMnOpQrStUv12"]),
        ("gh_fg", _join("github_", "pat_", "11AAAA_BBBBCCCCDDDD1234"), ["11AAAA_BBBBCCCCDDDD1234"]),
        ("gh_ansi_split", _join("gh", "\x1b[31m", "p_", "AbCdEfGhIjKlMnOpQrStUv12"), ["AbCdEfGhIjKlMnOpQrStUv12"]),
        ("aws_id1", _join("AK", "IA", "0123456789ABCDEF"), ["0123456789ABCDEF"]),
        ("aws_id2", _join("AS", "IA", "0123456789ABCDEF"), ["0123456789ABCDEF"]),
        ("sk_key", _join("s", "k-", "proj-AbCdEf1234567890"), ["AbCdEf1234567890"]),
        ("stripe_sk", _join("sk_", "live_", "51AbCdEfGhIjKlMnOp"), ["51AbCdEfGhIjKlMnOp"]),
        ("slack_tok", _join("xox", "b-", "123456-789012-AbCdEf"), ["123456-789012-AbCdEf"]),
        ("slack_hook", _join("https://hooks.slack.com/services/T000/B000/", tok), [tok]),
        ("goog_key", _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUv"), ["SyAbCdEfGhIjKlMnOpQrStUv"]),
        ("goog_oa", _join("ya", "29.", "a0AbCdEfGhIjKlMnOp"), ["a0AbCdEfGhIjKlMnOp"]),
        ("goog_cs", _join("GOCS", "PX-", "AbCdEfGhIjKlMnOpQr"), ["AbCdEfGhIjKlMnOpQr"]),
        ("gitlab", _join("gl", "pat-", "AbCdEfGhIjKlMnOpQr"), ["AbCdEfGhIjKlMnOpQr"]),
        ("hf", _join("h", "f_", "AbCdEfGhIjKlMnOpQrSt"), ["AbCdEfGhIjKlMnOpQrSt"]),
        ("npm", _join("np", "m_", "AbCdEfGhIjKlMnOpQrSt"), ["AbCdEfGhIjKlMnOpQrSt"]),
        ("pypi", _join("py", "pi-", "AgEIcHlwaS5vcmcCJ"), ["AgEIcHlwaS5vcmcCJ"]),
        ("sendgrid", _join("SG.", "AbCdEf1234.XyZwVu9876"), ["XyZwVu9876"]),
        ("twilio", _join("SK", hex32), [hex32]),
        ("mailgun", _join("key-", hex32), [hex32]),
        ("do_tok", _join("dop_", "v1_", "abcdef1234567890"), ["abcdef1234567890"]),
        ("vault_tok", _join("hv", "s.", "CAESIBAbCdEfGhIjKl"), ["CAESIBAbCdEfGhIjKl"]),
        ("stellar", _join("SA", b32_56), [b32_56[:20]]),
        ("kv_pw", _join("pass", "word", "=", pw), [pw]),
        ("kv_pw_slash", _join("pass", "word", "=//", pw), [pw]),
        ("kv_json", _join('{"api_key": "', pw, '", "status": "ok"}'), [pw]),
        ("kv_cli", _join("cmd --pass", "word ", pw, " --json"), [pw]),
        ("nested_tok", _join("ask-proj-gh", "p_", "AbCdEfGhIjKlMnOpQrStUv12"), ["AbCdEfGhIjKlMnOpQrStUv12"]),
        ("nested_kv", _join("myauth_to", "ken=", pw), [pw]),
        ("unclosed_q", _join("pass", "word", '="', pw), [pw]),
    ]
    assert len(secret_cases) >= 46
    for name, inp, forbidden in secret_cases:
        out = sn(inp)
        for bad in forbidden:
            assert bad not in out, (name, bad, out)
        assert sn(out) == out, (name, out, sn(out))

    assert "Status: 500" in sn(_join("Cookie: sid=", pw, "; theme=dark Status: 500"))
    assert sn(_join("Set-Cookie: sess=", pw, "; HttpOnly")) == "Set-Cookie: [REDACTED]"
    assert sn(_join("Set-Cookie: sess=", pw, "; unknownAttr; other")) == "Set-Cookie: [REDACTED]; unknownAttr; other"
    assert sn(_join("https://u_secret:pa/ss", "@example.invalid/@alice")) == "https://[REDACTED]@example.invalid/@alice"

    ansi_cases = [
        ("csi_sgr", "a\x1b[31;1mred\x1b[0mb", "aredb"),
        ("csi_cursor", "a\x1b[2J\x1b[Hclear", "aclear"),
        ("csi_unterm", "a\x1b[31;1", "a"),
        ("csi_8bit", "a\x9b31mred\x9b0mb", "aredb"),
        ("osc_bel", "a\x1b]0;evil title\x07b", "ab"),
        ("osc_st7", _join("a\x1b]8;;https://u", ":", "p@h\x1b\\link\x1b]8;;\x1b\\b"), "alinkb"),
        ("osc_st8", "a\x1b]0;evil\x9cb", "ab"),
        ("osc_8bit", "a\x9d0;evil\x9cb", "ab"),
        ("osc_unterm", "ok \x1b]0;hidden_payload", "ok"),
        ("dcs_st", "a\x1bP1$q\x1b\\b", "ab"),
        ("dcs_unterm", "ok \x1bP1$qhidden_dcs", "ok"),
        ("dcs_8bit_unterm", "ok \x90hidden_dcs", "ok"),
        ("sos_pm_apc", "a\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\b", "ab"),
        ("apc_unterm", "ok \x1b_hidden_apc", "ok"),
        ("apc_8bit_unterm", "ok \x9fhidden_apc", "ok"),
        ("esc_nf", "a\x1b(B\x1b)0b", "ab"),
        ("esc_ris", "a\x1bc\x1b7\x1b8b", "ab"),
        ("esc_trailing", "abc\x1b", "abc"),
        ("c0_ctrl", "a\x00\x01\x07\x08\x0e\x1fb", "ab"),
        ("del_c1", "a\x7f\x80\x84\x8e\x99b", "ab"),
        ("nel_ls_ps", "a\x85b\u2028c\u2029d", "a b c d"),
        ("bidi", "a\u202eb\u202ac\u2066d\u2069e\u200ef\u200fg\u061ch", "abcdefgh"),
        ("zw_bom_surr", "a\u200bb\u200cc\u200dd\ufeffe\u2060f\ud800g", "abcdefg"),
    ]
    assert len(ansi_cases) >= 22
    for name, inp, expected in ansi_cases:
        out = sn(inp)
        assert out == expected, (name, out, expected)
        assert sn(out) == out, (name, out)

    preserve = [
        "ade-temp-steer: ENABLED providers=['claude', 'codex', 'pi']",
        "refused symlink or invalid temp-steer state path: /tmp/foo/state.json",
        "https://medium.com/@alice/post",
        "https://example.com:8080/@alice",
        "https://example.com/docs?page=2&sort=asc",
        _join("a bea", "rer of good news and ba", "sic authentication setup"),
        _join("dig", "est the report; exit code: 1; returncode=0; pass: 5/5 tests"),
        "provider=codex status=running ask-question task-list",
        '{"status": "running", "provider": "codex", "enabled": true}',
    ]
    for p in preserve:
        assert sn(p) == p
        assert sn(sn(p)) == p

    # Non-str and truncation safety.
    from typing import Any

    bad_lim: Any = True
    assert ts.sanitize_diag(None) == ""
    assert ts.sanitize_diag(123) == ""
    assert ts.sanitize_diag("a" * 100, limit=10) == "aaaaaaa..."
    assert ts.sanitize_diag("abc", limit=bad_lim) == ""

    # 18 adversarial 56k-66k timing probes (< 0.1s each).
    probes = [
        ("esc_60k", "\x1b" * 60000),
        ("osc_unterm_60k", "\x1b]0;" + "A" * 60000),
        ("osc_esc_60k", "\x1b]0;" + "\x1b" * 60000),
        ("dcs_unterm_60k", "\x1bP" + "A" * 60000),
        ("csi_params_60k", "\x1b[" + "1;" * 30000),
        ("uri_no_at_60k", "https://" + "a:b/" * 15000),
        ("uri_colon_60k", "https://" + "a:" * 30000),
        ("uri_slash_60k", _join("https://u:", "/" * 60000, "@h")),
        ("uri_pct_60k", "https://h/?q=" + "%2F" * 20000),
        ("uri_nested_scheme_66k", _join("https://a:b/" * 5499, "https://u", ":", "p@h")),
        ("uri_at_space_60k", "https://" + "a:b/" * 15000 + " @"),
        ("pem_fake_60k", ("-----" + "BEGIN FOO-----") * 3000),
        ("pem_unterm_60k", _join("-----", "BEGIN ", "PRIVATE", " KEY", "-----") + "A" * 60000),
        ("digest_60k", scheme_d + "a=1, " * 12000),
        ("sigv4_60k", sigv4_h + ("Cred" + "ential=x, ") * 4000),
        ("cookie_60k", "Cookie: " + "k=v; " * 12000),
        ("kv_pct_60k", "%26" * 20000 + "x=1"),
        ("kv_unclosed_q_60k", _join("pass", "word", '="') + "a" * 60000),
    ]
    assert len(probes) == 18
    for name, payload in probes:
        t0 = time.perf_counter()
        res = sn(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.1, (name, dt)
        assert sn(res) == res, name

    # Trailing unrelated param after SigV4 stays idempotent and preserves trailing delimiter.
    mixed_sigv4 = _join(sigv4_h, "Cred", "ential=x, foo=bar")
    assert sn(mixed_sigv4) == _join(sigv4_h, "[REDACTED], foo=bar")
    assert sn(sn(mixed_sigv4)) == sn(mixed_sigv4)

    # Confirm large URI probes actually redact credentials rather than merely finishing fast.
    assert sn(_join("https://u:", "/" * 60000, "@h")) == "https://[REDACTED]@h"
    assert sn(_join("https://a:b/" * 5499, "https://u", ":", "p@h")) == "https://a:b/" * 5499 + "https://[REDACTED]@h"


def test_sanitize_diag_wave2_vectors_smuggling_and_json_preparse() -> None:
    from unittest.mock import patch
    import pytest

    def sn(x: str) -> str:
        return ts.sanitize_diag(x, limit=None)

    tok_a = _join("Zx9", "Qm7", "Kv4", "Lp2", "Rw8")
    tok_b = _join("Ab3", "Cd5", "Ef7", "Gh9")
    auth_h = _join("Auth", "orization: ")
    pauth_h = _join("Proxy-Auth", "orization: ")
    bea = _join("Bea", "rer ")
    hwk = _join("Ha", "wk ")
    j_auth = _join('{"Auth', 'orization": "')
    ej_auth = _join(r'{\"Auth', r'orization\": \"')
    red = _join("[", "RED", "ACTED", "]")

    leak_cases = [
        # 11 core secret vectors
        ("at_slash_bare", _join("u:", tok_a, "@s/w@evil.example.invalid/p"), [tok_a]),
        ("at_slash_bare_pct", _join("u%3A", tok_a, "%40s%2Fw%40evil.example.invalid/p"), [tok_a]),
        ("q_pct5f", _join("https://h.invalid/p?x=1&access%5F", "token=", tok_a), [tok_a]),
        ("q_pct255f", _join("https://h.invalid/p?x=1&access%255F", "token=", tok_a), [tok_a]),
        ("q_api_pct2d", _join("https://h.invalid/p?x=1&api%2D", "key=", tok_a), [tok_a]),
        ("matrix_jsess", _join("https://h.invalid/app;jse", "ssionid=", tok_a), [tok_a]),
        ("bare_q_acc_pct", _join("q=1%26access%5F", "token%3D", tok_a), [tok_a]),
        ("bare_q_acc_pct2", _join("q=1%2526access%255F", "token%253D", tok_a), [tok_a]),
        ("auth_quoted", _join(auth_h, '"quoted \\"', tok_a, '\\" val"'), [tok_a]),
        ("auth_json_esc", _join(j_auth, bea, '\\"', tok_a, '\\"", "ok": 1}'), [tok_a]),
        ("auth_json_esc2", _join(ej_auth, bea, r'\\\"', tok_a, r'\\\"\", \"ok\": 1}'), [tok_a]),
        ("auth_hawk", _join(auth_h, hwk, 'id="id1", ts="1", nonce="n1", mac="', tok_a, '"'), [tok_a, "id1"]),
        ("auth_custom", _join(auth_h, "Custom ", tok_a), [tok_a]),
        ("auth_custom_params", _join(auth_h, 'CustomScheme realm="x", to', 'ken="', tok_a, '"'), [tok_a]),
        ("pauth_hawk", _join(pauth_h, hwk, 'id="id1", ts="1", nonce="n1", mac="', tok_a, '"'), [tok_a, "id1"]),
        ("pauth_custom", _join(pauth_h, "Custom ", tok_a), [tok_a]),
        ("st_hawk", _join(hwk, 'id="id1", ts="1", nonce="n1", mac="', tok_a, '"'), [tok_a, "id1"]),
        ("pct20_scheme", _join("https://h.invalid/?a=1&next=a%20https%3A%2F%2Fu%3A", tok_a, "%40other.invalid"), [tok_a]),
        # 4 eq_dbl_slash vectors
        ("eq_dbl_slash_url", _join("https://h.invalid/?next=//u:", tok_a, "@other.invalid/p"), [tok_a]),
        ("eq_dbl_slash_next", _join("next=//u:", tok_a, "@other.invalid/p"), [tok_a]),
        ("eq_dbl_slash_bare", _join("redirect=//", tok_a, "@other.invalid/p"), [tok_a]),
        ("eq_dbl_slash_bare_tok", _join("to", "ken=//", tok_a), [tok_a]),
        # 8 [REDACTED] smuggling vectors (+ variants)
        ("red_smug_auth", _join(auth_h, bea, red, " ", tok_a), [tok_a]),
        ("red_smug_bare_auth", _join(bea, red, " ", tok_a), [tok_a]),
        ("red_smug_scheme", _join(red, "://u:", tok_a, "@example.invalid/p"), [tok_a]),
        ("red_smug_pauth", _join(pauth_h, red, " ", tok_a), [tok_a]),
        ("red_smug_pauth_bea", _join(pauth_h, bea, red, " ", tok_a), [tok_a]),
        ("red_smug_json_auth", _join(j_auth, bea, red, " ", tok_a, '", "ok": 1}'), [tok_a]),
        ("red_smug_json_esc", _join(ej_auth, bea, red, " ", tok_a, r'\"}'), [tok_a]),
        ("red_smug_dbl_slash", _join("https://h.invalid/?next=", red, "//u:", tok_a, "@other.invalid/p"), [tok_a]),
        ("red_smug_dbl_slash2", _join("https://", red, "//", tok_a, "@other.invalid/p"), [tok_a]),
        ("red_smug_next_at", _join("https://h.invalid/?next=", red, "@u:", tok_a, "@other.invalid/p"), [tok_a]),
        ("red_smug_next_at_nocolon", _join("https://h.invalid/?next=", red, "@", tok_a, "@other.invalid/p"), [tok_a]),
        ("red_smug_next_at_rev", _join("https://h.invalid/?next=", tok_a, "@", red, "@other.invalid/p"), [tok_a]),
        ("red_smug_next_at_user", _join("https://h.invalid/?next=u:", tok_b, "@", red, "@other.invalid/p"), [tok_b]),
        ("red_smug_auth_quote", _join(auth_h, '"', red, '" ', tok_a), [tok_a]),
        ("red_smug_bare_quote", _join(bea, '"', red, '" ', tok_a), [tok_a]),
        ("red_smug_dbl_brack", _join("[", red, "] to", "ken=", tok_a), [tok_a]),
        ("red_smug_dbl_brack_scheme", _join("[", red, "]://u:", tok_a, "@example.invalid/p"), [tok_a]),
        ("red_smug_chain_at", _join("a@b@c@", red, "@h.invalid"), ["a@b"]),
    ]
    for name, inp, forbidden in leak_cases:
        out = sn(inp)
        for bad in forbidden:
            assert bad not in out, (name, bad, out)
        if "]]" not in inp:
            assert "]]" not in out, (name, out)
        assert sn(out) == out, (name, out, sn(out))

    assert sn(_join(j_auth, bea, '\\"', tok_a, '\\"", "ok": 1}')) == _join('{"Auth', 'orization": "', red, '", "ok": 1}')
    assert sn(_join(auth_h, red, " Status: 401")) == _join(auth_h, red, " Status: 401")
    assert sn(_join(auth_h, bea, red, " ok")) == _join(auth_h, red, " ok")
    assert sn(_join('{"Auth', 'orization": null, "ok": 1}')) == _join('{"Auth', 'orization": null, "ok": 1}')

    for pres in (
        "https://[2001:db8::1]/@alice",
        "https://[2001:db8::1]:8080/@alice",
        "alice@example.invalid",
        "mailto:alice@example.invalid",
        "git@github.com:org/repo.git",
        "/srv/alice@corp/file",
    ):
        assert sn(pres) == pres, pres
        assert sn(sn(pres)) == pres, pres

    # Verify iterative pre-parse JSON gates fire BEFORE json.loads (loads == 0).
    preparse_reject = [
        ("depth_65", "[" * 65 + "]" * 65, 0),
        ("depth_65_obj", '{"a":' * 65 + "1" + "}" * 65, 0),
        ("surr_hi", r'"\uD800"', 0),
        ("surr_lo", r'"\uDC00"', 0),
        ("surr_end", r'"\uDFFF"', 0),
        ("surr_pair", r'"\uD800\uDC00"', 0),
        ("surr_key", r'{"\uD800": 1}', 0),
        ("surr_raw", '"\ud800"', 0),
        ("float_1e309", '{"x": 1e309}', 0),
        ("float_neg_1e309", '{"x": -1e309}', 0),
        ("float_1e400", '{"x": 1e400}', 0),
        ("nan", '{"x": NaN}', 0),
        ("inf", '{"x": Infinity}', 0),
        ("neg_inf", '{"x": -Infinity}', 0),
        ("int_4301", '{"x": ' + "1" * 4301 + "}", 0),
        ("node_bomb", "[" + ",".join(["0"] * (ts.MAX_JSON_NODES + 1)) + "]", 0),
        ("bom", '\ufeff{"ok": true}', 0),
        ("dup_key", '{"a": 1, "a": 2}', 1),
    ]
    real_loads = json.loads
    for name, payload, max_loads in preparse_reject:
        calls = 0

        def _spy(*args, _real=real_loads, **kwargs):
            nonlocal calls
            calls += 1
            return _real(*args, **kwargs)

        with patch.object(json, "loads", side_effect=_spy):
            with pytest.raises(ValueError):
                ts._loads_json_strict(payload)
        assert calls <= max_loads, (name, calls, max_loads)

    assert ts._loads_json_strict("[" * 64 + "]" * 64) is not None
    assert ts._loads_json_strict(r'"\\uD800"') == r"\uD800"
    assert ts._loads_json_strict('{"x": ' + "1" * 4300 + "}")["x"] == int("1" * 4300)
    assert ts._loads_json_strict('{"x": 1e308}')["x"] == 1e308
    assert ts._loads_json_strict('{"x": "NaN Infinity -Infinity"}')["x"] == "NaN Infinity -Infinity"
