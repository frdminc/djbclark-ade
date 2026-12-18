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
