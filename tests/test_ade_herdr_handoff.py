"""Hermetic unit tests for bin/ade-herdr-handoff and bin/ade_herdr_handoff.py (Carried #122 Phase 2).

Uses an explicit fake `herdr` executable passed via `ADE_HERDR_BIN` / `--herdr-bin`
(never reordering PATH, never invoking the live Herdr server or touching live panes).
Enforces the real Herdr v0.9.5 CLI contract (including rejecting `agent prompt --timeout`
without `--wait`, `pane current --current` without `previous_pane_id`, and `pane process-info`
`shell_pid` process-tree membership).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin" / "ade-herdr-handoff"
sys.path.insert(0, str(ROOT / "bin"))
import ade_herdr_handoff as hh  # noqa: E402


FAKE_HERDR_SCRIPT = """#!{python}
import json
import os
import sys
import time

args = sys.argv[1:]
log_path = os.environ["FAKE_HERDR_LOG"]
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

def ok(result):
    print(json.dumps({{"id": "req-1", "result": result}}))
    sys.exit(0)

def err(code, message="failed", *, on_stdout=False, rc=1):
    payload = json.dumps({{"error": {{"code": code, "message": message}}}})
    if on_stdout:
        print(payload)
    else:
        print(payload, file=sys.stderr)
    sys.exit(rc)

cmd = " ".join(args[:2])
if cmd == "pane current":
    if os.environ.get("FAKE_PANE_FAIL"):
        err(os.environ.get("FAKE_PANE_FAIL_CODE", "pane_not_found"), "no current pane")
    pane = {{
        "pane_id": os.environ.get("FAKE_LIVE_PANE_ID", "w1:p1"),
        "tab_id": os.environ.get("FAKE_LIVE_TAB_ID", "w1:t1"),
        "workspace_id": os.environ.get("FAKE_LIVE_WS_ID", "w1"),
        "agent": os.environ.get("FAKE_LIVE_AGENT", "claude"),
    }}
    if os.environ.get("FAKE_SPOOF_PREV_PANE_ID"):
        pane["previous_pane_id"] = os.environ["FAKE_SPOOF_PREV_PANE_ID"]
    ok({{"pane": pane}})

if cmd == "pane process-info":
    if os.environ.get("FAKE_PROCINFO_FAIL"):
        err("pane_not_found", "process info unavailable")
    shell_pid_raw = os.environ.get("FAKE_SHELL_PID", "")
    if shell_pid_raw == "null":
        shell_pid = None
    elif shell_pid_raw:
        shell_pid = int(shell_pid_raw)
    else:
        shell_pid = os.getppid()
    ok({{
        "process_info": {{
            "pane_id": os.environ.get("FAKE_PROCINFO_PANE_ID", os.environ.get("FAKE_LIVE_PANE_ID", "w1:p1")),
            "shell_pid": shell_pid,
            "foreground_process_group_id": shell_pid,
            "tty": None,
            "foreground_processes": [],
        }}
    }})

if cmd == "tab create":
    if os.environ.get("FAKE_TAB_FAIL"):
        err("workspace_not_found", os.environ.get("FAKE_TAB_FAIL_MSG", "workspace missing"))
    ok({{
        "tab": {{"tab_id": os.environ.get("FAKE_NEW_TAB_ID", "w1:t9")}},
        "root_pane": {{"pane_id": os.environ.get("FAKE_NEW_PANE_ID", "w1:p9")}},
    }})

if cmd == "agent start":
    if os.environ.get("FAKE_START_HUGE_STDERR"):
        print(os.environ["FAKE_START_HUGE_STDERR"], file=sys.stderr)
        sys.exit(1)
    if os.environ.get("FAKE_START_FAIL"):
        err(
            os.environ.get("FAKE_START_FAIL_CODE", "agent_not_ready"),
            os.environ.get("FAKE_START_FAIL_MSG", "agent blocked at startup dialog"),
        )
    ok({{"agent": {{"name": args[2], "pane_id": os.environ.get("FAKE_NEW_PANE_ID", "w1:p9")}}}})

if cmd == "agent prompt":
    # Strictly enforce Herdr v0.9.5 src/cli/agent.rs: --timeout and --until require --wait (exit 2).
    opts = args[4:]
    has_wait = "--wait" in opts
    if "--timeout" in opts and not has_wait:
        print("--timeout requires --wait", file=sys.stderr)
        sys.exit(2)
    if "--until" in opts and not has_wait:
        print("--until requires --wait", file=sys.stderr)
        sys.exit(2)
    if os.environ.get("FAKE_PROMPT_SLEEP"):
        time.sleep(float(os.environ["FAKE_PROMPT_SLEEP"]))
    if os.environ.get("FAKE_PROMPT_NON_JSON"):
        print(os.environ["FAKE_PROMPT_NON_JSON"])
        sys.exit(0)
    if os.environ.get("FAKE_PROMPT_OVERSIZED"):
        sys.stdout.write("x" * (4 * 1024 * 1024 + 64))
        sys.stdout.flush()
        sys.exit(0)
    if os.environ.get("FAKE_PROMPT_RAW_JSON"):
        print(os.environ["FAKE_PROMPT_RAW_JSON"])
        sys.exit(0)
    if os.environ.get("FAKE_PROMPT_FAIL"):
        err(
            os.environ.get("FAKE_PROMPT_FAIL_CODE", "agent_prompt_stalled"),
            os.environ.get("FAKE_PROMPT_FAIL_MSG", "prompt did not trigger activity"),
        )
    ok({{
        "type": "agent_prompted",
        "agent": {{
            "terminal_id": "term-9",
            "name": os.environ.get("FAKE_PROMPT_AGENT_NAME", args[2]),
            "agent": "claude",
            "agent_status": "idle",
            "workspace_id": os.environ.get("FAKE_LIVE_WS_ID", "w1"),
            "tab_id": os.environ.get("FAKE_NEW_TAB_ID", "w1:t9"),
            "pane_id": os.environ.get("FAKE_PROMPT_PANE_ID", os.environ.get("FAKE_NEW_PANE_ID", "w1:p9")),
            "focused": False,
            "revision": 1,
        }},
    }})

err("unexpected_command", f"unexpected command: {{cmd}}")
"""


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


@pytest.fixture
def env_box(tmp_path: Path):
    """Build an isolated git repo, checkpoint, Tier 1 pointer, state dir, and fake herdr binary."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init")
    head = _git(repo, "rev-parse", "HEAD")

    checkpoint = repo / "HANDOFF_test.md"
    checkpoint.write_text("# Handoff\n\nNext step: verify everything.\n", encoding="utf-8")
    tier1 = repo / "SESSION_LOG.md"
    tier1.write_text("# Session Log\n", encoding="utf-8")

    state_dir = tmp_path / "state"
    fake_log = tmp_path / "herdr-calls.jsonl"
    fake_herdr = tmp_path / "fake-herdr"
    fake_herdr.write_text(FAKE_HERDR_SCRIPT.format(python=sys.executable), encoding="utf-8")
    fake_herdr.chmod(0o755)

    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PASEO_AGENT_ID", "PASEO_WORKSPACE_ID", "HERDR_ENV", "HERDR_PANE_ID", "HERDR_WORKSPACE_ID")
    }
    base_env.update(
        {
            "HOME": str(tmp_path / "home"),
            "HERDR_ENV": "1",
            "HERDR_PANE_ID": "w1:p1",
            "HERDR_WORKSPACE_ID": "w1",
            "ADE_HERDR_BIN": str(fake_herdr),
            "ADE_HERDR_HANDOFF_STATE": str(state_dir),
            "FAKE_HERDR_LOG": str(fake_log),
            # Real OS ancestor PID: pytest is the direct OS parent of bin/ade-herdr-handoff.
            "FAKE_SHELL_PID": str(os.getpid()),
        }
    )
    (tmp_path / "home").mkdir()

    def run_cli(*cli_args: str, env_overrides: dict[str, str | None] | None = None, cwd: Path | None = None):
        env = dict(base_env)
        for k, v in (env_overrides or {}).items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
        return subprocess.run(
            [str(BIN), *cli_args],
            cwd=str(cwd or repo),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def calls() -> list[list[str]]:
        if not fake_log.exists():
            return []
        return [json.loads(line) for line in fake_log.read_text(encoding="utf-8").splitlines() if line.strip()]

    return {
        "tmp": tmp_path,
        "repo": repo,
        "head": head,
        "checkpoint": checkpoint,
        "tier1": tier1,
        "state_dir": state_dir,
        "fake_herdr": fake_herdr,
        "fake_log": fake_log,
        "run": run_cli,
        "calls": calls,
    }


def test_paseo_agent_id_always_wins_and_refuses_without_calling_herdr(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"PASEO_AGENT_ID": "11111111-1111-4111-8111-111111111111"},
    )
    assert r.returncode == hh.EXIT_REFUSED, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert data["status"] == "refused"
    assert data["code"] == "paseo_mode_active"
    assert "ade-self-session handoff" in data["reason"]
    assert env_box["calls"]() == []
    assert not env_box["state_dir"].exists()


@pytest.mark.parametrize(
    "overrides",
    [
        {"HERDR_ENV": None, "HERDR_PANE_ID": None},
        {"HERDR_ENV": "0", "HERDR_PANE_ID": "w1:p1"},
        {"HERDR_ENV": "1", "HERDR_PANE_ID": None},
        {"HERDR_ENV": "1", "HERDR_PANE_ID": "   "},
    ],
)
def test_missing_or_inherited_herdr_env_rejected_before_any_herdr_call(env_box, overrides):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides=overrides,
    )
    assert r.returncode == hh.EXIT_REFUSED, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert data["code"] == "not_in_herdr"
    assert env_box["calls"]() == []


def test_unconfirmed_live_pane_or_pane_mismatch_refuses_before_tab_create(env_box):
    # Live `herdr pane current --current` fails
    r1 = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"FAKE_PANE_FAIL": "1"},
    )
    assert r1.returncode == hh.EXIT_REFUSED
    assert json.loads(r1.stdout)["code"] == "herdr_pane_unconfirmed"
    assert [c[:2] for c in env_box["calls"]()] == [["pane", "current"]]

    # Mismatched pane_id is refused even if a nonexistent previous_pane_id field is spoofed
    r2 = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"FAKE_LIVE_PANE_ID": "w9:p99", "FAKE_SPOOF_PREV_PANE_ID": "w1:p1"},
    )
    assert r2.returncode == hh.EXIT_REFUSED
    assert json.loads(r2.stdout)["code"] == "pane_mismatch"
    assert all(c[:2] != ["tab", "create"] for c in env_box["calls"]())


def test_stale_inherited_pane_id_belonging_to_unrelated_live_process_refuses(env_box):
    """HIGH #2 regression: HERDR_PANE_ID matches a live pane whose shell_pid is an unrelated
    live process (not in caller's OS ancestor chain) -> refused before any tab create."""
    unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        r = env_box["run"](
            "--checkpoint",
            str(env_box["checkpoint"]),
            "--tier1",
            str(env_box["tier1"]),
            env_overrides={"FAKE_SHELL_PID": str(unrelated.pid)},
        )
        assert r.returncode == hh.EXIT_REFUSED, r.stdout + r.stderr
        data = json.loads(r.stdout)
        assert data["code"] == "caller_not_in_pane"
        assert [c[:2] for c in env_box["calls"]()] == [["pane", "current"], ["pane", "process-info"]]
        assert not env_box["state_dir"].exists()
    finally:
        unrelated.terminate()
        unrelated.wait(timeout=5)


@pytest.mark.parametrize(
    "overrides",
    [
        {"FAKE_SHELL_PID": "1"},
        {"FAKE_SHELL_PID": "null"},
        {"FAKE_PROCINFO_FAIL": "1"},
        {"FAKE_PROCINFO_PANE_ID": "w9:p9"},
    ],
)
def test_unusable_or_failed_process_info_refuses_fail_closed(env_box, overrides):
    """HIGH #2 regression: PID 1, null shell_pid, process-info error, or mismatched pane_id all fail closed."""
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides=overrides,
    )
    assert r.returncode == hh.EXIT_REFUSED, r.stdout + r.stderr
    assert json.loads(r.stdout)["code"] == "caller_not_in_pane"
    assert all(c[:2] != ["tab", "create"] for c in env_box["calls"]())


@pytest.mark.parametrize(
    "bad_args,expected_code",
    [
        (["--kind", "gemini"], "invalid_kind"),
        (["--model", "default"], "invalid_model"),
        (["--model=--bad"], "invalid_model"),
        (["--model", "bad model"], "invalid_model"),
        (["--effort", "high effort"], "invalid_effort"),
        (["--effort", "turbo"], "invalid_effort"),
        (["--kind", "claude", "--effort", "minimal"], "invalid_effort"),
        (["--kind", "codex", "--effort", "max"], "invalid_effort"),
        (["--mode", "yolo"], "invalid_mode"),
        (["--kind", "codex", "--mode", "bypassPermissions"], "invalid_mode"),
        (["--name", "BadName"], "invalid_name"),
        (["--title", "   \n\t  "], "invalid_title"),
        (["--start-timeout", "500"], "invalid_timeout"),
    ],
)
def test_preflight_validation_rejects_bad_args_before_any_herdr_call(env_box, bad_args, expected_code):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        *bad_args,
    )
    assert r.returncode == hh.EXIT_USAGE, r.stdout + r.stderr
    assert json.loads(r.stdout)["code"] == expected_code
    assert env_box["calls"]() == []


@pytest.mark.parametrize(
    "kind,effort",
    [
        ("claude", "low"),
        ("claude", "medium"),
        ("claude", "high"),
        ("claude", "xhigh"),
        ("claude", "max"),
        ("codex", "none"),
        ("codex", "minimal"),
        ("codex", "low"),
        ("codex", "medium"),
        ("codex", "high"),
        ("codex", "xhigh"),
    ],
)
def test_per_kind_supported_effort_values_pass_preflight(env_box, kind, effort):
    """MEDIUM #6 regression: every documented per-kind effort value succeeds in dry-run."""
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--kind",
        kind,
        "--effort",
        effort,
        "--dry-run",
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    assert json.loads(r.stdout)["effort"] == effort


def test_preflight_rejects_relative_empty_nonutf8_symlink_checkpoint_and_missing_tier1(env_box):
    # Relative checkpoint
    r_rel = env_box["run"]("--checkpoint", "HANDOFF_test.md", "--tier1", str(env_box["tier1"]))
    assert r_rel.returncode == hh.EXIT_USAGE and json.loads(r_rel.stdout)["code"] == "invalid_checkpoint"

    # MEDIUM #3 regression: absolute symlink --checkpoint is refused before any herdr call
    sym_cp = env_box["repo"] / "HANDOFF_symlink.md"
    sym_cp.symlink_to(env_box["checkpoint"])
    r_sym = env_box["run"]("--checkpoint", str(sym_cp), "--tier1", str(env_box["tier1"]))
    assert r_sym.returncode == hh.EXIT_USAGE and json.loads(r_sym.stdout)["code"] == "symlink_refused"

    # Empty checkpoint
    empty = env_box["repo"] / "empty.md"
    empty.write_text("   \n", encoding="utf-8")
    r_empty = env_box["run"]("--checkpoint", str(empty), "--tier1", str(env_box["tier1"]))
    assert r_empty.returncode == hh.EXIT_USAGE and json.loads(r_empty.stdout)["code"] == "invalid_checkpoint"

    # Non-UTF-8 checkpoint
    bad_utf8 = env_box["repo"] / "bad.md"
    bad_utf8.write_bytes(b"\xff\xfe\x00not-utf8")
    r_utf8 = env_box["run"]("--checkpoint", str(bad_utf8), "--tier1", str(env_box["tier1"]))
    assert r_utf8.returncode == hh.EXIT_USAGE and json.loads(r_utf8.stdout)["code"] == "invalid_checkpoint"

    # Missing tier1
    r_t1 = env_box["run"]("--checkpoint", str(env_box["checkpoint"]), "--tier1", str(env_box["repo"] / "missing.md"))
    assert r_t1.returncode == hh.EXIT_USAGE and json.loads(r_t1.stdout)["code"] == "file_unreadable"

    assert env_box["calls"]() == []


def test_relative_herdr_bin_override_resolves_to_absolute_path(env_box):
    """MEDIUM #4 regression: `./fake-herdr` resolves to an absolute path rather than slashless PATH lookup."""
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--herdr-bin",
        "./fake-herdr",
        "--dry-run",
        cwd=env_box["tmp"],
        env_overrides={"ADE_HERDR_BIN": None},
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    plan = json.loads(r.stdout)
    tab_bin = plan["planned_commands"]["tab_create"][0]
    assert os.path.isabs(tab_bin)
    assert os.path.realpath(tab_bin) == os.path.realpath(str(env_box["fake_herdr"]))


def test_happy_path_claude_launch_record_permissions_and_predecessor_preserved(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--model",
        "claude-opus-5-5",
        "--effort",
        "high",
        "--title",
        "ade-successor",
        "--name",
        "succ-claude-1",
        "--json",
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["schema_version"] == 1
    assert rec["status"] == "launched"
    assert rec["predecessor_pane_id"] == "w1:p1"
    assert rec["predecessor_shell_pid"] == os.getpid()
    assert rec["workspace_id"] == "w1"
    assert rec["successor_tab_id"] == "w1:t9"
    assert rec["successor_pane_id"] == "w1:p9"
    assert rec["successor_agent_name"] == "succ-claude-1"
    assert rec["head"] == env_box["head"]
    assert rec["predecessor_preserved"] is True
    assert rec["baton_prompt"] == f"/baton {env_box['tier1'].resolve()}"

    expected_sha = hashlib.sha256(env_box["checkpoint"].read_bytes()).hexdigest()
    assert rec["checkpoint_sha256"] == expected_sha
    preserved = Path(rec["preserved_checkpoint_path"])
    assert preserved.read_bytes() == env_box["checkpoint"].read_bytes()
    assert stat.S_IMODE(preserved.stat().st_mode) == 0o600

    record_path = Path(rec["record_path"])
    assert stat.S_IMODE(record_path.stat().st_mode) == 0o600
    assert json.loads(record_path.read_text(encoding="utf-8")) == rec

    calls = env_box["calls"]()
    assert [c[:2] for c in calls] == [
        ["pane", "current"],
        ["pane", "process-info"],
        ["tab", "create"],
        ["agent", "start"],
        ["agent", "prompt"],
    ]
    assert calls[1] == ["pane", "process-info", "--pane", "w1:p1"]
    assert calls[2] == [
        "tab",
        "create",
        "--workspace",
        "w1",
        "--cwd",
        os.path.realpath(str(env_box["repo"])),
        "--label",
        "ade-successor",
        "--no-focus",
    ]
    assert calls[3] == [
        "agent",
        "start",
        "succ-claude-1",
        "--kind",
        "claude",
        "--pane",
        "w1:p9",
        "--timeout",
        "60000",
        "--",
        "--permission-mode",
        "bypassPermissions",
        "--model",
        "claude-opus-5-5",
        "--effort",
        "high",
    ]
    # HIGH #1 regression: non-waiting `herdr agent prompt` MUST NOT pass `--timeout` or `--wait`.
    assert calls[4] == [
        "agent",
        "prompt",
        "succ-claude-1",
        f"/baton {env_box['tier1'].resolve()}",
    ]
    assert "--timeout" not in calls[4] and "--wait" not in calls[4]
    # Predecessor pane is never closed, killed, or prompted
    for c in calls:
        assert c[:2] not in (["tab", "close"], ["pane", "close"], ["pane", "run"], ["agent", "send-keys"])


def test_happy_path_codex_uses_dollar_baton_and_codex_yolo_flags(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--kind",
        "codex",
        "--model",
        "gpt-6.1-sol",
        "--effort",
        "high",
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "launched"
    assert rec["kind"] == "codex"
    assert rec["baton_prompt"] == f"$baton {env_box['tier1'].resolve()}"
    calls = env_box["calls"]()
    start = calls[3]
    assert start[start.index("--") + 1 :] == [
        "--dangerously-bypass-approvals-and-sandbox",
        "-m",
        "gpt-6.1-sol",
        "-c",
        'model_reasoning_effort="high"',
    ]
    prompt = calls[4]
    assert prompt == ["agent", "prompt", rec["successor_agent_name"], f"$baton {env_box['tier1'].resolve()}"]


def test_agent_not_ready_fails_closed_without_retry_or_closing_panes(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"FAKE_START_FAIL": "1", "FAKE_START_FAIL_CODE": "agent_not_ready"},
    )
    assert r.returncode == hh.EXIT_ERROR, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "failed"
    assert rec["failed_stage"] == "agent_start"
    assert rec["error"]["code"] == "agent_not_ready"
    assert rec["predecessor_preserved"] is True
    assert rec["successor_tab_id"] == "w1:t9"
    assert rec["successor_pane_id"] == "w1:p9"
    calls = env_box["calls"]()
    # Exactly one start attempt, zero prompt attempts, zero closes
    assert [c[:2] for c in calls] == [
        ["pane", "current"],
        ["pane", "process-info"],
        ["tab", "create"],
        ["agent", "start"],
    ]


@pytest.mark.parametrize(
    "code,expect_uncertain",
    [
        ("agent_blocked", False),
        ("agent_not_found", False),
        ("agent_not_ready", False),
        ("agent_prompt_stalled", True),
        ("agent_prompt_failed", True),
        ("timeout", True),
        ("unexpected_daemon_error", True),
    ],
)
def test_agent_prompt_failures_do_not_retry_or_close_predecessor(env_box, code, expect_uncertain):
    """Round 3 MEDIUM #2 regression: only known pre-submission refusals record certain non-delivery;
    ambiguous server-side completion errors (`agent_prompt_failed`, lowercase `timeout`,
    `agent_prompt_stalled`, unknown codes) set prompt_delivery_uncertain=True with a single attempt."""
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"FAKE_PROMPT_FAIL": "1", "FAKE_PROMPT_FAIL_CODE": code},
    )
    assert r.returncode == hh.EXIT_ERROR, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "failed"
    assert rec["failed_stage"] == "agent_prompt"
    assert rec["error"]["code"] == code
    assert bool(rec.get("prompt_delivery_uncertain")) is expect_uncertain
    assert rec["predecessor_preserved"] is True
    calls = env_box["calls"]()
    assert [c[:2] for c in calls] == [
        ["pane", "current"],
        ["pane", "process-info"],
        ["tab", "create"],
        ["agent", "start"],
        ["agent", "prompt"],
    ]


@pytest.mark.parametrize(
    "overrides",
    [
        {"FAKE_PROMPT_RAW_JSON": "{}"},
        {"FAKE_PROMPT_RAW_JSON": json.dumps({"id": "req-1", "result": {"submitted": True}})},
        {"FAKE_PROMPT_RAW_JSON": json.dumps({"id": "req-1", "result": {"type": "agent_info", "agent": {"name": "x", "pane_id": "w1:p9"}}})},
        {"FAKE_PROMPT_AGENT_NAME": "wrong-agent"},
        {"FAKE_PROMPT_PANE_ID": "w1:p999"},
    ],
)
def test_agent_prompt_malformed_or_mismatched_exit0_envelope_fails_closed(env_box, overrides):
    """Round 3 MEDIUM #1 regression: exit-0 empty `{}` or missing/unrelated/mismatched `agent_prompted`
    result must NEVER record `status='launched'`; must fail closed with `prompt_delivery_uncertain=True`."""
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--name",
        "succ-verify-1",
        env_overrides=overrides,
    )
    assert r.returncode == hh.EXIT_ERROR, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "failed"
    assert rec["failed_stage"] == "agent_prompt"
    assert rec["error"]["code"] == "invalid_agent_prompt_response"
    assert rec["prompt_delivery_uncertain"] is True
    assert rec["predecessor_preserved"] is True
    persisted = json.loads(Path(rec["record_path"]).read_text(encoding="utf-8"))
    assert persisted["status"] == "failed"
    assert persisted["prompt_delivery_uncertain"] is True
    assert sum(1 for c in env_box["calls"]() if c[:2] == ["agent", "prompt"]) == 1


@pytest.mark.parametrize(
    "overrides,expected_code",
    [
        ({"FAKE_PROMPT_OVERSIZED": "1"}, "OVERSIZED_RESPONSE"),
        ({"FAKE_PROMPT_NON_JSON": "not json secret_token=ghp_1234567890abcdef1234567890"}, "UNPARSEABLE_OUTPUT"),
        ({"FAKE_PROMPT_SLEEP": "2.5"}, "TIMEOUT"),
    ],
)
def test_agent_prompt_unknown_outcomes_mark_uncertain_and_never_leak_raw_stdout(env_box, overrides, expected_code):
    """HIGH #1 + MEDIUM #5 regression: oversized, non-JSON, and subprocess-timed-out prompt
    responses all derive prompt_delivery_uncertain=True from outcome=='unknown' without retrying."""
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--prompt-timeout",
        "1000",
        env_overrides=overrides,
    )
    assert r.returncode == hh.EXIT_ERROR, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "failed"
    assert rec["failed_stage"] == "agent_prompt"
    assert rec["error"]["code"] == expected_code
    assert rec["error"]["detail"]["outcome"] == "unknown"
    assert rec["prompt_delivery_uncertain"] is True
    assert "ghp_1234567890abcdef1234567890" not in r.stdout
    assert "not json" not in rec["error"]["detail"]["stderr_tail"]
    # Exactly one prompt attempt (no retry)
    assert sum(1 for c in env_box["calls"]() if c[:2] == ["agent", "prompt"]) == 1


def test_tab_create_returning_predecessor_pane_is_refused_before_agent_start(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"FAKE_NEW_PANE_ID": "w1:p1"},
    )
    assert r.returncode == hh.EXIT_ERROR
    rec = json.loads(r.stdout)
    assert rec["status"] == "failed"
    assert rec["failed_stage"] == "tab_create"
    assert rec["error"]["code"] == "successor_equals_predecessor"
    assert [c[:2] for c in env_box["calls"]()] == [
        ["pane", "current"],
        ["pane", "process-info"],
        ["tab", "create"],
    ]


def test_lockfile_contention_refuses_keeps_lock_inode_untouched_and_stale_meta_recovers(env_box):
    """LOW #7 regression: lock inode stays 0 bytes (untouched advisory flock); metadata lives
    atomically in sibling `.meta.json`."""
    locks_dir = env_box["state_dir"] / "locks"
    locks_dir.mkdir(parents=True)
    lock_path = locks_dir / "w1_p1.lock"
    meta_path = locks_dir / "w1_p1.meta.json"
    meta_path.write_text(json.dumps({"pid": os.getpid(), "pane_id": "w1:p1", "acquired_at": "2026-11-25T00:00:00Z"}), encoding="utf-8")

    # Active flock held by another fd -> refused before tab create
    with lock_path.open("a+b") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            r_busy = env_box["run"](
                "--checkpoint",
                str(env_box["checkpoint"]),
                "--tier1",
                str(env_box["tier1"]),
            )
            assert r_busy.returncode == hh.EXIT_REFUSED, r_busy.stdout + r_busy.stderr
            data = json.loads(r_busy.stdout)
            assert data["code"] == "handoff_in_progress"
            assert f"pid={os.getpid()}" in data["reason"]
            assert [c[:2] for c in env_box["calls"]()] == [["pane", "current"], ["pane", "process-info"]]
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    # Stale sibling `.meta.json` from a dead PID (flock free) -> recovers cleanly; `.lock` stays empty
    meta_path.write_text(json.dumps({"pid": 99_999_999, "pane_id": "w1:p1"}) + "\n", encoding="utf-8")
    r_rec = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
    )
    assert r_rec.returncode == hh.EXIT_OK, r_rec.stdout + r_rec.stderr
    rec = json.loads(r_rec.stdout)
    assert rec["status"] == "launched"
    assert rec["stale_lock_recovered"] is True
    assert lock_path.stat().st_size == 0
    assert stat.S_IMODE(meta_path.stat().st_mode) == 0o600


def test_dry_run_validates_without_mutating_herdr_or_writing_state(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--dry-run",
        "--json",
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    plan = json.loads(r.stdout)
    assert plan["status"] == "dry-run"
    assert plan["predecessor_pane_id"] == "w1:p1"
    assert plan["predecessor_shell_pid"] == os.getpid()
    assert plan["workspace_id"] == "w1"
    assert plan["head"] == env_box["head"]
    assert plan["planned_commands"]["tab_create"][1:3] == ["tab", "create"]
    assert plan["planned_commands"]["agent_start"][1:3] == ["agent", "start"]
    assert plan["planned_commands"]["agent_prompt"][1:3] == ["agent", "prompt"]
    assert "--timeout" not in plan["planned_commands"]["agent_prompt"]
    assert [c[:2] for c in env_box["calls"]()] == [["pane", "current"], ["pane", "process-info"]]
    assert not env_box["state_dir"].exists()


def test_status_inspects_saved_record_without_herdr_calls_and_rejects_symlinks(env_box):
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
    )
    assert r.returncode == hh.EXIT_OK
    rec = json.loads(r.stdout)
    env_box["fake_log"].unlink()

    # --status works even with PASEO_AGENT_ID set and HERDR_ENV unset, with zero herdr calls
    r_stat = env_box["run"](
        "--status",
        rec["record_path"],
        env_overrides={"PASEO_AGENT_ID": "22222222-2222-4222-8222-222222222222", "HERDR_ENV": None},
    )
    assert r_stat.returncode == hh.EXIT_OK, r_stat.stdout + r_stat.stderr
    assert json.loads(r_stat.stdout) == rec
    assert env_box["calls"]() == []

    # Symlink record is refused (O_NOFOLLOW)
    sym = env_box["tmp"] / "symlink-record.json"
    sym.symlink_to(rec["record_path"])
    r_sym = env_box["run"]("--status", str(sym))
    assert r_sym.returncode == hh.EXIT_USAGE and json.loads(r_sym.stdout)["code"] == "symlink_refused"

    # Combining --status with --checkpoint is a usage error
    r_combo = env_box["run"]("--status", rec["record_path"], "--checkpoint", str(env_box["checkpoint"]))
    assert r_combo.returncode == hh.EXIT_USAGE


def test_non_repo_cwd_records_null_head(env_box):
    plain_dir = env_box["tmp"] / "plain-non-repo"
    plain_dir.mkdir()
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--cwd",
        str(plain_dir),
        cwd=plain_dir,
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    rec = json.loads(r.stdout)
    assert rec["status"] == "launched"
    assert rec["head"] is None


def test_secret_redaction_scrubs_tokens_before_clipping_across_huge_stderr(env_box):
    """MEDIUM #5 regression: credentials are scrubbed BEFORE clipping so a secret whose
    identifying prefix precedes a long tail never survives truncation."""
    dirty_msg = (
        "auth failed for https://alice:hunter2@example.com "
        "token=ghp_1234567890abcdef1234567890 Bearer supersecrettoken99 "
        "api_key=my_secret_key_val Set-Cookie: session=topsecretcookie"
    )
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={
            "FAKE_START_FAIL": "1",
            "FAKE_START_FAIL_CODE": "agent_start_failed",
            "FAKE_START_FAIL_MSG": dirty_msg,
        },
    )
    assert r.returncode == hh.EXIT_ERROR
    combined = r.stdout + r.stderr + Path(json.loads(r.stdout)["record_path"]).read_text(encoding="utf-8")
    for secret in ("hunter2", "ghp_1234567890abcdef1234567890", "supersecrettoken99", "my_secret_key_val", "topsecretcookie"):
        assert secret not in combined
    assert "[redacted]" in combined

    # Split-boundary test: `password=` followed by >64 KiB value with a unique marker at the end
    huge_secret_value = "a" * 70_000 + "END_OF_SECRET_MARKER_999"
    r2 = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        env_overrides={"FAKE_START_HUGE_STDERR": f"password={huge_secret_value}\n"},
    )
    assert r2.returncode == hh.EXIT_ERROR
    combined2 = r2.stdout + r2.stderr + Path(json.loads(r2.stdout)["record_path"]).read_text(encoding="utf-8")
    assert "END_OF_SECRET_MARKER_999" not in combined2
    assert "[redacted]" in combined2


# ---------------------------------------------------------------------------
# Issue #1083: Herdr successor claim rebinding tests (hermetic temp ADE_STATE_DIR)
# ---------------------------------------------------------------------------


def _make_claim_in(
    claims_state: Path,
    *,
    claim_id: str,
    path: Path,
    owner_session: str | None = None,
    owner_record: str | None = None,
    owner_agent: str = "",
    allow: tuple[str, ...] = (),
    state: str = "active",
    expires_at: str | None = "2099-01-01T00:00:00Z",
) -> Path:
    """Create a schema-v1 ade_claims JSON file inside a temp ADE_STATE_DIR."""
    claims_dir = claims_state / "claims"
    claims_dir.mkdir(parents=True, exist_ok=True)
    claim = {
        "v": 1,
        "id": claim_id,
        "path": str(path.resolve()),
        "repo_origin": "github.com/example/repo",
        "branch": "feat/test",
        "base_sha": "0" * 40,
        "owner": {
            "record": owner_record,
            "session": owner_session,
            "agent": owner_agent,
            "model": "",
        },
        "lead": None,
        "allow": list(allow),
        "role": "worker",
        "purpose": "test",
        "created_at": "2026-11-29T00:00:00Z",
        "created_by": "test",
        "state": state,
        "released_at": "2026-11-29T01:00:00Z" if state != "active" else None,
        "inherited_dirt_patch": None,
        "expires_at": expires_at,
    }
    target = claims_dir / f"{claim_id}.json"
    target.write_text(json.dumps(claim, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def _read_claim(claims_state: Path, claim_id: str) -> dict:
    return json.loads((claims_state / "claims" / f"{claim_id}.json").read_text(encoding="utf-8"))


def _launch_as_predecessor(env_box, claims_state: Path, *, env_overrides: dict[str, str | None] | None = None, extra_args: tuple[str, ...] = ()) -> dict:
    overrides: dict[str, str | None] = {
        "ADE_STATE_DIR": str(claims_state),
        "CLAUDE_CODE_SESSION_ID": "pred-sess-1111",
        "CLAUDE_PID": None,
        "CODEX_THREAD_ID": None,
        "ADE_CLAIM_ID": None,
    }
    if env_overrides:
        overrides.update(env_overrides)
    r = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        *extra_args,
        env_overrides=overrides,
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    return json.loads(r.stdout)


def _successor_env(claims_state: Path, *, pane_id: str = "w1:p9", tab_id: str = "w1:t9", ws_id: str = "w1", extra: dict[str, str | None] | None = None) -> dict[str, str | None]:
    env: dict[str, str | None] = {
        "ADE_STATE_DIR": str(claims_state),
        "HERDR_ENV": "1",
        "HERDR_PANE_ID": pane_id,
        "HERDR_WORKSPACE_ID": ws_id,
        "FAKE_LIVE_PANE_ID": pane_id,
        "FAKE_LIVE_TAB_ID": tab_id,
        "FAKE_LIVE_WS_ID": ws_id,
        "CLAUDE_CODE_SESSION_ID": "succ-sess-2222",
        "CLAUDE_PID": None,
        "CODEX_THREAD_ID": None,
        "ADE_CLAIM_ID": None,
    }
    if extra:
        env.update(extra)
    return env


def test_launch_records_predecessor_session_and_active_claims_snapshot(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    wt_extra = env_box["tmp"] / "wt-extra"
    wt_extra.mkdir()
    wt_other = env_box["tmp"] / "wt-other"
    wt_other.mkdir()
    wt_rel = env_box["tmp"] / "wt-rel"
    wt_rel.mkdir()
    wt_exp = env_box["tmp"] / "wt-exp"
    wt_exp.mkdir()

    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    _make_claim_in(claims_state, claim_id="wt-extra", path=wt_extra, owner_session="pred-sess-1111", owner_agent="claude")
    _make_claim_in(claims_state, claim_id="wt-other", path=wt_other, owner_session="other-sess-9999")
    _make_claim_in(claims_state, claim_id="wt-rel", path=wt_rel, owner_session="pred-sess-1111", state="released")
    _make_claim_in(claims_state, claim_id="wt-exp", path=wt_exp, owner_session="pred-sess-1111", expires_at="2020-01-01T00:00:00Z")

    rec = _launch_as_predecessor(env_box, claims_state)
    assert rec["predecessor_session_id"] == "pred-sess-1111"
    assert rec["predecessor_claims"] == ["wt-extra", "wt-main"]


def test_rebind_claims_happy_path_transfers_active_claims_and_is_idempotent(env_box):
    import ade_claims

    claims_state = env_box["tmp"] / "ade-state"
    wt_extra = env_box["tmp"] / "wt-extra"
    wt_extra.mkdir()
    wt_other = env_box["tmp"] / "wt-other"
    wt_other.mkdir()
    wt_allow = env_box["tmp"] / "wt-allow"
    wt_allow.mkdir()
    wt_rel = env_box["tmp"] / "wt-rel"
    wt_rel.mkdir()
    wt_exp = env_box["tmp"] / "wt-exp"
    wt_exp.mkdir()

    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111", owner_record="pred-rec-old")
    _make_claim_in(claims_state, claim_id="wt-extra", path=wt_extra, owner_session="pred-sess-1111", owner_agent="claude")
    _make_claim_in(claims_state, claim_id="wt-other", path=wt_other, owner_session="other-sess-9999")
    _make_claim_in(claims_state, claim_id="wt-allow", path=wt_allow, owner_session="other-sess-9999", allow=("pred-sess-1111",))
    _make_claim_in(claims_state, claim_id="wt-rel", path=wt_rel, owner_session="pred-sess-1111", state="released")
    _make_claim_in(claims_state, claim_id="wt-exp", path=wt_exp, owner_session="pred-sess-1111", expires_at="2020-01-01T00:00:00Z")

    rec = _launch_as_predecessor(env_box, claims_state, extra_args=("--model", "claude-opus-5-5"))

    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--tier1",
        str(env_box["tier1"]),
        "--json",
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    out = json.loads(r.stdout)
    assert out["status"] == "rebound"
    assert out["handoff_id"] == rec["handoff_id"]
    assert out["successor_pane_id"] == "w1:p9"
    assert out["successor_session_id"] == "succ-sess-2222"
    assert out["rebound"] == ["wt-extra", "wt-main"]
    assert out["rebound_claims"] == ["wt-extra", "wt-main"]
    assert out["already_owned"] == []
    assert out["claims_not_rebound"] == []

    for cid in ("wt-main", "wt-extra"):
        c = _read_claim(claims_state, cid)
        assert c["state"] == "active"
        assert c["owner"]["session"] == "succ-sess-2222"
        assert c["owner"]["record"] is None
        assert c["owner"]["agent"] == "claude"
        assert c["owner"]["model"] == "claude-opus-5-5"
        assert any(
            "rebound from pred-sess-1111 to succ-sess-2222 by herdr-handoff " + rec["handoff_id"] in h
            for h in c.get("history", [])
        )
        assert ade_claims.is_mine(c, "succ-sess-2222") is True
        assert ade_claims.is_mine(c, "pred-sess-1111") is False
        assert ade_claims.is_mine(c, "pred-rec-old") is False

    # Untouched: third-party, allow-only, released, expired
    assert _read_claim(claims_state, "wt-other")["owner"]["session"] == "other-sess-9999"
    assert _read_claim(claims_state, "wt-allow")["owner"]["session"] == "other-sess-9999"
    assert _read_claim(claims_state, "wt-rel")["state"] == "released"
    assert _read_claim(claims_state, "wt-rel")["owner"]["session"] == "pred-sess-1111"
    assert _read_claim(claims_state, "wt-exp")["owner"]["session"] == "pred-sess-1111"

    # Handoff record stays status='launched', 0o600, and records rebound_claims
    record_path = Path(rec["record_path"])
    assert stat.S_IMODE(record_path.stat().st_mode) == 0o600
    saved = json.loads(record_path.read_text(encoding="utf-8"))
    assert saved["status"] == "launched"
    assert saved["rebound_claims"] == ["wt-extra", "wt-main"]
    assert saved["claims_not_rebound"] == []
    assert saved["successor_session_id"] == "succ-sess-2222"
    assert saved["ownership_confirmed"] is True

    # Idempotent re-run by the same successor
    r2 = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r2.returncode == hh.EXIT_OK, r2.stdout + r2.stderr
    out2 = json.loads(r2.stdout)
    assert out2["status"] == "rebound"
    assert out2["rebound"] == []
    assert out2["already_owned"] == ["wt-extra", "wt-main"]
    assert out2["rebound_claims"] == ["wt-extra", "wt-main"]
    assert out2["claims_not_rebound"] == []


def test_rebind_claims_requires_ownership_confirmation_before_herdr_calls(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    rec = _launch_as_predecessor(env_box, claims_state)
    env_box["fake_log"].unlink()

    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_REFUSED, r.stdout + r.stderr
    data = json.loads(r.stdout)
    assert data["status"] == "refused"
    assert data["code"] == "ownership_unconfirmed"
    assert env_box["calls"]() == []
    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == "pred-sess-1111"


def test_rebind_claims_refuses_paseo_wrong_pane_unverified_tree_and_tier1_mismatch(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    rec = _launch_as_predecessor(env_box, claims_state)
    env_box["fake_log"].unlink()

    # Paseo mode always wins
    r_paseo = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state, extra={"PASEO_AGENT_ID": "11111111-1111-4111-8111-111111111111"}),
    )
    assert r_paseo.returncode == hh.EXIT_REFUSED
    assert json.loads(r_paseo.stdout)["code"] == "paseo_mode_active"
    assert env_box["calls"]() == []

    # Calling from predecessor pane (w1:p1) or third pane (w1:p77)
    for bad_pane in ("w1:p1", "w1:p77"):
        r_pane = env_box["run"](
            "--rebind-claims",
            rec["record_path"],
            "--confirm-ownership",
            env_overrides=_successor_env(claims_state, pane_id=bad_pane),
        )
        assert r_pane.returncode == hh.EXIT_REFUSED, r_pane.stdout + r_pane.stderr
        assert json.loads(r_pane.stdout)["code"] == "successor_pane_mismatch"

    # Workspace mismatch
    r_ws = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state, ws_id="w9"),
    )
    assert r_ws.returncode == hh.EXIT_REFUSED
    assert json.loads(r_ws.stdout)["code"] == "successor_workspace_mismatch"

    # Unrelated shell_pid (not in caller OS ancestor chain)
    unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        r_pid = env_box["run"](
            "--rebind-claims",
            rec["record_path"],
            "--confirm-ownership",
            env_overrides=_successor_env(claims_state, extra={"FAKE_SHELL_PID": str(unrelated.pid)}),
        )
        assert r_pid.returncode == hh.EXIT_REFUSED
        assert json.loads(r_pid.stdout)["code"] == "caller_not_in_pane"
    finally:
        unrelated.terminate()
        unrelated.wait(timeout=5)

    # Mismatched --tier1
    other_tier1 = env_box["repo"] / "OTHER_SESSION_LOG.md"
    other_tier1.write_text("# Other\n", encoding="utf-8")
    r_t1 = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--tier1",
        str(other_tier1),
        env_overrides=_successor_env(claims_state),
    )
    assert r_t1.returncode == hh.EXIT_REFUSED
    assert json.loads(r_t1.stdout)["code"] == "tier1_mismatch"

    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == "pred-sess-1111"


def test_rebind_claims_refuses_unlaunched_forged_outside_state_dir_and_symlink_records(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    rec = _launch_as_predecessor(env_box, claims_state)
    record_path = Path(rec["record_path"])

    # 1. Forged copy outside state_dir
    forged_outside = env_box["tmp"] / record_path.name
    forged_outside.write_text(record_path.read_text(encoding="utf-8"), encoding="utf-8")
    r_out = env_box["run"](
        "--rebind-claims",
        str(forged_outside),
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r_out.returncode == hh.EXIT_REFUSED
    assert json.loads(r_out.stdout)["code"] == "record_outside_state_dir"

    # 2. Bad filename inside state_dir
    bad_name = env_box["state_dir"] / "custom.json"
    bad_name.write_text(record_path.read_text(encoding="utf-8"), encoding="utf-8")
    r_name = env_box["run"](
        "--rebind-claims",
        str(bad_name),
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r_name.returncode == hh.EXIT_REFUSED
    assert json.loads(r_name.stdout)["code"] == "record_outside_state_dir"

    # 3. Symlink inside state_dir
    sym_path = env_box["state_dir"] / "handoff-aaaaaaaaaaaaaaaa.json"
    sym_path.symlink_to(record_path)
    r_sym = env_box["run"](
        "--rebind-claims",
        str(sym_path),
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r_sym.returncode == hh.EXIT_USAGE
    assert json.loads(r_sym.stdout)["code"] == "symlink_refused"

    # 4. Failed / launching record
    for bad_status in ("failed", "launching", "dry-run"):
        bad_rec = dict(rec)
        bad_rec["status"] = bad_status
        bad_rec_path = env_box["state_dir"] / "handoff-bbbbbbbbbbbbbbbb.json"
        bad_rec_path.write_text(json.dumps(bad_rec), encoding="utf-8")
        r_st = env_box["run"](
            "--rebind-claims",
            str(bad_rec_path),
            "--confirm-ownership",
            env_overrides=_successor_env(claims_state),
        )
        assert r_st.returncode == hh.EXIT_REFUSED
        assert json.loads(r_st.stdout)["code"] == "record_not_launched"

    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == "pred-sess-1111"


def test_rebind_claims_refuses_stale_inherited_session_and_supports_claude_registry_and_codex(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    rec = _launch_as_predecessor(env_box, claims_state)

    # Stale inherited CLAUDE_CODE_SESSION_ID matching predecessor is refused
    r_same = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state, extra={"CLAUDE_CODE_SESSION_ID": "pred-sess-1111"}),
    )
    assert r_same.returncode == hh.EXIT_REFUSED
    assert json.loads(r_same.stdout)["code"] == "successor_equals_predecessor_session"
    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == "pred-sess-1111"

    # Claude registry overrides stale inherited CLAUDE_CODE_SESSION_ID
    claude_cfg = env_box["tmp"] / "claude-cfg"
    sessions_dir = claude_cfg / "sessions"
    sessions_dir.mkdir(parents=True)
    reg_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    (sessions_dir / f"{os.getpid()}.json").write_text(
        json.dumps({"pid": os.getpid(), "sessionId": reg_uuid}),
        encoding="utf-8",
    )
    r_reg = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(
            claims_state,
            extra={
                "CLAUDE_CODE_SESSION_ID": "pred-sess-1111",
                "CLAUDE_PID": str(os.getpid()),
                "CLAUDE_CONFIG_DIR": str(claude_cfg),
            },
        ),
    )
    assert r_reg.returncode == hh.EXIT_OK, r_reg.stdout + r_reg.stderr
    assert json.loads(r_reg.stdout)["successor_session_id"] == reg_uuid
    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == reg_uuid

    # Codex successor auto-detects CODEX_THREAD_ID
    claims_state_cx = env_box["tmp"] / "ade-state-codex"
    _make_claim_in(claims_state_cx, claim_id="wt-codex", path=env_box["repo"], owner_session="pred-codex-1")
    rec_cx = _launch_as_predecessor(
        env_box,
        claims_state_cx,
        extra_args=("--kind", "codex"),
        env_overrides={"CLAUDE_CODE_SESSION_ID": None, "CODEX_THREAD_ID": "pred-codex-1"},
    )
    r_cx = env_box["run"](
        "--rebind-claims",
        rec_cx["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(
            claims_state_cx,
            extra={"CLAUDE_CODE_SESSION_ID": None, "CODEX_THREAD_ID": "succ-codex-2"},
        ),
    )
    assert r_cx.returncode == hh.EXIT_OK, r_cx.stdout + r_cx.stderr
    c_cx = _read_claim(claims_state_cx, "wt-codex")
    assert c_cx["owner"]["session"] == "succ-codex-2"
    assert c_cx["owner"]["agent"] == "codex"


def test_rebind_claims_reports_third_party_takeover_conflict_without_stealing(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    wt_extra = env_box["tmp"] / "wt-extra"
    wt_extra.mkdir()
    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    _make_claim_in(claims_state, claim_id="wt-extra", path=wt_extra, owner_session="pred-sess-1111")

    rec = _launch_as_predecessor(env_box, claims_state)

    # Simulate third-party takeover of wt-extra between launch and rebind
    _make_claim_in(claims_state, claim_id="wt-extra", path=wt_extra, owner_session="other-sess-9999")

    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_REFUSED, r.stdout + r.stderr
    out = json.loads(r.stdout)
    assert out["status"] == "conflict"
    assert out["code"] == "claims_not_rebound"
    assert out["rebound"] == ["wt-main"]
    assert out["rebound_claims"] == ["wt-main"]
    assert out["claims_not_rebound"] == [{"id": "wt-extra", "owner": "other-sess-9999"}]

    # wt-main rebound; wt-extra NOT stolen
    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == "succ-sess-2222"
    assert _read_claim(claims_state, "wt-extra")["owner"]["session"] == "other-sess-9999"

    saved = json.loads(Path(rec["record_path"]).read_text(encoding="utf-8"))
    assert saved["rebound_claims"] == ["wt-main"]
    assert saved["claims_not_rebound"] == [{"id": "wt-extra", "owner": "other-sess-9999"}]


def test_rebind_claims_dry_run_previews_without_mutating_claims_or_record(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    claim_path = _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    rec = _launch_as_predecessor(env_box, claims_state)
    record_path = Path(rec["record_path"])

    claim_before = claim_path.read_bytes()
    record_before = record_path.read_bytes()

    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--dry-run",
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    out = json.loads(r.stdout)
    assert out["status"] == "dry-run"
    assert out["would_rebind"] == ["wt-main"]
    assert out["claims_not_rebound"] == []
    assert claim_path.read_bytes() == claim_before
    assert record_path.read_bytes() == record_before


def test_rebind_claims_legacy_record_scopes_predecessor_session_to_cwd_and_rejects_override_mismatch(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    wt_other = env_box["tmp"] / "wt-unrelated"
    wt_other.mkdir()
    _make_claim_in(claims_state, claim_id="wt-cwd", path=env_box["repo"], owner_session="pred-legacy-1")
    _make_claim_in(claims_state, claim_id="wt-unrelated", path=wt_other, owner_session="pred-legacy-1")

    # Launch with no predecessor identity in env (simulates legacy record)
    rec = _launch_as_predecessor(
        env_box,
        claims_state,
        env_overrides={"CLAUDE_CODE_SESSION_ID": None, "CODEX_THREAD_ID": None, "ADE_CLAIM_ID": None},
    )
    # Strip new fields to simulate pre-1083 record on disk
    record_path = Path(rec["record_path"])
    legacy = json.loads(record_path.read_text(encoding="utf-8"))
    for k in ("predecessor_session_id", "predecessor_claim_id", "predecessor_claims", "predecessor_claim_owners"):
        legacy.pop(k, None)
    record_path.write_text(json.dumps(legacy, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Without --predecessor-session -> refused
    r_missing = env_box["run"](
        "--rebind-claims",
        str(record_path),
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r_missing.returncode == hh.EXIT_REFUSED
    assert json.loads(r_missing.stdout)["code"] == "missing_predecessor_identity"

    # With --predecessor-session -> rebinds ONLY the cwd claim, never unrelated worktrees
    r_ok = env_box["run"](
        "--rebind-claims",
        str(record_path),
        "--confirm-ownership",
        "--predecessor-session",
        "pred-legacy-1",
        env_overrides=_successor_env(claims_state),
    )
    assert r_ok.returncode == hh.EXIT_OK, r_ok.stdout + r_ok.stderr
    assert json.loads(r_ok.stdout)["rebound"] == ["wt-cwd"]
    assert _read_claim(claims_state, "wt-cwd")["owner"]["session"] == "succ-sess-2222"
    assert _read_claim(claims_state, "wt-unrelated")["owner"]["session"] == "pred-legacy-1"

    # Recorded predecessor_session_id rejects conflicting --predecessor-session override
    rec2 = _launch_as_predecessor(env_box, claims_state)
    r_mismatch = env_box["run"](
        "--rebind-claims",
        rec2["record_path"],
        "--confirm-ownership",
        "--predecessor-session",
        "different-session-99",
        env_overrides=_successor_env(claims_state),
    )
    assert r_mismatch.returncode == hh.EXIT_REFUSED
    assert json.loads(r_mismatch.stdout)["code"] == "predecessor_identity_mismatch"


def test_rebind_claims_ade_claim_id_cas_rebinds_and_refuses_mutated_owner(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    _make_claim_in(claims_state, claim_id="wt-by-id", path=env_box["repo"], owner_agent="codex")

    rec = _launch_as_predecessor(
        env_box,
        claims_state,
        env_overrides={"CLAUDE_CODE_SESSION_ID": None, "ADE_CLAIM_ID": "wt-by-id"},
    )
    assert rec["predecessor_claim_id"] == "wt-by-id"
    assert rec["predecessor_claims"] == ["wt-by-id"]

    # If owner changed to a third party before rebind, CAS refuses to steal it
    _make_claim_in(claims_state, claim_id="wt-by-id", path=env_box["repo"], owner_session="other-sess-9999")
    r_conflict = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--owner-session",
        "succ-sess-2222",
        env_overrides=_successor_env(claims_state, extra={"CLAUDE_CODE_SESSION_ID": None}),
    )
    assert r_conflict.returncode == hh.EXIT_REFUSED
    assert json.loads(r_conflict.stdout)["code"] == "claims_not_rebound"
    assert _read_claim(claims_state, "wt-by-id")["owner"]["session"] == "other-sess-9999"

    # Restore original launch-time owner and rebind cleanly
    _make_claim_in(claims_state, claim_id="wt-by-id", path=env_box["repo"], owner_agent="codex")
    r_ok = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--owner-session",
        "succ-sess-2222",
        env_overrides=_successor_env(claims_state, extra={"CLAUDE_CODE_SESSION_ID": None}),
    )
    assert r_ok.returncode == hh.EXIT_OK, r_ok.stdout + r_ok.stderr
    assert json.loads(r_ok.stdout)["rebound"] == ["wt-by-id"]
    assert _read_claim(claims_state, "wt-by-id")["owner"]["session"] == "succ-sess-2222"


def test_rebind_claims_invalid_flag_combinations_rejected(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    rec = _launch_as_predecessor(env_box, claims_state)

    r1 = env_box["run"](
        "--checkpoint",
        str(env_box["checkpoint"]),
        "--tier1",
        str(env_box["tier1"]),
        "--confirm-ownership",
    )
    assert r1.returncode == hh.EXIT_USAGE

    r2 = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--status",
        rec["record_path"],
        "--confirm-ownership",
    )
    assert r2.returncode == hh.EXIT_USAGE

    r3 = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--owner-session",
        "bad session",
        env_overrides=_successor_env(claims_state),
    )
    assert r3.returncode == hh.EXIT_USAGE
    assert json.loads(r3.stdout)["code"] == "invalid_session_id"


def test_rebind_claims_end_to_end_with_real_ade_claims_guard(env_box, monkeypatch):
    """End-to-end check against real ade_claims.guard_argv: before rebind the successor is refused
    (exit 77) and predecessor is allowed; after --rebind-claims the successor is allowed and
    predecessor is refused, without modifying ade_claims.py."""
    import ade_claims

    claims_state = env_box["tmp"] / "ade-state"
    monkeypatch.setenv("ADE_STATE_DIR", str(claims_state))
    claim = ade_claims.make_claim(
        id="wt-real-1",
        path=env_box["repo"],
        branch="main",
        base_sha=env_box["head"],
        owner_session="pred-sess-1111",
    )
    ade_claims.create_claim(claim, pointer_for=env_box["repo"])

    pred_guard_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(env_box["tmp"] / "home"),
        "ADE_STATE_DIR": str(claims_state),
        "ACP_RUN_AGENT": "1",
        "CLAUDE_CODE_SESSION_ID": "pred-sess-1111",
    }
    succ_guard_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(env_box["tmp"] / "home"),
        "ADE_STATE_DIR": str(claims_state),
        "ACP_RUN_AGENT": "1",
        "CLAUDE_CODE_SESSION_ID": "succ-sess-2222",
    }

    # Before rebind: predecessor allowed, successor refused (77)
    assert ade_claims.guard_argv(["commit", "-m", "test"], env=pred_guard_env, cwd=str(env_box["repo"])) == 0
    assert ade_claims.guard_argv(["commit", "-m", "test"], env=succ_guard_env, cwd=str(env_box["repo"])) == ade_claims.EXIT_REFUSED

    rec = _launch_as_predecessor(env_box, claims_state)
    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    assert json.loads(r.stdout)["rebound"] == ["wt-real-1"]

    # After rebind: successor allowed, predecessor refused (77)
    assert ade_claims.guard_argv(["commit", "-m", "test"], env=succ_guard_env, cwd=str(env_box["repo"])) == 0
    assert ade_claims.guard_argv(["commit", "-m", "test"], env=pred_guard_env, cwd=str(env_box["repo"])) == ade_claims.EXIT_REFUSED


def test_rebind_claims_refuses_renamed_record_mismatched_handoff_id(env_box):
    claims_state = env_box["tmp"] / "ade-state"
    _make_claim_in(claims_state, claim_id="wt-main", path=env_box["repo"], owner_session="pred-sess-1111")
    rec = _launch_as_predecessor(env_box, claims_state)
    renamed = env_box["state_dir"] / "handoff-cccccccccccccccc.json"
    renamed.write_text(Path(rec["record_path"]).read_text(encoding="utf-8"), encoding="utf-8")

    r = env_box["run"](
        "--rebind-claims",
        str(renamed),
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_USAGE
    assert json.loads(r.stdout)["code"] == "invalid_record"
    assert _read_claim(claims_state, "wt-main")["owner"]["session"] == "pred-sess-1111"


def test_rebind_claims_ade_claim_id_matches_additional_worktrees_owned_via_owner_session(env_box):
    """PR #1540 review 4973240919: when predecessor has ADE_CLAIM_ID set and creates additional
    worktrees via bin/ade-new-worktree, their claims record owner.session == pred_claim_id.
    Both launch snapshot and rebind must include them (while never treating allow as ownership)."""
    claims_state = env_box["tmp"] / "ade-state"
    wt_second = env_box["tmp"] / "wt-second"
    wt_second.mkdir()
    wt_record = env_box["tmp"] / "wt-record"
    wt_record.mkdir()
    wt_allow = env_box["tmp"] / "wt-allow"
    wt_allow.mkdir()
    wt_other = env_box["tmp"] / "wt-other"
    wt_other.mkdir()

    _make_claim_in(claims_state, claim_id="wt-primary-1", path=env_box["repo"], owner_agent="codex")
    _make_claim_in(claims_state, claim_id="wt-secondary-2", path=wt_second, owner_session="wt-primary-1")
    _make_claim_in(claims_state, claim_id="wt-record-3", path=wt_record, owner_record="wt-primary-1")
    _make_claim_in(claims_state, claim_id="wt-allow-only", path=wt_allow, owner_session="other-sess-9999", allow=("wt-primary-1",))
    _make_claim_in(claims_state, claim_id="wt-other", path=wt_other, owner_session="other-sess-9999")

    rec = _launch_as_predecessor(
        env_box,
        claims_state,
        env_overrides={"CLAUDE_CODE_SESSION_ID": None, "ADE_CLAIM_ID": "wt-primary-1"},
    )
    assert rec["predecessor_claim_id"] == "wt-primary-1"
    assert rec["predecessor_claims"] == ["wt-primary-1", "wt-record-3", "wt-secondary-2"]

    # Refuses rebinding to the predecessor's own ADE_CLAIM_ID
    r_same = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        "--owner-session",
        "wt-primary-1",
        env_overrides=_successor_env(claims_state, extra={"CLAUDE_CODE_SESSION_ID": None}),
    )
    assert r_same.returncode == hh.EXIT_REFUSED
    assert json.loads(r_same.stdout)["code"] == "successor_equals_predecessor_session"

    # Rebinds primary + additional worktrees owned via owner.session / owner.record, never allow-only/other
    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(claims_state),
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    out = json.loads(r.stdout)
    assert out["rebound"] == ["wt-primary-1", "wt-record-3", "wt-secondary-2"]
    assert out["claims_not_rebound"] == []
    for cid in ("wt-primary-1", "wt-secondary-2", "wt-record-3"):
        c = _read_claim(claims_state, cid)
        assert c["owner"]["session"] == "succ-sess-2222"
        assert c["owner"]["record"] is None
    assert _read_claim(claims_state, "wt-allow-only")["owner"]["session"] == "other-sess-9999"
    assert _read_claim(claims_state, "wt-other")["owner"]["session"] == "other-sess-9999"


def test_rebind_claims_codex_guard_identity_export_and_real_hook_ref(env_box, monkeypatch):
    """PR #1540 review 4973240924: unmodified ade_claims.caller_ident() does not read CODEX_THREAD_ID,
    while hook_is_agent() recognizes CODEX_*. Rebind must report guard_identity_active=False with
    required_env/export_command for ADE_CLAIM_ID, and applying required_env must allow real
    ade_claims.hook_ref and ade_claims.guard_argv while refusing the predecessor."""
    import ade_claims

    claims_state = env_box["tmp"] / "ade-state"
    monkeypatch.setenv("ADE_STATE_DIR", str(claims_state))
    claim = ade_claims.make_claim(
        id="wt-codex-real",
        path=env_box["repo"],
        branch="main",
        base_sha=env_box["head"],
        owner_session="pred-codex-1",
    )
    ade_claims.create_claim(claim, pointer_for=env_box["repo"])

    rec = _launch_as_predecessor(
        env_box,
        claims_state,
        extra_args=("--kind", "codex"),
        env_overrides={"CLAUDE_CODE_SESSION_ID": None, "CODEX_THREAD_ID": "pred-codex-1"},
    )

    r = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(
            claims_state,
            extra={"CLAUDE_CODE_SESSION_ID": None, "CODEX_THREAD_ID": "succ-codex-2"},
        ),
    )
    assert r.returncode == hh.EXIT_OK, r.stdout + r.stderr
    out = json.loads(r.stdout)
    assert out["status"] == "rebound"
    assert out["rebound"] == ["wt-codex-real"]
    assert out["guard_identity_active"] is False
    assert out["required_env"] == {"ADE_CLAIM_ID": "succ-codex-2"}
    assert out["export_command"] == "export ADE_CLAIM_ID=succ-codex-2"
    assert "ADE_CLAIM_ID" in out["guard_warning"]
    assert "ADE_CLAIM_ID" in r.stderr

    ref_update = f"{env_box['head']} {'1' * 40} refs/heads/main\n"
    base_codex_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(env_box["tmp"] / "home"),
        "ADE_STATE_DIR": str(claims_state),
        "CODEX_THREAD_ID": "succ-codex-2",
    }
    # Without required_env, unmodified ade_claims.hook_ref refuses Codex (caller_ident is None)
    assert ade_claims.hook_ref("prepared", ref_update, env=base_codex_env, cwd=str(env_box["repo"])) == ade_claims.EXIT_REFUSED

    # Applying required_env (ADE_CLAIM_ID=succ-codex-2) allows both hook_ref and guard_argv
    active_codex_env = {**base_codex_env, **out["required_env"]}
    assert ade_claims.hook_ref("prepared", ref_update, env=active_codex_env, cwd=str(env_box["repo"])) == 0
    assert ade_claims.guard_argv(["commit", "-m", "test"], env=active_codex_env, cwd=str(env_box["repo"])) == 0

    # Predecessor is refused by both hook_ref and guard_argv
    pred_codex_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(env_box["tmp"] / "home"),
        "ADE_STATE_DIR": str(claims_state),
        "CODEX_THREAD_ID": "pred-codex-1",
        "ADE_CLAIM_ID": "pred-codex-1",
    }
    assert ade_claims.hook_ref("prepared", ref_update, env=pred_codex_env, cwd=str(env_box["repo"])) == ade_claims.EXIT_REFUSED
    assert ade_claims.guard_argv(["commit", "-m", "test"], env=pred_codex_env, cwd=str(env_box["repo"])) == ade_claims.EXIT_REFUSED

    # Once ADE_CLAIM_ID=succ-codex-2 is exported, re-running --rebind-claims reports guard_identity_active=True
    r2 = env_box["run"](
        "--rebind-claims",
        rec["record_path"],
        "--confirm-ownership",
        env_overrides=_successor_env(
            claims_state,
            extra={
                "CLAUDE_CODE_SESSION_ID": None,
                "CODEX_THREAD_ID": "succ-codex-2",
                "ADE_CLAIM_ID": "succ-codex-2",
            },
        ),
    )
    assert r2.returncode == hh.EXIT_OK, r2.stdout + r2.stderr
    out2 = json.loads(r2.stdout)
    assert out2["guard_identity_active"] is True
    assert out2["required_env"] == {}
    assert "guard_warning" not in out2



