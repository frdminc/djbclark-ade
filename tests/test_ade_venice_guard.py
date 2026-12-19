"""Tests for bin/ade_venice_guard.py and Venice launch enforcement across ade-worker-run, ade-paseo-guard, ade_self_session, and paseo-set-model."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_venice_guard as vg  # noqa: E402

LEAD_UUID = "2afbee76-762b-4fce-b27e-04f40128ad84"
DANN_UUID = "aba0d643-220c-4fa9-bfda-d1a5e4fcbf53"
WORKER_UUID = "342df0b0-a0e9-482c-8674-e4b852aef32a"
PASEO_SHIM = ROOT / "libexec" / "agent-bin" / "paseo"
WORKER_RUN = ROOT / "bin" / "ade-worker-run"
SET_MODEL = ROOT / "bin" / "paseo-set-model"

RUNNING_AS_DANN_HOST_OR_USER = (
    vg._short_hostname() in vg.DANN_HOSTS or vg._current_username() in vg.DANN_USERS
)
SKIP_IF_ON_DANN = pytest.mark.skipif(
    RUNNING_AS_DANN_HOST_OR_USER,
    reason="host or OS uid is 'dann' (inherently Dann-exempt for subprocess tests)",
)


def _init_git_repo(path: Path, *, origin_url: str | None = None) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run(["git", "init", "-q", str(path)], check=True, env=env)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True, env=env)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True, env=env)
    (path / "README.md").write_text("test\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "README.md"], check=True, env=env)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True, env=env)
    if origin_url:
        subprocess.run(["git", "-C", str(path), "remote", "add", "origin", origin_url], check=True, env=env)
    return path


def _write_agent_state(paseo_home: Path, agent_id: str, *, cwd: str, labels: dict | None = None,
                       wks: str = "wks_deadbeef00112233") -> Path:
    d = paseo_home / "agents" / wks
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{agent_id.lower()}.json"
    p.write_text(json.dumps({
        "id": agent_id.lower(),
        "workspaceId": wks,
        "cwd": cwd,
        "labels": labels or {},
    }), encoding="utf-8")
    return p


def _make_fake_paseo(bindir: Path, log_path: Path) -> Path:
    fake = bindir / "paseo"
    cwd_file = log_path.with_suffix(".last_cwd")
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        f"with open({str(log_path)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'argv': args, 'allow_venice': os.environ.get('ADE_ALLOW_VENICE')}) + '\\n')\n"
        "if args[:2] == ['workspace', 'ls']:\n"
        "    print('[]')\n"
        "    sys.exit(0)\n"
        "if args[:2] == ['provider', 'ls']:\n"
        "    print(json.dumps([{'provider': 'pi', 'enabled': True, 'status': 'ready', 'modes': []}]))\n"
        "    sys.exit(0)\n"
        "if args[:1] == ['ls']:\n"
        "    print('[]')\n"
        "    sys.exit(0)\n"
        "if args[:1] == ['run'] or args[:2] == ['agent', 'run']:\n"
        "    if '--cwd' in args:\n"
        "        idx = args.index('--cwd')\n"
        "        if idx + 1 < len(args):\n"
        f"            Path({str(cwd_file)!r}).write_text(args[idx + 1], encoding='utf-8')\n"
        f"    print(json.dumps({{'agentId': {WORKER_UUID!r}, 'workspaceId': 'wks_new1234500000001'}}))\n"
        "    sys.exit(0)\n"
        "if args[:2] == ['agent', 'inspect']:\n"
        f"    last_cwd = Path({str(cwd_file)!r}).read_text(encoding='utf-8').strip() if Path({str(cwd_file)!r}).exists() else os.getcwd()\n"
        "    print(json.dumps({'Id': args[2], 'Archived': False, 'Cwd': last_cwd}))\n"
        "    sys.exit(0)\n"
        "print(json.dumps({'ok': True}))\n",
        encoding="utf-8",
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return fake


# --- Pure policy unit tests -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("prov", "model", "expected"), [
    ("pi/venice/openai-gpt-62-astra", None, True),
    ("pi/venice/grok-4-7", None, True),
    ("pi/venice-alt/grok-4-7", None, True),
    ("pi", "venice/openai-gpt-62-sol", True),
    ("pi", "venice-2/grok-4-7", True),
    ("PI/VENICE/GROK-4-7", None, True),
    ("venice", "openai-gpt-62-astra", True),
    ("venice/openai-gpt-62-astra", None, True),
    ("venice:openai-gpt-62-astra", None, True),
    ("venice-custom/foo", None, True),
    ("pi", "venice:openai-gpt-62-astra", True),
    ("codex/gpt-6.2-astra", None, False),
    ("claude/claude-fable-5-2", None, False),
    ("pi/opencode-go-djbclark/deepseek-v4.1-flash", None, False),
    ("pi/cursor/composer-2.5", None, False),
    ("pi/my-venice-clone/foo", None, False),
    ("", "", False),
])
def test_is_venice_target(prov, model, expected):
    assert vg.is_venice_target(prov, model) is expected


def test_non_dann_refused_without_specific_approval(tmp_path):
    repo = _init_git_repo(tmp_path / "djbclark-ade", origin_url="https://github.com/djbclark/djbclark-ade.git")
    ok, msg = vg.check_venice_launch(
        "pi/venice/openai-gpt-62-astra",
        env={},
        cwds=(str(repo),),
        host="bigmac",
        user="djbclark",
    )
    assert not ok
    assert "specific operator approval for Venice" in msg
    assert "generic gate override" in msg
    assert "Dann agents are exempt" in msg
    assert "ADE_ALLOW_VENICE=1" in msg


def test_env_user_logname_cannot_spoof_dann_user(tmp_path, monkeypatch):
    if RUNNING_AS_DANN_HOST_OR_USER:
        pytest.skip("real OS uid/host is dann")
    repo = _init_git_repo(tmp_path / "djbclark-ade")
    monkeypatch.setenv("USER", "dann")
    monkeypatch.setenv("LOGNAME", "dann")
    monkeypatch.setenv("LNAME", "dann")
    monkeypatch.setenv("USERNAME", "dann")
    ok, _ = vg.check_venice_launch(
        "pi/venice/openai-gpt-62-astra",
        env={"USER": "dann", "LOGNAME": "dann"},
        cwds=(str(repo),),
        host="bigmac",
    )
    assert not ok


def test_approval_requires_exact_one_value(tmp_path):
    repo = _init_git_repo(tmp_path / "djbclark-ade")
    for bad in ("true", "yes", "TRUE", "0", "", "override"):
        ok, _ = vg.check_venice_launch(
            "pi/venice/grok-4-7",
            env={vg.ALLOW_VENICE_ENV: bad},
            cwds=(str(repo),),
            host="bigmac",
            user="djbclark",
        )
        assert not ok, f"unexpectedly allowed {bad!r}"
    ok, detail = vg.check_venice_launch(
        "pi/venice/grok-4-7",
        env={vg.ALLOW_VENICE_ENV: "1"},
        cwds=(str(repo),),
        host="bigmac",
        user="djbclark",
    )
    assert ok and detail == "operator-approved:ADE_ALLOW_VENICE=1"


def test_untrusted_launch_labels_non_git_dir_and_symlinked_state_do_not_grant_exemption(tmp_path):
    fake_dir = tmp_path / "techno-euphora"
    fake_dir.mkdir()
    ok, _ = vg.check_venice_launch(
        "pi/venice/openai-gpt-62-astra",
        env={},
        labels={"ade.role": "techno-euphora-lead", "ade.coord.role": "lead_techno-euphora"},
        cwds=(str(fake_dir),),
        host="bigmac",
        user="djbclark",
    )
    assert not ok

    # Symlinked agents/ or workspace subdir fails closed
    real_state_dir = tmp_path / "real-agents" / "wks_1"
    real_state_dir.mkdir(parents=True)
    (real_state_dir / f"{DANN_UUID}.json").write_text(
        json.dumps({"id": DANN_UUID, "cwd": str(fake_dir), "labels": {"ade.role": "techno-euphora-lead"}}),
        encoding="utf-8",
    )
    sym_home = tmp_path / "sym-paseo"
    sym_home.mkdir()
    (sym_home / "agents").symlink_to(tmp_path / "real-agents")
    assert vg.read_agent_state(DANN_UUID, paseo_home=sym_home) == ({}, None)

    # NUL byte in cwd fails closed without raising ValueError
    assert vg.git_repo_of("/tmp/bad\x00path") is None


def test_dann_exemptions_host_user_git_repo_and_persisted_state(tmp_path):
    non_dann_repo = _init_git_repo(tmp_path / "djbclark-ade")
    dann_repo = _init_git_repo(tmp_path / "te-checkout", origin_url="git@github.com:frdminc/techno-euphora.GIT")
    paseo_home = tmp_path / "paseo"

    # 1. Host dann
    ok, why = vg.check_venice_launch(
        "pi/venice/grok-4-7", env={}, cwds=(str(non_dann_repo),), host="dann.greyhound-sidemirror.ts.net", user="djbclark"
    )
    assert ok and why == "dann-exempt:host=dann"

    # 2. OS user dann
    ok, why = vg.check_venice_launch(
        "pi/venice/grok-4-7", env={}, cwds=(str(non_dann_repo),), host="vps-hub", user="dann"
    )
    assert ok and why == "dann-exempt:user=dann"

    # 3. Verified techno-euphora git checkout (case-insensitive .GIT remote)
    ok, why = vg.check_venice_launch(
        "pi/venice/grok-4-7", env={}, cwds=(str(dann_repo),), host="bigmac", user="djbclark"
    )
    assert ok and why == "dann-exempt:repo=techno-euphora"

    # 4. Persisted Paseo state file with Dann role (uppercase UUID normalized)
    _write_agent_state(paseo_home, DANN_UUID, cwd=str(non_dann_repo), labels={"ade.role": "techno-euphora-lead"})
    ok, why = vg.check_venice_launch(
        "pi/venice/openai-gpt-62-astra",
        env={},
        cwds=(str(non_dann_repo),),
        agent_ids=(DANN_UUID.upper(),),
        paseo_home=paseo_home,
        host="bigmac",
        user="djbclark",
    )
    assert ok and why == "dann-exempt:ade.role=techno-euphora-lead"


def test_inspect_paseo_argv_handles_global_flags_clusters_schedules_and_env():
    # Global -o / --format / -qo before run and before agent
    r_o = vg.inspect_paseo_argv(["-o", "json", "run", "--provider", "pi/venice/openai-gpt-62-astra", "brief"])
    assert (r_o.verb, r_o.provider_spec) == ("run", "pi/venice/openai-gpt-62-astra")

    r_fmt = vg.inspect_paseo_argv(["--format", "json", "agent", "-qo", "json", "run", "--provider", "pi/venice/grok-4-7", "brief"])
    assert (r_fmt.verb, r_fmt.provider_spec) == ("agent run", "pi/venice/grok-4-7")

    # Bundled short cluster -qm venice/... and -qmvenice/...
    r_cl1 = vg.inspect_paseo_argv(["run", "--provider", "pi", "-qm", "venice/grok-4-7", "brief"])
    assert (r_cl1.verb, r_cl1.provider_spec, r_cl1.model_spec) == ("run", "pi", "venice/grok-4-7")

    r_cl2 = vg.inspect_paseo_argv(["run", "--provider", "pi", "-qmvenice/grok-4-7", "brief"])
    assert (r_cl2.verb, r_cl2.model_spec) == ("run", "venice/grok-4-7")

    # schedule create / update
    r_sc = vg.inspect_paseo_argv(["schedule", "create", "--cron", "0 9 * * *", "--provider", "pi/venice/grok-4-7", "--prompt", "hi"])
    assert (r_sc.verb, r_sc.provider_spec) == ("schedule create", "pi/venice/grok-4-7")

    r_su = vg.inspect_paseo_argv(["schedule", "update", "sched_1", "--model", "venice/openai-gpt-62-astra"])
    assert (r_su.verb, r_su.model_spec) == ("schedule update", "venice/openai-gpt-62-astra")

    # agent update with -H and -m
    r_up = vg.inspect_paseo_argv(["--host", "bigmac", "agent", "update", WORKER_UUID, "-mvenice/openai-gpt-62-astra"])
    assert (r_up.verb, r_up.model_spec, r_up.target_agent_id, r_up.has_remote_host) == (
        "agent update", "venice/openai-gpt-62-astra", WORKER_UUID, True,
    )

    # --env / -e smuggling detection even on non-Venice provider
    r_env = vg.inspect_paseo_argv(["run", "--provider", "codex/gpt-6.2-sol", "--env", "ADE_ALLOW_VENICE=1", "brief"])
    assert r_env.forbidden_env_keys == ("ADE_ALLOW_VENICE",)

    r_e2 = vg.inspect_paseo_argv(["run", "--provider", "codex/gpt-6.2-sol", "-qeVENICE_API_KEY=secret", "brief"])
    assert r_e2.forbidden_env_keys == ("VENICE_API_KEY",)

    # Stops at `--`, so brief text mentioning `--provider pi/venice/...` is never treated as a flag.
    r_brief = vg.inspect_paseo_argv([
        "run", "--provider", "codex/gpt-6.2-sol", "--", "--provider", "pi/venice/openai-gpt-62-astra",
    ])
    assert (r_brief.verb, r_brief.provider_spec, r_brief.model_spec) == ("run", "codex/gpt-6.2-sol", "")
    assert not vg.is_venice_target(r_brief.provider_spec, r_brief.model_spec)

    # Non-launch subcommands are ignored.
    assert vg.inspect_paseo_argv(["send", WORKER_UUID, "check venice"]).verb is None
    assert vg.inspect_paseo_argv(["logs", WORKER_UUID, "--filter", "venice"]).verb is None


# --- Integration: bin/ade-worker-run ----------------------------------------------------------------------------------


@SKIP_IF_ON_DANN
def test_ade_worker_run_blocks_non_dann_venice_strips_env_and_allows_explicit_or_dann(tmp_path):
    non_dann_repo = _init_git_repo(tmp_path / "djbclark-ade", origin_url="https://github.com/djbclark/djbclark-ade.git")
    dann_repo = _init_git_repo(tmp_path / "techno-euphora", origin_url="https://github.com/frdminc/techno-euphora.git")
    paseo_home = tmp_path / "paseo-home"
    state_dir = tmp_path / "worker-state"
    report_dir = tmp_path / "reports"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log_path = tmp_path / "paseo.log"
    fake_paseo = _make_fake_paseo(bindir, log_path)
    _write_agent_state(paseo_home, LEAD_UUID, cwd=str(non_dann_repo), labels={"ade.interactive": "1"})
    _write_agent_state(paseo_home, DANN_UUID, cwd=str(non_dann_repo), labels={"ade.role": "techno-euphora-lead"})

    base_env = {
        **{k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_ALLOW_VENICE", "PASEO_HOME")},
        "ADE_WORKER_RUN_PASEO": str(fake_paseo),
        "ADE_WORKER_RUN_STATE": str(state_dir),
        "AGENT_FOOTER_REPORT_DIR": str(report_dir),
        "PASEO_HOME": str(paseo_home),
    }

    # 1. Non-Dann lead launching pi/venice/openai-gpt-62-astra with ade.kind=judgment -> refused before touching paseo!
    p1 = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", LEAD_UUID, "--slice", "consult-astra", "--cwd", str(non_dann_repo), "--no-footer",
            "--", "--provider", "pi/venice/openai-gpt-62-astra", "--label", "ade.kind=judgment", "--no-wait",
            "Review architecture.",
        ],
        capture_output=True, text=True, env=base_env, check=False,
    )
    assert p1.returncode == 1
    assert "specific operator approval for Venice" in p1.stderr
    assert not log_path.exists()

    # 2. Non-Dann lead spoofing --label ade.role=techno-euphora-lead -> still refused!
    p2 = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", LEAD_UUID, "--slice", "spoof-dann", "--cwd", str(non_dann_repo), "--no-footer",
            "--", "--provider", "pi/venice/grok-4-7", "--label", "ade.role=techno-euphora-lead", "--no-wait",
            "Review architecture.",
        ],
        capture_output=True, text=True, env=base_env, check=False,
    )
    assert p2.returncode == 1
    assert "specific operator approval for Venice" in p2.stderr
    assert not log_path.exists()

    # 3. Non-Dann lead trying to smuggle --env ADE_ALLOW_VENICE=1 -> refused as billing/account env override!
    p3 = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", LEAD_UUID, "--slice", "smuggle-env", "--cwd", str(non_dann_repo), "--no-footer",
            "--", "--provider", "codex/gpt-6.2-sol", "--env", "ADE_ALLOW_VENICE=1", "--no-wait",
            "Do work.",
        ],
        capture_output=True, text=True, env=base_env, check=False,
    )
    assert p3.returncode == 1
    assert "ADE_ALLOW_VENICE" in p3.stderr
    assert not log_path.exists()

    # 4. Non-Dann lead with ADE_ALLOW_VENICE=1 AND --target-host -> refused upfront!
    p_rem = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", LEAD_UUID, "--slice", "remote-venice", "--cwd", str(non_dann_repo),
            "--target-host", "vps-hub", "--no-footer",
            "--", "--provider", "pi/venice/grok-4-7", "--no-wait",
            "Remote Venice.",
        ],
        capture_output=True, text=True, env={**base_env, "ADE_ALLOW_VENICE": "1"}, check=False,
    )
    assert p_rem.returncode == 1
    assert "--target-host" in p_rem.stderr
    assert not log_path.exists()

    # 5. Non-Dann lead with explicit ADE_ALLOW_VENICE=1 -> allowed, AND ADE_ALLOW_VENICE is NEVER leaked to non-shim paseo!
    p4 = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", LEAD_UUID, "--slice", "approved-venice", "--cwd", str(non_dann_repo), "--no-footer",
            "--", "--provider", "pi/venice/grok-4-7", "--label", "ade.kind=judgment", "--no-wait",
            "Approved Venice check.",
        ],
        capture_output=True, text=True, env={**base_env, "ADE_ALLOW_VENICE": "1"}, check=False,
    )
    assert p4.returncode == 0, p4.stderr
    assert "operator-approved:ADE_ALLOW_VENICE=1" in p4.stderr
    logged = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert logged and all(row["allow_venice"] is None for row in logged)

    # 6. Dann lead (persisted ade.role=techno-euphora-lead) WITHOUT ADE_ALLOW_VENICE -> allowed even through the shim!
    shim_env = {
        **base_env,
        "ADE_WORKER_RUN_PASEO": str(PASEO_SHIM),
        "ADE_REAL_PASEO": str(fake_paseo),
        "ADE_PYTHON": sys.executable,
    }
    p5 = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", DANN_UUID, "--slice", "dann-venice", "--cwd", str(non_dann_repo), "--no-footer",
            "--", "--provider", "pi/venice/grok-4-7", "--no-wait",
            "Dann task.",
        ],
        capture_output=True, text=True, env=shim_env, check=False,
    )
    assert p5.returncode == 0, p5.stderr
    assert "dann-exempt:ade.role=techno-euphora-lead" in p5.stderr
    logged2 = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert all(row["allow_venice"] is None for row in logged2)

    # 7. Dann techno-euphora git repo cwd WITHOUT ADE_ALLOW_VENICE -> allowed!
    p6 = subprocess.run(
        [
            sys.executable, str(WORKER_RUN),
            "--lead", LEAD_UUID, "--slice", "te-venice", "--cwd", str(dann_repo), "--no-footer",
            "--", "--provider", "pi/venice/grok-4-7", "--no-wait",
            "Techno-euphora task.",
        ],
        capture_output=True, text=True, env=base_env, check=False,
    )
    assert p6.returncode == 0, p6.stderr
    assert "dann-exempt:repo=techno-euphora" in p6.stderr


# --- Integration: libexec/agent-bin/paseo + bin/ade-paseo-guard -------------------------------------------------------


@SKIP_IF_ON_DANN
def test_paseo_shim_blocks_venice_bypasses_and_never_leaks_env(tmp_path):
    non_dann_repo = _init_git_repo(tmp_path / "djbclark-ade")
    dann_repo = _init_git_repo(tmp_path / "techno-euphora", origin_url="https://github.com/frdminc/techno-euphora.git")
    paseo_home = tmp_path / "paseo-home"
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    log_path = tmp_path / "shim-paseo.log"
    fake_paseo = _make_fake_paseo(bindir, log_path)
    _write_agent_state(paseo_home, DANN_UUID, cwd=str(non_dann_repo), labels={"ade.role": "techno-euphora-lead"})

    base_env = {
        **{k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_ALLOW_VENICE", "ADE_REAL_PASEO", "BASH_ENV", "ENV")},
        "ADE_REAL_PASEO": str(fake_paseo),
        "ADE_PYTHON": sys.executable,
        "PASEO_HOME": str(paseo_home),
    }

    # 1. Bare `paseo run`, global `-o json`, bundled `-qm`, and `schedule create` all refused (exit 4)
    for argv in (
        ["run", "--cwd", str(non_dann_repo), "--provider", "pi/venice/openai-gpt-62-astra", "--no-wait", "--", "hi"],
        ["-o", "json", "run", "--cwd", str(non_dann_repo), "--provider", "pi/venice/grok-4-7", "--", "hi"],
        ["run", "--cwd", str(non_dann_repo), "--provider", "pi", "-qm", "venice/grok-4-7", "--", "hi"],
        ["schedule", "create", "--cron", "0 9 * * *", "--provider", "pi/venice/grok-4-7", "--prompt", "hi"],
        ["agent", "update", WORKER_UUID, "--model", "venice/grok-4-7"],
        # Untrusted CLI --label ade.lead=<dann> MUST NOT bypass the shim
        ["run", "--cwd", str(non_dann_repo), "--label", f"ade.lead={DANN_UUID}", "--provider", "pi/venice/grok-4-7", "--", "spoof"],
        # Crafted --home paired with --host MUST NOT bypass a remote daemon launch
        ["--host", "bigmac", "--home", str(paseo_home), "agent", "update", DANN_UUID, "--model", "venice/grok-4-7"],
    ):
        res = subprocess.run([str(PASEO_SHIM), *argv], capture_output=True, text=True, env=base_env, cwd=str(non_dann_repo), check=False)
        assert res.returncode == 4, f"expected exit 4 for {argv}, got {res.returncode}: {res.stderr}"
        assert "specific operator approval for Venice" in res.stderr
    assert not log_path.exists()

    # 2. --env ADE_ALLOW_VENICE=1 on a non-Venice launch is refused (exit 4)
    r_env = subprocess.run(
        [str(PASEO_SHIM), "run", "--cwd", str(non_dann_repo), "--provider", "codex/gpt-6.2-sol", "--env", "ADE_ALLOW_VENICE=1", "--", "hi"],
        capture_output=True, text=True, env=base_env, check=False,
    )
    assert r_env.returncode == 4
    assert "ADE_ALLOW_VENICE" in r_env.stderr
    assert not log_path.exists()

    # 2b. Missing Python/guard fails CLOSED (exit 4) when Venice appears in argv (Codex P1 / CodeRabbit)
    r_nopy = subprocess.run(
        [str(PASEO_SHIM), "run", "--cwd", str(non_dann_repo), "--provider", "pi/venice/openai-gpt-62-astra", "--", "hi"],
        capture_output=True, text=True, env={**base_env, "ADE_PYTHON": "/nonexistent/python"}, check=False,
    )
    assert r_nopy.returncode == 4
    assert "failing closed" in r_nopy.stderr
    assert not log_path.exists()

    # 3. Fast-path non-Venice call under ADE_ALLOW_VENICE=1 MUST unset ADE_ALLOW_VENICE before execing real paseo
    r_fast = subprocess.run(
        [str(PASEO_SHIM), "ls", "-g", "--json"],
        capture_output=True, text=True, env={**base_env, "ADE_ALLOW_VENICE": "1"}, check=False,
    )
    assert r_fast.returncode == 0, r_fast.stderr

    # 4. Non-Venice run whose brief mentions venice passes through cleanly
    r3 = subprocess.run(
        [str(PASEO_SHIM), "run", "--cwd", str(non_dann_repo), "--provider", "codex/gpt-6.2-sol", "--", "fix venice bug"],
        capture_output=True, text=True, env={**base_env, "ADE_ALLOW_VENICE": "1"}, check=False,
    )
    assert r3.returncode == 0, r3.stderr

    # 5. Explicit ADE_ALLOW_VENICE=1 passes through AND pops ADE_ALLOW_VENICE before execv
    r4 = subprocess.run(
        [str(PASEO_SHIM), "run", "--cwd", str(non_dann_repo), "--provider", "pi/venice/grok-4-7", "--no-wait", "--", "approved"],
        capture_output=True, text=True, env={**base_env, "ADE_ALLOW_VENICE": "1"}, check=False,
    )
    assert r4.returncode == 0, r4.stderr

    # 6. Dann agent via persisted PASEO_AGENT_ID state passes without ADE_ALLOW_VENICE
    r5 = subprocess.run(
        [str(PASEO_SHIM), "run", "--cwd", str(non_dann_repo), "--provider", "pi/venice/grok-4-7", "--no-wait", "--", "dann"],
        capture_output=True, text=True, env={**base_env, "PASEO_AGENT_ID": DANN_UUID}, check=False,
    )
    assert r5.returncode == 0, r5.stderr

    # 7. Dann agent via techno-euphora --cwd passes without ADE_ALLOW_VENICE
    r6 = subprocess.run(
        [str(PASEO_SHIM), "run", "--cwd", str(dann_repo), "--provider", "pi/venice/grok-4-7", "--no-wait", "--", "dann repo"],
        capture_output=True, text=True, env=base_env, check=False,
    )
    assert r6.returncode == 0, r6.stderr

    entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 5
    assert all(e["allow_venice"] is None for e in entries)


# --- Integration: bin/ade_self_session.py -----------------------------------------------------------------------------


@SKIP_IF_ON_DANN
def test_self_session_blocks_non_dann_venice_and_allows_dann_and_approved(tmp_path):
    import ade_self_session as ss

    non_dann_repo = _init_git_repo(tmp_path / "djbclark-ade")
    ckpt = tmp_path / "checkpoint.md"
    ckpt.write_text("# Checkpoint\n\nAll good.\n", encoding="utf-8")
    paseo_home = tmp_path / "paseo"
    _write_agent_state(paseo_home, LEAD_UUID, cwd=str(non_dann_repo), labels={"ade.interactive": "1"})
    _write_agent_state(paseo_home, DANN_UUID, cwd=str(non_dann_repo), labels={"ade.role": "techno-euphora-lead"})

    def make_runner(agent_id: str, labels: dict, calls: list):
        def fake_runner(argv, **kwargs):
            calls.append({"argv": argv, "allow_venice": (kwargs.get("env") or {}).get("ADE_ALLOW_VENICE")})
            cmd = list(argv)
            if cmd and Path(cmd[0]).name == "git":
                if "rev-parse" in cmd and "HEAD" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="a" * 40 + "\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            if cmd and Path(cmd[0]).name == "paseo":
                cmd = cmd[1:]
            while cmd and cmd[0] in ("--home", "--json"):
                cmd = cmd[2:] if cmd[0] == "--home" else cmd[1:]
            if cmd[:2] == ["agent", "inspect"]:
                return subprocess.CompletedProcess(
                    argv, 0,
                    stdout=json.dumps({
                        "Id": agent_id,
                        "Provider": "antigravity",
                        "Model": "gemini-4-neon",
                        "Cwd": str(non_dann_repo),
                        "Status": "idle",
                        "Archived": False,
                        "Name": "Lead djbclark-ade",
                        "Labels": labels,
                        "CurrentModeId": "full-access",
                        "PendingPermissions": [],
                    }),
                    stderr="",
                )
            if cmd[:2] == ["workspace", "ls"]:
                return subprocess.CompletedProcess(
                    argv, 0,
                    stdout=json.dumps([{"workspaceId": "wks_deadbeef00112233", "name": "LEAD djbclark-ade", "cwd": str(non_dann_repo)}]),
                    stderr="",
                )
            if cmd[:2] == ["provider", "ls"]:
                return subprocess.CompletedProcess(
                    argv, 0,
                    stdout=json.dumps([{"provider": "pi", "enabled": True, "status": "ready", "modes": []}]),
                    stderr="",
                )
            if cmd[:2] == ["provider", "models"]:
                return subprocess.CompletedProcess(
                    argv, 0,
                    stdout=json.dumps([{"id": "venice/openai-gpt-62-astra"}]),
                    stderr="",
                )
            if cmd[:2] == ["agent", "run"]:
                return subprocess.CompletedProcess(
                    argv, 0,
                    stdout=json.dumps({"agentId": WORKER_UUID, "workspaceId": "wks_deadbeef00112233"}),
                    stderr="",
                )
            if cmd[:2] == ["agent", "ls"]:
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
            if cmd[:2] == ["agent", "update"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"ok": True}), stderr="")
            raise AssertionError(f"unexpected paseo call: {argv}")
        return fake_runner

    # 1. Non-Dann lead attempting Venice handoff (even with untrusted CLI --role techno-euphora-lead) -> refused!
    calls_1: list = []
    svc1 = ss.Service(
        state=tmp_path / "state1",
        home=paseo_home,
        env={"PASEO_AGENT_ID": LEAD_UUID, "PASEO_WORKSPACE_ID": "wks_deadbeef00112233"},
        runner=make_runner(LEAD_UUID, {"ade.interactive": "1"}, calls_1),
    )
    with pytest.raises(ss.SessionError, match="specific operator approval for Venice"):
        svc1.handoff(
            str(ckpt),
            quiesced=True,
            requested_provider="pi/venice/openai-gpt-62-astra",
            requested_role="techno-euphora-lead",
        )
    assert not any("run" in c["argv"] for c in calls_1)

    # 2. Non-Dann lead with ADE_ALLOW_VENICE=1 -> allowed, and ADE_ALLOW_VENICE is stripped on non-shim calls!
    calls_2: list = []
    svc2 = ss.Service(
        state=tmp_path / "state2",
        home=paseo_home,
        env={"PASEO_AGENT_ID": LEAD_UUID, "PASEO_WORKSPACE_ID": "wks_deadbeef00112233", "ADE_ALLOW_VENICE": "1", "PATH": "/usr/bin:/bin"},
        runner=make_runner(LEAD_UUID, {"ade.interactive": "1"}, calls_2),
    )
    rec2 = svc2.handoff(str(ckpt), quiesced=True, requested_provider="pi/venice/openai-gpt-62-astra")
    assert rec2["successor"] == WORKER_UUID
    paseo_calls_2 = [c for c in calls_2 if c["argv"] and Path(c["argv"][0]).name == "paseo"]
    assert paseo_calls_2 and all(c["allow_venice"] is None for c in paseo_calls_2)

    # 3. Dann lead (persisted ade.role=techno-euphora-lead) WITHOUT ADE_ALLOW_VENICE -> allowed!
    calls_3: list = []
    svc3 = ss.Service(
        state=tmp_path / "state3",
        home=paseo_home,
        env={"PASEO_AGENT_ID": DANN_UUID, "PASEO_WORKSPACE_ID": "wks_deadbeef00112233", "PATH": "/usr/bin:/bin"},
        runner=make_runner(DANN_UUID, {"ade.role": "techno-euphora-lead"}, calls_3),
    )
    rec3 = svc3.handoff(str(ckpt), quiesced=True, requested_provider="pi/venice/openai-gpt-62-astra")
    assert rec3["successor"] == WORKER_UUID


# --- Integration: bin/paseo-set-model ---------------------------------------------------------------------------------


@SKIP_IF_ON_DANN
def test_paseo_set_model_blocks_non_dann_venice_and_strips_env(tmp_path):
    non_dann_repo = _init_git_repo(tmp_path / "djbclark-ade")
    log_path = tmp_path / "helper.log"
    fake_helper = tmp_path / "fake-helper"
    fake_helper.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"with open({str(log_path)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'argv': sys.argv[1:], 'allow_venice': os.environ.get('ADE_ALLOW_VENICE')}) + '\\n')\n",
        encoding="utf-8",
    )
    fake_helper.chmod(fake_helper.stat().st_mode | stat.S_IXUSR)

    fake_dist = tmp_path / "fake-cli-dist"
    (fake_dist / "utils").mkdir(parents=True)
    (fake_dist / "utils" / "client.js").write_text("", encoding="utf-8")

    base_env = {
        **{k: v for k, v in os.environ.items() if k not in ("PASEO_AGENT_ID", "ADE_ALLOW_VENICE")},
        "PASEO_SET_MODEL_HELPER": str(fake_helper),
        "PASEO_SET_MODEL_CLI_DIST": str(fake_dist),
    }

    r_refuse = subprocess.run(
        [sys.executable, str(SET_MODEL), "set", WORKER_UUID, "venice/openai-gpt-62-astra"],
        capture_output=True, text=True, env=base_env, cwd=str(non_dann_repo), check=False,
    )
    assert r_refuse.returncode == 1
    assert "specific operator approval for Venice" in r_refuse.stderr
    assert not log_path.exists()

    r_ok = subprocess.run(
        [sys.executable, str(SET_MODEL), "set", WORKER_UUID, "venice/openai-gpt-62-astra"],
        capture_output=True, text=True, env={**base_env, "ADE_ALLOW_VENICE": "1"}, cwd=str(non_dann_repo), check=False,
    )
    assert r_ok.returncode == 0, r_ok.stderr

    # Unique short ID prefix resolves Dann target's persisted state without ADE_ALLOW_VENICE (Codex P2)
    paseo_home = tmp_path / "paseo-home"
    _write_agent_state(paseo_home, DANN_UUID, cwd=str(non_dann_repo), labels={"ade.role": "techno-euphora-lead"})
    r_prefix = subprocess.run(
        [sys.executable, str(SET_MODEL), "set", DANN_UUID[:7], "venice/grok-4-7"],
        capture_output=True, text=True, env={**base_env, "PASEO_HOME": str(paseo_home)}, cwd=str(non_dann_repo), check=False,
    )
    assert r_prefix.returncode == 0, r_prefix.stderr

    # Remote --host and PASEO_HOST must never trust local ~/.paseo Dann target state as an exemption.
    r_remote = subprocess.run(
        [sys.executable, str(SET_MODEL), "--host", "wss://remote.example:7263", "set", DANN_UUID[:7], "venice/grok-4-7"],
        capture_output=True, text=True, env={**base_env, "PASEO_HOME": str(paseo_home)}, cwd=str(non_dann_repo), check=False,
    )
    assert r_remote.returncode == 1
    assert "specific operator approval for Venice" in r_remote.stderr

    r_remote_env = subprocess.run(
        [sys.executable, str(SET_MODEL), "set", DANN_UUID[:7], "venice/grok-4-7"],
        capture_output=True, text=True,
        env={**base_env, "PASEO_HOME": str(paseo_home), "PASEO_HOST": "wss://remote.example:7263"},
        cwd=str(non_dann_repo), check=False,
    )
    assert r_remote_env.returncode == 1
    assert "specific operator approval for Venice" in r_remote_env.stderr

    logged = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(logged) == 2 and all(entry["allow_venice"] is None for entry in logged)
