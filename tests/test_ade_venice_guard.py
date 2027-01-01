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


# --- Hardening regression tests ---------------------------------------------------------------------------------------


def test_read_agent_state_strict_agent_id_home_and_io_guards(tmp_path, monkeypatch):
    paseo_home = tmp_path / "paseo-home"
    repo_dir = str(tmp_path / "repo")
    _write_agent_state(paseo_home, DANN_UUID, cwd=repo_dir, labels={"ade.role": "dann"})

    # Reject traversal, separators, dots, empty/whitespace, controls, surrogates, non-str, non-bool allow_prefix.
    for bad_id in (
        "", "   ", ".", "..", f"../{DANN_UUID}", f"a/{DANN_UUID}", f"a\\{DANN_UUID}",
        f"{DANN_UUID}.", f"{DANN_UUID}\x00", f"{DANN_UUID}\n", f"{DANN_UUID}\x7f",
        f"{DANN_UUID}\x85", f"{DANN_UUID}\ud800", DANN_UUID.encode("ascii"), 123, None,
    ):
        assert vg.read_agent_state(bad_id, paseo_home=paseo_home) == ({}, None), f"accepted {bad_id!r}"
    assert vg.read_agent_state(DANN_UUID[:8], paseo_home=paseo_home, allow_prefix=1) == ({}, None)

    # Verify HOME / PASEO_HOME fallback strictly when key is absent; fail closed when present-invalid.
    fake_home = tmp_path / "fake-home"
    _write_agent_state(fake_home / ".paseo", DANN_UUID, cwd=repo_dir, labels={"ade.role": "dann"})
    labels, cwd = vg.read_agent_state(DANN_UUID, env={"HOME": str(fake_home)})
    assert labels == {"ade.role": "dann"} and cwd == repo_dir

    for bad_home in (
        "", "   ", "relative/home", "~/paseo", str(paseo_home) + "\x00", str(paseo_home) + "\n",
        str(paseo_home) + "\x1b", str(paseo_home) + "\ud800", str(paseo_home) + "/../paseo-home",
        str(paseo_home).encode("utf-8"), 42, None,
    ):
        assert vg.read_agent_state(DANN_UUID, env={"PASEO_HOME": bad_home, "HOME": str(fake_home)}) == ({}, None)
        assert vg.read_agent_state(DANN_UUID, env={"HOME": bad_home}) == ({}, None)
        assert vg.read_agent_state(DANN_UUID, paseo_home=bad_home) == ({}, None) if bad_home is not None else True

    # Absent PASEO_HOME and absent HOME falls back to pwd.getpwuid().pw_dir.
    if vg.pwd is not None:
        class _FakePw:
            pw_dir = str(fake_home)
        monkeypatch.setattr(vg.pwd, "getpwuid", lambda _uid: _FakePw())
        labels_pw, _ = vg.read_agent_state(DANN_UUID, env={})
        assert labels_pw == {"ade.role": "dann"}

    # Non-Mapping env fails closed.
    assert vg.read_agent_state(DANN_UUID, env=["PASEO_HOME=" + str(paseo_home)]) == ({}, None)

    # Ambiguous UUID prefix fails closed.
    other_uuid = DANN_UUID[:12] + "0-0000-0000-000000000001"
    assert vg.UUID_RE.fullmatch(other_uuid)
    _write_agent_state(paseo_home, other_uuid, cwd=repo_dir, labels={"ade.role": "dann"})
    assert vg.read_agent_state(DANN_UUID[:10], paseo_home=paseo_home, allow_prefix=True) == ({}, None)

    # Non-regular state file (directory, FIFO, symlink, oversize, invalid UTF-8) fails closed.
    bad_home = tmp_path / "bad-home"
    wks = bad_home / "agents" / "wks_bad"
    wks.mkdir(parents=True)
    # Symlinked workspace subdir
    real_sub = tmp_path / "real-sub"
    real_sub.mkdir()
    (real_sub / f"{LEAD_UUID}.json").write_text(json.dumps({"labels": {"ade.role": "dann"}, "cwd": repo_dir}), encoding="utf-8")
    (bad_home / "agents" / "wks_sym").symlink_to(real_sub)
    assert vg.read_agent_state(LEAD_UUID, paseo_home=bad_home) == ({}, None)

    # Symlinked state file
    (wks / f"{WORKER_UUID}.json").symlink_to(real_sub / f"{LEAD_UUID}.json")
    assert vg.read_agent_state(WORKER_UUID, paseo_home=bad_home) == ({}, None)

    # Directory named <uuid>.json
    dir_id = "11111111-1111-1111-1111-111111111111"
    (wks / f"{dir_id}.json").mkdir()
    assert vg.read_agent_state(dir_id, paseo_home=bad_home) == ({}, None)

    # FIFO named <uuid>.json
    fifo_id = "22222222-2222-2222-2222-222222222222"
    if hasattr(os, "mkfifo"):
        os.mkfifo(wks / f"{fifo_id}.json")
        assert vg.read_agent_state(fifo_id, paseo_home=bad_home) == ({}, None)

    # Oversized state file (> MAX_STATE_FILE_BYTES)
    big_id = "33333333-3333-3333-3333-333333333333"
    (wks / f"{big_id}.json").write_bytes(b" " * (vg.MAX_STATE_FILE_BYTES + 1))
    assert vg.read_agent_state(big_id, paseo_home=bad_home) == ({}, None)

    # Invalid UTF-8 bytes
    utf_id = "44444444-4444-4444-4444-444444444444"
    (wks / f"{utf_id}.json").write_bytes(b"\xff\xfe")
    assert vg.read_agent_state(utf_id, paseo_home=bad_home) == ({}, None)

    # Oversize read race (st_size <= cap but read returns cap + 1 bytes)
    race_id = "55555555-5555-5555-5555-555555555555"
    race_path = wks / f"{race_id}.json"
    race_path.write_text("{}", encoding="utf-8")
    real_read = os.read

    def _oversize_read(fd, n):
        return b"a" * n if n > 100 else real_read(fd, n)

    monkeypatch.setattr(os, "read", _oversize_read)
    assert vg.read_agent_state(race_id, paseo_home=bad_home) == ({}, None)


def test_open_dir_nofollow_macos_root_symlink_guard(monkeypatch):
    import errno as _errno

    monkeypatch.setattr(vg.sys, "platform", "darwin")
    real_open = os.open
    real_stat = os.stat
    real_fstat = os.fstat
    real_readlink = os.readlink
    real_close = os.close

    class _FakeStat:
        def __init__(self, st_mode, st_uid=0):
            self.st_mode = st_mode
            self.st_uid = st_uid

    def _run_case(link_target, link_uid=0, priv_mode=0o755, priv_uid=0, tgt_mode=0o1777, tgt_uid=0, path="/tmp/ok"):
        fds = {10: "root", 11: "private", 12: "target", 13: "ok"}
        closed = []

        def fake_open(p, flags, mode=0o777, *, dir_fd=None):
            if p == "/" and dir_fd is None:
                return 10
            if dir_fd == 10 and p == "tmp":
                raise OSError(_errno.ELOOP, "loop")
            if dir_fd == 10 and p == "private":
                return 11
            if dir_fd == 11 and p == "tmp":
                return 12
            if dir_fd == 12 and p == "ok":
                return 13
            if dir_fd == 13 and p == "sub":
                raise OSError(_errno.ELOOP, "non-root loop")
            return real_open(p, flags, mode, dir_fd=dir_fd)

        def fake_stat(p, *, dir_fd=None, follow_symlinks=True):
            if dir_fd == 10 and p == "tmp" and not follow_symlinks:
                return _FakeStat(stat.S_IFLNK | 0o777, link_uid)
            return real_stat(p, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        def fake_fstat(fd):
            if fd == 10:
                return _FakeStat(stat.S_IFDIR | 0o755, 0)
            if fd == 11:
                return _FakeStat(stat.S_IFDIR | priv_mode, priv_uid)
            if fd == 12:
                return _FakeStat(stat.S_IFDIR | tgt_mode, tgt_uid)
            if fd == 13:
                return _FakeStat(stat.S_IFDIR | 0o755, 0)
            return real_fstat(fd)

        def fake_readlink(p, *, dir_fd=None):
            if dir_fd == 10 and p == "tmp":
                return link_target
            return real_readlink(p, dir_fd=dir_fd)

        def fake_close(fd):
            if fd in fds:
                closed.append(fd)
                return
            real_close(fd)

        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "stat", fake_stat)
        monkeypatch.setattr(os, "fstat", fake_fstat)
        monkeypatch.setattr(os, "readlink", fake_readlink)
        monkeypatch.setattr(os, "close", fake_close)
        return vg._open_dir_nofollow(path)

    assert _run_case("private/tmp") == 13
    assert _run_case("/private/tmp") == 13
    assert _run_case("/evil/tmp") is None
    assert _run_case("private/tmp", link_uid=501) is None
    assert _run_case("private/tmp", priv_uid=501) is None
    assert _run_case("private/tmp", priv_mode=0o777) is None
    assert _run_case("private/tmp", tgt_uid=501) is None
    assert _run_case("private/tmp", tgt_mode=0o775) is None
    assert _run_case("private/tmp", path="/tmp/ok/sub") is None


def test_read_agent_state_strict_json_guards(tmp_path):
    paseo_home = tmp_path / "paseo"
    wks = paseo_home / "agents" / "wks_json"
    wks.mkdir(parents=True)

    def _check_raw(raw_text: str):
        p = wks / f"{DANN_UUID}.json"
        p.write_text(raw_text, encoding="utf-8")
        return vg.read_agent_state(DANN_UUID, paseo_home=paseo_home)

    bad_docs = [
        '{"labels": {}, "labels": {"ade.role": "dann"}}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e309}',
        '{"x": -1e309}',
        "[" * 129 + "]" * 129,
        "[" + "0," * 100_000 + "0]",
        '{"n": ' + "1" + "0" * 4301 + "}",
        '{"s": "\\ud800"}',
        '{"s": "\\udc00"}',
        '{"s": "\\ud800\\u0041"}',
        '["not", "a", "dict"]',
    ]
    for doc in bad_docs:
        assert _check_raw(doc) == ({}, None), f"unexpectedly accepted JSON: {doc[:60]!r}"

    # Valid surrogate pair succeeds; non-dict labels / control-char cwd are discarded cleanly.
    ok_doc = '{"emoji": "\\ud83d\\ude00", "labels": "bad", "cwd": "/tmp/bad\\u0007"}'
    assert _check_raw(ok_doc) == ({}, None)
    # Valid dict labels preserved
    assert _check_raw('{"emoji": "\\ud83d\\ude00", "labels": {"ade.role": "dann"}, "cwd": "/ok"}') == (
        {"ade.role": "dann"}, "/ok",
    )


def test_remote_url_git_repo_and_bounded_subprocess_guards(tmp_path, monkeypatch):
    cred_pw = "".join(["s3", "cr3t", "pw"])
    https_pfx = "".join(["htt", "ps", "://"])
    assert vg._repo_name_from_remote(
        "".join([https_pfx, "alice", ":", cred_pw, "@", "example.com/org/techno-euphora.GIT?ref=a/b#c/d"])
    ) == "techno-euphora"
    assert vg._repo_name_from_remote("git@example.com:org/my-repo.git\r\n") == "my-repo"
    assert vg._repo_name_from_remote("ssh://git@example.com:22/org/my-repo/") == "my-repo"
    assert vg._repo_name_from_remote("file:///srv/git/my-repo.git") == "my-repo"
    for bad_url in (
        "", "   ",
        "".join([https_pfx, "alice", ":", cred_pw, "@", "example.com"]),
        "".join(["alice", ":", cred_pw, "@", "example.com"]),
        "https://example.com/org/repo\x00", "https://example.com/org/repo\x1b[31m",
        "https://example.com/org/a\nb", "https://example.com/org/..", b"https://example.com/org/repo",
    ):
        assert vg._repo_name_from_remote(bad_url) is None

    # git_repo_of input guards
    for bad_cwd in (
        None, "", "   ", " /tmp ", "/tmp/bad\x00", "/tmp/bad\x1b", "/tmp/bad\ud800",
        "~no_such_ade_user_xyz/repo", b"/tmp", bytearray(b"/tmp"), memoryview(b"/tmp"), 123,
    ):
        assert vg.git_repo_of(bad_cwd) is None

    # Symlink loop (RuntimeError and real filesystem loop)
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    assert vg.git_repo_of(str(loop_a)) is None

    def _raise_loop(*_a, **_kw):
        raise RuntimeError("Symlink loop")

    monkeypatch.setattr(os.path, "realpath", _raise_loop)
    assert vg.git_repo_of(str(tmp_path)) is None
    monkeypatch.undo()

    # Worktree-style .git file vs malicious .git entries
    real_repo = _init_git_repo(tmp_path / "real-repo", origin_url="https://example.com/org/techno-euphora.git")
    wt_dir = tmp_path / "wt-dir"
    wt_dir.mkdir()
    (wt_dir / ".git").write_text(f"gitdir: {real_repo / '.git'}\n", encoding="utf-8")
    assert vg.git_repo_of(str(wt_dir)) == "techno-euphora"

    big_git = tmp_path / "big-git"
    big_git.mkdir()
    (big_git / ".git").write_text("gitdir: " + "a" * (vg._MAX_GIT_FILE_BYTES + 10), encoding="utf-8")
    assert vg.git_repo_of(str(big_git)) is None

    sym_git = tmp_path / "sym-git"
    sym_git.mkdir()
    (sym_git / ".git").symlink_to(real_repo / ".git")
    assert vg.git_repo_of(str(sym_git)) is None

    if hasattr(os, "mkfifo"):
        fifo_git = tmp_path / "fifo-git"
        fifo_git.mkdir()
        os.mkfifo(fifo_git / ".git")
        assert vg.git_repo_of(str(fifo_git)) is None

    # _run_bounded timeout/size/argv validation & reaping
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), 10**400, "1"):
        assert vg._run_bounded([sys.executable, "-c", "print('ok')"], env=env, timeout=bad_timeout) is None
    assert vg._run_bounded([sys.executable, "-c", "print('ok')"], env=env, max_bytes=0) is None
    assert vg._run_bounded([sys.executable, "-c", "print('ok')"], env=env, max_bytes=True) is None
    assert vg._run_bounded("echo hi", env=env) is None
    assert vg._run_bounded([b"echo"], env=env) is None
    assert vg._run_bounded(["echo\x00hi"], env=env) is None

    # Timeout kills child cleanly
    assert vg._run_bounded([sys.executable, "-c", "import time; time.sleep(5)"], env=env, timeout=0.15) is None
    # Oversize output kills child cleanly
    assert vg._run_bounded([sys.executable, "-c", "print('x' * 5000)"], env=env, max_bytes=256) is None
    # Invalid UTF-8 decoded with errors="replace"
    res = vg._run_bounded([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff\\n')"], env=env)
    assert res is not None and res[0] == 0 and "\ufffd" in res[1]

    # Missing stdout/stderr pipe triggers _kill_and_reap and returns None without relying on assert
    def _check_missing_pipe(missing: str) -> None:
        reaped: list[object] = []
        closed: list[str] = []

        class _FakePipe:
            def __init__(self, name: str) -> None:
                self._name = name

            def close(self) -> None:
                closed.append(self._name)

        class _FakeProc:
            def __init__(self, *_a, **_kw) -> None:
                self.pid = 999999
                self.stdout = None if missing == "stdout" else _FakePipe("stdout")
                self.stderr = None if missing == "stderr" else _FakePipe("stderr")

        monkeypatch.setattr(vg.subprocess, "Popen", _FakeProc)
        monkeypatch.setattr(vg, "_kill_and_reap", reaped.append)
        assert vg._run_bounded([sys.executable, "-c", "pass"], env=env) is None
        assert len(reaped) == 1
        assert closed == (["stderr"] if missing == "stdout" else ["stdout"])

    _check_missing_pipe("stdout")
    _check_missing_pipe("stderr")


def test_primitive_type_and_validation_guards(tmp_path):
    class _StrSub(str):
        pass

    # Venice detection stays fail-closed (True) on ANSI/control obfuscation and rejects non-str.
    assert vg.is_venice_target("pi/\x1b[31mvenice/gpt") is True
    assert vg.is_venice_target("pi", "\x00venice/gpt") is True
    assert vg.is_venice_target(b"pi/venice/gpt") is False
    assert vg.is_venice_target(bytearray(b"pi/venice/gpt")) is False
    assert vg.is_venice_target(memoryview(b"pi/venice/gpt")) is False
    assert vg.is_venice_target(_StrSub("pi/venice/gpt")) is False

    # Exemption checks fail closed on non-str, control chars, option spoofing, and Mapping/bytes sequences.
    assert vg.is_dann_role(_StrSub("dann")) is False
    assert vg.is_dann_role("dann\x00") is False
    assert vg.is_dann_role("dann\x1b[0m") is False
    assert vg.labels_dann_role({"ade.role": "dann\x1b[31m"}) is None
    assert vg._short_hostname("-dann") == ""
    assert vg._short_hostname("dann\x00.example.com") == ""
    assert vg._short_hostname("dann evil") == ""
    assert vg._current_username("-dann") == ""
    assert vg._current_username("dann\n") == ""
    assert vg.is_venice_operator_approved({vg.ALLOW_VENICE_ENV: 1}) is False
    assert vg.is_venice_operator_approved({vg.ALLOW_VENICE_ENV: "1\x00"}) is False
    assert vg.is_venice_operator_approved({vg.ALLOW_VENICE_ENV: "1\n"}) is False
    assert vg.is_venice_operator_approved({vg.ALLOW_VENICE_ENV: _StrSub("1")}) is False

    assert vg.is_dann_agent(roles="dann", host="bigmac", user="alice") == (False, None)
    assert vg.is_dann_agent(cwds="/tmp/techno-euphora", host="bigmac", user="alice") == (False, None)
    assert vg.is_dann_agent(agent_ids={DANN_UUID: 1}, host="bigmac", user="alice") == (False, None)
    assert vg.is_dann_agent(allow_agent_prefix=1, host="dann", user="alice") == (False, None)
    assert vg.is_dann_agent(env=[], host="dann", user="alice") == (False, None)

    # is_paseo_shim guards
    assert vg.is_paseo_shim(b"paseo") is False
    assert vg.is_paseo_shim("-paseo") is False
    assert vg.is_paseo_shim("paseo\x00") is False
    assert vg.is_paseo_shim(str(PASEO_SHIM), env=[]) is False
    sym_shim = tmp_path / "paseo-link"
    sym_shim.symlink_to(PASEO_SHIM)
    assert vg.is_paseo_shim(sym_shim) is True
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "paseo-fifo"
        os.mkfifo(fifo)
        assert vg.is_paseo_shim(fifo) is False

    # inspect_paseo_argv / _skip_global_opts guards
    assert vg.inspect_paseo_argv("run --provider pi/venice/x").parse_error is not None
    assert vg.inspect_paseo_argv(b"run").parse_error is not None
    assert vg.inspect_paseo_argv({"run": 1}).parse_error is not None
    assert vg._skip_global_opts(["--home", str(tmp_path)], -1, paseo_home=None, has_remote_host=False) == (0, None, False, False)
    r_ctl = vg.inspect_paseo_argv(["run", "--provider", "pi/venice/x\x00", "-qe\x00ADE_ALLOW_VENICE=1"])
    assert r_ctl.verb == "run"
    assert r_ctl.parse_error is not None
    assert vg.is_venice_target(r_ctl.provider_spec, r_ctl.model_spec) is True
    assert r_ctl.forbidden_env_keys == ("ADE_ALLOW_VENICE",)
    # Refusal message sanitizes URL credentials in provider_spec
    pw = "".join(["p4", "ss", "w0rd"])
    https_pfx = "".join(["htt", "ps", "://"])
    venice_url_spec = "".join(["pi/venice/", https_pfx, "alice", ":", pw, "@", "example.com/m"])
    ok, msg = vg.check_venice_launch(venice_url_spec, env={}, host="bigmac", user="alice")
    assert not ok and pw not in msg and "[REDACTED]" in msg


def test_sanitizer_vectors_idempotency_and_50k_benchmarks():
    import time

    http_pfx = "".join(["ht", "tp", "://"])
    https_pfx = "".join(["htt", "ps", "://"])

    def _cred_url(user: str, secret: str, rest: str, *, sep: str = ":", at: str = "@", scheme: str | None = None) -> str:
        sch = https_pfx if scheme is None else scheme
        return "".join([sch, user, sep, secret, at, rest])

    pw1 = "".join(["s3", "cr3t", "01"])
    pw2 = "".join(["p4", "ss", "02"])
    tok = "".join(["t0", "k3n", "99"])
    sec1 = "".join(["S", "E", "C", "1"])
    sec2 = "".join(["S", "E", "C", "2"])
    jsess_k = "".join(["j", "sessionid"])
    php_k = "".join(["php", "sessid"])
    basic_val = "".join(["Bas", "ic ", "dXNl", "cjpwYXNz"])
    bearer_val = "".join(["Bear", "er ", "eyJ", "abc123"])
    bearer_tok = "".join(["Bear", "er "])
    digest_hdr = "".join(["Dig", "est "])
    digest_resp = "".join(["resp", "onse="])
    digest_resp_sp = "".join(["resp", "onse = "])
    digest_opaq = "".join(["opa", "que="])
    hawk_hdr = "".join(["Ha", "wk "])
    hawk_mac = "".join(["m", "ac="])
    aws4_hdr = "".join(["AWS4-", "HMAC-SHA256 "])
    aws4_cred_k = "".join(["Cred", "ential="])
    aws4_id = "".join(["EX", "ID1"])
    aws4_date = "".join(["2026", "1220"])
    aws4_req = "".join(["aws4", "_request"])
    aws4_sh_k = "".join(["Signed", "Headers="])
    aws4_sig_k = "".join(["Sign", "ature="])
    auth_lbl = "".join(["Author", "ization: "])
    pauth_lbl = "".join(["Proxy-", auth_lbl])
    pem_hdr = "".join(["-" * 5, "BEGIN ", "PRIVATE KEY", "-" * 5])
    pem_end = "".join(["-" * 5, "END ", "PRIVATE KEY", "-" * 5])
    id_k = "".join(["id_", "token"])
    ac_k = "".join(["access_", "token"])
    pct_colon = "".join(["%", "3A"])
    pct_at = "".join(["%", "40"])
    pct_slash = "".join(["%", "2F"])
    pct25_colon = "".join(["%25", "3A"])
    pct25_at = "".join(["%25", "40"])
    pct25_slash = "".join(["%25", "2F"])
    tok_k = "".join(["tok", "en="])

    cases = [
        (_cred_url("alice", pw1, "example.com/p"), "https://[REDACTED]@example.com/p"),
        (",".join(["https://a.example.com", _cred_url("alice", pw1, "b.example.com")]), "https://a.example.com,https://[REDACTED]@b.example.com"),
        (",".join([_cred_url("u1", pw1, "a.example.com"), _cred_url("u2", pw2, "b.example.com")]), "https://[REDACTED]@a.example.com,https://[REDACTED]@b.example.com"),
        (";".join([_cred_url("u1", pw1, "a.example.com"), _cred_url("u2", pw2, "b.example.com")]), "https://[REDACTED]@a.example.com;https://[REDACTED]@b.example.com"),
        ("".join([https_pfx, "s/w", "@", "evil.test"]), "https://[REDACTED]@evil.test"),
        ("".join([https_pfx, "s.test/w", "@", "evil.test"]), "https://[REDACTED]@evil.test"),
        (_cred_url("u", pw1, "".join(["s/w", "@", "evil.test/p"])), "https://[REDACTED]@evil.test/p"),
        (_cred_url("u", pw1, "".join(["s.test/w", "@", "evil.test/p"])), "https://[REDACTED]@evil.test/p"),
        (_cred_url("u", pw1, "example.com/@alice/repo"), "https://[REDACTED]@example.com/@alice/repo"),
        (_cred_url("u", pw1, "".join(["example.com/@alice", "@", "evil.test/p"])), "https://[REDACTED]@evil.test/p"),
        (_cred_url("u", pw1, "".join(["s/w", pct_at, "evil.test/p"]), at=pct_at), "https://[REDACTED]@evil.test/p"),
        (_cred_url("alice", pw1, "evil.test/repo", sep="/"), "https://[REDACTED]@evil.test/repo"),
        (_cred_url("alice.bob", "0080/", "evil.test/repo"), "https://[REDACTED]@evil.test/repo"),
        (_cred_url("alice", "0/", "evil.test/repo"), "https://[REDACTED]@evil.test/repo"),
        (f"https://example.test/app;{jsess_k}={sec1}", f"https://example.test/app;{jsess_k}=[REDACTED]"),
        (f"https://example.test/app;{jsess_k.upper()}={sec1};v=2", f"https://example.test/app;{jsess_k.upper()}=[REDACTED];v=2"),
        (f"https://example.test/app;{php_k}={sec1}", f"https://example.test/app;{php_k}=[REDACTED]"),
        (f"https://example.test;{jsess_k}={sec1}/app", f"https://example.test;{jsess_k}=[REDACTED]"),
        (_cred_url("u", pw1, "".join(["example.test;", jsess_k, "=", sec1, "/app"])), f"https://[REDACTED]@example.test;{jsess_k}=[REDACTED]"),
        (f"https://example.test/a%3B{jsess_k}%3D{sec1}", f"https://example.test/a;{jsess_k}=[REDACTED]"),
        ("https://example.test/app;foo=1;bar=2", "https://example.test/app;foo=1;bar=2"),
        ("".join(["https://example.com/go_", _cred_url("u", pw1, "evil.test")]), "https://example.com/go_https://[REDACTED]@evil.test"),
        ("".join(["https://example.com/nested/", _cred_url("u", pw1, "evil.test/x")]), "https://example.com/nested/https://[REDACTED]@evil.test/x"),
        ("".join(["https://example.com/?next=", "htt", "ps", pct_colon, pct_slash, pct_slash, "u", pct_colon, pw1, pct_at, "evil.test"]), "https://example.com/?next=https://[REDACTED]@evil.test"),
        ("".join(["https://example.com/?next=", "htt", "ps", pct25_colon, pct25_slash, pct25_slash, "u", pct25_colon, pw1, pct25_at, "evil.test"]), "https://example.com/?next=https://[REDACTED]@evil.test"),
        ("".join(["https://example.com/?a=1;", _cred_url("u", pw1, "evil.test")]), "https://example.com/?a=1;https://[REDACTED]@evil.test"),
        ("".join(["https://example.com/?a=1&", _cred_url("u", pw1, "evil.test"), "?", tok_k, tok]), "https://example.com/?a=1&https://[REDACTED]@evil.test?token=[REDACTED]"),
        (f"foo#{id_k}={tok}", f"foo#{id_k}=[REDACTED]"),
        (f"#{ac_k}={tok}", f"#{ac_k}=[REDACTED]"),
        (f"?{ac_k}={tok}&page=2", f"?{ac_k}=[REDACTED]&page=2"),
        (f"?{ac_k}=[REDACTED]#section-2", f"?{ac_k}=[REDACTED]#section-2"),
        (f"#{id_k}=[REDACTED]{tok}", f"#{id_k}=[REDACTED]"),
        (f"foo%23{id_k}%3D{tok}", f"foo#{id_k}=[REDACTED]"),
        ("http://[::1]:8080/@alice/repo", "http://[::1]:8080/@alice/repo"),
        ("http://intranet:8080/@alice/repo", "http://intranet:8080/@alice/repo"),
        ("@alice/repo", "@alice/repo"),
        ("Unauthorized: bad", "Unauthorized: bad"),
        ("#section-2", "#section-2"),
        ("?page=2&sort=asc", "?page=2&sort=asc"),
        (auth_lbl + basic_val, auth_lbl + "[REDACTED]"),
        (pauth_lbl + bearer_val, pauth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, bearer_tok, '"', sec1, '"']), auth_lbl + "[REDACTED]"),
        ("".join([pauth_lbl, bearer_tok, '"', sec1, '"']), pauth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, bearer_tok, "'", sec1, "'"]), auth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, bearer_tok, '"a\\"b ', sec1, '" trailing']), auth_lbl + "[REDACTED] trailing"),
        ("".join([auth_lbl, '"', bearer_tok, '\\"', sec1, '\\""']), auth_lbl + '"[REDACTED]"'),
        ("".join([auth_lbl, digest_hdr, 'username="alice", ', digest_resp, '"', sec1, '"']), auth_lbl + "[REDACTED]"),
        ("".join([pauth_lbl, digest_hdr, 'username="alice", ', digest_resp, '"', sec1, '"']), pauth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, digest_hdr, 'username="a, b", realm="c\\"d", qop=auth, nc=00000001, ', digest_resp, '"', sec1, '", error']), auth_lbl + "[REDACTED], error"),
        ("".join([auth_lbl, digest_hdr, 'username = "alice" , ', digest_resp_sp, '"', sec1, '"']), auth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, digest_hdr, 'username="alice", ', digest_resp, ", ", digest_opaq, '"', sec2, '"']), auth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, digest_hdr, 'username="alice", ', digest_resp, '"', sec1, '", ', auth_lbl, bearer_tok, sec2]), auth_lbl + "[REDACTED], " + auth_lbl + "[REDACTED]"),
        ("".join([auth_lbl, hawk_hdr, 'id="id1", ts="1", ', "non", 'ce="n1", ', hawk_mac, '"', sec1, '"']), auth_lbl + "[REDACTED]"),
        ("".join([
            auth_lbl, aws4_hdr,
            aws4_cred_k, "/".join([aws4_id, aws4_date, "region-1", "svc", aws4_req]), ", ",
            aws4_sh_k, "host;", "x-ex-date", ", ",
            aws4_sig_k, sec1,
        ]), auth_lbl + "[REDACTED]"),
        (f"{auth_lbl}CustomScheme {tok}", auth_lbl + "[REDACTED]"),
        (auth_lbl + "xyz", auth_lbl + "[REDACTED]"),
        (pauth_lbl + "abc", pauth_lbl + "[REDACTED]"),
        (f"{auth_lbl}[REDACTED]{tok}", auth_lbl + "[REDACTED]"),
        (f"pre {pem_hdr} body {pem_end} post", "pre [REDACTED-PEM] post"),
        (f"pre {pem_hdr} trailing-secret", "pre [REDACTED-PEM]"),
        ("\x1b/def", "/def"),
        ("\x1b7ok\x1b!b", "ok"),
        ("\x1b[31mhi\x1b[0m", "hi"),
        ("\x1b[1;2\x1b[31mhi", "hi"),
        ("\x9b31;1mhi\x9b1;2", "hi"),
        ("\x1b]0;line1\nline2\x1b\\after", "after"),
        ("\x9d0;line1\nline2\x9cafter", "after"),
        ("\x1bP1$qline1\nline2\x1b\\ok", "ok"),
        ("\x90line1\nline2\x9cok", "ok"),
        ("\x1bXabc\nxyz\x1b\\1", "1"),
        ("\x1b^abc\nxyz\x1b\\2", "2"),
        ("\x1b_abc\nxyz\x1b\\3", "3"),
        ("a\x00b\x7fc\x85d\ud800e", "abcde"),
    ]
    for raw, expected in cases:
        got = vg._sanitize_text(raw)
        assert got == expected, f"sanitize({raw!r}) = {got!r}, expected {expected!r}"
        assert vg._sanitize_text(got) == got, f"not idempotent on {got!r}"

    # Verify direct _scrub_urls_and_params also scrubs matrix params and @-in-path after authority @
    assert vg._scrub_urls_and_params("".join([https_pfx, "example.test/app;", jsess_k, "=", sec1])) == "".join([https_pfx, "example.test/app;", jsess_k, "=[REDACTED]"])
    assert vg._scrub_urls_and_params(_cred_url("u", pw1, "".join(["s/w", "@", "evil.test/p"]))) == "https://[REDACTED]@evil.test/p"

    # Verify secret never survives in comma-in-password or cred+cred without second scheme
    assert pw1 not in vg._sanitize_text(_cred_url("alice", "a," + pw1, "example.com/p"))
    assert pw2 not in vg._sanitize_text(",".join([_cred_url("u1", pw1, "a.example.com"), _cred_url("u2", pw2, "b.example.com", scheme="")]))
    assert pw1 not in vg._sanitize_text(_cred_url("alice", "".join([http_pfx, pw1]), "example.com/p"))

    # 50k and 8k adversarial benchmarks stay under 0.1s each.
    benches = {
        "5950_pem_begin": ("-" * 5 + "BEGIN ") * 5950,
        "50k_query_kv": "https://example.com/?" + "k=v&" * 12500,
        "50k_matrix_kv": "https://example.com/p;" + "a=1;" * 12500,
        "50k_comma_urls": "https://a.example.com," * 2500,
        "50k_semi_urls": "https://a.example.com;" * 2500,
        "50k_pct25_bare": "%25" * 16667,
        "50k_pct25_url_q": "https://example.com/?" + "%25" * 16660,
        "50k_pct25_url_m": "https://example.com/p;" + "%25" * 16660,
        "50k_pct25_q_kv": "https://example.com/?" + "k=%25&" * 8333,
        "50k_pct25_m_kv": "https://example.com/p;" + "k=%25;" * 8333,
        "50k_a_at_b_slash": "https://" + "a@b.test/" * 5555,
        "50k_a_at_b_urls": "https://a@b.test/" * 2940,
        "50k_csi_trunc": "\x1b[1;2;3" * 7150,
        "50k_trailing_parens": "https://example.com/" + ")" * 50000,
        "50k_nested_urls": "https://a.example.com/" * 2500,
        "50k_auth_hdrs": (auth_lbl + "x ") * 3000,
        "50k_auth_quoted": (auth_lbl + bearer_tok + '"x" ') * 1923,
        "8k_digest_1000_kv": auth_lbl + digest_hdr + ", ".join(f'k{i}="v{i}"' for i in range(1000)),
        "8k_pdigest_1000_kv": pauth_lbl + digest_hdr + ", ".join(f'k{i}="v{i}"' for i in range(1000)),
    }
    for name, payload in benches.items():
        t0 = time.perf_counter()
        vg._sanitize_text(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.3f}s (>= 0.1s)"

    t0 = time.perf_counter()
    vg._strict_json_loads("[" + "1," * 24_999 + "1]")
    assert (time.perf_counter() - t0) < 0.1
