"""Offline unit and CLI tests for bin/ade-operator-run (Issue #1382).

All fake external CLIs (sudo-secretspec, secretspec, paseo, ade-lead-of) are injected
strictly via explicit CLI flags or ADE_OPERATOR_*_BIN environment variables — never via
PATH prepending.
"""
from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN_SCRIPT = REPO / "bin" / "ade-operator-run"
SKILL_MD = REPO / "skills" / "operator-script" / "SKILL.md"
VALID_UUID = "adc10229-a76a-457d-91e6-ad66a90e153f"
OTHER_UUID = "11111111-2222-4333-8444-555555555555"


def _load_runner():
    loader = importlib.machinery.SourceFileLoader("ade_operator_run", str(BIN_SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    loader.exec_module(mod)
    return mod


def _write_manifest(tmp_path: Path, data: dict[str, Any], *, name: str = "manifest.json", mode: int = 0o600) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    path.chmod(mode)
    return path


def _make_fake_vault(
    tmp_path: Path,
    *,
    name: str = "fake-sudo-secretspec",
    declarations_toml: str = '[profiles.default]\nTEST_SECRET = { description = "test" }\n',
    initial_secrets: dict[str, str] | None = None,
    set_exit_code: int = 0,
    get_exit_code: int = 0,
    decl_exit_code: int = 0,
    tamper_readback: str | None = None,
) -> tuple[Path, Path, Path]:
    """Create a stateful fake sudo-secretspec or secretspec CLI recording every call."""
    state_dir = tmp_path / f"{name}-state"
    state_dir.mkdir(exist_ok=True)
    calls_log = state_dir / "calls.jsonl"
    store_file = state_dir / "store.json"
    decl_file = state_dir / "declarations.toml"
    store_file.write_text(json.dumps(initial_secrets or {}), encoding="utf-8")
    decl_file.write_text(declarations_toml, encoding="utf-8")

    exe = tmp_path / name
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        f"calls_log = Path({str(calls_log)!r})\n"
        f"store_file = Path({str(store_file)!r})\n"
        f"decl_file = Path({str(decl_file)!r})\n"
        f"set_rc = {set_exit_code!r}\n"
        f"get_rc = {get_exit_code!r}\n"
        f"decl_rc = {decl_exit_code!r}\n"
        f"tamper = {tamper_readback!r}\n"
        "argv = sys.argv[1:]\n"
        "stdin_data = ''\n"
        "idx = 0\n"
        "while idx < len(argv) and argv[idx].startswith('-'):\n"
        "    idx += 2 if argv[idx] in ('--profile', '--provider') else 1\n"
        "cmd = argv[idx] if idx < len(argv) else ''\n"
        "target = argv[idx + 1] if idx + 1 < len(argv) else ''\n"
        "if cmd == 'set':\n"
        "    stdin_data = sys.stdin.read()\n"
        "record = {'argv': argv, 'cwd': os.getcwd(), 'cmd': cmd, 'target': target, 'stdin': stdin_data}\n"
        "with calls_log.open('a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(record) + '\\n')\n"
        "if cmd == 'export-declarations':\n"
        "    if decl_rc != 0:\n"
        "        sys.exit(decl_rc)\n"
        "    sys.stdout.write(decl_file.read_text(encoding='utf-8'))\n"
        "    sys.exit(0)\n"
        "store = json.loads(store_file.read_text(encoding='utf-8'))\n"
        "if cmd == 'set':\n"
        "    if set_rc != 0:\n"
        "        sys.exit(set_rc)\n"
        "    store[target] = stdin_data\n"
        "    store_file.write_text(json.dumps(store), encoding='utf-8')\n"
        "    sys.exit(0)\n"
        "if cmd == 'get':\n"
        "    if get_rc != 0:\n"
        "        sys.exit(get_rc)\n"
        "    if target not in store:\n"
        "        sys.exit(1)\n"
        "    val = tamper if tamper is not None else store[target]\n"
        "    sys.stdout.write(val + '\\n')\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, calls_log, store_file


def _read_calls(calls_log: Path) -> list[dict[str, Any]]:
    if not calls_log.exists():
        return []
    return [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _make_fake_paseo(
    tmp_path: Path,
    *,
    name: str = "fake-paseo",
    exit_code: int = 5,
    stdout: str | None = None,
) -> tuple[Path, Path]:
    calls_log = tmp_path / f"{name}-calls.jsonl"
    exe = tmp_path / name
    if stdout is None:
        default_status = "queued" if exit_code == 5 else "sent"
        stdout = json.dumps({"status": default_status}) + "\n"
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"with Path({str(calls_log)!r}).open('a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        f"sys.stdout.write({stdout!r})\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, calls_log


def _make_fake_lead_of(
    tmp_path: Path,
    *,
    name: str = "fake-ade-lead-of",
    stdout: str | None = None,
    exit_code: int = 0,
) -> tuple[Path, Path]:
    calls_log = tmp_path / f"{name}-calls.jsonl"
    exe = tmp_path / name
    if stdout is None:
        stdout = json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True, "state": "live"}) + "\n"
    exe.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"with Path({str(calls_log)!r}).open('a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        f"sys.stdout.write({stdout!r})\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    return exe, calls_log


def test_executable_skill_and_roster_contract():
    assert BIN_SCRIPT.is_file()
    assert os.access(BIN_SCRIPT, os.X_OK)
    skill_text = SKILL_MD.read_text(encoding="utf-8")
    assert "bin/ade-operator-run" in skill_text
    assert "file_base64" in skill_text

    res = subprocess.run(
        [sys.executable, str(REPO / "bin" / "ade-roster"), "--root", str(REPO)],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    "bad_key",
    ["value", "secret", "token", "password", "api_key", "private_key", "pem", "stdin", "client_secret"],
)
def test_manifest_rejects_forbidden_secret_keys(tmp_path: Path, bad_key: str):
    mod = _load_runner()
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "bad-secret-key",
            "secrets": [{"name": "API_TOKEN", bad_key: "synthetic-placeholder"}],
        },
    )
    with pytest.raises(mod.StepError) as exc_info:
        mod.load_and_validate_manifest(manifest_path)
    assert exc_info.value.code == mod.EXIT_USAGE
    assert "must not contain secret values" in str(exc_info.value)


@pytest.mark.parametrize(
    "secret_literal",
    [
        "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5 + "\nabc\n" + "-" * 5 + "END " + "PRIVATE KEY" + "-" * 5,
        "ghp" + "_" + "a" * 36,
        "github_" + "pat_" + "a" * 30,
        "sk-" + "ant-" + "0" * 24,
        "AKIA" + "0" * 16,
        "SU" + "A" * 56,
        "Bearer " + "0" * 32,
    ],
)
def test_manifest_rejects_embedded_secret_literals(tmp_path: Path, secret_literal: str):
    mod = _load_runner()
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "literal-leak",
            "description": f"do not embed {secret_literal}",
        },
    )
    with pytest.raises(mod.StepError) as exc_info:
        mod.load_and_validate_manifest(manifest_path)
    assert exc_info.value.code == mod.EXIT_USAGE
    assert "must not contain secret values" in str(exc_info.value)


def test_manifest_file_security_permissions_symlink_and_schema(tmp_path: Path):
    mod = _load_runner()
    valid_doc = {"version": 1, "task": "ok-task"}

    # Group-writable and world-writable manifests are rejected with EXIT_USAGE and chmod fix.
    for bad_mode in (0o660, 0o646, 0o666):
        p = _write_manifest(tmp_path, valid_doc, name=f"bad-{bad_mode:o}.json", mode=bad_mode)
        with pytest.raises(mod.StepError) as exc_perm:
            mod.load_and_validate_manifest(p)
        assert exc_perm.value.code == mod.EXIT_USAGE
        assert "chmod 0600" in (exc_perm.value.fix or "")

    # Symlinked manifest is refused (O_NOFOLLOW).
    real_m = _write_manifest(tmp_path, valid_doc, name="real.json", mode=0o600)
    link_m = tmp_path / "link.json"
    link_m.symlink_to(real_m)
    with pytest.raises(mod.StepError) as exc_link:
        mod.load_and_validate_manifest(link_m)
    assert exc_link.value.code == mod.EXIT_USAGE

    # Unknown keys, bool-as-int, shell-string argv, and duplicate targets all fail EXIT_USAGE.
    bad_docs = [
        {"version": True, "task": "bool-version"},
        {"version": 1, "task": "-leading-dash"},
        {"version": 1, "task": "extra-key", "unknown_field": 123},
        {"version": 1, "task": "shell-str", "steps": [{"label": "s1", "argv": "echo hi"}]},
        {
            "version": 1,
            "task": "dup-targets",
            "secrets": [{"name": "SAME_KEY"}, {"name": "SAME_KEY"}],
        },
        {
            "version": 1,
            "task": "bad-agent",
            "notify": {"agent_id": "--evil"},
        },
    ]
    for idx, doc in enumerate(bad_docs):
        p = _write_manifest(tmp_path, doc, name=f"schema-{idx}.json")
        with pytest.raises(mod.StepError) as exc_schema:
            mod.load_and_validate_manifest(p)
        assert exc_schema.value.code == mod.EXIT_USAGE


def test_preflight_exact_declarations_fail_closed_before_prompting(tmp_path: Path, monkeypatch):
    mod = _load_runner()
    declarations = (
        '[profiles.default]\n'
        'MY_KEY_SUFFIX = { description = "near match must not satisfy MY_KEY" }\n'
        'REAL_KEY = { description = "exact match" }\n'
        '\n'
        '[profiles.staging]\n'
        'STAGING_KEY = { description = "other profile" }\n'
    )
    ss_exe, ss_calls, _ = _make_fake_vault(tmp_path, declarations_toml=declarations)

    prompted = False

    def _boom_getpass(_prompt: str) -> str:
        nonlocal prompted
        prompted = True
        return "should-never-be-called"

    # Substring near-match MY_KEY fails EXIT_PREFLIGHT before any operator prompt.
    m_sub = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "undeclared-check",
            "secrets": [{"name": "MY_KEY", "source": "getpass"}],
        },
        name="sub.json",
    )
    cfg = mod.RunnerConfig(sudo_secretspec_bin=str(ss_exe))
    with pytest.raises(mod.StepError) as exc_sub:
        mod.run_manifest(m_sub, cfg, getpass_fn=_boom_getpass)
    assert exc_sub.value.code == mod.EXIT_PREFLIGHT
    assert not prompted
    assert "sudo-secretspec add MY_KEY" in (exc_sub.value.fix or "")
    assert [c["cmd"] for c in _read_calls(ss_calls)] == ["export-declarations"]

    # Missing tomllib fails closed with EXIT_PREFLIGHT.
    m_real = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "no-toml",
            "secrets": [{"name": "REAL_KEY", "source": "getpass"}],
        },
        name="real.json",
    )
    monkeypatch.setattr(mod, "tomllib", None)
    with pytest.raises(mod.StepError) as exc_no_toml:
        mod.run_manifest(m_real, cfg, getpass_fn=_boom_getpass)
    assert exc_no_toml.value.code == mod.EXIT_PREFLIGHT
    assert not prompted
    monkeypatch.undo()

    # Non-sudo secretspec checks declarations in <cwd>/secretspec.toml before prompting.
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "secretspec.toml").write_text('[profiles.default]\nOTHER_SECRET = {}\n', encoding="utf-8")
    sp_exe, _, _ = _make_fake_vault(tmp_path, name="fake-secretspec")
    m_sp = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "sp-undeclared",
            "secretspec": {"backend": "secretspec", "cwd": str(proj_dir)},
            "secrets": [{"name": "MISSING_SECRET", "source": "getpass"}],
        },
        name="sp.json",
    )
    with pytest.raises(mod.StepError) as exc_sp:
        mod.run_manifest(m_sp, mod.RunnerConfig(secretspec_bin=str(sp_exe)), getpass_fn=_boom_getpass)
    assert exc_sp.value.code == mod.EXIT_PREFLIGHT
    assert not prompted


def test_getpass_sudo_secretspec_stdin_only_readback_notify_and_report(tmp_path: Path, capsys):
    mod = _load_runner()
    secret_val = "synthetic-operator-token-847291"
    expected_sha8 = mod.sha8(secret_val)
    existing_client = "synthetic-client-id-12345"

    ss_exe, ss_calls, ss_store = _make_fake_vault(
        tmp_path,
        declarations_toml=(
            '[profiles.default]\n'
            'PLEKTRA_CLIENT_ID = { description = "existing client id" }\n'
            'PLEKTRA_API_KEY = { description = "new api key" }\n'
        ),
        initial_secrets={"PLEKTRA_CLIENT_ID": existing_client},
    )
    paseo_exe, paseo_calls = _make_fake_paseo(tmp_path, exit_code=5)
    report_path = tmp_path / "out" / "report.json"

    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "plektra-import",
            "reason": "plektra-peer: operator test",
            "preflight": [
                {"kind": "binary", "label": "python-bin", "name": sys.executable},
                {
                    "kind": "secret_present",
                    "label": "check-client-id",
                    "name": "PLEKTRA_CLIENT_ID",
                    "expected_len": len(existing_client),
                    "expected_sha8": mod.sha8(existing_client),
                },
            ],
            "secrets": [
                {
                    "name": "PLEKTRA_API_KEY",
                    "prompt": "Paste Plektra API key",
                    "source": "getpass",
                    "confirm": True,
                    "min_len": 10,
                }
            ],
            "postflight": [
                {
                    "kind": "secret_present",
                    "label": "verify-api-key",
                    "name": "PLEKTRA_API_KEY",
                    "min_len": 10,
                    "expected_sha8": expected_sha8,
                }
            ],
            "notify": {"agent_id": VALID_UUID},
        },
    )

    entries = iter([secret_val, secret_val])
    cfg = mod.RunnerConfig(
        sudo_secretspec_bin=str(ss_exe),
        paseo_bin=str(paseo_exe),
        report_json=report_path,
    )
    rc = mod.run_manifest(manifest_path, cfg, getpass_fn=lambda _p: next(entries))
    assert rc == 0

    captured = capsys.readouterr()
    assert secret_val not in captured.out
    assert secret_val not in captured.err
    assert existing_client not in captured.out
    assert existing_client not in captured.err
    assert expected_sha8 in captured.out
    assert "VERDICT:" in captured.out

    # Verify stdin-only set and zero secret leakage on argv.
    calls = _read_calls(ss_calls)
    set_calls = [c for c in calls if c["cmd"] == "set"]
    assert len(set_calls) == 1
    assert set_calls[0]["argv"] == [
        "set",
        "PLEKTRA_API_KEY",
        "--reason",
        "plektra-peer: operator test (PLEKTRA_API_KEY)",
    ]
    assert set_calls[0]["stdin"] == secret_val
    for c in calls:
        assert secret_val not in json.dumps(c["argv"])
    assert json.loads(ss_store.read_text(encoding="utf-8"))["PLEKTRA_API_KEY"] == secret_val

    # Verify paseo send --json --no-wait --behavior queue -- <uuid> <non-secret-msg>.
    paseo_records = _read_calls(paseo_calls)
    assert len(paseo_records) == 1
    assert paseo_records[0][:7] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", VALID_UUID]
    assert expected_sha8 in paseo_records[0][7]
    assert secret_val not in paseo_records[0][7]
    assert existing_client not in paseo_records[0][7]

    # Verify atomic private report (0600) with zero secrets.
    assert stat.S_IMODE(report_path.stat().st_mode) == 0o600
    report_text = report_path.read_text(encoding="utf-8")
    assert secret_val not in report_text
    assert existing_client not in report_text
    report_obj = json.loads(report_text)
    assert report_obj["task"] == "plektra-import"
    assert report_obj["exit_code"] == 0
    assert report_obj["notified"] is True


def test_file_base64_and_text_file_with_non_sudo_secretspec(tmp_path: Path, capsys):
    mod = _load_runner()
    proj_dir = tmp_path / "plektra-peer"
    proj_dir.mkdir()
    (proj_dir / "secretspec.toml").write_text(
        '[profiles.prod]\n'
        'PEER_CERT_B64 = { description = "binary cert b64" }\n'
        'PEER_TOKEN_TXT = { description = "utf8 token" }\n',
        encoding="utf-8",
    )
    raw_bytes = b"\x00\x01\x02synthetic-binary-key-payload\xff\xfe"
    expected_b64 = base64.b64encode(raw_bytes).decode("ascii")
    bin_file = tmp_path / "peer.der"
    bin_file.write_bytes(raw_bytes)
    bin_file.chmod(0o600)

    txt_val = "-".join(("synthetic", "utf8", "peer", "token"))
    txt_file = tmp_path / "token.txt"
    txt_file.write_text(f"  {txt_val}\n", encoding="utf-8")
    txt_file.chmod(0o600)

    sp_exe, sp_calls, sp_store = _make_fake_vault(tmp_path, name="fake-secretspec")
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "peer-files",
            "secretspec": {
                "backend": "secretspec",
                "profile": "prod",
                "provider": "keyring",
                "cwd": str(proj_dir),
            },
            "secrets": [
                {
                    "name": "PEER_CERT_B64",
                    "prompt": "Path to peer binary cert",
                    "source": "file_base64",
                },
                {
                    "name": "PEER_TOKEN_TXT",
                    "source": "file",
                    "file_path": str(txt_file),
                    "strip": True,
                },
            ],
            "postflight": [
                {"kind": "file_mode", "label": "cert-perms", "path": str(bin_file), "mode": "0600"},
            ],
        },
    )

    cfg = mod.RunnerConfig(secretspec_bin=str(sp_exe))
    # Prompted path supports surrounding quotes (drag-and-drop); manifest file_path requires explicit confirmation.
    seen_prompts: list[str] = []
    answers = iter([f"'{bin_file}'", "y"])

    def _input_fn(prompt: str) -> str:
        seen_prompts.append(prompt)
        return next(answers)

    rc = mod.run_manifest(manifest_path, cfg, input_fn=_input_fn)
    assert rc == 0
    assert len(seen_prompts) == 2
    assert "provider=keyring" in seen_prompts[0] and "profile=prod" in seen_prompts[0]
    assert str(txt_file) in seen_prompts[1] and "provider=keyring" in seen_prompts[1]

    captured = capsys.readouterr()
    assert expected_b64 not in captured.out
    assert txt_val not in captured.out
    assert mod.sha8(expected_b64) in captured.out
    assert mod.sha8(txt_val) in captured.out

    stored = json.loads(sp_store.read_text(encoding="utf-8"))
    assert stored["PEER_CERT_B64"] == expected_b64
    assert stored["PEER_TOKEN_TXT"] == txt_val

    calls = _read_calls(sp_calls)
    set_calls = [c for c in calls if c["cmd"] == "set"]
    assert set_calls[0]["argv"] == ["--profile", "prod", "--provider", "keyring", "set", "PEER_CERT_B64"]
    assert Path(set_calls[0]["cwd"]).resolve() == proj_dir.resolve()
    assert expected_b64 not in json.dumps(set_calls[0]["argv"])


def test_getpass_cancellation_confirmation_whitespace_and_skip_if_present(tmp_path: Path):
    mod = _load_runner()
    ss_exe, ss_calls, _ = _make_fake_vault(
        tmp_path,
        declarations_toml=(
            '[profiles.default]\n'
            'REQ_KEY = {}\n'
            'OPT_KEY = {}\n'
            'ALREADY_KEY = {}\n'
        ),
        initial_secrets={"ALREADY_KEY": "already-present-secret-value"},
    )
    cfg = mod.RunnerConfig(sudo_secretspec_bin=str(ss_exe))

    # Ctrl+C and EOF map to EXIT_CANCELLED (4).
    m_req = _write_manifest(tmp_path, {"version": 1, "task": "cancel", "secrets": [{"name": "REQ_KEY"}]}, name="req.json")
    for exc_cls in (KeyboardInterrupt, EOFError):
        def _raise(_p: str, _cls=exc_cls) -> str:
            raise _cls()
        with pytest.raises(mod.StepError) as exc_c:
            mod.run_manifest(m_req, cfg, getpass_fn=_raise)
        assert exc_c.value.code == mod.EXIT_CANCELLED

    # Empty required input -> EXIT_CANCELLED (4).
    with pytest.raises(mod.StepError) as exc_blank:
        mod.run_manifest(m_req, cfg, getpass_fn=lambda _p: "")
    assert exc_blank.value.code == mod.EXIT_CANCELLED

    # Outer whitespace rejected when strip=false -> EXIT_USAGE (2).
    with pytest.raises(mod.StepError) as exc_ws:
        mod.run_manifest(m_req, cfg, getpass_fn=lambda _p: "  padded  ")
    assert exc_ws.value.code == mod.EXIT_USAGE

    # Confirm mismatch -> EXIT_USAGE (2).
    m_conf = _write_manifest(
        tmp_path,
        {"version": 1, "task": "conf", "secrets": [{"name": "REQ_KEY", "confirm": True}]},
        name="conf.json",
    )
    pair = iter(["secret-one", "secret-two"])
    with pytest.raises(mod.StepError) as exc_mismatch:
        mod.run_manifest(m_conf, cfg, getpass_fn=lambda _p: next(pair))
    assert exc_mismatch.value.code == mod.EXIT_USAGE

    # Optional blank + skip_if_present succeeds with zero set calls.
    m_skip = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "skip",
            "secrets": [
                {"name": "ALREADY_KEY", "skip_if_present": True},
                {"name": "OPT_KEY", "optional": True},
            ],
        },
        name="skip.json",
    )
    assert mod.run_manifest(m_skip, cfg, getpass_fn=lambda _p: "") == 0
    assert [c for c in _read_calls(ss_calls) if c["cmd"] == "set"] == []


def test_steps_argv_only_and_deterministic_exit_codes(tmp_path: Path):
    mod = _load_runner()
    marker = tmp_path / "step-arg.txt"
    shell_payload = "literal; touch pwned && echo $HOME"
    writer = [
        sys.executable,
        "-c",
        "import sys; from pathlib import Path; Path(sys.argv[1]).write_text(sys.argv[2], encoding='utf-8')",
        str(marker),
        shell_payload,
    ]
    m_ok = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "step-ok",
            "steps": [{"label": "write-literal", "argv": writer}],
            "postflight": [{"kind": "path_exists", "label": "check-marker", "path": str(marker), "type": "file"}],
        },
        name="step-ok.json",
    )
    assert mod.run_manifest(m_ok, mod.RunnerConfig()) == 0
    assert marker.read_text(encoding="utf-8") == shell_payload
    assert not (tmp_path / "pwned").exists()

    # Failing step maps to EXIT_OPERATION (5).
    m_fail = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "step-fail",
            "steps": [{"label": "boom", "argv": [sys.executable, "-c", "import sys; sys.exit(9)"], "fix": "fix step"}],
        },
        name="step-fail.json",
    )
    with pytest.raises(mod.StepError) as exc_op:
        mod.run_manifest(m_fail, mod.RunnerConfig())
    assert exc_op.value.code == mod.EXIT_OPERATION
    assert exc_op.value.fix == "fix step"

    # Interactive step timeout maps to EXIT_CANCELLED (4); non-interactive timeout maps to EXIT_OPERATION (5).
    m_to_int = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "step-timeout-int",
            "steps": [{"label": "slow-int", "argv": [sys.executable, "-c", "import time; time.sleep(5)"], "timeout": 1, "interactive": True}],
        },
        name="to-int.json",
    )
    with pytest.raises(mod.StepError) as exc_ti:
        mod.run_manifest(m_to_int, mod.RunnerConfig())
    assert exc_ti.value.code == mod.EXIT_CANCELLED


def test_store_failure_exit_6_and_readback_mismatch_exit_7_with_failure_notify(tmp_path: Path):
    mod = _load_runner()
    paseo_exe, paseo_calls = _make_fake_paseo(tmp_path, exit_code=0)

    # Store failure -> EXIT_STORE (6).
    ss_fail, _, _ = _make_fake_vault(tmp_path, name="ss-set-fail", set_exit_code=1)
    m_store = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "store-fail",
            "secrets": [{"name": "TEST_SECRET"}],
            "notify": {"agent_id": VALID_UUID, "on_failure": True},
        },
        name="store-fail.json",
    )
    with pytest.raises(mod.StepError) as exc_store:
        mod.run_manifest(
            m_store,
            mod.RunnerConfig(sudo_secretspec_bin=str(ss_fail), paseo_bin=str(paseo_exe)),
            getpass_fn=lambda _p: "synthetic-secret-xyz",
        )
    assert exc_store.value.code == mod.EXIT_STORE

    # Tampered readback -> EXIT_VERIFY (7) + non-secret failure notification.
    ss_tamper, _, _ = _make_fake_vault(tmp_path, name="ss-tamper", tamper_readback="corrupted-value")
    m_verify = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "verify-fail",
            "secrets": [{"name": "TEST_SECRET"}],
            "notify": {"agent_id": VALID_UUID, "on_failure": True},
        },
        name="verify-fail.json",
    )
    verify_input = "-".join(("verify", "input", "777"))
    with pytest.raises(mod.StepError) as exc_ver:
        mod.run_manifest(
            m_verify,
            mod.RunnerConfig(sudo_secretspec_bin=str(ss_tamper), paseo_bin=str(paseo_exe)),
            getpass_fn=lambda _p: verify_input,
        )
    assert exc_ver.value.code == mod.EXIT_VERIFY
    assert verify_input not in str(exc_ver.value)

    records = _read_calls(paseo_calls)
    assert len(records) == 2
    assert records[0][:7] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", VALID_UUID]
    assert records[1][:7] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", VALID_UUID]
    assert "exit_code=6" in records[0][7]
    assert "exit_code=7" in records[1][7]
    assert verify_input not in records[1][7]


def test_postflight_file_mode_rejects_wrong_mode_and_symlink(tmp_path: Path):
    mod = _load_runner()
    bad_file = tmp_path / "open.conf"
    bad_file.write_text("k=v\n", encoding="utf-8")
    bad_file.chmod(0o644)

    m_mode = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "mode-fail",
            "postflight": [{"kind": "file_mode", "label": "conf-mode", "path": str(bad_file), "mode": "0600"}],
        },
        name="mode.json",
    )
    with pytest.raises(mod.StepError) as exc_mode:
        mod.run_manifest(m_mode, mod.RunnerConfig())
    assert exc_mode.value.code == mod.EXIT_VERIFY
    assert "chmod 0600" in (exc_mode.value.fix or "")

    good_file = tmp_path / "private.conf"
    good_file.write_text("k=v\n", encoding="utf-8")
    good_file.chmod(0o600)
    sym = tmp_path / "sym.conf"
    sym.symlink_to(good_file)
    m_sym = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "sym-fail",
            "postflight": [{"kind": "file_mode", "label": "sym-mode", "path": str(sym), "mode": "0600"}],
        },
        name="sym.json",
    )
    with pytest.raises(mod.StepError) as exc_sym:
        mod.run_manifest(m_sym, mod.RunnerConfig())
    assert exc_sym.value.code == mod.EXIT_VERIFY


def test_dry_run_previews_without_mutating_vault_steps_paseo_or_report(tmp_path: Path):
    ss_exe, ss_calls, _ = _make_fake_vault(
        tmp_path,
        declarations_toml='[profiles.default]\nTEST_SECRET = {}\nCERT_B64 = {}\n',
    )
    paseo_exe, paseo_calls = _make_fake_paseo(tmp_path)
    cert_file = tmp_path / "cert.bin"
    cert_raw = b"synthetic-cert-content-dry-run"
    cert_file.write_bytes(cert_raw)
    step_marker = tmp_path / "should-not-exist"
    report_path = tmp_path / "dry-report.json"

    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "dry-run-task",
            "secrets": [
                {"name": "TEST_SECRET", "source": "getpass"},
                {"name": "CERT_B64", "source": "file_base64", "file_path": str(cert_file)},
            ],
            "steps": [
                {
                    "label": "touch-marker",
                    "argv": [sys.executable, "-c", f"from pathlib import Path; Path({str(step_marker)!r}).write_text('x')"],
                }
            ],
            "postflight": [{"kind": "path_exists", "label": "marker", "path": str(step_marker)}],
            "notify": {"agent_id": VALID_UUID},
        },
    )

    res = subprocess.run(
        [
            sys.executable,
            str(BIN_SCRIPT),
            "--dry-run",
            "--sudo-secretspec-bin",
            str(ss_exe),
            "--paseo-bin",
            str(paseo_exe),
            "--report-json",
            str(report_path),
            str(manifest_path),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert "VERDICT:" in res.stdout
    assert "[dry-run]" in res.stdout
    assert base64.b64encode(cert_raw).decode("ascii") not in res.stdout
    assert not step_marker.exists()
    assert not report_path.exists()
    assert not paseo_calls.exists()
    # Zero live vault reads or writes during --dry-run (never triggers Touch ID / sudo-ask).
    assert _read_calls(ss_calls) == []


def test_cli_env_var_injection_and_lead_of_resolution(tmp_path: Path):
    """Verify ADE_OPERATOR_*_BIN env injection works cleanly via subprocess without PATH prepending."""
    ss_exe, ss_calls, ss_store = _make_fake_vault(
        tmp_path,
        declarations_toml='[profiles.default]\nCERT_B64 = {}\n',
    )
    paseo_exe, paseo_calls = _make_fake_paseo(tmp_path, exit_code=0)
    lead_exe, lead_calls = _make_fake_lead_of(
        tmp_path,
        stdout=json.dumps({"repo": "djbclark-ade", "lead": OTHER_UUID, "verified": True, "state": "live"}) + "\n",
    )

    cert_file = tmp_path / "env-cert.bin"
    cert_bytes = b"synthetic-env-injected-secret-bytes"
    cert_file.write_bytes(cert_bytes)
    expected_b64 = base64.b64encode(cert_bytes).decode("ascii")

    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "env-inject-test",
            "secrets": [
                {"name": "CERT_B64", "source": "file_base64", "file_path": str(cert_file)},
            ],
            "notify": {"repo": "djbclark-ade"},
        },
    )

    env = dict(os.environ)
    env["ADE_OPERATOR_SUDO_SECRETSPEC_BIN"] = str(ss_exe)
    env["ADE_OPERATOR_PASEO_BIN"] = str(paseo_exe)
    env["ADE_OPERATOR_LEAD_OF_BIN"] = str(lead_exe)

    res = subprocess.run(
        [sys.executable, str(BIN_SCRIPT), str(manifest_path)],
        input="y\n",
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    assert expected_b64 not in res.stdout
    assert expected_b64 not in res.stderr
    assert json.loads(ss_store.read_text(encoding="utf-8"))["CERT_B64"] == expected_b64
    assert [c["cmd"] for c in _read_calls(ss_calls)] == ["export-declarations", "set", "get"]
    assert _read_calls(lead_calls) == [["get", "djbclark-ade", "--json"]]
    paseo_records = _read_calls(paseo_calls)
    assert len(paseo_records) == 1
    assert paseo_records[0][:7] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", OTHER_UUID]
    assert expected_b64 not in paseo_records[0][7]


def test_vault_get_error_paths_detach_causes_and_never_leak_secret(tmp_path: Path):
    mod = _load_runner()
    secret_marker = "TOP_SECRET_TIMEOUT_TOKEN_999"
    slow_exe = tmp_path / "slow-ss"
    slow_exe.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        f"sys.stdout.write({secret_marker!r})\n"
        "sys.stdout.flush()\n"
        "time.sleep(5)\n",
        encoding="utf-8",
    )
    slow_exe.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_to:
        mod.vault_get(
            "sudo-secretspec",
            "TIMEOUT_KEY",
            reason="timeout test",
            config=mod.RunnerConfig(sudo_secretspec_bin=str(slow_exe), timeout=1),
        )
    assert exc_to.value.code == mod.EXIT_PREFLIGHT
    assert exc_to.value.__cause__ is None
    assert exc_to.value.__context__ is None
    assert secret_marker not in str(exc_to.value)

    bad_utf8 = tmp_path / "bad-utf8-ss"
    bad_utf8.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'\\xff\\xfeSECRET_BYTES\\n')\n",
        encoding="utf-8",
    )
    bad_utf8.chmod(0o700)
    with pytest.raises(mod.StepError) as exc_dec:
        mod.vault_get(
            "sudo-secretspec",
            "BAD_UTF8_KEY",
            reason="utf8 test",
            config=mod.RunnerConfig(sudo_secretspec_bin=str(bad_utf8)),
        )
    assert exc_dec.value.code == mod.EXIT_PREFLIGHT
    assert exc_dec.value.__cause__ is None
    assert exc_dec.value.__context__ is None
    assert "SECRET_BYTES" not in str(exc_dec.value)


def test_atomic_write_private_refuses_symlink_and_non_private_mode(tmp_path: Path):
    mod = _load_runner()
    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    sym = tmp_path / "sym.json"
    sym.symlink_to(real)

    with pytest.raises(mod.StepError) as exc_sym:
        mod.atomic_write_private(sym, '{"ok": true}\n')
    assert exc_sym.value.code == mod.EXIT_STORE

    with pytest.raises(mod.StepError) as exc_mode:
        mod.atomic_write_private(tmp_path / "bad.json", "{}", mode=0o644)
    assert exc_mode.value.code == mod.EXIT_USAGE


def test_file_secret_edge_cases_symlink_empty_oversize_non_utf8_and_cancel(tmp_path: Path):
    mod = _load_runner()
    ss_exe, _, _ = _make_fake_vault(
        tmp_path,
        declarations_toml='[profiles.default]\nFILE_KEY = {}\n',
    )
    cfg = mod.RunnerConfig(sudo_secretspec_bin=str(ss_exe))

    # Symlinked source file refused with EXIT_USAGE (2) after confirmation.
    real_f = tmp_path / "real.bin"
    real_f.write_bytes(b"abc")
    sym_f = tmp_path / "sym.bin"
    sym_f.symlink_to(real_f)
    m_sym = _write_manifest(
        tmp_path,
        {"version": 1, "task": "sym-src", "secrets": [{"name": "FILE_KEY", "source": "file_base64", "file_path": str(sym_f)}]},
        name="sym-src.json",
    )
    with pytest.raises(mod.StepError) as exc_sym:
        mod.run_manifest(m_sym, cfg, input_fn=lambda _p: "y")
    assert exc_sym.value.code == mod.EXIT_USAGE

    # Empty source file refused with EXIT_USAGE (2).
    empty_f = tmp_path / "empty.bin"
    empty_f.write_bytes(b"")
    m_empty = _write_manifest(
        tmp_path,
        {"version": 1, "task": "empty-src", "secrets": [{"name": "FILE_KEY", "source": "file_base64", "file_path": str(empty_f)}]},
        name="empty-src.json",
    )
    with pytest.raises(mod.StepError) as exc_empty:
        mod.run_manifest(m_empty, cfg, input_fn=lambda _p: "y")
    assert exc_empty.value.code == mod.EXIT_USAGE

    # Oversized source file refused with EXIT_USAGE (2).
    big_f = tmp_path / "big.bin"
    big_f.write_bytes(b"x" * 64)
    m_big = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "big-src",
            "secrets": [{"name": "FILE_KEY", "source": "file_base64", "file_path": str(big_f), "max_file_bytes": 32}],
        },
        name="big-src.json",
    )
    with pytest.raises(mod.StepError) as exc_big:
        mod.run_manifest(m_big, cfg, input_fn=lambda _p: "y")
    assert exc_big.value.code == mod.EXIT_USAGE

    # Non-UTF-8 file with source='file' refused with EXIT_USAGE (2) suggesting file_base64.
    bin_f = tmp_path / "raw.bin"
    bin_f.write_bytes(b"\xff\xfe\x00\x01")
    m_bin = _write_manifest(
        tmp_path,
        {"version": 1, "task": "non-utf8-src", "secrets": [{"name": "FILE_KEY", "source": "file", "file_path": str(bin_f)}]},
        name="non-utf8-src.json",
    )
    with pytest.raises(mod.StepError) as exc_bin:
        mod.run_manifest(m_bin, cfg, input_fn=lambda _p: "y")
    assert exc_bin.value.code == mod.EXIT_USAGE
    assert "file_base64" in str(exc_bin.value)

    # Prompted file_base64 cancelled (EOFError) -> EXIT_CANCELLED (4).
    m_prompt = _write_manifest(
        tmp_path,
        {"version": 1, "task": "cancel-file", "secrets": [{"name": "FILE_KEY", "source": "file_base64"}]},
        name="cancel-file.json",
    )

    def _eof(_p: str) -> str:
        raise EOFError()

    with pytest.raises(mod.StepError) as exc_eof:
        mod.run_manifest(m_prompt, cfg, input_fn=_eof)
    assert exc_eof.value.code == mod.EXIT_CANCELLED


def test_preflight_postflight_command_missing_backend_and_notify_override(tmp_path: Path):
    mod = _load_runner()

    # Missing backend binary -> EXIT_PREFLIGHT (3) with fix hint.
    m_nobin = _write_manifest(
        tmp_path,
        {"version": 1, "task": "no-bin", "secrets": [{"name": "TEST_SECRET"}]},
        name="no-bin.json",
    )
    with pytest.raises(mod.StepError) as exc_nobin:
        mod.run_manifest(m_nobin, mod.RunnerConfig(sudo_secretspec_bin=str(tmp_path / "does-not-exist")))
    assert exc_nobin.value.code == mod.EXIT_PREFLIGHT
    assert "--sudo-secretspec-bin" in (exc_nobin.value.fix or "")

    # Failing preflight command -> EXIT_PREFLIGHT (3).
    m_pre = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "pre-cmd-fail",
            "preflight": [{"kind": "command", "label": "check-pre", "argv": [sys.executable, "-c", "import sys; sys.exit(1)"], "fix": "fix pre"}],
        },
        name="pre-fail.json",
    )
    with pytest.raises(mod.StepError) as exc_pre:
        mod.run_manifest(m_pre, mod.RunnerConfig())
    assert exc_pre.value.code == mod.EXIT_PREFLIGHT
    assert exc_pre.value.fix == "fix pre"

    # Failing postflight command -> EXIT_VERIFY (7).
    m_post = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "post-cmd-fail",
            "postflight": [{"kind": "command", "label": "check-post", "argv": [sys.executable, "-c", "import sys; sys.exit(2)"], "fix": "fix post"}],
        },
        name="post-fail.json",
    )
    with pytest.raises(mod.StepError) as exc_post:
        mod.run_manifest(m_post, mod.RunnerConfig())
    assert exc_post.value.code == mod.EXIT_VERIFY
    assert exc_post.value.fix == "fix post"

    # CLI --notify-agent overrides manifest notify.agent_id.
    paseo_exe, paseo_calls = _make_fake_paseo(tmp_path, exit_code=5)
    m_notify = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "override-notify",
            "notify": {"agent_id": VALID_UUID},
        },
        name="override-notify.json",
    )
    rc = mod.run_manifest(
        m_notify,
        mod.RunnerConfig(notify_agent=OTHER_UUID, paseo_bin=str(paseo_exe)),
    )
    assert rc == 0
    paseo_records = _read_calls(paseo_calls)
    assert len(paseo_records) == 1
    assert paseo_records[0][:7] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", OTHER_UUID]


def test_dry_run_skips_preflight_command_subprocesses(tmp_path: Path, monkeypatch, capsys):
    mod = _load_runner()
    marker = tmp_path / "preflight-should-not-run"
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "dry-run-preflight-cmd",
            "preflight": [
                {
                    "kind": "command",
                    "label": "untrusted-probe",
                    "argv": [
                        sys.executable,
                        "-c",
                        f"from pathlib import Path; Path({str(marker)!r}).write_text('ran', encoding='utf-8')",
                    ],
                }
            ],
        },
        name="dry-preflight.json",
    )

    spawned: list[Any] = []

    def _forbid_run(*args, **kwargs):
        spawned.append((args, kwargs))
        raise AssertionError("subprocess.run must not be called for preflight command during --dry-run")

    monkeypatch.setattr(mod.subprocess, "run", _forbid_run)
    rc = mod.run_manifest(manifest_path, mod.RunnerConfig(dry_run=True))
    assert rc == 0
    assert spawned == []
    assert not marker.exists()
    out = capsys.readouterr().out
    assert "[dry-run] preflight untrusted-probe" in out
    assert "skipped in dry-run" in out

    # Also verify via CLI subprocess that marker is never created during --dry-run.
    monkeypatch.undo()
    res = subprocess.run(
        [sys.executable, str(BIN_SCRIPT), "--dry-run", str(manifest_path)],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert not marker.exists()
    assert "skipped in dry-run" in res.stdout


def test_skip_if_present_enforces_min_len_and_max_len_bounds(tmp_path: Path):
    mod = _load_runner()
    ss_exe, ss_calls, ss_store = _make_fake_vault(
        tmp_path,
        declarations_toml=(
            '[profiles.default]\n'
            'SHORT_KEY = {}\n'
            'LONG_KEY = {}\n'
            'VALID_KEY = {}\n'
        ),
        initial_secrets={
            "SHORT_KEY": "x",
            "LONG_KEY": "a" * 20,
            "VALID_KEY": "ok-length-val",
        },
    )
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "skip-bounds",
            "secrets": [
                {"name": "SHORT_KEY", "skip_if_present": True, "min_len": 32},
                {"name": "LONG_KEY", "skip_if_present": True, "max_len": 8},
                {"name": "VALID_KEY", "skip_if_present": True, "min_len": 5, "max_len": 20},
            ],
        },
        name="skip-bounds.json",
    )

    replacement_short = "r" * 32
    replacement_long = "short-ok"
    prompted_for: list[str] = []

    def _fake_getpass(prompt: str) -> str:
        prompted_for.append(prompt)
        if "SHORT_KEY" in prompt:
            return replacement_short
        if "LONG_KEY" in prompt:
            return replacement_long
        raise AssertionError(f"unexpected prompt: {prompt}")

    rc = mod.run_manifest(
        manifest_path,
        mod.RunnerConfig(sudo_secretspec_bin=str(ss_exe)),
        getpass_fn=_fake_getpass,
    )
    assert rc == 0
    assert len(prompted_for) == 2
    assert any("SHORT_KEY" in p for p in prompted_for)
    assert any("LONG_KEY" in p for p in prompted_for)
    assert not any("VALID_KEY" in p for p in prompted_for)

    stored = json.loads(ss_store.read_text(encoding="utf-8"))
    assert stored["SHORT_KEY"] == replacement_short
    assert stored["LONG_KEY"] == replacement_long
    assert stored["VALID_KEY"] == "ok-length-val"
    set_targets = [c["target"] for c in _read_calls(ss_calls) if c["cmd"] == "set"]
    assert set_targets == ["SHORT_KEY", "LONG_KEY"]


def test_dry_run_skips_live_vault_reads_and_help_documents_behavior(tmp_path: Path, monkeypatch, capsys):
    """Issue #1576 (1): --dry-run skips export-declarations, secret_present, skip_if_present, and file_path reads."""
    mod = _load_runner()
    ss_exe, ss_calls, _ = _make_fake_vault(tmp_path, declarations_toml="[profiles.default]\n")
    missing_file = tmp_path / "does-not-exist.bin"

    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "dry-run-no-vault",
            "preflight": [
                {"kind": "secret_declared", "label": "decl-check", "name": "UNDECLARED_A"},
                {"kind": "secret_present", "label": "present-check", "name": "MISSING_B"},
            ],
            "secrets": [
                {"name": "UNDECLARED_A", "source": "getpass", "skip_if_present": True},
                {"name": "FILE_SECRET", "source": "file_base64", "file_path": str(missing_file), "skip_if_present": True},
            ],
            "postflight": [
                {"kind": "secret_present", "label": "post-check", "name": "UNDECLARED_A"},
            ],
        },
        name="dry-no-vault.json",
    )

    def _forbid_run(*args, **kwargs):
        raise AssertionError(f"subprocess.run must not be invoked for vault reads in --dry-run: {args}")

    monkeypatch.setattr(mod.subprocess, "run", _forbid_run)
    rc = mod.run_manifest(manifest_path, mod.RunnerConfig(dry_run=True, sudo_secretspec_bin=str(ss_exe)))
    assert rc == 0
    assert _read_calls(ss_calls) == []
    out = capsys.readouterr().out
    assert "skipped in dry-run" in out
    assert "skip_if_present check skipped in dry-run" in out

    monkeypatch.undo()
    help_res = subprocess.run([sys.executable, str(BIN_SCRIPT), "--help"], capture_output=True, text=True)
    assert help_res.returncode == 0
    assert "live vault reads" in help_res.stdout
    assert "Touch ID" in help_res.stdout

    skill_text = SKILL_MD.read_text(encoding="utf-8")
    assert "Touch ID" in skill_text
    assert "export-declarations" in skill_text


@pytest.mark.parametrize(
    ("exit_code", "stdout", "expected_ok"),
    [
        (0, '{"status": "sent"}\n', True),
        (0, '{"status": "completed"}\n', True),
        (0, '{"status": "queued"}\n', True),
        (5, '{"status": "queued"}\n', True),
        (0, '{"data": {"status": "queued"}}\n', False),
        (5, '{"data": {"status": "queued"}}\n', False),
        (0, '{"status": "error", "data": {"status": "queued"}}\n', False),
        (5, '{"status": "error", "data": {"status": "queued"}}\n', False),
        (0, "", False),
        (0, "not-json\n", False),
        (0, '{"status": "failed"}\n', False),
        (0, '{"ok": true}\n', False),
        (5, '{"status": "sent"}\n', False),
        (5, '{"status": "error"}\n', False),
        (5, "plain text\n", False),
        (1, '{"status": "sent"}\n', False),
        (4, '{"status": "queued"}\n', False),
    ],
)
def test_notify_agent_behavior_queue_and_json_receipt_validation(
    tmp_path: Path, exit_code: int, stdout: str, expected_ok: bool
):
    """Issue #1576 (2): notify_agent passes --behavior queue and verifies top-level JSON receipt + exit code."""
    mod = _load_runner()
    paseo_exe, paseo_calls = _make_fake_paseo(tmp_path, exit_code=exit_code, stdout=stdout)
    ok = mod.notify_agent(
        VALID_UUID,
        "summary ok",
        config=mod.RunnerConfig(paseo_bin=str(paseo_exe)),
    )
    assert ok is expected_ok
    calls = _read_calls(paseo_calls)
    assert len(calls) == 1
    assert calls[0][:7] == ["send", "--json", "--no-wait", "--behavior", "queue", "--", VALID_UUID]


def test_resolve_notify_agent_requires_verified_structured_json(tmp_path: Path):
    """Issue #1576 (3): resolve_notify_agent requires verified: true, matching repo, state == 'live', and canonical UUID."""
    mod = _load_runner()
    manifest = {"notify": {"repo": "djbclark-ade"}}
    workspace_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    stale_uuid = "99999999-8888-4777-8666-555555555555"

    # Verified JSON with other UUIDs appearing earlier in the object must pick `lead`, never the first UUID.
    rich_json = json.dumps(
        {
            "workspace_id": workspace_uuid,
            "stale_record": stale_uuid,
            "repo": "djbclark-ade",
            "verified": True,
            "state": "live",
            "lead": OTHER_UUID,
        }
    )
    lead_ok, calls_ok = _make_fake_lead_of(tmp_path, name="lead-ok", stdout=rich_json + "\n")
    assert mod.resolve_notify_agent(manifest, mod.RunnerConfig(lead_of_bin=str(lead_ok))) == OTHER_UUID
    assert _read_calls(calls_ok) == [["get", "djbclark-ade", "--json"]]

    # Prose output, unverified JSON, missing/mismatched repo, non-live/missing state, or invalid UUID must return None.
    bad_outputs = [
        f"djbclark-ade: {VALID_UUID[:7]} ({VALID_UUID}) [verified]\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": False, "state": "live"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "state": "live"}) + "\n",
        json.dumps({"lead": VALID_UUID, "verified": True, "state": "live"}) + "\n",
        json.dumps({"repo": None, "lead": VALID_UUID, "verified": True, "state": "live"}) + "\n",
        json.dumps({"repo": "other-repo", "lead": VALID_UUID, "verified": True, "state": "live"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True, "state": "archived"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True, "state": "gone"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True, "state": "closed"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True, "state": "error"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": VALID_UUID, "verified": True, "state": "unknown"}) + "\n",
        json.dumps({"repo": "djbclark-ade", "lead": "--not-a-uuid", "verified": True, "state": "live"}) + "\n",
        json.dumps([VALID_UUID]) + "\n",
    ]
    for idx, out in enumerate(bad_outputs):
        lead_bad, _ = _make_fake_lead_of(tmp_path, name=f"lead-bad-{idx}", stdout=out)
        assert mod.resolve_notify_agent(manifest, mod.RunnerConfig(lead_of_bin=str(lead_bad))) is None


@pytest.mark.parametrize(
    "bad_provider",
    [
        "dotenv:///tmp/leaked.env",
        "dotenv://.env",
        "dotenv",
        "file:///tmp/out",
        "file",
        "env",
        "null",
        "plaintext",
        "../keyring",
        "custom://vault",
        "onepassword://vault",
        "1password",
        "bitwarden",
        "aws-secrets-manager",
        "gcp-secret-manager",
        "azure-key-vault",
    ],
)
def test_provider_restriction_rejects_plaintext_and_file_providers(tmp_path: Path, bad_provider: str):
    """Issue #1576 (4a): _PROVIDER_RE and verified allowlist disallow dotenv://, URIs, and unverified providers."""
    mod = _load_runner()
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "bad-provider",
            "secretspec": {"backend": "secretspec", "provider": bad_provider},
            "secrets": [{"name": "API_KEY"}],
        },
        name="bad-prov.json",
    )
    with pytest.raises(mod.StepError) as exc_info:
        mod.load_and_validate_manifest(manifest_path)
    assert exc_info.value.code == mod.EXIT_USAGE
    assert "disallowed" in str(exc_info.value)


@pytest.mark.parametrize(
    "good_provider",
    ["keyring", "onepassword", "lastpass", "pass", "gopass", "vault", "openbao", "bw", "bws", "awssm", "gcsm", "akv"],
)
def test_provider_allowlist_accepts_verified_secretspec_providers(tmp_path: Path, good_provider: str):
    """Verified SecretSpec bare vault provider names are accepted."""
    mod = _load_runner()
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "good-provider",
            "secretspec": {"backend": "secretspec", "provider": good_provider},
            "secrets": [{"name": "API_KEY"}],
        },
        name=f"good-prov-{good_provider}.json",
    )
    loaded = mod.load_and_validate_manifest(manifest_path)
    assert loaded["secrets"][0]["provider"] == good_provider


def test_prompts_display_vault_target_and_provider_before_input(tmp_path: Path, capsys):
    """Issue #1576 (4b): getpass and file prompts clearly show backend, profile, provider (or source config), and cwd."""
    mod = _load_runner()
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "secretspec.toml").write_text('[profiles.dev]\nMY_KEY = {}\n', encoding="utf-8")
    sp_exe, _, _ = _make_fake_vault(tmp_path, name="fake-sp-prompt")
    manifest_path = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "show-target",
            "secretspec": {
                "backend": "secretspec",
                "profile": "dev",
                "provider": "keyring",
                "cwd": str(proj_dir),
            },
            "secrets": [{"name": "MY_KEY", "source": "getpass"}],
        },
        name="show-target.json",
    )

    seen_prompts: list[str] = []
    synthetic_val = "-".join(("entered", "val", "9911"))

    def _capture_getpass(prompt: str) -> str:
        seen_prompts.append(prompt)
        return synthetic_val

    rc = mod.run_manifest(
        manifest_path,
        mod.RunnerConfig(secretspec_bin=str(sp_exe)),
        getpass_fn=_capture_getpass,
    )
    assert rc == 0
    assert len(seen_prompts) == 1
    assert "secretspec" in seen_prompts[0]
    assert "profile=dev" in seen_prompts[0]
    assert "provider=keyring" in seen_prompts[0]
    assert str(proj_dir) in seen_prompts[0]
    out = capsys.readouterr().out
    assert "target: MY_KEY -> secretspec (profile=dev, provider=keyring" in out
    assert synthetic_val not in out

    # Omitted provider on secretspec explains where secretspec resolves its provider from.
    manifest_default_prov = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "show-default-prov",
            "secretspec": {
                "backend": "secretspec",
                "profile": "dev",
                "cwd": str(proj_dir),
            },
            "secrets": [{"name": "MY_KEY", "source": "getpass"}],
        },
        name="show-default-prov.json",
    )
    default_prompts: list[str] = []
    rc2 = mod.run_manifest(
        manifest_default_prov,
        mod.RunnerConfig(secretspec_bin=str(sp_exe)),
        getpass_fn=lambda p: (default_prompts.append(p), synthetic_val)[1],
    )
    assert rc2 == 0
    assert len(default_prompts) == 1
    assert "secretspec.toml" in default_prompts[0]
    assert str(proj_dir / "secretspec.toml") in default_prompts[0]


def test_manifest_file_path_requires_explicit_operator_confirmation(tmp_path: Path):
    """Issue #1576 (5): manifest file_path must be explicitly confirmed before reading or storing."""
    mod = _load_runner()
    ss_exe, ss_calls, _ = _make_fake_vault(
        tmp_path,
        declarations_toml='[profiles.default]\nREQ_FILE = {}\nOPT_FILE = {}\n',
    )
    cfg = mod.RunnerConfig(sudo_secretspec_bin=str(ss_exe))

    # Point at a nonexistent file: declining must fail EXIT_CANCELLED (4) BEFORE opening the file (which would be EXIT_USAGE).
    unopened_path = tmp_path / "must-not-be-opened.key"
    m_req = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "confirm-file-req",
            "secrets": [{"name": "REQ_FILE", "source": "file_base64", "file_path": str(unopened_path)}],
        },
        name="confirm-req.json",
    )

    for response in ("", "n", "no", "maybe"):
        seen: list[str] = []
        with pytest.raises(mod.StepError) as exc_dec:
            mod.run_manifest(m_req, cfg, input_fn=lambda p, r=response, s=seen: (s.append(p), r)[1])
        assert exc_dec.value.code == mod.EXIT_CANCELLED
        assert len(seen) == 1
        assert str(unopened_path) in seen[0]
        assert "sudo-secretspec" in seen[0]

    def _raise_eof(_p: str) -> str:
        raise EOFError()

    with pytest.raises(mod.StepError) as exc_eof:
        mod.run_manifest(m_req, cfg, input_fn=_raise_eof)
    assert exc_eof.value.code == mod.EXIT_CANCELLED

    # Optional manifest file_path declined skips cleanly with zero vault set calls.
    m_opt = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "confirm-file-opt",
            "secrets": [{"name": "OPT_FILE", "source": "file", "file_path": str(unopened_path), "optional": True}],
        },
        name="confirm-opt.json",
    )
    assert mod.run_manifest(m_opt, cfg, input_fn=lambda _p: "n") == 0
    assert [c for c in _read_calls(ss_calls) if c["cmd"] == "set"] == []


@pytest.mark.parametrize(
    "bad_fragment",
    [
        "\rConfirm reading file /tmp/harmless.txt [y/N]: \x1b[2K",
        "\x1b[31mfake\x1b[0m",
        "\nfake-line",
        "\x7fdel",
        "\x9b2K",
        "\u202etxt.gnp",
        "\u2028linesep",
    ],
)
def test_manifest_paths_reject_control_and_bidi_characters(tmp_path: Path, bad_fragment: str):
    """Adversary Finding 1: file_path and cwd reject control/ESC/bidi chars at validation (exit 2)."""
    mod = _load_runner()
    spoofed = f"/tmp/real-dir/{bad_fragment}"

    manifests = [
        {
            "version": 1,
            "task": "spoof-file-path",
            "secrets": [{"name": "MY_KEY", "source": "file_base64", "file_path": spoofed}],
        },
        {
            "version": 1,
            "task": "spoof-default-cwd",
            "secretspec": {"backend": "secretspec", "cwd": spoofed},
            "secrets": [{"name": "MY_KEY", "source": "getpass"}],
        },
        {
            "version": 1,
            "task": "spoof-secret-cwd",
            "secretspec": {"backend": "secretspec"},
            "secrets": [{"name": "MY_KEY", "source": "getpass", "cwd": spoofed}],
        },
        {
            "version": 1,
            "task": "spoof-step-cwd",
            "steps": [{"label": "s1", "argv": ["true"], "cwd": spoofed}],
        },
        {
            "version": 1,
            "task": "spoof-pre-path",
            "preflight": [{"kind": "path_exists", "path": spoofed}],
        },
        {
            "version": 1,
            "task": "spoof-post-path",
            "postflight": [{"kind": "file_mode", "path": spoofed, "mode": "0600"}],
        },
    ]
    for idx, doc in enumerate(manifests):
        p = _write_manifest(tmp_path, doc, name=f"spoof-{idx}.json")
        with pytest.raises(mod.StepError) as exc_info:
            mod.load_and_validate_manifest(p)
        assert exc_info.value.code == mod.EXIT_USAGE
        assert "control" in str(exc_info.value).lower()


def test_prompts_escape_paths_and_never_emit_raw_control_or_bidi_chars(tmp_path: Path):
    """Adversary Finding 1: even direct helper calls quote paths safely and never emit raw control/bidi chars."""
    mod = _load_runner()
    hostile_cwd = "/tmp/real\r\x1b[2K\u202efake"
    target = mod._format_vault_target(
        {"backend": "secretspec", "profile": "dev", "provider": "keyring", "cwd": hostile_cwd}
    )
    assert "\r" not in target
    assert "\x1b" not in target
    assert "\u202e" not in target

    # Direct call to read_secret_from_file with unvalidated hostile file_path fails closed before prompting.
    prompted: list[str] = []
    with pytest.raises(mod.StepError) as exc_info:
        mod.read_secret_from_file(
            {
                "name": "MY_KEY",
                "source": "file_base64",
                "file_path": "/tmp/real\r\x1b[2Kfake",
                "backend": "sudo-secretspec",
                "profile": "default",
                "optional": False,
                "max_file_bytes": 1024,
            },
            encode_base64=True,
            input_fn=lambda p: (prompted.append(p), "n")[1],
        )
    assert exc_info.value.code == mod.EXIT_USAGE
    assert prompted == []

    # Clean file_path is quoted in the confirmation prompt and contains no raw control chars.
    clean_file = tmp_path / "clean.bin"
    clean_prompts: list[str] = []
    with pytest.raises(mod.StepError) as exc_cancel:
        mod.read_secret_from_file(
            {
                "name": "MY_KEY",
                "source": "file_base64",
                "file_path": str(clean_file),
                "backend": "sudo-secretspec",
                "profile": "default",
                "optional": False,
                "max_file_bytes": 1024,
            },
            encode_base64=True,
            input_fn=lambda p: (clean_prompts.append(p), "n")[1],
        )
    assert exc_cancel.value.code == mod.EXIT_CANCELLED
    assert len(clean_prompts) == 1
    assert repr(str(clean_file)) in clean_prompts[0]
    assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_prompts[0])


def test_manifest_depth_size_and_node_caps_exit_cleanly_without_traceback(tmp_path: Path):
    """Issue #1576 (6): deeply nested or oversized manifests exit 2 cleanly without a Python traceback."""
    mod = _load_runner()

    # Deeply nested manifest (depth 2000, well above Python's recursion limit) exits 2 with no traceback.
    deep_path = tmp_path / "deep.json"
    deep_path.write_text('{"a":' * 2000 + "1" + "}" * 2000, encoding="utf-8")
    deep_path.chmod(0o600)
    res_deep = subprocess.run([sys.executable, str(BIN_SCRIPT), str(deep_path)], capture_output=True, text=True)
    assert res_deep.returncode == mod.EXIT_USAGE
    assert "Traceback" not in res_deep.stderr
    assert "nesting depth" in res_deep.stderr

    # Moderate nesting above MAX_MANIFEST_DEPTH (e.g., 40) also exits 2 cleanly.
    mid_path = tmp_path / "mid-deep.json"
    mid_path.write_text('{"a":' * 40 + "1" + "}" * 40, encoding="utf-8")
    mid_path.chmod(0o600)
    res_mid = subprocess.run([sys.executable, str(BIN_SCRIPT), str(mid_path)], capture_output=True, text=True)
    assert res_mid.returncode == mod.EXIT_USAGE
    assert "Traceback" not in res_mid.stderr
    assert "nesting depth" in res_mid.stderr

    # Oversized manifest (> MAX_MANIFEST_BYTES) exits 2 cleanly with no traceback.
    big_path = tmp_path / "oversized.json"
    big_path.write_text('{"version": 1, "task": "big", "description": "' + "a" * (mod.MAX_MANIFEST_BYTES + 128) + '"}', encoding="utf-8")
    big_path.chmod(0o600)
    res_big = subprocess.run([sys.executable, str(BIN_SCRIPT), str(big_path)], capture_output=True, text=True)
    assert res_big.returncode == mod.EXIT_USAGE
    assert "Traceback" not in res_big.stderr
    assert "size limit" in res_big.stderr

    # Wide manifest exceeding MAX_MANIFEST_NODES exits 2 cleanly.
    wide_path = tmp_path / "wide.json"
    wide_path.write_text("{" + '"version": 1, "task": "w", "extra": [' + ",".join(["1"] * (mod.MAX_MANIFEST_NODES + 5)) + "]}", encoding="utf-8")
    wide_path.chmod(0o600)
    with pytest.raises(mod.StepError) as exc_wide:
        mod.load_and_validate_manifest(wide_path)
    assert exc_wide.value.code == mod.EXIT_USAGE
    assert "structure size" in str(exc_wide.value)

    # Braces/brackets inside JSON strings must NOT count toward nesting depth.
    str_braces = _write_manifest(
        tmp_path,
        {"version": 1, "task": "string-braces", "description": "{" * 60 + '\\"' + "[" * 60},
        name="string-braces.json",
    )
    loaded = mod.load_and_validate_manifest(str_braces)
    assert loaded["task"] == "string-braces"


def test_sudo_secretspec_profile_provider_rejection_and_report_on_failure(tmp_path: Path):
    """Issue #1576 (7): sudo-secretspec rejects non-default profile/provider on get/set (allows read-only secret_declared profile); --report-json writes on runtime failure."""
    mod = _load_runner()

    # Non-default profile or provider override on sudo-secretspec get/set targets fails closed with EXIT_USAGE (2).
    bad_manifests = [
        {"version": 1, "task": "ss-prof-def", "secretspec": {"backend": "sudo-secretspec", "profile": "staging"}},
        {"version": 1, "task": "ss-prov-def", "secretspec": {"backend": "sudo-secretspec", "provider": "keyring"}},
        {"version": 1, "task": "ss-prof-sec", "secrets": [{"name": "MY_KEY", "backend": "sudo-secretspec", "profile": "prod"}]},
        {"version": 1, "task": "ss-prov-sec", "secrets": [{"name": "MY_KEY", "backend": "sudo-secretspec", "provider": "keyring"}]},
        {"version": 1, "task": "ss-prof-pre-get", "preflight": [{"kind": "secret_present", "name": "MY_KEY", "profile": "prod"}]},
        {"version": 1, "task": "ss-prof-post", "postflight": [{"kind": "secret_present", "name": "MY_KEY", "profile": "prod"}]},
    ]
    for idx, doc in enumerate(bad_manifests):
        p = _write_manifest(tmp_path, doc, name=f"bad-ss-{idx}.json")
        with pytest.raises(mod.StepError) as exc_bad:
            mod.load_and_validate_manifest(p)
        assert exc_bad.value.code == mod.EXIT_USAGE
        assert "sudo-secretspec" in str(exc_bad.value)

    # Read-only preflight `secret_declared` on sudo-secretspec DOES support non-default profiles because export-declarations returns all profiles.
    ss_decl, _, _ = _make_fake_vault(
        tmp_path,
        name="ss-decl-prod",
        declarations_toml='[profiles.default]\nDEF_KEY = {}\n[profiles.prod]\nPROD_ONLY_KEY = {}\n',
    )
    m_decl_ok = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "ss-decl-prod-ok",
            "preflight": [{"kind": "secret_declared", "name": "PROD_ONLY_KEY", "profile": "prod"}],
        },
        name="ss-decl-prod-ok.json",
    )
    assert mod.run_manifest(m_decl_ok, mod.RunnerConfig(sudo_secretspec_bin=str(ss_decl))) == 0

    m_decl_miss = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "ss-decl-prod-miss",
            "preflight": [{"kind": "secret_declared", "name": "DEF_KEY", "profile": "prod"}],
        },
        name="ss-decl-prod-miss.json",
    )
    with pytest.raises(mod.StepError) as exc_decl_miss:
        mod.run_manifest(m_decl_miss, mod.RunnerConfig(sudo_secretspec_bin=str(ss_decl)))
    assert exc_decl_miss.value.code == mod.EXIT_PREFLIGHT

    # Mixed-backend manifest: secretspec defaults (prod/keyring) + one sudo-secretspec item inheriting default/None.
    mixed = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "mixed-backends",
            "secretspec": {"backend": "secretspec", "profile": "prod", "provider": "keyring"},
            "secrets": [
                {"name": "SP_KEY"},
                {"name": "SUDO_KEY", "backend": "sudo-secretspec"},
            ],
        },
        name="mixed.json",
    )
    loaded = mod.load_and_validate_manifest(mixed)
    assert loaded["secrets"][0]["profile"] == "prod"
    assert loaded["secrets"][0]["provider"] == "keyring"
    assert loaded["secrets"][1]["profile"] == "default"
    assert loaded["secrets"][1]["provider"] is None

    # --report-json writes private (0600) non-secret report on post-validation runtime failures.
    ss_fail, _, _ = _make_fake_vault(tmp_path, name="ss-report-fail", set_exit_code=1)
    paseo_exe, _ = _make_fake_paseo(tmp_path, name="paseo-report-fail", exit_code=0)
    fail_report_path = tmp_path / "fail-report.json"
    m_fail = _write_manifest(
        tmp_path,
        {
            "version": 1,
            "task": "report-on-fail",
            "secrets": [{"name": "TEST_SECRET"}],
            "notify": {"agent_id": VALID_UUID, "on_failure": True},
        },
        name="report-fail.json",
    )
    entered_secret = "-".join(("fail", "report", "val", "4455"))
    with pytest.raises(mod.StepError) as exc_fail:
        mod.run_manifest(
            m_fail,
            mod.RunnerConfig(
                sudo_secretspec_bin=str(ss_fail),
                paseo_bin=str(paseo_exe),
                report_json=fail_report_path,
            ),
            getpass_fn=lambda _p: entered_secret,
        )
    assert exc_fail.value.code == mod.EXIT_STORE
    assert fail_report_path.is_file()
    assert stat.S_IMODE(fail_report_path.stat().st_mode) == 0o600
    raw_report = fail_report_path.read_text(encoding="utf-8")
    assert entered_secret not in raw_report
    report_obj = json.loads(raw_report)
    assert report_obj["task"] == "report-on-fail"
    assert report_obj["exit_code"] == mod.EXIT_STORE
    assert report_obj["phase"] == "secrets"
    assert report_obj["notified"] is True
    assert report_obj["measurements"] == []

    # Invalid manifest (EXIT_USAGE before execution) does NOT write --report-json.
    unused_report = tmp_path / "unused-report.json"
    bad_m = _write_manifest(tmp_path, {"version": 999, "task": "bad-ver"}, name="bad-ver.json")
    with pytest.raises(mod.StepError) as exc_ver:
        mod.run_manifest(bad_m, mod.RunnerConfig(report_json=unused_report))
    assert exc_ver.value.code == mod.EXIT_USAGE
    assert not unused_report.exists()




