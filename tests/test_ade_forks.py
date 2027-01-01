"""Fork policy validation and actual installer execution containment."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bin"))
import ade_forks as forks
import ade_install as install


@pytest.fixture
def policy(tmp_path, monkeypatch):
    path = tmp_path / "forks.toml"
    path.write_text('''schema_version = 1
[[component]]
id = "pilot"
owner = "djbclark-ade"
upstream = "https://github.com/upstream/pilot"
fork = "https://github.com/djbclark/pilot"
channel = "stable"
strategy = "merge"
compatibility_group = "pilot"
catalog_ids = ["pilot"]
required_features = ["retains-feature"]
''')
    monkeypatch.setattr(forks, "POLICY_PATH", path)
    return path


def catalog(tmp_path, cid="pilot", *, system=False):
    row = {
        "id": cid, "class": "hard", "install_argv": ["install-command"],
        "update_argv": ["update-command"], "probe_argv": ["probe-command"],
    }
    if system:
        row.update(needs_system=True, system_argv=["system-install-command"])
    return install.Catalog({"component": [row]}, tmp_path / "catalog.toml", root=tmp_path)


def test_repo_policy_and_observation_do_not_claim_qualification():
    rows = forks.load_policy()
    report = forks.inspect_policy(rows, [])
    assert {row["id"] for row in rows} >= {"paseo", "ade-plugins", "cfengine-libntech"}
    assert report["policy_valid"] is True
    assert all(not row["eligible"] and not row["authorized"] for row in report["components"])
    assert all(row["running_revision"] is None for row in report["components"])
    for row in rows:
        assert not row["fork"].startswith("https://github.com/djbclark/"), f"stale fork URL on {row['id']}"
        if row["strategy"] == "merge":
            assert row["channel"] == "stable" or row["channel"].startswith("branch:"), (
                f"merge component {row['id']} has unsupported ade-fork-sync channel {row['channel']!r}"
            )


@pytest.mark.parametrize("change", [
    lambda s: s.replace("schema_version = 1", "schema_version = 2"),
    lambda s: s.replace("schema_version = 1", "schema_version = true"),
    lambda s: s.replace('strategy = "merge"', 'strategy = "reset"'),
    lambda s: s.replace('strategy = "merge"', 'strategy = ["merge"]'),
    lambda s: s.replace('strategy = "merge"', 'strategy = { name = "merge" }'),
    lambda s: s.replace('strategy = "merge"', 'strategy = "patch-queue"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:../bad"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:bad/"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:bad.lock"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:a//b"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:main."'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:foo/bar."'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:foo/.bar"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:a/./b"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:foo.lock/bar"'),
    lambda s: s.replace('channel = "stable"', 'channel = "branch:main\\n"'),
    lambda s: s.replace('required_features = ["retains-feature"]', 'required_features = []'),
    lambda s: s.replace('catalog_ids = ["pilot"]', 'catalog_ids = ["pilot", "pilot"]'),
    lambda s: s.replace('https://github.com/upstream/pilot', 'https://token@github.com/upstream/pilot'),
    lambda s: s.replace('https://github.com/upstream/pilot', 'https://github.com/upstream/pilot?token=x'),
    lambda s: s.replace('https://github.com/upstream/pilot', 'file:///upstream/pilot'),
    lambda s: s + '\npatch_manifest = "../outside.json"\n',
    lambda s: s + '\nallow_updates = true\n',
    lambda s: s + s[s.index("[[component]]"):],
    lambda s: s + s[s.index("[[component]]"):].replace('id = "pilot"', 'id = "second"'),
])
def test_invalid_policy_fails_closed(policy, change):
    policy.write_text(change(policy.read_text()))
    with pytest.raises(forks.PolicyError):
        forks.load_policy()
    assert forks.installer_hold("unmanaged").startswith("fork_policy_unavailable")


def test_branch_channel_accepts_underscore_prefix(policy):
    policy.write_text(policy.read_text().replace('channel = "stable"', 'channel = "branch:_topic"'))
    assert forks.load_policy()[0]["channel"] == "branch:_topic"


@pytest.mark.parametrize("contents", [None, "", "schema_version = 1\ncomponent = []\n", "bad = ["])
def test_missing_empty_or_broken_policy_holds_all_execution(policy, contents):
    if contents is None:
        policy.unlink()
    else:
        policy.write_text(contents)
    assert forks.installer_hold("pilot")
    assert forks.installer_hold("unmanaged")


@pytest.mark.parametrize("force,system", [(False, False), (True, False), (True, True)])
def test_install_force_and_system_hold_without_probe_or_runner(policy, tmp_path, monkeypatch, force, system):
    def forbidden(*args, **kwargs):
        pytest.fail("managed component reached a probe or install runner")
    monkeypatch.setattr(install, "observe_component", forbidden)
    state = tmp_path / "state"
    rows, rc = install.apply(
        catalog(tmp_path, system=system), dry_run=False, force=force,
        allow_system=system, apply_system=system, state_dir=state, runner=forbidden,
    )
    assert rc == 1 and rows[0]["action"] == "blocked"
    assert not state.exists()


@pytest.mark.parametrize("dry_run", [True, False])
def test_update_explicit_id_is_blocked_not_unknown(policy, tmp_path, dry_run):
    def forbidden(*args, **kwargs):
        pytest.fail("managed component reached update or doctor")
    path = tmp_path / "state" / "updates.json"
    report, rc = install.apply_updates(
        catalog(tmp_path), dry_run=dry_run, ids={"pilot"},
        run=forbidden, doctor_fn=forbidden, state_path=path,
    )
    assert rc == 1 and report["components"][0]["action"] == "blocked"
    assert report["doctor"]["retried"] == []
    assert path.exists() is not dry_run


def test_stale_install_step_is_rechecked_at_execution(policy, tmp_path):
    def forbidden(*args, **kwargs):
        pytest.fail("stale prepared install executed")
    row = {}
    failed = install._run_install_argv(
        step=install.ApplyStep("pilot", "would-install", ["stock-updater"], "ready"),
        row=row, ledger={}, state_dir=tmp_path / "state", cwd=tmp_path,
        run=forbidden, timeout_s=1, kind="install_argv", completed_reason="installed",
    )
    assert failed and row["action"] == "blocked"
    assert not (tmp_path / "state").exists()


def test_update_retry_rechecks_new_enrollment(policy, tmp_path, monkeypatch):
    c = catalog(tmp_path, cid="other")
    monkeypatch.setattr(install, "observe_component", lambda *a, **kw: install.Observation("component", "other", "ok", "present"))
    calls = []
    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0)
    def doctor(*args, **kwargs):
        # A new enrollment arrives between initial execution and repair retry.
        policy.write_text(policy.read_text().replace('catalog_ids = ["pilot"]', 'catalog_ids = ["other"]'))
        return [install.Observation("component", "other", "error", "broken")], 1
    report, rc = install.apply_updates(c, dry_run=False, run=run, doctor_fn=doctor, state_path=tmp_path / "updates.json")
    assert rc == 1 and calls == [["update-command"]]
    assert "fork_managed" in report["components"][0]["retry_reason"]


def test_catalog_root_and_changed_source_do_not_override_enrollment(policy, tmp_path):
    c = catalog(tmp_path)
    c.data["component"][0].update(source="https://github.com/upstream/stock", update_argv=["stock-updater"])
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "forks.toml").write_text("schema_version=1\ncomponent=[]")
    assert install.update_plan(c)[0]["action"] == "blocked"


def test_unmanaged_command_retains_update_behavior(policy):
    calls = []
    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0)
    assert install._run_update_argv(run, "other", ["updater"])["action"] == "updated"
    assert calls == [["updater"]]


def test_status_and_check_cli_do_not_create_files(policy, tmp_path):
    before = copy.deepcopy(sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*")))
    for command, code in (("status", 0), ("check", 1)):
        proc = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "bin" / "ade-fork"), command, "--policy", str(policy), "--id", "pilot", "--json"], capture_output=True, text=True)
        assert proc.returncode == code, proc.stderr
        row = json.loads(proc.stdout)["components"][0]
        assert row["eligible"] is False and row["installed_revision"] is None
    assert sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*")) == before


def test_unknown_id_and_malformed_policy_cli_exit_two(policy):
    assert forks.main(["status", "--id", "absent", "--json"]) == 2
    policy.write_text("bad=[")
    assert forks.main(["check", "--json"]) == 2


def test_real_forks_policy_pr_radar_has_tag_prefix_and_rejects_bad_tag_prefix(tmp_path):
    rows = forks.load_policy()
    pr_radar = next(r for r in rows if r["id"] == "pr-radar")
    assert pr_radar["tag_prefix"] == "pr-radar-v"
    assert pr_radar["fork"] == "https://github.com/frdminc/paseo-plugins-omercnet"
    for bad in ('""', '"../x"', '"a//b"', '"a/"', '123', 'true'):
        p = tmp_path / "bad.toml"
        p.write_text(
            'schema_version = 1\n[[component]]\nid = "x"\nowner = "djbclark-ade"\n'
            'upstream = "https://github.com/o/r"\nfork = "https://github.com/f/r"\n'
            f'channel = "stable"\ntag_prefix = {bad}\nstrategy = "merge"\n'
            'compatibility_group = "g"\ncatalog_ids = []\nrequired_features = ["f"]\n',
            encoding="utf-8",
        )
        with pytest.raises(forks.PolicyError, match="tag_prefix"):
            forks.load_policy(p)


def test_real_forks_policy_paseo_has_npm_packages_and_rejects_bad_npm_packages(tmp_path):
    rows = forks.load_policy()
    paseo = next(r for r in rows if r["id"] == "paseo")
    assert paseo["npm_packages"] == ["@getpaseo/cli"]
    assert paseo["catalog_ids"] == ["paseo"]
    for bad in (
        '"@getpaseo/cli"',
        '[""]',
        '["@getpaseo/cli@0.21.1"]',
        '["@GetPaseo/cli"]',
        '["@scope/"]',
        '["@scope/../evil"]',
        '["@getpaseo/cli", "@getpaseo/cli"]',
        '[123]',
    ):
        p = tmp_path / "bad_npm.toml"
        p.write_text(
            'schema_version = 1\n[[component]]\nid = "x"\nowner = "djbclark-ade"\n'
            'upstream = "https://github.com/o/r"\nfork = "https://github.com/f/r"\n'
            f'channel = "stable"\nstrategy = "merge"\nnpm_packages = {bad}\n'
            'compatibility_group = "g"\ncatalog_ids = []\nrequired_features = ["f"]\n',
            encoding="utf-8",
        )
        with pytest.raises(forks.PolicyError, match="npm_packages"):
            forks.load_policy(p)
    dup = tmp_path / "dup_npm.toml"
    dup.write_text(
        'schema_version = 1\n'
        '[[component]]\nid = "x"\nowner = "djbclark-ade"\n'
        'upstream = "https://github.com/o/r"\nfork = "https://github.com/f/r"\n'
        'channel = "stable"\nstrategy = "merge"\nnpm_packages = ["@getpaseo/cli"]\n'
        'compatibility_group = "g"\ncatalog_ids = []\nrequired_features = ["f"]\n'
        '[[component]]\nid = "y"\nowner = "djbclark-ade"\n'
        'upstream = "https://github.com/o/r2"\nfork = "https://github.com/f/r2"\n'
        'channel = "stable"\nstrategy = "merge"\nnpm_packages = ["@getpaseo/cli"]\n'
        'compatibility_group = "g"\ncatalog_ids = []\nrequired_features = ["f"]\n',
        encoding="utf-8",
    )
    with pytest.raises(forks.PolicyError, match="enrolled twice"):
        forks.load_policy(dup)


def test_symlink_policy_file_rejected(policy, tmp_path):
    link = tmp_path / "link.toml"
    link.symlink_to(policy)
    with pytest.raises(forks.PolicyError, match="cannot read fork policy"):
        forks.load_policy(link)


def test_fifo_policy_file_rejected_without_blocking(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo unavailable")
    fifo = tmp_path / "policy.fifo"
    os.mkfifo(fifo)
    with pytest.raises(forks.PolicyError, match="not a regular file"):
        forks.load_policy(fifo)


def test_directory_oversized_and_invalid_utf8_policy_files_rejected(tmp_path):
    policy_dir = tmp_path / "dir.toml"
    policy_dir.mkdir()
    with pytest.raises(forks.PolicyError, match="not a regular file"):
        forks.load_policy(policy_dir)

    oversized = tmp_path / "big.toml"
    oversized.write_bytes(b"a" * (forks._MAX_POLICY_BYTES + 1))
    with pytest.raises(forks.PolicyError, match="exceeds"):
        forks.load_policy(oversized)

    bad_utf8 = tmp_path / "bad_utf8.toml"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(forks.PolicyError, match="UnicodeDecodeError"):
        forks.load_policy(bad_utf8)


@pytest.mark.parametrize("bad_path", ["", "   ", "foo/", ".", "..", "dir/.", " foo.toml", "foo.toml ", "foo\x00.toml", b"foo.toml", True])
def test_load_policy_rejects_invalid_paths(bad_path):
    with pytest.raises(forks.PolicyError, match="invalid fork policy path"):
        forks.load_policy(bad_path)


def test_load_policy_accepts_relative_path_object(policy, tmp_path, monkeypatch):
    target = tmp_path / "foo.toml"
    target.write_text(policy.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert forks.load_policy(Path("foo.toml"))[0]["id"] == "pilot"


@pytest.mark.parametrize("home_value", [None, "", "   "])
def test_load_policy_rejects_tilde_without_home(monkeypatch, home_value):
    if home_value is None:
        monkeypatch.delenv("HOME", raising=False)
    else:
        monkeypatch.setenv("HOME", home_value)
    with pytest.raises(forks.PolicyError, match="HOME"):
        forks.load_policy("~/policy.toml")


@pytest.mark.parametrize("raw_policy", ["", "   ", "foo/"])
def test_cli_explicit_invalid_policy_exits_two(raw_policy, capsys):
    assert forks.main(["status", "--policy", raw_policy]) == 2
    assert "invalid fork policy path" in capsys.readouterr().err


@pytest.mark.parametrize("field", ["upstream", "fork"])
@pytest.mark.parametrize("escape", ["\\u0000", "\\u001b", "\\u007f", "\\u0085"])
def test_url_control_chars_rejected(policy, field, escape):
    owner = "upstream" if field == "upstream" else "djbclark"
    bad_url = f"https://github.com/{owner}/pilot{escape}"
    text = policy.read_text(encoding="utf-8").replace(
        f'{field} = "https://github.com/{owner}/pilot"',
        f'{field} = "{bad_url}"',
    )
    policy.write_text(text, encoding="utf-8")
    with pytest.raises(forks.PolicyError, match=f"invalid {field} URL"):
        forks.load_policy(policy)


@pytest.mark.parametrize(
    "bad_manifest",
    [
        "overlay/\\u0000.json",
        "overlay/\\u001b.json",
        "overlay/\\u007f.json",
        "overlay/\\u0085.json",
        "",
        ".",
        "..",
        "./overlay.json",
        "a/./b.json",
        "overlay/",
        "overlay//overlay.json",
        "overlay\\\\overlay.json",
        "/overlay/overlay.json",
        " overlay/overlay.json",
        "overlay/overlay.json ",
    ],
)
def test_patch_manifest_rejects_control_chars_traversal_and_whitespace(policy, bad_manifest):
    policy.write_text(policy.read_text(encoding="utf-8") + f'\npatch_manifest = "{bad_manifest}"\n', encoding="utf-8")
    with pytest.raises(forks.PolicyError, match="patch_manifest"):
        forks.load_policy(policy)


@pytest.mark.parametrize("bad_id", [None, 123, "", "pilot\x00", "pilot\x1b", "pilot\x7f", "pilot\x85"])
def test_installer_hold_fails_closed_for_invalid_component_id(policy, bad_id):
    reason = forks.installer_hold(bad_id)
    assert reason == "fork_policy_unavailable: invalid component id; installer execution held"


@pytest.mark.parametrize(
    "bad_rows,bad_ids",
    [
        ("not-a-list", []),
        (["not-a-dict"], []),
        ([{"catalog_ids": ["pilot"]}], []),
        ([{"id": 123, "catalog_ids": ["pilot"]}], []),
        ([{"id": "pilot", "catalog_ids": "pilot"}], []),
        ([{"id": "pilot", "catalog_ids": [123]}], []),
        ([{"id": "pilot\x1b", "catalog_ids": []}], []),
        ([{"id": "pilot", "catalog_ids": ["bad\x00"]}], []),
        ([{"id": "pilot", "catalog_ids": ["pilot"]}], "pilot"),
        ([{"id": "pilot", "catalog_ids": ["pilot"]}], [123]),
    ],
)
def test_inspect_policy_rejects_malformed_inputs(bad_rows, bad_ids):
    with pytest.raises(forks.PolicyError):
        forks.inspect_policy(bad_rows, bad_ids)


def test_main_sanitizes_control_chars_on_stderr(policy, capsys):
    assert forks.main(["status", "--id", "bad\x1b[31m\x00\x7f\x85id"]) == 2
    stderr = capsys.readouterr().err
    assert "\x1b" not in stderr
    assert "\x00" not in stderr
    assert "\x7f" not in stderr
    assert "\x85" not in stderr
    assert "\\x1b" in stderr


def test_main_returns_130_on_keyboard_interrupt(monkeypatch):
    def raise_interrupt(_path=None):
        raise KeyboardInterrupt

    monkeypatch.setattr(forks, "load_policy", raise_interrupt)
    assert forks.main(["status"]) == 130


def test_real_config_loads_and_status_exits_zero():
    rows = forks.load_policy()
    assert rows
    assert forks.main(["status"]) == 0
