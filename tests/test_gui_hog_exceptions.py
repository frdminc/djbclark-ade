"""Tests for gui-hog user exceptions management (`bin/gui_hog.py` + `bin/gui-hog exceptions`)."""
import json
import os
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))
import gui_hog as gh  # noqa: E402

CLI = REPO / "bin" / "gui-hog"
ME = os.getuid()


def test_dumps_toml_round_trips_nested_tables_and_quoted_keys():
    data = {
        "protected": {
            "bundle_ids": ["com.example.one", "com.example.two", "com.example.three"],
            "bundle_paths": ["/Applications/Example.app", "/Applications/🚀 Rocket.app"],
        },
        "freeze": {
            "auto": {"enabled": False, "order": ["com.example.a"], "minutes": 15, "min_cores": 0.25},
            "keep_running": {"com.google.Chrome": ["/Applications/Foo.app/Contents/MacOS/foo"]},
            "depends": {"com.example.b": ["local API 🚀", "del\x7fchar"]},
        },
    }
    text = gh.dumps_toml(data, header=gh.LOCAL_HEADER)
    assert tomllib.loads(text) == data
    assert text.startswith("# User exceptions")
    assert "\\ud83d" not in text   # TOML 1.0 forbids UTF-16 surrogates


def test_tilde_paths_in_user_exceptions_actually_protect_in_protect_reason(tmp_path):
    """Adversary finding #1 (2026-12-06): `~/...` path exceptions must expand `~` in `protect_reason`."""
    local = tmp_path / "gui-hog.toml"
    code, info = gh.add_exceptions([("bundle_paths", "~/Applications/TildeApp.app"),
                                    ("exe_paths", "~/bin/tilde-helper")], local=local)
    assert code == 0 and len(info["added"]) == 2
    cfg = gh.load_config(local=local)
    home = os.path.expanduser("~")
    assert gh.protect_reason(None, os.path.realpath(f"{home}/Applications/TildeApp.app"), None, ME, ME, cfg) == "cfg:bundle-path"
    assert gh.protect_reason(None, "/Applications/Other.app", os.path.realpath(f"{home}/bin/tilde-helper"), ME, ME, cfg) == "cfg:exe"


def test_fifo_at_local_config_or_lock_is_refused_without_blocking(tmp_path):
    """Adversary finding #4 (2026-12-06): FIFOs at the local config or lock file must fail closed without hanging."""
    fifo = tmp_path / "gui-hog.toml"
    os.mkfifo(fifo)
    code, info = gh.add_exceptions([("bundle_ids", "com.example.fifo")], local=fifo)
    assert code == 1 and "regular file" in info["reason"]
    ex = gh.read_exceptions(local=fifo)
    assert ex["local_error"] and "regular file" in ex["local_error"]

    d2 = tmp_path / "d2"
    d2.mkdir()
    os.mkfifo(d2 / ".gui-hog.toml.lock")
    code2, info2 = gh.add_exceptions([("bundle_ids", "com.example.fifo")], local=d2 / "gui-hog.toml")
    assert code2 == 1 and "regular file" in info2["reason"]


def test_unsupported_toml_types_in_existing_overlay_fail_closed_cleanly(tmp_path):
    """Adversary finding #3 (2026-12-06): datetime/nan in existing overlay returns structured error instead of traceback."""
    local = tmp_path / "gui-hog.toml"
    raw = "updated = 2026-12-06T12:00:00Z\n"
    local.write_text(raw)
    code, info = gh.add_exceptions([("bundle_ids", "com.example.dt")], local=local)
    assert code == 1 and "could not save" in info["reason"]
    assert local.read_text() == raw


def test_load_config_strips_whitespace_in_protected_entries(tmp_path):
    """CodeRabbit finding (2026-12-06): hand-edited trailing spaces still protect at runtime."""
    local = tmp_path / "gui-hog.toml"
    local.write_text('[protected]\nbundle_ids = ["com.example.Spaced "]\n')
    cfg = gh.load_config(local=local)
    assert gh.protect_reason("com.example.spaced", "/Applications/X.app", None, ME, ME, cfg) == "cfg:bundle-id"


def test_add_refuses_write_that_would_exceed_reader_byte_cap(tmp_path, monkeypatch):
    """CodeRabbit finding (2026-12-06): never write an overlay larger than LOCAL_CONFIG_MAX_BYTES."""
    local = tmp_path / "gui-hog.toml"
    original = '[protected]\nbundle_ids = ["com.example.first"]\n'
    local.write_text(original)
    monkeypatch.setattr(gh, "LOCAL_CONFIG_MAX_BYTES", len(original.encode("utf-8")) + 40)
    code, info = gh.add_exceptions([("bundle_ids", "com.example." + "x" * 60)], local=local)
    assert code == 1 and "exceed" in info["reason"]
    assert local.read_text() == original


@pytest.mark.parametrize("kind,bad", [
    ("unknown", "com.example.a"),
    ("bundle_ids", ""),
    ("bundle_ids", "   "),
    ("bundle_ids", "com.example bad"),
    ("bundle_ids", "com.example/bad"),
    ("bundle_ids", "com.example.\u202ebad"),
    ("bundle_ids", "com.example.\nbad"),
    ("bundle_id_prefixes", "has space"),
    ("bundle_paths", "Applications/Foo.app"),
    ("bundle_paths", "/Applications"),
    ("bundle_paths", "/"),
    ("bundle_paths", "/Applications/../Foo.app"),
    ("bundle_paths", "/Applications/Foo.app/Contents/Info.plist"),
    ("bundle_paths", "/Applications/Foo.app/Contents/Resources"),
    ("exe_paths", "relative/bin"),
    ("exe_paths", "/usr"),
])
def test_validate_exception_rejects_bad_inputs(kind, bad):
    with pytest.raises(ValueError):
        gh.validate_exception(kind, bad)


def test_validate_exception_rejects_existing_directory_for_exe_paths(tmp_path):
    d = tmp_path / "a" / "b" / "dir"
    d.mkdir(parents=True)
    with pytest.raises(ValueError):
        gh.validate_exception("exe_paths", str(d))
    f = d / "tool"
    f.write_text("#!/bin/sh\n")
    assert gh.validate_exception("exe_paths", str(f)) == str(f)


def test_add_and_remove_user_exceptions_preserve_other_sections_and_update_config(tmp_path):
    local = tmp_path / "cfg" / "gui-hog.toml"
    local.parent.mkdir(parents=True)
    local.write_text(
        '[freeze.auto]\norder = ["com.example.auto"]\n\n'
        '[freeze.keep_running]\n"com.google.Chrome" = ["/Applications/1Password.app/Contents/MacOS/h"]\n'
    )
    code, info = gh.add_exceptions([("bundle_ids", "com.example.Mine"), ("bundle_paths", "/Applications/Mine.app")], local=local)
    assert code == 0 and info["ok"]
    assert len(info["added"]) == 2
    assert stat.S_IMODE(os.lstat(local).st_mode) == 0o600

    # Other sections preserved verbatim
    parsed = tomllib.loads(local.read_text())
    assert parsed["freeze"]["auto"]["order"] == ["com.example.auto"]
    assert "com.google.Chrome" in parsed["freeze"]["keep_running"]
    assert parsed["protected"]["bundle_ids"] == ["com.example.Mine"]
    assert parsed["protected"]["bundle_paths"] == ["/Applications/Mine.app"]

    # Immediately effective in load_config & protect_reason
    cfg = gh.load_config(local=local)
    assert gh.protect_reason("com.example.mine", "/Applications/Other.app", None, ME, ME, cfg) == "cfg:bundle-id"
    assert gh.protect_reason(None, "/Applications/Mine.app", None, ME, ME, cfg) == "cfg:bundle-path"

    # Duplicate add (case-insensitive) is a clean no-op
    code2, info2 = gh.add_exceptions([("bundle_ids", "COM.EXAMPLE.MINE")], local=local)
    assert code2 == 0 and info2["added"] == [] and len(info2["already_present"]) == 1

    # Remove one exception; the other and [freeze] remain
    code3, info3 = gh.remove_exceptions([("bundle_ids", "COM.EXAMPLE.MINE")], local=local)
    assert code3 == 0 and len(info3["removed"]) == 1
    parsed2 = tomllib.loads(local.read_text())
    assert "bundle_ids" not in parsed2["protected"]
    assert parsed2["protected"]["bundle_paths"] == ["/Applications/Mine.app"]
    assert parsed2["freeze"]["auto"]["order"] == ["com.example.auto"]

    # Remove the second exception; empty [protected] table is cleaned up
    code4, info4 = gh.remove_exceptions([("bundle_paths", "/Applications/Mine.app")], local=local)
    assert code4 == 0 and len(info4["removed"]) == 1
    parsed3 = tomllib.loads(local.read_text())
    assert "protected" not in parsed3
    assert parsed3["freeze"]["auto"]["order"] == ["com.example.auto"]


def test_add_reports_already_shipped_or_hard_without_polluting_overlay(tmp_path):
    local = tmp_path / "gui-hog.toml"
    code, info = gh.add_exceptions([("bundle_ids", "sh.paseo.desktop"), ("bundle_ids", "com.apple.dock"),
                                    ("bundle_id_prefixes", "org.pqrs.Karabiner")], local=local)
    assert code == 0 and info["added"] == [] and len(info["already_shipped"]) == 3
    assert not local.exists()


def test_remove_refuses_shipped_and_hard_floor_entries(tmp_path):
    local = tmp_path / "gui-hog.toml"
    code_h, info_h = gh.remove_exceptions([("bundle_ids", "com.apple.dock")], local=local)
    assert code_h == 3 and "hard-floor" in info_h["reason"]
    code_s, info_s = gh.remove_exceptions([("bundle_ids", "sh.paseo.desktop")], local=local)
    assert code_s == 3 and "built-in" in info_s["reason"]
    code_k, info_k = gh.remove_exceptions([("bundle_id_prefixes", "org.pqrs.Karabiner")], local=local)
    assert code_k == 3 and "built-in" in info_k["reason"]
    code_m, info_m = gh.remove_exceptions([("bundle_ids", "com.example.never-added")], local=local)
    assert code_m == 1 and "not found" in info_m["reason"]


def test_batch_remove_with_hard_floor_or_shipped_entry_fails_closed_with_exit_3(tmp_path):
    """Cursor Bugbot finding (2026-12-06): mixed batch remove refuses exit 3 without deleting the user entry."""
    local = tmp_path / "gui-hog.toml"
    gh.add_exceptions([("bundle_ids", "com.example.user-keep")], local=local)
    code, info = gh.remove_exceptions([("bundle_ids", "com.example.user-keep"), ("bundle_ids", "com.apple.dock")], local=local)
    assert code == 3 and "hard-floor" in info["reason"]
    assert tomllib.loads(local.read_text())["protected"]["bundle_ids"] == ["com.example.user-keep"]
    code2, info2 = gh.remove_exceptions([("bundle_ids", "com.example.user-keep"), ("bundle_ids", "sh.paseo.desktop")], local=local)
    assert code2 == 3 and "built-in" in info2["reason"]
    assert tomllib.loads(local.read_text())["protected"]["bundle_ids"] == ["com.example.user-keep"]


def test_malformed_local_toml_fails_closed_on_write(tmp_path):
    local = tmp_path / "gui-hog.toml"
    broken = "this is [not valid toml\n"
    local.write_text(broken)
    code, info = gh.add_exceptions([("bundle_ids", "com.example.foo")], local=local)
    assert code == 1 and "invalid TOML" in info["reason"]
    assert local.read_text() == broken   # never clobbered
    ex = gh.read_exceptions(local=local)
    assert ex["local_error"] is not None


def test_symlink_local_config_is_refused(tmp_path):
    real = tmp_path / "real.toml"
    real.write_text('[protected]\nbundle_ids = ["com.example.real"]\n')
    link = tmp_path / "gui-hog.toml"
    link.symlink_to(real)
    code, info = gh.add_exceptions([("bundle_ids", "com.example.new")], local=link)
    assert code == 1 and "symlink" in info["reason"]
    code2, info2 = gh.remove_exceptions([("bundle_ids", "com.example.real")], local=link)
    assert code2 == 1 and "symlink" in info2["reason"]
    ex = gh.read_exceptions(local=link)
    assert ex["local_error"] and "symlink" in ex["local_error"]


def test_cli_exceptions_add_list_remove_and_event_log(tmp_path):
    state = tmp_path / "state"
    local = tmp_path / "local" / "gui-hog.toml"
    env = dict(os.environ, LW_STATE_DIR=str(state), LW_GUI_HOG_LOCAL=str(local))

    def run(*args):
        return subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True, env=env, check=False)

    r_add = run("exceptions", "add", "--bundle-id=com.example.CliTest", "--by", "dialog")
    assert r_add.returncode == 0, r_add.stderr
    assert json.loads(r_add.stdout)["added"] == [{"kind": "bundle_ids", "value": "com.example.CliTest"}]

    r_list = run("exceptions", "list", "--json")
    assert r_list.returncode == 0
    listed = json.loads(r_list.stdout)
    assert listed["v"] == 1
    assert listed["user"]["bundle_ids"] == ["com.example.CliTest"]
    assert "org.pqrs.Karabiner" in listed["shipped"]["bundle_id_prefixes"]

    r_txt = run("exceptions", "list")
    assert r_txt.returncode == 0 and "com.example.CliTest" in r_txt.stdout and "org.pqrs.Karabiner" in r_txt.stdout

    r_rm = run("exceptions", "remove", "--bundle-id=com.example.CliTest", "--by", "dialog")
    assert r_rm.returncode == 0
    assert json.loads(r_rm.stdout)["removed"] == [{"kind": "bundle_ids", "value": "com.example.CliTest"}]

    r_ship = run("exceptions", "remove", "--bundle-id=sh.paseo.desktop")
    assert r_ship.returncode == 3

    events = [json.loads(line) for line in (state / "gui-hog" / "events.jsonl").read_text().splitlines() if line.strip()]
    assert [e["event"] for e in events] == ["exception-add", "exception-remove"]
    assert all(e["by"] == "dialog" and e["value"] == "com.example.CliTest" for e in events)
