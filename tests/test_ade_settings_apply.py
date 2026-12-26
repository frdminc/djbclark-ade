"""bin/ade_settings_apply.py: the narrow ADE-owned merge of the Claude settings template into live (st-apply, 2026-11-15)."""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN))
import ade_settings_apply as sa  # noqa: E402

import tempfile

HOME = tempfile.mkdtemp(prefix="ade-sa-home-")
_ADE = Path(HOME) / "src" / "djbclark-ade"
(_ADE / "bin").mkdir(parents=True)
(_ADE / "claude" / "hooks").mkdir(parents=True)
(_ADE / "bin" / "post-edit-check").write_text("#!/bin/sh\n")
(_ADE / "claude" / "hooks" / "secret_read_gate.py").write_text("x")
(Path(HOME) / ".claude" / "hooks").mkdir(parents=True)
os.symlink(_ADE / "claude" / "hooks" / "secret_read_gate.py", Path(HOME) / ".claude" / "hooks" / "secret_read_gate.py")
os.symlink(Path(HOME) / "gone", Path(HOME) / ".claude" / "hooks" / "cswap_quota_context.sh")  # dangling, like the retired hook
(Path(HOME) / ".claude" / "hooks" / "plain.sh").write_text("x")  # a real file outside the tree
ROOTS = [_ADE]
_merge = sa.merge


def merge(live, tmpl, home):
    return _merge(live, tmpl, home, ROOTS)


sa.merge_default = _merge
GRAFT = '"$HOME/.claude/helpers/graft-hooks.cjs" post-edit'


def h(cmd):
    return {"hooks": [{"type": "command", "command": cmd}]}


def tmpl():
    return {
        "model": "sonnet",
        "hooks": {
            "PostToolUse": [h(f"node {GRAFT}"), h('"$HOME"/src/djbclark-ade/bin/post-edit-check --hook')],
            "PreToolUse": [{"matcher": "Read", **h('"$HOME/.claude/hooks/secret_read_gate.py"')}],
        },
        "permissions": {"deny": ["Read(a)", "Read(b)"]},
        "sandbox": {"filesystem": {"denyRead": ["~/.ssh/x"]}},
    }


def live():
    return {
        "model": "opus",
        "plugins": {"keep": True},
        "hooks": {
            "PostToolUse": [h("node " + HOME + "/.claude/helpers/graft-hooks.cjs post-edit || exit 0"), h("paseo hooks x")],
        },
        "permissions": {"deny": ["Read(b)", "Read(live-only)"], "allow": ["x"]},
    }


def test_hook_dedupe_by_path_keeps_the_live_wrapper():
    m, added, _ = merge(live(), tmpl(), HOME)
    cmds = [x["command"] for g in m["hooks"]["PostToolUse"] for x in g["hooks"]]
    assert sum("graft-hooks.cjs" in c for c in cmds) == 1 and any(c.endswith("|| exit 0") for c in cmds)
    assert any("post-edit-check" in c for c in cmds)  # the template-only ADE hook is added
    assert any("secret_read_gate.py" in x["command"] for g in m["hooks"]["PreToolUse"] for x in g["hooks"])
    assert m["hooks"]["PreToolUse"][0]["matcher"] == "Read"


def test_deny_is_a_union_and_never_loses_a_live_entry():
    m, _, _ = merge(live(), tmpl(), HOME)
    assert m["permissions"]["deny"] == ["Read(b)", "Read(live-only)", "Read(a)"]
    assert m["permissions"]["allow"] == ["x"]


def test_absent_keys_added_present_values_never_overwritten_and_listed():
    m, added, skipped = merge(live(), tmpl(), HOME)
    assert m["model"] == "opus" and m["plugins"] == {"keep": True}
    assert m["sandbox"] == tmpl()["sandbox"]
    assert any(x.startswith("/sandbox") for x in added)
    assert "/model (value differs)" in skipped


def test_non_ade_hook_of_the_template_is_listed_not_applied():
    t = tmpl()
    t["hooks"]["Stop"] = [h("paseo hooks stop")]
    m, _, skipped = merge(live(), t, HOME)
    assert "Stop" not in m["hooks"] and any("/hooks/Stop" in x for x in skipped)


def test_second_run_is_idempotent():
    m, _, _ = merge(live(), tmpl(), HOME)
    m2, added, _ = merge(m, tmpl(), HOME)
    assert m2 == m and added == []


def test_refuses_when_a_live_key_would_disappear():
    assert sa.refuse_if_dropped({"a": {"b": 1}, "c": 1}, {"a": {}, "c": 1}) == ["/a/b"]
    assert sa.refuse_if_dropped(live(), merge(live(), tmpl(), HOME)[0]) == []


def cli(tmp_path, *args):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    lp = home / ".claude" / "settings.json"
    if not lp.exists():
        lp.write_text(json.dumps(live(), indent=2) + "\n")
        lp.chmod(0o600)
        (tmp_path / "t.tmpl").write_text(json.dumps(tmpl()))
    r = subprocess.run([sys.executable, str(BIN / "ade-settings-apply"), "--home", str(home), "--live", str(lp),
                        "--template", str(tmp_path / "t.tmpl"), *args], capture_output=True, text=True, timeout=60)
    return r, lp


def test_dry_run_changes_nothing_and_prints_the_sandbox(tmp_path):
    r, lp = cli(tmp_path)
    before = lp.read_text()
    assert r.returncode == 0 and "would add" in r.stdout and "the /sandbox block added" in r.stdout and "~/.ssh/x" in r.stdout
    assert lp.read_text() == before and not list(lp.parent.glob("settings.json.bak-*"))


def test_apply_backs_up_keeps_mode_and_is_idempotent(tmp_path):
    r, lp = cli(tmp_path, "--apply")
    assert r.returncode == 0 and "applied" in r.stdout
    baks = list(lp.parent.glob("settings.json.bak-*"))
    assert len(baks) == 1 and json.loads(baks[0].read_text()) == live()
    assert stat.S_IMODE(os.stat(lp).st_mode) == 0o600 and stat.S_IMODE(os.stat(baks[0]).st_mode) == 0o600
    out = json.loads(lp.read_text())
    assert out["permissions"]["deny"][-1] == "Read(a)" and out["model"] == "opus"
    r2, _ = cli(tmp_path, "--apply")
    assert "nothing to add" in r2.stdout and len(list(lp.parent.glob("settings.json.bak-*"))) == 1


def test_unreadable_live_exits_2_and_writes_nothing(tmp_path):
    lp = tmp_path / "s.json"
    lp.write_text("{not json")
    tp = tmp_path / "t.tmpl"
    tp.write_text("{}")
    r = subprocess.run([sys.executable, str(BIN / "ade-settings-apply"), "--live", str(lp), "--template", str(tp), "--apply"],
                       capture_output=True, text=True)
    assert r.returncode == 2 and lp.read_text() == "{not json"


def test_write_is_via_replace_not_in_place(tmp_path, monkeypatch):
    lp = tmp_path / "s.json"
    lp.write_text("{}")
    seen = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b, **kw: (seen.append((a, b, kw)), real(a, b, **kw))[1])
    sa.write_atomic(lp, {"a": 1})
    assert len(seen) == 1
    src, dst, kw = seen[0]
    assert src != dst and dst == lp.name and kw.get("src_dir_fd") is not None and kw.get("src_dir_fd") == kw.get("dst_dir_fd")
    assert json.loads(lp.read_text()) == {"a": 1}


def test_only_the_add_list_is_added_env_and_plugins_are_listed():
    t = tmpl()
    t["env"] = {"ANTHROPIC_BASE_URL": "x"}
    t["enabledPlugins"] = {"p@m": True}
    t["modelSettings"] = {"m": {"a": 1}}
    m, added, skipped = merge(live(), t, HOME)
    assert "env" not in m and "enabledPlugins" not in m and m["modelSettings"] == {"m": {"a": 1}}
    assert any(x.startswith("/env") and "not on the add list" in x for x in skipped)


def test_sandbox_denyread_is_a_union_once_live_has_a_sandbox():
    lv = live()
    lv["sandbox"] = {"enabled": True, "filesystem": {"denyRead": ["~/mine"]}}
    m, added, _ = merge(lv, tmpl(), HOME)
    assert m["sandbox"]["filesystem"]["denyRead"] == ["~/mine", "~/.ssh/x"] and m["sandbox"]["enabled"] is True


def test_ade_hook_that_differs_in_matcher_is_listed_and_live_kept():
    lv = live()
    lv["hooks"]["PreToolUse"] = [{"matcher": "Bash", **h("~/.claude/hooks/secret_read_gate.py")}]
    m, _, skipped = merge(lv, tmpl(), HOME)
    assert m["hooks"]["PreToolUse"] == lv["hooks"]["PreToolUse"] and any("differs in matcher" in x for x in skipped)


def test_refusal_covers_list_elements_and_values():
    assert sa.refuse_if_dropped({"l": [1, 2]}, {"l": [1]}) == ["/l (list element)"]
    assert sa.refuse_if_dropped({"v": 1}, {"v": 2}) == ["/v (value)"]
    assert sa.refuse_if_dropped({"l": [1]}, {"l": [1, 2]}) == []


def test_backup_never_overwrites_an_earlier_one(tmp_path):
    lp = tmp_path / "s.json"
    lp.write_text("{}")
    lp.chmod(0o600)
    bk = tmp_path / "s.json.bak-X"
    a = sa.write_backup(lp, b"one", bk)
    b = sa.write_backup(lp, b"two", bk)
    assert a != b and a.read_bytes() == b"one" and b.read_bytes() == b"two" and stat.S_IMODE(os.stat(b).st_mode) == 0o600


def test_missing_or_foreign_script_is_never_added():
    t = tmpl()
    t["hooks"]["SessionStart"] = [h('"$HOME"/.claude/hooks/cswap_quota_context.sh'), h("bash '$HOME/.claude/hooks/plain.sh' session")]
    m, added, skipped = merge(live(), t, HOME)
    assert "SessionStart" not in m["hooks"]
    assert sum("not added (script missing or not in the djbclark-ade tree)" in x for x in skipped) == 2


def test_dedupe_key_is_the_script_path_alone():
    def k(c):
        return sa.hook_key(c, HOME)
    base = k('python3 "$HOME/.claude/hooks/x.py"')
    assert k('python3 "$HOME/.claude/hooks/x.py" 2>/dev/null') == base
    assert k('python3 "$HOME/.claude/hooks/x.py" --mode a') == base
    assert k('f="$HOME/.claude/hooks/x.py"; [ -f "$f" ] || exit 0; exec python3 "$f"') == base
    assert k("node $HOME/.claude/helpers/graft-hooks.cjs stop || exit 0") != k("node $HOME/.claude/helpers/graft-hooks.cjs start")


def test_render_template_refuses_a_secret_and_never_prints_it(tmp_path):
    lp = tmp_path / "s.json"
    lp.write_text(json.dumps({"env": {"GITHUB_TOKEN": "ghp_" + "a" * 30}}))
    tp = tmp_path / "t.tmpl"
    tp.write_text("{}")
    r = subprocess.run([sys.executable, str(BIN / "ade-settings-apply"), "--live", str(lp), "--template", str(tp), "--render-template"],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "/env/GITHUB_TOKEN" in r.stderr and "ghp_" not in r.stdout + r.stderr and r.stdout == ""


def test_unrender_only_replaces_a_whole_home_prefix():
    assert sa.unrender('"/Users/me/.x" "/Users/meX/y"', "/Users/me") == '"{{ .home }}/.x" "/Users/meX/y"'


def _patched_main(tmp_path, monkeypatch, fn):
    lp = tmp_path / "s.json"
    lp.write_text(json.dumps(live(), indent=2) + "\n")
    tp = tmp_path / "t.tmpl"
    tp.write_text("{}")
    monkeypatch.setattr(sa, "merge", fn)
    rc = sa.main(["--home", HOME, "--live", str(lp), "--template", str(tp), "--apply"])
    return rc, lp


def test_main_refuses_and_writes_nothing_when_a_live_key_would_vanish(tmp_path, monkeypatch):
    rc, lp = _patched_main(tmp_path, monkeypatch, lambda lv, t, h, roots=None, **kw: ({"model": "opus"}, ["x"], []))
    assert rc == 1 and json.loads(lp.read_text()) == live() and not list(tmp_path.glob("*.bak-*"))


def test_main_aborts_when_live_changed_while_merging(tmp_path, monkeypatch):
    def fn(lv, t, h, roots=None, **kw):
        (tmp_path / "s.json").write_text('{"changed": true}')
        return dict(lv, sandbox={"x": 1}), ["/sandbox"], []
    rc, lp = _patched_main(tmp_path, monkeypatch, fn)
    assert rc == 1 and json.loads(lp.read_text()) == {"changed": True} and not list(tmp_path.glob("*.bak-*"))


def test_write_atomic_keeps_a_non_default_mode(tmp_path):
    lp = tmp_path / "s.json"
    lp.write_text("{}")
    lp.chmod(0o640)
    sa.write_atomic(lp, {"a": 1})
    assert stat.S_IMODE(os.stat(lp).st_mode) == 0o640


def test_dangling_link_into_the_ade_tree_is_never_added_but_an_existing_one_is(tmp_path):
    root = tmp_path / "ade"
    (root / "claude" / "hooks").mkdir(parents=True)
    (root / "claude" / "hooks" / "real.sh").write_text("x")
    home = tmp_path / "home"
    (home / ".claude" / "hooks").mkdir(parents=True)
    os.symlink(root / "claude" / "hooks" / "gone.sh", home / ".claude" / "hooks" / "gone.sh")  # target inside the tree, absent
    os.symlink(root / "claude" / "hooks" / "real.sh", home / ".claude" / "hooks" / "real.sh")
    (home / ".claude" / "hooks" / "outside.sh").write_text("x")
    t = {"hooks": {"SessionStart": [h("$HOME/.claude/hooks/gone.sh"), h("$HOME/.claude/hooks/real.sh"),
                                    h("$HOME/.claude/hooks/outside.sh"), h("$HOME/src/djbclark-ade/bin/nope")]}}
    m, added, skipped = _merge({}, t, str(home), [root])
    cmds = [x["command"] for g in m["hooks"]["SessionStart"] for x in g["hooks"]]
    assert cmds == ["$HOME/.claude/hooks/real.sh"]
    assert sum("not added" in x for x in skipped) == 3


def test_a_secret_inside_a_list_or_a_newer_token_shape_is_refused():
    assert sa.secret_paths({"a": ["x", "ghp_" + "a" * 30]}) == ["/a[1]"]
    assert sa.secret_paths({"url": "https://h/mcp?api_key=abc123"}) == ["/url"]
    assert sa.secret_paths({"c": "FOO_SECRET=abc run"}) == ["/c"]
    assert sa.secret_paths({"ok": "post-edit-check --hook"}) == []


def test_allow_env_flags_add_and_remove_only_named_keys():
    """--allow-env-add names keys that may be added, --allow-env-remove keys that may be removed (separate, so adding
    from an older template cannot silently remove). Everything else stays (adversary A1)."""
    lv = {"env": {"AGENT_TEAMS": "1", "KEEP": "x"}}
    t = {"env": {"CODE_MODE": "1", "KEEP": "x"}}
    m, added, skipped = _merge(lv, t, HOME, ROOTS)  # nothing named: nothing added or removed
    assert m["env"] == lv["env"]
    rm = []
    m, added, skipped = _merge(lv, t, HOME, ROOTS, allow_env_add={"CODE_MODE"}, allow_env_remove={"AGENT_TEAMS"}, removed=rm)
    assert m["env"] == {"CODE_MODE": "1", "KEEP": "x"}
    assert rm == ["/env/AGENT_TEAMS"]
    assert any(x.startswith("/env/AGENT_TEAMS") and "removed" in x for x in added)
    assert any(x.startswith("/env/CODE_MODE") and "absent" in x for x in added)
    # add alone never removes; remove alone never adds
    m, _, _ = _merge(lv, t, HOME, ROOTS, allow_env_add={"CODE_MODE", "AGENT_TEAMS"})
    assert m["env"] == {"AGENT_TEAMS": "1", "KEEP": "x", "CODE_MODE": "1"}
    rm = []
    m, _, _ = _merge(lv, t, HOME, ROOTS, allow_env_remove={"AGENT_TEAMS", "CODE_MODE"}, removed=rm)
    assert m["env"] == {"KEEP": "x"} and rm == ["/env/AGENT_TEAMS"]


def test_a_named_removal_needs_the_template_to_have_dropped_the_key():
    """A stale or wrong template that still carries the key removes nothing, and never changes its value."""
    lv = {"env": {"FLAG": "0"}}
    m, added, skipped = _merge(lv, {"env": {"FLAG": "1"}}, HOME, ROOTS, allow_env_remove={"FLAG"}, allow_env_add={"FLAG"})
    assert m == lv and added == [] and "/env/FLAG (value differs)" in skipped


def test_allow_env_add_with_no_live_env_block_adds_only_named_keys():
    m, added, skipped = _merge({"model": "x"}, {"env": {"CODE_MODE": "1", "OTHER": "2"}}, HOME, ROOTS, allow_env_add={"CODE_MODE"})
    assert m["env"] == {"CODE_MODE": "1"}
    assert "/env/CODE_MODE (key absent from live)" in added
    assert any(x.startswith("/env/OTHER") for x in skipped)
    # nothing named: no env block is created (A1), and a named key the template lacks creates no empty one
    m, _, skipped = _merge({"model": "x"}, {"env": {"CODE_MODE": "1"}}, HOME, ROOTS)
    assert "env" not in m and any(x.startswith("/env ") for x in skipped)
    m, _, _ = _merge({"model": "x"}, {"env": {"CODE_MODE": "1"}}, HOME, ROOTS, allow_env_add={"NOPE"})
    assert "env" not in m


def test_a_template_without_any_env_block_still_removes_only_the_named_key():
    rm = []
    m, _, _ = _merge({"env": {"A": "1", "B": "2"}}, {"model": "x"}, HOME, ROOTS, allow_env_remove={"A"}, removed=rm)
    assert m["env"] == {"B": "2"} and rm == ["/env/A"]


def test_refuse_if_dropped_exempts_exactly_the_named_paths():
    lv = {"env": {"A": "1", "B": "2"}, "model": "x"}
    assert sa.refuse_if_dropped(lv, {"env": {"B": "2"}, "model": "x"}, ["/env/A"]) == []
    assert sa.refuse_if_dropped(lv, {"env": {"B": "2"}, "model": "x"}) == ["/env/A"]
    # an exemption never covers a different path
    assert sa.refuse_if_dropped(lv, {"env": {}, "model": "x"}, ["/env/A"]) == ["/env/B"]
    assert sa.refuse_if_dropped(lv, {"env": {"A": "1", "B": "2"}}, ["/env/A"]) == ["/model"]


SECRETISH = "sk-" + "a1b2c3d4e5f6a7b8c9d0e1f2"


def _end_to_end(tmp_path, live_obj, tmpl_obj, *flags):
    lp = tmp_path / "s.json"
    lp.write_text(json.dumps(live_obj, indent=2) + "\n")
    lp.chmod(0o640)
    tp = tmp_path / "t.tmpl"
    tp.write_text(json.dumps(tmpl_obj))
    r = subprocess.run([sys.executable, str(BIN / "ade-settings-apply"), "--home", HOME, "--live", str(lp), "--template", str(tp), *flags],
                       capture_output=True, text=True)
    return r, lp


def test_main_end_to_end_the_844_case_drops_agent_teams_and_adds_code_mode(tmp_path):
    """The #844 case through the real CLI: drop AGENT_TEAMS, add CODE_MODE, keep everything else, one backup, no values printed."""
    lv = {"model": "opus", "env": {"CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": SECRETISH, "KEEP": "keepval"}}
    t = {"model": "opus", "env": {"CLAUDE_CODE_EXPERIMENTAL_CODE_MODE": "codemodeval", "KEEP": "keepval"}}
    flags = ["--allow-env-remove", "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS", "--allow-env-add", "CLAUDE_CODE_EXPERIMENTAL_CODE_MODE"]
    r, lp = _end_to_end(tmp_path, lv, t, *flags)  # dry-run first: reports, writes nothing
    assert r.returncode == 0, r.stderr
    assert json.loads(lp.read_text()) == lv and not list(tmp_path.glob("*.bak-*"))
    assert "/env/CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS" in r.stdout and "/env/CLAUDE_CODE_EXPERIMENTAL_CODE_MODE" in r.stdout
    r, lp = _end_to_end(tmp_path, lv, t, *flags, "--apply", "--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(lp.read_text()) == {"model": "opus", "env": {"CLAUDE_CODE_EXPERIMENTAL_CODE_MODE": "codemodeval", "KEEP": "keepval"}}
    baks = list(tmp_path.glob("s.json.bak-*"))
    assert len(baks) == 1 and json.loads(baks[0].read_text()) == lv
    assert stat.S_IMODE(os.stat(lp).st_mode) == 0o640 and stat.S_IMODE(os.stat(baks[0]).st_mode) == 0o640
    rep = json.loads(r.stdout)
    assert rep["applied"] is True and rep["dropped"] == [] and rep["removed"] == ["/env/CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS"]
    assert SECRETISH not in r.stdout + r.stderr and "codemodeval" not in r.stdout + r.stderr and "keepval" not in r.stdout + r.stderr


def test_main_add_alone_leaves_the_stale_key_in_place(tmp_path):
    lv = {"env": {"AGENT_TEAMS": "1", "KEEP": "x"}}
    t = {"env": {"CODE_MODE": "1", "KEEP": "x"}}
    r, lp = _end_to_end(tmp_path, lv, t, "--allow-env-add", "CODE_MODE", "--apply")
    assert r.returncode == 0, r.stderr  # an add alone leaves AGENT_TEAMS in place, so nothing disappears
    assert json.loads(lp.read_text())["env"] == {"AGENT_TEAMS": "1", "KEEP": "x", "CODE_MODE": "1"}


def test_main_refuses_a_removal_with_an_older_template_that_still_has_the_key(tmp_path):
    lv = {"env": {"AGENT_TEAMS": "1"}}
    r, lp = _end_to_end(tmp_path, lv, {"env": {"AGENT_TEAMS": "1"}}, "--allow-env-remove", "AGENT_TEAMS", "--apply")
    assert r.returncode == 0 and json.loads(lp.read_text()) == lv and not list(tmp_path.glob("*.bak-*"))


def test_main_end_to_end_adds_into_a_live_file_with_no_env_block(tmp_path):
    r, lp = _end_to_end(tmp_path, {"model": "x"}, {"model": "x", "env": {"CODE_MODE": "1", "OTHER": "2"}}, "--allow-env-add", "CODE_MODE", "--apply")
    assert r.returncode == 0, r.stderr
    assert json.loads(lp.read_text()) == {"model": "x", "env": {"CODE_MODE": "1"}}


def test_main_still_refuses_any_other_disappearing_key_even_with_a_remove_flag(tmp_path, monkeypatch):
    lv = {"env": {"A": "1", "B": "2"}}
    lp = tmp_path / "s.json"
    lp.write_text(json.dumps(lv))
    tp = tmp_path / "t.tmpl"
    tp.write_text("{}")
    monkeypatch.setattr(sa, "merge", lambda live, t, h, roots=None, **kw: (kw["removed"].append("/env/A") or {"env": {}}, ["x"], []))
    rc = sa.main(["--home", HOME, "--live", str(lp), "--template", str(tp), "--apply", "--allow-env-remove", "A"])
    assert rc == 1 and json.loads(lp.read_text()) == lv and not list(tmp_path.glob("*.bak-*"))


# R2c (issue #1301): a per-model "auto" beats the top-level autoCompactWindow, so it is rewritten to the ADE window.
def _ms_tmpl():
    return {"autoCompactWindow": 300000, "modelSettings": {"claude-sonnet-5-5": {"effortLevel": "high", "autoCompactWindow": 300000}}}


def test_per_model_auto_becomes_the_ade_window_with_and_without_a_template_entry():
    lv = {"autoCompactWindow": 300000, "modelSettings": {
        "claude-sonnet-5-5": {"effortLevel": "high", "autoCompactWindow": "auto"},  # in the template
        "claude-mythos-5-2": {"autoCompactWindow": "auto"},  # live only: the template's top-level window applies
    }}
    rw = []
    m, added, skipped = _merge(lv, _ms_tmpl(), HOME, ROOTS, rewritten=rw)
    assert m["modelSettings"]["claude-sonnet-5-5"] == {"effortLevel": "high", "autoCompactWindow": 300000}
    assert m["modelSettings"]["claude-mythos-5-2"] == {"autoCompactWindow": 300000}
    assert sorted(rw) == ["/modelSettings/claude-mythos-5-2/autoCompactWindow", "/modelSettings/claude-sonnet-5-5/autoCompactWindow"]
    assert not any("autoCompactWindow" in x and "value differs" in x for x in skipped)
    assert sum("autoCompactWindow" in x for x in added) == 2 and not any("auto\"" in x and "300000" in x for x in added)
    assert sa.refuse_if_dropped(lv, m, rw) == []  # the rewrite is the one exempt value change
    assert sa.refuse_if_dropped(lv, m) != []  # and only because the caller names it


def test_a_numeric_per_model_window_is_a_deliberate_choice_and_stays():
    lv = {"modelSettings": {"claude-sonnet-5-5": {"autoCompactWindow": 500000}, "claude-opus-5-5": {"autoCompactWindow": 1000000}}}
    rw = []
    m, _, skipped = _merge(lv, _ms_tmpl(), HOME, ROOTS, rewritten=rw)
    assert m["modelSettings"]["claude-sonnet-5-5"]["autoCompactWindow"] == 500000 and rw == []
    assert m["modelSettings"]["claude-opus-5-5"]["autoCompactWindow"] == 1000000
    assert "/modelSettings/claude-sonnet-5-5/autoCompactWindow (value differs)" in skipped


def test_auto_stays_when_the_template_has_no_window_and_a_missing_window_is_added():
    lv = {"modelSettings": {"a": {"autoCompactWindow": "auto"}, "claude-sonnet-5-5": {"effortLevel": "high"}}}
    m, _, _ = _merge(lv, {"modelSettings": {"claude-sonnet-5-5": {"autoCompactWindow": 300000}}}, HOME, ROOTS, rewritten=[])
    assert m["modelSettings"]["a"] == {"autoCompactWindow": "auto"}  # nothing to replace it with: left alone
    assert m["modelSettings"]["claude-sonnet-5-5"]["autoCompactWindow"] == 300000  # absent key under /modelSettings is added


def test_auto_elsewhere_than_modelsettings_is_never_touched():
    m, _, _ = _merge({"other": {"autoCompactWindow": "auto"}}, _ms_tmpl(), HOME, ROOTS, rewritten=[])
    assert m["other"] == {"autoCompactWindow": "auto"}


def test_main_end_to_end_rewrites_auto_applies_once_and_prints_no_values(tmp_path):
    lv = {"autoCompactWindow": 300000, "plugins": {"keep": True},
          "modelSettings": {"claude-sonnet-5-5": {"effortLevel": "high", "autoCompactWindow": "auto"}, "claude-haiku-5-5": {"autoCompactWindow": "auto"}}}
    r, lp = _end_to_end(tmp_path, lv, _ms_tmpl(), "--apply", "--json")
    assert r.returncode == 0, r.stderr
    out = json.loads(lp.read_text())
    assert {k: v["autoCompactWindow"] for k, v in out["modelSettings"].items()} == {"claude-sonnet-5-5": 300000, "claude-haiku-5-5": 300000}
    assert out["plugins"] == {"keep": True} and len(list(tmp_path.glob("*.bak-*"))) == 1
    rep = json.loads(r.stdout)
    assert len(rep["rewritten"]) == 2 and rep["dropped"] == []
    again = tmp_path / "again"
    again.mkdir()
    r2, lp2 = _end_to_end(again, out, _ms_tmpl(), "--apply")
    assert r2.returncode == 0 and json.loads(lp2.read_text()) == out and not list(again.glob("*.bak-*"))  # second run: nothing to do


def test_the_committed_template_gives_every_model_entry_300k_and_no_auto():
    t = json.loads((BIN.parent / "agents" / "claude" / "settings.json.tmpl").read_text().replace(sa.HOME_TAG, "/h"))
    assert t["autoCompactWindow"] == 300000 and t["modelSettings"]
    assert all(e.get("autoCompactWindow") == 300000 for e in t["modelSettings"].values())


def test_top_level_auto_becomes_the_ade_window_and_a_number_stays():
    """Bot findings on PR 1332: the advisory for a top-level "auto" needs a working automatic remedy."""
    rw = []
    m, added, skipped = _merge({"autoCompactWindow": "auto"}, _ms_tmpl(), HOME, ROOTS, rewritten=rw)
    assert m["autoCompactWindow"] == 300000 and rw == ["/autoCompactWindow"]
    assert not any("/autoCompactWindow (value differs)" in x for x in skipped)
    assert any(x.startswith("/autoCompactWindow") and "replaced" in x for x in added)
    assert sa.refuse_if_dropped({"autoCompactWindow": "auto"}, m, rw) == []
    rw = []
    m, _, skipped = _merge({"autoCompactWindow": 500000}, _ms_tmpl(), HOME, ROOTS, rewritten=rw)
    assert m["autoCompactWindow"] == 500000 and rw == [] and "/autoCompactWindow (value differs)" in skipped
    m, _, _ = _merge({"autoCompactWindow": "auto"}, {"modelSettings": {}}, HOME, ROOTS, rewritten=[])
    assert m["autoCompactWindow"] == "auto"  # the template has no window: nothing to replace it with


def test_dotfiles_symlink_live_is_supported_for_read_backup_and_atomic_write(tmp_path):
    dotfiles = tmp_path / "dotfiles"
    dotfiles.mkdir()
    target = dotfiles / "settings.json"
    target.write_text(json.dumps({"model": "opus"}) + "\n")
    target.chmod(0o640)
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    link = claude_dir / "settings.json"
    os.symlink(target, link)
    tp = tmp_path / "t.tmpl"
    tp.write_text(json.dumps({"sandbox": {"enabled": True}}))

    r = subprocess.run(
        [sys.executable, str(BIN / "ade-settings-apply"), "--home", str(tmp_path), "--live", str(link), "--template", str(tp), "--apply"],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert link.is_symlink() and os.path.realpath(link) == str(target)
    assert json.loads(target.read_text()) == {"model": "opus", "sandbox": {"enabled": True}}
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o640
    baks = list(claude_dir.glob("settings.json.bak-*"))
    assert len(baks) == 1 and json.loads(baks[0].read_text()) == {"model": "opus"}
    assert stat.S_IMODE(os.lstat(baks[0]).st_mode) == 0o640


def test_non_regular_targets_and_symlinked_backup_parent_are_rejected(tmp_path):
    import pytest

    subdir = tmp_path / "dir"
    subdir.mkdir()
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    dangling = tmp_path / "dangling"
    os.symlink(tmp_path / "missing", dangling)
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    os.symlink(loop_b, loop_a)
    os.symlink(loop_a, loop_b)
    dir_link = tmp_path / "dir_link"
    os.symlink(subdir, dir_link)
    fifo_link = tmp_path / "fifo_link"
    os.symlink(fifo, fifo_link)

    for bad in (subdir, fifo, dangling, loop_a, dir_link, fifo_link):
        with pytest.raises(OSError):
            sa._read_regular_bytes(bad)
        with pytest.raises(OSError):
            sa.write_backup(bad, b"{}", tmp_path / "out.bak")
        with pytest.raises(OSError):
            sa.write_atomic(bad, {"a": 1})

    real_live = tmp_path / "real.json"
    real_live.write_text("{}")
    bk_dir_link = tmp_path / "bk_dir_link"
    os.symlink(subdir, bk_dir_link)
    with pytest.raises(OSError):
        sa.write_backup(real_live, b"{}", bk_dir_link / "real.json.bak")


def test_safe_home_and_explicit_home_with_unset_env(tmp_path, monkeypatch):
    import pytest

    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(ValueError):
        sa._safe_home()

    for bad_home in ("", "   ", "relative/home", " /abs", "/abs ", "/a\x00b", "/a\nb", "/a\u202eb", "/a\ud800b", "/a\u2028b", "/a\u2029b"):
        monkeypatch.setattr(os, "environ", {"HOME": bad_home})
        with pytest.raises(ValueError):
            sa._safe_home()

    monkeypatch.setattr(os, "environ", {"HOME": str(tmp_path)})
    assert sa._safe_home() == str(tmp_path)

    lp = tmp_path / "s.json"
    lp.write_text("{}")
    tp = tmp_path / "t.tmpl"
    tp.write_text("{}")
    env = {k: v for k, v in os.environ.items() if k != "HOME"}
    r_ok = subprocess.run(
        [sys.executable, str(BIN / "ade-settings-apply"), "--home", str(tmp_path), "--live", str(lp), "--template", str(tp)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r_ok.returncode == 0, r_ok.stderr
    r_missing = subprocess.run(
        [sys.executable, str(BIN / "ade-settings-apply"), "--live", str(lp), "--template", str(tp)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r_missing.returncode == 2


def test_cli_rejects_bad_paths_and_env_names(tmp_path, capsys):
    lp = tmp_path / "s.json"
    lp.write_text("{}")
    tp = tmp_path / "t.tmpl"
    tp.write_text("{}")
    bad_vals = ["", " leading", "trailing ", "a\x00b", "a\x1b[31mb", "a\u202eb", "a\ud800b", "a\u2028b", "a\u2029b"]
    for bad in bad_vals:
        assert sa.main(["--home", bad, "--live", str(lp), "--template", str(tp)]) == 2
        assert sa.main(["--home", str(tmp_path), "--live", bad, "--template", str(tp)]) == 2
        assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", bad]) == 2
        assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp), "--allow-env-add", bad]) == 2
        assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp), "--allow-env-remove", bad]) == 2
    captured = capsys.readouterr()
    assert "\x1b[" not in captured.err and "\u202e" not in captured.err


def test_bounded_read_and_strict_json_guards(tmp_path):
    import pytest

    big = tmp_path / "big.json"
    big.write_bytes(b"a" * (sa._MAX_FILE_BYTES + 1))
    with pytest.raises(ValueError):
        sa._read_regular_bytes(big)
    small = tmp_path / "small.json"
    small.write_bytes(b"hello")
    with pytest.raises(ValueError):
        sa._read_regular_bytes(small, max_bytes=4)
    with pytest.raises(ValueError):
        sa._read_regular_bytes(small, max_bytes=True)

    for bad_json in (
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b'{"n": 1e999}',
        b'{"n": -1e999}',
        b'{"a": 1, "a": 2}',
        b'"\\ud800"',
        b'{"\\ud800": 1}',
        b'{"a": "x\\ud83d"}',
        b'{"a": ["\\udfff"]}',
        b"[" * 65 + b"]" * 65,
        b"[" * 1200 + b"]" * 1200,
    ):
        with pytest.raises(ValueError):
            sa._loads_strict_json(bad_json)

    assert sa._loads_strict_json('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "\U0001f600"}
    assert sa._loads_strict_json(b"[" * 64 + b"]" * 64) is not None
    with pytest.raises(ValueError):
        sa._loads_strict_json("{}", max_bytes=True)
    with pytest.raises(ValueError):
        sa._loads_strict_json("{}", max_depth=False)
    with pytest.raises(ValueError):
        sa._loads_strict_json('"\u00e9\u00e9"', max_bytes=4)

    lp = tmp_path / "s.json"
    tp = tmp_path / "t.tmpl"
    for non_obj in ("[]", '"hi"', "42", "null"):
        lp.write_text(non_obj)
        tp.write_text("{}")
        assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp)]) == 2
        lp.write_text("{}")
        tp.write_text(non_obj)
        assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp)]) == 2


def test_write_backup_and_write_atomic_order_fsync_and_cleanup(tmp_path, monkeypatch):
    import pytest

    lp = tmp_path / "s.json"
    lp.write_text("{}")
    lp.chmod(0o600)
    bk = tmp_path / "s.json.bak-test"

    events = []
    real_fchmod = os.fchmod
    real_write = os.write
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: (events.append(("fchmod", mode)), real_fchmod(fd, mode))[1])
    monkeypatch.setattr(os, "write", lambda fd, data: (events.append(("write", len(data))), real_write(fd, data))[1])
    monkeypatch.setattr(os, "fsync", lambda fd: (events.append(("fsync",)), real_fsync(fd))[1])

    sa.write_atomic(lp, {"ok": True})
    names = [e[0] for e in events]
    assert names.index("fchmod") < names.index("write") < names.index("fsync")
    assert names.count("fsync") >= 2
    assert stat.S_IMODE(os.stat(lp).st_mode) == 0o600

    with pytest.raises(ValueError):
        sa.write_atomic(lp, {"bad": float("nan")})
    assert len(list(tmp_path.glob("*.tmp"))) == 0

    def boom_write(fd, data):
        raise RuntimeError("boom")

    monkeypatch.setattr(os, "write", boom_write)
    with pytest.raises(RuntimeError):
        sa.write_backup(lp, b"partial", bk)
    assert not bk.exists()
    with pytest.raises(RuntimeError):
        sa.write_atomic(lp, {"never": True})
    assert json.loads(lp.read_text()) == {"ok": True}
    assert len(list(tmp_path.glob("*.tmp"))) == 0


def test_cyclic_and_deep_structures_never_recurse_out(tmp_path):
    import pytest

    cyc: dict = {}
    cyc["self"] = cyc
    cyc_list: list = []
    cyc_list.append(cyc_list)

    with pytest.raises(ValueError):
        sa.key_paths(cyc)
    with pytest.raises(ValueError):
        sa.secret_paths(cyc)
    with pytest.raises(ValueError):
        sa.secret_paths(cyc_list)
    assert sa.refuse_if_dropped(cyc, {}) == ["/self"]
    with pytest.raises(ValueError):
        sa.refuse_if_dropped(cyc, cyc)
    with pytest.raises(ValueError):
        _merge(cyc, {}, str(tmp_path), [])
    with pytest.raises(ValueError):
        _merge({}, cyc, str(tmp_path), [])

    deep: dict = {"leaf": 1}
    for _ in range(70):
        deep = {"n": deep}
    with pytest.raises(ValueError):
        sa.key_paths(deep)
    with pytest.raises(ValueError):
        sa.secret_paths(deep)
    with pytest.raises(ValueError):
        sa.refuse_if_dropped(deep, deep)
    with pytest.raises(ValueError):
        _merge(deep, deep, str(tmp_path), [])

    shared = {"x": 1}
    assert sa.key_paths({"a": shared, "b": shared}) == {"/a", "/a/x", "/b", "/b/x"}


def test_main_error_sanitization_and_exit_codes(tmp_path, monkeypatch, capsys):
    lp = tmp_path / "s.json"
    lp.write_text("{}")
    tp = tmp_path / "t.tmpl"
    tp.write_text(json.dumps({"sandbox": {"enabled": True}}))

    dirty_msg = (
        "\x1b]8;;https://example.com\x07\x1b[31mfail\x1b[0m "
        "\u202ebidi\u2028line\u2029para\x00 "
        "https://alice:hunter2@host.example/cb?token=secretval&ok=1"
    )

    def fail_backup(*args, **kwargs):
        raise OSError(dirty_msg)

    monkeypatch.setattr(sa, "write_backup", fail_backup)
    rc = sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp), "--apply"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "hunter2" not in err and "secretval" not in err
    assert "\x1b" not in err and "\u202e" not in err and "\u2028" not in err and "\u2029" not in err and "\x00" not in err
    assert "[redacted]" in err and "ok=1" not in err and "host.example/cb" in err

    monkeypatch.setattr(sa, "merge", lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp)]) == 130
    capsys.readouterr()

    monkeypatch.setattr(sa, "merge", lambda *a, **kw: (_ for _ in ()).throw(RecursionError("deep")))
    assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp)]) == 2
    capsys.readouterr()

    monkeypatch.setattr(sa, "merge", lambda *a, **kw: (_ for _ in ()).throw(OverflowError("huge")))
    assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp)]) == 2
    capsys.readouterr()

    monkeypatch.setattr(sa, "merge", lambda *a, **kw: ({"sandbox": {"bad": float("nan")}}, ["/sandbox"], []))
    assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp), "--json"]) == 2
    assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp)]) == 2
    assert sa.main(["--home", str(tmp_path), "--live", str(lp), "--template", str(tp), "--render-template"]) == 2
    capsys.readouterr()


def test_apply_with_symlinked_claude_dir_backs_up_beside_real(tmp_path):
    dotfiles_claude = tmp_path / "dotfiles_claude"
    dotfiles_claude.mkdir()
    real_settings = dotfiles_claude / "settings.json"
    real_settings.write_text(json.dumps({"model": "opus"}) + "\n")
    real_settings.chmod(0o600)
    sym_claude = tmp_path / ".claude"
    os.symlink(dotfiles_claude, sym_claude)
    link_settings = sym_claude / "settings.json"
    tp = tmp_path / "t.tmpl"
    tp.write_text(json.dumps({"sandbox": {"enabled": True}}))

    rc = sa.main(["--apply", "--home", str(tmp_path), "--live", str(link_settings), "--template", str(tp)])
    assert rc == 0
    assert sym_claude.is_symlink()
    assert json.loads(real_settings.read_text()) == {"model": "opus", "sandbox": {"enabled": True}}
    assert stat.S_IMODE(os.lstat(real_settings).st_mode) == 0o600
    baks = list(dotfiles_claude.glob("settings.json.bak-*"))
    assert len(baks) == 1 and json.loads(baks[0].read_text()) == {"model": "opus"}
    assert stat.S_IMODE(os.lstat(baks[0]).st_mode) == 0o600


def test_open_dir_nofollow_darwin_root_symlink_exception(tmp_path, monkeypatch):
    import pytest

    fake_root = tmp_path / "root"
    (fake_root / "private" / "var" / "folders" / "ab").mkdir(parents=True)
    os.symlink("private/var", fake_root / "var")
    os.symlink(fake_root / "private" / "var" / "folders", fake_root / "private" / "var" / "symleaf")

    real_open = os.open
    real_lstat = os.lstat
    real_readlink = os.readlink
    root_fds: set[int] = set()
    uid_holder = {"uid": 0}
    target_holder = {"target": "private/var"}

    def fake_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is None and os.fspath(path) == "/":
            fd = real_open(fake_root, flags, mode)
            root_fds.add(fd)
            return fd
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def fake_lstat(path, *, dir_fd=None):
        st = real_lstat(path, dir_fd=dir_fd)
        if dir_fd in root_fds and os.fspath(path) == "var":
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid_holder["uid"], st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    def fake_readlink(path, *, dir_fd=None):
        if dir_fd in root_fds and os.fspath(path) == "var":
            return target_holder["target"]
        return real_readlink(path, dir_fd=dir_fd)

    def fake_close(fd):
        root_fds.discard(fd)
        real_close(fd)

    real_close = os.close
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(os, "close", fake_close)

    fd = sa._open_dir_nofollow(Path("/var/folders/ab"))
    try:
        assert os.stat(fd).st_ino == os.stat(fake_root / "private" / "var" / "folders" / "ab").st_ino
    finally:
        os.close(fd)

    # Non-leaf symlink under /var must still fail closed.
    with pytest.raises(OSError):
        sa._open_dir_nofollow(Path("/var/symleaf"))

    # Non-root-owned /var symlink must fail closed.
    uid_holder["uid"] = 1000
    with pytest.raises(OSError):
        sa._open_dir_nofollow(Path("/var/folders/ab"))
    uid_holder["uid"] = 0

    # Unexpected symlink target must fail closed.
    target_holder["target"] = "other/var"
    with pytest.raises(OSError):
        sa._open_dir_nofollow(Path("/var/folders/ab"))
    target_holder["target"] = "private/var"

    # Non-darwin platforms must reject /var symlink even when root-owned.
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(OSError):
        sa._open_dir_nofollow(Path("/var/folders/ab"))


def test_sanitize_err_ansi_and_url_scrubbing():
    assert sa._sanitize_err("a\x1bP1;2qdata\x1b\\b") == "ab"
    assert sa._sanitize_err("a\x90qdata\x9cb") == "ab"
    assert sa._sanitize_err("a\x1bXsos\x1b\\b") == "ab"
    assert sa._sanitize_err("a\x98sos\x9cb") == "ab"
    assert sa._sanitize_err("a\x1b^pm\x1b\\b") == "ab"
    assert sa._sanitize_err("a\x9epm\x9cb") == "ab"
    assert sa._sanitize_err("a\x1b_apc\x1b\\b") == "ab"
    assert sa._sanitize_err("a\x9fapc\x9cb") == "ab"
    assert sa._sanitize_err("a\x1bMb") == "ab"
    assert sa._sanitize_err("a\x1b]0;foo\nbar\x07c") == "ac"
    assert sa._sanitize_err("a\x1b]0;foo\nbar\x1b\\c") == "ac"

    assert sa._sanitize_err("https://u:pw@ex.com/p?foo=bar#frag") == "https://[redacted]@ex.com/p"
    assert sa._sanitize_err("https://u:p/w@ex.com/p?t=1#f") == "https://[redacted]@ex.com/p"
    assert sa._sanitize_err("https://u:123/a/b@ex.com/p?t=1#f") == "https://[redacted]@ex.com/p"
    assert sa._sanitize_err("https://u:123/@ex.com/p?t=1#f") == "https://[redacted]@ex.com/p"
    assert sa._sanitize_err("https://u:123/@localhost/p?t=1#f") == "https://[redacted]@localhost/p"
    assert sa._sanitize_err("https://u/p@ex.com/p?t=1#f") == "https://[redacted]@ex.com/p"
    assert sa._sanitize_err("https://u:p@1/2@ex.com/p?t=1#f") == "https://[redacted]@ex.com/p"
    assert sa._sanitize_err("(https://u:pw@ex.com/p?token=abc)") == "(https://[redacted]@ex.com/p)"
    assert sa._sanitize_err("https://ex.com/@alice/r?t=1#f") == "https://ex.com/@alice/r"
    assert sa._sanitize_err("https://host:8080/@alice/r?t=1#f") == "https://host:8080/@alice/r"
    assert sa._sanitize_err("https://ex.com/@alice.smith/r?t=1#f") == "https://ex.com/@alice.smith/r"
    assert sa._sanitize_err("https://u:p/w@ex.com:8080/@alice/r?t=1#f") == "https://[redacted]@ex.com:8080/@alice/r"
    assert sa._sanitize_err("https://ex.com/p?foo=bar#frag") == "https://ex.com/p"
    assert sa._sanitize_err("https://ex.com/p#frag") == "https://ex.com/p"


def test_safe_home_rejects_parent_traversal(monkeypatch):
    import pytest

    for bad_home in ("/opt/h/../../etc", "/opt/h/..", "/../h"):
        monkeypatch.setattr(os, "environ", {"HOME": bad_home})
        with pytest.raises(ValueError, match="parent-directory traversal"):
            sa._safe_home()

    monkeypatch.setattr(os, "environ", {"HOME": "/opt/a..b"})
    assert sa._safe_home() == "/opt/a..b"


def test_loads_strict_json_raw_surrogate_and_large_int():
    import pytest

    with pytest.raises(ValueError) as exc_sur:
        sa._loads_strict_json("\ud800")
    assert type(exc_sur.value) is ValueError

    with pytest.raises(ValueError, match="integer exceeds maximum digit limit"):
        sa._loads_strict_json('{"a": ' + ("9" * 5000) + "}")
