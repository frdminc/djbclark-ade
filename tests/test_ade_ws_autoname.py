"""Offline tests for bin/ade_ws_autoname.py (the window-naming decision) and plugins/ade-window-name (its Paseo hook wrapper)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_ws_autoname as an  # noqa: E402
import ade_ws_names as wsn  # noqa: E402

LEAD = "8cd86203-d33b-49db-abde-9baba52bcf61"


def git_repo(tmp_path: Path, name: str = "my-repo") -> Path:
    repo = tmp_path / name
    repo.mkdir(exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True, env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
    return repo


def info(repo, **over):
    base = {"cwd": str(repo), "windowTitle": None, "firstAgent": True, "agent": {"title": "Fix the thing"}}
    base.update(over)
    return base


def test_operator_started_first_agent_is_lead(tmp_path):
    d = an.decide(info(git_repo(tmp_path)))
    assert d == {"action": "rename", "name": "LEAD my-repo", "kind": "LEAD", "repo": "my-repo"}
    assert wsn.parse(d["name"]) == ("LEAD", "my-repo", "")  # the builder/parser round trip: no second format


def test_linked_worktree_reads_as_its_main_repo(tmp_path):
    repo = git_repo(tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x"],
                   check=True, capture_output=True, env=env)
    wt = tmp_path / "my-repo-feature-wt"
    subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", "-b", "feature", str(wt)], check=True, capture_output=True, env=env)
    assert an.decide(info(wt))["repo"] == "my-repo"


@pytest.mark.parametrize("agent", [
    {"title": "Review", "parentAgentId": "lead-agent"},
    {"title": "Review", "labels": {"ade.lead": LEAD}},
    {"title": "Review", "labels": {"ade.placement": "workers"}},
    {"title": "Review", "labels": {"ade.placement": "worker"}},
])
def test_worker_window_is_worker(tmp_path, agent):
    assert an.decide(info(git_repo(tmp_path), agent=agent))["kind"] == "WORKER"


def test_placement_label_can_say_lead_or_other_but_other_is_never_a_guess(tmp_path):
    repo = git_repo(tmp_path)
    assert an.decide(info(repo, agent={"title": "t", "labels": {"ade.placement": "user"}}))["kind"] == "OTHER"
    assert an.decide(info(repo, agent={"title": "t", "labels": {"ade.placement": "other"}}))["kind"] == "OTHER"
    assert an.decide(info(repo, agent={"title": "t", "parentAgentId": "p", "labels": {"ade.placement": "main"}}))["kind"] == "LEAD"
    assert an.decide(info(repo, agent={"title": "t", "parentAgentId": "p", "labels": {"ade.placement": "lead"}}))["kind"] == "LEAD"
    assert an.decide(info(repo, agent={"title": "t"}))["kind"] == "LEAD"
    assert an.decide(info(repo, agent={"title": "t", "labels": {"ade.placement": "bogus"}}))["kind"] == "LEAD"


@pytest.mark.parametrize("label,kind", [("main", "LEAD"), ("lead", "LEAD"), ("MAIN", "LEAD"), (" Lead ", "LEAD"),
                                        ("workers", "WORKER"), ("worker", "WORKER"), ("user", "OTHER"), ("other", "OTHER")])
def test_every_placement_label_spelling_maps_to_its_kind(tmp_path, label, kind):
    d = an.decide(info(git_repo(tmp_path), agent={"title": "t", "labels": {"ade.placement": label}}))
    assert d["kind"] == kind and d["name"] == wsn.build(kind, "my-repo")
    assert an.PLACEMENT_KINDS[label.strip().lower()] == kind
    assert set(an.PLACEMENT_KINDS.values()) == set(wsn.KINDS)  # only current kinds are produced


@pytest.mark.parametrize("title", ["my own name", "MAIN my-repo (x)", "LEAD my-repo (x)", "WORKERS my-repo (Wave 7)", "WORKER my-repo (Wave 7)", "OTHER my-repo (x)", "master", " x"])
def test_a_title_set_on_purpose_is_left_alone(tmp_path, title):
    d = an.decide(info(git_repo(tmp_path), windowTitle=title))
    assert d["action"] == "skip" and d["retry"] is False


@pytest.mark.parametrize("over", [{"background": True}, {"firstAgent": False}, {"firstAgent": "yes"}, {"cwd": ""}, {"cwd": None}, {"windowTitle": 5}])
def test_skips(tmp_path, over):
    assert an.decide(info(git_repo(tmp_path), **over))["action"] == "skip"


def test_an_ade_worker_run_launch_is_skipped_because_it_names_its_own_window(tmp_path):
    d = an.decide(info(git_repo(tmp_path), agent={"title": "x", "labels": {"ade.lead": LEAD, "slice": "s"}}))
    assert d["action"] == "skip" and d["retry"] is False
    assert an.decide(info(git_repo(tmp_path), agent={"title": "x", "labels": {"ade.lead": LEAD}}))["kind"] == "WORKER"


def test_not_first_agent_asks_for_a_retry(tmp_path):
    d = an.decide(info(git_repo(tmp_path), firstAgent=False))
    assert d["action"] == "skip" and d["retry"] is True


def test_null_and_blank_window_title_count_as_default(tmp_path):
    assert an.decide(info(git_repo(tmp_path), windowTitle="  "))["action"] == "rename"  # Paseo trims a title to null; so do we
    assert an.decide(info(git_repo(tmp_path), windowTitle=None))["action"] == "rename"


def test_non_git_and_missing_cwd_use_the_directory_name(tmp_path):
    plain = tmp_path / "plain-dir"
    plain.mkdir()
    assert an.decide(info(plain))["name"] == "LEAD plain-dir"
    assert an.decide(info(tmp_path / "does-not-exist"))["repo"] == "does-not-exist"


def test_a_repo_name_that_cannot_be_a_window_name_part_is_skipped(tmp_path):
    bad = tmp_path / "has space"
    bad.mkdir()
    d = an.decide(info(bad))
    assert d["action"] == "skip" and d["retry"] is False


def test_repo_window_names_do_not_wait_for_a_tab_title(tmp_path):
    assert an.decide(info(git_repo(tmp_path), agent={"title": None}))["name"] == "LEAD my-repo"


def test_home_is_reserved_for_watch_and_operator_roles(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert an.decide(info("~", agent={"labels": {"ade.repo": "some-repo", "ade.box": "LEAD"}}))["action"] == "skip"
    watcher = {"title": "WATCH all (load)"}
    assert an.decide(info("~", agent=watcher)) == {"action": "rename", "name": "WATCH all", "kind": "WATCH", "pin": True}
    watcher = {"labels": {"ade.role": "watch-all"}}
    assert an.decide(info(tmp_path / "repo", agent=watcher))["action"] == "skip"
    assert an.decide(info("~", agent=watcher, titleSource="user")) == {
        "action": "skip", "reason": "window already has a title (named on purpose)", "retry": False, "pin": True,
    }


def test_every_built_name_is_valid_for_the_shared_parser(tmp_path):
    repo = git_repo(tmp_path)
    for title in ["a (b) c", "x" * 200, "LEAD my-repo Wave 7", f"worker s {LEAD}", "ünïcode ✓ title"]:
        d = an.decide(info(repo, agent={"title": title}))
        assert d["action"] == "rename", title
        assert wsn.parse(d["name"]) is not None and len(d["name"]) <= wsn.NAME_LIMIT


def test_cli_reads_json_on_stdin_and_exits_nonzero_on_garbage(tmp_path):
    script = ROOT / "bin" / "ade_ws_autoname.py"
    ok = subprocess.run([sys.executable, str(script)], input=json.dumps(info(git_repo(tmp_path))), capture_output=True, text=True, timeout=30)
    assert ok.returncode == 0 and json.loads(ok.stdout)["name"] == "LEAD my-repo"
    bad = subprocess.run([sys.executable, str(script)], input="not json", capture_output=True, text=True, timeout=30)
    assert bad.returncode == 2 and bad.stdout == ""


def test_ade_window_name_plugin_node_tests():
    """plugins/ade-window-name/server/name-lib.test.mjs: hook wiring, default-name detection, worker window, non-git cwd (real decision script)."""
    node = shutil.which("node")
    assert node, "Node is required to validate the ade-window-name Paseo plugin"
    env = {k: v for k, v in os.environ.items() if k not in ("ADE_WS_AUTONAME_PY", "ADE_WINDOW_NAME_DRY_RUN", "ADE_PYTHON")}
    r = subprocess.run([node, "--test", str(ROOT / "plugins" / "ade-window-name" / "server" / "name-lib.test.mjs")],
                       capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1500:]


def test_structured_labels_override_title_and_cwd_and_human_renames_are_untouched(tmp_path):
    repo = git_repo(tmp_path, "fallback-repo")
    # Structured `ade.box`, `ade.repo`, and `slice` drive naming without parsing the display title.
    d = an.decide(info(
        repo,
        agent={
            "title": "My custom tab",
            "labels": {"ade.box": "OTHER", "ade.repo": "explicit-repo", "slice": "venice-probe"},
        },
    ))
    assert d == {
        "action": "rename",
        "name": "OTHER explicit-repo",
        "kind": "OTHER",
        "repo": "explicit-repo",
    }
    # Human-renamed window is NEVER overwritten.
    for custom in ("Daniel debugging Venice", "My custom tab"):
        s = an.decide(info(repo, windowTitle=custom))
        assert s["action"] == "skip" and s["retry"] is False


def _join(*parts: str) -> str:
    return "".join(parts)


class _SubStr(str):
    pass


class _SubDict(dict):
    pass


def test_stdin_bounds_and_strict_utf8(tmp_path):
    import io

    # Oversized regular file rejected before reading into memory.
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (an.MAX_INPUT_BYTES + 1))
    with big.open("rb") as fh:
        with pytest.raises(ValueError, match="exceeds"):
            an._read_bounded_stdin(fh)

    # Directory fd rejected.
    dir_fd = os.open(tmp_path, os.O_RDONLY)
    try:
        class _DirStream:
            def fileno(self):
                return dir_fd

        with pytest.raises(ValueError, match="directory"):
            an._read_bounded_stdin(_DirStream())
    finally:
        os.close(dir_fd)

    # Invalid UTF-8 bytes rejected strictly.
    class _RawBuf:
        def __init__(self, data: bytes):
            self.buffer = io.BytesIO(data)

    with pytest.raises(ValueError, match="UTF-8"):
        an._read_bounded_stdin(_RawBuf(b'{"cwd":"\xff"}'))

    # Lone surrogate in text stream rejected strictly.
    with pytest.raises(ValueError, match="UTF-8"):
        an._read_bounded_stdin(io.StringIO('{"cwd":"\ud800"}'))

    # CLI rejects invalid UTF-8 and oversized input with exit code 2 and empty stdout.
    script = ROOT / "bin" / "ade_ws_autoname.py"
    bad_utf8 = subprocess.run([sys.executable, str(script)], input=b'{"cwd":"\xff"}', capture_output=True, timeout=30)
    assert bad_utf8.returncode == 2 and bad_utf8.stdout == b"" and b"unreadable input" in bad_utf8.stderr
    too_big = subprocess.run([sys.executable, str(script)], input=b" " * (an.MAX_INPUT_BYTES + 1), capture_output=True, timeout=30)
    assert too_big.returncode == 2 and too_big.stdout == b"" and b"exceeds" in too_big.stderr


def test_strict_json_preparse_gates():
    # Valid escaped quotes/backslashes pass.
    parsed = an._parse_json_strict(r'{"a":"x\\\"y\\","b":[1,2.5,true,null]}')
    assert parsed == {"a": 'x\\"y\\', "b": [1, 2.5, True, None]}

    # Depth limit.
    deep = "[" * (an.MAX_JSON_DEPTH + 1) + "]" * (an.MAX_JSON_DEPTH + 1)
    with pytest.raises(ValueError, match="depth"):
        an._parse_json_strict(deep)

    # Node limit.
    wide = "[" + ",".join(["0"] * (an.MAX_JSON_NODES + 1)) + "]"
    with pytest.raises(ValueError, match="node count"):
        an._parse_json_strict(wide)

    # Duplicate keys (including secret-like key redacted in error).
    with pytest.raises(ValueError, match="duplicate JSON key"):
        an._parse_json_strict('{"cwd":"a","cwd":"b"}')
    dup_secret = _join("tok", "_dup_val")
    with pytest.raises(ValueError) as exc_info:
        an._parse_json_strict(f'{{"Bearer {dup_secret}":1,"Bearer {dup_secret}":2}}')
    assert dup_secret not in str(exc_info.value)

    # Non-finite constants and overflow floats.
    for payload in ("NaN", "Infinity", "-Infinity", "1e500", "-1e500"):
        with pytest.raises(ValueError, match="non-finite"):
            an._parse_json_strict(payload)

    # Unterminated string/container and mismatched braces.
    for payload in ('"unterminated', '{"a": 1', '{"a": 1}}'):
        with pytest.raises(ValueError):
            an._parse_json_strict(payload)

    # Lone UTF-16 surrogate escapes rejected; valid surrogate pairs and escaped backslashes accepted.
    for payload in (
        r'{"a":"\uD800"}',
        r'{"a":"\ud800"}',
        r'{"a":"\uDC00"}',
        r'{"a":"\uD83D\uD83D"}',
        r'{"a":"\uD83D\uDE00\uDC00"}',
        r'{"a":"\\\uD800"}',
        r'{"\uD800":"v"}',
    ):
        with pytest.raises(ValueError, match="surrogate"):
            an._parse_json_strict(payload)
    assert an._parse_json_strict(r'{"a":"\uD83D\uDE00"}') == {"a": "\U0001f600"}
    assert an._parse_json_strict(r'{"a":"\\uD800"}') == {"a": r"\uD800"}


def test_validation_rejects_subclasses_controls_and_bad_home(tmp_path, monkeypatch):
    repo = git_repo(tmp_path)

    # Exact str/dict/bool checks.
    assert an.decide(_SubDict(info(repo)))["action"] == "skip"
    assert an.decide(info(repo, background=1))["action"] == "skip"
    assert an.decide(info(repo, agent=_SubDict({"title": "t"})))["action"] == "skip"
    assert an.decide(info(repo, agent={"labels": _SubDict({"ade.box": "LEAD"})}))["action"] == "skip"
    assert an.decide(info(repo, cwd=_SubStr(str(repo))))["action"] == "skip"
    assert an.decide(info(repo, windowTitle=_SubStr("  ")))["action"] == "skip"
    assert an.decide(info(repo, titleSource=_SubStr("user")))["action"] == "skip"
    assert an.decide(info(repo, agent={"parentAgentId": _SubStr("p")}))["action"] == "skip"
    assert an.decide(info(repo, agent={"labels": {"ade.box": _SubStr("OTHER")}}))["action"] == "skip"
    assert an.decide(info(repo, agent={"labels": {"ade.repo": _SubStr("explicit")}}))["action"] == "skip"
    assert an.kind_for({"labels": {"ade.box": _SubStr("OTHER"), "ade.placement": _SubStr("user"), "ade.lead": _SubStr("x")}}) == "LEAD"
    with pytest.raises(ValueError, match="invalid cwd"):
        an.repo_for_agent({}, _SubStr(str(repo)))

    # Reject NUL, ANSI, Cc, Cf, Cs, Zl, Zp in authority fields.
    for bad in ("a\x00b", "a\x1b[31mb", "a\nb", "a\rb", "a\tb", "a\x9bb", "a\u200bb", "a\u202eb", "a\ud800b", "a\u2028b", "a\u2029b"):
        assert an.decide(info(bad))["action"] == "skip"
        assert an.decide(info(repo, windowTitle=bad))["action"] == "skip"
        assert an.decide(info(repo, titleSource=bad))["action"] == "skip"
        assert an.decide(info(repo, agent={"parentAgentId": bad}))["action"] == "skip"
        assert an.decide(info(repo, agent={"labels": {"ade.repo": bad}}))["action"] == "skip"
        assert an.decide(info(repo, agent={"labels": {"ade.box": bad}}))["action"] == "skip"
        assert an.decide(info(repo, agent={"labels": {"ade.role": bad}}))["action"] == "skip"
        assert an.decide(info(repo, agent={"labels": {"ade.placement": bad}}))["action"] == "skip"
        assert an.decide(info(repo, agent={"labels": {"ade.lead": bad}}))["action"] == "skip"
        assert an.decide(info(repo, agent={"labels": {"slice": bad}}))["action"] == "skip"

    # Relative, empty, dotdot, or control-containing HOME fails closed.
    for bad_home in ("", "relative/dir", "a/b", str(tmp_path) + "\x1b[31m", "/tmp/../etc", "/..", "/a/b/.."):
        monkeypatch.setenv("HOME", bad_home)
        d = an.decide(info(repo))
        assert d["action"] == "skip" and "HOME" in d["reason"]
    monkeypatch.setattr(an.os, "environ", {**os.environ, "HOME": str(tmp_path) + "\x00x"})
    d = an.decide(info(repo))
    assert d["action"] == "skip" and "HOME" in d["reason"]
    monkeypatch.undo()

    # Double-dot inside a segment name (not a traversal segment) is allowed.
    monkeypatch.setenv("HOME", str(tmp_path / "a..b"))
    assert an.decide(info(repo))["action"] == "rename"

    # Unset HOME falls back to passwd database home directory (which also rejects dotdot).
    monkeypatch.delenv("HOME", raising=False)
    assert an.decide(info(repo))["action"] == "rename"
    monkeypatch.setattr(an.pwd, "getpwuid", lambda _uid: type("_Pw", (), {"pw_dir": "/tmp/../etc"})())
    d = an.decide(info(repo))
    assert d["action"] == "skip" and "account home" in d["reason"]
    monkeypatch.undo()

    # Non-WATCH title with ZWJ still renames repo; spoofed WATCH title with Cf does not match WATCH.
    monkeypatch.setenv("HOME", str(tmp_path))
    assert an.decide(info(repo, agent={"title": "family \u200d note"}))["name"] == "LEAD my-repo"
    assert an.decide(info("~", agent={"title": "WATCH all (\u200b)"}))["action"] == "skip"

    # Credential-shaped directory name is sanitized in skip reason.
    secret = _join("dir_pw", "_9988")
    cred_dir = tmp_path / f"Bearer {secret}"
    cred_dir.mkdir()
    d = an.decide(info(cred_dir))
    assert d["action"] == "skip" and secret not in d["reason"]


def test_git_subprocess_env_allowlist_timeout_and_bounds(tmp_path, monkeypatch):
    repo = git_repo(tmp_path)
    secret_env = _join("env_sec", "_4242")
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()

    # Env allowlist strips GIT_DIR, relative PATH/TMPDIR, and unrelated env vars.
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "wrong.git"))
    monkeypatch.setenv("ADE_TEST_LEAK_MARKER", secret_env)
    monkeypatch.setenv("PATH", f"relpath:{os.environ.get('PATH', '/usr/bin:/bin')}")
    monkeypatch.setenv("TMPDIR", "reltmp")
    env = an._sanitized_git_env()
    assert "GIT_DIR" not in env and "ADE_TEST_LEAK_MARKER" not in env and "TMPDIR" not in env
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_OPTIONAL_LOCKS"] == "0"
    assert all(os.path.isabs(p) for p in env["PATH"].split(os.pathsep))

    # Fake git writes env dump to prove secret/GIT_DIR never enter child process.
    dump = tmp_path / "env.txt"
    fake_git = fake_bin / "git"
    fake_git.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, sys\n"
        f"pathlib.Path({str(dump)!r}).write_text('\\n'.join(sorted(os.environ)))\n"
        f"sys.stdout.write({str(repo / '.git')!r} + '\\n')\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake_bin))
    assert an._run_git_common_dir(str(repo)) == str(repo / ".git")
    child_keys = set(dump.read_text(encoding="utf-8").splitlines())
    assert "GIT_DIR" not in child_keys and "ADE_TEST_LEAK_MARKER" not in child_keys

    # Hanging fake git is killed via timeout + process group guard.
    fake_git.write_text(
        f"#!{sys.executable}\nimport time\ntime.sleep(30)\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    assert an._run_git_common_dir(str(repo), timeout_s=0.3) == ""

    # Oversized stdout and stderr return empty cleanly.
    fake_git.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write('x' * 100000)\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    assert an._run_git_common_dir(str(repo), max_bytes=1024) == ""

    fake_git.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stderr.write('e' * 100000)\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    assert an._run_git_common_dir(str(repo), max_bytes=1024) == ""

    # Invalid UTF-8 and control characters in git output return empty cleanly.
    fake_git.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'/tmp/bad\\xff\\n')\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    assert an._run_git_common_dir(str(repo)) == ""

    fake_git.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write('/tmp/bad\\x1b[31m\\n')\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    assert an._run_git_common_dir(str(repo)) == ""


def test_sanitize_diag_coverage_and_idempotency():
    cases = [
        ("ansi_csi", "\x1b[31mBearer " + _join("s3c", "ret123") + "\x1b[0m", _join("s3c", "ret123")),
        ("c1_osc", "\x9d0;title\x9cCookie: sid=" + _join("ab", "cd123"), _join("ab", "cd123")),
        ("pem", _join("-----", "BEGIN", " RSA PRIVATE ", "KEY-----\n") + "MII" + "A" * 40 + "\n" + _join("-----", "END", " RSA PRIVATE ", "KEY-----"), "MII" + "A" * 20),
        ("pem_trunc", _join("-----", "BEGIN", " PRIVATE ", "KEY-----\n") + "X" * 80, "X" * 20),
        ("bearer", "Bearer " + _join("tok", "_12345"), _join("tok", "_12345")),
        ("basic", "Basic " + _join("dXNlcjpw", "YXNz"), _join("dXNlcjpw", "YXNz")),
        ("digest", 'Digest username="alice", realm="r", response="' + _join("dead", "beef") + '"', _join("dead", "beef")),
        ("st_hawk", 'Hawk id="abc", ts="1", nonce="n", mac="' + _join("mac", "val") + '"', _join("mac", "val")),
        ("auth_custom", "Authorization: MyCustom " + _join("opaq", "ue99"), _join("opaq", "ue99")),
        ("auth_quoted", 'Authorization: "Bearer ' + _join("sec", "ret_q") + '"', _join("sec", "ret_q")),
        ("auth_json_esc", r'{\"Authorization\": \"Bearer ' + _join("esc", "sec") + r'\", \"ok\": 1}', _join("esc", "sec")),
        ("cookie", "Cookie: sid=" + _join("coo", "kie9"), _join("coo", "kie9")),
        ("set_cookie", "Set-Cookie: sess=" + _join("setc", "99") + "; HttpOnly", _join("setc", "99")),
        ("x_api_key", "X-API-Key: " + _join("xk_", "12345"), _join("xk_", "12345")),
        ("x_auth_token", "X-Auth-Token: " + _join("xa_", "98765"), _join("xa_", "98765")),
        ("q_key", "https://example.com/?a=1&api_key=" + _join("qk_", "123") + "&b=2", _join("qk_", "123")),
        ("at_slash_bare", _join("user:", "pw123") + "@/path", _join("pw", "123")),
        ("slash_only_pw", "https://user:/" + _join("pw", "99") + "@host/p", _join("pw", "99")),
        ("empty_user_slash_pw", "https://:/" + _join("pw", "88") + "@host/p", _join("pw", "88")),
        ("q_pct5f", "https://example.com/?api%5fkey=" + _join("p5f", "val") + "&ok=1", _join("p5f", "val")),
        ("q_pct255f", "https://example.com/?api%255fkey=" + _join("p255f", "val") + "&ok=1", _join("p255f", "val")),
        ("matrix_jsess", "https://example.com/app;jsessionid=" + _join("JSESS", "999") + "/next", _join("JSESS", "999")),
        ("bare_pct23", "foo%23token=" + _join("b23", "val"), _join("b23", "val")),
        ("bare_pct2523", "foo%2523token=" + _join("b2523", "val"), _join("b2523", "val")),
        ("bare_q_acc_pct", "access%5ftoken=" + _join("accp", "val"), _join("accp", "val")),
        ("eq_dbl_slash_1", "next=//user:" + _join("eqd", "1") + "@host/p", _join("eqd", "1")),
        ("eq_dbl_slash_2", "next=///user:" + _join("eqd", "2") + "@host/p", _join("eqd", "2")),
        ("red_smug_bare_auth", "Authorization: [REDACTED] " + _join("smug", "bare"), _join("smug", "bare")),
        ("red_smug_bearer", "Bearer [REDACTED] " + _join("smug", "br"), _join("smug", "br")),
        ("red_smug_auth_quote", 'Authorization: "[REDACTED]" ' + _join("smug", "qt"), _join("smug", "qt")),
        ("red_smug_dbl_slash", "https://[REDACTED]//" + _join("smug", "ds") + "@host/p", _join("smug", "ds")),
        ("red_smug_next_at", "https://[REDACTED]@evil:" + _join("smug", "na") + "@host/p", _join("smug", "na")),
        ("red_smug_json_auth", r'{\"Authorization\": \"[REDACTED] ' + _join("smug", "ja") + r'\"}', _join("smug", "ja")),
        ("red_smug_dbl_brack", "[[REDACTED] " + _join("smug", "db") + "]", _join("smug", "db")),
        ("red_smug_dbl_brack_out", "[[REDACTED]]" + _join("smug", "dbo"), _join("smug", "dbo")),
        ("red_smug_unmatched_brack", "[REDACTED]]" + _join("smug", "ub"), _join("smug", "ub")),
        ("red_smug_at_slash", "[REDACTED]" + _join("smug", "as") + "@/path", _join("smug", "as")),
        ("red_smug_bare_nl", "Authorization: [REDACTED]\n" + _join("next", "line"), "DO_NOT_HIDE_SENTINEL"),
        ("dbl_brack_tok", "[[" + _join("secret_", "brtok") + "]]", _join("secret_", "brtok")),
        ("slk_hook_st", "https://" + _join("hooks.", "slack.", "com/", "services/", "T00/", "B00/", "XXX"), _join("T00/", "B00/", "XXX")),
        ("slk_hook_smug", "https://" + _join("hooks.", "slack.", "com/", "services/", "[REDACTED]", "T00"), "T00"),
        ("slk_hook_gov", "https://" + _join("hooks.", "slack-gov.", "com/", "services/", "T1/", "B2/", "X3"), _join("T1/", "B2/", "X3")),
        ("jwt_eyI", _join("eyJ", "hbGciOi", "J9.") + _join("eyI", "xIjo", "xIn0.") + _join("sig", "123"), _join("sig", "123")),
        ("aws_key", _join("AK", "IA", "IOSFODNN", "7EXAMPLE"), _join("IOSFODNN", "7EXAMPLE")),
        ("gh_tok", _join("gh", "p_", "1234", "5678"), _join("1234", "5678")),
        ("multiline_hdr", "Authorization: Bearer " + _join("ml_", "1") + "\nCookie: s=" + _join("ml_", "2") + "\nHello world", _join("ml_", "1")),
        ("crlf_hdr", "Authorization: Bearer " + _join("cr_", "1") + "\r\nX-API-Key: " + _join("cr_", "2") + "\r\nDone", _join("cr_", "2")),
        ("obs_fold_auth", "Authorization:\n  Bearer " + _join("of_", "auth9") + "\nX-Ok: 1", _join("of_", "auth9")),
        ("obs_fold_auth_empty", "Authorization:\n  \nX-Ok: 1", "DO_NOT_HIDE_SENTINEL"),
        ("obs_fold_cookie", "Cookie:\n  sid=" + _join("of_", "cook9") + "\nX-Ok: 1", _join("of_", "cook9")),
        ("obs_fold_bearer", "Bearer\n  " + _join("of_", "br9") + "\nX-Ok: 1", _join("of_", "br9")),
        ("bare_u_p_host", _join("alice", ":", "pw99", "@", "db.example.com", ":5432/app"), _join("pw", "99")),
        ("enc_uri_pct1", _join("https%3A%2F%2F", "alice", "%3A", "ep1", "%40", "example.com%2Fpath"), _join("ep", "1")),
        ("enc_uri_pct2", _join("https%253A%252F%252F", "alice", "%253A", "ep2", "%2540", "example.com%252Fpath"), _join("ep", "2")),
        ("enc_uri_mixed", _join("https://", "alice", ":", "em1", "%40", "example.com/path"), _join("em", "1")),
        ("q_code", "https://example.com/cb?code=" + _join("oa_", "code9") + "&state=ok", _join("oa_", "code9")),
        ("q_code_pct", "https://example.com/cb%3Fcode%3D" + _join("oa_", "pc9") + "%26state%3Dok", _join("oa_", "pc9")),
        ("pfx_xai", _join("xa", "i-", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("pfx_glpat", _join("gl", "pat-", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("pfx_ya29", _join("ya", "29.", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("pfx_hf", _join("hf", "_", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("pfx_npm", _join("npm", "_", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("pfx_discord", _join("MT" + "A" * 22, ".", "BbCcDd", ".", "e" * 27), "e" * 16),
        ("st_sk_live", _join("sk", "_live_", "AbCdEf", "123456"), _join("AbCdEf", "123456")),
        ("private_token_hdr", "Private-Token: " + _join("pt_", "9911"), _join("pt_", "9911")),
        ("x_amz_sec_tok", "X-Amz-Security-Token: " + _join("amz_", "8822"), _join("amz_", "8822")),
        ("dbl_slash_red_sp", _join("https://", "[REDACTED]", " ", "smug", "sp", "@example.com/p"), _join("smug", "sp")),
        ("dbl_slash_red_sp_bare", _join("https://", "[REDACTED]", " ", "smug", "ns"), _join("smug", "ns")),
        ("dbl_slash_inner_red_sp", _join("https://example.com//", "[REDACTED]", " ", "smug", "in", "@host/p"), _join("smug", "in")),
        ("dbl_slash_inner_space_red_sp", _join("https://example.com// ", "[REDACTED]", " ", "smug", "ins", "@host/p"), _join("smug", "ins")),
        ("cli_token_flag", "tool --token " + _join("ct_", "1122") + " --ok", _join("ct_", "1122")),
        ("cli_token_eq", "tool --token=" + _join("cte_", "1122") + " --ok", _join("cte_", "1122")),
        ("cli_token_eq_q", 'tool --token="' + _join("cteq_", "1122") + '" --ok', _join("cteq_", "1122")),
        ("kv_quoted_tok", 'token="' + _join("qkv_", "1122") + '" ok=1', _join("qkv_", "1122")),
        ("cli_api_key_flag", "tool --api-key " + _join("cak_", "3344") + " --ok", _join("cak_", "3344")),
        ("cli_api_key_eq", "tool --api-key=" + _join("cake_", "3344") + " --ok", _join("cake_", "3344")),
        ("cli_password_flag", "tool --password " + _join("cpw_", "5566") + " --ok", _join("cpw_", "5566")),
        ("cli_u_pw", "curl -u " + _join("alice", ":", "cupw_77") + " https://example.com", _join("cupw_", "77")),
        ("cli_u_pw_glued", "curl -u" + _join("alice", ":", "cupwg_77") + " https://example.com", _join("cupwg_", "77")),
        ("cli_user_eq_pw", "curl --user=" + _join("alice", ":", "cupe_77") + " https://example.com", _join("cupe_", "77")),
    ]
    for name, raw, forbidden in cases:
        once = an._sanitize_diag(raw, limit=None)
        twice = an._sanitize_diag(once, limit=None)
        assert forbidden not in once, f"{name}: leaked in {once!r}"
        assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"

    # Verify obs_fold_auth preserves trailing header context cleanly and stays idempotent.
    obs_out = an._sanitize_diag("Authorization:\n  Bearer " + _join("of_", "auth9") + "\nX-Ok: 1", limit=None)
    assert "X-Ok: 1" in obs_out and obs_out == an._sanitize_diag(obs_out, limit=None)

    assert "nextline" in an._sanitize_diag("Authorization: [REDACTED]\n" + _join("next", "line"), limit=None)
    assert "Hello world" in an._sanitize_diag("Authorization: Bearer " + _join("ml_", "1") + "\nHello world", limit=None)
    assert an._sanitize_diag("repo name 'has space' must match [A-Za-z0-9][A-Za-z0-9._-]*; pass an explicit --repo") == (
        "repo name 'has space' must match [A-Za-z0-9][A-Za-z0-9._-]*; pass an explicit --repo"
    )
    assert an._sanitize_diag("[token=[REDACTED]]") == "[token=[REDACTED]]"
    assert an._sanitize_diag("[[1, 2]]") == "[[1, 2]]"
    # Preservation invariants (clean URLs, git SSH, email, OCI digest, benign prefixes/flags/exit code).
    preserved = [
        "git@github.com:org/repo.git",
        "https://example.com/api/v1?page=2&limit=10",
        "mailto:alice@example.com",
        "https://example.com/?email=alice%40example.com",
        "https%3A%2F%2Fexample.com%2F%40author",
        "https://[REDACTED]@api.example.com/v1",
        "ghcr.io/org/app:latest@sha256:abcdef123456",
        "exit code=2",
        "code=0",
        "npm_config_registry",
        "hf_hub_cache",
        "git push -u origin main",
        "python3 -u script.py",
        "tool --token --verbose",
    ]
    for sample in preserved:
        assert an._sanitize_diag(sample, limit=None) == sample, f"altered preserved string: {sample!r}"
    # Truncation avoids splitting [REDACTED].
    trunc = an._sanitize_diag("abcde [REDACTED] xyz", limit=13)
    assert "[RED" not in trunc or "[REDACTED]" in trunc


def test_sanitize_diag_linear_time_stress():
    import time

    stress = [
        ("https_bare_at_50k", "https://" + "@" * 50000),
        ("https_bare_at_alt_50k", "https://" + "a@" * 25000),
        ("https_ats_up_8k", "https://" + "u:p@" * 2000),
        ("enc_https_bare_at_50k", "https%3A%2F%2F" + "%40" * 16700),
        ("enc2_https_bare_at_50k", "https%253A%252F%252F" + "%2540" * 10000),
        ("https_dbl_slash_50k", "https://" + "//" * 25000),
        ("https_dbl_red_2700", "https://[REDACTED] " * 2700),
        ("bare_at_50k", "a:b@" * 12500),
        ("cli_dash_50k", "--x " * 12500),
        ("discord_50k", ("a" * 24 + ".") * 2000),
        ("obs_fold_50k", "Authorization:\n" * 3300),
        ("auth_red_2700", "Authorization: [REDACTED] " * 2700),
        ("auth_nl_red_2700", "Authorization: [REDACTED]\n" * 2700),
        ("token_eq_5000", "token=" * 5000),
        ("token_eq_amp_5000", "token=x&" * 5000),
        ("50k_pem_hdr", (_join("-----", "BEGIN") + " ") * 5000),
        ("50k_pem_body", _join("-----", "BEGIN", " PRIVATE ", "KEY-----") + "A" * 50000),
        ("50k_query", "?" + "a=1&" * 12500),
        ("50k_auth_nl", "Authorization: Bearer " + "x\n" * 25000),
        ("50k_auth_lines", "Authorization: a\n" * 3000),
        ("50k_cookie", "Cookie: " + "a=b; " * 10000),
        ("100k_brackets", "[[" * 50000),
        ("100k_red_glued", "[REDACTED]" * 10000),
        ("100k_uri_schemes", "https://u:p@h/" * 7150),
    ]
    for name, payload in stress:
        t0 = time.perf_counter()
        out = an._sanitize_diag(payload, limit=None)
        dt = time.perf_counter() - t0
        assert dt < 0.08, f"{name} took {dt:.4f}s (limit 0.08s)"
        assert isinstance(out, str)
