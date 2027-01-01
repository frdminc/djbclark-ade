"""claude/hooks/bash_habits_gate.py: bare sed, a GNU-only option on a bare BSD tool and a filter's
status read as the command's are denied; `sudo -n` without `-k` gets a warning. Cases are the
2026-10-18 slips plus the forms this machine's agents use every day, which must keep passing."""
import atexit
import json
import math
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "claude" / "hooks" / "bash_habits_gate.py"
PLATFORM_ENV = "BASH_HABITS_PLATFORM"


@pytest.fixture(autouse=True)
def _pretend_macos(monkeypatch):
    """The BSD-vs-GNU rules (bare `sed`, GNU-only options on BSD tools) hold on macOS only. Pin the platform so the suite means
    the same on Linux CI; the `linux` tests at the end of this file override it. Every env dict built from `os.environ` after
    this fixture (also the ones inside other fixtures) carries it into the hook subprocess."""
    monkeypatch.setenv(PLATFORM_ENV, "darwin")


@pytest.fixture(autouse=True)
def _wait_rule_off(monkeypatch):
    """These cases pin the other rules; the foreground-wait rule has tests/test_foreground_wait_gate.py."""
    monkeypatch.setenv("BASH_HABITS_WAIT_OFF", "1")


def run(command, tool="Bash", env=None):
    r = subprocess.run([sys.executable, str(HOOK)],
                       input=json.dumps({"tool_name": tool, "tool_input": {"command": command}}),
                       capture_output=True, text=True, timeout=30, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)["hookSpecificOutput"] if r.stdout.strip() else None


def denied(command):
    """True when the gate stops the command: a deny, or (a bare `sed` only) a rewrite to `gsed`, which is the gate acting on it."""
    out = run(command)
    return bool(out) and (out.get("permissionDecision") == "deny" or "updatedInput" in out)


def _cpu_seconds():
    """CPU time of this process plus every child it has reaped (the hook, and the checker child the hook forks and reaps)."""
    usage = [resource.getrusage(who) for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)]
    return sum(u.ru_utime + u.ru_stime for u in usage)


def within_cpu(limit, work, attempts=3):
    """The linearity guards (issue 1163): `work()` must cost under `limit` CPU seconds in one of `attempts` runs; returns its
    result. CPU time, not wall clock: a busy machine stretches the wall clock many times over while the scan's own cost grows
    far less (a slower or contended core still inflates it, hence the retries). A superlinear scan costs the CPU on every run,
    so it still fails; a run over four times the limit is that, not load, and is not repeated."""
    spent = []
    while len(spent) < attempts and (not spent or spent[-1] < 4 * limit):
        before = _cpu_seconds()
        result = work()
        spent.append(_cpu_seconds() - before)
        if spent[-1] < limit:
            return result
    raise AssertionError(f"over {limit} CPU seconds in every run: {[round(x, 3) for x in spent]}")


UNBUDGETED = 300      # seconds: only ends a hung scan; the budget tests below cover the hook's real wall-clock budget


def _validate_positive_finite(name, value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    num = float(value)
    if not math.isfinite(num) or num <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    return num


def _default_wall_timeout(limit):
    return min(float(UNBUDGETED + 30), max(30.0, _validate_positive_finite("limit", limit) * 6.0))


def run_linear(limit, command, *, wall_timeout=None):
    """`run`, held to `limit` CPU seconds by `within_cpu`, with the hook's wall-clock budget raised out of the way: under load
    the 20 s default ends a linear scan early, and a scan cut short would also read as cheap, so a budget deny always fails.
    `wall_timeout` bounds a scan that blocks without consuming CPU so it fails promptly instead of waiting UNBUDGETED + 30 s."""
    if wall_timeout is None:
        timeout = _default_wall_timeout(limit)
    else:
        _validate_positive_finite("limit", limit)
        timeout = _validate_positive_finite("wall_timeout", wall_timeout)
    driver = ("import importlib.util\n"
              f"spec = importlib.util.spec_from_file_location('bhg_linear', {str(HOOK)!r})\n"
              "mod = importlib.util.module_from_spec(spec)\n"
              "spec.loader.exec_module(mod)\n"
              f"mod.BUDGET_MAX = {UNBUDGETED}\n"
              "mod.main()\n")
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    env = dict(os.environ, BASH_HABITS_GATE_BUDGET=str(UNBUDGETED))

    def once():
        proc = subprocess.Popen(
            [sys.executable, "-c", driver],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=(os.name == "posix"),
        )
        timed_out = False
        try:
            stdout, stderr = proc.communicate(input=payload, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            cleanup_notes = []
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError as kill_exc:
                    if proc.poll() is None:
                        cleanup_notes.append(f"killpg raised {kill_exc!r} while pid {proc.pid} was still running")
            else:
                proc.kill()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    cleanup_notes.append(f"process {proc.pid} did not exit within 5s after closing pipes")
            detail = f" ({'; '.join(cleanup_notes)})" if cleanup_notes else ""
            raise AssertionError(
                f"exceeded {timeout:g}s wall-clock backstop (CPU limit {limit:g}s){detail}"
            ) from exc
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        pass
            if not timed_out and proc.returncode is None:
                proc.wait()
        assert proc.returncode == 0, stderr
        out = json.loads(stdout)["hookSpecificOutput"] if stdout.strip() else None
        assert not out or "time budget" not in out.get("permissionDecisionReason", ""), out
        return out

    return within_cpu(limit, once)


def test_run_linear_fails_promptly_on_wall_timeout(tmp_path, monkeypatch):
    """Carried 141: a scan that blocks without burning CPU must hit the wall-clock backstop instead of waiting UNBUDGETED + 30 s."""
    sleeping_hook = tmp_path / "sleeping_hook.py"
    sleeping_hook.write_text("import time\nBUDGET_MAX = 45.0\ndef main():\n    time.sleep(60)\n")
    monkeypatch.setattr(sys.modules[__name__], "HOOK", sleeping_hook)
    started = time.monotonic()
    with pytest.raises(AssertionError, match=r"0\.3s wall-clock backstop \(CPU limit 5s\)"):
        run_linear(5, "echo hi", wall_timeout=0.3)
    assert time.monotonic() - started < 5


@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups required")
def test_run_linear_kills_forked_child_on_wall_timeout(tmp_path, monkeypatch):
    """Carried 141: wall-clock kill must terminate forked checker children holding inherited stdout/stderr open."""
    pid_file = tmp_path / "child.pid"
    forking_hook = tmp_path / "forking_hook.py"
    forking_hook.write_text(
        "import os, pathlib, time\n"
        "BUDGET_MAX = 45.0\n"
        f"PID_FILE = pathlib.Path({str(pid_file)!r})\n"
        "def main():\n"
        "    r_fd, w_fd = os.pipe()\n"
        "    pid = os.fork()\n"
        "    if pid == 0:\n"
        "        os.close(r_fd)\n"
        "        tmp = PID_FILE.with_suffix('.tmp')\n"
        "        tmp.write_text(str(os.getpid()))\n"
        "        os.replace(tmp, PID_FILE)\n"
        "        os.write(w_fd, b'1')\n"
        "        os.close(w_fd)\n"
        "        time.sleep(60)\n"
        "        os._exit(0)\n"
        "    os.close(w_fd)\n"
        "    os.read(r_fd, 1)\n"
        "    os.close(r_fd)\n"
        "    time.sleep(60)\n"
    )
    monkeypatch.setattr(sys.modules[__name__], "HOOK", forking_hook)
    started = time.monotonic()
    with pytest.raises(AssertionError, match=r"1s wall-clock backstop \(CPU limit 5s\)"):
        run_linear(5, "echo hi", wall_timeout=1.0)
    elapsed = time.monotonic() - started
    assert pid_file.exists(), "forked child did not write PID file before wall_timeout"
    child_pid = int(pid_file.read_text())
    deadline = time.monotonic() + 2.0
    while True:
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            break
        if time.monotonic() >= deadline:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            pytest.fail(f"forked child {child_pid} survived wall-clock backstop")
        time.sleep(0.05)
    assert elapsed < 5


@pytest.mark.skipif(os.name != "posix", reason="POSIX killpg cleanup path")
def test_run_linear_bounds_secondary_timeout_and_handles_killpg_eperm(monkeypatch):
    """Carried 141: secondary communicate/wait timeouts and killpg EPERM must not hang or mask the AssertionError."""
    closed = []
    timeouts = []

    class FakeStream:
        def __init__(self, name):
            self.name = name
            self.closed = False

        def close(self):
            self.closed = True
            closed.append(self.name)

    class FakeProc:
        pid = 424242
        returncode = None

        def __init__(self, *args, **kwargs):
            self.stdin = FakeStream("stdin")
            self.stdout = FakeStream("stdout")
            self.stderr = FakeStream("stderr")

        def communicate(self, input=None, timeout=None):
            timeouts.append(("communicate", timeout))
            raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            timeouts.append(("wait", timeout))
            raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)

    def fake_killpg(pid, sig):
        assert (pid, sig) == (424242, signal.SIGKILL)
        raise PermissionError("eperm")

    monkeypatch.setattr(subprocess, "Popen", FakeProc)
    monkeypatch.setattr(os, "killpg", fake_killpg)
    with pytest.raises(AssertionError) as excinfo:
        run_linear(5, "echo hi", wall_timeout=0.1)
    msg = str(excinfo.value)
    assert "0.1s wall-clock backstop (CPU limit 5s)" in msg
    assert "killpg raised PermissionError" in msg
    assert "did not exit within 5s after closing pipes" in msg
    assert closed == ["stdin", "stdout", "stderr"]
    assert timeouts == [("communicate", 0.1), ("communicate", 5), ("wait", 5)]


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf"), float("-inf"), True, False, "1"])
def test_run_linear_rejects_invalid_wall_timeout(value):
    with pytest.raises(ValueError, match="wall_timeout"):
        run_linear(5, "echo hi", wall_timeout=value)


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf"), float("-inf"), True, False, "1"])
def test_default_wall_timeout_rejects_invalid_limit(value):
    with pytest.raises(ValueError, match="limit"):
        _default_wall_timeout(value)


def test_run_linear_default_wall_timeout_bounds():
    assert _default_wall_timeout(1.5) == 30.0
    assert _default_wall_timeout(5) == 30.0
    assert _default_wall_timeout(12) == 72.0
    assert _default_wall_timeout(100) == float(UNBUDGETED + 30)


@pytest.fixture
def gsed_path(tmp_path):
    """A directory with a `gsed` in it (the rewrite needs one; CI Linux has none) and one without, handed over by BASH_HABITS_GATE_G_TOOLS_DIR; PATH stays whole."""
    with_gsed = tmp_path / "with"
    with_gsed.mkdir()
    (with_gsed / "gsed").write_text("#!/bin/sh\nexit 0\n")
    (with_gsed / "gsed").chmod(0o755)
    without = tmp_path / "without"
    without.mkdir()
    return {"with": dict(os.environ, **{G_DIR_ENV: str(with_gsed)}), "without": dict(os.environ, **{G_DIR_ENV: str(without)})}


def run_input(command, env, tool_input_extra=None, mode="--claude"):
    payload = ({"command": command} if mode == "--cursor" else
               {"tool_name": "Bash", "tool_input": {"command": command, **(tool_input_extra or {})}})
    return subprocess.run([sys.executable, str(HOOK), mode], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=30, env=env)


def rewritten(command, env, extra=None):
    """The hook's output when it rewrites; None when it passes; the deny reason string when it denies."""
    r = run_input(command, env, extra)
    assert r.returncode == 0, r.stderr
    if not r.stdout.strip():
        return None
    out = json.loads(r.stdout)["hookSpecificOutput"]
    if out.get("permissionDecision") == "deny":
        return out["permissionDecisionReason"]
    return out


@pytest.mark.parametrize("command, expected", [
    ("sed -n 2134,2138p bin/acp-dispatch", "gsed -n 2134,2138p bin/acp-dispatch"),                   # simple
    ("head -30 f.py; sed -n 1,20p f.py | gsed -n 1,20p >/dev/null",
     "head -30 f.py; gsed -n 1,20p f.py | gsed -n 1,20p >/dev/null"),                                # pipeline, gsed kept
    ("rg -l x . | xargs sed -i 's/a/b/'", "rg -l x . | xargs gsed -i 's/a/b/'"),
    ("FOO=1 sed -e s/a/b/ f", "FOO=1 gsed -e s/a/b/ f"),
    ("x=$(sed -n 1p f)", "x=$(gsed -n 1p f)"),
    ("cat <<'EOF' > f\nsed -n 1p x\nEOF\nsed -n 1p f", "cat <<'EOF' > f\nsed -n 1p x\nEOF\ngsed -n 1p f"),
    ("echo 'sed' && sed -n 1p 'sed file' | rg sed", "echo 'sed' && gsed -n 1p 'sed file' | rg sed"),
])
def test_bare_sed_is_rewritten_to_gsed(command, expected, gsed_path):
    out = rewritten(command, gsed_path["with"], {"timeout": 5000, "description": "d"})
    assert isinstance(out, dict), out
    assert out["updatedInput"] == {"command": expected, "timeout": 5000, "description": "d"}
    assert "permissionDecision" not in out          # no allow: the normal permission rules and prompts still apply
    assert "gsed" in out["additionalContext"] and "next time" in out["additionalContext"]


@pytest.mark.parametrize("command", [
    "echo earlier; sed -n 1p f | tail -2 && echo ok",        # another rule (filter status) trips on it too
    "sed -n 1p f &",                                           # background `&`
    "sed -n 1p f; grep -r x .",                                # recursive grep
])
def test_sed_mixed_with_another_denied_rule_is_denied_not_rewritten(command, gsed_path):
    out = rewritten(command, gsed_path["with"])
    assert isinstance(out, str), out                           # a deny reason, no updatedInput
    assert "NOTHING in this command ran" in out and "gsed" in out


@pytest.mark.parametrize("command", [
    "rg sed docs/", "echo 'sed' x", 'echo "sed"', "git log --grep=sed", "ls sed.txt", "cat sed",
    "/usr/bin/sed -n 1p f", "gsed -n 1p f", "echo $((sed + 1))",
])
def test_sed_as_argument_quoted_or_explicit_bsd_is_untouched(command, gsed_path):
    assert rewritten(command, gsed_path["with"]) is None


@pytest.mark.parametrize("command, corrected", [
    ("sed -n 1p f", "gsed -n 1p f"),
    ("echo a; sed -i '' 's/a/b/' f", "echo a; gsed -i 's/a/b/' f"),                # BSD `-i ''` is not GNU's
])
def test_sed_without_gsed_denies_with_the_corrected_command(command, corrected, gsed_path):
    out = rewritten(command, gsed_path["without"])
    assert isinstance(out, str), out
    assert "NOTHING in this command ran" in out
    assert "Re-run this corrected command: " + corrected in out
    assert "brew install gnu-sed" in out


def test_bsd_sed_in_place_with_empty_suffix_is_never_rewritten(gsed_path):
    out = rewritten("sed -i '' 's/a/b/' f", gsed_path["with"])             # GNU would read '' as the script
    assert isinstance(out, str) and "Re-run this corrected command: gsed -i 's/a/b/' f" in out


def test_sudo_sed_is_not_rewritten_root_has_no_homebrew_path(gsed_path):
    out = rewritten("sudo sed -n 1p /etc/f", gsed_path["with"])
    assert isinstance(out, str)
    assert "Re-run this corrected command: sudo " in out and "gsed -n 1p /etc/f" in out


def test_ambiguous_sed_falls_back_to_a_deny(gsed_path):
    out = rewritten("echo $((sed + 1)); sed -n 1p f", gsed_path["with"])      # `sed` the variable and `sed` the command
    assert isinstance(out, str) and "too complex to rewrite" in out


@pytest.mark.parametrize("mode", ["--codex", "--cursor"])
def test_codex_and_cursor_deny_sed_with_the_corrected_command(mode, gsed_path):
    r = run_input("sed -n 1p f", gsed_path["with"], mode=mode)
    message = r.stderr if mode == "--codex" else json.loads(r.stdout)["agent_message"]
    assert "Re-run this corrected command: gsed -n 1p f" in message
    if mode == "--codex":
        assert r.returncode == 2


@pytest.mark.parametrize("command", [
    "x=(sed a)",                              # array data, not a command
    "x=( sed a ); sed p f",
    "x=(\nsed a\n)\nsed p f",                 # a newline gap (review bot, PR 1296)
    "sed\n() { :; }",
    "sed \"-i\" '' -n 's/a/b/p' f",           # a quoted -i the mask hides: GNU would read '' as the script
    "sed -i \"$suffix\" -n p f",               # an expanded suffix may be empty at run time
    "sed -i\"$s\" p f",
    "sed -i $x$y p f",
    "sed -i$x p f",
    "x=(one\nsed two\n); printf '%s\\n' \"${x[@]}\"",   # coderabbit: array data after the first element
    "PATH=/usr/bin:/bin sed -n 1p f",                        # coderabbit: gsed may not exist on the command's own PATH
    "sed -i d 's/a/b/' f",                                   # coderabbit: BSD suffix `d`, GNU script `d`
    "sed -i .bak 's/a/b/' f",                             # adversary round 5: an expansion glued to the option
    "sed -ni${x} p f",                          # adversary round 4: empty at run time, GNU reads the next word as the script
    "sed -i `true` p f",
    "sed -i \"${x:-}\" p f",
    "sed -i \"${x}\"'' p f",
    "sed -i \"s/$a/b/\" f",                   # a double-quoted script with an expansion is not provably non-empty: denied, not rewritten
    "sed () { gsed \"$@\"; }; sed p f",
    "sed() { gsed \"$@\"; }; sed p f",        # a function named sed would call itself
    "sed -i \\\n '' 's/a/b/' f",              # `-i` then a backslash-newline empty string: GNU would read '' as the script
    "sed -i $'' 's/a/b/' f",
])
def test_ambiguous_sed_forms_are_denied_not_rewritten(command, gsed_path):
    out = rewritten(command, gsed_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out, out


def test_quoted_dash_i_in_a_script_is_not_edited_in_the_corrected_command(gsed_path):
    out = rewritten("sed -n -e \"s/ -i ''/x/p\" f", gsed_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "gsed -n -e \"s/ -i ''/x/p\" f"


def test_second_sed_word_is_an_argument_not_a_second_command(gsed_path):
    out = rewritten("sed -n sed", gsed_path["with"])                    # the second `sed` is the script text
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "gsed -n sed"


def test_sed_in_a_worktree_isolated_subagent_is_denied_with_the_corrected_command(gsed_path):
    payload = {"tool_name": "Bash", "tool_input": {"command": "sed -n 1p f"}, "cwd": "/x/.claude/worktrees/agent-1"}
    r = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload), capture_output=True, text=True,
                       timeout=30, env=gsed_path["with"])
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and "Re-run this corrected command: gsed -n 1p f" in out["permissionDecisionReason"]


def test_huge_sed_command_is_denied_quickly_not_scanned_quadratically(gsed_path):
    command = "sed p f; echo " + "sed " * 25_000
    out = rewritten(command, gsed_path["with"])
    assert isinstance(out, str) and "too complex" in out


def test_rtk_hook_carries_the_gsed_fix_so_its_own_rewrite_cannot_put_bsd_sed_back(gsed_path, monkeypatch):
    """Claude Code keeps one `updatedInput` when several PreToolUse hooks return one (the last to finish)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("rtk_hook_under_test", HOOK.parent / "rtk_hook.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv(G_DIR_ENV, gsed_path["with"][G_DIR_ENV])
    event = {"tool_name": "Bash", "tool_input": {"command": "git status; sed -n 1p f", "timeout": 5}}
    seen = json.loads(mod._with_gate_fixes(event, json.dumps(event)))
    assert seen["tool_input"] == {"command": "git status; gsed -n 1p f", "timeout": 5}
    for untouched in ("git status", "rg sed docs/", "sudo sed -n 1p f", "sed -i '' p f"):
        e = {"tool_name": "Bash", "tool_input": {"command": untouched}}
        assert json.loads(mod._with_gate_fixes(e, json.dumps(e))) == e
    monkeypatch.setenv(G_DIR_ENV, gsed_path["without"][G_DIR_ENV])
    assert mod._with_gate_fixes(event, json.dumps(event)) == json.dumps(event)       # no gsed: leave it to the gate's deny


@pytest.mark.parametrize("mode", ["--claude", "--codex", "--cursor"])
@pytest.mark.parametrize("command", ["echo earlier; sed -n 1p f", "echo earlier && grep -r x ."])
def test_denial_says_nothing_ran_and_whole_command_needs_rerun(mode, command):
    if mode == "--claude" and "sed" in command:
        pytest.skip("Claude Code rewrites a bare sed instead of denying it (test_bare_sed_is_rewritten_to_gsed)")
    payload = ({"command": command} if mode == "--cursor" else
               {"tool_name": "Bash", "tool_input": {"command": command}})
    result = subprocess.run([sys.executable, str(HOOK), mode], input=json.dumps(payload),
                            capture_output=True, text=True, timeout=30)
    if mode == "--codex":
        assert result.returncode == 2
        message = result.stderr
    else:
        assert result.returncode == 0
        output = json.loads(result.stdout)
        if mode == "--cursor":
            assert output["permission"] == "deny"
            message = output["agent_message"]
            assert output["user_message"] == message
        else:
            assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
            message = output["hookSpecificOutput"]["permissionDecisionReason"]
    assert "NOTHING in this command ran" in message
    assert "no earlier part executed" in message
    assert "re-run the whole command" in message


@pytest.mark.parametrize("command", [
    "gsed -n 1,20p f",
    "/usr/bin/sed -n 1p f",                                # a deliberate BSD call
    "echo 'use sed here' && rg sed docs/",                 # words in quotes or as arguments
    "git commit -m \"sed is BSD\" -- f",
    "cat <<'EOF' > f\nsed -n 1p x\nEOF",                   # heredoc body
    "ls  # sed later",
])
def test_sed_mentions_and_gsed_pass(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    # the 2026-10-18 slip: the refused merge's status was tail's, so push ran
    "git merge --ff-only b 2>&1 | tail -2 && git push -q origin master",
    "make 2>&1 | tail -5 || echo failed",
    "pytest -q | tail -3; echo \"rc=$?\"",
    "cmd | head -1\necho rc=$?",
    "x=$(git log | head -1) && echo $x",
    "cmd |& tee log && next",
])
def test_filter_status_read_as_the_commands_is_denied(command):
    assert denied(command)


@pytest.mark.parametrize("command", [
    "cmd > out.log 2>&1; echo \"rc=$?\" > out.rc; tail -5 out.log",   # the documented form
    "git rebase master 2>&1 | tail -5; git status --short",           # status not read
    "launchctl list | rg -q label && echo loaded",                    # rg's status is the point
    "ps ax | grep -q foo || start foo",
    "set -o pipefail; make 2>&1 | tail -5 && echo ok",
    "make | tail -3; echo ${PIPESTATUS[0]}",
    "a && b | tail -2",                                               # nothing reads tail's
    "cmd 2>&1 | tail -3",
    "echo 'x | tail && y'",
])
def test_status_safe_pipelines_pass(command):
    assert not denied(command)


def test_sudo_n_without_k_is_warned_not_denied():
    out = run("sudo -n /usr/bin/pmset -g")
    assert out and "permissionDecision" not in out and "sudo -k -n" in out["additionalContext"]


@pytest.mark.parametrize("command", ["sudo -k -n /usr/bin/true", "sudo -kn true", "sudo ls"])
def test_sudo_k_n_and_plain_sudo_are_quiet(command):
    assert run(command) is None


@pytest.mark.parametrize("command", [
    'chmod --reference="$F" "$T"; mv -f "$T" "$F"',                  # the 2026-10-18 slip
    "chown --reference=a b",
    "sudo chmod --reference=a b",
    "cp --parents a/b dest/",
    "cp --reflink=auto a b",
    "FOO=1 cp --archive a b",
    "mv --no-clobber a b",
    "rm --recursive --force d",
    "mkdir --parents x/y",
    "touch --reference=a b",
    "ln --symbolic --force a b",
    "ls --group-directories-first",
    "ls --almost-all -l",
    "ls -la --human-readable",
    "date -d yesterday +%F",
    "x=$(date --date='2 days ago' +%F)",
    "x=$(echo a,b | cut --delimiter=, -f1) && echo $x",     # inside the group still denied
    "gh api x $(echo a | cut --delimiter=, -f1):y --jq .z",
    "date -ud @0",
    "stat -c %a f",
    "stat --format=%a f",
    "stat -Lc %a f",
    "readlink -m a/b",
    "readlink --canonicalize l",
    "realpath --relative-to=. a",
    "realpath -s a",
    "wc --lines f",
    "cut --delimiter=, -f1 f",
    "tr --delete a",
    "du --max-depth=1 .",
    "du -sb .",
    "df --human-readable",
    "df --output=source",
    "head -n -1 f",
    "head --lines=-2 f",
    "tail --follow=name f",
    "tail --pid=1 -f f",
    "head --quiet a b",
    "grep -oP 'a\\Kb' f",
    "grep --perl-regexp x f",
    "git log | grep -P x",
    "find . -printf '%p\\n'",
    "find . -name x -regextype posix-extended",
    "find . -executable -type f",
    "find . -perm /111",
    "cmd | xargs -0 cp --parents -t d",
    "ls | xargs -n1 chmod --reference=a",
    "ls | xargs -d '\\n' rm",
    "ls | xargs -n 1 -d x rm",
    "xargs --delimiter=, echo",
    "cp -t d a",
    "ln -r -s a b",
    "xargs -i echo {}",
])
def test_gnu_only_option_on_a_bare_bsd_tool_is_denied(command):
    assert denied(command)


@pytest.mark.parametrize("command", [
    "grep -rl -i 'globalprotect\\|openconnect\\|gpclient' /Users/djbclark/src /Users/djbclark/ops",
    "grep -r pat .",
    "grep -R pat dir",
    "grep -ril pat src",
    "ggrep -r pat dir",
    "/usr/bin/grep -rl pat ~/src",
])
def test_recursive_grep_is_denied(command):
    out = run(command)
    assert out["permissionDecision"] == "deny"
    assert "rg -n -l" in out["permissionDecisionReason"]
    assert "plocate" in out["permissionDecisionReason"]


def test_gnu_deny_reason_names_the_g_tool(tmp_path):
    bare = tmp_path / "nog"                      # no g-tools found: the gate denies (with them, it rewrites: PR 2)
    bare.mkdir()
    env = dict(os.environ, **{G_DIR_ENV: str(bare)})
    out = run('chmod --reference="$F" "$T"; mv -f "$T" "$F"', env=env)
    assert "gchmod" in out["permissionDecisionReason"] and "--reference" in out["permissionDecisionReason"]
    assert "gdate" in run("date -d yesterday", env=env)["permissionDecisionReason"]
    assert "xargs gcp" in run("ls | xargs cp --parents -t d", env=env)["permissionDecisionReason"]
    assert "gxargs" in run("ls | xargs -d x rm", env=env)["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "gchmod --reference=a b",
    "gcp --parents a b; gls --group-directories-first; gdate -d yesterday; gstat -c %a f",
    "/bin/chmod -R 755 d",
    "/bin/cp --parents a b",                                 # explicit path: a deliberate call
    "ggrep -P x f; gfind . -printf x; gxargs -d x rm",
    "chmod --help; date --version",                          # usage probes
    "chmod 755 f; chmod -R u+x d; chown -R me d",
    "cp -R a b; cp -p a b; mv -f a b; rm -rf d; mkdir -p x/y; ln -sf a b; touch -d 2020-01-01 f",
    "ls -la; ls --color=auto; ls --color",
    "date -u +%s; date -I; date -v+1d +%F; date -r 0",
    "stat -f %Lp f; stat -L f",
    "readlink -f l; readlink l; realpath a; realpath -q a",
    "head -n 5 f; head --lines=5 f; tail -n +2 f; tail --lines=5 f; tail -F f; tail -f f",
    "wc -l f; cut -d, -f1 f; tr -d a; du -sh .; du -d1 .; df -h",
    "sort --version-sort f; sort --reverse --unique f",
    "xargs -0 -n1 echo; xargs -r rm; xargs -P4 -I{} echo {}; xargs --null --max-args=1 echo",
    "find . -maxdepth 1 -name x -delete; find . -perm +111; find . -newermt 2020-01-01",
    "find . -exec grep --perl-regexp x {} +",                # after -exec it is not find's
    "grep -E x f; grep --color=auto -i x f; grep -e P f; ps aux | grep ssh",
    "echo 'chmod --reference=a b' && echo \"cp --parents\"",     # quoted text
    "cat <<'EOF' > f\nchmod --reference=a b\nEOF",                # heredoc body
    "ls  # cp --parents a b",                                # comment
    "ssh host 'cp --parents a b'",
    "ssh host cp --parents a b",                             # remote Linux: not this Mac's cp
    "docker run img cp --parents a b",
    "git log --format=%H --reverse; git diff --stat",
    "cp a b --force",                                        # past the operands BSD reads no options
    "rm -rf -- --weird",
    # text after the `)` of a $(... | tool ...) group belongs to the outer command (2026-11-02)
    "gh api repos/o/r/compare/m...$(echo $r|cut -d/ -f1):master --jq .x",
    "git log $(git rev-parse HEAD | cut -c1-7)..HEAD --format=%H",
    "echo $(echo a | tr -d a) --version-sort",
    # a filter that ends a substitution is not the status `&&` reads (Codex review of PR 254)
    "echo $(printf x | cat) && echo done",
    "cat <(printf x | cat) && echo done",
    # a regex or extended-glob group is not a substitution: nothing after its `)` is trimmed (Codex review of PR 254, round 3)
    "[[ $tool =~ ^(awk|sed)$ ]] && echo recognized",
    "ls @(awk|sed)",
    # the substitution opens in one pipeline and closes in another
    "gh api x $(echo $r && echo a | cut -d/ -f1):master --jq .y",
    # an escaped `$` is not a substitution opener (Codex review of PR 254, round 4)
    "[[ $tool =~ \\$(awk|sed) ]] && echo recognized",
    # nested substitutions: each body is its own command, the outer keeps the text after the `)`
    "gh api x $(echo $(echo a | cut -d/ -f1) | cut -d/ -f1):master --jq .y",
    # an arithmetic expansion runs no command (Codex review of PR 254, round 5)
    "sed=2; echo $((sed + 1))",
    "echo $((stat -c))",
    "echo $(( (1 + 2) * 3 )) | cut -d/ -f1",
    "sed=2; echo $((1<(sed)))",
    # Escaped inner backticks execute only portable commands.
    r"x=$((`echo \`printf 1 | gsed -n 1p\`` + 1))",
    r"x=$((`echo \`printf 1\`` + 1))",
])
def test_gnu_flags_that_work_or_do_not_apply_pass(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    # an escaped paren is argument content, not a subshell close, so the GNU option after it counts
    "echo x | cut -d\\) --complement -f1",
    "find . -name foo\\) -printf '%p\\n'",
    # a plain `(a | tail)` group still hands tail's status to `&&`
    "(git merge --ff-only x | tail -2) && git push",
    # the status check reads the whole outer pipeline, trimmed or not (Codex review of PR 254)
    "git merge --ff-only topic | tee $(printf /tmp/merge.log | cat -) && git push",
    "(x=$(false | tail -2)) && printf PUSHED",
    # an escaped paren after a regex group, and a plain pipe after a closed substitution, stay checked
    "echo x | grep -E '^(a|b)' | cut -d\\) --complement -f1",
    "x=$(echo a | cut -d, -f1) && ls | cut --complement -f1",
    # the outer command keeps its own options when a substitution sits among its arguments (Codex review of PR 254, round 4)
    "cut -d$(printf , | cut -c1) --complement -f1 f",
    "diff <(sort a | head -1) <(ls) --brief --ignore-matching-lines=x; stat --format=%a $(ls | head -1) f",
    # a GNU option inside any substitution body is denied, lone or nested
    "git log --since=$(date -d yesterday +%F)",
    "echo $(echo $(echo a | cut --complement -f1) | cut -d/ -f1)",
    "echo $(( $(date -d x +%s) + 1 ))",
    "x=$((`date -d yesterday +%s` + 1))",
    "x=$((sed -n 1p f); printf x)",
    # Escaped backticks belong to a nested command, not to the outer pair.
    r"x=$((`echo \`printf 1 | sed -n 1p\`` + 1))",
    r"x=$((`echo \`printf 1 | cut --complement -f1\`` + 1))",
    r"x=$((`echo \`date -d yesterday +%s\`` + 1))",
])
def test_escaped_parens_and_subshell_groups_stay_checked(command):
    assert denied(command)


def test_other_tools_and_the_off_switch_pass():
    assert run("sed -n 1p f", tool="Grep") is None
    assert run("sed -n 1p f", env=dict(os.environ, BASH_HABITS_GATE_OFF="1")) is None
    assert run("chmod --reference=a b", env=dict(os.environ, BASH_HABITS_GATE_OFF="1")) is None


def raw(payload, *args):
    return subprocess.run([sys.executable, str(HOOK), *args], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("command", [
    # the real 2026-10-24 slip: a long peer message written via heredoc arrived cut off
    # mid-sentence (632 bytes of 3178) because the delimiter was never reached — bash wrote the
    # partial body, warned on stderr and exited 0, so nothing reported an error.
    "cat > /tmp/msg.md <<'EOF'\nline one\nline two, no delimiter ever\n",
    "cat <<EOF\ntext\n",
    "cat <<'A'\none\nA\ncat <<'B'\ntwo\n",                      # the SECOND one is unclosed
    "peer_mail.py send --text \"$(cat <<'EOF'\nbody\n)\"",      # unclosed inside a substitution
])
def test_unterminated_heredoc_is_denied(command):
    assert denied(command)


@pytest.mark.parametrize("command", [
    "cat > f <<'EOF'\nhello\nEOF\n",
    "cat > f <<EOF\nhello\nEOF\n",
    "cat > f <<'EOF'\nDanny's rule (really)\nEOF\n",            # apostrophes are fine when closed
    "cat <<'A'\none\nA\ncat <<'B'\ntwo\nB\n",                   # two, both closed
    "cat <<-'EOF'\n\tbody\n\tEOF\n",                            # tab-indented terminator
    "cat <<'EOF' | wc -l\nhello\nEOF\n",                        # in a pipeline
    "cat <<'EOF'\nsay EOF now\nEOF\n",                          # delimiter word inside the body
    "echo a \\<\\< b\n",                                        # an escaped << is a literal
    "rg -n '<<EOF' docs/\n",                                    # inside a quoted string
    "rg -n \"<<'EOF'\" docs/\n",
    "rg -n pattern /tmp/file\n",                                # no heredoc at all
])
def test_closed_or_non_heredocs_pass(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    'echo "$(cat <<EOF\nbody\n)"',
    'echo "$(echo \"$(cat <<EOF\nbody\n)\")"',
    'echo "`cat <<EOF\nbody\n`"',
])
def test_unterminated_substitution_heredocs_still_deny(command):
    assert denied(command)


@pytest.mark.parametrize("command", [
    'echo "$(cat <<EOF\nbody\nEOF\n)"',
    "cat <<'OUTER'\nexample \"$(cat <<INNER\nbody\n)\"\nOUTER\n",
])
def test_closed_substitution_and_outer_heredoc_examples_pass(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    "echo $(cat <<EOF\nbody\nEOF\n)",
    "echo $(cat <<'EOF'\nbody\nEOF\n)",
    "echo `cat <<EOF\nbody\nEOF\n`",
])
def test_verified_substitution_heredoc_terminators_survive_rescan(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    "echo \"$(cat <<'EOF'\ntext )\nEOF\n)\"",
    "echo \"$(cat <<'EOF'\ntext ( )\nEOF\n)\"",
    "echo \"$(echo $(cat <<'EOF'\ntext )\nEOF\n))\"",
    "echo \"$(cat <<'A' <<'B'\n)\nA\n( )\nB\n)\"",
])
def test_parentheses_inside_substitution_heredoc_are_data(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    "echo $((1 << 2))",
    "((mask = 1 << 3))",
    'echo "$((1 << 2))"',
    "echo $((mask << bits))",
    "((mask = mask << bits))",
    "echo $((1 <<\n2))",
    'echo "$((1 <<\n2))"',
])
def test_arithmetic_shifts_are_not_heredoc_redirections(command):
    assert not denied(command)


@pytest.mark.parametrize("command", [
    "echo $((1 + $(cat <<EOF\nbody\n)))",
    'echo "$((1 + $(cat <<EOF\nbody\n)))"',
    "echo $((1 + $(sed -n 1p file)))",
    "echo $((1 + `sed -n 1p file`))",
])
def test_arithmetic_still_checks_live_command_substitutions(command):
    assert denied(command)


@pytest.mark.parametrize("command", [
    'echo "$((true); gh run watch 123)"',
    'echo $((true); gh run watch 123)',
    'echo "$((cat <<\'EOF\'\ntext )\nEOF\n); gh run watch 123)"',
    'echo $((cat <<\'EOF\'\ntext )\nEOF\n); gh run watch 123)',
])
def test_subshell_form_substitutions_preserve_live_watcher_checks(command):
    assert denied(command)


@pytest.mark.parametrize("quoted", [False, True])
@pytest.mark.parametrize("tail,blocked", [
    ("gh run watch 123", True),
    ("gh run view 123", False),
    ("gh run watch 123 --interval 60", False),
])
def test_subshell_heredoc_watcher_decision_uses_live_tail(quoted, tail, blocked):
    body = f"$((cat <<'EOF'\ntext )\nEOF\n); {tail})"
    command = f'echo "{body}"' if quoted else f"echo {body}"
    out = run(command)
    if blocked:
        assert out and out.get("permissionDecision") == "deny"
        assert "watch" in out["permissionDecisionReason"]
        assert "unterminated" not in out["permissionDecisionReason"].lower()
    else:
        assert not out or out.get("permissionDecision") != "deny"


@pytest.mark.parametrize("operator,inner", [
    ("<<", "  PY"),
    ("<<", "\tPY"),
    ("<<", "PY "),
    ("<<-", "  PY"),
    ("<<-", "\t PY"),
    ("<<-", "PY\t"),
])
def test_delimiter_looking_python_data_does_not_escape_heredoc(operator, inner):
    command = (
        f"python3 - {operator}'PY'\n"
        'yaml = """\n'
        f"{inner}\n"
        "if: steps.assessment.outcome == 'success'\n"
        '"""\n'
        "PY\n"
    )
    assert not denied(command)
    # Blanking data must not hide a real zsh word after the exact terminator.
    assert denied(command + "echo ==\n")


@pytest.mark.parametrize("operator,terminator", [
    ("<<", "  PY"),
    ("<<", "\tPY"),
    ("<<", "PY "),
    ("<<-", "  PY"),
    ("<<-", "\t PY"),
    ("<<-", "PY\t"),
])
def test_indented_or_suffixed_data_is_not_a_heredoc_terminator(operator, terminator):
    out = run(f"cat {operator}'PY'\nbody\n{terminator}\n")
    assert out["permissionDecision"] == "deny"
    assert "Unterminated heredoc" in out["permissionDecisionReason"]


def test_tab_stripping_heredoc_ends_only_at_its_tab_stripped_delimiter():
    assert not denied("cat <<-'PY'\nbody\n\tPY\n")
    assert denied("cat <<-'PY'\nbody\n\tPY\necho ==\n")


@pytest.mark.parametrize("prefix", [
    "echo '<<true'",
    'echo "<<true"',
    r'echo "escaped \" <<true"',
    r"echo \<\<true",
    "echo text # <<true",
    "echo 'multiline\n<<true\ntext'",
])
@pytest.mark.parametrize("live", ["sed -n 1p f", "echo =="])
def test_quoted_or_escaped_heredoc_examples_do_not_hide_live_commands(prefix, live):
    assert denied(prefix + "\n  true\n" + live + "\n")


def test_two_heredocs_on_one_header_preserve_the_following_shell_command():
    command = "cat <<'A' <<'B'\n== data\nA\n== more data\nB\n"
    assert not denied(command)
    assert denied(command + "sed -n 1p f\n")


@pytest.mark.parametrize("command", [
    "open -a Quicksilver",                                  # the 2026-11-02 leak
    "open https://example.com",
    "/usr/bin/open -a 'Default Folder X'",
    "cd /tmp && open .",
    "make; open -R f",
    "echo go | open -f",
    "FOO=1 open x",
    "env FOO=1 open x",
    "env -u HOME open x",                                   # env without -i still leaks
    "sudo open x",
    "time open x",
    "nohup open -a Ghostty &",
    "ls | xargs open",
    "printf '%s\\n' https://example.com | xargs -n 1 open",  # Codex P2 on #522
    "ls | xargs -n1 open",
    "ls | xargs --max-args=1 open",
    "ls | xargs --max-args 1 open",
    "timeout 5 open x",
    "x=$(open -g y)",
    "(open x)",
])
def test_bare_open_is_denied(command):
    """Denied, or (Claude Code, nothing else tripping) rewritten to `open-clean` (PR 2: tests/ below pin the rewrite)."""
    out = run(command)
    assert out
    if out.get("permissionDecision") == "deny":
        assert "bin/open-clean" in out["permissionDecisionReason"]
    else:
        assert "open-clean" in out["updatedInput"]["command"] and "permissionDecision" not in out


@pytest.mark.parametrize("command", [
    "~/src/djbclark-ade/bin/open-clean -a Quicksilver",
    "open-clean https://example.com",
    "env -i HOME=$HOME PATH=/usr/bin /usr/bin/open -a X",   # a scrubbed environment
    "env -i open x",
    "env --ignore-environment open x",
    "sudo env -i open x",
    "xdg-open https://example.com",
    "opencode run x",
    "openssl x509 -in c.pem",
    "cat open; ls open",                                    # a file named open
    "rg -n open src/",
    "git open",
    "echo 'open -a X' > note.txt",                          # inside quotes
    "echo \"open x\"",
    "cat <<'EOF' > f\nopen -a X\nEOF",                      # heredoc body
    "ls  # open x later",
    "./open x",
    "man open",
])
def test_clean_launches_and_other_open_words_pass(command):
    assert not denied(command)


def test_unterminated_heredoc_reason_names_the_consequence():
    """The reason must say bash does not fail, because that is the surprising part."""
    out = run("cat > /tmp/msg.md <<'EOF'\nno terminator\n")
    reason = out.get("permissionDecisionReason", "")
    assert "Unterminated heredoc" in reason
    assert "exits 0" in reason or "partial" in reason.lower()


def test_codex_mode_denies_with_exit_2_and_the_reason_on_stderr():
    r = raw({"tool_name": "Bash", "tool_input": {"command": "sed -n 1p f"}}, "--codex")
    assert r.returncode == 2 and "gsed" in r.stderr and r.stdout == ""
    r = raw({"tool_name": "Bash", "tool_input": {"command": ["bash", "-lc", "x | tail && y"]}},
            "--codex")
    assert r.returncode == 2
    assert raw({"tool_name": "Bash", "tool_input": {"command": "gsed -n 1p f"}},
               "--codex").returncode == 0
    r = raw({"tool_name": "Bash", "tool_input": {"command": "chmod --reference=a b"}}, "--codex")
    assert r.returncode == 2 and "gchmod" in r.stderr


def test_cursor_mode_answers_permission():
    out = json.loads(raw({"command": "sed -n 1p f", "cwd": "/tmp"}, "--cursor").stdout)
    assert out["permission"] == "deny" and "gsed" in out["agent_message"]
    assert json.loads(raw({"command": "ls"}, "--cursor").stdout) == {"permission": "allow"}
    out = json.loads(raw({"command": "cp --parents a b"}, "--cursor").stdout)
    assert out["permission"] == "deny" and "gcp" in out["agent_message"]
    warn = json.loads(raw({"command": "sudo -n true"}, "--cursor").stdout)
    assert warn["permission"] == "allow" and "sudo -k -n" in warn["agent_message"]


def test_garbage_input_fails_open():
    r = subprocess.run([sys.executable, str(HOOK)], input="not json", capture_output=True,
                       text=True, timeout=30)
    assert (r.returncode, r.stdout) == (0, "")


# --- gh watchers (2026-11-14: four `gh run watch` at 3 s emptied the shared 5000/h quota) ---

@pytest.mark.parametrize("command", [
    "gh run watch 123",
    "gh run watch",
    "gh run watch 123 --exit-status",
    "gh run watch 123 -i 30",                           # below 60 s
    "gh run watch 123 --interval 59",
    "gh run watch 123 --interval=5",
    "gh run watch 123 --interval $SECS",                # not provably >= 60
    "gh pr checks 5 --watch",
    "gh pr checks --watch --required",
    "gh pr checks --watch 5 -R o/r",
    "gh pr checks 5 --watch --interval 10",
    "gh pr checks 5 --watch=true",
    "gh -R o/r run watch 123",
    "gh --repo o/r pr checks 5 --watch",
    "git push && gh run watch 9 --exit-status",
    "git push; gh run watch 9",
    "(gh run watch 9)",
    "gh run watch 9 &",
    "echo go | gh run watch 9",
    "x=$(gh run watch 9)",
    "gh run watch $(gh run list -L1 --json databaseId --jq '.[0].databaseId')",
    "timeout 600 gh run watch 9",
    "GH_TOKEN=x gh run watch 9",
    "env GH_PAGER= gh pr checks 5 --watch",
    "nohup gh run watch 9 > w.log 2>&1 &",
    "/opt/homebrew/bin/gh run watch 9",
    "~/ops/site-private-djbclark/bin/bgrun gh run watch 9",
    "~/ops/site-private-djbclark/bin/bg gh run watch 9",
    "rtk gh run watch 9",
    "if true; then gh run watch 9; fi",
    "while true; do gh pr checks 5 --watch; done",
    "bash -c 'gh run watch 9'",
    "bash -lc \"gh run watch 9 --exit-status\"",
    "timeout 9 sh -c 'sleep 1; gh pr checks 5 --watch'",
    "sudo bash -c 'bash -c \"gh run watch 9\"'",
    "ls | xargs -n1 gh run watch",
])
def test_gh_watchers_are_denied(command):
    out = run(command)
    assert out and out.get("permissionDecision") == "deny", command
    reason = out["permissionDecisionReason"]
    assert "item 20" in reason and "5000/h" in reason and "2026-11-14" in reason
    assert "gh run view RUN --json status,conclusion" in reason and "60 s" in reason
    assert "gh-pr-wait" in reason and "gh event listen" in reason


@pytest.mark.parametrize("command", [
    "gh run watch 9 --interval 60",                     # the lead's quota-safe single watcher
    "gh run watch 9 -i 120 --exit-status",
    "gh run watch 9 -i=90",
    "gh pr checks 5 --watch --required --interval 60",
    "gh pr checks 5 --watch -i 60",
    "gh run view 9 --json status,conclusion",           # the one-shot
    "gh run view 9 --exit-status",
    "gh run list -L 5",
    "gh pr checks 5",                                   # one-shot, no --watch
    "gh pr checks 5 --required --json name,state",
    "gh pr checks 5 --watch=false",
    "gh pr checks 5 --web",
    "gh pr view 5 --json statusCheckRollup",
    "gh api rate_limit --jq .resources.core",
    "gh workflow run ci.yml",                           # `run` here is not `gh run`
    "echo 'gh run watch 9' > note.txt",                 # quoted: documentation, not a command
    "echo \"gh pr checks 5 --watch\"",
    "cat <<'EOF' > f\ngh run watch 9\nEOF",             # heredoc body
    "cat <<EOF > f\nbash -c 'gh run watch 9'\nEOF",
    "rg -n 'gh run watch' docs/",
    "echo \"bash -c 'gh run watch 9'\"",
    "ls  # gh run watch 9 later",
    "git commit -m 'never gh run watch'",
    "echo gh-run-watch",
    "ghr run watch 9",                                  # another tool
    "bash -c 'gh run view 9 --json status'",
    "until gh run view 9 --json conclusion --jq .conclusion | rg -q .; do sleep 60; done",
    "gh event listen --resource https://github.com/o/r/pull/5 --event com.github.pull_request.check_suite.status.changed.v1",
    "gh event subscription list --limit 100",
    "gh-pr-wait https://github.com/o/r/pull/5 --for checks --json",
    "~/src/djbclark-ade/bin/gh-pr-wait o/r#5 --for review --timeout 35m",
])
def test_gh_one_shots_and_mentions_pass(command):
    assert not denied(command), command


def test_gh_watch_denial_is_one_rule_among_the_others_and_names_nothing_ran():
    out = run("echo earlier; gh run watch 9")
    assert out["permissionDecision"] == "deny"
    assert out["permissionDecisionReason"].startswith("NOTHING in this command ran")


@pytest.mark.parametrize("command", [
    "gh api repos/o/r/pulls --paginate | jq -r '.[].number' | xargs -P 6 -I{} gh api repos/o/r/pulls/{}",
    "printf '%s\\n' 1 2 3 | xargs -P4 -n1 gh pr view",
    "seq 300 | xargs --max-procs=8 -I{} gh api issues/{}",
    "seq 300 | xargs -P 0 -I{} sh -c 'gh api issues/{}'",
    "seq 300 | parallel -j6 gh api issues/{}",
])
def test_parallel_gh_fanout_warns_without_denying(command):
    out = run(command)
    assert out and "permissionDecision" not in out, command
    assert "rate_limit" in out["additionalContext"] and "remaining < 500" in out["additionalContext"]


@pytest.mark.parametrize("command", [
    "seq 3 | xargs -n1 gh api issues/1",                # serial
    "seq 3 | xargs -P 1 -I{} gh api issues/{}",
    "seq 3 | xargs -P 6 -I{} echo {}",                  # parallel, but no gh
    "gh api rate_limit",
    "cat <<'EOF' > f\nxargs -P 6 gh api x\nEOF",        # heredoc body
])
def test_serial_or_non_gh_xargs_gives_no_fanout_warning(command):
    out = run(command)
    assert not out or "rate_limit" not in out.get("additionalContext", ""), command


# adversary round 1 on PR 672 (docs paths, quoting, int parsing)

@pytest.mark.parametrize("command", [
    "deadline run --budget 20m --owner x -- gh pr checks 123 --watch --required",   # B1
    "deadline run --budget 20m -- gh run watch 9",
    "bin/gh-pr-checks 123 --watch --required",                                      # B2
    "~/src/djbclark-ade/bin/gh-pr-checks --budget 5m 123 --watch",
    "gh-pr-checks --no-deadline 123 --watch --interval 10",
    "gh run watch 9 --interval 060",                                                # octal in pflag
    "gh run watch 9 --interval 0x3c",
    "gh run watch 9 --interval " + "9" * 5000 + "x",                               # B5 fails closed
    "bin/gh-pr-checks -- 123 --watch",                                              # N2
    "bin/gh-pr-checks --budget 5m -- 123 --watch --required",
    "gh-pr-checks --no-deadline -- 5 --watch",
    "echo \"$(bash -c 'gh run watch 9')\"",                                         # N3
    "out=\"$(sh -c 'gh pr checks 5 --watch')\"",
    "echo it\\'s; bash -c 'gh run watch 9'",                                        # N4
    "# don't spam the API\nbash -c 'gh run watch 9'",
    "true;# don't spam\nbash -c 'gh run watch 9'",                                  # R2b
    "cat <<'EOF' | bash\ngh run watch 9\nEOF",                                      # N7
    "/bin/bash -c 'gh run watch 9'",                                                # B7a
    "bash -o pipefail -c 'gh run watch 9'",                                         # B7b
    "bash --norc -c 'gh run watch 9'",
    "ls | xargs -I{} sh -c 'gh run watch {}'",                                      # B7c
    "bash <<'EOF'\ngh run watch 9\nEOF",                                            # B7d
    "sh <<EOF\ngh pr checks 5 --watch\nEOF",
    "gh run watch 9 --interval \"30\"",
])
def test_adversary_round1_watchers_are_denied(command):
    assert denied(command), command


@pytest.mark.parametrize("command", [
    "deadline run --budget 20m --owner x -- gh pr checks 123 --watch --required --interval 60",
    "bin/gh-pr-checks 123 --watch --required --interval 60",
    "bin/gh-pr-checks 123 --required",
    "deadline start review-123 --budget 2h --owner x",
    "gh run watch 9 --interval \"60\"",                                             # B4
    "gh run watch 9 -i '120'",
    "gh run watch 9 --interval=\"90\"",
    "git commit -m \"deny watchers (bash -c 'gh run watch 9') too\"",              # B3
    "gh pr create --title x --body \"covers wrappers; sh -c 'gh pr checks 5 --watch'\"",
    "cat <<'EOF' > f\nbash <<X\ngh run watch 9\nX\nEOF",
    "bash <<'EOF'\ngh run view 9 --json status\nEOF",
    "gh pr create --title x --body \"Fixes \\`bin/gh-pr-checks\\`; (bash -c 'gh run watch 9') is denied\"",  # R1
    "git commit -m \"a \\$( b; bash -c 'gh run watch 9' c\"",
    "gh pr comment 5 --body \"Fixed in $(git rev-parse HEAD); bash -c 'gh run watch 9' is now denied\"",
])
def test_adversary_round1_false_positives_and_documented_forms_pass(command):
    assert not denied(command), command


def test_gh_watch_fixes_for_the_crash_and_the_backtracking_cases():
    for cmd in ("gh run watch 9 --interval " + "9" * 5000,            # int() limit: no crash
                "bash " + "--a " * 60 + "x",                           # SHELL_C must not backtrack
                "git commit -m \"; bash " + "--no-verify " * 60 + " done\""):
        out = run_linear(5, cmd)
        assert not out or out.get("permissionDecision") != "deny" or "gh run watch" in cmd


# gw-02: lead adversary on e7ce14b9 (substitutions, `)#`, timing, continuation, sudo -u)

@pytest.mark.parametrize("command", [
    "out=\"$(gh pr checks 5 --watch)\"",                                            # B1
    "echo \"status: $(gh run watch 9 --exit-status)\"",
    "echo \"`gh run watch 9`\"",
    "echo `gh run watch 9`",
    "echo `bash -c 'gh run watch 9'`",
    "echo \"\\` `bash -c 'gh run watch 9'`\"",
    "x=\"$(echo \"$(gh run watch 9)\")\"",                                           # nested
    "echo \"$(cd \"$d\"; bash -c 'gh run watch 9')\"",                              # R2a
    "echo $(true)#\"\n\" ; bash -c 'gh run watch 9'",                                # B2
    "cat <(true)#\"\n\" ; bash -c 'gh run watch 9'",
    "gh run \\\nwatch 9",                                                           # B5
    "gh pr checks 5 \\\n  --watch",
    "sudo -u x gh run watch 9",
    "sudo -n -u root -H gh pr checks 5 --watch",
    "x=\"$(echo \"it's\")$(gh run watch 9)\"",                                       # C1
    "echo \"$(echo \"it's\")\" && echo \"`gh run watch 9`\"",
    "echo \"$(printf \"%s'\" a) $(gh pr checks 5 --watch)\"",
    "x=\"$(:)\"" + "\"$(:)\"" * 150 + "\"$(gh run watch 9)\"",                       # C2: no cap
    "echo " + "`:`" * 150 + "`gh run watch 9`",
    ": \\\\\ngh run watch 9",                                                       # C3
    "echo done\\\\\ngh run watch 9",
    "cat <<'EOF'\nx \\\nEOF\ngh run watch 9",
    "x\n" + " \n" * 3000 + "bash -c 'gh run watch 9'",                              # C6a
    "echo \"it's done\"; gh run watch 9; echo 'ok'",                                 # F1
    "git commit -m \"fix: don't block\" && gh run watch 9 && echo 'merged'",
    "git push && echo \"PR's up\"\ngh pr checks 5 --watch\necho 'done'",
    "x=\"$(echo \"it's\")\"; gh run watch 9",                                        # G1
    "gh pr comment 5 --body \"$(printf \"Don't merge\")\"; gh run watch 9",
    "echo \"`echo \"it's\"`\"; gh run watch 9",
    "printf $'it\\'s\\n'; gh run watch 9",
    "x=\"$(echo \"it's\")\"; sed -i x f",
    "gh pr comment 5 --body \"$(printf \"Don't merge\")\"; grep -r x .",
    "printf $'it\\'s\\n'; sed -i x f",
    "# don't\ngh run watch 9\necho 'x'",
    "bash \\\n<<'EOF'\ngh run watch 9\nEOF",                                         # F2
    "bash -s \\\n  <<'EOF'\ngh run watch 9\nEOF",
    "cat <<'EOF' | \\\nbash\ngh run watch 9\nEOF",
])
def test_gw02_hidden_watchers_are_denied(command):
    assert denied(command), command


@pytest.mark.parametrize("command", [
    "echo \"\\$(gh run watch 9)\"",                                                 # escaped: text
    "echo \"\\`gh run watch 9\\`\"",
    "echo '$(gh run watch 9)'",
    "echo '`gh run watch 9`'",
    "echo $(true)#\" ; bash -c 'gh run watch 9' ; echo \"",                         # B2 reverse
    "# $(gh run watch 9)\necho hi",
    "out=\"$(gh run view 9 --json status)\"",
    "echo `gh run list -L 3`",
    "sudo -u x gh run view 9",
    "gh run \\\nview 9",
    "x=\"$(gh api rate_limit --jq .resources.core.remaining)\"",
    "git commit -m \"$(printf '%s\\n' 'gate: `gh run watch` denied')\"",              # C1 reverse
    "echo \"$(echo '$(gh run watch 9)')\"",
    "echo \"$(echo \"don't\") ok\"",
    "printf '%s\\n' \"it's\" '$(gh run watch 9)'",                                    # F1 reverse
    "git commit -m \"it's\" -m 'see $(gh run watch 9)'",
    "true;# see 'a | sed -i x f'",                                                      # G2
    "git merge x | tail -2;# $?",
])
def test_gw02_prose_and_one_shots_pass(command):
    assert not denied(command), command


@pytest.mark.parametrize("command", [
    "x\n" + "\n" * 20000 + "y",                      # quadratic in the newline run at 12f56273
    "x\n" + " \n" * 15000 + "y",
    "x=\"$(echo \"" * 50 + ")\"" * 50,               # deep nesting: bodies must not overlap
    "$(" * 100000,
    "echo \"" + "$(" * 100000,
    "echo \"" + "$(" * 4000 + "true" + ")" * 4000 + '"',
    "`" * 100001,
    "echo foo \\\n" * 20000 + "x",                                                  # F3
    "a\\\n" * 100000,
])
def test_long_newline_runs_stay_fast(command):
    run_linear(12, command)                   # exit 0, either verdict; heaviest cases sit at ~12 CPU s on 4 vCPU Linux (keep limit=12)


# gw-03: lead review Lows on #672 (rtk proxy, env/nice options)

@pytest.mark.parametrize("command", [
    "sudo -u gh gh run watch 9",                                # option value named gh (adv8 R1)
    "sudo -D /x/gh gh run watch 9",
    "env -u gh gh run watch 9",
    "env -C /opt/gh gh run watch 9",
    "env --chdir /opt/gh gh run watch 9",
    "nice -n 5 env -C /x/gh gh run watch 9",
    "sudo -u gh env -i gh run watch 9",
    "bash -c 'env -u gh gh run watch 9'",
    "deadline run gh --budget 10m -- env -i gh run watch 9",
    "sudo -u me gh-pr-checks 5 --watch",                        # wrapper options before bin/gh-pr-checks (adv8 R2)
    "env -i bin/gh-pr-checks 5 --watch",
    "nice -n 5 bin/gh-pr-checks 5 --watch",
    "env -u X ~/src/djbclark-ade/bin/gh-pr-checks 5 --watch",
])
def test_gw03_option_value_named_gh_and_wrapped_gh_pr_checks(command):
    assert denied(command), command


@pytest.mark.parametrize("command", [
    "sudo -u gh gh run watch 9 -i 60",
    "env -C /opt/gh gh run watch 9 --interval 60",
    "sudo -u me gh-pr-checks 5 --watch --interval 60",
    "sudo -u gh gh run view 9",
])
def test_gw03_option_value_named_gh_compliant_passes(command):
    assert not denied(command), command


@pytest.mark.parametrize("command", [
    "rtk proxy gh run watch 9",
    "rtk proxy gh pr checks 5 --watch",
    "env -i HOME=$HOME PATH=$PATH gh run watch 9",
    "env -u FOO gh run watch 9",
    "env -i -u FOO BAR=1 gh pr checks 5 --watch",
    "nice -n 10 gh run watch 9",
    "nice -10 gh run watch 9",
    "gh pr checks fix-env --watch --required",                  # branch named like a wrapper
    "gh pr checks env --watch",
    "gh run watch 9 -R o/sudo",
    "sudo env -i HOME=$HOME gh run watch 9",
])
def test_gw03_wrapper_options_do_not_hide_a_watcher(command):
    assert denied(command), command


@pytest.mark.parametrize("command", [
    "rtk proxy gh run view 9 --json status",
    "env -i HOME=$HOME gh run view 9",
    "env -u FOO gh run watch 9 --interval 60",
    "nice -n 10 gh run list -L 3",
    "echo env -i gh run watch 9",
    "echo 'rtk proxy gh run watch 9'",
    "gh run watch 9 -R o/env -i 60",                            # compliant watcher, repo named env
    "gh run watch 9 -R o/nice -i 60",
    "gh pr checks nice --watch -i 60",
])
def test_gw03_wrapper_one_shots_and_prose_pass(command):
    assert not denied(command), command


# ---- gw-04: lows from the lead review of #684 ----

@pytest.mark.parametrize("command", [
    'env -i "PATH=$PATH" gh run watch 9',                       # B1: quoted assignment after env
    "env -i 'HOME=/x' gh run watch 9",
    'sudo "FOO=1" gh run watch 9',
    'env -i "A=1" "B=2" gh pr checks 5 --watch',
    "env -iu FOO gh run watch 9",                               # B2: combined short options ending in a value option
    "sudo -Hu me gh run watch 9",
    "sudo -iu me gh run watch 9",
    "nice --adjustment 5 gh run watch 9",
    "command -p gh run watch 9",                                # B3
    "exec -a x gh run watch 9",
    "gh>log run watch 9",                                       # B4: redirection glued to the command word
    "env -i gh>log run watch 9",
    "gh >log run watch 9",
    "gh 2>/dev/null run watch 9",
    "gh > log run watch 9",                                     # operator and target are separate words
    "gh 2> err run watch 9",
    "X=/gh Y=/gh Z=/gh env -i gh run watch 9",                  # B5: the real gh is the 4th candidate
    "env -C /a/gh -C /b/gh -C /c/gh env -i gh run watch 9",
    'env -i A=1 "B=$X" gh run watch 9',                         # lw-01: an unquoted assignment before a quoted one
    'sudo A=1 "B=2" gh run watch 9',
    'env -i HOME=$HOME "PATH=$PATH" gh run watch 9',
    "gh <in run watch 9",                                       # lw-01: input redirection forms of REDIRECT_WORD
    "gh<in run watch 9",
    "gh <<<x run watch 9",
    "gh <&3 run watch 9",
])
def test_gw04_lead_review_lows_are_denied(command):
    assert denied(command), command


@pytest.mark.parametrize("command", [
    'env -i "PATH=$PATH" gh run watch 9 -i 60',
    'env -i "PATH=$PATH" gh run view 9',
    'env -i "PATH=$PATH" echo gh run watch 9',
    "env -iu FOO gh run view 9",
    "sudo -Hu me gh run watch 9 --interval 60",
    "nice --adjustment 5 gh run list -L 3",
    "command -v gh",
    "command -p gh run list",
    "exec -a x gh run view 9",
    "gh>log run view 9",
    "gh run view 9 2>&1 >out",
    "gh > log run view 9",
    'env -i A=1 "B=$X" gh run watch 9 -i 60',                   # lw-01
    'env -i A=1 "B=$X" gh run view 9',
    "gh run view 9 <in",
    "gh <in run view 9",
])
def test_gw04_lead_review_lows_compliant_and_one_shots_pass(command):
    assert not denied(command), command


# --- gs-02 (2026-11-14): an unquoted `=word` (zsh `=cmd` expansion) and backticks / `$(` in a double-quoted `paseo send` argument ---
@pytest.mark.parametrize("command", [
    "echo ===",
    "echo ====; echo next",
    "echo a; echo ==; echo b",
    "echo ==",
    "echo =b",
    'echo ="x"',
    "echo ==$e",
    "print -r -- ===",
    'printf "%s\\n" ===',
    "ls =nonexist",
    "[ a == a ] && echo ok",
    "test a == a",
    "echo a | cat; echo === | cat",
    "x=1 echo ===",
    "echo $(echo ===)",
    "bash -c 'true'; echo ===",
    "(( (a+(b)) == 2 )) && echo ===",              # nested arithmetic parentheses are matched by depth
    "echo a;===",                                   # glued to the operator
    "true&&==x",
    "echo a|===",
])
def test_gs02_unquoted_equals_word_is_denied(command):
    assert denied(command), command
    assert "starts with `=`" in run(command)["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "echo =",
    "echo '==='",
    'echo "==="',
    "echo \\===",
    "echo a=b --x=y c==d",
    "x==y",
    "echo =(true)",
    "[[ a == a ]] && echo ok",
    "[[ a == a && b == b ]]; echo ok",
    "(( (a+(b)) == 2 )) && echo ok",
    "[[ a == b ]] || [[ c == d ]]; echo ok",
    "(( 1 == 1 )) && echo ok",
    "echo $((1==1))",
    "if [[ $x =~ ^a ]]; then echo y; fi",
    "echo hi # ===",
    "cat <<'EOF'\n===\n====\nEOF",
    "git diff --stat -- a=b",
    "echo '---'; echo --- ; echo -=-",
    "[ a = a ]",
])
def test_gs02_equals_lookalikes_pass(command):
    assert not denied(command), command


SEND_DENY = [
    'paseo send --json --no-wait ab "see `foo` call"',
    'paseo send ab "x $(date)"',
    'paseo send --json ab "x `y`" --no-wait',
    'paseo agent send ab "run $(x)"',
    'paseo --json send ab "`z`"',
    'env -u A -u B paseo send ab "`z`"',
    'ADE_ALLOW_ARCHIVED_SEND=ab paseo send ab "fix `x`"',
    'r=$(paseo send --json --no-wait ab "the `foo` call")',    # a send inside a substitution body
    'echo $(paseo send ab "`foo`")',
    'cat <(paseo send ab "`foo`")',
    'r="$(paseo send ab "the `foo` call")"',
    'r=$(echo $(paseo send ab "`x`"))',                           # nested bodies: only the worklist reaches the inner send
    'x=`paseo send ab "$(date)"`',
    'echo "`paseo send ab "$(date)"`"',                          # a backtick body inside double quotes
    'paseo send ab "$(echo $(paseo send c "`z`"))"',
    'paseo send ${LEAD} "the `foo` call"',                     # an unquoted ${..} / $(..) target must not end the command
    'paseo send --json --no-wait $(cat id) "the `foo` call"',
    'paseo send $(cat "id file") "the `foo` call"',
    'paseo send `cat id` "the `foo` call"',
    'paseo send $(cat id ) "the `foo` call"',                    # `)` at the start of a word inside the target
    'paseo send ${X:-a } "the `foo` call"',
    'paseo send `echo a; echo b` "the `foo` call"',            # a separator inside the target
    'paseo send ab{c,d} "the `foo` call"',                       # a brace inside a word
    'paseo send ab "n is $(( $(date +%s) + 1 ))"',                # arithmetic holding a real substitution
    'echo hi; paseo send ab "text `x` more"; echo done',
    'paseo send ab "nested $(echo "$(date)") text"',
    'paseo send ab "a" "b `c`"',
    'bg paseo send ab "`x`"',
    'reply="$(paseo send --json ab "see `foo` call")"',          # Codex P2 r4575540753: a quoted substitution is read
    'paseo send --json {} "x `y`"',                                # a `{}` placeholder is a word, not a group brace
    'paseo send ab{} "x `y`"',
    '{ paseo send ab "`x`"; }',                                    # a real group still separates
    'if paseo send ab "`x`"; then true; fi',                       # after a shell keyword
    'timeout 600 paseo send ab "`x`"',                             # after a wrapper and its option value
    'sudo -u me paseo send ab "`x`"',
    'deadline run --max 60 -- paseo send ab "`x`"',
    'A=1 B=2 paseo send ab "`x`"',
    'case $a in x) paseo send ab "`y`";; esac',                    # gs-03: a case arm (first arm shares the `case` command)
    'case $a in (x) paseo send ab "`y`";; esac',
    'case $a in a) true;; x) paseo send ab "`y`";; esac',          # a later arm starts with the pattern word `x)`
    'ssh host paseo send ab "`x`"',                                # the LOCAL shell runs the backtick before ssh starts
    'gtimeout 600 paseo send ab "`x`"',
    'noglob paseo send ab "`x`"',
    'builtin command paseo send ab "`x`"',
    'flock /tmp/f paseo send ab "`x`"',
    'watch -n 60 paseo send ab "`x`"',
    'direnv exec . paseo send ab "`x`"',
    'op run -- paseo send ab "`x`"',
    '{paseo send ab "`x`";}',                                      # no space: zsh reads `{paseo` as the command word
    'nocorrect paseo send ab "`x`"',
    'coproc paseo send ab "`x`"',
    'script -q /dev/null paseo send ab "`x`"',
    'secretspec run -- paseo send ab "`x`"',
    'sudo-secretspec run -- paseo send ab "`x`"',
    'doas paseo send ab "`x`"',
    'gnohup paseo send ab "`x`" &',
    'gnice -n 5 paseo send ab "`x`"',
    'unbuffer paseo send ab "`x`"',
    'uv run paseo send ab "`x`"',
    'genv paseo send ab "`x`"',                                    # gs-04: the four wrappers rv-733 found without a deny row
    'gstdbuf -o L paseo send ab "`x`"',
    'chronic paseo send ab "`x`"',
    'mosh host -- paseo send ab "`x`"',
]


@pytest.mark.parametrize("command", SEND_DENY)
def test_gs02_backtick_or_dollar_paren_in_a_double_quoted_send_argument_is_denied(command):
    assert denied(command), command
    assert "BEFORE paseo starts" in run(command)["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "paseo send --behavior queue ab 'see `foo` call'",
    "paseo send --behavior queue ab 'x $(date)'",
    'paseo send --behavior queue ab "plain text, no substitution"',
    'paseo send --behavior queue ab "$LEAD"',
    'paseo send --behavior queue ab "price is \\$5 and \\`quoted\\`"',
    'paseo send --behavior queue ab "\\$(not run)"',
    'paseo send --behavior queue ab "it\'s fine"',
    'echo "`date`"; paseo send --behavior queue ab ok',
    'echo "paseo send `x`"',
    'git commit -m "paseo send `x`"',
    'rg "paseo send `x`" docs',
    "paseo send --behavior queue ab --prompt-file /tmp/m.txt",
    'paseo send --behavior queue ab "retry in $((n*2)) s"',                       # arithmetic runs no command
    'paseo send --behavior queue ab "$(( (a+(b)) * 2 ))"',
    'echo paseo send "$(date)"',                                  # only prints text
    'printf "%s\\n" paseo send "`x`"',
    'paseo send --behavior queue ${LEAD} ok; echo "`date`"',
    'r=$(paseo send --behavior queue --json ab ok); echo "`date`"',
    'echo $(echo send "`x`")',
    '(paseo send --behavior queue ab ok)',
    'paseo agent inspect "$(cat /tmp/id)" --json',
    'paseo run "`x`" --name a',
    "cat > /tmp/m.txt <<'EOF'\nsee `foo` and $(bar)\nEOF\npaseo send --behavior queue ab --prompt-file /tmp/m.txt",
    "# paseo send ab \"`x`\"\necho ok",
    'echo "unterminated paseo send ab "`x`',
    'paseo run --name send "`x`"',                  # `send` appears, but the verb is `run`
    'X="$(date)" paseo send --behavior queue ab ok',                  # before the verb: not an argument of the send
    "cat <<'EOF'\npaseo send ab \"`x`\"\nEOF",        # a heredoc body is data
    'paseo send --behavior queue ab ok; echo "`date`"',               # the substitution belongs to the next command
    'paseo send --behavior queue ab ok && echo "$(date)"',
    'paseo send --behavior queue ab ok | cat "`x`"',
    '(paseo send --behavior queue ab ok) ; echo "`x`"',
    'ls paseo send "$(date)"',                      # Codex P2 r4575540749: `paseo` is data for `ls`, not the command word
    "printf '%s\\n' paseo send \"$(date)\"",
    'rg -e relay.py "$(printf pattern)" docs',
    'cmd paseo send "`x`"',
    'A=1 ls paseo send "`x`"',
    'echo {a,b} "`x`"; paseo send --behavior queue ab ok',           # a brace word is not a group
    'echo x) paseo send "`y`"',                     # gs-03: `echo` is not a sender, whatever follows
    'f) paseo send --behavior queue ab ok',                          # a case-arm pattern word, nothing to run
    'ssh host ls paseo "`x`"',                      # no `send` verb
    '{paseo} ls "`x`"',
])
def test_gs02_send_lookalikes_pass(command):
    assert not denied(command), command


def test_gs02_unclosed_test_blocks_are_linear():
    from importlib import util
    spec = util.spec_from_file_location("bhg", HOOK)
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for blob in ("[[ " * 200000, "(( " * 20000):
        within_cpu(2, lambda b=blob: mod.drop_test_blocks(b + " echo ok"))



@pytest.mark.parametrize("command", [
    "python3 wait_check.py > out 2>&1 &",
    "sleep 5 &",
    "sleep 5 & echo next",
    "sleep 5 &\necho next",
    "nohup sleep 5 &",
    "setsid sleep 5 > log 2>&1 &",
    "( sleep 5 & )",
    "{ sleep 5 & }",
    "echo $(sleep 5 &)",
    "curl http://h/x?a=1&b=2",
    "echo a && sleep 5 &",
    "sleep 1 & wait; sleep 5 &",
    "job > log 2>&1 & wait-file --timeout 600 log",
    "sleep 1 & wait.sh",
    "sleep 1 & wait-for x",
    "sleep 1 &\nsleep 5 &\nwait\nsleep 9 &",
])
def test_job_control_background_is_denied(command):
    out = run(command)
    assert out and out["permissionDecision"] == "deny", command
    assert "run_in_background" in out["permissionDecisionReason"]
    assert "Nothing ran" in out["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "a && b",
    "make 2>&1 | tail -3",
    "echo x >&2",
    "cmd &>file",
    "cmd &>>file",
    "a |& b",
    "cat <&3",
    "x=${y//&/z}; echo $x",
    "[[ a == a && b == b ]] && echo ok",
    "echo 'a & b'",
    'echo "a & b"',
    "echo $'a & b'",
    "curl 'http://h/x?a=1&b=2'",
    "cat <<'EOF'\nsleep 5 &\nEOF",
    "echo hi # sleep 5 &",
    "echo kill %1 and disown",
    "echo 'disown; sleep 5 &'",
    "echo a\\&b",
    "echo $((6 & 3))",
    "sleep 1 & sleep 2 & wait",
    "for n in 1 2; do sleep $n & done\nwait",
    "sleep 1 &\nwait $!",
    "sleep 1 & wait",
    "sleep 1 & wait; echo done",
    "(sleep 1 & wait)",
    "case $x in a) echo a;& b) echo b;; esac",
    "case $x in a) echo a;;& b) echo b;; esac",
])
def test_non_background_ampersands_pass(command):
    assert not denied(command), command


def test_specific_reason_wins_over_background_deny():
    out = run("open x &")
    assert out and "bin/open-clean" in out["permissionDecisionReason"]


def test_background_reason_names_timeout_and_long_job_routes():
    reason = run("sleep 5 &")["permissionDecisionReason"]
    assert "7200000" in reason and "bin/ade-sched" in reason


# zsh reads `$NAME:x` as a history modifier (2026-11-21: `$C:refs/heads/x` pushed `<sha>efs/heads/x`). Every case below is one
# rule branch of `zsh_modifier_word`, probed against /bin/zsh -f; each is its own command, so a mutant that drops one branch
# fails exactly the cases that need it (PR 909 review L4: packed commands let one surviving match satisfy a whole case).
def _assert_zsh_modifier_denied(command):
    out = run(command)
    assert out and out["permissionDecision"] == "deny", command
    assert "${NAME}:" in out["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "C=abc1234; git push origin $C:refs/heads/ci/x",
    'git show "$h:c..."',
    "scp $HOST:tmp/x .",                    # `$HOST:t` strips to the tail; `:path` is NOT a modifier (p is not applied)
    "docker pull $IMG:latest",              # `:l`
    "docker tag x $IMG:frontend",           # `:fr` (f is a repeat prefix, then r)
    "echo ok; echo \"a $x:t\" 'b'",
    "cat <<EOF >/dev/null\nplain\nEOF\necho $C:r",
])
def test_zsh_history_modifier_on_bare_variable_is_denied(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("letter", list("aAcehlPqQrstu"))
def test_zsh_modifier_each_letter_is_denied(letter):
    _assert_zsh_modifier_denied(f"echo $C:{letter}" + ("/a/b/" if letter == "s" else ""))


def test_zsh_modifier_ampersand_is_denied_in_double_quotes():
    _assert_zsh_modifier_denied('echo "$C:&"')            # unquoted `&` is the background operator (denied anyway)


@pytest.mark.parametrize("command", [
    "echo $@:t", "echo $*:t", "echo $#:t", "echo $?:t", "echo $$:t", "echo $!:t", "echo $-:t",   # special parameters
    "echo $1:h", "echo $0:t", "echo $10:h",                                                       # positionals
])
def test_zsh_modifier_special_parameters_and_positionals_are_denied(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [
    "echo $C:gr", "echo $C:wr", "echo $C:fr", "echo $C:Fr", "echo $C:gwr", "echo $C:fgr", "echo $C:F:2:r", "echo $C:F::r",
    "echo $C:F:2:fr", "echo $C:gs/a/b/", "echo $C:s/a/b/ $C:s:x:y:",
    "echo $C:W:x:r", "echo $C:W:/:t", "echo $C:F:1:W:x:t",                    # W:sep: and F:expr: take an argument
    "echo $C:F/2/r", "echo $C:F,2,r", "echo $C:F{2}r", "echo $C:F[2]r", "echo $C:W/x/r", "echo $C:W,x,t", "echo $C:W[x]t",
    "echo $C:W(x)t",
])
def test_zsh_modifier_prefixes_f_g_w_and_F_are_denied(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [                 # zsh reads the character after F or W as the delimiter (PR 918 review L-A)
    "echo $C:F-2-r", "echo $C:F.2.r", "echo $C:F_2_r", "echo $C:F@2@r", "echo $C:F%2%r", "echo $C:F=2=r", "echo $C:F+2+r",
    "echo $C:Fx2xr", "echo $C:W.x.t", "echo $C:Wrxrt", "echo $C:Wxxt", "echo $C:F323r", "echo $C:F<2>r", "echo $C:W<x>t",
    "echo $C:F)2)r", "echo $C:F]2]r", "echo $C:F}2}r", "echo $C:F>2>r",         # a closing bracket is an ordinary delimiter
    "echo \"$C:F|2|r\"", "echo \"$C:F;2;r\"", "echo \"$C:F#2#r\"", "echo \"$C:F!2!r\"", "echo \"$C:F*2*r\"",
    "echo $C:F-1-W.x.t", "echo $C:FW.x.t", "echo $C:Fre",                       # prefixes chain; `F` with no closer is bare
])
def test_zsh_modifier_any_delimiter_after_f_and_w_is_denied(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [
    "echo $C[1]:r", "echo $C[1,3]:u", "echo $C[-1]:l", "echo $C[(r)B]:r", "echo $@[1]:t", 'echo "$C[1]:r"',
    "echo $=C:t", "echo $~C:t", "echo $^C:t", "echo $^^C:t", "echo $+C:t", "echo $#C:t",
])
def test_zsh_modifier_subscripts_and_parameter_flags_are_denied(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [
    'echo "$C:r"',                                   # double quotes expand it too
    'echo "it\'s" $C:r',                             # an apostrophe inside double quotes is not a quote
    'echo "a # $C:r"',                               # `#` inside double quotes is not a comment
    "echo $'it\\'s' $C:r",                           # ANSI-C string: `\'` does not end it, the next `$C:r` is live
    "echo \\' $C:r",                                 # an escaped apostrophe opens no quote
    "echo a#b $C:r",                                 # `#` inside a word is not a comment
    "echo a # c\necho $C:r",                         # a comment ends at the newline
    "echo \\\\$C:r",                                 # `\\` is an escaped backslash, the `$C:r` is live
    "echo $$$C:r",                                   # `$$` (pid) then a live `$C:r`
    "echo 'a' $C:r 'b'",
    "echo \\\"$C:r\\\" | cat",                   # `\"` is an escaped quote: the `$C:r` is outside any quote
    "echo \"`echo \\\"it's\\\" $C:r`\"",               # backtick body in double quotes: `\"` unescapes to a real double quote
    "echo $C:r # not this one",
])
def test_zsh_modifier_quote_and_comment_tracking_denies_live_text(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [
    "cat <<EOF\n$C:r\nEOF",                          # an unquoted heredoc body is expanded by the shell (PR 909 review L1)
    "cat <<-EOF\n\t$C:r\n\tEOF",
    "bash <<EOF\ngit push origin $C:refs/heads/x\nEOF",
    "ssh host <<EOF\ngit push origin $C:refs/heads/x\nEOF",
    "cat <<EOF\n'$C:r' \"$C:r\"\nEOF",               # quotes are literal in a body
    "cat <<EOF\n# $C:r\nEOF",                        # and so is `#`
    "cat <<EOF\n'$C:r'\nEOF",                        # a single-quoted `$C:r` in a body is still expanded
    "cat <<EOF\na \"b $C:t\nEOF",
    "cat <<EOF\n\\\\$C:r\nEOF",                      # `\\` then a live `$C:r`
    "cat <<A <<B\n$C:r\nA\n$C:t\nB",
    "cat <<A <<'B'\n$C:r\nA\nplain\nB",
    "cat <<'A' <<B\nplain\nA\n$C:t\nB",
    "cat <<EOF\n$(echo $C:r)\nEOF",                  # `$(...)` in a body runs
    "cat <<EOF\nplain\nEOF\necho $C:r",
])
def test_zsh_modifier_in_unquoted_heredoc_body_is_denied(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [
    'echo "$(echo "it\'s")" $C:r',                   # nested quotes: the inner apostrophe is inside a real double quote (L3)
    'echo "$(echo "x $C:r")"',
    "echo \"a `echo \"it's\"` $C:r\"",
    "echo \"a `echo \\$C:r` b\"",                    # backtick body: `\$` is a live `$`
    "echo $(echo $C:r)",
    'echo "$(echo "$(echo $C:r)")"',
    "echo \"$((1+2)) $C:r\"",
    "echo $(( ${#C} + 1 )) $C:r",
])
def test_zsh_modifier_follows_command_substitution_inside_double_quotes(command):
    _assert_zsh_modifier_denied(command)


@pytest.mark.parametrize("command", [
    "git push origin ${C}:refs/heads/x",
    "echo '$C:r'",
    "echo ${C:-def} ${C:t} ${C:1:2}",
    "echo $C/:r",
    'echo "$C" :r',
    "echo $C:",
    "echo $C::x $C:/y $C:-x $C:x $C:p $C:S $C:1 $a:b:c",
    "echo $C:f $C:F $C:ff $C:g $C:gp $C:Fx $C:FZ $C:F:r $C:F:2 $C:fx",    # a prefix with no modifier after it is plain
    "echo $C:Fxt $C:F2t $C:Wr $C:W:x $C:W:x: $C:g:o:r $C:g:e:r",
    "echo $C:Feature $C:Ftest $C:F-2- $C:Wxx $C:F(2(r $C:W(x]t $C:F[2}r",       # `e`/`t` is a delimiter whose closer is followed by no modifier
    "echo \\$C:r",
    "echo \"${C}:r\" \"x:$C\"",
    "echo $PATH:/usr/bin $HOST:8080 scp $HOST:path .",
    "echo ok # $C:r",
    "echo x;# $C:r",                                 # `#` starts a comment at the start, after whitespace and after `; & | (`
    "# $C:r\necho a",
    "echo a\n# $C:r\necho b",
    "echo a &&# $C:r\necho b",
    "echo a |# $C:r\ncat",
    "(# $C:r\necho a)",
    "echo $$C:r",                                    # `$$` is the pid; `C:r` after it is plain text
    "echo ${C}[1]:r $1[1]:r $C[1]x:r",               # `${C}` braces end the name; `$1[1]` is a glob; text sits before `:r`
    "echo $C[1]",
    "cat <<'EOF'\n$C:r\nEOF",
    'cat <<"EOF"\n$C:r\nEOF',
    "cat <<'EOF' > f\ngit push origin $C:refs/heads/x\nEOF",
    "cat <<EOF\n\\$C:r\nEOF",                        # an escaped `$` in an unquoted body is literal
    "cat <<EOF\n${C}:r $C: $C/:r\nEOF",
    "cat <<EOF\n$(echo '$C:r')\nEOF",                # a single quote inside `$(...)` in a body is a real quote
    "cat <<EOF\n`echo '$C:r'`\nEOF",
    "cat <<'A' <<'B'\n$C:r\nA\n$C:t\nB",
    "echo $'\\' $C:r'",                              # ANSI-C string holds `\'` and the `$C:r`
    "echo $'$C:r'",
    'echo "$(echo \'$C:r\')"',                       # single quotes inside `$(...)` inside double quotes are real (L3)
    'echo "`echo \'$C:r\'`"',
    'echo "$(echo "$(echo \'$C:r\')")"',
    "echo \"a `echo '$C:r'` b\"",
    'cat <<EOF\n"`echo \\"\'$C:r\'\\"`"\nEOF',                    # in a heredoc body `"` is literal: this `$C:r` stays inside single quotes (L-B)
])
def test_zsh_modifier_lookalikes_and_safe_forms_pass(command):
    assert not denied(command), command


@pytest.mark.parametrize("command", [
    "echo " + "$(" * 5000,
    "echo " + "$(echo " * 200 + "$C:r",
    "echo \"" + "`" * 5001,
    "echo " + "$" * 20000 + ":r",
    "echo '" + "\\" * 10001,
    "cat <<EOF\n" + "$(" * 3000 + "\nEOF",
    "echo " + "$(echo $C) " * 3000,
    "echo " + '$(echo "$(" ) ' * 500,
])
def test_zsh_modifier_scan_survives_pathological_input(command):
    run(command)                                      # `run` asserts exit 0 and a 30 s ceiling; the verdict may be either


def test_zsh_modifier_scan_is_linear_on_unbalanced_substitutions_in_quotes():
    """PR 918 review M-A: an unbalanced `$(` inside double quotes, repeated in sibling `$(...)`, made `_closing_paren` read to
    the end of the command each time (quadratic: 68 s at 140 KB, past the 60 s hook timeout, so the gate failed open)."""
    command = "echo " + '$(echo "$(" ) ' * 10000      # about 140 KB
    assert len(command) > 130_000
    run_linear(5, command)                                # the zsh modifier scan must stay linear


@pytest.mark.parametrize("command", [
    "echo " + "$C:F<" * 40000,                        # an opener with no closer: each `$` used to scan to the end of its word (PR 918 review M-B)
    "echo \"" + "$C:F(" * 40000 + "\"",
    "echo " + "$C:F[" * 40000,
    "echo " + "$C:F{" * 40000,
    "echo " + "$C:W<" * 40000,
    "echo " + "$C[" * 70000,                          # a subscript with no `]` scanned to the end of the line
    "echo " + "$C:W." * 40000,
    "echo " + "$C:F." * 40000,
    "echo $C:" + "Ff$C:f" * 34000 + "; git push origin $C:refs/heads/x",   # the prefix chain: each `$` chained to the end of the word (r3 M-1)
    "echo $C:" + "Wf$C:f" * 34000,
], ids=["F<", "F(", "F[", "F{", "W<", "C[", "W.", "F.", "Ff-chain", "Wf-chain"])
def test_zsh_modifier_regex_is_linear_on_unclosed_delimiters_and_subscripts(command):
    assert len(command) >= 195_000
    run_linear(5, command)                                # the zsh modifier regex must stay linear


@pytest.mark.parametrize("command, denies", [          # an argument or subscript longer than 256 characters is not followed (accepted limit)
    ("echo $C:F<" + "a" * 256 + ">r", True), ("echo $C:F<" + "a" * 257 + ">r", False),
    ("echo $C:F-" + "a" * 256 + "-r", True), ("echo $C:F-" + "a" * 257 + "-r", False),
    ("echo $C[" + "a" * 256 + "]:r", True), ("echo $C[" + "a" * 257 + "]:r", False),
])
def test_zsh_modifier_argument_and_subscript_cap_is_256_characters(command, denies):
    assert denied(command) is denies


@pytest.mark.parametrize("command, denies", [          # more than 8 prefix items before the modifier letter are not followed (accepted limit)
    ("echo $C:" + "f" * 8 + "r", True), ("echo $C:" + "f" * 9 + "r", False),
    ("echo $C:" + "g" * 7 + "F:2:r", True), ("echo $C:" + "fg" * 4 + "r", True),
])
def test_zsh_modifier_prefix_chain_cap_is_8_items(command, denies):
    assert denied(command) is denies


def _budget_env(seconds):
    return dict(os.environ, BASH_HABITS_GATE_BUDGET=str(seconds))


def test_deep_unclosed_and_nested_arithmetic_finishes_in_linear_time():
    """Carried #113: `$((` x 2000 used to scan quadratically (>60 s) and hit the time budget; it must finish well under 1 s."""
    for command, expect_deny in [
        ("echo " + "$((" * 2000, False),
        ("echo " + "$((" * 2000 + "))" * 2000, False),
        ("echo " + "$((" * 2000 + ")" * 2000, False),
        ("echo " + "$((1 + " * 1000 + "0" + "))" * 1000, False),
        ("echo " + "$((" * 500 + "$(gh pr checks 1 --watch)", True),
        ("echo " + "$((" * 500 + "$(gh pr checks 1 --watch)" + "))" * 500, True),
    ]:
        out = run_linear(1.5, command)
        if expect_deny:
            assert out and out["permissionDecision"] == "deny", out
        else:
            assert out is None, out


def test_closing_paren_nested_arithmetic_does_not_peek_past_limit():
    """Adversary LOW-1: with `limit < len(text)`, nested `$((` must not treat `text[limit] == ')'` as closing arithmetic."""
    mod = _load_hook()
    mod._closing_paren_table.cache_clear()
    # Inside outer `$(`: nested `$((1)` ends at index 8; index 9 is `)` right at `limit=9`.
    # Without peeking past `limit`, the inner `$((` is NOT arithmetic, so its `(` opens depth 2 and never closes before limit.
    text = "$($((1)))"
    assert mod._closing_paren(text, 2, False, limit=7) == 7
    assert not mod._is_arithmetic_expansion(text, 2, limit=7)


def _write_slow_hook_driver(tmp_path):
    driver = tmp_path / "slow_hook_driver.py"
    driver.write_text(
        "import importlib.util, sys, time\n"
        f"spec = importlib.util.spec_from_file_location('bhg_slow', {str(HOOK)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "mod.check = lambda cmd: time.sleep(60)\n"
        "mod.main()\n")
    return driver


def test_gate_fails_closed_when_it_exceeds_its_time_budget(tmp_path):
    """When check() outruns the budget, the hook must still end in a fail-closed deny fast (backstop kept after #113)."""
    driver = _write_slow_hook_driver(tmp_path)
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo hi"}})
    started = time.monotonic()
    r = subprocess.run([sys.executable, str(driver)], input=payload,
                       capture_output=True, text=True, timeout=30, env=_budget_env(1))
    elapsed = time.monotonic() - started
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out and out["permissionDecision"] == "deny", out
    assert "time budget" in out["permissionDecisionReason"] and "split or simplify" in out["permissionDecisionReason"]
    assert 0.8 < elapsed < 15, elapsed


def test_time_budget_deny_works_for_the_cursor_and_codex_forms_too(tmp_path):
    driver = _write_slow_hook_driver(tmp_path)
    cursor = subprocess.run([sys.executable, str(driver), "--cursor"], input=json.dumps({"command": "echo hi"}),
                            capture_output=True, text=True, timeout=30, env=_budget_env(1))
    assert cursor.returncode == 0 and json.loads(cursor.stdout)["permission"] == "deny"
    codex = subprocess.run([sys.executable, str(driver), "--codex"],
                           input=json.dumps({"tool_name": "shell", "tool_input": {"command": "echo hi"}}),
                           capture_output=True, text=True, timeout=30, env=_budget_env(1))
    assert codex.returncode == 2 and "time budget" in codex.stderr


@pytest.mark.parametrize("value", ["", "0", "-3", "abc", "nan", "-inf", "inf", "1e400", "1e12"])
def test_an_unusable_budget_value_falls_back_to_the_default(value):
    """`inf`, `1e400` and `1e12` used to crash the parent on every call (OverflowError in `select`): a crash lets the command run."""
    assert run("git status", env=_budget_env(value)) is None
    out = run("git push origin $C:refs/heads/x", env=_budget_env(value))
    assert out and out["permissionDecision"] == "deny" and "time budget" not in out["permissionDecisionReason"]


def _load_hook():
    from importlib import util
    spec = util.spec_from_file_location("bhg_budget", HOOK)
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("value,expected", [
    ("", 20.0), ("0", 20.0), ("-3", 20.0), ("abc", 20.0), ("nan", 20.0), ("-inf", 20.0),
    ("0.5", 0.5), ("30", 30.0), ("45", 45.0), ("46", 45.0), ("100", 45.0), ("1e12", 45.0), ("inf", 45.0), ("1e400", 45.0),
])
def test_the_budget_is_clamped_below_the_hook_timeout(monkeypatch, value, expected):
    """A large value must not move the deadline past the old 60 s hook timeout (that would bring back the old fail-open)."""
    monkeypatch.setenv("BASH_HABITS_GATE_BUDGET", value)
    mod = _load_hook()
    assert mod._budget() == expected
    assert mod.BUDGET_MAX < 60


def test_a_budget_above_the_clamp_still_times_out_at_the_clamp_not_later(monkeypatch):
    monkeypatch.setenv("BASH_HABITS_GATE_BUDGET", "1e12")
    mod = _load_hook()
    monkeypatch.setattr(mod, "BUDGET_MAX", 1.0)           # keep the test fast: the clamp is what decides the deadline
    monkeypatch.setattr(mod, "check", lambda cmd: time.sleep(60))
    started = time.monotonic()
    reason, _ = mod.check_within_budget("echo x")
    assert reason and "time budget" in reason and time.monotonic() - started < 10


def test_the_forked_child_ends_itself_when_the_hook_parent_is_killed(tmp_path):
    """The hook parent can be killed from outside (a user interrupt, a shorter hook timeout in another TUI): the child it forked
    must not keep scanning as an orphan (adversary PR 918 r4 L-2). It arms SIGALRM at its default action: budget + 2 s."""
    import signal
    pidfile = tmp_path / "child.pid"
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import importlib.util, os, time\n"
        f"spec = importlib.util.spec_from_file_location('bhg', {str(HOOK)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "def slow(cmd):\n"
        f"    open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        "    time.sleep(120)\n"
        "mod.check = slow\n"
        "mod.check_within_budget('echo x')\n")
    parent = subprocess.Popen([sys.executable, str(driver)], env=_budget_env(3))
    child = None
    try:
        end = time.monotonic() + 10
        while time.monotonic() < end and not (pidfile.exists() and pidfile.read_text().strip()):
            time.sleep(0.02)
        child = int(pidfile.read_text())
        os.kill(parent.pid, signal.SIGKILL)               # killed well before its own 3 s deadline: nothing reaps the child
        parent.wait(timeout=10)

        def alive():
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                return False
            return True
        end = time.monotonic() + 15                       # alarm: ceil(3) + 2 = 5 s
        while alive() and time.monotonic() < end:
            time.sleep(0.1)
        assert not alive(), "the orphaned child is still running"
    finally:
        if parent.poll() is None:
            parent.kill()
        if child:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_a_child_killed_by_its_own_alarm_before_the_parents_deadline_is_denied_not_raised(monkeypatch):
    """A delayed parent (load, a stopped hook, a clock jump) can see the child's SIGALRM fire before its own deadline: the
    parent used to raise RuntimeError (hook exit 1, the command runs unchecked); it must deny (adversary PR 926 LOW-1)."""
    monkeypatch.setenv("BASH_HABITS_GATE_BUDGET", "3")
    mod = _load_hook()
    monkeypatch.setattr(mod, "CHILD_GRACE", -2)            # the alarm (ceil(3) - 2 = 1 s) fires well before the parent's 3 s deadline
    monkeypatch.setattr(mod, "check", lambda cmd: time.sleep(60))
    started = time.monotonic()
    reason, warn = mod.check_within_budget("echo x")
    assert reason and "time budget" in reason and warn is None
    assert time.monotonic() - started < 2.9                 # the child's alarm ended it, not the parent's deadline


def test_a_child_that_dies_without_a_result_is_denied_not_raised(monkeypatch):
    monkeypatch.setenv("BASH_HABITS_GATE_BUDGET", "5")
    mod = _load_hook()
    monkeypatch.setattr(mod, "check", lambda cmd: os._exit(3))
    reason, warn = mod.check_within_budget("echo x")
    assert reason and "could not finish checking" in reason and warn is None


@pytest.mark.parametrize("fork_is", ["missing", "failing"])
def test_without_a_usable_fork_the_check_error_still_passes_the_command_on_and_no_fd_leaks(monkeypatch, fork_is):
    """The in-process fallback keeps main()'s old guard (a scan error passes the command on, exit 0) and closes the pipe."""
    import re
    mod = _load_hook()
    pipes = []
    real_pipe = os.pipe

    def spy_pipe():
        fds = real_pipe()
        pipes.append(fds)
        return fds
    monkeypatch.setattr(mod.os, "pipe", spy_pipe)
    if fork_is == "missing":
        monkeypatch.delattr(mod.os, "fork")
    else:
        def no_fork():
            raise OSError("EAGAIN")
        monkeypatch.setattr(mod.os, "fork", no_fork)

    def broken(cmd):
        raise re.error("boom")
    monkeypatch.setattr(mod, "check", broken)
    assert mod.check_within_budget("echo x") == (None, None)
    for fds in pipes:
        for fd in fds:
            with pytest.raises(OSError):
                os.fstat(fd)                              # both ends are closed
    assert bool(pipes) is (fork_is == "failing")


@pytest.mark.parametrize("command, needle", [
    ("while true; do sleep 45; gh run list --workflow probe; done", "gh run list"),
    ("for i in 1 2 3; do gh run view 12345 --json status; sleep 30; done", "gh run view"),
    ("while true; do gh -R djbclark/PalmChord pr checks 1; sleep 15s; done", "gh pr checks"),
    ("until gh pr view 12 --json state; do sleep 0.5; done", "gh pr view"),
    ("while sleep 10; do gh run list -R djbclark/PalmChord; done", "gh run list"),
    ("bash -c 'while true; do sleep 20; gh run view 99; done'", "gh run view"),
    ('while true; do sleep "45"; gh run list; done', "gh run list"),
    ("while true; do gsleep 0.5m; gh run list; done", "gh run list"),
    ("while true; do gh api repos/djbclark/PalmChord/actions/runs; sleep 5; done", "gh api"),
    ("bash <<'EOF'\nwhile true; do sleep 10; gh run list; done\nEOF", "gh run list"),
])
def test_gh_sub60s_poll_loop_warns(command, needle):
    out = run(command)
    assert out is not None, command
    assert out.get("permissionDecision") is None, out
    ctx = out.get("additionalContext", "")
    assert needle in ctx and "gh-pr-wait" in ctx and "draft PR" in ctx, ctx


@pytest.mark.parametrize("command", [
    "while true; do sleep 60; gh run list --workflow probe; done",
    "while true; do sleep 120; gh run view 12345; done",
    "while true; do sleep 2m; gh pr checks 12; done",
    "while true; do sleep 1h; gh pr view 12; done",
    "gh run list --workflow probe",
    "sleep 10; gh run view 12345",
    "while true; do sleep 5; echo ok; done",
    "echo 'while true; do sleep 10; gh run list; done'",
    "cat <<'EOF'\nwhile true; do sleep 10; gh run list; done\nEOF",
])
def test_gh_poll_loop_allowed_cases_do_not_warn(command):
    out = run(command)
    assert out is None or "Sub-60 s polling loop" not in out.get("additionalContext", ""), (command, out)


WORKER_RUN_DENY = [
    'ade-worker-run --lead L --slice s -- --provider codex/gpt-6.2-sol --no-wait "check `foo` now"',
    '/Users/djbclark/src/djbclark-ade/bin/ade-worker-run --lead L --slice s -- --no-wait "run $(date)"',
    'env -u FOO ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'env -i ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'sudo -n ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'sudo -D /tmp/echo ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'sudo --chdir /tmp/echo ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'ssh -S /tmp/ssh-ctl/echo host ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'env -u git ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'env -C /tmp/paseo ade-worker-run --lead L --slice s -- --no-wait "`cmd`"',
    'A=1 ade-worker-run --lead L --slice s -- --no-wait "brief with $(whoami)"',
    'timeout 60 ade-worker-run --lead L --slice s -- --no-wait "see `paseo plugin install`"',
    'out=$(ade-worker-run --lead L --slice s -- --no-wait "check `foo`")',
]


@pytest.mark.parametrize("command", WORKER_RUN_DENY)
def test_worker_run_backtick_or_dollar_paren_in_double_quotes_is_denied(command):
    assert denied(command), command
    reason = run(command)["permissionDecisionReason"]
    assert "BEFORE ade-worker-run starts" in reason and "--brief-file" in reason


@pytest.mark.parametrize("command", [
    'env -u git paseo send ab "`x`"',
    'env -C /tmp/paseo paseo send ab "`x`"',
    'env -i paseo send ab "`x`"',
    'sudo -n paseo send ab "$(date)"',
    'sudo -u cat paseo send ab "$(date)"',
    'sudo -D /tmp/echo paseo send ab "$(date)"',
    'sudo --chdir /tmp/echo paseo send ab "$(date)"',
    'ssh -S /tmp/ssh-ctl/echo host paseo send ab "$(date)"',
])
def test_wrapped_send_with_inert_option_operand_still_denied(command):
    assert denied(command), command
    assert "BEFORE paseo starts" in run(command)["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "ade-worker-run --lead L --slice s -- --no-wait 'check `foo` and $(bar)'",
    'ade-worker-run --lead L --slice s --brief-file /tmp/b.md -- --no-wait',
    'ade-worker-run --lead L --slice s -- --no-wait "plain brief with $VAR and $((2+2))"',
    'ade-worker-run --lead L --slice s -- --no-wait "escaped \\`foo\\` and \\$(bar)"',
    'echo ade-worker-run --lead L -- --no-wait "`foo`"',
    "env printf '%s\\n' ade-worker-run \"$(date)\"",
    'env paseo run --provider codex/gpt-6.2-sol --no-wait ade-worker-run "$(date)"',
    "cat <<'EOF'\nade-worker-run --lead L -- --no-wait \"`foo`\"\nEOF",
])
def test_worker_run_safe_forms_pass(command):
    assert not denied(command), command


@pytest.mark.parametrize("command", ["sed -i 's/a/b/' f", "sed -i.bak -n p f", "sed -n -e 's/-i/x/' f", "sed -n \"s/$a/b/p\" f"])
def test_plain_in_place_and_quoted_dash_i_text_are_still_rewritten(command, gsed_path):
    out = rewritten(command, gsed_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "g" + command


# ---------------------------------------------------------------------------------------------------------------------
# PR 2: other refusals of non-modern tools (rule 3 GNU-only option, rule 6 bare open: rewritten; rule 4 recursive grep:
# never rewritten, only a corrected `rg` command in the deny text). Model: the sed -> gsed rewrite above.
# ---------------------------------------------------------------------------------------------------------------------
G_DIR_ENV = "BASH_HABITS_GATE_G_TOOLS_DIR"            # explicit directory the gate looks the g-tools up in (tests only): PATH stays whole
OC_ENV = "BASH_HABITS_GATE_OPEN_CLEAN"                # explicit open-clean path (tests only)
_OC_DIR = tempfile.mkdtemp(prefix="bhg-oc-")           # no space in it, whatever the checkout path is
OPEN_CLEAN = os.path.join(_OC_DIR, "open-clean")
Path(OPEN_CLEAN).write_text("#!/bin/sh\nexit 0\n")
Path(OPEN_CLEAN).chmod(0o755)
atexit.register(shutil.rmtree, _OC_DIR, True)
G_TOOLS = ("chmod chown cp mv rm mkdir touch ln wc cut tr du df stat date readlink realpath ls head tail xargs grep find "
           "sed").split()


@pytest.fixture
def gtools_path(tmp_path):
    """A PATH holding a g-prefixed stand-in for every GNU tool the rewrite may name, and one holding none."""
    with_dir = tmp_path / "gtools"
    with_dir.mkdir()
    for tool in G_TOOLS:
        (with_dir / f"g{tool}").write_text("#!/bin/sh\nexit 0\n")
        (with_dir / f"g{tool}").chmod(0o755)
    without = tmp_path / "nog"
    without.mkdir()
    return {"with": dict(os.environ, **{G_DIR_ENV: str(with_dir), OC_ENV: OPEN_CLEAN}),
            "without": dict(os.environ, **{G_DIR_ENV: str(without), OC_ENV: OPEN_CLEAN}), "dir": str(with_dir)}


def without_oc_override(env):
    return {k: v for k, v in env.items() if k != OC_ENV}


def run_hook(command, env, mode="--claude", hook=HOOK, cwd=None):
    payload = {"command": command} if mode == "--cursor" else {"tool_name": "Bash", "tool_input": {"command": command}}
    if cwd:
        payload["cwd"] = cwd
    return subprocess.run([sys.executable, str(hook), mode], input=json.dumps(payload), capture_output=True, text=True,
                          timeout=30, env=env, check=False)


def hook_result(r):
    """Same shape as `rewritten`: the hookSpecificOutput dict, the deny reason string, or None."""
    assert r.returncode == 0, r.stderr
    if not r.stdout.strip():
        return None
    out = json.loads(r.stdout)["hookSpecificOutput"]
    return out["permissionDecisionReason"] if out.get("permissionDecision") == "deny" else out


@pytest.mark.parametrize("command, expected", [
    ("chmod --reference=a b", "gchmod --reference=a b"),
    ('chmod --reference="$F" "$T"; mv -f "$T" "$F"', 'gchmod --reference="$F" "$T"; mv -f "$T" "$F"'),   # only the stage that trips
    ("chmod 755 f; chmod --reference=a b", "chmod 755 f; gchmod --reference=a b"),
    ("chmod --reference=a b; chmod --reference=c d", "gchmod --reference=a b; gchmod --reference=c d"),
    ("ls --time-style=long-iso -l", "gls --time-style=long-iso -l"),
    ("head -n -5 f", "ghead -n -5 f"),
    ("date -d yesterday +%F", "gdate -d yesterday +%F"),
    ("x=$(date --date='2 days ago' +%F)", "x=$(gdate --date='2 days ago' +%F)"),
    ("cp -t d a b", "gcp -t d a b"),
    ("mv -t d a", "gmv -t d a"),
    ("FOO=1 cp --archive a b", "FOO=1 gcp --archive a b"),
    ("time chmod --reference=a b", "time gchmod --reference=a b"),
    ("echo a && cd x && stat -c %a f", "echo a && cd x && gstat -c %a f"),
    ("find . -printf '%p\\n' | head -3", "gfind . -printf '%p\\n' | head -3"),
    ("git log | grep -P x", "git log | ggrep -P x"),
    ("ls | xargs -d '\\n' rm", "ls | gxargs -d '\\n' rm"),                       # the xargs word itself trips
    ("cmd | xargs -0 cp --parents -t d", "cmd | xargs -0 gcp --parents -t d"),     # the tool xargs runs trips
    ("ls | xargs -n1 chmod --reference=a", "ls | xargs -n1 gchmod --reference=a"),
    ("xargs -0 -i cp --parents {} d", "gxargs -0 -i gcp --parents {} d"),          # both trip: both are rewritten
    ("cat <<'EOF' > f\nchmod --reference=a b\nEOF\nchmod --reference=a b", "cat <<'EOF' > f\nchmod --reference=a b\nEOF\ngchmod --reference=a b"),
    ("echo 'chmod --reference=x' && chmod --reference=a b", "echo 'chmod --reference=x' && gchmod --reference=a b"),
    ("sed -n 1p f; chmod --reference=a b", "gsed -n 1p f; gchmod --reference=a b"),   # two rewritable rules: one combined command
    ("chmod --reference=a b; open x", f"gchmod --reference=a b; {OPEN_CLEAN} x"),
])
def test_gnu_only_option_is_rewritten_to_the_g_tool(command, expected, gtools_path):
    out = rewritten(command, gtools_path["with"], {"timeout": 5000, "description": "d"})
    assert isinstance(out, dict), out
    assert out["updatedInput"] == {"command": expected, "timeout": 5000, "description": "d"}
    assert "permissionDecision" not in out          # no allow: the normal permission rules and prompts still apply
    assert "next time" in out["additionalContext"]


@pytest.mark.parametrize("command", [
    "/bin/chmod --reference=a b",                         # explicit path: a deliberate BSD call
    "/usr/bin/date -d yesterday",
    "gchmod --reference=a b",
    "echo chmod --reference=a b",                         # arguments
    "echo 'chmod --reference=a b'",
    "echo \"date -d x\"",
    "rg -n 'cp -t' docs/",
    "git log --grep=chmod",
    "chmod 755 f; ls -l; head -n 5 f; date +%F",          # no GNU-only option
    "chmod --help; date --version",                       # usage probes
    "cat <<'EOF' > f\nchmod --reference=a b\nEOF",        # heredoc body
    "ls  # chmod --reference=a b",
])
def test_gnu_rewrite_leaves_arguments_quotes_and_explicit_paths_alone(command, gtools_path):
    assert rewritten(command, gtools_path["with"]) is None


@pytest.mark.parametrize("command, marker", [
    ("chmod --reference=a b | tail -2 && echo ok", "tail"),             # filter status read as the command's
    ("chmod --reference=a b; grep -r x .", "rg -n -l"),                 # recursive grep: never rewritten, its denial wins
    ("chmod --reference=a b &", "gchmod"),                              # background `&`
    ("ls --time-style=x; ggrep -rn y d", "rg"),
])
def test_gnu_mixed_with_another_denied_rule_is_denied_not_rewritten(command, marker, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str), out                      # a deny reason, no updatedInput
    assert "NOTHING in this command ran" in out and marker in out
    assert "Also use the GNU tool" in out


@pytest.mark.parametrize("command, corrected, package", [
    ("chmod --reference=a b", "gchmod --reference=a b", "coreutils"),
    ("echo a; date -d yesterday", "echo a; gdate -d yesterday", "coreutils"),
    ("ls | xargs -d x rm", "ls | gxargs -d x rm", "findutils"),
    ("find . -printf x", "gfind . -printf x", "findutils"),
    ("git log | grep -P x", "git log | ggrep -P x", "grep"),
])
def test_gnu_without_the_g_tool_denies_with_the_corrected_command(command, corrected, package, gtools_path):
    out = rewritten(command, gtools_path["without"])
    assert isinstance(out, str), out
    assert "NOTHING in this command ran" in out
    assert "Re-run this corrected command: " + corrected in out
    assert f"brew install {package}" in out


def test_gnu_one_missing_g_tool_denies_the_whole_command_not_half_of_it(gtools_path, tmp_path):
    only_chmod = tmp_path / "only"
    only_chmod.mkdir()
    (only_chmod / "gchmod").write_text("#!/bin/sh\nexit 0\n")
    (only_chmod / "gchmod").chmod(0o755)
    out = rewritten("chmod --reference=a b; date -d x", dict(os.environ, **{G_DIR_ENV: str(only_chmod)}))
    assert isinstance(out, str) and "Re-run this corrected command: gchmod --reference=a b; gdate -d x" in out and "coreutils" in out


def test_gnu_under_sudo_is_denied_with_the_corrected_command(gtools_path):
    out = rewritten("sudo chmod --reference=a b", gtools_path["with"])
    assert isinstance(out, str)
    assert f"Re-run this corrected command: sudo {gtools_path['dir']}/gchmod --reference=a b" in out     # root's PATH has no Homebrew


def test_gnu_after_a_path_assignment_is_denied_with_the_corrected_command(gtools_path):
    out = rewritten("PATH=/usr/bin:/bin chmod --reference=a b", gtools_path["with"])
    assert isinstance(out, str)
    assert f"Re-run this corrected command: PATH=/usr/bin:/bin {gtools_path['dir']}/gchmod --reference=a b" in out


@pytest.mark.parametrize("command", [
    "x=(chmod --reference=a b); chmod --reference=c d",         # array data next to a command
    "x=(\nchmod --reference=a b\n); echo done",
    "open() { :; }; open x",                                    # a function named open would call itself
    "x=(open a b); open c",
    "x=(one\nopen two\n); echo \"${x[@]}\"",                  # a later element: only the array span knows it is data
    "x=(one\nchmod --reference=a b\n); echo done",
])
def test_array_data_and_function_names_are_denied_not_rewritten(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out and "too complex to rewrite" in out, out


def test_gnu_huge_command_is_denied_not_scanned(gtools_path):
    out = rewritten("chmod --reference=a b; echo " + "x" * 100_100, gtools_path["with"])
    assert isinstance(out, str) and "too complex to rewrite" in out


@pytest.mark.parametrize("mode", ["--codex", "--cursor"])
@pytest.mark.parametrize("command, corrected", [
    ("chmod --reference=a b", "gchmod --reference=a b"),
    ("ls | xargs -d x rm", "ls | gxargs -d x rm"),
    ("open -a Foo", f"{OPEN_CLEAN} -a Foo"),
    ("sed -n 1p f; date -d x", "gsed -n 1p f; gdate -d x"),
])
def test_codex_and_cursor_deny_with_the_exact_corrected_command(mode, command, corrected, gtools_path):
    r = run_hook(command, gtools_path["with"], mode)
    message = r.stderr if mode == "--codex" else json.loads(r.stdout)["agent_message"]
    assert "Re-run this corrected command: " + corrected in message
    if mode == "--codex":
        assert r.returncode == 2 and r.stdout == ""


@pytest.mark.parametrize("command, corrected", [
    ("chmod --reference=a b", "gchmod --reference=a b"),
    ("open -a Foo", f"{OPEN_CLEAN} -a Foo"),
])
def test_gnu_and_open_in_a_worktree_isolated_subagent_are_denied_with_the_corrected_command(command, corrected, gtools_path):
    r = run_hook(command, gtools_path["with"], cwd="/x/.claude/worktrees/agent-1")
    out = hook_result(r)
    assert isinstance(out, str) and "Re-run this corrected command: " + corrected in out


@pytest.mark.parametrize("command, expected", [
    ("open -a Foo", f"{OPEN_CLEAN} -a Foo"),
    ("/usr/bin/open https://example.com", f"{OPEN_CLEAN} https://example.com"),
    ("cd /tmp && open .", f"cd /tmp && {OPEN_CLEAN} ."),
    ("make; open -R f", f"make; {OPEN_CLEAN} -R f"),
    ("echo go | open -f", f"echo go | {OPEN_CLEAN} -f"),
    ("FOO=1 open x", f"FOO=1 {OPEN_CLEAN} x"),
    ("env FOO=1 open x", f"env FOO=1 {OPEN_CLEAN} x"),
    ("time open x", f"time {OPEN_CLEAN} x"),
    ("ls | xargs -n 1 open", f"ls | xargs -n 1 {OPEN_CLEAN}"),
    ("timeout 5 open x", f"timeout 5 {OPEN_CLEAN} x"),
    ("x=$(open -g y)", f"x=$({OPEN_CLEAN} -g y)"),
    ("(open x)", f"({OPEN_CLEAN} x)"),
    ("echo 'open z' && open x", f"echo 'open z' && {OPEN_CLEAN} x"),
    ("sed -n 1p f; open x", f"gsed -n 1p f; {OPEN_CLEAN} x"),
    ("PATH=/usr/bin open x", f"PATH=/usr/bin {OPEN_CLEAN} x"),             # an absolute path needs no PATH
])
def test_bare_open_is_rewritten_to_open_clean(command, expected, gtools_path):
    out = rewritten(command, gtools_path["with"], {"timeout": 5000})
    assert isinstance(out, dict), out
    assert out["updatedInput"] == {"command": expected, "timeout": 5000}
    assert "permissionDecision" not in out
    assert "open-clean" in out["additionalContext"] and "next time" in out["additionalContext"]


@pytest.mark.parametrize("command", [
    "~/src/djbclark-ade/bin/open-clean -a Quicksilver",
    "open-clean https://example.com",
    "env -i HOME=$HOME PATH=/usr/bin /usr/bin/open -a X",
    "env -i open x",
    "env --ignore-environment open x",
    "sudo env -i open x",
    "xdg-open https://example.com",
    "opencode run x",
    "cat open; ls open",
    "rg -n open src/",
    "git open",
    "echo 'open -a X' > note.txt",
    "echo \"open x\"",
    "cat <<'EOF' > f\nopen -a X\nEOF",
    "ls  # open x later",
    "./open x",
    "man open",
])
def test_open_rewrite_leaves_scrubbed_quoted_and_argument_forms_alone(command, gtools_path):
    assert rewritten(command, gtools_path["with"]) is None


@pytest.mark.parametrize("command, marker", [
    ("open x; grep -r pat .", "rg -n -l"),
    ("open x | tail -2 && echo ok", "tail"),
    ("open x &", "bin/open-clean"),
])
def test_open_mixed_with_another_denied_rule_is_denied_not_rewritten(command, marker, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str), out
    assert "NOTHING in this command ran" in out and marker in out and "Also launch" in out


@pytest.mark.parametrize("command", ["chmod --reference=a b; echo ===", "open x; echo ==="])
def test_a_rule_that_is_not_fixable_wins_when_it_fires_first(command, gtools_path):
    out = rewritten(command, gtools_path["with"])         # the zsh `=` word check runs before the per-stage rules
    assert isinstance(out, str) and "===" in out and "NOTHING in this command ran" in out


def test_open_under_sudo_is_denied_with_the_corrected_command(gtools_path):
    out = rewritten("sudo open x", gtools_path["with"])
    assert isinstance(out, str) and f"Re-run this corrected command: sudo {OPEN_CLEAN} x" in out


def test_open_without_an_executable_open_clean_denies_with_the_home_path(gtools_path, tmp_path):
    """The hook finds bin/open-clean from its own realpath; a copy of the hook with no bin/ beside it has none."""
    fake = tmp_path / "repo" / "claude" / "hooks"
    fake.mkdir(parents=True)
    copy = fake / "bash_habits_gate.py"
    copy.write_text(HOOK.read_text())
    env = without_oc_override(gtools_path["with"])
    out = hook_result(run_hook("echo a; open -a Foo", env, hook=copy))
    assert isinstance(out, str)
    assert "Re-run this corrected command: echo a; ~/src/djbclark-ade/bin/open-clean -a Foo" in out
    (tmp_path / "repo" / "bin").mkdir()
    (tmp_path / "repo" / "bin" / "open-clean").write_text("#!/bin/sh\n")            # present but not executable
    out = hook_result(run_hook("open -a Foo", env, hook=copy))
    assert isinstance(out, str) and "Re-run this corrected command: ~/src/djbclark-ade/bin/open-clean -a Foo" in out
    (tmp_path / "repo" / "bin" / "open-clean").chmod(0o755)
    out = hook_result(run_hook("open -a Foo", env, hook=copy))
    assert isinstance(out, dict) and out["updatedInput"]["command"] == f"{tmp_path}/repo/bin/open-clean -a Foo"


# Rule 4: never rewritten; the deny text carries an exact `rg` command only when every flag has a proven rg equivalent.
@pytest.mark.parametrize("command, corrected", [
    ("grep -rn foo src", "rg -n foo src"),
    ("grep -rli 'foo bar' ~/src", "rg -li 'foo bar' ~/src"),
    ("grep -R pat dir", "rg --follow pat dir"),                       # -R follows symlinks; rg needs --follow for that
    ("grep -r -n -i pat src tests", "rg -n -i pat src tests"),
    ("grep -rE 'a|b' src", "rg 'a|b' src"),
    ("grep -rnw -- foo src", "rg -nw -- foo src"),
    ("grep --recursive --include='*.py' foo src", "rg -g '*.py' foo src"),
    ("grep -rn --include=*.py foo src", "rg -n -g '*.py' foo src"),
    ("grep -rn --exclude-dir=node_modules foo .", "rg -n -g '!node_modules/' foo ."),         # directory-only: a FILE of that name is still searched
    ("grep -r --exclude-dir='*.log' foo .", "rg -g '!*.log/' foo ."),
    ("grep -r --exclude-dir=\"a b\" foo .", "rg -g '!a b/' foo ."),
    ("ggrep -rL foo src", "rg --files-without-match foo src"),        # grep -L is files-without-match; rg -L means --follow
    ("grep -rh foo src", "rg --no-filename foo src"),                  # grep -h is no-filename; rg -h is help
    ("grep -rnH foo src", "rg -nH foo src"),
    ("fgrep -r foo src", "rg -F foo src"),
    ("/usr/bin/grep -rlc foo a b", "rg -lc foo a b"),
    ("grep -rn foo src 2>/dev/null", "rg -n foo src 2>/dev/null"),
    ("grep -rn foo src > out.txt", "rg -n foo src > out.txt"),
    ("grep -rn foo src 2>&1 | head", "rg -n foo src 2>&1"),
    ("cat x | grep -rl foo .", "rg -l foo ."),                          # the corrected command replaces the grep stage
    ("grep -rn \"$pat\" \"$dir\"/lib", "rg -n \"$pat\" \"$dir\"/lib"),
])
def test_recursive_grep_deny_carries_a_corrected_rg_command(command, corrected):
    out = run(command)
    assert out["permissionDecision"] == "deny"
    reason = out["permissionDecisionReason"]
    assert "Corrected grep stage: " + corrected in reason, reason
    assert "--hidden --no-ignore" in reason and "dialect" in reason
    assert "rg -n -l" in reason and "plocate" in reason                # the generic text stays


@pytest.mark.parametrize("command", [
    "grep -rA3 foo src",                      # context flags: not proven
    "grep -rn foo",                           # no path operand: grep -r and rg search different defaults
    "grep -r",                                # no pattern
    "grep -rP 'a(?=b)' src",
    "grep -r -e foo -e bar src",
    "grep -rf pats.txt src",
    "grep -rs foo src",
    "grep -rq foo src",
    "grep -rI foo src",
    "grep --dereference-recursive foo src",
    "grep -rn --include '*.py' foo src",      # separate-word form
    "grep -rn --color=always foo src",
    "sudo grep -rn foo src",                  # a prefix word: the stage cannot be replaced by a plain rg
    "FOO=1 grep -rn foo src",
    "xargs grep -rn foo",
    "echo $(grep -rn foo src)",               # a trailing `)` glued to a word
    "grep -rn --exclude-dir=$d foo src",      # an unquoted expansion in a glob
    "grep -rn --include='a'\"b\" foo src",    # a value that is not one plain word or one quoted string
    "grep -rn foo src &>out",                 # `&>` splits the stage: the redirection is not part of it
    "grep -rn foo src >",
    "grep -r \"-n\" foo src",                 # a quoted operand that is an option for grep and for rg alike
    "grep -rn foo src>out",
    "grep -rn --inc\"lude\"='*.py' foo src",
])
def test_recursive_grep_deny_keeps_the_generic_text_when_a_flag_is_not_proven(command):
    out = run(command)
    assert out["permissionDecision"] == "deny"
    reason = out["permissionDecisionReason"]
    assert "Corrected grep stage" not in reason, reason
    assert "rg -n -l" in reason and "plocate" in reason and "--hidden --no-ignore" in reason


def test_recursive_grep_is_never_rewritten_even_with_every_g_tool_present(gtools_path):
    for command in ("grep -rn foo src", "ggrep -rn foo src", "echo a; grep -r x ."):
        out = rewritten(command, gtools_path["with"])
        assert isinstance(out, str) and "NOTHING in this command ran" in out and "rg" in out


def test_recursive_grep_corrected_command_is_in_codex_and_cursor_messages(gtools_path):
    codex = run_hook("grep -rn foo src", gtools_path["with"], "--codex")
    assert codex.returncode == 2 and "Corrected grep stage: rg -n foo src" in codex.stderr
    cursor = json.loads(run_hook("grep -rn foo src", gtools_path["with"], "--cursor").stdout)
    assert "Corrected grep stage: rg -n foo src" in cursor["agent_message"]


def _load_rtk(monkeypatch, path_env):
    import importlib.util
    spec = importlib.util.spec_from_file_location("rtk_hook_parity", HOOK.parent / "rtk_hook.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for key in (G_DIR_ENV, OC_ENV):                  # monkeypatch undoes these; PATH is never touched
        monkeypatch.setenv(key, path_env[key])
    return mod


PARITY_COMMANDS = [
    "git status; chmod --reference=a b", "ls --time-style=long-iso", "head -n -5 f | tail -2", "ls | xargs -d x rm",
    "date -d yesterday", "chmod --reference=a b; chmod 755 c", "sed -n 1p f; chmod --reference=a b; open x",
    "open -a Foo", "/usr/bin/open https://x", "ls | xargs -n 1 open", "x=$(date --date=now +%F)",
    # the gate denies these (or rewrites nothing): rtk must leave them as they are
    "sudo chmod --reference=a b", "PATH=/usr/bin chmod --reference=a b", "sudo open x", "x=(chmod --reference=a b); ls",
    "chmod --reference=a b | tail -2 && echo ok", "chmod --reference=a b; grep -r x .", "open x &", "open x; echo ===",
    "grep -rn foo src", "/bin/chmod --reference=a b", "env -i open x", "echo 'open x'", "git status", "ls -l",
    "sed -i '' p f", "sed -n 1p f", "chmod --reference=a b; echo " + "x" * 100_100,
]


@pytest.mark.parametrize("command", PARITY_COMMANDS)
@pytest.mark.parametrize("which", ["with", "without"])
def test_rtk_hook_rewrites_exactly_what_the_gate_rewrites(command, which, gtools_path, monkeypatch):
    """Claude Code keeps one `updatedInput` when several PreToolUse hooks return one: rtk_hook must carry the gate's fixes,
    the same ones, and nothing else (a command the gate would deny stays as it was)."""
    mod = _load_rtk(monkeypatch, gtools_path[which])
    event = {"tool_name": "Bash", "tool_input": {"command": command, "timeout": 5}}
    ours = json.loads(mod._with_gate_fixes(event, json.dumps(event)))["tool_input"]
    gate = rewritten(command, gtools_path[which], {"timeout": 5})
    if isinstance(gate, dict) and "updatedInput" in gate:
        assert ours == gate["updatedInput"]
    else:
        assert ours == {"command": command, "timeout": 5}


def test_rtk_hook_with_the_gate_switched_off_changes_nothing(gtools_path, monkeypatch):
    mod = _load_rtk(monkeypatch, gtools_path["with"])
    monkeypatch.setenv("BASH_HABITS_GATE_OFF", "1")
    event = {"tool_name": "Bash", "tool_input": {"command": "chmod --reference=a b; open x"}}
    raw = json.dumps(event)                    # taken first: a rewrite changes `event` in place
    assert mod._with_gate_fixes(event, raw) == raw


@pytest.mark.parametrize("command", [
    "echo $((chmod --reference=a b)); chmod --reference=c d",     # the gate's scan skips arithmetic, the position scan does not: ambiguous
    "echo $((date -d x)); date -d y",
    "echo $((open x)); open y",
    "timeout chmod chmod --reference=a b",                        # the first `chmod` is timeout's duration, not the command
    "timeout open open x",                                        # the first `open` is timeout's duration
    "chmod --reference=a \"b",                                    # an unterminated quote: no position scan is possible
])
def test_gnu_and_open_ambiguous_forms_are_denied_not_rewritten(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out and "too complex to rewrite" in out, out
    assert "replace each command-position `sed`" not in out          # the hint names the right rule


def test_ambiguous_open_next_to_a_clean_sed_does_not_blame_sed(gtools_path):
    out = rewritten("sed -n 1p f; echo $((open x)); open y", gtools_path["with"])
    assert isinstance(out, str) and "too complex to rewrite" in out and "replace each command-position `sed`" not in out


def _load_gate():
    import importlib.util
    spec = importlib.util.spec_from_file_location("bash_habits_gate_under_test", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_plan_is_none_when_the_corrected_command_would_still_trip(monkeypatch, gtools_path):
    """The belt-and-braces recount: a correction that leaves a trip in the gate's own scan is never offered."""
    gate = _load_gate()
    monkeypatch.setenv(G_DIR_ENV, gtools_path["with"][G_DIR_ENV])
    assert gate.plan_fixes("chmod --reference=a b").command == "gchmod --reference=a b"
    monkeypatch.setattr(gate, "_gate_modern_counts", lambda cmd: (1, 0))        # the scan still sees one trip after the edit
    assert gate.plan_fixes("chmod --reference=a b").command is None


def test_plan_is_none_when_the_position_scan_and_the_gate_scan_disagree(monkeypatch, gtools_path):
    gate = _load_gate()
    monkeypatch.setenv(G_DIR_ENV, gtools_path["with"][G_DIR_ENV])
    monkeypatch.setattr(gate, "_gate_modern_counts", lambda cmd: (2, 0) if "gchmod" not in cmd else (0, 0))
    assert gate.plan_fixes("chmod --reference=a b").command is None


def test_open_clean_path_that_needs_quoting_is_not_written_into_the_command(gtools_path, tmp_path):
    fake = tmp_path / "my repo" / "claude" / "hooks"
    fake.mkdir(parents=True)
    copy = fake / "bash_habits_gate.py"
    copy.write_text(HOOK.read_text())
    (tmp_path / "my repo" / "bin").mkdir()
    (tmp_path / "my repo" / "bin" / "open-clean").write_text("#!/bin/sh\n")
    (tmp_path / "my repo" / "bin" / "open-clean").chmod(0o755)
    out = hook_result(run_hook("open -a Foo", without_oc_override(gtools_path["with"]), hook=copy))
    quoted = "'" + str(tmp_path / "my repo" / "bin" / "open-clean") + "'"          # the executable that was found, quoted as one word
    assert isinstance(out, str) and f"Re-run this corrected command: {quoted} -a Foo" in out and "needs quoting" in out
    assert "Re-run this corrected command: ~/src/djbclark-ade" not in out


def test_rg_hint_failure_never_changes_the_verdict(monkeypatch):
    gate = _load_gate()

    def boom(cmd):
        raise ValueError("bug in the hint")

    monkeypatch.setattr(gate, "_rg_equivalent", boom)
    assert gate.tree_grep_reason("grep -rn foo src") == gate.TREE_GREP_REASON
    assert gate.check("grep -rn foo src")[0] == gate.TREE_GREP_REASON


# ---------------------------------------------------------------------------------------------------------------------
# Adversary round 8: xargs value options (-d, -a, ...) used to hide the inner command, and `gxargs` hid it after a rewrite.
# ---------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("command, marker", [
    ("xargs -d , grep -r y . < l", "rg -n -l"),
    ("xargs -a l grep -r y .", "rg -n -l"),
    ("ls --time-style=+%s; xargs -d , grep -r y .", "rg -n -l"),
    ("gxargs -d , grep -r y . < l", "rg -n -l"),                          # an agent that already wrote gxargs
    ("xargs --delimiter , grep -r y .", "rg -n -l"),
    ("xargs --arg-file l grep -r y .", "rg -n -l"),
    ("xargs -E END grep -r y .", "rg -n -l"),
    ("xargs -0n 1 grep -r y .", "rg -n -l"),                              # a cluster that ends in a value option
    ("xargs -d , grep -rP y . < l", "rg -n -l"),
])
def test_xargs_value_options_do_not_hide_an_inner_recursive_grep(command, marker, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out and marker in out, out


@pytest.mark.parametrize("command, expected", [
    ("xargs -d , open < l", f"gxargs -d , {OPEN_CLEAN} < l"),
    ("xargs -a l open", f"gxargs -a l {OPEN_CLEAN}"),
    ("find . -printf x | xargs -d , open", f"gfind . -printf x | gxargs -d , {OPEN_CLEAN}"),
    ("xargs -d , sed p < l", "gxargs -d , gsed p < l"),                  # the inner sed is corrected too, never left BSD
    ("xargs --delimiter , sed p", "gxargs --delimiter , gsed p"),
    ("xargs -E END -d , chmod --reference=a", "gxargs -E END -d , gchmod --reference=a"),
    ("gxargs -d , sed p < l", "gxargs -d , gsed p < l"),                  # gxargs is xargs for every scan
    ("gxargs -d , open", f"gxargs -d , {OPEN_CLEAN}"),
    ("gxargs -a l chmod --reference=a", "gxargs -a l gchmod --reference=a"),
    ("xargs -0n 1 sed p", "xargs -0n 1 gsed p"),
])
def test_xargs_value_options_the_inner_command_is_corrected_too(command, expected, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, dict), out
    assert out["updatedInput"]["command"] == expected


def test_xargs_value_option_rewrite_without_g_tools_names_both_words(gtools_path):
    out = rewritten("xargs -d , sed p < l", gtools_path["without"])
    assert isinstance(out, str) and "Re-run this corrected command: gxargs -d , gsed p < l" in out


@pytest.mark.parametrize("command", [
    "xargs -d , --foo bar sed p",              # an xargs option this gate does not know: the inner command cannot be located
    "xargs -d , -Z open",                      # an unknown short option, as likely to take a value as not
    "gxargs --foo cp --parents a",             # the same for a stage that already says gxargs
])
def test_xargs_with_an_unknown_option_is_never_rewritten(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "too complex to rewrite" in out, out


def test_gxargs_is_transparent_to_the_command_word_scan():
    gate = _load_gate()
    assert gate.command_word("gxargs -d , sed p")[0] == "sed"
    assert gate.command_word("xargs -a l sed p")[0] == "sed"
    assert gate.command_word("xargs -0n 1 sed p")[0] == "sed"
    assert gate.bare_open("gxargs -d , open")
    assert gate.xargs_args("gxargs -d x rm") == []                       # gxargs's own options are GNU's: never a rule 3 trip


def test_ls_with_bsd_g_is_denied_with_the_corrected_line_not_rewritten(gtools_path):
    for command in ("ls -lG --time-style=long-iso", "ls -G --time-style=long-iso d"):
        out = rewritten(command, gtools_path["with"])
        assert isinstance(out, str) and "Re-run this corrected command: g" + command in out
        assert "-G" in out and "BSD" in out
    out = rewritten("ls -l --time-style=long-iso", gtools_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "gls -l --time-style=long-iso"


def test_rg_hint_says_it_replaces_only_the_grep_stage_and_names_the_semantic_differences():
    reason = run("grep -rl foo src | head")["permissionDecisionReason"]
    assert "Corrected grep stage: rg -l foo src" in reason and "Corrected command" not in reason
    assert "rest of the command" in reason and "-c" in reason and "basename" in reason


# ---------------------------------------------------------------------------------------------------------------------
# PR 1299 review threads (round 3)
# ---------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("command, tail", [
    ("PATH=/usr/bin:/bin; cp --archive source dest; rm source", "PATH=/usr/bin:/bin; {d}/gcp --archive source dest; rm source"),
    ("export PATH=/usr/bin:/bin; date -d yesterday; printf 'done\\n'", "export PATH=/usr/bin:/bin; {d}/gdate -d yesterday; printf 'done\\n'"),
    ("PATH+=:/x; date -d x", "PATH+=:/x; {d}/gdate -d x"),
    ("path=(/usr/bin); date -d x", "path=(/usr/bin); {d}/gdate -d x"),                      # zsh's `path` array is PATH
    ("env PATH=/usr/bin true; date -d x", "env PATH=/usr/bin true; {d}/gdate -d x"),
    ("unset PATH; date -d x", "unset PATH; {d}/gdate -d x"),
    ("typeset -x PATH=/x; date -d x", "typeset -x PATH=/x; {d}/gdate -d x"),
    ("echo a && (PATH=/x; ls) ; date -d x", "echo a && (PATH=/x; ls) ; {d}/gdate -d x"),
])
def test_a_path_change_anywhere_earlier_denies_the_rewrite_and_names_the_absolute_g_tool(command, tail, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out, out
    assert "Re-run this corrected command: " + tail.format(d=gtools_path["dir"]) in out


@pytest.mark.parametrize("command", [
    "export PATH=/usr/bin; sed -n 1p f",              # the same scope for the sed rewrite
    "PATH=/usr/bin:/bin; echo a; sed -n 1p f",
])
def test_a_path_change_anywhere_earlier_denies_the_sed_rewrite_too(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out


@pytest.mark.parametrize("command", ["echo $HOME; date -d x", "cd /tmp; date -d x", "echo 'PATH=x'; date -d x", "echo PATHS; date -d x"])
def test_other_earlier_words_do_not_stop_the_rewrite(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, dict) and "gdate" in out["updatedInput"]["command"]


@pytest.mark.parametrize("command", [
    "xargs --replace grep -r y .", "xargs --eof grep -r y .", "xargs --replace=X grep -r y .", "xargs --eof=E grep -r y .",
    "xargs -i grep -r y .", "xargs -e grep -r y .", "xargs -I X grep -r y .", "xargs -E END grep -r y .", "gxargs --replace grep -r y .",
])
def test_xargs_optional_value_options_take_a_value_only_when_attached(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "rg -n -l" in out, out                      # the inner recursive grep is seen


def test_xargs_scan_reads_past_optional_value_options():
    gate = _load_gate()
    for command in ("xargs --replace sed p", "xargs --eof sed p", "xargs --replace=X sed p", "xargs -i sed p", "xargs -e sed p",
                    "xargs -I X sed p", "xargs -E END sed p", "xargs -0n 1 sed p"):
        assert gate.command_word(command)[0] == "sed", command
    assert gate._xargs_resolved(["--replace", "--eof", "-i", "-e", "sed"])      # known options
    assert not gate._xargs_resolved(["--max-arg=1", "open"])                     # an abbreviation is unknown


@pytest.mark.parametrize("command", [
    "gxargs --max-arg=1 open .",              # GNU accepts abbreviations; this gate's table does not: the inner command is not located
    "xargs --max-arg=1 sed p",
    "xargs --foo grep -r y . ; chmod --reference=a b",
    "xargs --nul open",
])
def test_an_unknown_xargs_option_denies_every_rewrite(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out, out
    if "grep -r" not in command:
        assert "too complex to rewrite" in out


@pytest.mark.parametrize("command, expected", [
    ("xargs --max-args=1 open .", f"xargs --max-args=1 {OPEN_CLEAN} ."),
    ("xargs -n 1 -P 2 open", f"xargs -n 1 -P 2 {OPEN_CLEAN}"),
    ("gxargs --null open", f"gxargs --null {OPEN_CLEAN}"),
])
def test_known_xargs_options_still_allow_the_open_rewrite(command, expected, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == expected


@pytest.mark.parametrize("command", [
    "ls -1G --time-style=long-iso",           # a digit in the cluster
    "ls --time-style=long-iso \"-G\"",
    "ls --time-style=long-iso '-G'",
    "ls --time-style=long-iso -$x",
    "ls --time-style=long-iso -\\G",
    "ls --time-style=long-iso \"$d\"",         # any word that is not plainly literal
    "ls --time-style=long-iso \"my dir\"",
    "ls --time-style=long-iso $(echo -G)",
    "ls --time-style=long-iso -lh${x}",
    "ls --time-style=long-iso -l*",
])
def test_ls_with_a_possible_bsd_g_is_denied_with_the_corrected_line(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "Re-run this corrected command: g" + command in out and "BSD" in out, out


@pytest.mark.parametrize("command, expected", [
    ("ls --time-style=long-iso -l", "gls --time-style=long-iso -l"),
    ("ls --time-style=long-iso -lah /tmp/a_b.c", "gls --time-style=long-iso -lah /tmp/a_b.c"),
    ("ls --time-style=long-iso -1 -- -G", "gls --time-style=long-iso -1 -- -G"),         # after `--` it is a file name
    ("ls --time-style=long-iso dir/ 2>/dev/null", "gls --time-style=long-iso dir/ 2>/dev/null"),
    ("ls --time-style=long-iso | head", "gls --time-style=long-iso | head"),
    ("ls --time-style=long-iso -l | grep -G x", "gls --time-style=long-iso -l | grep -G x"),       # a later stage is not ls's
    ("ls --time-style=long-iso -l; echo \"$x\" '-G'", "gls --time-style=long-iso -l; echo \"$x\" '-G'"),
    ("ls --time-style=long-iso ~/src", "gls --time-style=long-iso ~/src"),
])
def test_ls_with_plain_literal_words_is_still_rewritten(command, expected, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == expected


def test_rg_hint_names_text_for_binary_files_separately():
    reason = run("grep -rn foo src")["permissionDecisionReason"]
    assert "--hidden --no-ignore" in reason and "--text" in reason and "binary" in reason
    assert run("grep -rA3 foo src")["permissionDecisionReason"].count("--text") == 1       # the generic text carries it too


@pytest.mark.parametrize("command", [
    "grep -r --include='!notes.txt' needle src",        # a literal leading `!` would become an rg exclusion
    "grep -r --exclude='!notes.txt' needle src",
    "grep -r --include=\"!a\" needle src",
    "grep -rn foo src 2>&1 > out.txt",                   # a redirection list that is not fully carried
    "grep -rn foo src 2>&1 >out.txt 3>log",
])
def test_rg_hint_is_omitted_when_it_would_change_the_meaning(command):
    reason = run(command)["permissionDecisionReason"]
    assert "Corrected grep stage" not in reason and "rg -n -l" in reason


@pytest.mark.parametrize("command, corrected", [
    ("ggrep -rn foo src > out.txt 2>&1", "rg -n foo src > out.txt 2>&1"),
    ("grep -rn foo src 2>&1 | head", "rg -n foo src 2>&1"),
    ("grep -r --include='!.txt' needle src", None),
    ("grep -r --include='a!b' needle src", "rg -g 'a!b' needle src"),
    ("grep -R needle src", "rg --follow needle src"),
    ("grep -rR needle src", "rg --follow needle src"),
    ("grep -R -R needle src", "rg --follow needle src"),                  # one --follow, however many -R
    ("grep -r needle src", "rg needle src"),
])
def test_rg_hint_follow_and_redirection_cases(command, corrected):
    reason = run(command)["permissionDecisionReason"]
    if corrected is None:
        assert "Corrected grep stage" not in reason
    else:
        assert "Corrected grep stage: " + corrected + " " in reason
    if "-R" in command or "-rR" in command:
        assert "--follow" in reason


def test_rg_hint_says_r_follows_symlinks_only_for_capital_r():
    assert "-R becomes --follow" in run("grep -R x d")["permissionDecisionReason"]


def test_the_rewrite_path_shares_one_deadline_between_both_scans(monkeypatch, gtools_path):
    gate = _load_gate()
    for key in (G_DIR_ENV, OC_ENV):
        monkeypatch.setenv(key, gtools_path["with"][key])
    seen = []
    real = gate.check_within_budget

    def spy(cmd, deadline=None):
        seen.append(deadline)
        return real(cmd, deadline)

    monkeypatch.setattr(gate, "check_within_budget", spy)
    assert gate.rewrite_command("chmod --reference=a b") == "gchmod --reference=a b"
    assert len(seen) == 2 and seen[0] is not None and seen[0] == seen[1]


def test_an_exhausted_deadline_denies_instead_of_scanning_again():
    gate = _load_gate()
    reason, warn = gate.check_within_budget("echo hi", time.monotonic() - 1)
    assert reason and "time budget" in reason and warn is None
    reason, _ = gate.check_within_budget("echo hi", time.monotonic() + 30)
    assert reason is None


def test_an_exhausted_deadline_denies_before_forking_a_scan(monkeypatch):
    gate = _load_gate()

    def no_fork():
        raise AssertionError("a scan was started with no time left")

    monkeypatch.setattr(gate.os, "fork", no_fork)
    reason, _ = gate.check_within_budget("echo hi", time.monotonic() - 1)
    assert reason and "time budget" in reason


def test_a_second_scan_after_the_deadline_passed_is_denied(monkeypatch, gtools_path):
    gate = _load_gate()
    for key in (G_DIR_ENV, OC_ENV):
        monkeypatch.setenv(key, gtools_path["with"][key])
    real = gate.check_within_budget
    calls = []

    def first_ok_then_expired(cmd, deadline=None):
        calls.append(cmd)
        return real(cmd, deadline) if len(calls) == 1 else real(cmd, time.monotonic() - 1)

    monkeypatch.setattr(gate, "check_within_budget", first_ok_then_expired)
    assert gate.rewrite_command("chmod --reference=a b") is None                # budget spent: no rewrite


def test_the_hook_main_passes_one_deadline_through(monkeypatch, gtools_path, capsys):
    """In-process `main`: both scans of one run get the same non-None deadline, and the plan is made once."""
    import io
    gate = _load_gate()
    for key in (G_DIR_ENV, OC_ENV):
        monkeypatch.setenv(key, gtools_path["with"][key])
    seen, plans = [], []
    real_check, real_plan = gate.check_within_budget, gate.plan_fixes
    monkeypatch.setattr(gate, "check_within_budget", lambda cmd, deadline=None, **kw: (seen.append(deadline), real_check(cmd, deadline, **kw))[1])
    monkeypatch.setattr(gate, "plan_fixes", lambda cmd: (plans.append(cmd), real_plan(cmd))[1])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": "chmod --reference=a b"}})))
    monkeypatch.setattr(sys, "argv", ["bash_habits_gate.py", "--claude"])
    with pytest.raises(SystemExit):
        gate.main()
    out = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert out["updatedInput"]["command"] == "gchmod --reference=a b"
    assert len(seen) == 2 and seen[0] is not None and seen[0] == seen[1], seen
    assert plans == ["chmod --reference=a b"], plans                      # planned once, not again for the note


# ---------------------------------------------------------------------------------------------------------------------
# Adversary round 10 (H10): a `{` glued to an xargs option must not split the word and hide the inner command
# ---------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("command, inner", [
    ("xargs --replace={} open {} < l", OPEN_CLEAN),
    ("xargs -0 --replace={} /usr/bin/open {}", OPEN_CLEAN),
    ("xargs -i{} open {} < l", OPEN_CLEAN),
    ("xargs --replace={} sed p {} < l", "gsed"),
    ("gxargs --replace={} open {}", OPEN_CLEAN),
    ("xargs -I{} open {}", OPEN_CLEAN),                      # worked before: stays working
    ("xargs --replace=x open x", OPEN_CLEAN),
])
def test_a_glued_brace_in_an_xargs_option_does_not_hide_the_inner_command(command, inner, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, dict), out
    fixed = out["updatedInput"]["command"]
    assert inner in fixed and fixed.split()[0] in ("xargs", "gxargs") and " open " not in fixed and "/usr/bin/open" not in fixed, fixed
    assert "{}" in fixed or "=x" in fixed


def test_a_glued_brace_in_an_xargs_option_does_not_hide_a_recursive_grep(gtools_path):
    out = rewritten("xargs --replace={} grep -r y {} < l", gtools_path["with"])
    assert isinstance(out, str) and "rg -n -l" in out, out


@pytest.mark.parametrize("command", [
    "env A={} open x",                      # a glued brace in a VAR=value word of a wrapper
    "A={} open x",
    "time env A={} open x",
    "timeout 5 env A={} open x",
])
def test_a_glued_brace_in_an_assignment_word_does_not_hide_the_command(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, dict) and OPEN_CLEAN in out["updatedInput"]["command"], out


def test_words_splits_a_brace_only_where_a_word_starts():
    gate = _load_gate()
    assert gate.words("xargs --replace={} open {}") == ["xargs", "--replace={}", "open", "}"]
    assert gate.words("xargs -i{} open") == ["xargs", "-i{}", "open"]
    assert gate.words("{ sed p; }") == ["sed", "p;", "}"]
    assert gate.words("( { sed p; } )") == ["sed", "p;", "}", ")"]
    assert gate.words("echo $({sed p)") == ["echo", "sed", "p)"]


def test_test_hooks_are_honoured_only_under_pytest(gtools_path):
    env = {k: v for k, v in gtools_path["with"].items() if k != "PYTEST_CURRENT_TEST"}
    out = rewritten("open -a Foo", env)                                       # the real bin/open-clean, not the fixture path
    assert OPEN_CLEAN not in str(out), out
    out = rewritten("PATH=/x; chmod --reference=a b", env)
    assert gtools_path["dir"] + "/gchmod" not in str(out), out
    out = rewritten("PATH=/x; chmod --reference=a b", gtools_path["with"])    # under pytest the hook is read
    assert gtools_path["dir"] + "/gchmod" in out


def test_a_glued_brace_option_is_no_longer_ambiguous_and_the_inner_tool_is_rewritten(gtools_path):
    out = rewritten("ls | xargs -I{} head -n -1 {}", gtools_path["with"])          # was "too complex": the stage split at the brace
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "ls | xargs -I{} ghead -n -1 {}", out


# ---------------------------------------------------------------------------------------------------------------------
# PR 1299 review threads (round 12)
# ---------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def spaced_gtools(tmp_path):
    d = tmp_path / "Local Tools" / "bin"
    d.mkdir(parents=True)
    for tool in G_TOOLS:
        (d / f"g{tool}").write_text("#!/bin/sh\nexit 0\n")
        (d / f"g{tool}").chmod(0o755)
    return {"env": dict(os.environ, **{G_DIR_ENV: str(d), OC_ENV: OPEN_CLEAN}), "dir": str(d)}


@pytest.mark.parametrize("command, tool, tail", [
    ("PATH=/x; date -d yesterday", "gdate", "-d yesterday"),
    ("export PATH=/x; sed -n 1p f", "gsed", "-n 1p f"),
    ("sudo date -d yesterday", "gdate", "-d yesterday"),
])
def test_an_absolute_g_tool_path_with_a_space_is_quoted_as_one_word(command, tool, tail, spaced_gtools):
    out = rewritten(command, spaced_gtools["env"])
    assert isinstance(out, str) and f"'{spaced_gtools['dir']}/{tool}' {tail}" in out, out


@pytest.mark.parametrize("command", [
    "export 'PATH=/usr/bin:/bin'; date -d yesterday",
    'export "PATH=/usr/bin:/bin"; date -d yesterday',
    "typeset -x 'PATH=/x'; date -d yesterday",
    "env 'PATH=/x' true; date -d yesterday",
    "export 'PATH=/usr/bin:/bin'; sed -n 1p f",
])
def test_a_quoted_path_assignment_operand_denies_the_rewrite(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "NOTHING in this command ran" in out and gtools_path["dir"] + "/g" in out, out


def test_quoted_prose_that_mentions_path_is_not_a_path_change(gtools_path):
    for command in ("echo 'PATH=x'; date -d x", "echo \"export 'PATH=x'\"; date -d x", "printf '%s' 'PATH=/x' > f; date -d x"):
        out = rewritten(command, gtools_path["with"])
        assert isinstance(out, dict) and out["updatedInput"]["command"].endswith("gdate -d x"), (command, out)


@pytest.mark.parametrize("command", [
    "ls --time-style=long-iso 2>&1 -lG .",
    "ls --time-style=long-iso >&2 -lG .",
    "ls --time-style=long-iso &>/dev/null -lG .",
])
def test_ls_g_after_a_file_descriptor_redirection_is_still_seen(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "BSD `ls -G`" in out, out


def test_ls_scan_still_stops_at_a_real_pipe_after_a_redirection(gtools_path):
    out = rewritten("ls --time-style=long-iso -l 2>&1 | grep -G x", gtools_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "gls --time-style=long-iso -l 2>&1 | grep -G x"


@pytest.mark.parametrize("command", [
    "xargs -J % -d , printf '%s\\n' %",
    "xargs -t -J % -d , echo %",
    "xargs -R 2 -d , echo",
    "xargs -S 100 -d , echo",
])
def test_xargs_options_gnu_lacks_are_never_auto_rewritten_to_gxargs(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "too complex to rewrite" in out and "Re-run this corrected command" not in out, out


def test_xargs_options_gnu_has_are_still_rewritten(gtools_path):
    out = rewritten("xargs -E END -d , echo", gtools_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "gxargs -E END -d , echo"


def test_oversized_command_is_rejected_before_any_rewrite_scan(monkeypatch):
    gate = _load_gate()
    big = "sed -n 1p f; " + "x" * gate.SED_REWRITE_MAX

    def boom(*a, **k):
        raise AssertionError("scanned an oversized command")

    for name in ("_mask_literals", "_gate_modern_counts", "_gate_sed_count"):
        monkeypatch.setattr(gate, name, boom)
    assert gate.plan_fixes(big).command is None
    reason, _, rewritten_cmd = gate._resolve_fixes(big, gate.SED_REASON, None, True)
    assert rewritten_cmd is None and "too complex to rewrite" in reason


@pytest.mark.parametrize("command, expected", [
    ("gtimeout 5 gxargs --max-arg=1 open .", None),
    ("timeout 5 xargs --max-arg=1 open .", None),
    ("gtimeout 5 gxargs --max-args=1 open .", f"gtimeout 5 gxargs --max-args=1 {OPEN_CLEAN} ."),
])
def test_the_unknown_xargs_option_check_reads_through_timeout_wrappers(command, expected, gtools_path):
    out = rewritten(command, gtools_path["with"])
    if expected is None:
        assert isinstance(out, str) and "too complex to rewrite" in out, out
    else:
        assert isinstance(out, dict) and out["updatedInput"]["command"] == expected, out


def test_xargs_behind_a_timeout_wrapper_has_its_gnu_options_seen(gtools_path):
    out = rewritten("timeout 5 xargs -d , echo", gtools_path["with"])
    assert isinstance(out, dict) and out["updatedInput"]["command"] == "timeout 5 gxargs -d , echo", out


@pytest.mark.parametrize("command, corrected", [
    ("ggrep -r --exclude-dir=cache needle src", "rg -g '!cache/' needle src"),         # a FILE named cache is still searched
    ("ggrep -r --exclude=cache needle src", None),                                      # rg cannot skip files only: a directory `cache` would be pruned too
    ("ggrep -r --exclude-dir=a/b needle src", None),                                    # grep and rg read a slash differently
    ("ggrep -r --exclude-dir='*.d' needle src", "rg -g '!*.d/' needle src"),
])
def test_rg_hint_exclude_dir_is_directory_only(command, corrected):
    reason = run(command)["permissionDecisionReason"]
    if corrected is None:
        assert "Corrected grep stage" not in reason
    else:
        assert "Corrected grep stage: " + corrected + " " in reason


# Round 13: brace expansion in the command word, and --exclude
@pytest.mark.parametrize("command", ["open{,} .", "/usr/bin/open{,} .", "echo a; open{,} -a Foo", "xargs open{,}"])
def test_a_brace_expansion_of_open_is_still_denied(command, gtools_path):
    out = rewritten(command, gtools_path["with"])
    assert isinstance(out, str) and "open-clean" in out and "NOTHING in this command ran" in out, out


def test_words_splits_a_glued_brace_except_in_options_and_assignments():
    gate = _load_gate()
    assert gate.words("open{,} .") == ["open", ",}", "."]
    assert gate.words("xargs --replace={} open {}") == ["xargs", "--replace={}", "open", "}"]
    assert gate.words("A={} open x") == ["A={}", "open", "x"]


def test_claude_requires_an_explicit_paseo_send_behavior():
    result = run("paseo agent send -- target report")
    assert result["permissionDecision"] == "deny"
    assert "explicit `--behavior queue`" in result["permissionDecisionReason"]
    assert not denied("paseo agent send --behavior queue -- target report")
    assert not denied("paseo agent send target --prompt '' --behavior=queue")
    assert not denied("paseo agent send --prompt '|' target --behavior=queue")
    assert not denied("echo paseo agent send -- target report")
    assert not denied("env ls paseo agent send -- target report")
    assert not denied("timeout 1 printf '%s' paseo send note")
    assert denied("timeout 1 paseo send -- target report")
    assert not denied("timeout 1 paseo send --behavior queue -- target report")
    assert denied("script -q /dev/null paseo send -- target report")
    assert denied("deadline run --budget 1m --owner test-owner -- paseo send -- target report")
    assert not denied("script -q /dev/null printf paseo send note")
    assert denied(">paseo.log paseo send -- target report")
    assert denied("2>&1 paseo send -- target report")
    assert denied("watch -n 1 'paseo send -- target report'")
    assert not denied("watch -n 1 'printf paseo send note'")
    assert not denied("watch --exec printf paseo send note")
    assert run("paseo send -- target report", tool="Read") is None


@pytest.mark.parametrize("use_fork", [True, False])
def test_missing_paseo_parser_does_not_block_other_bash_commands(tmp_path, use_fork):
    hook = shutil.copyfile(HOOK, tmp_path / HOOK.name)
    argv = [sys.executable, "-E", str(hook)]
    if not use_fork:
        driver = ("import os, runpy, sys; "
                  "hasattr(os, 'fork') and delattr(os, 'fork'); "
                  "runpy.run_path(sys.argv.pop(1), run_name='__main__')")
        argv = [sys.executable, "-E", "-c", driver, str(hook)]

    for command, expects_deny in (
        ("echo paseo", False),
        ("echo paseo send target report", False),
        ("paseo agent inspect target", False),
        ("paseo agent send -- target report", True),
    ):
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        result = subprocess.run(argv, input=payload, cwd=tmp_path, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr
        if expects_deny:
            decision = json.loads(result.stdout)["hookSpecificOutput"]
            assert decision["permissionDecision"] == "deny"
            assert "could not load archived_send_gate.py" in decision["permissionDecisionReason"]
        else:
            assert result.stdout == ""


# --- Linux host (2026-12-17): the tools are GNU, so the BSD rules stand down; every other rule stays ---

@pytest.fixture
def linux_host(monkeypatch):
    monkeypatch.setenv(PLATFORM_ENV, "linux")


@pytest.mark.parametrize("command", [
    "stat -c '%y' f",
    "stat -c '%y %n' f",
    "ls -la --time-style=+%H:%M:%S f",
    "ls --time-style=+%H f",
    "sed -n 1p f",
    "sed -i 's/a/b/' f",
    "cat f | sed -n 1p",
    "date -d yesterday",
    "chmod --reference=a b",
    "head -n -3 f",
    "find . -printf '%p\\n'",
    "ls | xargs -d x rm",
    "ls | xargs -r sed -i 's/a/b/'",
])
def test_linux_host_passes_gnu_commands_untouched(command, linux_host):
    assert run(command) is None


def test_linux_host_never_rewrites_sed_or_names_a_g_tool(linux_host, gsed_path):
    for env in gsed_path.values():
        assert rewritten("sed -n 1p f", env) is None
        assert rewritten("stat -c '%y' f", env) is None
        assert rewritten("chmod --reference=a b; sed -i s/a/b/ f", env) is None


def test_linux_host_still_denies_a_filter_status_read_as_the_commands(linux_host):
    out = run("git merge --ff-only x | tail -2 && git push")
    assert out and out["permissionDecision"] == "deny"
    assert "tail" in out["permissionDecisionReason"]
    assert denied("stat -c '%y' f | head -1 && echo ok")      # a GNU command is fine, the pipe-status mistake is not


def test_linux_host_still_denies_other_non_bsd_rules(linux_host):
    out = run("echo ===; next")
    assert out and out["permissionDecision"] == "deny"        # zsh `=word`, not a BSD tool matter
    assert denied("grep -rl foo src")                         # a recursive grep walks every file on any OS


@pytest.mark.parametrize("command", [
    "open -a Quicksilver",
    "open https://example.com",
    "/usr/bin/open x",
    "sudo open x",
    "ls | xargs open",
    "x=$(open -g y)",
])
def test_linux_host_leaves_bare_open_alone(command, linux_host):
    """`open-clean` is macOS only (it exits 2 elsewhere), so a bare `open` is neither denied nor rewritten on Linux."""
    assert run(command) is None


def test_linux_host_never_rewrites_open_to_open_clean(linux_host):
    assert run("echo a; open -a Foo") is None


def test_darwin_host_still_denies_bare_open():
    """The autouse fixture pins darwin: the same commands the Linux test lets through stay denied or rewritten."""
    for command in ("open -a Quicksilver", "/usr/bin/open x", "ls | xargs open"):
        out = run(command)
        assert out and ("open-clean" in out.get("permissionDecisionReason", "")
                        or "open-clean" in out.get("updatedInput", {}).get("command", ""))


def test_platform_helper_follows_the_override_then_sys_platform(monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("bash_habits_gate_platform", HOOK)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    monkeypatch.setenv(PLATFORM_ENV, "linux")
    assert gate._bsd_userland() is False
    assert gate.gnu_only("stat", ["-c", "%y", "f"]) is None
    assert gate.plan_fixes("sed -n 1p f").command is None
    assert gate.bare_open("open -a X") is False
    monkeypatch.setenv(PLATFORM_ENV, "darwin")
    assert gate._bsd_userland() is True
    assert gate.bare_open("open -a X") is True
    assert gate.gnu_only("stat", ["-c", "%y", "f"]) == "-c"
    monkeypatch.setenv(PLATFORM_ENV, "bogus")                 # an unknown value is ignored
    assert gate._bsd_userland() is (sys.platform == "darwin")
    monkeypatch.delenv(PLATFORM_ENV)
    assert gate._bsd_userland() is (sys.platform == "darwin")
