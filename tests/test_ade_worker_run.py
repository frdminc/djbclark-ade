"""Offline tests for bin/ade-worker-run: a stub `paseo` records argv and env; nothing contacts a daemon."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "bin/ade-worker-run"
LEAD = "8cd86203-d33b-49db-abde-9baba52bcf61"
OTHER_LEAD = "11111111-2222-3333-4444-555555555555"
AGENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CURRENT_WIN = "WORKERS repo"
WIN = "WORKER repo (Wave 7)"  # the stub runs with --cwd /repo (not a git repo): its repo name is the basename `repo`
LEGACY_WIN = f"workers repo Wave 7 {LEAD}"
OTHER_WIN = "OTHER repo"
LEAD_NAME = "LEAD repo"  # the lead's own window in `main_env`
# bin/ade-worker-run bug (wb-01 report): a launch calls find_window with middle=None, which returns the lead's ONLY owned box
# even when it belongs to ANOTHER repo, so a launch for a second repo reuses (or, by the cwd check, is refused by) the first
# repo's window instead of opening its own, as the 2026-11-14 ruling says. These tests assert the ruling; remove the marker with the fix.
LEAD_WKS = "wks_lead01"
FOOTER_LINE = f"Also follow every item of {ROOT}/docs/dispatch-footer.md."


def values_line(env, slice_name, lead=LEAD, report=None, done=None):
    """The `Footer values:` line ade-worker-run adds, built by hand (not by the code under test)."""
    r = report or f"{env.tmp}/reports/{lead}/{slice_name}-report.md"
    return (f"Footer values: {{lead}} = {lead}; {{report}} = {r}; {{done}} = {done or r + '.done'}; {{inbox}} = {r}.inbox.md; "
            f"{{replies}} = {r}.replies.md. Use these wherever the footer says {{report}}, {{done}}, {{lead}}, {{inbox}} or {{replies}}."
            + (" The {report} file already exists with `STATUS: working`: Read it, then overwrite it (footer item 1)." if report is None else ""))


def ftail(env, slice_name):
    return f"{FOOTER_LINE}\n\n{values_line(env, slice_name)}"


STUB = '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
data_path = Path(os.environ["FAKE_DATA"])
d = json.loads(data_path.read_text())
a = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(json.dumps({"argv": a, "env": {k: os.environ.get(k) for k in ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID")}}) + "\\n")
def save():
    data_path.write_text(json.dumps(d))
if a[:3] == ["provider", "ls", "--json"]:
    print(json.dumps(d.get("providers", [])))
elif a[:2] == ["status", "--json"] and "server_ids" in d:
    print(json.dumps({"serverId": d["server_ids"].pop(0)}))
    save()
elif a[:3] == ["workspace", "ls", "--json"]:
    print(json.dumps(d["workspaces"]))
elif a[:2] == ["workspace", "rename"]:
    for w in d["workspaces"]:
        if w["workspaceId"] == a[2]:
            w["name"] = a[3]
    save()
elif a[:2] == ["workspace", "archive"]:
    sys.exit(d.get("archive_rc", 0))
elif a[:2] == ["agent", "update"]:
    pass
elif a[:2] == ["agent", "stop"]:
    sys.exit(d.get("stop_rc", 0))
elif a[:2] == ["agent", "inspect"]:
    if a[2] in d.get("inspect_agents", {}):
        row = d["inspect_agents"][a[2]]
        if row is None:
            sys.exit(1)
        print(json.dumps({"Id": a[2], **{k: v for k, v in row.items() if k != "_rc"}}))  # a row may carry its own Id (another agent's)
        sys.exit(row.get("_rc", 0))
    if "inspect_cwd" not in d or d.get("inspect_rc"):
        sys.exit(d.get("inspect_rc") or 1)
    print(json.dumps({"Id": a[2], "Cwd": d["inspect_cwd"]}))
elif a[0] == "run":
    if "--new-workspace" in a:
        d["workspaces"].append({"workspaceId": d["created_id"], "name": "master", "cwd": a[a.index("--cwd") + 1]})
        save()
    sys.stderr.write(d.get("run_err", ""))
    if d.get("run_mutate"):  # a worker (or another process) touches the reserved report before paseo run exits
        rp = a[-1].split("{report} = ", 1)[1].split(";", 1)[0]
        if d["run_mutate"] == "append":
            Path(rp).open("a").write("WORKER WROTE THIS\\n")
        else:  # a new file of the same text with another inode: the new one is made while the old one still exists
            Path(rp + ".new").write_text("STATUS: working\\n")
            os.replace(rp + ".new", rp)
    if not d.get("run_no_stdout"):
        print(json.dumps(d["run_out"]))
    sys.exit(d.get("run_rc", 0))
elif a[0] == "ls":
    rows = d["agents"]
    if "-a" not in a:
        rows = [r for r in rows if not r.get("archived")]
    if "--label" in a:
        k, v = a[a.index("--label") + 1].split("=", 1)
        rows = [r for r in rows if r.get("labels", {}).get(k) == v]
    print(json.dumps([{"id": r["id"], "status": r["status"], **({"name": r["name"]} if "name" in r else {})} for r in rows]))
else:
    sys.exit(9)
'''


class Env:
    def __init__(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        self.data_path = tmp_path / "data.json"
        self.calls_path = tmp_path / "calls.jsonl"
        self.home = tmp_path / "paseo-home"
        self.data = {"workspaces": [], "created_id": "wks_abc123", "agents": [],
                     "run_out": {"agentId": AGENT, "status": "running"},
                     "run_err": "Created workspace wks_abc123 - master (master)\nTip: pass --workspace <id>\n"}
        stub = tmp_path / "bin/paseo"
        stub.parent.mkdir()
        stub.write_text(STUB)
        stub.chmod(0o755)
        monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setenv("FAKE_DATA", str(self.data_path))
        monkeypatch.setenv("FAKE_CALLS", str(self.calls_path))
        monkeypatch.setenv("PASEO_HOME", str(self.home))
        monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "state"))
        monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
        monkeypatch.setenv("AGENT_FOOTER_REPORT_DIR", str(tmp_path / "reports"))
        monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path / "self-session"))
        monkeypatch.setenv("PASEO_AGENT_ID", LEAD)
        monkeypatch.setenv("PASEO_AGENT_CWD", "/ambient/cwd")
        monkeypatch.setenv("PASEO_WORKSPACE_ID", "wks_ambient")
        self.flush()

    def flush(self):
        self.data_path.write_text(json.dumps(self.data))

    def state(self, agent_id, workspace_id, labels=None):
        p = self.home / "agents/proj" / f"{agent_id}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"id": agent_id, "workspaceId": workspace_id, "labels": labels or {}}))

    def run(self, *args, cwd=None, input=None):
        self.flush()
        # a non-repo default directory: the suite may itself run from a linked worktree, where an implicit cwd is checked
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True,
                              input=input, cwd=cwd or self.tmp)

    def calls(self):
        if not self.calls_path.exists():
            return []
        return [json.loads(x) for x in self.calls_path.read_text().splitlines()]

    def verbs(self):
        return [c["argv"][:2] if c["argv"][0] in ("workspace", "agent") else c["argv"][:1] for c in self.calls()]


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def launch(env, slice_name="alpha", *extra):
    return env.run("--lead", LEAD, "--slice", slice_name, "--window-middle", "Wave 7", "--cwd", "/repo",
                   *extra, "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF TEXT")


def test_first_launch_creates_and_renames(env):
    r = launch(env)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out.pop("reportPath").endswith("/alpha-report.md") and out.pop("donePath").endswith("/alpha-report.md.done")
    assert out == {"agentId": AGENT, "workspaceId": "wks_abc123", "windowName": CURRENT_WIN, "tabName": "worker alpha"}
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert run[run.index("--new-workspace") + 1] == "local" and "--workspace" not in run
    assert run[run.index("--cwd") + 1] == os.path.realpath("/repo")
    assert run[-1] == f"BRIEF TEXT\n\n{ftail(env, 'alpha')}" and "--provider" in run
    assert env.verbs() == [["ls"], ["workspace", "ls"], ["workspace", "ls"], ["run"], ["workspace", "rename"], ["agent", "update"], ["agent", "inspect"]]
    rename = next(c["argv"] for c in env.calls() if c["argv"][:2] == ["workspace", "rename"])
    assert rename == ["workspace", "rename", "wks_abc123", CURRENT_WIN]
    update = next(c["argv"] for c in env.calls() if c["argv"][:2] == ["agent", "update"])
    assert update == ["agent", "update", AGENT, "--name", "worker alpha"]


def test_second_launch_reuses_the_window(env):
    assert launch(env).returncode == 0
    env.calls_path.unlink()
    env.data = json.loads(env.data_path.read_text())  # the stub renamed the window
    r = launch(env, "beta")
    assert r.returncode == 0, r.stderr
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert run[run.index("--workspace") + 1] == "wks_abc123" and "--new-workspace" not in run
    assert ["workspace", "rename"] not in env.verbs()
    assert json.loads(r.stdout)["tabName"] == "worker beta"


def test_two_matching_windows_refuse(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a1", "name": WIN, "cwd": "/repo"},
                              {"workspaceId": "wks_b2", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_a1", "wks_b2")  # both are the lead's boxes: the pick (--window-middle Wave 7) cannot tell them apart
    r = launch(env)
    assert r.returncode == 1 and "wks_a1" in r.stderr and "wks_b2" in r.stderr and "2 windows match the lead's WORKER box" in r.stderr
    assert ["run"] not in env.verbs()


def test_window_match_is_exact_not_substring(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a1", "name": f"old {WIN} extra", "cwd": "/repo"},
                              {"workspaceId": "wks_b2", "name": f"WORKERS other {OTHER_LEAD}", "cwd": "/repo"}]
    assert launch(env).returncode == 0
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert "--new-workspace" in run  # neither row is this lead's window


def test_missing_created_line_fails_closed(env):
    env.data["run_err"] = "Tip: pass --workspace <id>\n"
    r = launch(env)
    assert r.returncode == 1 and AGENT in r.stderr and "no created workspace" in r.stderr
    assert ["workspace", "rename"] not in env.verbs() and ["agent", "update"] not in env.verbs()


def test_ambiguous_created_lines_fail_closed(env):
    env.data["run_err"] += "Created workspace wks_zzz999 - other\n"
    r = launch(env)
    assert r.returncode == 1 and "ambiguous" in r.stderr
    assert ["workspace", "rename"] not in env.verbs()


def test_json_workspace_id_conflicting_with_the_line_fails(env):
    env.data["run_out"]["workspaceId"] = "wks_other77"
    r = launch(env)
    assert r.returncode == 1 and "ambiguous" in r.stderr


def test_state_file_conflict_fails(env):
    env.state(AGENT, "wks_different")
    r = launch(env)
    assert r.returncode == 1 and "ambiguous" in r.stderr


def test_state_file_agreeing_passes(env):
    env.state(AGENT, "wks_abc123")
    assert launch(env).returncode == 0


def test_env_stripped_on_every_call(env):
    assert launch(env).returncode == 0
    assert env.calls()
    for c in env.calls():
        assert c["env"] == {"PASEO_AGENT_ID": None, "PASEO_AGENT_CWD": None, "PASEO_WORKSPACE_ID": None}


def test_labels_present(env):
    assert launch(env).returncode == 0
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    labels = [run[i + 1] for i, x in enumerate(run) if x == "--label"]
    assert labels == [f"ade.lead={LEAD}", "slice=alpha", "ade.box=WORKER", "ade.repo=repo"]


@pytest.mark.parametrize("bad", [["--workspace", "wks_x"], ["--new-workspace", "local"], ["--cwd", "/x"],
                                 ["--label", "ade.lead=other"], ["--label=slice=zzz"], ["-C", "/x"],
                                 ["--dir", "/x"], ["--new-workspace=local"], ["--host", "h:1"], ["--home", "/h"],
                                 ["-q"], ["--format", "json"], ["-o", "json"], ["-oyaml"], ["-qd"]])
def test_owned_flags_refused(env, bad):
    r = env.run("--lead", LEAD, "--slice", "alpha", "--", "--no-wait", *bad, "BRIEF")
    assert r.returncode == 1 and ("set by ade-worker-run" in r.stderr or "bundled" in r.stderr)
    assert not env.calls()


@pytest.mark.parametrize("args", [["--lead", "short", "--slice", "a"], ["--lead", LEAD, "--slice", "bad name"],
                                  ["--lead", LEAD, "--slice", "a", "--window-middle", "x" * 100, "--cwd", "/repo"],
                                  ["--lead", LEAD, "--slice", "a", "--window-middle", " padded", "--cwd", "/repo"],
                                  ["--lead", LEAD, "--slice", "a", "--window-middle", "W", "--repo", "bad repo"]])
def test_bad_names_refused(env, args):
    r = env.run(*args, "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and not env.calls()


def test_run_failure_surfaces(env):
    env.data["run_rc"] = 1
    r = launch(env)
    assert r.returncode == 1 and "paseo run failed" in r.stderr
    assert ["workspace", "rename"] not in env.verbs()


def archive(env, *extra):
    return env.run("archive-window", "--lead", LEAD, "--window-middle", "Wave 7", *extra)


def own(lead, *wks_ids):
    """The helper's window record for `lead` (it is written when the helper mints, migrates or adopts a window)."""
    d = Path(os.environ["ADE_WORKER_RUN_STATE"])
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{lead}.windows.json").write_text(json.dumps({"windows": list(wks_ids)}))


def registry(lead):
    p = Path(os.environ["ADE_WORKER_RUN_STATE"]) / f"{lead}.windows.json"
    return set(json.loads(p.read_text())["windows"]) if p.exists() else set()


@pytest.fixture
def window(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_win1")
    return env


def test_archive_refuses_with_running_labelled_agent(window):
    window.data["agents"] = [{"id": "w1", "status": "running", "labels": {"ade.lead": LEAD}}]
    window.state("w1", "wks_win1", {"ade.lead": LEAD})
    r = archive(window)
    assert r.returncode == 1 and "w1" in r.stderr
    assert json.loads(r.stdout)["archived"] is False
    assert ["workspace", "archive"] not in window.verbs()


def test_archive_refuses_other_live_agent_in_window_even_when_idle_handled(window):
    window.data["agents"] = [{"id": "x1", "status": "idle", "labels": {}}]
    window.state("x1", "wks_win1")
    r = archive(window, "--idle-handled")
    assert r.returncode == 1 and "other live agent" in r.stderr
    assert ["workspace", "archive"] not in window.verbs()


def test_archive_idle_labelled_needs_the_flag(window):
    window.data["agents"] = [{"id": "w1", "status": "idle", "labels": {"ade.lead": LEAD}}]
    window.state("w1", "wks_win1", {"ade.lead": LEAD})
    assert archive(window).returncode == 1
    assert ["workspace", "archive"] not in window.verbs()
    r = archive(window, "--idle-handled")
    assert r.returncode == 0, r.stderr
    archived = next(c["argv"] for c in window.calls() if c["argv"][:2] == ["workspace", "archive"])
    assert archived == ["workspace", "archive", "wks_win1"]


def test_archive_ignores_agents_in_other_windows_and_closed_ones(window):
    window.data["agents"] = [{"id": "c1", "status": "closed", "labels": {"ade.lead": LEAD}},
                             {"id": "o1", "status": "running", "labels": {}},
                             {"id": "o2", "status": "idle", "labels": {"ade.lead": OTHER_LEAD}}]
    window.state("c1", "wks_win1", {"ade.lead": LEAD})
    window.state("o1", "wks_elsewhere")
    window.state("o2", "wks_win1", {"ade.lead": OTHER_LEAD})  # another lead's agent inside this window
    r = archive(window)
    assert r.returncode == 1 and "o2" in r.stderr and "o1" not in r.stderr
    window.data["agents"] = window.data["agents"][:2]
    r = archive(window)
    assert r.returncode == 0, r.stderr
    assert ["workspace", "archive"] in window.verbs()


def test_archive_unplaceable_live_agent_blocks(window):
    window.data["agents"] = [{"id": "ghost", "status": "running", "labels": {}}]
    r = archive(window)
    assert r.returncode == 1 and "no usable workspaceId" in r.stderr


def test_archive_refuses_ambiguous_and_missing_window(env):
    assert archive(env).returncode == 1 and "no WORKER box for lead" in archive(env).stderr
    env.data["workspaces"] = [{"workspaceId": "wks_a1", "name": WIN}, {"workspaceId": "wks_b2", "name": WIN}]
    r = archive(env)
    assert r.returncode == 1 and "wks_a1" in r.stderr
    assert ["workspace", "archive"] not in env.verbs()


def test_archive_dry_run_archives_nothing(window):
    r = archive(window, "--dry-run")
    assert r.returncode == 0 and json.loads(r.stdout)["archived"] is False
    assert ["workspace", "archive"] not in window.verbs()


@pytest.mark.parametrize("rest", [["paseo", "run", "--no-wait", "BRIEF"], ["run", "--no-wait", "BRIEF"],
                                  ["paseo run --provider x --no-wait", "--no-wait", "BRIEF"]])
def test_leading_paseo_run_refused(env, rest):
    r = env.run("--lead", LEAD, "--slice", "alpha", "--", *rest)
    assert r.returncode == 1 and ("leading `paseo run`" in r.stderr or "first argument" in r.stderr)
    assert not env.calls()


def test_foreground_run_refused(env):
    r = env.run("--lead", LEAD, "--slice", "alpha", "--", "--provider", "claude/sonnet", "BRIEF")
    assert r.returncode == 1 and "--no-wait" in r.stderr and not env.calls()


def test_non_uuid_agent_id_refused(env):
    env.data["run_out"]["agentId"] = "--evil"
    r = launch(env)
    assert r.returncode == 1 and "unusable agentId" in r.stderr
    assert ["workspace", "rename"] not in env.verbs()


def test_other_leads_window_is_never_picked_without_a_middle(env):
    env.data["workspaces"] = [{"workspaceId": "wks_o1", "name": WIN, "cwd": "/repo"}]
    env.data["agents"] = [{"id": "o9", "status": "running", "labels": {"ade.lead": OTHER_LEAD}}]
    env.state("o9", "wks_o1", {"ade.lead": OTHER_LEAD})
    r = env.run("--lead", LEAD, "--slice", "alpha", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr  # the stranger's window is not this lead's box: the lead opens its own
    run = run_argv(env)
    assert run[run.index("--new-workspace") + 1] == "local" and "--workspace" not in run
    assert rename_calls(env) == [["workspace", "rename", "wks_abc123", CURRENT_WIN]]


def test_no_middle_reuses_the_window_holding_the_leads_labelled_agent(env):
    env.data["workspaces"] = [{"workspaceId": "wks_o1", "name": "WORKER repo (Other)", "cwd": "/repo"},
                              {"workspaceId": "wks_me", "name": WIN, "cwd": "/repo/lead"}]
    env.data["agents"] = [{"id": "w1", "status": "running", "labels": {"ade.lead": LEAD}}]
    env.state("w1", "wks_me", {"ade.lead": LEAD})
    r = env.run("--lead", LEAD, "--slice", "alpha", "--repo", "repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    run = run_argv(env)
    assert run[run.index("--workspace") + 1] == "wks_me"
    assert run[run.index("--cwd") + 1] == "/repo/lead"  # the window's own cwd


def test_a_different_middle_reuses_the_owned_box_not_a_second_window(env):
    """The old typo guard is gone (operator ruling 2026-11-14): --window-middle never opens a second box beside an owned one."""
    env.data["workspaces"] = [{"workspaceId": "wks_me", "name": WIN, "cwd": "/repo"}]
    env.data["agents"] = [{"id": "w1", "status": "running", "labels": {"ade.lead": LEAD}}]
    env.state("w1", "wks_me", {"ade.lead": LEAD})
    r = env.run("--lead", LEAD, "--slice", "alpha", "--window-middle", "Typo", "--cwd", "/repo", "--", "--no-wait", "B")
    assert r.returncode == 0, r.stderr
    run = run_argv(env)
    assert run[run.index("--workspace") + 1] == "wks_me" and "--new-workspace" not in run
    assert rename_calls(env) == [] and json.loads(r.stdout)["windowName"] == WIN


def test_archive_no_middle_ignores_another_leads_window(env):
    env.data["workspaces"] = [{"workspaceId": "wks_o1", "name": f"WORKERS x {OTHER_LEAD}", "cwd": "/repo"}]
    r = archive(env)
    assert r.returncode == 1 and "no WORKER box for lead" in r.stderr
    assert ["workspace", "archive"] not in env.verbs()


def test_archive_ignores_archived_agents(window):
    window.data["agents"] = [{"id": "z1", "status": "idle", "archived": True, "labels": {"ade.lead": LEAD}}]
    window.state("z1", "wks_win1", {"ade.lead": LEAD})
    r = archive(window)
    assert r.returncode == 0, r.stderr


def test_archive_state_file_without_workspace_id_blocks(window):
    window.data["agents"] = [{"id": "n1", "status": "idle", "labels": {}}]
    p = window.home / "agents/proj/n1.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"id": "n1"}))
    r = archive(window)
    assert r.returncode == 1 and "n1" in r.stderr


def test_archive_blocks_an_agent_with_two_state_files(window):
    """Paseo writes a moved record's new file before it unlinks the old one; a stale copy (sorting first) naming another
    window must not let archive-window skip a running worker (adversary PR 910 LOW-2): two files = an unknown window."""
    window.data["agents"] = [{"id": "w1", "status": "running", "labels": {"ade.lead": LEAD}}]
    window.state("w1", "wks_win1", {"ade.lead": LEAD})                         # agents/proj/w1.json: the live record
    stale = window.home / "agents/aaa-old/w1.json"                              # sorts first
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text(json.dumps({"id": "w1", "workspaceId": "wks_elsewhere", "labels": {"ade.lead": LEAD}}))
    r = archive(window, "--idle-handled")
    assert r.returncode == 1 and "w1" in r.stderr and "no usable workspaceId" in r.stderr
    assert ["workspace", "archive"] not in window.verbs()
    stale.unlink()                                                              # one file again: the running worker blocks as usual
    r = archive(window, "--idle-handled")
    assert r.returncode == 1 and "w1" in r.stderr and "no usable workspaceId" not in r.stderr


def test_archive_waits_for_the_lead_lock(window):
    import fcntl
    import threading
    lock_dir = Path(os.environ["ADE_WORKER_RUN_STATE"])
    lock_dir.mkdir(parents=True, exist_ok=True)
    fh = (lock_dir / f"{LEAD}.lock").open("a")
    fcntl.flock(fh, fcntl.LOCK_EX)
    window.flush()
    proc = subprocess.Popen([sys.executable, str(SCRIPT), "archive-window", "--lead", LEAD, "--window-middle", "Wave 7"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    t = threading.Timer(1.5, fh.close)
    t.start()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)
        assert not window.calls()  # no paseo call before the lock is free
        assert proc.wait(timeout=20) == 0
    finally:
        t.cancel()
        proc.kill()
        proc.communicate()


@pytest.mark.parametrize("existing", [False, True])
def test_launch_waits_for_the_lead_lock(env, existing):
    import fcntl
    import threading
    if existing:
        env.data["workspaces"] = [{"workspaceId": "wks_me", "name": WIN, "cwd": "/repo"}]
    lock_dir = Path(os.environ["ADE_WORKER_RUN_STATE"])
    lock_dir.mkdir(parents=True, exist_ok=True)
    fh = (lock_dir / f"{LEAD}.lock").open("a")
    fcntl.flock(fh, fcntl.LOCK_EX)
    env.flush()
    proc = subprocess.Popen([sys.executable, str(SCRIPT), "--lead", LEAD, "--slice", "alpha", "--window-middle",
                             "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    t = threading.Timer(1.5, fh.close)
    t.start()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            proc.wait(timeout=1.0)
        assert not env.calls()
        assert proc.wait(timeout=20) == 0
    finally:
        t.cancel()
        proc.kill()
        proc.communicate()


def test_lead_that_is_not_the_caller_refused(env, monkeypatch):
    monkeypatch.setenv("PASEO_AGENT_ID", OTHER_LEAD)
    r = launch(env)
    assert r.returncode == 1 and "not this agent" in r.stderr and not env.calls()
    r = archive(env, "--idle-handled")
    assert r.returncode == 1 and "not this agent" in r.stderr and not env.calls()


def test_on_behalf_of_lead_allows_it(env, monkeypatch):
    # the stub renames the minted window, so the archive below finds it
    monkeypatch.setenv("PASEO_AGENT_ID", OTHER_LEAD)
    r = launch(env, "alpha", "--on-behalf-of-lead")  # mints the window
    assert r.returncode == 0
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert [run[i + 1] for i, x in enumerate(run) if x == "--label"] == [f"ade.lead={LEAD}", "slice=alpha", "ade.box=WORKER", "ade.repo=repo"]
    assert json.loads(r.stdout)["tabName"] == "worker alpha"
    env.data = json.loads(env.data_path.read_text())  # keep the stub's rename
    assert archive(env, "--on-behalf-of-lead", "--dry-run").returncode == 0


def test_no_caller_agent_id_needs_no_flag(env, monkeypatch):
    monkeypatch.delenv("PASEO_AGENT_ID")
    assert launch(env).returncode == 0


# --- 2026-11-13 naming ruling: `<KIND> <repo> (<work>)`, lead id out of window names, legacy migration, MAIN placement -------

def rename_calls(env):
    return [c["argv"] for c in env.calls() if c["argv"][:2] == ["workspace", "rename"]]


def run_argv(env):
    return next(c["argv"] for c in env.calls() if c["argv"][0] == "run")


def member(env, agent, wks, lead=LEAD, status="running"):
    env.data.setdefault("agents", []).append({"id": agent, "status": status, "labels": {"ade.lead": lead}})
    env.state(agent, wks, {"ade.lead": lead})


def test_new_window_is_minted_in_the_kind_repo_work_form(env):
    assert launch(env).returncode == 0
    assert rename_calls(env) == [["workspace", "rename", "wks_abc123", CURRENT_WIN]]
    assert LEAD not in rename_calls(env)[0][3]  # the lead id lives in the tab name and the label, not the window name


def test_explicit_repo_wins_over_the_cwd(env):
    assert launch(env, "alpha", "--repo", "djbclark-ade").returncode == 0
    assert rename_calls(env)[0][3] == "WORKERS djbclark-ade"


def test_repo_comes_from_the_main_checkout_even_in_a_linked_worktree(env, tmp_path):
    main = tmp_path / "my-repo"
    main.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(main), *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
    wt = tmp_path / "my-repo-feature-wt"
    git("worktree", "add", "-q", "-b", "feature", str(wt))
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", str(wt), "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr
    assert rename_calls(env)[0][3] == "WORKERS my-repo"
    assert json.loads(r.stdout)["tabName"] == "worker a [wt: my-repo-feature-wt]"  # a --cwd that is a linked worktree is named


def test_first_launch_without_a_middle_opens_the_default_work_box(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["windowName"] == CURRENT_WIN
    assert rename_calls(env) == [["workspace", "rename", "wks_abc123", CURRENT_WIN]]
    assert registry(LEAD) == {"wks_abc123"}


@pytest.mark.parametrize("legacy", [f"workers repo Wave 7 {LEAD}", f"WORKERS repo Wave 7 {LEAD}",
                                    f"workers Wave 7 {LEAD}"])
def test_legacy_window_matched_and_renamed_before_launch(env, legacy):
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": legacy, "cwd": "/repo"}]
    r = launch(env, "beta")
    assert r.returncode == 0, r.stderr
    # foreign_agents (`ls`) runs before the legacy title is migrated.
    assert env.verbs() == [["ls"], ["workspace", "ls"], ["ls"], ["workspace", "rename"], ["run"], ["agent", "update"], ["agent", "inspect"]]
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]]  # `repo ` prefix of the middle is folded into KIND repo
    run = run_argv(env)
    assert run[run.index("--workspace") + 1] == "wks_old1" and "--new-workspace" not in run
    out = json.loads(r.stdout)
    assert out["windowName"] == CURRENT_WIN and out["workspaceId"] == "wks_old1"


def test_legacy_window_matched_without_a_middle_too(env):
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": LEGACY_WIN, "cwd": "/repo"}]
    r = env.run("--lead", LEAD, "--slice", "alpha", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]]


def test_another_leads_legacy_window_is_left_alone(env):
    env.data["workspaces"] = [{"workspaceId": "wks_o1", "name": f"workers repo Wave 7 {OTHER_LEAD}", "cwd": "/repo"}]
    assert launch(env).returncode == 0
    assert "--new-workspace" in run_argv(env) and all(a[2] != "wks_o1" for a in rename_calls(env))


def test_current_name_window_is_not_renamed(window):
    member(window, "w1", "wks_win1")
    assert launch(window).returncode == 0
    assert rename_calls(window) == []


def test_owned_legacy_window_wins_over_unowned_standard_title(env):
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": LEGACY_WIN, "cwd": "/repo"},
                              {"workspaceId": "wks_new1", "name": CURRENT_WIN, "cwd": "/repo"}]
    r = launch(env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["workspaceId"] == "wks_old1"
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]]


def test_window_holding_another_leads_labelled_agent_is_refused(window):
    member(window, "o9", "wks_win1", lead=OTHER_LEAD)
    r = launch(window)
    assert r.returncode == 1 and "another lead's agents" in r.stderr and "o9" in r.stderr
    assert ["run"] not in window.verbs()


def test_another_leads_live_agent_with_two_state_files_makes_the_window_unplaceable_for_a_launch(window):
    """Two state files = an unknown window (adversary PR 926 LOW-2): the agent may be another lead's worker in this window, so a
    launch is refused instead of silently skipping it as `not in this window`."""
    member(window, "o9", "wks_win1", lead=OTHER_LEAD)
    stale = window.home / "agents/aaa-old/o9.json"                               # sorts before agents/proj/o9.json
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text(json.dumps({"id": "o9", "workspaceId": "wks_elsewhere", "labels": {"ade.lead": OTHER_LEAD}}))
    r = launch(window)
    assert r.returncode == 1 and "another lead's agents" in r.stderr and "o9" in r.stderr and "two Paseo state files" in r.stderr
    assert ["run"] not in window.verbs()
    stale.unlink()                                                               # one file: it names this window, still foreign
    r = launch(window)
    assert r.returncode == 1 and "two Paseo state files" not in r.stderr


def _dup_state(env, agent, wks_a, wks_b, lead=OTHER_LEAD, status="running", labels=True):
    """An agent with two state files, one naming wks_a and one naming wks_b (Paseo's moved-record leftover)."""
    env.data.setdefault("agents", []).append({"id": agent, "status": status, "labels": {"ade.lead": lead}})
    lab = {"ade.lead": lead} if labels else {}
    for sub, wks in (("proj", wks_a), ("aaa-old", wks_b)):
        f = env.home / "agents" / sub / f"{agent}.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"id": agent, "workspaceId": wks, "labels": lab}))


@pytest.mark.parametrize("who", ["other-lead", "unlabelled"])
def test_a_duplicate_state_file_naming_only_other_windows_does_not_refuse_this_leads_box(window, who):
    """Adversary PR 926 r2 LOW-1 (P1, P2): an agent whose copies both name other windows is in one of those, never in this box."""
    member(window, "w1", "wks_win1")  # this lead's own worker in its box
    _dup_state(window, "z9", "wks_elsewhere", "wks_else2", labels=who == "other-lead")
    r = launch(window)
    assert r.returncode == 0, r.stderr
    assert any(v == ["run"] for v in window.verbs())
    r = archive(window)                                          # the same box is archived by the same rule: no foreign refusal
    assert "two Paseo state files" not in r.stderr


@pytest.mark.parametrize("status", ["running", "closed"])
def test_duplicate_state_files_both_naming_this_window_refuse_a_launch_closed_or_live(window, status):
    """Adversary PR 926 r2 LOW-1 (P7, P8): another lead's agent whose copies both name this window is refused, closed included."""
    _dup_state(window, "o9", "wks_win1", "wks_win1", status=status)
    r = launch(window)
    assert r.returncode == 1 and "another lead's agents" in r.stderr and "o9" in r.stderr and ["run"] not in window.verbs()


def test_a_live_agent_with_an_unreadable_second_state_file_makes_the_window_unplaceable(window):
    member(window, "o9", "wks_elsewhere", lead=OTHER_LEAD)
    bad = window.home / "agents/aaa-old/o9.json"
    bad.parent.mkdir(parents=True, exist_ok=True)
    bad.write_text("{not json")
    r = launch(window)
    assert r.returncode == 1 and "o9" in r.stderr and "unreadable" in r.stderr and ["run"] not in window.verbs()


def test_window_holding_only_another_leads_closed_agent_is_refused(env):
    env.data["workspaces"] = [{"workspaceId": "wks_b1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_b1")  # the lead's box (by its record) that once held another lead's worker
    member(env, "o9", "wks_b1", lead=OTHER_LEAD, status="closed")
    r = launch(env)
    assert r.returncode == 1 and "another lead's agents" in r.stderr and ["run"] not in env.verbs()  # F3


def test_window_registered_to_another_lead_is_never_taken_by_launch_and_refused_by_archive(env):
    env.data["workspaces"] = [{"workspaceId": "wks_b1", "name": WIN, "cwd": "/repo"}]
    own(OTHER_LEAD, "wks_b1")
    r = launch(env)  # a launch looks for the lead's own boxes only: the other lead's window is not one, so it opens its own
    assert r.returncode == 0, r.stderr
    run = run_argv(env)
    assert "--new-workspace" in run and all(a[2] != "wks_b1" for a in rename_calls(env)) and registry(OTHER_LEAD) == {"wks_b1"}
    env.data["workspaces"] = [{"workspaceId": "wks_b1", "name": WIN, "cwd": "/repo"}]  # only the stranger's window by that name
    r = archive(env)
    assert r.returncode == 1 and "registered to lead" in r.stderr
    assert ["workspace", "archive"] not in env.verbs()


def test_archive_refuses_a_same_named_window_nothing_shows_is_ours(env):  # F1
    env.data["workspaces"] = [{"workspaceId": "wks_b1", "name": WIN, "cwd": "/repo"}]
    r = archive(env)
    assert r.returncode == 1 and "never confers ownership" in r.stderr and ["workspace", "archive"] not in env.verbs()
    r = env.run("archive-window", "--lead", LEAD, "--window-middle", "Wave 7", "--repo", "other")
    assert r.returncode == 1 and ["workspace", "archive"] not in env.verbs()
    member(env, "o9", "wks_b1", lead=OTHER_LEAD, status="closed")  # another lead's closed worker: foreign, refused
    r = archive(env)
    assert r.returncode == 1 and "another lead's agents" in r.stderr and ["workspace", "archive"] not in env.verbs()


def test_launch_never_adopts_an_unclaimed_same_named_window(env):
    """A launch finds boxes by ownership only (find_window middle=None): a window of the right name nothing shows is the lead's
    is left alone and the lead opens (and records) its own, so a name alone still never confers ownership."""
    env.data["workspaces"] = [{"workspaceId": "wks_u1", "name": WIN, "cwd": "/repo"}]
    assert launch(env).returncode == 0
    assert "--new-workspace" in run_argv(env) and registry(LEAD) == {"wks_abc123"}
    env.data = json.loads(env.data_path.read_text())  # the stub's rename of the minted window
    r = env.run("archive-window", "--lead", LEAD, "--dry-run", "--repo", "repo")  # the record finds its own window, not the namesake
    assert r.returncode == 0 and json.loads(r.stdout)["workspaceId"] == "wks_abc123", r.stderr


def test_minting_records_the_window_and_archive_unrecords_it(env):
    assert launch(env).returncode == 0
    assert registry(LEAD) == {"wks_abc123"}
    env.data = json.loads(env.data_path.read_text())
    assert archive(env).returncode == 0
    assert registry(LEAD) == set()


def test_unreadable_window_record_fails_closed(window):
    (Path(os.environ["ADE_WORKER_RUN_STATE"]) / f"{LEAD}.windows.json").write_text("not json")
    r = launch(window)
    assert r.returncode == 1 and "unreadable" in r.stderr and ["run"] not in window.verbs()


def test_legacy_migration_keeps_another_leads_window_untouched(env):
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": LEGACY_WIN, "cwd": "/repo"},
                              {"workspaceId": "wks_b1", "name": CURRENT_WIN, "cwd": "/repo"}]
    own(OTHER_LEAD, "wks_b1")
    r = env.run("--lead", LEAD, "--slice", "a", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["workspaceId"] == "wks_old1"
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]]


def test_legacy_migration_records_ownership_even_if_the_launch_then_fails(env):  # F2 / probe S3
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": LEGACY_WIN, "cwd": "/repo"}]
    env.data["run_rc"] = 3
    assert launch(env).returncode == 1
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]] and registry(LEAD) == {"wks_old1"}
    env.data = json.loads(env.data_path.read_text())
    env.data["run_rc"] = 0
    assert archive(env).returncode == 0  # still ours, found by the record, not by the vanished lead id


def test_an_unbuildable_legacy_name_does_not_block_other_calls(env):  # F8
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": f"workers a  b {LEAD}", "cwd": "/repo"},
                              {"workspaceId": "wks_new1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_new1")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert archive(env).returncode == 0  # the archive path never builds the legacy name


@pytest.mark.parametrize("key", ["ade.lead ", " ade.lead", "ade.lead\t"])
def test_label_keys_with_whitespace_are_refused(env, key):  # F7
    r = env.run("--lead", LEAD, "--slice", "alpha", "--", "--no-wait", "--label", f"{key}={OTHER_LEAD}", "BRIEF")
    assert r.returncode == 1 and not env.calls()


@pytest.mark.parametrize("name", ["Workers repo (Wave 7)", "WORKERS repo Wave 7", "WORKER repo (Wave 7) x", "worker repo (Wave 7)",
                                  "WORKER  repo (Wave 7)", "MAIN repo (Wave 7)", "LEAD repo (Wave 7)", "USER repo (Wave 7)",
                                  "OTHER repo (Wave 7)", "WORKERS  repo (Wave 7)"])
def test_near_miss_names_are_not_matched(env, name):
    env.data["workspaces"] = [{"workspaceId": "wks_nm1", "name": name, "cwd": "/repo"}]
    assert launch(env).returncode == 0
    assert "--new-workspace" in run_argv(env) and all(a[2] != "wks_nm1" for a in rename_calls(env))


def test_archive_accepts_both_spellings_and_never_migrates(env):
    own(LEAD, "wks_w1")
    for name in (WIN, LEGACY_WIN):
        env.data["workspaces"] = [{"workspaceId": "wks_w1", "name": name, "cwd": "/repo"}]
        env.calls_path.unlink(missing_ok=True)
        r = archive(env)
        assert r.returncode == 0, r.stderr
        assert ["workspace", "archive", "wks_w1"] in [c["argv"] for c in env.calls()]
        assert rename_calls(env) == []


def test_archive_never_archives_lead_windows_or_the_other_box_by_default(env):
    env.data["workspaces"] = [{"workspaceId": LEAD_WKS, "name": LEAD_NAME},
                              {"workspaceId": "wks_u1", "name": "OTHER repo (Wave 7)"},
                              {"workspaceId": "wks_m1", "name": "MAIN repo (Wave 9)"}]  # a 2026-11-13 name is still a LEAD window
    member(env, "w1", LEAD_WKS, status="idle")  # even a window holding the lead's own labelled agent
    own(LEAD, "wks_u1")
    for extra in ([], ["--placement", "worker"]):
        r = archive(env, "--idle-handled", *extra)
        assert r.returncode == 1 and "no WORKER box for lead" in r.stderr
    r = archive(env, "--idle-handled", "--placement", "other")  # the OTHER box is archivable, but only when asked for
    assert r.returncode == 0, r.stderr
    assert [c["argv"] for c in env.calls() if c["argv"][:2] == ["workspace", "archive"]] == [["workspace", "archive", "wks_u1"]]


def test_archive_finds_the_window_by_membership_without_a_middle(window):
    member(window, "w1", "wks_win1", status="idle")
    r = window.run("archive-window", "--lead", LEAD, "--idle-handled")
    assert r.returncode == 0, r.stderr
    assert ["workspace", "archive", "wks_win1"] in [c["argv"] for c in window.calls()]


def test_archive_without_a_middle_finds_an_emptied_window_by_the_record_only(window, env=None):
    r = window.run("archive-window", "--lead", LEAD)  # the window record (written at mint/migrate/adopt) proves it is ours
    assert r.returncode == 0, r.stderr
    (Path(os.environ["ADE_WORKER_RUN_STATE"]) / f"{LEAD}.windows.json").unlink()
    window.calls_path.unlink()
    r = window.run("archive-window", "--lead", LEAD)  # no record, no labelled agent: nothing to find it by
    assert r.returncode == 1 and "--window-middle" in r.stderr


def test_archive_ignores_a_main_placed_worker_in_the_lead_window(window):
    window.data["workspaces"].append({"workspaceId": LEAD_WKS, "name": LEAD_NAME})
    window.data["agents"] = [{"id": "m1", "status": "running", "labels": {"ade.lead": LEAD, "ade.placement": "main"}}]
    window.state("m1", LEAD_WKS, {"ade.lead": LEAD, "ade.placement": "main"})
    r = archive(window)
    assert r.returncode == 0, r.stderr
    assert ["workspace", "archive", "wks_win1"] in [c["argv"] for c in window.calls()]


def test_archive_still_blocks_on_a_main_labelled_agent_inside_the_workers_window(window):
    window.data["agents"] = [{"id": "m2", "status": "running", "labels": {"ade.lead": LEAD, "ade.placement": "main"}}]
    window.state("m2", "wks_win1", {"ade.lead": LEAD, "ade.placement": "main"})
    r = archive(window)
    assert r.returncode == 1 and "m2" in r.stderr


def test_archive_blockers_are_scoped_to_the_target_window_not_the_lead_label(window):
    """A busy worker of the same lead in another WORKER window never blocks this one; a busy one inside it still does."""
    window.data["workspaces"].append({"workspaceId": "wks_winB", "name": "WORKER repo (Other work)", "cwd": "/repo"})
    own(LEAD, "wks_win1", "wks_winB")
    window.data["agents"] = [{"id": "a1", "status": "idle", "labels": {"ade.lead": LEAD}},
                             {"id": "b1", "status": "running", "labels": {"ade.lead": LEAD}}]
    window.state("a1", "wks_win1", {"ade.lead": LEAD})
    window.state("b1", "wks_winB", {"ade.lead": LEAD})
    r = archive(window, "--idle-handled")
    assert r.returncode == 0, r.stderr
    assert "b1" not in r.stderr and json.loads(r.stdout)["blockers"] == []
    assert ["workspace", "archive", "wks_win1"] in [c["argv"] for c in window.calls()]
    window.data["agents"].append({"id": "a2", "status": "running", "labels": {"ade.lead": LEAD}})
    window.state("a2", "wks_win1", {"ade.lead": LEAD})
    r = archive(window, "--idle-handled")
    assert r.returncode == 1 and "a2" in r.stderr and "b1" not in r.stderr and "a1" not in r.stderr


@pytest.fixture
def main_env(env):
    env.state(LEAD, LEAD_WKS)
    env.data["workspaces"] = [{"workspaceId": LEAD_WKS, "name": LEAD_NAME, "cwd": "/repo/lead"}]
    env.data["run_err"] = ""
    return env


def interactive(env, *extra, slice_name="op1", cwd=None):
    return env.run("--lead", LEAD, "--slice", slice_name, *extra, "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF", cwd=cwd)


@pytest.mark.parametrize("flag", [["--placement", "main"], ["--placement", "lead"], ["--interactive"]])
def test_main_placement_launches_into_the_leads_window(main_env, flag):
    r = interactive(main_env, *flag)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out.pop("reportPath").endswith("/op1-report.md") and out.pop("donePath").endswith("/op1-report.md.done")
    assert out == {"agentId": AGENT, "workspaceId": LEAD_WKS, "windowName": LEAD_NAME, "tabName": "worker op1"}
    run = run_argv(main_env)
    assert run[run.index("--workspace") + 1] == LEAD_WKS and "--new-workspace" not in run
    assert run[run.index("--cwd") + 1] == "/repo/lead"
    assert [run[i + 1] for i, x in enumerate(run) if x == "--label"][:3] == [f"ade.lead={LEAD}", "slice=op1", "ade.box=LEAD"]
    assert "ade.placement=main" in [run[i + 1] for i, x in enumerate(run) if x == "--label"]
    assert rename_calls(main_env) == []  # an already-LEAD window is not renamed by a launch
    assert LEAD_WKS not in registry(LEAD)  # the record means "WORKER windows": a LEAD launch never writes it
    assert all(c["env"]["PASEO_WORKSPACE_ID"] is None for c in main_env.calls())
    assert ["agent", "update", AGENT, "--name", "worker op1"] in [c["argv"] for c in main_env.calls()]


def test_main_placement_uses_the_agent_record_not_the_ambient_workspace_id(main_env, monkeypatch):
    monkeypatch.delenv("PASEO_WORKSPACE_ID")
    r = interactive(main_env, "--interactive")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["workspaceId"] == LEAD_WKS  # not the ambient wks_ambient


@pytest.mark.parametrize("old", ["MAIN repo Wave 7", "MAIN repo (Wave 7)"])
def test_main_placement_migrates_a_2026_11_13_main_name_to_lead_first(main_env, old):
    main_env.data["workspaces"][0]["name"] = old
    main_env.data["workspaces"][0]["cwd"] = "/repo"
    r = interactive(main_env, "--interactive", "--cwd", "/repo")
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, LEAD_NAME]]
    assert main_env.verbs().index(["workspace", "rename"]) < main_env.verbs().index(["run"])
    assert json.loads(r.stdout)["windowName"] == LEAD_NAME


@pytest.mark.parametrize("name", ["Daniel debugging Venice", "djbclark-ade Wave 7", "master", "MAINTAIN x", "Main x"])
def test_main_placement_accepts_human_renamed_lead_window(no_path_main_env, name):
    """Carried #126 (2026-11-25, no PATH mutation): --placement lead resolves the lead's window from its agent record and
    never refuses just because a human renamed the window away from `LEAD ...`."""
    no_path_main_env.data["workspaces"][0]["name"] = name
    r = interactive(no_path_main_env, "--interactive")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["workspaceId"] == LEAD_WKS and out["windowName"] == name
    assert rename_calls(no_path_main_env) == []


def test_main_placement_refuses_structurally_registered_worker_or_other_box(no_path_main_env):
    """Structured metadata (not display name, no PATH mutation) prevents launching --placement lead into a registered WORKER/OTHER box."""
    state = Path(os.environ["ADE_WORKER_RUN_STATE"])
    state.mkdir(parents=True, exist_ok=True)
    (state / f"{LEAD}.windows.json").write_text(json.dumps({
        "windows": [LEAD_WKS],
        "entries": {LEAD_WKS: {"windowId": LEAD_WKS, "box": "WORKER", "repo": "repo", "lead": LEAD}},
    }))
    r = interactive(no_path_main_env, "--interactive")
    assert r.returncode == 1 and "registered as a WORKER box" in r.stderr
    assert ["run"] not in no_path_main_env.verbs() and rename_calls(no_path_main_env) == []


def test_main_placement_needs_the_lead_to_be_the_caller(main_env, monkeypatch):
    monkeypatch.setenv("PASEO_AGENT_ID", OTHER_LEAD)
    r = interactive(main_env, "--interactive", "--on-behalf-of-lead")
    assert r.returncode == 1 and "run it as the lead itself" in r.stderr and not main_env.calls()
    monkeypatch.delenv("PASEO_AGENT_ID")
    r = interactive(main_env, "--interactive")
    assert r.returncode == 1 and "run it as the lead itself" in r.stderr and not main_env.calls()


def test_main_placement_without_a_state_file_workspace_refuses(env):
    env.data["workspaces"] = [{"workspaceId": LEAD_WKS, "name": "LEAD repo (x)", "cwd": "/repo"}]
    r = interactive(env, "--interactive")
    assert r.returncode == 1 and "own window is unknown" in r.stderr and ["run"] not in env.verbs()


def test_main_placement_window_missing_from_the_listing_refuses(main_env):
    main_env.data["workspaces"] = []
    r = interactive(main_env, "--interactive")
    assert r.returncode == 1 and "not in `paseo workspace ls" in r.stderr and ["run"] not in main_env.verbs()


def test_main_placement_refuses_window_middle(main_env):
    r = interactive(main_env, "--interactive", "--window-middle", "x")
    assert r.returncode == 1 and "--window-middle" in r.stderr and not main_env.calls()


def error_line(r):
    """The last stderr line: every refusal ends the run with exactly one `ade-worker-run: error: <reason>` line."""
    lines = r.stderr.strip().splitlines()
    assert lines and lines[-1].startswith("ade-worker-run: error: "), r.stderr
    reason = lines[-1][len("ade-worker-run: error: "):]
    assert reason.strip(), r.stderr
    return reason


def lead_refusal_window_middle(env):
    return interactive(env, "--placement", "lead", "--window-middle", "tendcf nix-darwin", "--cwd", "/repo/lead"), "drop --window-middle"


def lead_refusal_no_state_file(env):
    (env.home / "agents/proj" / f"{LEAD}.json").unlink()
    return interactive(env, "--placement", "lead"), "own window is unknown"


def lead_refusal_window_not_listed(env):
    env.data["workspaces"] = []
    return interactive(env, "--placement", "lead"), "not in `paseo workspace ls"


def lead_refusal_not_the_caller(env):
    os.environ["PASEO_AGENT_ID"] = OTHER_LEAD
    return interactive(env, "--placement", "lead", "--on-behalf-of-lead"), "run it as the lead itself"


def lead_refusal_home_directory(env):
    env.data["workspaces"][0]["cwd"] = os.path.expanduser("~")
    return interactive(env, "--placement", "lead"), "outside the home directory"


def lead_refusal_cwd_differs(env):
    return interactive(env, "--placement", "lead", "--cwd", "/somewhere/else"), "paseo ignores --cwd"


def lead_refusal_worker_box(env):
    state = Path(os.environ["ADE_WORKER_RUN_STATE"])
    state.mkdir(parents=True, exist_ok=True)
    (state / f"{LEAD}.windows.json").write_text(json.dumps({
        "windows": [LEAD_WKS], "entries": {LEAD_WKS: {"windowId": LEAD_WKS, "box": "WORKER", "repo": "repo", "lead": LEAD}}}))
    return interactive(env, "--placement", "lead"), "registered as a WORKER box"


def lead_refusal_run_fails_with_stderr_only(env):
    env.data.update(run_rc=1, run_no_stdout=True, run_err="boom: provider unavailable\n")
    return interactive(env, "--placement", "lead"), "paseo run failed (rc 1): boom: provider unavailable"


def lead_refusal_run_fails_silently(env):
    env.data.update(run_rc=1, run_no_stdout=True, run_err="")
    return interactive(env, "--placement", "lead"), "paseo printed nothing"


@pytest.mark.parametrize("scenario", [lead_refusal_window_middle, lead_refusal_no_state_file, lead_refusal_window_not_listed,
                                      lead_refusal_not_the_caller, lead_refusal_home_directory, lead_refusal_cwd_differs,
                                      lead_refusal_worker_box, lead_refusal_run_fails_with_stderr_only,
                                      lead_refusal_run_fails_silently], ids=lambda f: f.__name__[len("lead_refusal_"):])
def test_every_lead_placement_refusal_says_why_on_stderr(main_env, monkeypatch, scenario):
    """2026-12-05: `--placement lead` with --window-middle exited 1 and its caller read the refusal as one more info line (`silent
    exit 1`). Each refusal path under --placement lead ends stderr with one `error:` line that names its reason."""
    monkeypatch.setenv("PASEO_AGENT_ID", LEAD)
    r, expected = scenario(main_env)
    assert r.returncode == 1 and r.stdout == "", (r.returncode, r.stdout)
    assert expected in error_line(r), r.stderr


def test_a_refusal_quoting_multiline_control_byte_paseo_stderr_is_one_escaped_line(main_env, monkeypatch):
    """PR 1330 review (adversary L1, Bugbot): paseo's stderr is quoted into the refusal, so a newline, ESC or BEL in it must not split
    the `error:` line or reach the caller's terminal raw."""
    monkeypatch.setenv("PASEO_AGENT_ID", LEAD)
    main_env.data.update(run_rc=1, run_no_stdout=True, run_err="line one\nline two\x1b]0;pwned\x07 tail\n")
    r = interactive(main_env, "--placement", "lead")
    assert r.returncode == 1
    last = r.stderr.rstrip("\n").splitlines()[-1]
    assert last.startswith("ade-worker-run: error: paseo run failed (rc 1): line one"), r.stderr
    assert "line two" in last and "\\n" in last and "\\x1b" in last and "\\x07" in last, last
    assert "\x1b" not in last and "\x07" not in last and "\r" not in last


def test_a_refusal_with_no_message_still_prints_a_reason(env, monkeypatch, capsys):
    """The backstop: an empty `Refused()` (a paseo or catalog error whose text is blank) still prints a reason and exits 1."""
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_empty_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_empty_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)

    def refuse(opts, rest):
        raise mod.Refused("")
    monkeypatch.setattr(mod, "launch", refuse)
    assert mod.main(["--lead", LEAD, "--slice", "alpha", "--placement", "lead", "--", "--no-wait", "B"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("ade-worker-run: error: refused with no reason recorded (Refused)"), err


def test_default_placement_still_uses_the_workers_window(main_env):
    main_env.data["run_err"] = "Created workspace wks_abc123 - master (master)\n"
    assert launch(main_env).returncode == 0
    assert "--new-workspace" in run_argv(main_env)


def test_ade_placement_label_is_owned(env):
    r = env.run("--lead", LEAD, "--slice", "alpha", "--", "--no-wait", "--label", "ade.placement=other", "BRIEF")
    assert r.returncode == 1 and "set by ade-worker-run" in r.stderr and not env.calls()


@pytest.mark.parametrize("old", ["djbclark-ade Wave 7", "repo Wave 7", "master", "MAIN repo Wave 7", "MAIN repo (Wave 7)"])
@pytest.mark.parametrize("verb", ["rename-main", "rename-lead"])
def test_rename_main_converts_the_name(main_env, old, verb):
    main_env.data["workspaces"][0]["name"] = old
    r = main_env.run(verb, "--lead", LEAD, "--repo", "repo")
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, LEAD_NAME]]
    assert json.loads(r.stdout)["renamed"] is True


def test_rename_lead_backfills_tab_with_window_already_named(main_env):
    main_env.data["agents"].append({"id": LEAD, "name": "Queue reliability", "status": "idle"})
    r = main_env.run("rename-lead", "--lead", LEAD)
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == []
    assert json.loads(r.stdout)["tabName"] == "LEAD Queue reliability"
    assert ["agent", "update", LEAD, "--name=LEAD Queue reliability", "--force-user-title"] in [
        call["argv"] for call in main_env.calls()
    ]


HOME_DIR = os.path.expanduser("~")


def rename_lead(env, *extra):
    return env.run("rename-lead", "--lead", LEAD, *extra)


@pytest.mark.parametrize("name", ["LEAD tendcf", "MAIN tendcf", "LEAD djbclark (LEAD tendcf)", "master"])
@pytest.mark.parametrize("args", [(), ("--repo", "tendcf")])
def test_home_directory_workspace_cannot_be_renamed_as_repo_lead(main_env, name, args):
    main_env.data["workspaces"][0].update(name=name, cwd=HOME_DIR)
    r = rename_lead(main_env, *args)
    assert r.returncode == 1 and "outside the home directory" in r.stderr
    assert rename_calls(main_env) == []


def test_explicit_repo_corrects_the_lead_workspace_title(main_env):
    r = rename_lead(main_env, "--repo", "other", "--window-middle", "Wave 9")
    assert r.returncode == 0 and rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, "LEAD other"]]


def test_a_launch_with_repo_never_renames_a_current_lead_window(main_env):
    r = interactive(main_env, "--placement", "lead", "--repo", "other")
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == []


def test_rename_main_is_a_noop_on_a_standard_lead_name_and_omits_work(main_env):
    r = main_env.run("rename-main", "--lead", LEAD)
    assert r.returncode == 0 and json.loads(r.stdout)["renamed"] is False and rename_calls(main_env) == []
    main_env.data["workspaces"][0]["name"] = "master"
    r = main_env.run("rename-lead", "--lead", LEAD, "--window-middle", "Wave 8")
    assert r.returncode == 0 and rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, "LEAD lead"]]


@pytest.mark.parametrize("name", ["WORKER repo (Wave 7)", "OTHER repo (Wave 7)", "WORKERS repo (Wave 7)", "USER repo (Wave 7)",
                                  f"workers repo Wave 7 {LEAD}"])
def test_rename_main_refuses_a_worker_or_other_window(main_env, name):
    main_env.data["workspaces"][0]["name"] = name
    r = main_env.run("rename-main", "--lead", LEAD)
    assert r.returncode == 1 and rename_calls(main_env) == []


def test_rename_main_needs_the_lead_to_be_the_caller_and_valid_work(main_env, monkeypatch):
    main_env.data["workspaces"][0]["name"] = "master"
    r = main_env.run("rename-main", "--lead", LEAD, "--window-middle", "x" * 100)
    assert r.returncode == 1 and "100 characters" in r.stderr and rename_calls(main_env) == []
    monkeypatch.setenv("PASEO_AGENT_ID", OTHER_LEAD)
    r = main_env.run("rename-main", "--lead", LEAD)
    assert r.returncode == 1 and "run it as the lead itself" in r.stderr


# --- delivery footer line (lead add-on, 2026-11-13) ----------------------------------------------------------------------

def test_footer_line_is_appended_to_the_brief_once(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert run_argv(env)[-1] == f"BRIEF\n\n{ftail(env, 'a')}"
    assert (ROOT / "docs/dispatch-footer.md").is_file() and str(ROOT) in FOOTER_LINE  # an absolute path from the repo root


@pytest.mark.parametrize(
    ("ticket", "path", "quoted"),
    [
        (None, "/repo/lead worktree", "'/repo/lead worktree'"),
        ("T03", "/repo/lead worktree", "'/repo/lead worktree'"),
        ("T03", "/repo/lead's $(touch marker)", """'/repo/lead'"'"'s $(touch marker)'"""),
    ],
)
def test_footer_names_lead_progress_destination(env, ticket, path, quoted):
    env.state(LEAD, LEAD_WKS)
    state_path = env.home / "agents/proj" / f"{LEAD}.json"
    state = json.loads(state_path.read_text())
    state_path.write_text(json.dumps({**state, "cwd": path}))
    extra = ["--progress-ticket", ticket] if ticket else []
    result = env.run(
        "--lead", LEAD, "--slice", "a", "--cwd", "/repo",
        *extra, "--", "--no-wait", "BRIEF",
    )
    assert result.returncode == 0, result.stderr
    brief = run_argv(env)[-1]
    expected = f"BRIEF\n\n{ftail(env, 'a')}"
    if ticket:
        assert brief.startswith(
            f"{expected}\n\nLead Progress destination: "
            f"PASEO_WORKSPACE_ID={LEAD_WKS}, worktree {quoted}."
        )
        assert f"Assigned Progress ticket: {ticket}." in brief
        assert (
            f"(cd {quoted} && PASEO_WORKSPACE_ID={LEAD_WKS} "
            f"paseo-progress ticket update {ticket} <flags>)"
        ) in brief
    else:
        assert brief == expected


def test_bad_progress_ticket_is_rejected_before_launch(env):
    result = env.run(
        "--lead", LEAD, "--slice", "a", "--cwd", "/repo",
        "--progress-ticket", "T1;x", "--", "--no-wait", "BRIEF",
    )
    assert result.returncode == 1
    assert "--progress-ticket must be a Progress ticket ID" in result.stderr
    assert not env.calls()


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        (["--no-footer"], "because --no-footer was passed"),
        (["--on-behalf-of-lead", "--lead-server-id", "srv_remote"], "for a remote lead"),
    ],
)
def test_ignored_progress_ticket_reports_why(env, extra, reason):
    result = env.run(
        "--lead", LEAD, "--slice", "a", "--cwd", "/repo",
        "--progress-ticket", "T03", *extra, "--", "--no-wait", "BRIEF",
    )
    assert result.returncode == 0, result.stderr
    assert f"ignoring --progress-ticket {reason}" in result.stderr
    assert "Lead Progress destination" not in run_argv(env)[-1]


def test_progress_ticket_without_lead_destination_keeps_delivery_footer(env):
    result = env.run(
        "--lead", LEAD, "--slice", "a", "--cwd", "/repo",
        "--progress-ticket", "T03", "--", "--no-wait", "BRIEF",
    )
    assert result.returncode == 0, result.stderr
    assert "Progress ticket updates unavailable" in result.stderr
    assert run_argv(env)[-1] == f"BRIEF\n\n{ftail(env, 'a')}"


def test_footer_not_doubled_when_the_brief_already_names_it(env):
    brief = f"BRIEF {ROOT}/docs/dispatch-footer.md"
    env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert run_argv(env)[-1] == f"{brief}\n\n{values_line(env, 'a')}"  # no second pointer; the values still follow


def test_no_footer_leaves_the_brief_alone(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--no-footer", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0 and run_argv(env)[-1] == "BRIEF"


@pytest.mark.parametrize("rest", [["--no-wait"], ["--no-wait", "--provider", "claude/sonnet"], ["--no-wait", "-m", "x"]])
def test_footer_refuses_when_the_last_argument_is_not_the_brief(env, rest):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", *rest)
    assert r.returncode == 1 and "brief" in r.stderr and not env.calls()


@pytest.mark.parametrize("flag", ["--prompt-file", "--prompt-file=/tmp/brief.md"])
@pytest.mark.parametrize("no_footer", [False, True])
def test_unsupported_prompt_file_refused_before_native_calls(env, flag, no_footer):
    extra = ["--no-footer"] if no_footer else []
    r = env.run("--lead", LEAD, "--slice", "alpha", *extra, "--", "--no-wait", flag, "BRIEF")
    assert r.returncode == 1 and "final positional argument" in r.stderr
    assert not env.calls()


def test_interactive_legacy_main_migration_uses_the_windows_own_repo(main_env):  # F4
    main_env.data["workspaces"][0].update(name="MAIN Wave 7", cwd="/somewhere/djbclark-ade")
    r = interactive(main_env, "--interactive", "--cwd", "/somewhere/djbclark-ade")
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, "LEAD djbclark-ade"]]


def test_interactive_legacy_main_migration_without_cwd_takes_the_windows_repo_not_the_callers(main_env, tmp_path):  # F4, kept
    """No --cwd: the caller's own directory (here a repo named other-repo) is not checked against the window, so the rename must
    still use the window's repo. Kills `repo or wsn.repo_of(row["cwd"])` in main_target (the caller's repo winning)."""
    main_env.data["workspaces"][0].update(name="MAIN Wave 7", cwd="/somewhere/djbclark-ade")
    elsewhere = tmp_path / "other-repo"
    elsewhere.mkdir()
    r = interactive(main_env, "--interactive", cwd=elsewhere)
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, "LEAD djbclark-ade"]]


def test_interactive_with_a_cwd_other_than_the_windows_is_refused_before_any_rename(main_env):  # ls-05 (was F4's other repo)
    main_env.data["workspaces"][0].update(name="MAIN Wave 7", cwd="/somewhere/djbclark-ade")
    r = interactive(main_env, "--interactive", "--cwd", "/elsewhere/other-repo")
    assert r.returncode == 1 and "runs in /somewhere/djbclark-ade" in r.stderr
    assert not rename_calls(main_env)


@pytest.mark.parametrize("rest", [["--no-wait", "BRIEF", "--image", "/tmp/x.png"], ["--no-wait", "BRIEF", "--base", "main"],
                                  ["--no-wait", "--wait-timeout", "5"], ["BRIEF", "--no-wait"]])
def test_footer_refuses_a_trailing_value_flag_instead_of_corrupting_it(env, rest):  # F5
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", *rest)
    assert r.returncode == 1 and not env.calls()


@pytest.mark.parametrize("rest", [["--provider", "x", "--no-wait", "BRIEF"], ["--no-wait", "--provider", "x", "BRIEF"],
                                  ["--no-wait", "--provider=x", "--mode=full-access", "BRIEF"], ["--json", "--no-wait", "BRIEF"]])
def test_footer_accepts_the_brief_after_flags_and_their_values(env, rest):
    env.data["providers"] = [{"provider": "x", "enabled": "Enabled", "status": "available", "modes": [{"id": "full-access"}]}]
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", *rest)
    assert r.returncode == 0, r.stderr
    assert run_argv(env)[-1] == f"BRIEF\n\n{ftail(env, 'a')}"


# --- round 2 adversary findings (B1-B6) ---------------------------------------------------------------------------------

def test_failed_launch_does_not_record_an_adopted_window(env):  # B1
    env.data["workspaces"] = [{"workspaceId": "wks_u1", "name": WIN, "cwd": "/repo"}]
    env.data["run_rc"] = 2
    assert launch(env).returncode == 1
    assert registry(LEAD) == set()
    env.data["run_rc"] = 0
    r = archive(env)
    assert r.returncode == 1 and "never confers ownership" in r.stderr and ["workspace", "archive"] not in env.verbs()


@pytest.mark.parametrize("status", ["running", "idle", "closed"])
def test_a_window_holding_an_unlabelled_agent_is_left_alone_and_never_adopted(env, status):  # B2
    env.data["workspaces"] = [{"workspaceId": "wks_u1", "name": WIN, "cwd": "/repo"}]
    env.data["agents"] = [{"id": "op1", "status": status, "labels": {}}]
    env.state("op1", "wks_u1")
    r = launch(env)  # not the lead's box (nothing shows it): the lead opens its own and never touches the operator's window
    assert r.returncode == 0, r.stderr
    assert "--new-workspace" in run_argv(env) and registry(LEAD) == {"wks_abc123"}
    assert all(a[2] != "wks_u1" for a in rename_calls(env))


def test_a_stray_or_foreign_named_record_file_does_not_block_other_leads(window):  # B3
    (Path(os.environ["ADE_WORKER_RUN_STATE"]) / "junk.windows.json").write_text("{")
    assert launch(window).returncode == 0


def test_an_unclaimed_duplicate_name_does_not_lock_the_owner_out(window):  # B4
    window.data["workspaces"].append({"workspaceId": "wks_dup", "name": WIN, "cwd": "/repo"})
    r = launch(window)
    assert r.returncode == 0, r.stderr
    assert run_argv(window)[run_argv(window).index("--workspace") + 1] == "wks_win1"


def test_legacy_window_in_another_leads_record_is_refused(env):  # B5
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": LEGACY_WIN, "cwd": "/repo"}]
    own(OTHER_LEAD, "wks_old1")
    r = launch(env)
    assert r.returncode == 1 and "registered to lead" in r.stderr and rename_calls(env) == [] and registry(LEAD) == set()


def test_no_wait_taken_as_a_flag_value_is_not_a_brief_position(env):  # B6d
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--provider", "--no-wait", "BRIEF")
    assert r.returncode == 1 and not env.calls()


def test_a_window_beside_a_live_agent_that_cannot_be_placed_is_left_alone(env):  # round 3 B1
    env.data["workspaces"] = [{"workspaceId": "wks_u1", "name": WIN, "cwd": "/repo"}]
    env.data["agents"] = [{"id": "ghost", "status": "running", "labels": {}}]  # no state file
    r = launch(env)
    assert r.returncode == 0, r.stderr
    assert "--new-workspace" in run_argv(env) and registry(LEAD) == {"wks_abc123"}


def test_a_record_write_failure_after_launch_names_the_launched_agent(env, monkeypatch):  # round 3 B2
    env.data["workspaces"] = [{"workspaceId": "wks_u1", "name": WIN, "cwd": "/repo"}]
    env.data["run_err"] = ""
    d = Path(os.environ["ADE_WORKER_RUN_STATE"])
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{LEAD}.windows.json").mkdir()  # a directory where the record file belongs: reading it raises, not a clean refusal
    r = launch(env)
    assert r.returncode == 1 and "Traceback" not in r.stderr


# --- lead succession (2026-11-14): windows and labelled workers of an archived predecessor are the successor's ---

PRED1 = "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
PRED2 = "22222222-aaaa-4aaa-8aaa-aaaaaaaaaaa2"
WORKER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def handoff(pred, nxt, status="archived"):
    d = Path(os.environ["ADE_SELF_SESSION_STATE"])
    d.mkdir(parents=True, exist_ok=True)
    (d / f"handoff-{pred}.json").write_text(json.dumps(
        {"kind": "handoff", "predecessor": pred, "successor": nxt, "status": status, "ack": {"agent_id": nxt},
         "home": str(Path(os.environ["PASEO_HOME"]).resolve())}))


def chain(*ids, status="archived"):
    for pred, nxt in zip(ids, ids[1:], strict=False):
        handoff(pred, nxt, status)


def placed(env):
    return [c["argv"] for c in env.calls() if c["argv"][0] == "run"]


def test_window_registered_to_a_replaced_lead_is_adopted_by_the_successor(env):
    """The 2026-11-14 failure: `window ... is registered to lead 8cd86203, not 994234ba` after two self-handoffs."""
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(PRED1, "wks_win1")
    chain(PRED1, PRED2, LEAD)  # three steps: PRED1 -> PRED2 -> LEAD
    r = launch(env)
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_win1" and f"ade.lead={LEAD}" in run
    assert "--new-workspace" not in run


def test_workers_labelled_for_a_replaced_lead_do_not_make_the_window_foreign(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    env.data["agents"] = [{"id": WORKER, "status": "idle", "labels": {"ade.lead": PRED2}}]
    env.state(WORKER, "wks_win1", {"ade.lead": PRED2})  # no registry record at all: the label alone proves it
    chain(PRED1, PRED2, LEAD)
    r = launch(env)
    assert r.returncode == 0, r.stderr
    assert placed(env)


def test_without_a_completed_handoff_the_old_refusals_stand(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(PRED1, "wks_win1")
    for status in ("awaiting-ack", "acknowledged", "archive-unknown"):  # a broken chain: the last hop never finished
        chain(PRED1, PRED2, status=status)
        handoff(PRED2, LEAD)
        r = archive(env)
        assert r.returncode == 1 and f"registered to lead {PRED1}" in r.stderr, status
    r = launch(env)  # a launch never takes it either: it is not a box of this lead, so the lead opens its own
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert "--new-workspace" in run and registry(PRED1) == {"wks_win1"}
    assert ["workspace", "archive"] not in env.verbs()


def test_a_different_live_lead_is_still_refused_even_beside_a_chain(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"},
                              {"workspaceId": "wks_win2", "name": "WORKER repo (Wave 9)", "cwd": "/repo"}]
    chain(PRED1, LEAD)
    own(OTHER_LEAD, "wks_win1")
    own(PRED1, "wks_win2")
    r = archive(env)  # Wave 7 is the stranger's
    assert r.returncode == 1 and f"registered to lead {OTHER_LEAD}" in r.stderr
    env.data["agents"] = [{"id": WORKER, "status": "idle", "labels": {"ade.lead": OTHER_LEAD}}]
    env.state(WORKER, "wks_win2", {"ade.lead": OTHER_LEAD})
    r = env.run("--lead", LEAD, "--slice", "beta", "--window-middle", "Wave 9", "--cwd", "/repo", "--",
                "--provider", "claude/sonnet", "--no-wait", "BRIEF")
    assert r.returncode == 1 and "another lead's agents" in r.stderr
    assert not placed(env)
    env.data["agents"] = []
    r = launch(env)  # the stranger's window is never a box of this lead's; the one its predecessor placed is
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_win2"


def test_a_successors_registry_never_makes_a_predecessor_foreign_to_itself(env):
    """The predecessor's lineage is itself only: a record under the successor is the predecessor's `other lead`."""
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_win1")
    chain(PRED1, LEAD)
    r = env.run("archive-window", "--lead", PRED1, "--on-behalf-of-lead", "--window-middle", "Wave 7")
    assert r.returncode == 1 and f"registered to lead {LEAD}" in r.stderr
    r = env.run("--lead", PRED1, "--on-behalf-of-lead", "--slice", "alpha", "--window-middle", "Wave 7", "--cwd", "/repo",
                "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr  # not the predecessor's box: it opens its own and leaves the successor's alone
    assert "--new-workspace" in placed(env)[0] and registry(LEAD) == {"wks_win1"}


def ack_handoff(pred, nxt, *, age=60, status="acknowledged", successor=None, error=None):
    """A self-handoff record the successor accepted but `finish` has not archived: `acknowledged_at` is `age` seconds ago."""
    import time
    handoff(pred, successor or nxt, status)
    path = Path(os.environ["ADE_SELF_SESSION_STATE"]) / f"handoff-{pred}.json"
    rec = json.loads(path.read_text())
    rec["acknowledged_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age))
    if successor:
        rec["ack"] = {"agent_id": successor}
    if error:
        rec["native_error"] = {"code": error}
    path.write_text(json.dumps(rec))


def acked_window(env, pstate):
    """PRED1's WORKER window, PRED1 acknowledged-handoff to LEAD; `pstate` is PRED1's `agent inspect` row (None: inspect fails)."""
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    env.data["inspect_agents"] = {PRED1: pstate}
    own(PRED1, "wks_win1")


@pytest.mark.parametrize("pstate", [{"Archived": False, "Status": "idle", "PendingPermissions": []},
                                    {"Archived": False, "Status": "closed", "PendingPermissions": []},
                                    {"Archived": True, "Status": "closed"}, {"Archived": True, "Status": "running"}])
def test_fresh_acknowledged_handoff_with_a_stopped_predecessor_adopts_its_window(env, pstate):
    acked_window(env, pstate)
    ack_handoff(PRED1, LEAD)
    r = launch(env)
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_win1" and "--new-workspace" not in run
    assert registry(LEAD) == {"wks_win1"}


def test_archive_state_wait_error_record_still_adopts_when_predecessor_is_idle(env):
    acked_window(env, {"Archived": False, "Status": "idle", "PendingPermissions": []})
    ack_handoff(PRED1, LEAD, status="archive-unknown", error="AGENT_RUNNING")  # finish is waiting on a stale running flag
    r = launch(env)
    assert r.returncode == 0 and "--new-workspace" not in placed(env)[0]


@pytest.mark.parametrize("pstate, why", [({"Archived": False, "Status": "running"}, "'running'"), (None, "cannot be read"),
                                         ({"Archived": True, "_rc": 1}, "exited 1"), ({"Id": OTHER_LEAD, "Archived": True}, "unexpected"), ({"Archived": False, "Status": "idle", "PendingPermissions": [{"id": "p1"}]}, "pending permission"),
                                         ({"Archived": False, "Status": "idle"}, "pending permission"), ({"Archived": False}, "None"), ({"Status": "idle"}, "cannot be read")])
def test_acknowledged_handoff_with_an_acting_or_unreadable_predecessor_is_refused(env, pstate, why):
    acked_window(env, pstate)
    ack_handoff(PRED1, LEAD)
    r = archive(env)
    assert r.returncode == 1 and f"registered to lead {PRED1}" in r.stderr and why in r.stderr
    assert PRED1 in r.stderr and "acknowledged handoff" in r.stderr
    r = launch(env)  # a launch opens its own window instead, and never takes the predecessor's
    assert r.returncode == 0 and "--new-workspace" in placed(env)[0] and registry(PRED1) == {"wks_win1"}


def test_a_stale_acknowledged_record_adopts_nothing(env):
    acked_window(env, {"Archived": False, "Status": "idle", "PendingPermissions": []})
    ack_handoff(PRED1, LEAD, age=7200)
    r = archive(env)
    assert r.returncode == 1 and f"registered to lead {PRED1}" in r.stderr
    assert not any(c["argv"][:2] == ["agent", "inspect"] for c in env.calls())  # no link: nothing to check


def test_a_record_naming_another_successor_never_adopts_for_this_lead(env):
    acked_window(env, {"Archived": True, "Status": "closed"})
    ack_handoff(PRED1, OTHER_LEAD)
    r = archive(env)
    assert r.returncode == 1 and f"registered to lead {PRED1}" in r.stderr


def test_a_completed_record_is_adopted_without_inspecting_the_predecessor(env):
    acked_window(env, None)  # inspect would fail: the completed path never asks
    handoff(PRED1, LEAD)
    r = launch(env)
    assert r.returncode == 0 and "--new-workspace" not in placed(env)[0]
    assert not any(c["argv"][:2] == ["agent", "inspect"] and c["argv"][2] == PRED1 for c in env.calls())


def test_an_acknowledged_predecessor_whose_chain_reaches_the_lead_again_is_refused_loudly(env):
    acked_window(env, {"Archived": True})
    ack_handoff(PRED1, LEAD)
    handoff(LEAD, PRED1)  # the predecessor's completed chain comes back to LEAD
    r = launch(env)
    assert r.returncode == 1 and "cyclic" in r.stderr and not placed(env)


def test_label_queries_stay_bounded_behind_an_acknowledged_predecessor(env):
    ids = [f"{i:08x}-aaaa-4aaa-8aaa-aaaaaaaaaaaa" for i in range(1, 41)]
    chain(*ids, PRED1)  # a long completed chain ending at the predecessor
    acked_window(env, {"Archived": True})
    ack_handoff(PRED1, LEAD)
    assert launch(env).returncode == 0
    label_calls = [c for c in env.calls() if c["argv"][0] == "ls" and "--label" in c["argv"]]
    assert 1 <= len(label_calls) <= 18  # the lead and the predecessor, each with its 8 nearest predecessors


def test_one_launch_reads_the_acknowledged_predecessor_once(env):
    acked_window(env, {"Archived": True})
    ack_handoff(PRED1, LEAD)
    assert launch(env).returncode == 0
    reads = [c for c in env.calls() if c["argv"][:3] == ["agent", "inspect", PRED1]]
    assert len(reads) == 1


def test_a_cyclic_ledger_adopts_nothing(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(PRED1, "wks_win1")
    handoff(PRED1, LEAD)
    handoff(LEAD, PRED1)
    r = launch(env)
    assert r.returncode == 1 and "cyclic" in r.stderr and not placed(env)  # loud, never "no predecessors"


def test_label_queries_stay_bounded_on_a_long_chain(env):
    ids = [f"{i:08x}-aaaa-4aaa-8aaa-aaaaaaaaaaaa" for i in range(1, 41)]
    chain(*ids, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(ids[0], "wks_win1")  # the OLDEST predecessor's record is still honoured: registries are file reads
    # an unlabelled agent in the window: an unclaimed name match would be refused (never adopted), an owned window is not
    env.data["agents"] = [{"id": "x1", "status": "idle", "labels": {}}]
    env.state("x1", "wks_win1")
    r = launch(env)
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_win1"
    # owned through the oldest predecessor's record, not adopted by name (a mutant reading registries of the bounded ids alone
    # would refuse: the unlabelled agent makes an unclaimed window unadoptable); the launch records it under LEAD
    assert registry(LEAD) == {"wks_win1"}
    label_calls = [c["argv"] for c in env.calls() if c["argv"][0] == "ls" and "--label" in c["argv"]]
    assert 1 <= len(label_calls) <= 9  # the lead plus the 8 nearest predecessors, however long the chain
    # archive-window refuses a window nothing shows is the lead's: it must find this one owned (through the oldest record)
    env.data["agents"] = []
    r = archive(env, "--dry-run")
    assert r.returncode == 0, r.stderr


def test_archive_blockers_name_the_matching_label_and_the_bound_is_documented_behaviour(env):
    ids = [f"{i:08x}-aaaa-4aaa-8aaa-aaaaaaaaaaaa" for i in range(1, 41)]
    chain(*ids, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_win1")
    near, far = WORKER, "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    env.data["agents"] = [{"id": near, "status": "running", "labels": {"ade.lead": ids[-2]}},
                          {"id": far, "status": "running", "labels": {"ade.lead": ids[0]}}]
    env.state(near, "wks_win1", {"ade.lead": ids[-2]})
    env.state(far, "wks_other", {"ade.lead": ids[0]})  # 40 handoffs back, in another window: beyond the label bound
    r = archive(env)
    assert r.returncode == 1 and "Traceback" not in r.stderr and f"{near}: labelled ade.lead={ids[-2]}, status running" in r.stderr
    assert far not in r.stderr  # documented bound (docs/self-session.md C0a): not asked about, so not a blocker
    env.state(far, "wks_win1", {"ade.lead": ids[0]})  # in the window itself it still blocks, whatever its label
    assert f"blocker: {far}: other live agent in the window" in archive(env).stderr




def test_archive_window_covers_a_replaced_leads_window_and_clears_its_record(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    env.data["agents"] = [{"id": WORKER, "status": "idle", "labels": {"ade.lead": PRED1}}]
    env.state(WORKER, "wks_win1", {"ade.lead": PRED1})
    own(PRED1, "wks_win1")
    chain(PRED1, LEAD)
    assert archive(env).returncode == 1  # the predecessor's idle worker blocks, exactly as the lead's own would
    r = archive(env, "--idle-handled")
    assert r.returncode == 0, r.stderr
    assert ["workspace", "archive"] in env.verbs()
    assert registry(PRED1) == set()  # the stale id is gone from the replaced lead's record too


# --- ls-03: a successor lead that inherited several predecessor windows is not stuck (2026-11-14) ---------------------------

def inherited_windows(env, *names):
    """PRED1 -> LEAD handoff; PRED1 owns one window per name; LEAD owns none of its own."""
    chain(PRED1, LEAD)
    env.data["workspaces"] = [{"workspaceId": f"wks_old{i}", "name": n, "cwd": "/repo"} for i, n in enumerate(names)]
    own(PRED1, *[f"wks_old{i}" for i in range(len(names))])


def test_a_successor_reuses_the_inherited_box_of_its_repo_and_leaves_the_others(env):
    inherited_windows(env, "WORKER repo (Old A)", "WORKERS other (Old C)")
    r = launch(env)  # --window-middle "Wave 7" is not new work for a new window any more: one box per lead and repo
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_old0" and "--new-workspace" not in run
    assert json.loads(r.stdout)["windowName"] == "WORKER repo (Old A)" and rename_calls(env) == []
    assert registry(LEAD) == {"wks_old0"} and registry(PRED1) == {"wks_old0", "wks_old1"}


def test_a_successor_with_an_own_and_an_inherited_box_of_the_repo_must_pick_one(env):
    inherited_windows(env, "WORKER repo (Old A)")
    env.data["workspaces"].append({"workspaceId": "wks_mine", "name": "WORKER repo (Mine)", "cwd": "/repo"})
    own(LEAD, "wks_mine")  # the lead placed this one itself: two boxes of the repo, whoever placed them
    r = launch(env)  # --window-middle "Wave 7" picks neither
    assert r.returncode == 1 and "2 windows match the lead's WORKER box" in r.stderr
    assert "wks_mine" in r.stderr and "wks_old0" in r.stderr and not placed(env)
    r = env.run("--lead", LEAD, "--slice", "alpha", "--window-middle", "Mine", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_mine"


def test_without_a_middle_the_window_of_this_repo_is_picked_when_exactly_one_matches(env):
    inherited_windows(env, "WORKER repo (Old A)", "WORKER other (Old B)", "WORKER third (Old C)")
    r = env.run("--lead", LEAD, "--slice", "alpha", "--cwd", "/repo", "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_old0"


def test_without_a_middle_two_windows_of_the_same_repo_are_still_ambiguous(env):
    inherited_windows(env, "WORKER repo (Old A)", "WORKER repo (Old B)", "WORKERS other (Old C)")
    r = env.run("--lead", LEAD, "--slice", "alpha", "--cwd", "/repo", "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF")
    assert r.returncode == 1 and "2 windows match" in r.stderr and "--window-middle" in r.stderr
    assert not placed(env)


def test_a_wrong_repo_never_picks_an_inherited_legacy_window(env):
    """The repo of a legacy window is its cwd's, never the --repo argument: archive-window refuses two matches; a launch takes the window whose gone directory names no repo."""
    chain(PRED1, LEAD)
    env.data["workspaces"] = [
        {"workspaceId": "wks_mine", "name": "WORKER bar (X)", "cwd": "/bar"},
        {"workspaceId": "wks_leg", "name": f"workers Wave 6 {PRED1}", "cwd": "/elsewhere/foo"}]
    own(LEAD, "wks_mine")
    r = env.run("archive-window", "--lead", LEAD, "--repo", "baz", "--dry-run")
    assert r.returncode == 1 and "2 windows match" in r.stderr, r.stderr
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "baz", "--", "--no-wait", "B")  # `bar` is another repo's; the legacy window's
    assert r.returncode == 0, r.stderr                                                    # directory is gone, so it names no repo: it is the box
    assert placed(env)[0][placed(env)[0].index("--workspace") + 1] == "wks_leg"


def test_a_legacy_window_is_picked_by_its_cwds_repo(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [
        {"workspaceId": "wks_mine", "name": "WORKER bar (X)", "cwd": "/bar"},
        {"workspaceId": "wks_leg", "name": f"workers Wave 6 {PRED1}", "cwd": "/elsewhere/foo"}]
    own(LEAD, "wks_mine")
    r = env.run("archive-window", "--lead", LEAD, "--repo", "foo", "--dry-run")
    assert r.returncode == 0, r.stderr
    assert "wks_leg" in r.stdout and "wks_mine" not in r.stdout


def test_archive_window_narrows_by_repo_and_refuses_when_ambiguous(env):
    inherited_windows(env, "WORKER repo (Old A)", "WORKER other (Old B)")
    r = env.run("archive-window", "--lead", LEAD, "--repo", "other", "--dry-run")
    assert r.returncode == 0 and "wks_old1" in r.stdout, r.stderr
    r = env.run("archive-window", "--lead", LEAD, "--repo", "nothere", "--dry-run")
    assert r.returncode == 1 and "2 windows match" in r.stderr


def test_with_a_middle_the_repo_narrowing_never_promotes_an_unowned_name_match(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [
        {"workspaceId": "wks_u", "name": "WORKER repo (M)", "cwd": "/repo"},  # no record, no label: not this lead's box
        {"workspaceId": "wks_l1", "name": f"workers M {PRED1}", "cwd": "/x/one"},
        {"workspaceId": "wks_l2", "name": f"workers M {PRED1}", "cwd": "/x/two"}]
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "M", "--cwd", "/repo", "--", "--no-wait", "B")
    assert r.returncode == 1 and "2 windows match" in r.stderr and not placed(env)
    assert "wks_l1" in r.stderr and "wks_l2" in r.stderr and "wks_u" not in r.stderr  # the unowned name match is not even counted


def test_a_lead_whose_own_window_has_a_legacy_name_reuses_it_for_any_middle(env):
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {LEAD}", "cwd": "/repo"}]
    r = launch(env)  # --window-middle "Wave 7": the lead's own (legacy) window is Wave 6, and it is the box
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_leg" and "--new-workspace" not in run
    assert rename_calls(env) == [["workspace", "rename", "wks_leg", CURRENT_WIN]] and registry(LEAD) == {"wks_leg"}


def test_a_successor_with_only_an_inherited_legacy_window_reuses_it_and_renames_it(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {PRED1}", "cwd": "/repo"}]
    r = launch(env)  # --window-middle "Wave 7": the predecessor's legacy window is the successor's box now
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_leg" and "--new-workspace" not in run
    assert rename_calls(env) == [["workspace", "rename", "wks_leg", CURRENT_WIN]] and registry(LEAD) == {"wks_leg"}


def test_a_launch_into_an_inherited_window_makes_it_the_successors_own(env):
    """The record keeps covering a window the successor used, after its worker is archived (archive-window finds it by it)."""
    inherited_windows(env, "WORKER repo (Wave 7)")
    r = launch(env)
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_old0" and "--new-workspace" not in run
    assert registry(LEAD) == {"wks_old0"} and registry(PRED1) == {"wks_old0"}
    env.data["agents"] = []  # the worker is archived: only the registry says the window is the lead's
    r = env.run("--lead", LEAD, "--slice", "beta", "--window-middle", "Wave 7x", "--cwd", "/repo", "--", "--no-wait", "B")
    assert r.returncode == 0, r.stderr  # a different middle is the same box, never a second window
    run = placed(env)[1]
    assert run[run.index("--workspace") + 1] == "wks_old0" and "--new-workspace" not in run


def test_archive_window_without_a_repo_never_picks_a_cwd_less_legacy_window(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [
        {"workspaceId": "wks_cur", "name": "WORKER bar (X)", "cwd": "/bar"},
        {"workspaceId": "wks_leg", "name": f"workers Wave 6 {PRED1}"}]  # no cwd: its repo is unknown
    own(LEAD, "wks_cur")
    own(PRED1, "wks_leg")
    r = env.run("archive-window", "--lead", LEAD, "--dry-run")
    assert r.returncode == 1 and "2 windows match" in r.stderr, r.stderr


def test_an_unbuildable_predecessor_window_for_the_same_work_still_refuses_a_new_one(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 7 {PRED1}", "cwd": "/x/bad repo"}]
    own(PRED1, "wks_leg")
    r = launch(env)  # --window-middle "Wave 7": the same work, but the window cannot be renamed (repo name invalid)
    assert r.returncode == 1 and "cannot be renamed" in r.stderr and not placed(env)


def test_an_unbuildable_predecessor_window_in_the_repo_work_form_still_refuses_a_new_one(env):
    """Legacy middles were usually `<repo> <work>`: `workers repo Wave 7 <PRED1>` is the work "Wave 7" once the repo is peeled
    off (wsn.normalize_work), so asking for the middle "Wave 7" must not open a second window beside it."""
    chain(PRED1, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers repo Wave 7 {PRED1}", "cwd": "/x/bad repo"}]
    own(PRED1, "wks_leg")
    r = launch(env)
    assert r.returncode == 1 and "cannot be renamed" in r.stderr and not placed(env)


def test_a_buildable_predecessor_window_of_another_repo_is_not_taken_by_normalising_with_the_launch_repo(env, tmp_path):
    """`workers repo Wave 7 <PRED1>` in cwd /other migrates to `repo Wave 7` in repo `other`; a launch from repo `repo` is not
    that repo's box (one box per lead and repo): it opens its own, the predecessor's window stays the predecessor's."""
    chain(PRED1, LEAD)
    (tmp_path / "other").mkdir()
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers repo Wave 7 {PRED1}", "cwd": str(tmp_path / "other")}]
    own(PRED1, "wks_leg")
    r = launch(env)
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--new-workspace") + 1] == "local" and "--workspace" not in run
    assert "wks_leg" not in registry(LEAD)
    assert not [c for c in env.calls() if c["argv"][:2] == ["workspace", "rename"] and "wks_leg" in c["argv"]]


def test_a_buildable_predecessor_window_for_other_work_is_reused_whatever_the_middle(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Big Wave 7 {PRED1}", "cwd": "/repo"}]
    own(PRED1, "wks_leg")
    r = launch(env)  # --window-middle "Wave 7" is not the work "Big Wave 7", and does not have to be
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_leg" and "--new-workspace" not in run
    assert rename_calls(env) == [["workspace", "rename", "wks_leg", CURRENT_WIN]] and "wks_leg" in registry(LEAD)


def test_an_unbuildable_predecessor_window_is_the_box_and_needs_an_explicit_repo(env):
    chain(PRED1, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Big Wave 7 {PRED1}", "cwd": "/x/bad repo"}]
    own(PRED1, "wks_leg")
    r = launch(env)  # the only box of the lead cannot be renamed (its repo `bad repo` is no valid name): refused, nothing placed
    assert r.returncode == 1 and "cannot be renamed" in r.stderr and not placed(env)
    r = env.run("--lead", LEAD, "--slice", "alpha", "--repo", "repo", "--", "--no-wait", "BRIEF")  # --repo names the window's repo
    assert r.returncode == 0, r.stderr
    assert rename_calls(env) == [["workspace", "rename", "wks_leg", CURRENT_WIN]]


def test_a_cwd_other_than_the_windows_is_refused_not_silently_dropped(env):
    """`paseo run --workspace` ignores --cwd (getpaseo/paseo#9699): the worker would start in the window's directory."""
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_win1")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--", "--no-wait", "B")
    assert r.returncode == 1 and "runs in /repo" in r.stderr and "/repo-claimed-wt" in r.stderr
    assert not placed(env)


def test_the_windows_own_directory_as_cwd_still_launches(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    own(LEAD, "wks_win1")
    r = launch(env)  # --cwd /repo
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--cwd") + 1] == "/repo"


def test_a_new_window_takes_the_callers_cwd(env):
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--", "--no-wait", "B")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--new-workspace") + 1] == "local" and run[run.index("--cwd") + 1] == "/repo-claimed-wt"


def test_a_window_without_a_known_directory_is_checked_after_the_launch(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN}]
    own(LEAD, "wks_win1")
    env.data["inspect_cwd"] = "/repo-main"
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--", "--no-wait", "B")
    assert r.returncode == 1 and "started in /repo-main" in r.stderr and "was launched" in r.stderr
    assert "stopped (interrupted" in r.stderr and ["agent", "stop", AGENT] in [c["argv"] for c in env.calls()]  # not left running
    env.data["stop_rc"] = 1  # the stop itself failed: say so, the worker is still running
    r = env.run("--lead", LEAD, "--slice", "s1", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--", "--no-wait", "B")
    assert r.returncode == 1 and "NOT stopped" in r.stderr
    del env.data["stop_rc"]
    env.data["inspect_cwd"] = "/repo-claimed-wt"
    r = env.run("--lead", LEAD, "--slice", "s2", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--", "--no-wait", "B")
    assert r.returncode == 0, r.stderr
    del env.data["inspect_cwd"]  # paseo cannot say: the launch stands
    r = env.run("--lead", LEAD, "--slice", "s3", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--", "--no-wait", "B")
    assert r.returncode == 0, r.stderr


def test_a_new_window_is_verified_too_and_a_dropped_cwd_is_reported(env):
    env.data["inspect_cwd"] = "/Users/someone"  # what paseo did with --cwd /repo
    r = launch(env)
    assert r.returncode == 1 and "started in /Users/someone" in r.stderr and "was launched" in r.stderr
    assert "stopped (interrupted" in r.stderr and "dropped --cwd for the new window" in r.stderr


def test_a_symlinked_window_cwd_with_a_trailing_slash_matches_the_real_directory(env, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": f"{link}/"}]
    env.data["inspect_cwd"] = str(link)  # paseo reports the symlink path
    own(LEAD, "wks_win1")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", str(real), "--", "--no-wait", "B")
    assert r.returncode == 0, r.stderr


# --- cq-41: --cwd spellings of one directory compare equal (`~`, case on a case-insensitive volume) -------------------------

def cwd_launch(env, *cwd_args, slice_name="s"):
    """A launch into the lead's owned window WIN (no `inspect_cwd` unless the test sets it), `--cwd` given as `cwd_args`."""
    return env.run("--lead", LEAD, "--slice", slice_name, "--repo", "repo", "--window-middle", "Wave 7", *cwd_args, "--", "--no-wait", "B")


def own_window_at(env, cwd):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": str(cwd)}]
    own(LEAD, "wks_win1")


def case_insensitive(tmp_path):
    """Whether the filesystem under tmp_path folds case (macOS APFS default), probed, never assumed from the platform."""
    (tmp_path / "CaseProbe").mkdir()
    return (tmp_path / "caseprobe").exists()


def test_a_tilde_cwd_is_the_callers_home_in_both_spellings(env, tmp_path, monkeypatch):
    """`--cwd ~/x` reaches the script unexpanded when quoted, and always as `--cwd=~/x` via a tool's argv: it is the home directory's."""
    home = tmp_path / "home"
    (home / "work").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    real = os.path.realpath(home / "work")
    own_window_at(env, real)
    env.data["inspect_cwd"] = real
    for n, args in enumerate((("--cwd", "~/work"), ("--cwd=~/work",))):
        r = cwd_launch(env, *args, slice_name=f"s{n}")
        assert r.returncode == 0, r.stderr  # not "runs in <real>, but --cwd is <caller's cwd>/~/work"
        run = placed(env)[-1]
        assert run[run.index("--cwd") + 1] == real and "~" not in run[run.index("--cwd") + 1]
    assert cwd_launch(env, "--cwd", "~/elsewhere", slice_name="s9").returncode == 1  # still a different directory


def test_a_case_differing_cwd_spelling_matches_the_window_on_a_case_insensitive_volume(env, tmp_path):
    if not case_insensitive(tmp_path):
        pytest.skip("this temporary filesystem is case-sensitive: a differently-cased path is another directory")
    (tmp_path / "RepoDir").mkdir()
    own_window_at(env, tmp_path / "RepoDir")  # the window's cwd, as paseo recorded it
    r = cwd_launch(env, "--cwd", str(tmp_path / "repodir"))  # the window check
    assert r.returncode == 0, r.stderr
    own_window_at(env, tmp_path / "repodir")
    env.data["inspect_cwd"] = str(tmp_path / "RepoDir")  # the post-launch check: paseo reports the other spelling
    r = cwd_launch(env, "--cwd", str(tmp_path / "repodir"), slice_name="s2")
    assert r.returncode == 0, r.stderr
    assert ["agent", "stop", AGENT] not in [c["argv"] for c in env.calls()]


def test_cwd_spellings_differing_only_in_case_are_two_directories_on_a_case_sensitive_volume(env, tmp_path):
    if case_insensitive(tmp_path):
        pytest.skip("this temporary filesystem folds case: the two spellings are one directory")
    (tmp_path / "Dup").mkdir()
    (tmp_path / "dup").mkdir()
    own_window_at(env, tmp_path / "Dup")
    r = cwd_launch(env, "--cwd", str(tmp_path / "dup"))
    assert r.returncode == 1 and "runs in" in r.stderr and not placed(env)
    own_window_at(env, tmp_path / "dup")
    env.data["inspect_cwd"] = str(tmp_path / "Dup")
    r = cwd_launch(env, "--cwd", str(tmp_path / "dup"), slice_name="s2")
    assert r.returncode == 1 and "started in" in r.stderr and "stopped (interrupted" in r.stderr


def test_a_genuinely_different_cwd_still_mismatches_at_both_checks(env, tmp_path):
    for d in ("one", "two"):
        (tmp_path / d).mkdir()
    own_window_at(env, tmp_path / "one")
    r = cwd_launch(env, "--cwd", str(tmp_path / "two"))  # the window check
    assert r.returncode == 1 and "runs in" in r.stderr and not placed(env)
    own_window_at(env, tmp_path / "two")
    env.data["inspect_cwd"] = str(tmp_path / "one")  # the post-launch check
    r = cwd_launch(env, "--cwd", str(tmp_path / "two"), slice_name="s2")
    assert r.returncode == 1 and "started in" in r.stderr and "stopped (interrupted" in r.stderr
    assert ["agent", "stop", AGENT] in [c["argv"] for c in env.calls()]


def test_directories_that_do_not_exist_are_compared_as_text_never_across_case(env, tmp_path):
    """The `same_dir` fallback (no inode to compare): a documented limit, case is not folded for a missing path on any platform."""
    own_window_at(env, tmp_path / "Gone")
    r = cwd_launch(env, "--cwd", str(tmp_path / "gone"))
    assert r.returncode == 1 and "runs in" in r.stderr and not placed(env)
    own_window_at(env, tmp_path / "gone")  # the same spelling still matches without an inode
    assert cwd_launch(env, "--cwd", str(tmp_path / "gone"), slice_name="s2").returncode == 0


def test_an_unreadable_inspect_never_fails_a_good_launch(env):
    env.data["inspect_rc"] = 1
    r = launch(env)
    assert r.returncode == 0, r.stderr


# --- wr-01: one WORKER window per (lead, repo); a minted window sits in the repo's primary checkout (2026-11-14) -------------

def other_repo_launch(env, middle="tendcf PR41 fork fixes", repo_cwd="/libntech-wt", *extra):
    return env.run("--lead", LEAD, "--slice", "s", "--window-middle", middle, "--cwd", repo_cwd, *extra, "--", "--no-wait", "B")


def test_a_launch_for_another_repo_mints_its_own_window_not_a_refusal(env):
    """The reported case: the lead owns a WORKER box for repo A; a launch for repo B opens its own box beside it."""
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER cfengine-core (cmdbfc a1)", "cwd": "/cfengine-core"}]
    own(LEAD, "wks_a")
    r = other_repo_launch(env, "tendcf PR41 fork fixes", "/libntech-wt", "--repo", "libntech")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--new-workspace") + 1] == "local" and "--workspace" not in run
    assert json.loads(r.stdout)["windowName"] == "WORKERS libntech"
    assert registry(LEAD) == {"wks_a", "wks_abc123"}  # the new window is the lead's own beside the first


def test_a_mistyped_middle_reuses_the_same_repos_box_never_the_other_repos(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER cfengine-core (cmdbfc a1)", "cwd": "/cfengine-core"},
                              {"workspaceId": "wks_l", "name": "WORKER libntech (strictjson)", "cwd": "/libntech"}]
    own(LEAD, "wks_a", "wks_l")
    r = other_repo_launch(env, "strictjsno", "/libntech", "--repo", "libntech")
    assert r.returncode == 0, r.stderr  # no typo guard: the middle never opens a box and never picks the other repo's
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_l" and rename_calls(env) == []
    assert json.loads(r.stdout)["windowName"] == "WORKER libntech (strictjson)"


def test_the_repo_comes_from_the_cwd_when_no_repo_is_given(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER cfengine-core (cmdbfc a1)", "cwd": "/cfengine-core"}]
    own(LEAD, "wks_a")
    r = other_repo_launch(env, repo_cwd="/libntech")  # repo_of(/libntech) = libntech: not cfengine-core's box
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["windowName"] == "WORKERS libntech"


def test_a_second_middle_of_the_derived_repo_reuses_its_box(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER cfengine-core (cmdbfc a1)", "cwd": "/cfengine-core"},
                              {"workspaceId": "wks_abc123", "name": "WORKER libntech (tendcf PR41 fork fixes)", "cwd": "/libntech"}]
    own(LEAD, "wks_a", "wks_abc123")
    r = other_repo_launch(env, "tendcf PR41 fork fixs", "/libntech")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_abc123" and rename_calls(env) == []


def test_a_legacy_window_of_another_repo_is_not_taken(env, tmp_path):
    core, lib = tmp_path / "cfengine-core", tmp_path / "libntech"
    core.mkdir()
    lib.mkdir()
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {LEAD}", "cwd": str(core)}]
    r = other_repo_launch(env, repo_cwd=str(lib))  # the legacy window is cfengine-core's: a libntech launch mints its own
    assert r.returncode == 0, r.stderr
    assert placed(env)[0][placed(env)[0].index("--new-workspace") + 1] == "local"


def test_a_legacy_window_of_the_repo_of_its_cwd_is_reused_and_renamed(env, tmp_path):
    lib = tmp_path / "libntech"
    lib.mkdir()
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {LEAD}", "cwd": str(lib)}]
    r = other_repo_launch(env, "Typo", str(lib))  # the same repo: its box, whatever the middle
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_leg" and "--new-workspace" not in run
    assert rename_calls(env) == [["workspace", "rename", "wks_leg", "WORKERS libntech"]]


def test_a_legacy_window_with_no_cwd_is_the_launch_repos_box(env):
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {LEAD}"}]  # a legacy window with no cwd
    r = other_repo_launch(env, repo_cwd="/libntech")
    assert r.returncode == 0, r.stderr  # nothing says it is another repo's: it is taken and named for the launch's repo
    assert rename_calls(env) == [["workspace", "rename", "wks_leg", "WORKERS libntech"]]


def test_no_repo_keeps_every_owned_window_in_the_archive_typo_guard(env, monkeypatch):
    """find_window with a `middle` (only archive-window passes one now; a launch passes none) still refuses a middle that
    matches nothing while the lead owns a box: with repo None every owned window counts."""
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_t", str(SCRIPT))
    spec = importlib.util.spec_from_loader("ade_worker_run_t", loader)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER cfengine-core (cmdbfc a1)", "cwd": "/cfengine-core"}]
    own(LEAD, "wks_a")
    env.flush()
    with pytest.raises(mod.Refused, match="second window"):
        mod.find_window(LEAD, None, "Whatever")
    with pytest.raises(mod.Refused, match="second window"):
        mod.find_window(LEAD, "cfengine-core", "Whatever")
    assert mod.find_window(LEAD, "libntech", "Whatever") is None
    # a launch's call shape (middle None) finds the box whatever its work; `pick` only chooses among several
    found = mod.find_window(LEAD, "cfengine-core", None, pick="Whatever")
    assert found.row["workspaceId"] == "wks_a" and found.owned and found.rename_to is None


def git(*args, cwd):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"})


def make_repo(tmp_path, name="libntech", wt_name=None):
    main = tmp_path / name
    main.mkdir()
    git("init", "-q", "-b", "master", cwd=main)
    git("commit", "-q", "--allow-empty", "-m", "i", cwd=main)
    wt = tmp_path / (wt_name or f"{name}-strictjson-wt")
    git("worktree", "add", "-q", "-b", "sj", str(wt), cwd=main)
    return main, wt


def mint(env, wt, brief=None, slice_name="s", middle="strictjson"):
    return env.run("--lead", LEAD, "--slice", slice_name, "--window-middle", middle, "--cwd", str(wt), "--", "--no-wait",
                   brief if brief is not None else f"work in {wt}")


def test_a_minted_window_sits_in_the_primary_checkout_not_the_claimed_worktree(env, tmp_path):
    main, wt = make_repo(tmp_path)
    r = mint(env, wt)
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--cwd") + 1] == os.path.realpath(main)
    out = json.loads(r.stdout)
    assert out["windowName"] == "WORKERS libntech"
    assert out["tabName"] == "worker s [wt: libntech-strictjson-wt]"  # the claimed worktree is named in the tab
    assert out["cwd"] == os.path.realpath(main) and out["requestedCwd"] == os.path.realpath(wt)  # said, not silent
    assert "primary checkout" in r.stderr
    # the placement check compares with the primary checkout: a worker that started there passes, one elsewhere is stopped
    env.data["workspaces"] = []
    env.data["inspect_cwd"] = os.path.realpath(main)
    own(LEAD)
    assert mint(env, wt, slice_name="s2").returncode == 0
    env.data["workspaces"] = []
    env.data["inspect_cwd"] = str(wt)
    r = mint(env, wt, slice_name="s3")
    assert r.returncode == 1 and "started in" in r.stderr and "primary checkout" in r.stderr


def test_a_minted_window_needs_the_worktree_named_in_the_brief(env, tmp_path):
    """The worker starts in the shared primary checkout: a brief that never names the worktree is refused before any launch."""
    main, wt = make_repo(tmp_path)
    r = mint(env, wt, brief="just do the work")
    assert r.returncode == 1 and str(os.path.realpath(wt)) in r.stderr and "brief" in r.stderr
    assert not placed(env)


def test_the_same_launch_again_goes_to_the_window_just_minted(env, tmp_path):
    """The identical command line works twice: the second finds the window by name and places the worker at its cwd."""
    main, wt = make_repo(tmp_path)
    r = mint(env, wt)
    assert r.returncode == 0, r.stderr
    wid = json.loads(r.stdout)["workspaceId"]
    env.data["workspaces"] = [{"workspaceId": wid, "name": "WORKER libntech (strictjson)", "cwd": os.path.realpath(main)}]
    r = mint(env, wt, slice_name="s2")
    assert r.returncode == 0, r.stderr
    run = placed(env)[1]
    assert run[run.index("--workspace") + 1] == wid and run[run.index("--cwd") + 1] == os.path.realpath(main)
    assert json.loads(r.stdout)["cwd"] == os.path.realpath(main)
    assert mint(env, wt, brief="no worktree here", slice_name="s3").returncode == 1  # still needs the worktree in the brief


def test_a_submodule_inside_a_claimed_worktree_resolves_to_the_superprojects_primary_checkout(tmp_path):
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_ws_names as wsn
    sub = tmp_path / "sub"
    sub.mkdir()
    git("init", "-q", "-b", "master", cwd=sub)
    git("commit", "-q", "--allow-empty", "-m", "i", cwd=sub)
    main = tmp_path / "super"
    main.mkdir()
    git("init", "-q", "-b", "master", cwd=main)
    git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "libs/sub", cwd=main)
    git("commit", "-q", "-m", "s", cwd=main)
    wt = tmp_path / "super-wt"
    git("worktree", "add", "-q", "-b", "w", str(wt), cwd=main)
    git("-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init", cwd=wt)
    assert wsn.primary_checkout_of(str(wt / "libs/sub")) == os.path.realpath(main / "libs/sub")
    assert wsn.primary_checkout_of(str(wt)) == os.path.realpath(main)


def test_a_worktree_of_a_separate_git_dir_or_bare_repo_has_no_primary_checkout_and_says_so(tmp_path):
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_ws_names as wsn
    main = tmp_path / "plain"
    main.mkdir()
    git("init", "-q", "-b", "master", cwd=main)
    git("commit", "-q", "--allow-empty", "-m", "i", cwd=main)
    sep = tmp_path / "sep.git"  # a separate git dir: the common dir is not named `.git`
    subprocess.run(["git", "init", "-q", "-b", "master", "--separate-git-dir", str(sep), str(tmp_path / "sepwork")], check=True,
                   capture_output=True)
    git("commit", "-q", "--allow-empty", "-m", "i", cwd=tmp_path / "sepwork")
    wt = tmp_path / "sepwork-wt"
    git("worktree", "add", "-q", "-b", "w", str(wt), cwd=tmp_path / "sepwork")
    # git records no path to a --separate-git-dir repo's main work tree: nothing better than the worktree itself, said by linked_worktree
    assert wsn.primary_checkout_of(str(wt)) == os.path.realpath(wt) and wsn.linked_worktree(str(wt))
    bare = tmp_path / "bare.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(main), str(bare)], check=True, capture_output=True)
    git("worktree", "add", "-q", "-b", "w", str(tmp_path / "barewt"), cwd=bare)
    assert wsn.primary_checkout_of(str(tmp_path / "barewt")) == os.path.realpath(tmp_path / "barewt")  # no main worktree: itself
    assert wsn.linked_worktree(str(tmp_path / "barewt"))


def test_a_repo_name_in_another_case_reuses_the_only_box(env):
    env.data["workspaces"] = [{"workspaceId": "wks_l", "name": "WORKER libntech (strictjson)", "cwd": "/libntech"}]
    own(LEAD, "wks_l")
    r = other_repo_launch(env, "strictjsno", "/libntech", "--repo", "LibNTech")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_l" and rename_calls(env) == []


def test_the_repo_narrowing_ignores_the_case_of_the_repo_name(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER cfengine-core (cmdbfc a1)", "cwd": "/cfengine-core"},
                              {"workspaceId": "wks_l", "name": "WORKER libntech (strictjson)", "cwd": "/libntech"}]
    own(LEAD, "wks_a", "wks_l")
    r = other_repo_launch(env, "strictjsno", "/libntech", "--repo", "LibNTech")
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_l"


def test_a_legacy_row_without_a_workspace_id_is_a_refusal_not_a_traceback(env):
    env.data["workspaces"] = [{"name": f"workers Wave 6 {LEAD}", "cwd": "/libntech"}]
    r = other_repo_launch(env, "x", "/libntech")
    assert "Traceback" not in r.stderr


def test_a_relative_cwd_or_a_longer_name_does_not_satisfy_the_brief_check(env, tmp_path):
    main, wt = make_repo(tmp_path)
    env.flush()
    # `--cwd .` run from the worktree: the brief must still carry the absolute path ("." is in almost any text)
    r = subprocess.run([sys.executable, str(SCRIPT), "--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", ".",
                        "--", "--no-wait", "Fix the parser."], capture_output=True, text=True, cwd=wt)
    assert r.returncode == 1 and "brief" in r.stderr and not placed(env)
    r = subprocess.run([sys.executable, str(SCRIPT), "--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", ".",
                        "--", "--no-wait", "Fix . the parser"], capture_output=True, text=True, cwd=wt)  # a lone "." in the text
    assert r.returncode == 1 and "brief" in r.stderr and not placed(env)
    r = mint(env, wt, brief=f"work in {wt}2/x and {wt}-other")  # a longer name is not the worktree
    assert r.returncode == 1 and "brief" in r.stderr and not placed(env)
    assert mint(env, wt, brief=f"work in {wt}/src, then {wt}.").returncode == 0  # a path under it, a trailing full stop


def test_main_placement_keeps_refusing_a_cwd_other_than_its_windows(env, tmp_path):
    main, wt = make_repo(tmp_path)
    env.data["workspaces"] = [{"workspaceId": LEAD_WKS, "name": "LEAD libntech (lead)", "cwd": str(os.path.realpath(main))}]
    env.state(LEAD, LEAD_WKS, {})
    r = env.run("--lead", LEAD, "--slice", "s", "--placement", "lead", "--cwd", str(wt), "--", "--no-wait", "no worktree named")
    assert r.returncode == 1 and "paseo ignores --cwd" in r.stderr and not placed(env)


def test_a_refused_brief_check_renames_nothing(env, tmp_path):
    main, wt = make_repo(tmp_path)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {LEAD}", "cwd": str(os.path.realpath(main))}]
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "Wave 6", "--cwd", str(wt), "--", "--no-wait", "no worktree named")
    assert r.returncode == 1 and "brief" in r.stderr
    assert ["workspace", "rename"] not in env.verbs() and not placed(env) and registry(LEAD) == set()


def test_an_uninitialised_submodule_directory_is_not_a_primary_checkout(tmp_path):
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_ws_names as wsn
    sub = tmp_path / "sub"
    sub.mkdir()
    git("init", "-q", "-b", "master", cwd=sub)
    git("commit", "-q", "--allow-empty", "-m", "i", cwd=sub)
    main = tmp_path / "super"
    main.mkdir()
    git("init", "-q", "-b", "master", cwd=main)
    git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "libs/sub", cwd=main)
    git("commit", "-q", "-m", "s", cwd=main)
    wt = tmp_path / "super-wt"
    git("worktree", "add", "-q", "-b", "w", str(wt), cwd=main)
    git("-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init", cwd=wt)
    subprocess.run(["rm", "-rf", str(main / "libs/sub")], check=True)
    (main / "libs/sub").mkdir()  # the primary checkout never initialised its submodule: an empty directory
    assert wsn.primary_checkout_of(str(wt / "libs/sub")) == os.path.realpath(wt / "libs/sub")
    assert wsn.linked_worktree(str(wt / "libs/sub"))  # the superproject is a linked worktree: the launch warns


def run_in(env, wt, *args):
    return env.run("--lead", LEAD, "--slice", "s", *args, cwd=str(wt))


def test_no_cwd_from_a_linked_worktree_is_checked_like_an_explicit_cwd(env, tmp_path):
    """Lead review of #709, B1: standing in a worktree and giving no --cwd must not silently start the worker in the primary checkout."""
    main, wt = make_repo(tmp_path)
    r = run_in(env, wt, "--window-middle", "strictjson", "--", "--no-wait", "just do it")
    assert r.returncode == 1 and "brief" in r.stderr and not placed(env)
    # round 4, D1: the remedy must never tell the lead to hand over the worktree it stands in
    assert "--cwd" in r.stderr and "put that worktree" not in r.stderr and "Never hand a worker the worktree you" in r.stderr
    r = run_in(env, wt, "--window-middle", "strictjson", "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["cwd"] == os.path.realpath(main) and out["requestedCwd"] == os.path.realpath(wt) and "primary checkout" in r.stderr
    # inside the primary checkout itself nothing is substituted and nothing is checked
    env.data["workspaces"] = []
    own(LEAD)
    r = run_in(env, main, "--window-middle", "strictjson", "--", "--no-wait", "no path needed")
    assert r.returncode == 0, r.stderr
    assert "cwd" not in json.loads(r.stdout)
    # the post-launch check covers the implicit case too: a worker that started in the worktree is stopped
    env.data["workspaces"] = []
    env.data["inspect_cwd"] = str(wt)
    own(LEAD)
    r = run_in(env, wt, "--window-middle", "strictjson", "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 1 and "started in" in r.stderr and "stopped (interrupted" in r.stderr


def test_the_explicit_cwd_refusal_still_says_to_put_the_worktree_in_the_brief(env, tmp_path):
    main, wt = make_repo(tmp_path)
    r = mint(env, wt, brief="no path")
    assert r.returncode == 1 and "put that worktree in the brief" in r.stderr and "you gave no --cwd" not in r.stderr


def test_a_subdirectory_of_the_worktree_accepts_a_brief_naming_the_worktree(env, tmp_path):
    """Round 4, E1: --cwd <wt>/sub, brief names <wt>: the worktree is named."""
    main, wt = make_repo(tmp_path)
    (wt / "sub").mkdir()
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", str(wt / "sub"), "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr


def test_a_directory_that_is_no_git_checkout_never_aliases_two_repos(env, tmp_path):
    """Round 4, E2a: two --repo names minted from one scratch directory are two repos, each with its own box."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER alpha (Wave 1)", "cwd": str(scratch)}]
    own(LEAD, "wks_a")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "beta", "--window-middle", "Wave 1", "--cwd", str(scratch), "--", "--no-wait", "go")
    assert r.returncode == 0, r.stderr
    assert "--new-workspace" in placed(env)[0] and json.loads(r.stdout)["windowName"] == "WORKERS beta"


def test_a_launch_for_another_repo_name_from_the_checkout_of_a_box_opens_its_own_box(env, tmp_path):
    """--repo libntech from inside the cfengine-core checkout: the box of cfengine-core is another repo's, so libntech gets its own."""
    core, _ = make_repo(tmp_path, "cfengine-core")
    env.data["workspaces"] = [{"workspaceId": "wks_core", "name": "WORKER cfengine-core (Wave 1)", "cwd": os.path.realpath(core)}]
    own(LEAD, "wks_core")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "libntech", "--window-middle", "Wave 2", "--cwd", str(core), "--", "--no-wait", "go")
    assert r.returncode == 0, r.stderr
    assert "--new-workspace" in placed(env)[0] and json.loads(r.stdout)["windowName"] == "WORKERS libntech"


def test_a_window_named_with_a_repo_alias_is_reused_for_the_same_checkout(env, tmp_path):
    main, wt = make_repo(tmp_path)
    env.data["workspaces"] = [{"workspaceId": "wks_alias", "name": "WORKER ade (Wave 7)", "cwd": os.path.realpath(main)}]
    own(LEAD, "wks_alias")
    r = mint(env, wt, middle="Wave 8")  # repo derived: libntech, not `ade`; the same checkout: the same box, placed at its cwd
    assert r.returncode == 0, r.stderr
    run = placed(env)[0]
    assert run[run.index("--workspace") + 1] == "wks_alias" and run[run.index("--cwd") + 1] == os.path.realpath(main)
    assert rename_calls(env) == [] and "--new-workspace" not in run


def test_a_window_of_another_checkout_is_another_repos_box(env, tmp_path):
    main, wt = make_repo(tmp_path)
    (tmp_path / "elsewhere").mkdir()
    env.data["workspaces"] = [{"workspaceId": "wks_alias", "name": "WORKER ade (Wave 7)", "cwd": str(tmp_path / "elsewhere")}]
    own(LEAD, "wks_alias")
    r = mint(env, wt, middle="Wave 8")
    assert r.returncode == 0, r.stderr  # another checkout: another repo, so its own box
    assert "--new-workspace" in placed(env)[0]


def test_a_legacy_window_whose_directory_is_gone_is_the_box_and_the_cwd_check_refuses(env, tmp_path):
    main, wt = make_repo(tmp_path)
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": f"workers Wave 6 {LEAD}", "cwd": str(tmp_path / "libntech-old-wt")}]
    r = mint(env, wt, middle="Typo")
    assert r.returncode == 1 and "wks_leg" in r.stderr and "runs in" in r.stderr  # taken as the box, then refused for its cwd
    assert not placed(env) and rename_calls(env) == []


def test_a_prefix_or_a_dotted_sibling_does_not_name_the_worktree(env, tmp_path):
    main, wt = make_repo(tmp_path)
    for brief in (f"copy at /mnt/backup{wt}", f"copy at /mnt/backup-{wt}", f"see {wt}.old and {wt}.bak/x"):
        r = mint(env, wt, brief=brief)
        assert r.returncode == 1 and "brief" in r.stderr, brief
    assert not placed(env)


def test_the_footer_path_never_names_the_worktree(env, tmp_path):
    """The footer carries <the script's checkout>/docs/dispatch-footer.md: a worktree that IS that checkout is not named by it."""
    main, wt = make_repo(tmp_path)
    import shutil as _shutil

    for rel in ("bin", "docs"):
        (wt / rel).mkdir(exist_ok=True)
    _shutil.copytree(ROOT / "config", wt / "config")
    for f in (
        "ade-worker-run", "ade_ws_names.py", "ade_lead_succession.py", "ade_claims.py", "ade_mcp_on_demand.py",
        "ade_no_report.py", "ade_herdr_lead.py", "ade_venice_guard.py", "ade_frontier_reservations.py", "route_agent.py",
        "ade_config.py", "ade_gates.py", "model_family.py", "model_tiers.py", "ade_install_catalog.py",
    ):
        (wt / "bin" / f).write_text((ROOT / "bin" / f).read_text())
    (wt / "bin/ade-worker-run").chmod(0o755)
    (wt / "docs/dispatch-footer.md").write_text("footer\n")
    env.flush()
    r = subprocess.run([sys.executable, str(wt / "bin/ade-worker-run"), "--lead", LEAD, "--slice", "s", "--window-middle", "strictjson",
                        "--cwd", str(wt), "--", "--no-wait", "do the work"], capture_output=True, text=True, cwd=env.tmp)
    assert r.returncode == 1 and "brief" in r.stderr and not placed(env), r.stderr


# --- wb-01: three boxes per lead and repo, LEAD / WORKER / OTHER (operator ruling 2026-11-14) -------------------------------

def mw(env, slice_name, *args, middle=None):
    """A default (WORKER box) launch from /repo; `args` are extra ade-worker-run options before `--`."""
    mid = ["--window-middle", middle] if middle else []
    return env.run("--lead", LEAD, "--slice", slice_name, *mid, "--cwd", "/repo", *args, "--", "--no-wait", "BRIEF")


def reload(env):
    env.data = json.loads(env.data_path.read_text())  # keep what the stub renamed or created


def run_places(env):
    """(`--workspace` id or None, whether it asked for a new workspace) for every `paseo run` the stub saw."""
    out = []
    for a in placed(env):
        out.append((a[a.index("--workspace") + 1] if "--workspace" in a else None, "--new-workspace" in a))
    return out


def test_one_box_is_reused_across_slices_and_window_middles(env):
    r1 = mw(env, "a", middle="Wave 7")
    assert r1.returncode == 0, r1.stderr
    reload(env)
    r2 = mw(env, "b", middle="Something else entirely")
    r3 = mw(env, "c")
    assert r2.returncode == 0 and r3.returncode == 0, (r2.stderr, r3.stderr)
    outs = [json.loads(r.stdout) for r in (r1, r2, r3)]
    assert {o["workspaceId"] for o in outs} == {"wks_abc123"} and {o["windowName"] for o in outs} == {CURRENT_WIN}
    assert [o["tabName"] for o in outs] == [f"worker {x}" for x in "abc"]
    assert run_places(env) == [(None, True), ("wks_abc123", False), ("wks_abc123", False)]  # one workspace create
    assert rename_calls(env) == [["workspace", "rename", "wks_abc123", CURRENT_WIN]]  # named once, when it was opened
    assert registry(LEAD) == {"wks_abc123"}


def test_a_successor_reuses_its_predecessors_box_whatever_the_slice_and_middle(env):
    chain(PRED1, PRED2, LEAD)
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": "WORKER repo (Old work)", "cwd": "/repo"}]
    own(PRED1, "wks_win1")
    r = mw(env, "fresh-slice", middle="Brand new work")
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [("wks_win1", False)] and rename_calls(env) == []
    assert json.loads(r.stdout)["windowName"] == "WORKER repo (Old work)"
    assert registry(LEAD) == {"wks_win1"} and registry(PRED1) == {"wks_win1"}
    assert mw(env, "again").returncode == 0 and run_places(env) == [("wks_win1", False)] * 2


@pytest.mark.parametrize("old", ["WORKERS repo (Wave 7)", f"workers repo Wave 7 {LEAD}"])
@pytest.mark.parametrize("middle", [None, "Wave 7", "Other work"])
def test_an_owned_2026_11_13_window_is_reused_and_renamed_to_the_current_kind(env, old, middle):
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": old, "cwd": "/repo"}]
    own(LEAD, "wks_old1")
    r = mw(env, "beta", middle=middle)
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [("wks_old1", False)]  # no second window
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]] and json.loads(r.stdout)["windowName"] == CURRENT_WIN
    assert env.verbs().index(["workspace", "rename"]) < env.verbs().index(["run"])
    reload(env)
    env.calls_path.unlink()
    assert mw(env, "gamma", middle=middle).returncode == 0 and rename_calls(env) == []  # renamed once, not again


@pytest.mark.parametrize("old", ["WORKERS repo (Wave 7)", f"workers repo Wave 7 {OTHER_LEAD}", "USER repo (Wave 7)"])
def test_a_2026_11_13_window_another_lead_owns_is_not_taken(env, old):
    env.data["workspaces"] = [{"workspaceId": "wks_o1", "name": old, "cwd": "/repo"}]
    own(OTHER_LEAD, "wks_o1")
    r = mw(env, "beta", middle="Wave 7")
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [(None, True)]  # the lead opens its own box
    assert all(a[2] != "wks_o1" for a in rename_calls(env)) and registry(OTHER_LEAD) == {"wks_o1"} and registry(LEAD) == {"wks_abc123"}


def test_standardized_titles_can_repeat_across_leads(env):
    env.data["workspaces"] = [{"workspaceId": "wks_old1", "name": "WORKERS repo (Wave 7)", "cwd": "/repo"},
                              {"workspaceId": "wks_b1", "name": CURRENT_WIN, "cwd": "/repo"}]
    own(LEAD, "wks_old1")
    own(OTHER_LEAD, "wks_b1")
    r = mw(env, "beta", middle="Wave 7")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["workspaceId"] == "wks_old1"
    assert rename_calls(env) == [["workspace", "rename", "wks_old1", CURRENT_WIN]]
    assert registry(LEAD) == {"wks_old1"} and registry(OTHER_LEAD) == {"wks_b1"}


@pytest.mark.parametrize("flag", [["--placement", "workers"], ["--placement", "worker"], []])
def test_worker_placement_spellings_all_land_in_the_worker_box(env, flag):
    r = mw(env, "a", *flag, middle="Wave 7")
    assert r.returncode == 0, r.stderr
    run = run_argv(env)
    assert [run[i + 1] for i, x in enumerate(run) if x == "--label"] == [f"ade.lead={LEAD}", "slice=a", "ade.box=WORKER", "ade.repo=repo"]
    assert json.loads(r.stdout)["windowName"] == CURRENT_WIN and json.loads(r.stdout)["tabName"] == "worker a"


@pytest.mark.parametrize("flag", [["--placement", "other"], ["--other"]])
def test_other_placement_opens_the_other_box_and_reuses_it(env, flag):
    r = mw(env, "p1", *flag)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["windowName"] == OTHER_WIN and out["tabName"] == "other p1" and out["workspaceId"] == "wks_abc123"
    run = run_argv(env)
    assert [run[i + 1] for i, x in enumerate(run) if x == "--label"] == [f"ade.lead={LEAD}", "slice=p1", "ade.box=OTHER", "ade.repo=repo", "ade.placement=other"]
    assert rename_calls(env) == [["workspace", "rename", "wks_abc123", OTHER_WIN]]
    assert ["agent", "update", AGENT, "--name", "other p1"] in [c["argv"] for c in env.calls()]
    assert registry(LEAD) == {"wks_abc123"}
    reload(env)
    r = mw(env, "p2", *flag, middle="probe")  # a second OTHER launch reuses it: --window-middle never opens another
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [(None, True), ("wks_abc123", False)] and json.loads(r.stdout)["tabName"] == "other p2"


def test_worker_and_other_launches_never_land_in_each_others_box(env):
    assert mw(env, "p1", "--other").returncode == 0  # OTHER repo (other) = wks_abc123
    reload(env)
    env.data["created_id"] = "wks_def456"
    env.data["run_err"] = "Created workspace wks_def456 - master (master)\n"
    r = mw(env, "w1", middle="Wave 7")  # a WORKER launch: the OTHER box is not its box
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["workspaceId"] == "wks_def456" and json.loads(r.stdout)["windowName"] == CURRENT_WIN
    reload(env)
    names = {w["workspaceId"]: w["name"] for w in env.data["workspaces"]}
    assert names == {"wks_abc123": OTHER_WIN, "wks_def456": CURRENT_WIN}
    r = mw(env, "p2", "--other")  # and an OTHER launch finds its own box again, not the WORKER one
    assert json.loads(r.stdout)["workspaceId"] == "wks_abc123" and json.loads(r.stdout)["tabName"] == "other p2"
    r = mw(env, "w2")
    assert json.loads(r.stdout)["workspaceId"] == "wks_def456" and json.loads(r.stdout)["tabName"] == "worker w2"
    assert run_places(env) == [(None, True), (None, True), ("wks_abc123", False), ("wks_def456", False)]


def test_other_box_work_text_comes_from_window_middle_when_it_is_opened(env):
    r = mw(env, "p1", "--other", middle="probe")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["windowName"] == OTHER_WIN
    path = Path(os.environ["ADE_WORKER_RUN_STATE"]) / f"{LEAD}.windows.json"
    assert json.loads(path.read_text())["entries"]["wks_abc123"]["work"] == "probe"


@pytest.mark.parametrize("old,new", [("USER repo (probe)", OTHER_WIN)])
def test_an_owned_user_window_is_the_other_box_and_renamed(env, old, new):
    env.data["workspaces"] = [{"workspaceId": "wks_u1", "name": old, "cwd": "/repo"}]
    own(LEAD, "wks_u1")
    r = mw(env, "p1", "--other")
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [("wks_u1", False)] and rename_calls(env) == [["workspace", "rename", "wks_u1", new]]
    r = mw(env, "w1", middle="Wave 7")  # a WORKER launch never takes the USER/OTHER window
    assert run_places(env)[-1] == (None, True)


def test_a_lead_placement_launch_leaves_the_worker_and_other_boxes_alone(main_env):
    main_env.data["workspaces"] += [{"workspaceId": "wks_w", "name": WIN, "cwd": "/repo"}, {"workspaceId": "wks_o", "name": "OTHER repo (other)", "cwd": "/repo"}]
    own(LEAD, "wks_w", "wks_o")
    r = interactive(main_env, "--interactive")
    assert r.returncode == 0, r.stderr
    assert run_places(main_env) == [(LEAD_WKS, False)] and rename_calls(main_env) == []


def test_tab_name_names_the_worktree_given_with_dash_dash_worktree(env):
    r = launch(env, "s", "--worktree", "/x/djbclark-ade-foo-wt")
    assert r.returncode == 0, r.stderr
    tab = "worker s [wt: djbclark-ade-foo-wt]"
    assert json.loads(r.stdout)["tabName"] == tab
    assert ["agent", "update", AGENT, "--name", tab] in [c["argv"] for c in env.calls()]
    assert "--worktree" not in run_argv(env) and "djbclark-ade-foo-wt" not in " ".join(run_argv(env)[:-1])  # a name only, not passed on


def test_tab_name_has_no_worktree_part_without_one(env):
    r = launch(env, "s")  # --cwd /repo is not a git checkout at all
    assert json.loads(r.stdout)["tabName"] == "worker s"


def test_tab_name_names_a_linked_worktree_given_as_cwd_but_not_a_primary_checkout(env, tmp_path):
    main, wt = make_repo(tmp_path)
    r = mint(env, wt, slice_name="s")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["tabName"] == "worker s [wt: libntech-strictjson-wt]"
    reload(env)
    r = env.run("--lead", LEAD, "--slice", "s2", "--window-middle", "strictjson", "--cwd", str(main), "--", "--no-wait", "go")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["tabName"] == "worker s2"  # the primary checkout is no worktree: unchanged name


def test_an_explicit_worktree_wins_over_the_cwd_and_names_the_other_box_tab(env, tmp_path):
    main, wt = make_repo(tmp_path)
    r = env.run("--lead", LEAD, "--slice", "p", "--other", "--worktree", "/x/mine-wt", "--cwd", str(wt), "--", "--no-wait", f"in {wt}")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["tabName"] == "other p [wt: mine-wt]"


def test_an_overlong_worktree_name_is_shortened_with_a_tilde_to_fit_the_tab_name(env):
    long_dir = "w" * 200
    r = launch(env, "s", "--worktree", f"/x/{long_dir}")
    assert r.returncode == 0, r.stderr
    tab = json.loads(r.stdout)["tabName"]
    assert len(tab) == 100 and tab.startswith("worker s [wt: www") and tab.endswith("~]")
    assert ["agent", "update", AGENT, "--name", tab] in [c["argv"] for c in env.calls()]


def test_generated_tab_topic_shortens_a_long_slice_without_changing_its_label(env):
    raw = "fix-the-" + "s" * 96
    r = launch(env, raw)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["tabName"] == "worker " + "s" * 20
    assert f"slice={raw}" in run_argv(env)


def test_several_owned_boxes_need_a_pick_by_work_text(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER repo (Alpha)", "cwd": "/repo"},
                              {"workspaceId": "wks_b", "name": "WORKER repo (Beta)", "cwd": "/repo"}]
    own(LEAD, "wks_a", "wks_b")
    r = mw(env, "s")  # no --window-middle
    assert r.returncode == 1 and "2 windows match the lead's WORKER box" in r.stderr and "wks_a" in r.stderr and "wks_b" in r.stderr
    r = mw(env, "s", middle="Gamma")  # a pick that names neither
    assert r.returncode == 1 and "2 windows match the lead's WORKER box" in r.stderr
    assert not placed(env)
    r = mw(env, "s", middle="Beta")
    assert r.returncode == 0, r.stderr
    r = mw(env, "s2", middle="Alpha")
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [("wks_b", False), ("wks_a", False)] and rename_calls(env) == []


def test_several_owned_boxes_are_picked_per_box_not_across_boxes(env):
    env.data["workspaces"] = [{"workspaceId": "wks_a", "name": "WORKER repo (Alpha)", "cwd": "/repo"},
                              {"workspaceId": "wks_b", "name": "WORKER repo (Beta)", "cwd": "/repo"},
                              {"workspaceId": "wks_o", "name": "OTHER repo (Alpha)", "cwd": "/repo"}]
    own(LEAD, "wks_a", "wks_b", "wks_o")
    r = mw(env, "s", "--other")  # the OTHER box has one window: no pick needed, and the WORKER ones do not count
    assert r.returncode == 0, r.stderr
    assert run_places(env) == [("wks_o", False)]


def test_archive_other_box_needs_the_placement_and_blocks_on_its_own_agents(window):
    window.data["workspaces"].append({"workspaceId": "wks_o1", "name": "OTHER repo (other)", "cwd": "/repo"})
    own(LEAD, "wks_win1", "wks_o1")
    window.data["agents"] = [{"id": "p1", "status": "running", "labels": {"ade.lead": LEAD, "ade.placement": "other"}}]
    window.state("p1", "wks_o1", {"ade.lead": LEAD, "ade.placement": "other"})
    r = window.run("archive-window", "--lead", LEAD, "--repo", "repo", "--placement", "other")
    assert r.returncode == 1 and "p1" in r.stderr and ["workspace", "archive"] not in window.verbs()
    r = window.run("archive-window", "--lead", LEAD, "--repo", "repo")  # the WORKER box does not wait for an OTHER-box tab
    assert r.returncode == 0, r.stderr
    assert [c["argv"] for c in window.calls() if c["argv"][:2] == ["workspace", "archive"]] == [["workspace", "archive", "wks_win1"]]


def test_archive_never_takes_the_lead_placement(window):
    r = window.run("archive-window", "--lead", LEAD, "--placement", "lead")
    assert r.returncode == 2 and not window.calls()  # not a choice: a LEAD window is never archived here


def test_archive_placement_workers_alias_still_works(window):
    r = window.run("archive-window", "--lead", LEAD, "--placement", "workers", "--dry-run")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["workspaceId"] == "wks_win1"


def test_archive_refuses_a_lead_named_window_even_when_it_is_the_one_found(env):
    env.data["workspaces"] = [{"workspaceId": LEAD_WKS, "name": LEAD_NAME}]
    own(LEAD, LEAD_WKS)
    for extra in ([], ["--placement", "other"]):
        r = archive(env, *extra)
        assert r.returncode == 1 and "no " in r.stderr and ["workspace", "archive"] not in env.verbs()


def test_archive_typo_guard_still_refuses_a_middle_naming_no_box(window):
    r = window.run("archive-window", "--lead", LEAD, "--window-middle", "Typo")
    assert r.returncode == 1 and "second window" in r.stderr and "wks_win1" in r.stderr
    assert ["workspace", "archive"] not in window.verbs()


def test_rename_lead_is_the_same_command_as_rename_main(main_env):
    main_env.data["workspaces"][0]["name"] = "MAIN repo (Wave 7)"
    r = main_env.run("rename-lead", "--lead", LEAD)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["renamed"] is True and out["windowName"] == LEAD_NAME and out["previousName"] == "MAIN repo (Wave 7)"


# --- adversary round 1 of PR 732 (wb-01): closed strangers block an archive; unrenamable names are refused, not tracebacks ----

@pytest.fixture
def two_boxes(window):
    window.data["workspaces"].append({"workspaceId": "wks_o1", "name": "OTHER repo (other)", "cwd": "/repo"})
    own(LEAD, "wks_win1", "wks_o1")
    return window


def archive_calls(env):
    return [c["argv"] for c in env.calls() if c["argv"][:2] == ["workspace", "archive"]]


@pytest.mark.parametrize("box, wks, extra", [("other", "wks_o1", ["--placement", "other", "--repo", "repo"]),
                                             ("worker", "wks_win1", [])])
def test_a_closed_agent_nobody_here_launched_blocks_the_archive(two_boxes, box, wks, extra):
    """A1: a closed agent that is not labelled for the lead (the operator's interrupted session) would be archived with the window."""
    two_boxes.data["agents"] = [{"id": "op1", "status": "closed", "labels": {}}]
    two_boxes.state("op1", wks)
    r = two_boxes.run("archive-window", "--lead", LEAD, *extra)
    assert r.returncode == 1 and "blocker: op1: closed, but not labelled for this lead" in r.stderr
    assert json.loads(r.stdout)["archived"] is False and json.loads(r.stdout)["blockers"]
    assert archive_calls(two_boxes) == []
    two_boxes.data["agents"][0]["labels"] = {"ade.lead": OTHER_LEAD}                  # another lead's closed agent: still not ours
    two_boxes.flush()
    r = two_boxes.run("archive-window", "--lead", LEAD, *extra)
    assert r.returncode == 1 and archive_calls(two_boxes) == []


def test_a_closed_agent_labelled_for_the_lead_does_not_block_the_archive(two_boxes):
    two_boxes.data["agents"] = [{"id": "c1", "status": "closed", "labels": {"ade.lead": LEAD}}]
    two_boxes.state("c1", "wks_o1", {"ade.lead": LEAD})
    r = two_boxes.run("archive-window", "--lead", LEAD, "--placement", "other", "--repo", "repo")
    assert r.returncode == 0, r.stderr
    assert archive_calls(two_boxes) == [["workspace", "archive", "wks_o1"]]


def test_a_closed_unlabelled_agent_in_another_window_does_not_block(two_boxes):
    two_boxes.data["agents"] = [{"id": "op1", "status": "closed", "labels": {}}]
    two_boxes.state("op1", "wks_elsewhere")
    r = two_boxes.run("archive-window", "--lead", LEAD, "--placement", "other", "--repo", "repo")
    assert r.returncode == 0, r.stderr


def test_dry_run_with_a_closed_stranger_reports_the_blocker_and_archives_nothing(two_boxes):
    two_boxes.data["agents"] = [{"id": "op1", "status": "closed", "labels": {}}]
    two_boxes.state("op1", "wks_o1")
    r = two_boxes.run("archive-window", "--lead", LEAD, "--placement", "other", "--repo", "repo", "--dry-run")
    assert r.returncode == 1 and "op1" in r.stderr and "closed, but not labelled" in r.stderr
    assert archive_calls(two_boxes) == []
    assert registry(LEAD) == {"wks_win1", "wks_o1"}                                    # nothing was unregistered either


def test_legacy_worker_migration_omits_old_work_text(env):
    env.data["workspaces"] = [{"workspaceId": "wks_bad", "name": "WORKERS repo ( x)", "cwd": "/repo"}]
    own(LEAD, "wks_bad")
    r = env.run("--lead", LEAD, "--slice", "alpha", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert rename_calls(env) == [["workspace", "rename", "wks_bad", CURRENT_WIN]]


def test_legacy_lead_migration_omits_old_work_text(main_env):
    main_env.data["workspaces"][0]["name"] = "MAIN repo ( x)"
    r = main_env.run("rename-main", "--lead", LEAD)
    assert r.returncode == 0, r.stderr
    assert rename_calls(main_env) == [["workspace", "rename", LEAD_WKS, LEAD_NAME]]


# --- am-02 (reviews of PR 732 B1, B2): a closed agent with no state file blocks; names reach stderr escaped ----

@pytest.mark.parametrize("box, wks, extra", [("other", "wks_o1", ["--placement", "other", "--repo", "repo"]),
                                             ("worker", "wks_win1", [])])
def test_a_closed_unlabelled_agent_with_no_readable_state_file_blocks_the_archive(two_boxes, box, wks, extra):
    """B1: its window is unknown, so it may be the operator's session in this window: fail closed."""
    two_boxes.data["agents"] = [{"id": "op1", "status": "closed", "labels": {}}]       # no state file written for it
    r = two_boxes.run("archive-window", "--lead", LEAD, *extra)
    assert r.returncode == 1 and "blocker: op1: closed, not labelled for this lead, and no readable state file" in r.stderr
    assert archive_calls(two_boxes) == []
    (two_boxes.home / "agents/proj").mkdir(parents=True, exist_ok=True)
    (two_boxes.home / "agents/proj" / "op1.json").write_text("{not json")               # an unparsable one is the same
    r = two_boxes.run("archive-window", "--lead", LEAD, *extra)
    assert r.returncode == 1 and "no readable state file" in r.stderr and archive_calls(two_boxes) == []
    two_boxes.state("op1", "")                                                          # a state file without a usable workspaceId
    r = two_boxes.run("archive-window", "--lead", LEAD, *extra)
    assert r.returncode == 1 and "no readable state file" in r.stderr and archive_calls(two_boxes) == []
    two_boxes.state("op1", "wks_elsewhere")                                             # its window is known and is not this one
    assert two_boxes.run("archive-window", "--lead", LEAD, *extra).returncode == 0


def test_a_closed_agent_labelled_for_the_lead_with_no_state_file_still_does_not_block(two_boxes):
    two_boxes.data["agents"] = [{"id": "c1", "status": "closed", "labels": {"ade.lead": LEAD}}]
    r = two_boxes.run("archive-window", "--lead", LEAD, "--placement", "other", "--repo", "repo")
    assert r.returncode == 0, r.stderr


def test_a_window_name_with_control_characters_is_escaped_in_a_refusal(env):
    """B2: refusal texts show the name with `!r`, so an escape sequence cannot reach the terminal."""
    weird = "WORKER repo (Wave 7\x1b[31m\x07)"
    env.data["workspaces"] = [{"workspaceId": "wks_b1", "name": weird, "cwd": "/repo"}]
    own(LEAD, "wks_b1")
    member(env, "o9", "wks_b1", lead=OTHER_LEAD)
    r = env.run("--lead", LEAD, "--slice", "alpha", "--cwd", "/repo",
                "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF TEXT")
    assert r.returncode == 1, r.stderr
    assert "another lead's agents" in r.stderr and "\x1b" not in r.stderr and "\x07" not in r.stderr, r.stderr
    assert "\\x1b[31m" in r.stderr


def test_a_window_cwd_with_control_characters_is_escaped_in_the_cwd_refusal(env):
    """am-02 round 1 L4a: the window's cwd comes from Paseo too."""
    env.data["workspaces"] = [{"workspaceId": "wks_c1", "name": WIN, "cwd": "/repo\x1b[31m"}]
    own(LEAD, "wks_c1")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", "/repo-claimed-wt", "--",
                "--no-wait", "B")
    assert r.returncode == 1 and "runs in /repo" in r.stderr and "\x1b" not in r.stderr and "\\x1b[31m" in r.stderr, r.stderr


# --- wr-50: rv-742 review Lows (2026-11-15) ---------------------------------------------------------------------------------

def test_a_window_at_the_primary_checkout_places_a_worktree_launch_by_redirect(env, tmp_path):
    """The redirect site: the window's cwd is the primary checkout of --cwd, so the worker is placed there and the brief names the worktree."""
    main, wt = make_repo(tmp_path)
    own_window_at(env, os.path.realpath(main))
    env.data["inspect_cwd"] = os.path.realpath(main)
    r = cwd_launch(env, "--cwd", str(wt))
    assert r.returncode == 1 and "primary checkout" in r.stderr and "brief" in r.stderr and not placed(env)  # an unnamed worktree is refused, not redirected silently
    r = env.run("--lead", LEAD, "--slice", "s2", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", str(wt), "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["cwd"] == os.path.realpath(main) and out["requestedCwd"] == os.path.realpath(wt)


def test_a_window_at_a_case_variant_of_the_primary_checkout_still_redirects(env, tmp_path):
    if not case_insensitive(tmp_path):
        pytest.skip("this temporary filesystem is case-sensitive: a differently-cased path is another directory")
    main, wt = make_repo(tmp_path)
    variant = os.path.join(os.path.dirname(os.path.realpath(main)), "LIBNTECH")
    own_window_at(env, variant)  # the window's cwd as paseo recorded it, in another case
    env.data["inspect_cwd"] = variant
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", str(wt), "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr  # not "runs in LIBNTECH, but --cwd is <worktree>"
    assert json.loads(r.stdout)["requestedCwd"] == os.path.realpath(wt)


def test_a_new_window_for_a_case_variant_of_the_primary_checkout_is_not_a_move(env, tmp_path):
    if not case_insensitive(tmp_path):
        pytest.skip("this temporary filesystem is case-sensitive: a differently-cased path is another directory")
    main, wt = make_repo(tmp_path)
    variant = os.path.join(os.path.dirname(os.path.realpath(main)), "LIBNTECH")
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", variant, "--", "--no-wait", "just do the work")
    assert r.returncode == 0, r.stderr  # not "the worker would start in <on-disk case>, not --cwd <variant>"
    assert "requestedCwd" not in json.loads(r.stdout)


@pytest.mark.parametrize("bad", ["/x\x00y", "/x\ud800y"])
def test_an_unusable_window_cwd_is_refused_before_the_launch(env, tmp_path, bad):
    own_window_at(env, bad)
    r = cwd_launch(env, "--cwd", str(tmp_path))
    assert r.returncode == 1 and "Traceback" not in r.stderr and "not a usable path" in r.stderr
    assert not placed(env)


@pytest.mark.parametrize("bad", ["/x\x00y", "/x\ud800y"])
def test_an_unusable_post_launch_cwd_stops_the_worker_instead_of_crashing(env, tmp_path, bad):
    own_window_at(env, tmp_path)
    env.data["inspect_cwd"] = bad
    r = cwd_launch(env, "--cwd", str(tmp_path))
    assert r.returncode == 1 and "Traceback" not in r.stderr and "stopped (interrupted" in r.stderr


def test_an_undecodable_cwd_argument_is_refused_before_the_launch(env):
    """argv bytes that are no UTF-8 reach python as a lone surrogate (surrogateescape): a clean refusal, not a traceback."""
    env.flush()
    r = subprocess.run([sys.executable.encode(), str(SCRIPT).encode(), b"--lead", LEAD.encode(), b"--slice", b"s", b"--window-middle", b"Wave 7",
                        b"--cwd", b"/x\xffy", b"--", b"--no-wait", b"B"], capture_output=True, cwd=env.tmp)
    err = r.stderr.decode(errors="replace")
    assert r.returncode == 1 and "Traceback" not in err and "not a usable path" in err and not placed(env)


@pytest.mark.parametrize("provider", ["pi", "clinepass", "custom"])
@pytest.mark.parametrize("mode", ["full-access", "default"])
@pytest.mark.parametrize("equals", [False, True])
def test_modeless_provider_drops_mode_before_run(env, provider, mode, equals):
    env.data["providers"] = [{"provider": provider, "status": "available", "enabled": "Enabled", "modes": ""}]
    flags = [f"--provider={provider}/model", f"--mode={mode}"] if equals else ["--provider", provider + "/model", "--mode", mode]
    r = env.run("--lead", LEAD, "--slice", "mode", "--cwd", "/repo", "--", *flags, "--no-wait", "BRIEF TEXT")
    assert r.returncode == 0, r.stderr
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert not any(a == "--mode" or a.startswith("--mode=") for a in run)
    assert "dropping --mode" in r.stderr


@pytest.mark.parametrize("catalog,mode,ok", [
    ([{"id": "full-access"}], "full-access", True),
    ([{"id": "full-access"}], "default", False),
    ("Full Access", "full-access", True),
    (None, "default", False),
])
def test_explicit_mode_requires_catalog_id_before_mutation(env, catalog, mode, ok):
    env.data["providers"] = [{"provider": "codex", "status": "available", "enabled": "Enabled", "modes": catalog}]
    r = env.run("--lead", LEAD, "--slice", "mode", "--cwd", "/repo", "--", "--provider", "codex/model", "--mode", mode, "--no-wait", "BRIEF")
    assert (r.returncode == 0) == ok, r.stderr
    if not ok:
        assert env.verbs() == [["provider"]]


def test_create_failure_archives_minted_orphan(env):
    env.data.update(run_rc=1, run_out={"code": "AGENT_CREATE_FAILED"})
    r = launch(env)
    assert r.returncode == 1
    assert ["workspace", "archive", "wks_abc123"] in [c["argv"] for c in env.calls()]
    assert "archived failed-create workspace wks_abc123" in r.stderr


@pytest.mark.parametrize("unsafe", ["preexisting", "occupied", "unplaced", "ambiguous", "malformed_placement", "unrelated_failure"])
def test_failed_create_cleanup_does_not_archive_uncertain_workspace(env, unsafe):
    env.data.update(run_rc=1, run_out={"code": "AGENT_CREATE_FAILED"})
    if unsafe == "preexisting":
        env.data["workspaces"] = [{"workspaceId": "wks_abc123", "name": "unowned", "cwd": "/elsewhere"}]
    elif unsafe in ("occupied", "unplaced", "malformed_placement"):
        env.data["agents"] = [{"id": AGENT, "status": "running"}]
        if unsafe == "occupied":
            env.state(AGENT, "wks_abc123")
        elif unsafe == "malformed_placement":
            env.state(AGENT, "not-a-workspace")
    elif unsafe == "ambiguous":
        env.data["run_err"] += "Created workspace wks_other - main\n"
    else:
        env.data["run_out"] = {"code": "OTHER_FAILURE"}
    r = launch(env)
    assert r.returncode == 1
    assert ["workspace", "archive"] not in env.verbs()


def test_cleanup_error_preserves_launch_failure(env):
    env.data.update(run_rc=1, run_out={"code": "AGENT_CREATE_FAILED"}, archive_rc=1)
    r = launch(env)
    assert r.returncode == 1
    assert "cleanup of wks_abc123 failed" in r.stderr
    assert "paseo run failed" in r.stderr


# --- the worker is told where its session starts (2026-11-21): the stderr note reaches only the launcher -------------------------

def cwd_line(eff, cwd):
    return f"Your session starts in {eff}; run every command from {cwd} (cd there or git -C); never edit or commit in {eff}."


def test_a_moved_worker_brief_carries_the_cwd_line_before_the_footer(env, tmp_path):
    main, wt = make_repo(tmp_path)
    r = mint(env, wt)
    assert r.returncode == 0, r.stderr
    eff, want = os.path.realpath(main), os.path.realpath(wt)
    assert placed(env)[0][-1] == f"work in {wt}\n\n{cwd_line(eff, want)}\n\n{ftail(env, 's')}"  # exact paths, footer still last
    assert json.loads(r.stdout)["requestedCwd"] == want  # the same condition as the JSON fields and the stderr note


def test_a_moved_worker_brief_without_the_footer_ends_with_the_cwd_line(env, tmp_path):
    main, wt = make_repo(tmp_path)
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", str(wt), "--no-footer", "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr
    assert placed(env)[0][-1] == f"work in {wt}\n\n{cwd_line(os.path.realpath(main), os.path.realpath(wt))}"


def test_a_redirect_into_the_primary_checkout_window_carries_the_cwd_line(env, tmp_path):
    main, wt = make_repo(tmp_path)
    own_window_at(env, os.path.realpath(main))
    env.data["inspect_cwd"] = os.path.realpath(main)
    r = env.run("--lead", LEAD, "--slice", "s2", "--repo", "repo", "--window-middle", "Wave 7", "--cwd", str(wt), "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 0, r.stderr
    assert cwd_line(os.path.realpath(main), os.path.realpath(wt)) in placed(env)[0][-1]


def test_an_unmoved_worker_brief_has_no_cwd_line(env, tmp_path):
    main, _wt = make_repo(tmp_path)
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", str(main), "--", "--no-wait", "just do the work")
    assert r.returncode == 0, r.stderr
    assert "requestedCwd" not in json.loads(r.stdout)
    assert placed(env)[0][-1] == f"just do the work\n\n{ftail(env, 's')}"


def test_a_case_variant_of_the_primary_checkout_is_not_a_move_so_no_cwd_line(env, tmp_path):
    if not case_insensitive(tmp_path):
        pytest.skip("this temporary filesystem is case-sensitive: a differently-cased path is another directory")
    main, _wt = make_repo(tmp_path)
    variant = os.path.join(os.path.dirname(os.path.realpath(main)), "LIBNTECH")
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", variant, "--", "--no-wait", "just do the work")
    assert r.returncode == 0, r.stderr
    assert "requestedCwd" not in json.loads(r.stdout)
    assert "Your session starts in" not in placed(env)[0][-1]


# --- repair of #893 (adversary, head f117b33e): the line never names a workspace the worker does not own --------------------------

def load_script(monkeypatch):
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_cwd_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_cwd_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    return mod


def test_the_implicit_case_brief_never_sends_the_worker_to_the_leads_worktree(env, tmp_path):
    """MED-1: no --cwd, the lead stands in its own claimed worktree and its brief names that worktree only to forbid it."""
    main, wt = make_repo(tmp_path)
    brief = f"Your own worktree is {tmp_path}/libntech-s1-wt; the lead works in {wt}, do not touch it."
    r = run_in(env, wt, "--window-middle", "strictjson", "--", "--no-wait", brief)
    assert r.returncode == 0, r.stderr
    got = placed(env)[0][-1]
    eff = os.path.realpath(main)
    assert f"Your session starts in {eff}, the shared primary checkout: never edit or commit there; work only in the worktree your brief names." in got
    assert "run every command from" not in got and "cd there" not in got
    tail = got[len(brief):]  # what the tool added: it names no directory but the primary checkout
    assert os.path.realpath(wt) not in tail and str(wt) not in tail
    assert got.endswith(ftail(env, "s"))  # the footer and its values stay last


def test_with_no_footer_a_trailing_flag_value_never_gets_the_line_and_the_launch_is_refused(env, tmp_path):
    """LOW-1: the last argument is the value of --env, not the brief; it must not be rewritten (and no brief means no worktree named)."""
    main, wt = make_repo(tmp_path)
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", str(wt), "--no-footer", "--",
                "--no-wait", "do the work", "--env", f"WT={wt}")
    assert r.returncode == 1 and not placed(env)
    assert "brief" in r.stderr


def test_add_cwd_line_leaves_alone_arguments_whose_last_item_is_no_brief(monkeypatch, capsys):
    mod = load_script(monkeypatch)
    for rest in (["--no-wait", "brief", "--env", "WT=/w"], ["--no-wait", "brief", "--title", "t"], ["--no-wait", "--json"], []):
        assert mod.add_cwd_line(list(rest), "/p", "/w", True) == rest
    assert "cannot tell which argument is the brief" in capsys.readouterr().err
    assert mod.add_cwd_line(["--no-wait", "--title", "t", "brief"], "/p", "/w", True)[-1].startswith("brief\n\nYour session starts in /p;")


def test_the_cwd_line_shell_quotes_the_paths(monkeypatch):
    """LOW-2: a space or a backtick in a path must not break the `cd` the worker pastes."""
    mod = load_script(monkeypatch)
    got = mod.add_cwd_line(["--no-wait", "brief"], "/a b/primary", "/a b/wt`id`", True)[-1]
    assert "Your session starts in '/a b/primary'; run every command from '/a b/wt`id`' (cd there or git -C); never edit or commit in '/a b/primary'." in got
    assert "'/a b/primary', the shared primary checkout" in mod.add_cwd_line(["--no-wait", "brief"], "/a b/primary", "/x", False)[-1]


def test_a_directory_name_with_a_newline_is_refused_before_the_launch(env, tmp_path):
    """LOW-2: a newline in a directory name would split the brief line that names it."""
    main, wt = make_repo(tmp_path, name="lib\nntech")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "libntech", "--window-middle", "strictjson", "--cwd", str(wt), "--", "--no-wait", f"work in {wt}")
    assert r.returncode == 1 and "control character" in r.stderr
    assert not placed(env)


# --- repair of #893 round 2 (adversary, head 83262b0c): the LOWs ----------------------------------------------------------------

def test_an_explicit_cwd_inside_the_primary_checkout_gets_the_neutral_line(env, tmp_path):
    """r2 LOW-1: `--cwd <primary>/sub` must not be told to run every command in the checkout the same line forbids editing."""
    main, _wt = make_repo(tmp_path)
    sub = main / "sub"
    sub.mkdir()
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", str(sub), "--", "--no-wait", f"work in {sub}")
    assert r.returncode == 0, r.stderr
    got = placed(env)[0][-1]
    assert "run every command from" not in got and "cd there" not in got
    assert f"Your session starts in {os.path.realpath(main)}, the shared primary checkout: never edit or commit there;" in got


def test_an_explicit_cwd_in_a_subdirectory_of_a_linked_worktree_keeps_the_explicit_line(env, tmp_path):
    main, wt = make_repo(tmp_path)
    sub = wt / "sub"
    sub.mkdir()
    r = env.run("--lead", LEAD, "--slice", "s", "--window-middle", "strictjson", "--cwd", str(sub), "--", "--no-wait", f"work in {sub}")
    assert r.returncode == 0, r.stderr
    assert cwd_line(os.path.realpath(main), os.path.realpath(sub)) in placed(env)[0][-1]


def test_has_control_char_covers_cc_cf_and_the_unicode_line_separators(monkeypatch):
    """r2 LOW-2 and LOW-3 (mutant h: Cc narrowed to a newline)."""
    mod = load_script(monkeypatch)
    for bad in ("a\nb", "a\tb", "a\u2028b", "a\u2029b", "a\u202eb", "a\x00b"):
        assert mod.has_control_char(bad), repr(bad)
    for ok in ("/a b/libntech-wt", "/tmp/caf\u00e9", "/tmp/\u65e5\u672c"):
        assert not mod.has_control_char(ok), repr(ok)


def _refused_for_dir_names(env, tmp_path, name, wt_name):
    try:
        main, wt = make_repo(tmp_path, name=name, wt_name=wt_name)
    except (OSError, subprocess.CalledProcessError) as e:
        pytest.skip(f"this filesystem refuses the directory name: {e}")
    r = env.run("--lead", LEAD, "--slice", "s", "--repo", "libntech", "--window-middle", "strictjson", "--cwd", str(wt), "--", "--no-wait", f"work in {wt}")
    return r


@pytest.mark.parametrize("name,wt_name", [
    ("libntech", "wt\tx"),          # only the worktree (`cwd`) holds the control character: mutant a (drop has_control_char(cwd))
    ("lib\tntech", "plain-wt"),     # only the primary checkout (`eff_cwd`) holds it: mutant g (drop has_control_char(eff_cwd))
    ("libntech", "wt\u2028x"),      # a Unicode line separator, category Zl
    ("libntech", "wt\u202ex"),      # right-to-left override, category Cf
])
def test_a_control_character_in_either_directory_is_refused_before_the_launch(env, tmp_path, name, wt_name):
    r = _refused_for_dir_names(env, tmp_path, name, wt_name)
    assert r.returncode == 1 and "control character" in r.stderr, r.stderr
    assert not placed(env)


def test_a_brief_that_already_names_the_footer_gets_the_line_after_its_own_footer_text(env, tmp_path):
    """LOW-3: no pointer is added then, so the line ends the brief (docs/workspace-layout.md item 6 says so)."""
    main, wt = make_repo(tmp_path)
    brief = f"work in {wt}\n\nAlso follow every item of {ROOT}/docs/dispatch-footer.md; my own words."
    r = mint(env, wt, brief=brief)
    assert r.returncode == 0, r.stderr
    got = placed(env)[0][-1]
    assert got == f"{brief}\n\n{values_line(env, 's')}\n\n{cwd_line(os.path.realpath(main), os.path.realpath(wt))}"
    assert got.count("dispatch-footer.md") == 1


def test_mcp_flag_launches_under_the_profile_and_refuses_without_one(env, monkeypatch):
    """898 review MED 1: the one line that wires --mcp into launch() had no test; HOME and the state dir are the temp dir."""
    monkeypatch.setenv("HOME", str(env.tmp / "home"))
    monkeypatch.setenv("ADE_STATE_DIR", str(env.tmp / "ade-state"))
    env.data["providers"] = [{"provider": "claude-mcp-chrome-devtools", "enabled": True, "status": "ready"}]
    r = launch(env, "alpha", "--mcp", "chrome-devtools")
    assert r.returncode == 0, r.stderr
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert run[run.index("--provider") + 1] == "claude-mcp-chrome-devtools/sonnet" and run[-1].startswith("BRIEF TEXT")
    env.calls_path.unlink()
    env.data["providers"] = []
    r = launch(env, "beta", "--mcp", "chrome-devtools")
    assert r.returncode == 1 and "claude-mcp-chrome-devtools" in r.stderr and "--mcp-config" in r.stderr, r.stderr
    assert not any(c["argv"][0] == "run" for c in env.calls())  # refused before anything was launched
    assert (env.tmp / "ade-state" / "mcp" / "chrome-devtools.json").is_file()
    r = launch(env, "gamma")  # without --mcp the provider is passed through untouched
    assert r.returncode == 0, r.stderr
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert run[run.index("--provider") + 1] == "claude/sonnet"


# --- footer values (2026-11-22): the worker never meets an unfilled {report} / {done} / {lead} ---------------------------------------

def test_footer_values_are_appended_and_reported(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    rep = f"{env.tmp}/reports/{LEAD}/a-report.md"
    got = run_argv(env)[-1]
    assert got.endswith(values_line(env, "a")) and got.index("dispatch-footer.md") < got.index("Footer values:")
    out = json.loads(r.stdout)
    assert out["reportPath"] == rep and out["donePath"] == rep + ".done"
    assert rep in r.stderr
    assert (env.tmp / "reports" / LEAD).is_dir() and (env.tmp / "reports" / LEAD).stat().st_mode & 0o777 == 0o700


HOME_OUT = os.path.expanduser("~/out/a.md")


@pytest.mark.parametrize("brief, report", [
    ("BRIEF\nReport path: /x/a-report.md", "/x/a-report.md"),
    ("BRIEF {report} = /x/a-report.md", "/x/a-report.md"),
    ("BRIEF {report}: /x/a-report.md", "/x/a-report.md"),
    ("BRIEF\nReport file: /tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\nReport: /tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\n- **Report path:** /tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\nWrite your report to /tmp/x/a-report.md, then touch the .done", "/tmp/x/a-report.md"),
    ("BRIEF\n## Report path\n/tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\n## Report path\n\n/tmp/x/a-report.md", "/tmp/x/a-report.md"),  # LOW-3: a blank line between heading and path
    ("BRIEF\nReport path:\n/tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\nReport path:\n\n`/tmp/x/a-report.md`", "/tmp/x/a-report.md"),
    ("BRIEF\nWrite the report file to /tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\nWrite your report to: /tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\nSave your report as /tmp/x/a-report.md", "/tmp/x/a-report.md"),
    ("BRIEF\nReport: /tmp/x/a-report.md\n{report} = /tmp/x/a-report.md", "/tmp/x/a-report.md"),  # the same path twice is one path
    ("BRIEF\nReport file: ~/out/a.md", HOME_OUT), ("BRIEF\nReport: ~/out/a.md", HOME_OUT),
    ("BRIEF\nWrite your report to ~/out/a.md", HOME_OUT), ("BRIEF\n## Report path\n~/out/a.md", HOME_OUT),
    ("BRIEF\nReport: ~/out/a-report.md", os.path.expanduser("~/out/a-report.md")),
    ("BRIEF\nReport path: $HOME/out/a-report.md", os.path.expanduser("~/out/a-report.md")),
    ("BRIEF\nReport: /tmp/x/p-report.md\nalso see ~/.local/state/agent-reports/z/old-report.md", "/tmp/x/p-report.md"),
])
def test_footer_values_take_the_briefs_labelled_report_path(env, brief, report):
    """Labelled forms (c) and (b): {report} is that path, {done} is that path + .done; nothing is generated or created."""
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 0, r.stderr
    assert run_argv(env)[-1] == f"{brief}\n\n{FOOTER_LINE}\n\n{values_line(env, 'a', report=report)}"
    out = json.loads(r.stdout)
    assert out["reportPath"] == report and out["donePath"] == report + ".done"
    assert not (env.tmp / "reports").exists()


def test_a_labelled_done_marker_is_used(env):
    brief = "BRIEF\nReport: /tmp/x/p-report.md\nDone marker: /tmp/x/p.finished"
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 0, r.stderr
    assert run_argv(env)[-1].endswith(values_line(env, "a", report="/tmp/x/p-report.md", done="/tmp/x/p.finished"))
    assert json.loads(r.stdout)["donePath"] == "/tmp/x/p.finished"


@pytest.mark.parametrize("brief", [
    "BRIEF read the earlier review at ~/.local/state/agent-reports/x/old-report.md and repair",
    "BRIEF delta review of /Users/someone/.local/state/agent-reports/x/old-report.md",
    "BRIEF the deliverable is /tmp/x/a-report.md",
    "BRIEF\nReport: summarise the findings",
    "BRIEF\nReport: one paragraph per finding",
    "BRIEF\nReport issues you find to the lead",
    "BRIEF\nReport is due soon; see /tmp/x/a-report.md",
    "BRIEF\n> Report: /Users/djbclark/.zshrc",  # LOW-2: a quoted line (pasted untrusted content) labels nothing
    "BRIEF\n> Report file = /tmp/x/a-report.md",
    "BRIEF\n> write your report to /tmp/x/a-report.md",
])
def test_a_path_only_mentioned_in_the_brief_is_not_the_report(env, brief):
    """(a): an input report path (or a label with no path) still gets the generated values."""
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 0, r.stderr
    assert run_argv(env)[-1] == f"{brief}\n\n{ftail(env, 'a')}"
    assert json.loads(r.stdout)["reportPath"] == f"{env.tmp}/reports/{LEAD}/a-report.md"
    assert (env.tmp / "reports" / LEAD / "a-report.md").read_text() == "STATUS: working\n"


@pytest.mark.parametrize("brief", ["BRIEF\nReport: /x/../etc/a-report.md"])
def test_an_unusable_labelled_report_path_is_refused(env, brief):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 1 and "labelled report path" in r.stderr and not [c for c in env.calls() if c["argv"][0] == "run"]


def test_footer_values_untouched_by_no_footer(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--no-footer", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0 and run_argv(env)[-1] == "BRIEF"
    assert "reportPath" not in json.loads(r.stdout) and not (env.tmp / "reports").exists()


@pytest.mark.parametrize("slice_name", ["a\nb", "a b", "../x", "a/b"])
def test_footer_values_unsafe_slice_refused(env, slice_name):
    r = env.run("--lead", LEAD, "--slice", slice_name, "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and not env.calls() and not (env.tmp / "reports").exists()


def test_footer_values_unsafe_report_dir_refused(env, monkeypatch):
    monkeypatch.setenv("AGENT_FOOTER_REPORT_DIR", f"{env.tmp}/bad\ndir")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and "control character" in r.stderr and not [c for c in env.calls() if c["argv"][0] == "run"]


def test_footer_values_rename_a_slice_claude_would_refuse_to_write(env):
    r = env.run("--lead", LEAD, "--slice", "report-probe", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["reportPath"] == f"{env.tmp}/reports/{LEAD}/worker-report-probe-report.md"


# --- r1 adversary repair (PR 935): unique per launch, wider detection, late and safe directory creation ----------------------------

def test_a_reused_slice_name_never_gets_a_finished_reports_path(env):
    d = env.tmp / "reports" / LEAD
    d.mkdir(parents=True)
    (d / "a-report.md").write_text("OLD REPORT\n")
    (d / "a-report.md.done").write_text("")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["reportPath"] == f"{d}/a-2-report.md" and out["donePath"] == f"{d}/a-2-report.md.done"
    assert (d / "a-report.md").read_text() == "OLD REPORT\n"  # never overwritten
    assert (d / "a-2-report.md").read_text() == "STATUS: working\n" and not (d / "a-2-report.md.done").exists()
    assert f"{{report}} = {d}/a-2-report.md;" in run_argv(env)[-1]


def test_an_existing_report_without_done_is_skipped_too_and_names_count_up(env):
    d = env.tmp / "reports" / LEAD
    d.mkdir(parents=True)
    (d / "a-report.md").write_text("OLD\n")
    (d / "a-2-report.md.done").write_text("")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["reportPath"] == f"{d}/a-3-report.md" and (d / "a-report.md").read_text() == "OLD\n"


def test_a_refused_launch_leaves_no_report_directory(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "x", "--cwd", "/repo", "--placement", "lead", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and not (env.tmp / "reports").exists()


def test_a_symlinked_or_loose_report_directory(env):
    (env.tmp / "reports").mkdir()
    (env.tmp / "elsewhere").mkdir()
    (env.tmp / "reports" / LEAD).symlink_to(env.tmp / "elsewhere")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and "not a directory of yours" in r.stderr and not [c for c in env.calls() if c["argv"][0] == "run"]
    (env.tmp / "reports" / LEAD).unlink()
    (env.tmp / "reports" / LEAD).mkdir(mode=0o755)
    (env.tmp / "reports" / LEAD).chmod(0o755)
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert (env.tmp / "reports" / LEAD).stat().st_mode & 0o777 == 0o700  # tightened


def test_an_unusable_report_base_is_a_refusal_not_a_traceback(env, monkeypatch):
    (env.tmp / "afile").write_text("x")
    monkeypatch.setenv("AGENT_FOOTER_REPORT_DIR", str(env.tmp / "afile"))
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and "Traceback" not in r.stderr and "cannot prepare the report" in r.stderr


def test_a_report_dir_with_a_space_is_refused(env, monkeypatch):
    monkeypatch.setenv("AGENT_FOOTER_REPORT_DIR", f"{env.tmp}/my reports")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and "space, quote or control" in r.stderr and not [c for c in env.calls() if c["argv"][0] == "run"]


def test_footer_report_paths_rechecks_the_slice_itself(env, monkeypatch):
    """The backup check no CLI path reaches (check_names refuses first): call the function directly."""
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_frp_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_frp_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    for bad in ("../x", "a/b", "a b", "a\nb", ""):
        with pytest.raises(mod.Refused, match="cannot name a report file"):
            mod.footer_report_paths(LEAD, bad)
    assert mod.footer_report_paths(LEAD, "ok")["report"].endswith(f"/{LEAD}/ok-report.md")


def test_reserve_report_never_overwrites_an_existing_report(env, monkeypatch):
    """The race the path search cannot see: the report appears between choosing the path and reserving it."""
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_rsv_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_rsv_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    vals = mod.footer_report_paths(LEAD, "race")
    mod.reserve_report(vals)
    Path(vals["report"]).write_text("WORK\n")
    with pytest.raises(mod.Refused, match="appeared while"):
        mod.reserve_report(vals)
    assert Path(vals["report"]).read_text() == "WORK\n"


def test_the_values_line_tells_the_worker_to_read_the_reserved_report_first(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert "already exists with `STATUS: working`: Read it, then overwrite it" in run_argv(env)[-1]
    r = env.run("--lead", LEAD, "--slice", "b", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF\nReport: /tmp/x/b-report.md")
    last = [c["argv"] for c in env.calls() if c["argv"][0] == "run"][-1][-1]
    assert "/tmp/x/b-report.md" in last and "Read it, then overwrite" not in last  # a labelled path is the brief's own: nothing was created


def test_a_launch_that_fails_with_a_nonzero_exit_keeps_its_reserved_stub(env):
    """Round-2 HIGH-2: nonzero paseo run exit does not prove no worker was created, so the stub stays reserved."""
    env.data.update({"run_rc": 1})
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1, r.stderr
    assert (env.tmp / "reports" / LEAD / "a-report.md").read_text() == "STATUS: working\n"


def test_a_pre_exec_launch_failure_removes_its_reserved_stub(env, monkeypatch):
    """Round-2 HIGH-2: definite pre-exec failure (missing paseo binary / PreExecRefused) removes the stub."""
    # Pre-create the window and pass --placement lead? Easier: override ADE_WORKER_RUN_PASEO to a wrapper that works
    # for workspace ls but fails pre-exec? Even simpler: unit-test PreExecRefused via missing binary on first call
    # is covered when list_windows runs first; verify via launch() with monkeypatched paseo raising PreExecRefused.
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_preexec_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_preexec_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    monkeypatch.setenv("PASEO_AGENT_ID", LEAD)
    monkeypatch.setenv("ADE_WORKER_RUN_REPORTS", str(env.tmp / "reports"))
    monkeypatch.setenv("ADE_WORKER_RUN_WINDOWS", str(env.tmp / "windows.json"))
    real_paseo = mod.paseo

    def fail_on_run(argv, timeout=None):
        if argv and argv[0] == "run":
            raise mod.PreExecRefused("paseo binary missing before exec")
        return real_paseo(argv, timeout=timeout)

    monkeypatch.setattr(mod, "paseo", fail_on_run)
    rc = mod.main(["--lead", LEAD, "--slice", "preexec", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF"])
    assert rc == 1
    assert not (env.tmp / "reports" / LEAD / "preexec-report.md").exists()


@pytest.mark.parametrize("failure", [{"run_out": {"status": "running"}}, {"run_out": {"agentId": "not-a-uuid"}}])
def test_a_launch_that_exits_zero_without_a_usable_agent_id_keeps_its_stub(env, failure):
    """LOW-1: rc 0 means paseo may have created an agent holding {report}: a relaunch must not be handed the same path."""
    env.data.update(failure)
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1, r.stderr
    d = env.tmp / "reports" / LEAD
    assert (d / "a-report.md").read_text() == "STATUS: working\n"
    again = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert again.returncode == 1 and (d / "a-2-report.md").read_text() == "STATUS: working\n"  # the next free name, not a shared path


def test_reserve_report_returns_the_stubs_identity(env, monkeypatch):
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_ident_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_ident_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    vals = mod.footer_report_paths(LEAD, "ident")
    ident = mod.reserve_report(vals)
    st = os.stat(vals["report"])
    assert ident == (st.st_dev, st.st_ino)


@pytest.mark.parametrize("failure", [{"run_rc": 1}, {"run_out": {"status": "running"}}, {"run_out": {"agentId": "not-a-uuid"}}])
def test_a_failed_launch_never_removes_the_briefs_own_labelled_report(env, failure):
    """LOW-4 / mutant M7: the brief's labelled report was not created by the tool and may be a real earlier report."""
    own = env.tmp / "own-report.md"
    own.write_text("REAL EARLIER REPORT\n")
    env.data.update(failure)
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait",
                f"BRIEF\nReport: {own}")
    assert r.returncode == 1, r.stderr
    assert own.read_text() == "REAL EARLIER REPORT\n"


@pytest.mark.parametrize("brief, what", [
    ("BRIEF\nWrite your report to /tmp/x/a-report.md\nReport: /tmp/x/b-report.md", "2 report paths"),  # M6: neither wins by position
    ("BRIEF\nReport: /tmp/x/b-report.md\nWrite your report to /tmp/x/a-report.md", "2 report paths"),
    ("BRIEF\nReport: /tmp/x/a.md\n\nWrite the full deliverable to `/tmp/other/b-report.md`", "2 report paths"),  # a pasted, filled footer
    ("BRIEF\nReport: /tmp/x/a-report.md\nDone marker: /tmp/x/one\n{done} = /tmp/x/two", "2 done marker paths"),
])
def test_two_different_labelled_paths_are_refused_not_picked(env, brief, what):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 1 and f"the brief labels {what}" in r.stderr
    assert not [c for c in env.calls() if c["argv"][0] == "run"] and not (env.tmp / "reports").exists()


def test_a_bare_done_line_is_not_a_done_marker(env):
    brief = "BRIEF\nReport: /tmp/x/p-report.md\n- Done: /tmp/x/refactor-notes.txt refactor merged"
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["donePath"] == "/tmp/x/p-report.md.done"


def test_a_labelled_done_marker_that_already_exists_is_ignored(env):
    old = env.tmp / "old.done"
    old.write_text("")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait",
                f"BRIEF\nReport: /tmp/x/p-report.md\nDone marker: {old}")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["donePath"] == "/tmp/x/p-report.md.done"


def test_a_bad_done_path_is_refused_naming_the_done_label(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait",
                "BRIEF\nReport: /tmp/x/p-report.md\nDone marker: /x/../y")
    assert r.returncode == 1 and "labelled done marker path" in r.stderr and "Done marker:" in r.stderr and "report path" not in r.stderr


def test_an_unlabelled_report_path_in_the_brief_warns_naming_both_paths(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait",
                "BRIEF the deliverable goes in /tmp/x/mine-report.md")
    assert r.returncode == 0, r.stderr
    assert "warning: no labelled report path" in r.stderr and "/tmp/x/mine-report.md" in r.stderr and f"{LEAD}/a-report.md" in r.stderr
    r = env.run("--lead", LEAD, "--slice", "b", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF plain")
    assert "warning: no labelled report path" not in r.stderr


# --- PR 941 adversary LOWs (A to D) ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mutate, content", [("append", "STATUS: working\nWORKER WROTE THIS\n"), ("replace", "STATUS: working\n")])
def test_a_failed_launch_keeps_a_stub_that_changed_or_is_another_file(env, mutate, content):
    """LOW-A: drop_stub removes only the exact stub it created: neither a stub with content added nor a same-text file with another inode."""
    env.data.update({"run_rc": 1, "run_mutate": mutate})
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1, r.stderr
    assert (env.tmp / "reports" / LEAD / "a-report.md").read_text() == content


def test_an_existing_done_of_a_labelled_report_is_refused(env):
    """LOW-B: `<report>.done` left from an earlier launch would wake a wait on donePath at once."""
    rep = env.tmp / "r-report.md"
    (env.tmp / "r-report.md.done").write_text("")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", f"BRIEF\nReport: {rep}")
    assert r.returncode == 1 and "already exists" in r.stderr and not [c for c in env.calls() if c["argv"][0] == "run"]


def test_an_ignored_done_marker_is_reported_on_stderr(env):
    old = env.tmp / "old.done"
    old.write_text("")
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait",
                f"BRIEF\nReport: /tmp/x/p-report.md\nDone marker: {old}")
    assert r.returncode == 0, r.stderr
    assert f"labelled done marker {old} already exists, so it is ignored; {{done}} is /tmp/x/p-report.md.done" in r.stderr


@pytest.mark.parametrize("brief", [
    "BRIEF\n- > Write your report to /Users/djbclark/.zshrc",
    "BRIEF\n  1. > Report: /Users/djbclark/.zshrc",
    "BRIEF\nSave your report to\n\n\n\n/tmp/x/old-report.md is the old one",
    "BRIEF\nWrite the report in /tmp/x/old-report.md's style",
])
def test_list_quoted_and_far_separated_lines_label_nothing(env, brief):
    """LOW-C: a blockquote inside a list item, a separator of many blank lines, and the bare `in` preposition are not labels."""
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", brief)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["reportPath"] == f"{env.tmp}/reports/{LEAD}/a-report.md"


def test_a_write_label_with_the_path_on_the_next_line_still_counts(env):
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait",
                "BRIEF\nWrite your report to:\n\n/tmp/x/a-report.md")
    assert r.returncode == 0 and json.loads(r.stdout)["reportPath"] == "/tmp/x/a-report.md"


def test_a_write_label_accepts_crlf_and_one_blank_line_only(env):
    """PR 944 review LOW-1/2: one blank line (two newlines) is the bound the docs now state; CRLF briefs label like LF ones."""
    ok = "BRIEF\r\nWrite your report to\r\n\r\n/tmp/x/a-report.md"
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", ok)
    assert r.returncode == 0 and json.loads(r.stdout)["reportPath"] == "/tmp/x/a-report.md"
    far = "BRIEF\nWrite your report to\n\n\n/tmp/x/b-report.md"
    r = env.run("--lead", LEAD, "--slice", "b", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", far)
    assert r.returncode == 0 and json.loads(r.stdout)["reportPath"] == f"{env.tmp}/reports/{LEAD}/b-report.md"


class NoPathEnv:
    """Rule-2-clean test harness: injects the fake `paseo` binary explicitly via `ADE_PASEO_BIN`
    without ever reordering or mutating `PATH`."""

    def __init__(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        self.data_path = tmp_path / "data.json"
        self.calls_path = tmp_path / "calls.jsonl"
        self.home = tmp_path / "paseo-home"
        self.data = {"workspaces": [], "created_id": "wks_abc123", "agents": [],
                     "run_out": {"agentId": AGENT, "status": "running"},
                     "run_err": "Created workspace wks_abc123 - master (master)\nTip: pass --workspace <id>\n"}
        stub = tmp_path / "fake-paseo"
        stub.write_text(STUB)
        stub.chmod(0o755)
        monkeypatch.setenv("ADE_PASEO_BIN", str(stub))
        monkeypatch.setenv("FAKE_DATA", str(self.data_path))
        monkeypatch.setenv("FAKE_CALLS", str(self.calls_path))
        monkeypatch.setenv("PASEO_HOME", str(self.home))
        monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "state"))
        monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
        monkeypatch.setenv("AGENT_FOOTER_REPORT_DIR", str(tmp_path / "reports"))
        monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path / "self-session"))
        monkeypatch.setenv("PASEO_AGENT_ID", LEAD)
        monkeypatch.setenv("PASEO_AGENT_CWD", "/ambient/cwd")
        monkeypatch.setenv("PASEO_WORKSPACE_ID", "wks_ambient")
        self.flush()

    def flush(self):
        self.data_path.write_text(json.dumps(self.data))

    def state(self, agent_id, workspace_id, labels=None):
        p = self.home / "agents/proj" / f"{agent_id}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"id": agent_id, "workspaceId": workspace_id, "labels": labels or {}}))

    def run(self, *args, cwd=None):
        self.flush()
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, cwd=cwd or self.tmp)

    def calls(self):
        if not self.calls_path.exists():
            return []
        return [json.loads(x) for x in self.calls_path.read_text().splitlines()]

    def verbs(self):
        return [c["argv"][:2] if c["argv"][0] in ("workspace", "agent") else c["argv"][:1] for c in self.calls()]


@pytest.fixture
def no_path_env(tmp_path, monkeypatch):
    return NoPathEnv(tmp_path, monkeypatch)


@pytest.fixture
def no_path_main_env(no_path_env):
    no_path_env.state(LEAD, LEAD_WKS)
    no_path_env.data["workspaces"] = [{"workspaceId": LEAD_WKS, "name": LEAD_NAME, "cwd": "/repo/lead"}]
    no_path_env.data["run_err"] = ""
    return no_path_env


def test_q126_human_renamed_lead_window_never_breaks_lead_placement(no_path_main_env):
    """Carried #126 (2026-11-25, no PATH mutation): `--placement lead` succeeds on a human-renamed LEAD window
    without refusing or clobbering the title."""
    no_path_main_env.data["workspaces"][0]["name"] = "Daniel debugging Venice"
    r_lead = interactive(no_path_main_env, "--placement", "lead")
    assert r_lead.returncode == 0, r_lead.stderr
    out_lead = json.loads(r_lead.stdout)
    assert out_lead["workspaceId"] == LEAD_WKS and out_lead["windowName"] == "Daniel debugging Venice"
    assert out_lead["tabName"] == "worker op1"
    assert rename_calls(no_path_main_env) == []


def test_q126_human_renamed_worker_and_other_windows_reuse_and_archive(no_path_env):
    """Carried #126 (2026-11-25, no PATH mutation): renaming WORKER and OTHER windows to arbitrary human strings
    never breaks worker box reuse, OTHER box reuse, or `archive-window`."""
    # 1. Mint a WORKER box, then simulate a human renaming it to "Daniel debugging Venice".
    r1 = no_path_env.run("--lead", LEAD, "--slice", "alpha", "--window-middle", "Wave 9", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r1.returncode == 0, r1.stderr
    wks_w = json.loads(r1.stdout)["workspaceId"]
    reload(no_path_env)
    next(w for w in no_path_env.data["workspaces"] if w["workspaceId"] == wks_w)["name"] = "Daniel debugging Venice"
    # Second launch reuses the human-renamed WORKER box (does NOT mint a second window or overwrite the title).
    no_path_env.calls_path.unlink()
    r2 = no_path_env.run("--lead", LEAD, "--slice", "beta", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r2.returncode == 0, r2.stderr
    out2 = json.loads(r2.stdout)
    assert out2["workspaceId"] == wks_w and out2["windowName"] == "Daniel debugging Venice" and out2["tabName"] == "worker beta"
    assert "--new-workspace" not in run_argv(no_path_env) and rename_calls(no_path_env) == []
    # `archive-window` finds and archives the human-renamed WORKER box cleanly.
    r_arch = no_path_env.run("archive-window", "--lead", LEAD)
    assert r_arch.returncode == 0, r_arch.stderr
    assert json.loads(r_arch.stdout) == {"archived": True, "workspaceId": wks_w, "windowName": "Daniel debugging Venice", "blockers": []}

    # 2. Same for OTHER box renamed to "My custom side tasks".
    no_path_env.data["workspaces"] = []
    no_path_env.data["created_id"] = "wks_other9"
    no_path_env.data["run_err"] = "Created workspace wks_other9 - master (master)\n"
    r3 = no_path_env.run("--lead", LEAD, "--slice", "probe", "--placement", "other", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r3.returncode == 0, r3.stderr
    reload(no_path_env)
    next(w for w in no_path_env.data["workspaces"] if w["workspaceId"] == "wks_other9")["name"] = "My custom side tasks"
    no_path_env.calls_path.unlink()
    r4 = no_path_env.run("--lead", LEAD, "--slice", "probe2", "--placement", "other", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r4.returncode == 0, r4.stderr
    assert json.loads(r4.stdout)["workspaceId"] == "wks_other9" and json.loads(r4.stdout)["tabName"] == "other probe2"
    r_arch_o = no_path_env.run("archive-window", "--lead", LEAD, "--placement", "other")
    assert r_arch_o.returncode == 0, r_arch_o.stderr
    assert json.loads(r_arch_o.stdout)["workspaceId"] == "wks_other9"


def test_q126_round2_lead_placement_and_rename_lead_foreign_and_legacy_refusals(no_path_main_env):
    """Round 2 P1 (no PATH mutation): `--placement lead` and `rename-lead` refuse registered WORKER/OTHER,
    ID-only legacy registry records, foreign-lead occupants, and WORKER/OTHER-labelled occupants."""
    state = Path(os.environ["ADE_WORKER_RUN_STATE"])
    state.mkdir(parents=True, exist_ok=True)
    reg_file = state / f"{LEAD}.windows.json"

    # 1. Registered OTHER box
    reg_file.write_text(json.dumps({
        "windows": [LEAD_WKS],
        "entries": {LEAD_WKS: {"windowId": LEAD_WKS, "box": "OTHER", "repo": "repo", "lead": LEAD}},
    }))
    assert interactive(no_path_main_env, "--placement", "lead").returncode == 1
    assert rename_lead(no_path_main_env, "--repo", "repo", "--window-middle", "Wave 9").returncode == 1

    # 2. Legacy ID-only registry record (no `entries` map)
    reg_file.write_text(json.dumps({"windows": [LEAD_WKS]}))
    r_leg = interactive(no_path_main_env, "--placement", "lead")
    assert r_leg.returncode == 1 and "legacy window registry" in r_leg.stderr
    r_leg_ren = rename_lead(no_path_main_env, "--repo", "repo", "--window-middle", "Wave 9")
    assert r_leg_ren.returncode == 1 and "legacy window registry" in r_leg_ren.stderr
    reg_file.unlink()

    # 3. Unregistered window holding foreign lead's agent (even with WORKER title)
    no_path_main_env.data["workspaces"][0]["name"] = "WORKER repo (Other)"
    no_path_main_env.data["agents"] = [{"id": "foreign1", "status": "idle", "labels": {"ade.lead": OTHER_LEAD}}]
    no_path_main_env.state("foreign1", LEAD_WKS, {"ade.lead": OTHER_LEAD})
    r_for = interactive(no_path_main_env, "--placement", "lead")
    assert r_for.returncode == 1 and "another lead's agents" in r_for.stderr
    r_for_ren = rename_lead(no_path_main_env, "--repo", "repo", "--window-middle", "Wave 9")
    assert r_for_ren.returncode == 1 and "another lead's agents" in r_for_ren.stderr

    # 4. Unregistered window holding own live agent explicitly labelled ade.box=WORKER
    no_path_main_env.data["agents"] = [{"id": "w_own", "status": "idle", "labels": {"ade.lead": LEAD, "ade.box": "WORKER"}}]
    no_path_main_env.state("w_own", LEAD_WKS, {"ade.lead": LEAD, "ade.box": "WORKER"})
    r_lbl = interactive(no_path_main_env, "--placement", "lead")
    assert r_lbl.returncode == 1 and "labelled as a WORKER box" in r_lbl.stderr
    r_lbl_ren = rename_lead(no_path_main_env, "--repo", "repo", "--window-middle", "Wave 9")
    assert r_lbl_ren.returncode == 1 and "labelled as a WORKER box" in r_lbl_ren.stderr


def test_q126_round2_unproven_legacy_archive_refused_chain_lead_veto_and_label_beats_title(no_path_env):
    """Round 2 P1/P2 (no PATH mutation):
    1. An unproven legacy ID-only window with a non-scheme human title resolves to `unknown` and is NEVER archived.
    2. A closed predecessor's human-renamed LEAD window is vetoed chain-wide even if listed in legacy registry.
    3. On a legacy registered window holding a live `ade.box=WORKER` agent, structured label BEATS display title `OTHER ...`.
    4. Corrupted registry (`entries: null` or invalid `box`) fails closed.
    """
    state = Path(os.environ["ADE_WORKER_RUN_STATE"])
    state.mkdir(parents=True, exist_ok=True)
    reg_file = state / f"{LEAD}.windows.json"

    # 1. Unproven legacy ID-only window with non-scheme human title -> refused (`unknown`, never defaulted to WORKER)
    no_path_env.data["workspaces"] = [{"workspaceId": "wks_unproven", "name": "Daniel scratch window", "cwd": "/repo"}]
    reg_file.write_text(json.dumps({"windows": ["wks_unproven"]}))
    r_unp = no_path_env.run("archive-window", "--lead", LEAD)
    assert r_unp.returncode == 1 and "no WORKER box" in r_unp.stderr

    # 2. Closed predecessor's human-renamed LEAD window in legacy registry -> chain-wide LEAD veto refuses archive
    pred_lead = "00000000-0000-0000-0000-000000000077"
    ss_dir = Path(os.environ["ADE_SELF_SESSION_STATE"])
    ss_dir.mkdir(parents=True, exist_ok=True)
    (ss_dir / f"handoff-{pred_lead}.json").write_text(json.dumps({
        "kind": "handoff",
        "predecessor": pred_lead,
        "successor": LEAD,
        "home": str(no_path_env.home.resolve()),
        "status": "archived",
        "ack": {"agent_id": LEAD},
    }))
    no_path_env.state(pred_lead, "wks_predlead")
    no_path_env.data["workspaces"] = [{"workspaceId": "wks_predlead", "name": "Old lead custom name", "cwd": "/repo"}]
    reg_file.write_text(json.dumps({
        "windows": ["wks_predlead"],
        "entries": {"wks_predlead": {"windowId": "wks_predlead", "box": "WORKER", "repo": "repo", "lead": LEAD}},
    }))
    r_pred = no_path_env.run("archive-window", "--lead", LEAD)
    assert r_pred.returncode == 1 and "no WORKER box" in r_pred.stderr

    # 3. Legacy registered window with explicit `ade.box=WORKER` agent and user title formatted as `OTHER repo (oops)`:
    #    structured agent label BEATS display title!
    no_path_env.data["workspaces"] = [{"workspaceId": "wks_clash", "name": "OTHER repo (oops)", "cwd": "/repo"}]
    no_path_env.data["agents"] = [{"id": "w_clash", "status": "idle", "labels": {"ade.lead": LEAD, "ade.box": "WORKER"}}]
    no_path_env.state("w_clash", "wks_clash", {"ade.lead": LEAD, "ade.box": "WORKER"})
    reg_file.write_text(json.dumps({"windows": ["wks_clash"]}))
    r_other = no_path_env.run("archive-window", "--lead", LEAD, "--placement", "other", "--idle-handled")
    assert r_other.returncode == 1 and "no OTHER box" in r_other.stderr
    r_worker = no_path_env.run("archive-window", "--lead", LEAD, "--idle-handled")
    assert r_worker.returncode == 0, r_worker.stderr
    assert json.loads(r_worker.stdout)["workspaceId"] == "wks_clash"

    # 4. Corrupted registry (`entries: null`) fails closed
    reg_file.write_text(json.dumps({"windows": ["wks_clash"], "entries": None}))
    r_bad = no_path_env.run("archive-window", "--lead", LEAD)
    assert r_bad.returncode == 1 and "unreadable" in r_bad.stderr


def test_q126_round3_legacy_migration_foreign_occupants_chain_lead_veto_and_resolved_box(no_path_env):
    """Round 3 P1 (Rule-2-clean NoPathEnv, no PATH mutation):
    1. Legacy `workers ... <LEAD>` window holding foreign-lead occupants is refused by `foreign_agents`
       even though migration sets `rename_to` (never renamed, never launched into).
    2. Chain LEAD window outside `members` (no registry, no labelled workers) whose human title matches
       legacy `workers ... <LEAD>` is vetoed ahead of legacy migration (never renamed, never reused as WORKER).
    3. Reusing a window with resolved structural box `WORKER` whose display title uses a conflicting
       2026-11-13 kind (`USER repo (Wave 7)`) migrates its title to `WORKER repo (Wave 7)` (resolved box, not `OTHER`).
    """
    # 1. Legacy migration window holding foreign lead's agent -> refused before rename/launch
    no_path_env.data["workspaces"] = [
        {"workspaceId": "wks_legfor", "name": f"workers repo Wave 7 {LEAD}", "cwd": "/repo"},
    ]
    no_path_env.data["agents"] = [{"id": "for1", "status": "idle", "labels": {"ade.lead": OTHER_LEAD}}]
    no_path_env.state("for1", "wks_legfor", {"ade.lead": OTHER_LEAD})
    r_for = no_path_env.run("--lead", LEAD, "--slice", "s1", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r_for.returncode == 1 and "another lead's agents" in r_for.stderr
    assert rename_calls(no_path_env) == [] and ["run"] not in no_path_env.verbs()

    # 2. Chain LEAD window outside `members` with a legacy `workers ... <LEAD>` title -> vetoed!
    no_path_env.data["agents"] = []
    no_path_env.state(LEAD, LEAD_WKS)  # current lead's own window, NOT in registry or member workers
    no_path_env.data["workspaces"] = [
        {"workspaceId": LEAD_WKS, "name": f"workers repo Wave 7 {LEAD}", "cwd": "/repo"},
    ]
    no_path_env.data["created_id"] = "wks_freshw"
    no_path_env.data["run_err"] = "Created workspace wks_freshw - master (master)\n"
    no_path_env.calls_path.unlink()
    r_lead = no_path_env.run("--lead", LEAD, "--slice", "s2", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r_lead.returncode == 0, r_lead.stderr
    out_lead = json.loads(r_lead.stdout)
    assert out_lead["workspaceId"] == "wks_freshw"  # minted a new WORKER box instead of hijacking LEAD_WKS!
    assert all(c[2] != LEAD_WKS for c in rename_calls(no_path_env))

    # 3. Resolved structural box `WORKER` beats conflicting 2026-11-13 kind `USER repo (Wave 7)` on migration
    state = Path(os.environ["ADE_WORKER_RUN_STATE"])
    state.mkdir(parents=True, exist_ok=True)
    (state / f"{LEAD}.windows.json").write_text(json.dumps({
        "windows": ["wks_userkind"],
        "entries": {"wks_userkind": {"windowId": "wks_userkind", "box": "WORKER", "repo": "repo", "lead": LEAD, "work": "Wave 7"}},
    }))
    no_path_env.data["workspaces"] = [
        {"workspaceId": "wks_userkind", "name": "USER repo (Wave 7)", "cwd": "/repo"},
    ]
    no_path_env.calls_path.unlink()
    r_mig = no_path_env.run("--lead", LEAD, "--slice", "s3", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r_mig.returncode == 0, r_mig.stderr
    out_mig = json.loads(r_mig.stdout)
    assert out_mig["workspaceId"] == "wks_userkind"
    assert out_mig["windowName"] == CURRENT_WIN
    assert rename_calls(no_path_env) == [["workspace", "rename", "wks_userkind", CURRENT_WIN]]


def test_brief_file_loads_verbatim_with_backticks_and_appends_footer(env, tmp_path):
    bf = tmp_path / "brief.md"
    raw = "Review `paseo plugin install npm:@foo/bar` and $(echo literal) in /repo."
    bf.write_text(raw, encoding="utf-8")
    r = env.run("--lead", LEAD, "--slice", "bf1", "--cwd", "/repo", "--brief-file", str(bf),
                "--", "--provider", "codex/gpt-6.2-sol", "--no-wait")
    assert r.returncode == 0, r.stderr
    run_calls = [c["argv"] for c in env.calls() if c["argv"][:1] == ["run"]]
    assert len(run_calls) == 1
    prompt = run_calls[0][-1]
    assert prompt.startswith(raw + "\n\n")
    assert ftail(env, "bf1") in prompt


def test_brief_file_reads_from_stdin(env):
    raw = "Stdin brief with `backticks` and $(not-run)."
    r = env.run("--lead", LEAD, "--slice", "bf-stdin", "--cwd", "/repo", "--brief-file", "-",
                "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", input=raw)
    assert r.returncode == 0, r.stderr
    run_calls = [c["argv"] for c in env.calls() if c["argv"][:1] == ["run"]]
    assert len(run_calls) == 1 and run_calls[0][-1].startswith(raw + "\n\n")


def test_brief_file_rejects_duplicate_positional_brief_trailing_flag_empty_dash_and_fifo(env, tmp_path):
    bf = tmp_path / "good.md"
    bf.write_text("Valid brief", encoding="utf-8")

    # Duplicate positional brief + --brief-file refused before native calls.
    r_dup = env.run("--lead", LEAD, "--slice", "bf2", "--cwd", "/repo", "--brief-file", str(bf),
                    "--", "--no-wait", "POSITIONAL")
    assert r_dup.returncode == 1 and "both --brief-file and a positional brief" in r_dup.stderr and not env.calls()

    # Trailing value flag without value refused.
    r_val = env.run("--lead", LEAD, "--slice", "bf3", "--cwd", "/repo", "--brief-file", str(bf),
                    "--", "--no-wait", "--provider")
    assert r_val.returncode == 1 and "needs a value" in r_val.stderr and not env.calls()

    # Empty / whitespace-only brief refused.
    empty = tmp_path / "empty.md"
    empty.write_text("   \n\t\n", encoding="utf-8")
    r_empty = env.run("--lead", LEAD, "--slice", "bf4", "--cwd", "/repo", "--brief-file", str(empty),
                      "--", "--no-wait")
    assert r_empty.returncode == 1 and "empty" in r_empty.stderr and not env.calls()

    # Leading '-' refused (paseo run parses leading '-' as a flag).
    dash = tmp_path / "dash.md"
    dash.write_text("- bullet first line", encoding="utf-8")
    r_dash = env.run("--lead", LEAD, "--slice", "bf5", "--cwd", "/repo", "--brief-file", str(dash),
                     "--", "--no-wait")
    assert r_dash.returncode == 1 and "start with '-'" in r_dash.stderr and not env.calls()

    # FIFO refused without blocking.
    fifo = tmp_path / "brief.fifo"
    os.mkfifo(fifo)
    r_fifo = env.run("--lead", LEAD, "--slice", "bf6", "--cwd", "/repo", "--brief-file", str(fifo),
                     "--", "--no-wait")
    assert r_fifo.returncode == 1 and "regular file" in r_fifo.stderr and not env.calls()

    # Missing file and invalid UTF-8 refused.
    r_miss = env.run("--lead", LEAD, "--slice", "bf7", "--cwd", "/repo", "--brief-file", str(tmp_path / "missing.md"),
                     "--", "--no-wait")
    assert r_miss.returncode == 1 and "could not be read" in r_miss.stderr and not env.calls()

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfeinvalid")
    r_utf8 = env.run("--lead", LEAD, "--slice", "bf8", "--cwd", "/repo", "--brief-file", str(bad_utf8),
                     "--", "--no-wait")
    assert r_utf8.returncode == 1 and "UTF-8" in r_utf8.stderr and not env.calls()

    # Mixed-order positional brief followed by a boolean flag is caught before launch.
    r_mix = env.run("--lead", LEAD, "--slice", "bf9", "--cwd", "/repo", "--brief-file", str(bf),
                    "--", "--no-wait", "OLD BRIEF", "--json")
    assert r_mix.returncode == 1 and "both --brief-file and a positional brief" in r_mix.stderr and not env.calls()

    # Repeated --brief-file (file+file and file+stdin) refused.
    bf2 = tmp_path / "good2.md"
    bf2.write_text("Second brief", encoding="utf-8")
    r_rep1 = env.run("--lead", LEAD, "--slice", "bf10", "--cwd", "/repo", "--brief-file", str(bf),
                     "--brief-file", str(bf2), "--", "--no-wait")
    assert r_rep1.returncode == 1 and "at most once" in r_rep1.stderr and not env.calls()
    r_rep2 = env.run("--lead", LEAD, "--slice", "bf11", "--cwd", "/repo", "--brief-file", str(bf),
                     "--brief-file", "-", "--", "--no-wait")
    assert r_rep2.returncode == 1 and "at most once" in r_rep2.stderr and not env.calls()

    # NUL byte and over-64 KiB boundary refused for both file and stdin.
    nul_f = tmp_path / "nul.md"
    nul_f.write_bytes(b"hello\x00world")
    r_nul = env.run("--lead", LEAD, "--slice", "bf12", "--cwd", "/repo", "--brief-file", str(nul_f),
                    "--", "--no-wait")
    assert r_nul.returncode == 1 and "NUL" in r_nul.stderr and not env.calls()

    big_f = tmp_path / "big.md"
    big_f.write_text("x" * (64 * 1024 + 1), encoding="utf-8")
    r_big_f = env.run("--lead", LEAD, "--slice", "bf13", "--cwd", "/repo", "--brief-file", str(big_f),
                      "--", "--no-wait")
    assert r_big_f.returncode == 1 and "exceeds" in r_big_f.stderr and not env.calls()
    r_big_stdin = env.run("--lead", LEAD, "--slice", "bf14", "--cwd", "/repo", "--brief-file", "-",
                          "--", "--no-wait", input="y" * (64 * 1024 + 1))
    assert r_big_stdin.returncode == 1 and "exceeds" in r_big_stdin.stderr and not env.calls()


def test_brief_file_pre_exec_failure_drops_generated_report_stub(env, tmp_path, monkeypatch):
    """If paseo cannot be exec'd (e.g. missing binary / E2BIG / EACCES), the reserved stub is cleaned up."""
    bf = tmp_path / "stub.md"
    bf.write_text("Valid brief text for pre-exec cleanup test.", encoding="utf-8")
    fake_bin = tmp_path / "flaky-paseo"
    counter = tmp_path / "ws_count"
    stub_path = tmp_path / "reports" / LEAD / "bf-preexec-report.md"
    fake_bin.write_text(
        f"#!/bin/sh\n"
        f"if [ \"$1\" = \"ls\" ]; then echo '[]'; exit 0; fi\n"
        f"if [ \"$1\" = \"workspace\" ]; then\n"
        f"  echo '[]'\n"
        f"  if [ -f '{counter}' ]; then chmod 000 '{fake_bin}'; else touch '{counter}'; fi\n"
        f"  exit 0\n"
        f"fi\n"
        f"exit 99\n"
    )
    fake_bin.chmod(0o755)
    monkeypatch.setenv("ADE_WORKER_RUN_PASEO", str(fake_bin))
    try:
        r = env.run("--lead", LEAD, "--slice", "bf-preexec", "--cwd", "/repo", "--brief-file", str(bf),
                    "--", "--provider", "codex/gpt-6.2-sol", "--no-wait")
    finally:
        fake_bin.chmod(0o755)
    assert r.returncode == 1 and "could not start" in r.stderr
    assert not stub_path.exists(), "generated stub must be deleted on pre-exec failure"


def test_final_argv_limit_refuses_before_legacy_window_rename(env):
    """An oversized positional brief (> MAX_FINAL_ARG_BYTES) fails BEFORE mutating/renaming a legacy window."""
    env.data["workspaces"] = [{"workspaceId": "wks_leg", "name": LEGACY_WIN, "cwd": "/repo"}]
    huge = "z" * (100 * 1024 + 10)
    r = env.run("--lead", LEAD, "--slice", "huge-pos", "--window-middle", "Wave 7", "--cwd", "/repo",
                "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", huge)
    assert r.returncode == 1 and "exceeds" in r.stderr
    assert not [c for c in env.calls() if c["argv"][:2] == ["workspace", "rename"]]
    assert not (env.tmp / "reports" / LEAD / "huge-pos-report.md").exists()


def test_pi_launch_injects_pi_goal_pacing_defaults_and_preserves_overrides(env):
    """Issue #1157: Pi launches carry safe PI_GOAL_* pacing defaults unless overridden; non-Pi launches do not."""
    env.data["providers"] = [{"provider": "pi", "status": "available", "enabled": "Enabled", "modes": ""}]
    r = env.run(
        "--lead", LEAD, "--slice", "pi-pace", "--cwd", "/repo",
        "--", "--provider", "pi/clinepass/deepseek-v4.1-flash", "--no-wait", "BRIEF TEXT",
    )
    assert r.returncode == 0, r.stderr
    run_argv = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert "PI_GOAL_MIN_INTERVAL_MS=30000" in run_argv
    assert "PI_GOAL_MAX_INTERVAL_MS=1800000" in run_argv
    assert "PI_GOAL_MAX_IDLE_CONTINUATIONS=5" in run_argv

    # Explicit override is honored and not duplicated.
    r2 = env.run(
        "--lead", LEAD, "--slice", "pi-pace-ovr", "--cwd", "/repo",
        "--", "--provider", "pi/clinepass/deepseek-v4.1-flash",
        "--env", "PI_GOAL_MIN_INTERVAL_MS=60000", "--no-wait", "BRIEF TEXT",
    )
    assert r2.returncode == 0, r2.stderr
    run_argv2 = [c["argv"] for c in env.calls() if c["argv"][0] == "run"][-1]
    assert "PI_GOAL_MIN_INTERVAL_MS=60000" in run_argv2
    assert "PI_GOAL_MIN_INTERVAL_MS=30000" not in run_argv2
    assert "PI_GOAL_MAX_INTERVAL_MS=1800000" in run_argv2

    # Non-Pi launch does NOT inject PI_GOAL_* env vars.
    r3 = env.run(
        "--lead", LEAD, "--slice", "codex-no-pi-env", "--cwd", "/repo",
        "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", "BRIEF TEXT",
    )
    assert r3.returncode == 0, r3.stderr
    run_argv3 = [c["argv"] for c in env.calls() if c["argv"][0] == "run"][-1]
    assert not any("PI_GOAL_" in str(a) for a in run_argv3)


def _new_claim(env, claim_id, wt, *, owner_agent=None, owner_session=None, ownerless=False):
    if not (wt / ".git").exists():
        subprocess.run(["git", "init", "-q", "-b", "feat/x", str(wt)], check=True, capture_output=True)
    args = [sys.executable, str(ROOT / "bin/ade_claims.py"), "new", "--id", claim_id,
            "--path", str(wt), "--branch", "feat/x", "--base-sha", "0" * 40]
    if ownerless:
        args.append("--ownerless")
    else:
        if owner_agent:
            args += ["--owner-agent", owner_agent]
        if owner_session:
            args += ["--owner-session", owner_session]
    r = subprocess.run(args, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    return json.loads((env.tmp / "ade-state" / "claims" / f"{claim_id}.json").read_text())


def test_worker_run_auto_binds_ownerless_claim_and_rebinds_lead_claim(env):
    """Issue #1182: ownerless pre-created claims bind automatically; lead-owned claims delegate with --rebind-claim."""
    wt1 = env.tmp / "wt-ownerless"
    wt1.mkdir()
    _new_claim(env, "c-ownerless", wt1, ownerless=True)
    r = env.run("--lead", LEAD, "--slice", "bind-wt", "--cwd", "/repo", "--worktree", str(wt1),
                "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Work in {wt1}")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["claimId"] == "c-ownerless" and out["claimAction"] == "bound"
    c1 = json.loads((env.tmp / "ade-state/claims/c-ownerless.json").read_text())
    assert c1["owner"]["agent"] == AGENT and c1["owner"]["record"] == AGENT and not c1["owner"].get("session")

    # Lead-owned claim WITHOUT --rebind-claim stays lead-owned (never steals from a read-only launch) and prints hint
    wt2 = env.tmp / "wt-lead-keep"
    wt2.mkdir()
    _new_claim(env, "c-lead-keep", wt2, owner_agent=LEAD)
    r2 = env.run("--lead", LEAD, "--slice", "keep-wt", "--cwd", "/repo", "--worktree", str(wt2),
                 "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Review {wt2}")
    assert r2.returncode == 0, r2.stderr
    out2 = json.loads(r2.stdout)
    assert "claimId" not in out2
    assert "--rebind-claim" in r2.stderr and "ade_claims.py delegate" in r2.stderr
    c2 = json.loads((env.tmp / "ade-state/claims/c-lead-keep.json").read_text())
    assert c2["owner"]["agent"] == LEAD

    # Lead-owned claim WITH --rebind-claim delegates to spawned worker and logs history
    r3 = env.run("--lead", LEAD, "--slice", "del-wt", "--cwd", "/repo", "--worktree", str(wt2), "--rebind-claim",
                 "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Edit {wt2}")
    assert r3.returncode == 0, r3.stderr
    out3 = json.loads(r3.stdout)
    assert out3["claimId"] == "c-lead-keep" and out3["claimAction"] == "delegated"
    c3 = json.loads((env.tmp / "ade-state/claims/c-lead-keep.json").read_text())
    assert c3["owner"]["agent"] == AGENT and c3["owner"]["record"] == AGENT and not c3["owner"].get("session")
    assert any(f"delegated from {LEAD} to {AGENT}" in h for h in c3.get("history", []))

    # Subdirectory of a claimed worktree resolves to its worktree root for claim matching (Codex P2 / CodeRabbit)
    wt_sub = env.tmp / "wt-sub"
    sub_dir = wt_sub / "pkg/sub"
    sub_dir.mkdir(parents=True)
    _new_claim(env, "c-sub", wt_sub, owner_agent=LEAD)
    r4 = env.run("--lead", LEAD, "--slice", "sub-wt", "--cwd", "/repo", "--worktree", str(sub_dir), "--rebind-claim",
                 "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Edit {sub_dir}")
    assert r4.returncode == 0, r4.stderr
    out4 = json.loads(r4.stdout)
    assert out4["claimId"] == "c-sub" and out4["claimAction"] == "delegated"


def test_worker_run_rebind_claim_refuses_foreign_session_or_missing_before_launch(env):
    """Issue #1182: --rebind-claim fails closed BEFORE launching a paid worker when claim is missing, foreign, or session-bound."""
    wt_foreign = env.tmp / "wt-foreign"
    wt_foreign.mkdir()
    _new_claim(env, "c-foreign", wt_foreign, owner_agent=OTHER_LEAD)
    r1 = env.run("--lead", LEAD, "--slice", "for-wt", "--cwd", "/repo", "--worktree", str(wt_foreign), "--rebind-claim",
                 "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Edit {wt_foreign}")
    assert r1.returncode == 1 and "owned by" in r1.stderr
    assert not [c for c in env.calls() if c["argv"][0] == "run"]

    wt_sess = env.tmp / "wt-sess"
    wt_sess.mkdir()
    _new_claim(env, "c-sess", wt_sess, owner_agent=LEAD, owner_session="sess-123")
    r2 = env.run("--lead", LEAD, "--slice", "sess-wt", "--cwd", "/repo", "--worktree", str(wt_sess), "--rebind-claim",
                 "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Edit {wt_sess}")
    assert r2.returncode == 1 and "not a bind-owner-shaped claim" in r2.stderr
    assert not [c for c in env.calls() if c["argv"][0] == "run"]

    wt_none = env.tmp / "wt-none"
    wt_none.mkdir()
    r3 = env.run("--lead", LEAD, "--slice", "none-wt", "--cwd", "/repo", "--worktree", str(wt_none), "--rebind-claim",
                 "--", "--provider", "codex/gpt-6.2-sol", "--no-wait", f"Edit {wt_none}")
    assert r3.returncode == 1 and "no active claim" in r3.stderr
    assert not [c for c in env.calls() if c["argv"][0] == "run"]

    # Direct CLI `ade_claims.py delegate` refuses non-UUID and foreign owners
    bad_cli = subprocess.run(
        [sys.executable, str(ROOT / "bin/ade_claims.py"), "delegate", "--id", "c-foreign",
         "--from-agent", LEAD, "--owner-agent", AGENT],
        capture_output=True, text=True, check=False,
    )
    assert bad_cli.returncode == 2 and "refusing delegate" in bad_cli.stderr




# ---- the NO-REPORT launch receipt (issue #1287, docs/no-report-detector.md) ----

def _receipts(env, monkeypatch):
    d = env.tmp / "no-report"
    monkeypatch.setenv("ADE_NO_REPORT_DIR", str(d))
    return d / "receipts"


def test_a_launch_writes_a_receipt_naming_the_worker_lead_paths_and_stub(env, monkeypatch):
    rdir = _receipts(env, monkeypatch)
    r = launch(env)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    rec = json.loads((rdir / f"{AGENT}.json").read_text())
    assert (rec["agent_id"], rec["lead"], rec["slice"], rec["workspace_id"]) == (AGENT, LEAD, "alpha", out["workspaceId"])
    assert rec["report"] == out["reportPath"] and rec["done"] == out["donePath"] and rec["state"] == "pending"
    st = os.stat(out["reportPath"])
    assert rec["stub"] == {"dev": st.st_dev, "ino": st.st_ino, "size": len("STATUS: working\n")}
    assert os.path.isabs(rec["cwd"]) and f"NO-REPORT receipt {rdir / (AGENT + '.json')}" in r.stderr
    assert "receiptPath" not in out                      # the launch's JSON contract is unchanged


def test_no_footer_failed_and_foreign_report_launches_write_no_receipt(env, monkeypatch):
    rdir = _receipts(env, monkeypatch)
    r = env.run("--lead", LEAD, "--slice", "a", "--window-middle", "Wave 7", "--cwd", "/repo", "--no-footer", "--", "--no-wait", "BRIEF")
    assert r.returncode == 0, r.stderr
    assert not rdir.exists() or not list(rdir.iterdir())
    env.data.update({"run_rc": 1})
    r = env.run("--lead", LEAD, "--slice", "b", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert r.returncode == 1 and (not rdir.exists() or not list(rdir.iterdir()))
    env.data.update({"run_rc": 0})
    own = env.tmp / "own-report.md"
    own.write_text("REAL EARLIER REPORT\n")
    r = env.run("--lead", LEAD, "--slice", "c", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", f"BRIEF\nReport: {own}")
    assert r.returncode == 0, r.stderr
    assert "no NO-REPORT receipt" in r.stderr and (not rdir.exists() or not list(rdir.iterdir()))


def test_a_brief_labelled_report_that_does_not_exist_yet_gets_a_receipt_without_a_stub(env, monkeypatch):
    rdir = _receipts(env, monkeypatch)
    own = env.tmp / "fresh-report.md"
    r = env.run("--lead", LEAD, "--slice", "d", "--window-middle", "Wave 7", "--cwd", "/repo", "--", "--no-wait", f"BRIEF\nReport: {own}")
    assert r.returncode == 0, r.stderr
    rec = json.loads((rdir / f"{AGENT}.json").read_text())
    assert rec["report"] == str(own) and rec["stub"] is None


def test_an_unwritable_receipt_directory_never_fails_the_launch(env, monkeypatch):
    blocker = env.tmp / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setenv("ADE_NO_REPORT_DIR", str(blocker / "sub"))
    r = launch(env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["agentId"] == AGENT and "warning: no NO-REPORT receipt" in r.stderr


def test_an_interactive_lead_placement_child_gets_no_receipt(env, monkeypatch):
    """adversary r2 L1: a human-interactive child may open with a text-only question; that is not a missing report."""
    rdir = _receipts(env, monkeypatch)
    env.data["agents"] = [{"id": LEAD, "status": "running"}]
    env.state(LEAD, "wks_ambient")
    r = env.run("--lead", LEAD, "--slice", "i", "--interactive", "--cwd", "/repo", "--", "--no-wait", "BRIEF")
    assert not rdir.exists() or not list(rdir.iterdir()), r.stderr


# ---- Herdr-hosted lead (2026-12-05): a pane has no $PASEO_AGENT_ID, `--lead herdr` binds it to its Paseo agent ----

BOUND = "bbbbbbbb-1111-2222-3333-444444444444"  # the Paseo agent bound to the Herdr pane (herdr-generic)


def _fake_xmsg(env, monkeypatch, *, rc=0, out=None):
    """A stand-in `xmsg herdr-bind` that records its argv and prints the binding JSON (the real one talks to the daemon)."""
    log = env.tmp / "xmsg-calls.txt"
    script = env.tmp / "fake-xmsg"
    body = json.dumps(out if out is not None else {"agentId": BOUND, "provider": "herdr-generic", "reused": True})
    script.write_text(f"#!/bin/sh\necho \"$@\" >> {log}\nif [ {rc} -ne 0 ]; then echo 'bind boom' >&2; exit {rc}; fi\necho '{body}'\n")
    script.chmod(0o755)
    monkeypatch.setenv("ADE_XMSG_BIN", str(script))
    return log


def _herdr_session(monkeypatch):
    monkeypatch.delenv("PASEO_AGENT_ID", raising=False)
    monkeypatch.setenv("HERDR_PANE_ID", "w3H:p2D")


@pytest.mark.parametrize("token", ["herdr", "none", "w3H:p2D"])
def test_herdr_lead_spellings_launch_as_the_bound_paseo_agent(env, monkeypatch, token):
    _herdr_session(monkeypatch)
    log = _fake_xmsg(env, monkeypatch)
    r = env.run("--lead", token, "--slice", "alpha", "--window-middle", "Wave 7", "--cwd", "/repo",
                "--", "--provider", "claude/sonnet", "--no-wait", "BRIEF TEXT")
    assert r.returncode == 0, r.stderr
    assert log.read_text().split() == ["herdr-bind", "--pane", "w3H:p2D", "--json"]
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    labels = [run[i + 1] for i, x in enumerate(run) if x == "--label"]
    assert labels[0] == f"ade.lead={BOUND}" and "none" not in " ".join(labels)
    assert run[-1] == f"BRIEF TEXT\n\n{ftail(env, 'alpha')}".replace(LEAD, BOUND)


def test_a_pane_id_other_than_the_sessions_own_needs_on_behalf_of_lead(env, monkeypatch):
    _herdr_session(monkeypatch)
    log = _fake_xmsg(env, monkeypatch)
    args = ("--lead", "w9:p1", "--slice", "alpha", "--window-middle", "Wave 7", "--cwd", "/repo")
    r = env.run(*args, "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 1 and "not this session's Herdr pane" in r.stderr and not log.exists() and not env.calls()
    r = env.run(*args, "--on-behalf-of-lead", "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 0, r.stderr
    assert log.read_text().split() == ["herdr-bind", "--pane", "w9:p1", "--json"]


def test_herdr_lead_without_a_pane_is_refused_before_any_paseo_call(env, monkeypatch):
    monkeypatch.delenv("PASEO_AGENT_ID", raising=False)
    monkeypatch.delenv("HERDR_PANE_ID", raising=False)
    log = _fake_xmsg(env, monkeypatch)
    r = env.run("--lead", "none", "--slice", "alpha", "--cwd", "/repo", "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 1 and "HERDR_PANE_ID is not set" in r.stderr and not env.calls() and not log.exists()


def test_herdr_lead_bind_failure_is_refused_and_launches_nothing(env, monkeypatch):
    _herdr_session(monkeypatch)
    _fake_xmsg(env, monkeypatch, rc=1)
    r = env.run("--lead", "herdr", "--slice", "alpha", "--cwd", "/repo", "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 1 and "exited 1" in r.stderr and "bind boom" in r.stderr and ["run"] not in env.verbs()


def test_herdr_lead_bind_returning_no_agent_id_is_refused(env, monkeypatch):
    _herdr_session(monkeypatch)
    _fake_xmsg(env, monkeypatch, out={"agentId": "not-a-uuid"})
    r = env.run("--lead", "herdr", "--slice", "alpha", "--cwd", "/repo", "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 1 and "no agent id" in r.stderr and ["run"] not in env.verbs()


def test_herdr_lead_inside_a_paseo_agent_is_the_agents_own_id_without_binding(env, monkeypatch):
    log = _fake_xmsg(env, monkeypatch)  # PASEO_AGENT_ID=LEAD stays set by the fixture: Paseo mode wins
    r = env.run("--lead", "none", "--slice", "alpha", "--window-middle", "Wave 7", "--cwd", "/repo",
                "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 0, r.stderr
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert f"ade.lead={LEAD}" in run and not log.exists()


def test_rename_main_never_takes_a_herdr_lead(env, monkeypatch):
    _herdr_session(monkeypatch)
    log = _fake_xmsg(env, monkeypatch)
    r = env.run("rename-main", "--lead", "herdr")
    assert r.returncode == 1 and "full agent id" in r.stderr and not log.exists()


def test_own_pane_id_inside_a_paseo_agent_launches_as_that_agent(env, monkeypatch):
    monkeypatch.setenv("HERDR_PANE_ID", "w3H:p2D")  # PASEO_AGENT_ID=LEAD stays set by the fixture
    log = _fake_xmsg(env, monkeypatch)
    r = env.run("--lead", "w3H:p2D", "--slice", "alpha", "--window-middle", "Wave 7", "--cwd", "/repo",
                "--", "--provider", "claude/sonnet", "--no-wait", "B")
    assert r.returncode == 0, r.stderr
    run = next(c["argv"] for c in env.calls() if c["argv"][0] == "run")
    assert f"ade.lead={LEAD}" in run and not log.exists()


# -- Issue #1348: launch-time --reservation enforcement + automatic post-launch attach ------------------------------

LOCAL_FRONTIER_SERVER = "srv_local_frontier"
FOREIGN_FRONTIER_SERVER = "srv_foreign_frontier"


def _frontier_launch_env(tmp_path, monkeypatch, *, mutate_ledger_during_run: str | None = None,
                         server_ids: list[str | None] | None = None):
    """Explicit-env harness for frontier reservation tests: uses ADE_WORKER_RUN_PASEO + ADE_FRONTIER_RESERVATIONS
    (no PATH reordering)."""
    ledger_path = tmp_path / "ledger" / "frontier-reservations.json"
    data_path = tmp_path / "data.json"
    calls_path = tmp_path / "calls.jsonl"
    home = tmp_path / "paseo-home"
    data = {
        "workspaces": [],
        "created_id": "wks_fr01",
        "agents": [],
        "run_out": {"agentId": AGENT, "status": "running"},
        "run_err": "Created workspace wks_fr01 - master (master)\n",
        "inspect_cwd": "/repo",
    }
    if server_ids is not None:
        data["server_ids"] = server_ids
    data_path.write_text(json.dumps(data))
    extra_run = ""
    if mutate_ledger_during_run == "corrupt":
        extra_run = '    Path(os.environ["ADE_FRONTIER_RESERVATIONS"]).write_text("{corrupt")\n'
    elif mutate_ledger_during_run == "drop":
        extra_run = '    Path(os.environ["ADE_FRONTIER_RESERVATIONS"]).unlink(missing_ok=True)\n'
    elif mutate_ledger_during_run == "release":
        extra_run = (
            '    import time as _rt\n'
            '    _lp = Path(os.environ["ADE_FRONTIER_RESERVATIONS"])\n'
            '    _ld = json.loads(_lp.read_text())\n'
            '    for _r in _ld["r"]:\n'
            '        _r.pop("launch_claim", None)\n'
            '        _r.update(state="settling", released_at=_rt.time(), settle_until=_rt.time() + 1800.0)\n'
            '    _lp.write_text(json.dumps(_ld))\n'
        )
    stub = tmp_path / "paseo-stub.py"
    stub.write_text(STUB.replace('    if not d.get("run_no_stdout"):', extra_run + '    if not d.get("run_no_stdout"):'))
    stub.chmod(0o755)
    monkeypatch.setenv("ADE_WORKER_RUN_PASEO", str(stub))
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(ledger_path))
    monkeypatch.setenv("FAKE_DATA", str(data_path))
    monkeypatch.setenv("FAKE_CALLS", str(calls_path))
    monkeypatch.setenv("PASEO_HOME", str(home))
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("AGENT_FOOTER_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("PASEO_AGENT_ID", LEAD)

    def run(*args):
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)

    def calls():
        if not calls_path.exists():
            return []
        return [json.loads(line) for line in calls_path.read_text().splitlines() if line.strip()]

    return ledger_path, run, calls


def _write_ledger_row(ledger_path: Path, *, rid: str = "fr-test-01", pool: str = "codex", state: str = "held",
                      until_offset: float = 3600.0, holder: str = LEAD, origin_server_id: str | None = None,
                      target_server_id: str | None = None):
    import time as _t
    now = _t.time()
    row = {
        "id": rid, "kind": "frontier", "pool": pool, "holder": holder, "repo": "repo", "slice": "rev1",
        "consumers": [], "estimate_pct": 20.0, "created": now - 10.0, "until": now + until_offset, "state": state,
    }
    if state == "settling":
        row.update(released_at=now - 5.0, settle_until=now + 1795.0)
    if origin_server_id is not None:
        row["origin_server_id"] = origin_server_id
    if target_server_id is not None:
        row["target_server_id"] = target_server_id
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(json.dumps({"schema": 1, "r": [row]}))
    return row


@pytest.mark.parametrize("provider", ["hermes", "hermes-djbclark-ade"])
def test_hermes_lead_providers_are_refused_for_workers(tmp_path, monkeypatch, provider):
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    result = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--",
                 "--provider", f"{provider}/anthropic:claude-opus-5-5", "--no-wait", "Review PR")
    assert result.returncode == 1
    assert "Hermes providers are reserved for repo leads" in result.stderr
    assert calls() == []


@pytest.mark.parametrize("provider_args", [
    ["--provider", "Hermes /anthropic:claude-opus-5-5"],
    ["--provider=Hermes-djbclark-ade\t/anthropic:claude-opus-5-5"],
    ["--provider", "codex/model with space"],
    ["--provider", "codex/model\n"],
    ["--provider", "Hermes\ufeff/model"],
])
def test_provider_whitespace_is_refused_before_worker_launch(tmp_path, monkeypatch, provider_args):
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    result = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--",
                 *provider_args, "--no-wait", "Review PR")
    assert result.returncode == 1
    assert "--provider must not contain whitespace" in result.stderr
    assert calls() == []


def test_frontier_label_without_reservation_is_refused_with_exact_reserve_command(tmp_path, monkeypatch):
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 1
    assert "--reservation <ID>" in res.stderr
    assert f"route_agent.py reserve --kinds frontier --pool codex --holder {LEAD} --repo repo --slice rev1" in res.stderr
    assert calls() == []


@pytest.mark.parametrize("paseo_flags,expected_pool", [
    (["--provider", "codex/gpt-6.2-astra"], "codex"),
    (["--provider", "codex", "--model", "gpt-6.2-astra"], "codex"),
    (["--provider", "claude/claude-fable-5-2"], "claude"),
    (["--provider", "claude/fable"], "claude"),
    (["--provider", "codex-mcp-chrome/gpt-6.2-astra"], "codex"),
])
def test_frontier_model_without_frontier_label_still_requires_reservation(tmp_path, monkeypatch, paseo_flags, expected_pool):
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--", *paseo_flags, "--no-wait", "Review PR")
    assert res.returncode == 1, res.stderr
    assert f"--pool {expected_pool}" in res.stderr and "--reservation <ID>" in res.stderr
    assert calls() == []


def test_frontier_launch_refuses_unknown_expired_settling_wrong_pool_and_corrupt_ledger(tmp_path, monkeypatch):
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    base = ("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo")
    tail = ("--", "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")

    # 1. Missing/unknown reservation ID
    res = run(*base, "--reservation", "fr-missing", *tail)
    assert res.returncode == 1 and "not found in the ledger" in res.stderr and "route_agent.py reserve" in res.stderr

    # 2. Expired held reservation
    _write_ledger_row(ledger_path, rid="fr-exp", pool="codex", state="held", until_offset=-10.0)
    res = run(*base, "--reservation", "fr-exp", *tail)
    assert res.returncode == 1 and "has expired" in res.stderr and "route_agent.py reserve" in res.stderr

    # 3. Settling (already released) reservation
    _write_ledger_row(ledger_path, rid="fr-set", pool="codex", state="settling")
    res = run(*base, "--reservation", "fr-set", *tail)
    assert res.returncode == 1 and "not 'held'" in res.stderr and "route_agent.py reserve" in res.stderr

    # 4. Wrong pool (claude reservation for codex launch)
    _write_ledger_row(ledger_path, rid="fr-cl", pool="claude", state="held")
    res = run(*base, "--reservation", "fr-cl", *tail)
    assert res.returncode == 1 and "is for pool 'claude', not 'codex'" in res.stderr and "route_agent.py reserve" in res.stderr

    # 5. Corrupt ledger fails closed
    ledger_path.write_text("{not-json")
    res = run(*base, "--reservation", "fr-cl", *tail)
    assert res.returncode == 1 and "ledger unreadable, failing closed" in res.stderr
    assert calls() == []


def test_frontier_launch_with_valid_reservation_launches_and_auto_attaches_consumer(tmp_path, monkeypatch):
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-ok-1", pool="codex", state="held")
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-ok-1", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["agentId"] == AGENT and out["reservationId"] == "fr-ok-1" and out["reservationAttached"] is True
    saved = json.loads(ledger_path.read_text())["r"]
    assert saved[0]["id"] == "fr-ok-1" and saved[0]["consumers"] == [AGENT]
    assert any(c["argv"][0] == "run" for c in calls())


def _named_claude_profile(tmp_path, monkeypatch, provider, *, checked_account=True):
    """Install a provider declaration in the stub daemon home, with an isolated account directory."""
    home = tmp_path / "operator-home"
    monkeypatch.setenv("HOME", str(home))
    account = home / ".claude-accounts" / ("pro" if checked_account else "different-account")
    account.mkdir(parents=True, mode=0o700)
    paseo_home = Path(os.environ["PASEO_HOME"])
    paseo_home.mkdir()
    config = {"agents": {"providers": {provider: {"extends": "claude", "env": {"CLAUDE_CONFIG_DIR": str(account)}}}}}
    (paseo_home / "config.json").write_text(json.dumps(config))


@pytest.mark.parametrize("model,pool,holder,diagnostic", [
    ("fable", "claude-mit", LEAD, None),
    ("claude-fable-5-2", "claude-mit", LEAD, None),
    ("fable", "claude", LEAD, "is for pool 'claude', not 'claude-mit'"),
    ("fable", "claude-mit", OTHER_LEAD, "not lead"),
])
def test_frontier_launch_uses_exact_named_claude_account_reservation(tmp_path, monkeypatch, capsys,
                                                                    model, pool, holder, diagnostic):
    ledger_path, _, calls = _frontier_launch_env(tmp_path, monkeypatch, server_ids=[LOCAL_FRONTIER_SERVER] * 2)
    original = _write_ledger_row(ledger_path, rid="fr-mit", pool=pool, state="held", holder=holder,
                                 origin_server_id=LOCAL_FRONTIER_SERVER, target_server_id=LOCAL_FRONTIER_SERVER)
    mod = load_script(monkeypatch)
    _, router = mod._frontier_modules()
    provider = f"claude-mit/{model}"

    def verified_profile(provider_spec, model_spec, *, kind):
        assert (provider_spec, model_spec, kind) == (provider, "", "frontier")
        # Exercise the future launcher contract even while live MIT Fable is disabled.
        return "frontier", "claude-mit", None

    monkeypatch.setattr(router, "classify_frontier_consumer", verified_profile)
    rc = mod.main(["--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-mit", "--",
                   "--provider", provider, "--label", "ade.kind=frontier", "--no-wait", "Review PR"])
    streams = capsys.readouterr()
    if diagnostic is not None:
        assert rc == 1 and diagnostic in streams.err, streams.err
        assert not calls()
        assert json.loads(ledger_path.read_text())["r"] == [original]
        return

    assert rc == 0, streams.err
    out = json.loads(streams.out)
    assert out["agentId"] == AGENT and out["reservationId"] == "fr-mit" and out["reservationAttached"] is True
    saved, = json.loads(ledger_path.read_text())["r"]
    assert saved["pool"] == "claude-mit" and saved["consumers"] == [f"{LOCAL_FRONTIER_SERVER}:{AGENT}"]
    launch, = [c["argv"] for c in calls() if c["argv"][0] == "run"]
    assert launch[launch.index("--provider") + 1] == provider


@pytest.mark.parametrize("provider,model,checked_account", [
    ("claude-mit", "fable", True),
    ("claude-mit", "claude-mythos-5-2", True),
    ("claude-mit", "fable", False),
    ("claude-unmapped", "fable", True),
])
def test_frontier_launch_refuses_unverified_claude_account_or_model(tmp_path, monkeypatch, provider,
                                                                  model, checked_account):
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _named_claude_profile(tmp_path, monkeypatch, provider, checked_account=checked_account)
    original = _write_ledger_row(ledger_path, rid="fr-mit", pool="claude-mit", state="held")
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-mit", "--",
              "--provider", f"{provider}/{model}", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 1 and "cannot verify frontier launch" in res.stderr, res.stderr
    assert not calls()
    assert json.loads(ledger_path.read_text())["r"] == [original]


@pytest.mark.parametrize("provider,pool,checked_account,diagnostic", [
    ("claude-mit", "claude-mit", True, None),
    ("claude-mit", "claude", True, "is for pool 'claude', not 'claude-mit'"),
    ("claude-mit", "claude-mit", False, "Paseo profile does not prove the configured Claude account binding"),
    ("claude-unmapped", "claude", True, "no dedicated Claude account binding"),
])
def test_ordinary_named_claude_launch_with_reservation_requires_verified_pool(
    tmp_path, monkeypatch, capsys, provider, pool, checked_account, diagnostic,
):
    ledger_path, _, calls = _frontier_launch_env(tmp_path, monkeypatch, server_ids=[LOCAL_FRONTIER_SERVER] * 2)
    _named_claude_profile(tmp_path, monkeypatch, provider, checked_account=checked_account)
    original = _write_ledger_row(ledger_path, rid="fr-ordinary", pool=pool, state="held",
                                 origin_server_id=LOCAL_FRONTIER_SERVER, target_server_id=LOCAL_FRONTIER_SERVER)
    mod = load_script(monkeypatch)
    _, router = mod._frontier_modules()
    import ade_claude_account

    # The profile and account binding use the actual config readers. Mock the
    # identities so no credentials or installed account are needed in this test.
    monkeypatch.setattr(router, "active_claude_account", lambda: "default@example.com")
    monkeypatch.setattr(ade_claude_account, "status_row", lambda *args, **kwargs: {"ready": True})
    # claude-mit is retired since 2026-12-31 (the MIT account is gone); this test still covers the binding check
    if "claude-mit" in router.BY_NAME:
        from dataclasses import replace
        live = replace(router.BY_NAME["claude-mit"], retired=False)
        monkeypatch.setattr(router, "SERVICES", [live if x.name == "claude-mit" else x for x in router.SERVICES])
        monkeypatch.setattr(router, "BY_NAME", {**router.BY_NAME, "claude-mit": live})
    rc = mod.main(["--lead", LEAD, "--slice", "code", "--cwd", "/repo", "--reservation", "fr-ordinary", "--",
                   "--provider", provider, "--model", "claude-sonnet-5-5", "--no-wait", "Write code"])
    streams = capsys.readouterr()
    if diagnostic is not None:
        assert rc == 1 and diagnostic in streams.err, streams.err
        assert not calls()
        assert json.loads(ledger_path.read_text())["r"] == [original]
        return

    assert rc == 0, streams.err
    assert json.loads(streams.out)["reservationAttached"] is True
    saved, = json.loads(ledger_path.read_text())["r"]
    assert saved["pool"] == "claude-mit" and saved["consumers"] == [f"{LOCAL_FRONTIER_SERVER}:{AGENT}"]
    launch, = [c["argv"] for c in calls() if c["argv"][0] == "run"]
    assert launch[launch.index("--provider") + 1] == provider
    assert launch[launch.index("--model") + 1] == "claude-sonnet-5-5"


@pytest.mark.parametrize("origin,target,server_ids,diagnostic", [
    (FOREIGN_FRONTIER_SERVER, LOCAL_FRONTIER_SERVER, [LOCAL_FRONTIER_SERVER], "not pinned to local Paseo server"),
    (LOCAL_FRONTIER_SERVER, FOREIGN_FRONTIER_SERVER, [LOCAL_FRONTIER_SERVER], "not pinned to local Paseo server"),
    (None, None, [LOCAL_FRONTIER_SERVER], "not pinned to local Paseo server"),
    (LOCAL_FRONTIER_SERVER, LOCAL_FRONTIER_SERVER, [None], "cannot verify local Paseo server identity"),
    (LOCAL_FRONTIER_SERVER, LOCAL_FRONTIER_SERVER, [LOCAL_FRONTIER_SERVER, FOREIGN_FRONTIER_SERVER],
     "local Paseo server changed before claiming"),
])
def test_frontier_named_claude_requires_current_local_server_pin(
    tmp_path, monkeypatch, capsys, origin, target, server_ids, diagnostic,
):
    ledger_path, _, calls = _frontier_launch_env(tmp_path, monkeypatch, server_ids=server_ids)
    monkeypatch.setenv("ADE_FLEET_LOCAL_SERVER_ID", LOCAL_FRONTIER_SERVER)
    original = _write_ledger_row(ledger_path, pool="claude-mit", origin_server_id=origin, target_server_id=target)
    mod = load_script(monkeypatch)
    _, router = mod._frontier_modules()
    monkeypatch.setattr(router, "classify_frontier_consumer", lambda *a, **kw: ("frontier", "claude-mit", None))
    rc = mod.main(["--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", original["id"], "--",
                   "--provider", "claude-mit/fable", "--no-wait", "Review PR"])
    assert rc == 1 and diagnostic in capsys.readouterr().err
    assert not any(c["argv"][0] == "run" for c in calls())
    assert json.loads(ledger_path.read_text())["r"] == [original]


@pytest.mark.parametrize("extra_flags,provider_flags,diagnostic", [
    (["--target-host", "remote-host", "--force-remote"], ["--provider", "claude-mit/fable"], "only launch locally"),
    (["--on-behalf-of-lead", "--lead-server-id", FOREIGN_FRONTIER_SERVER, "--remote-frontier-claim-token", "remote-token"],
     ["--provider", "claude-mit/fable"], "only launch locally"),
    ([], [], "requires the verified named Claude provider"),
])
def test_frontier_named_claude_refuses_remote_or_unspecified_provider(
    tmp_path, monkeypatch, capsys, extra_flags, provider_flags, diagnostic,
):
    ledger_path, _, calls = _frontier_launch_env(tmp_path, monkeypatch, server_ids=[LOCAL_FRONTIER_SERVER])
    original = _write_ledger_row(ledger_path, pool="claude-mit", origin_server_id=LOCAL_FRONTIER_SERVER,
                                 target_server_id=LOCAL_FRONTIER_SERVER)
    mod = load_script(monkeypatch)
    _, router = mod._frontier_modules()
    if provider_flags:
        monkeypatch.setattr(router, "classify_frontier_consumer", lambda *a, **kw: ("frontier", "claude-mit", None))

    def unexpected_remote_launch(**kwargs):
        pytest.fail("an account-pinned reservation reached remote provisioning")

    monkeypatch.setattr(mod._fwr(), "launch_remote", unexpected_remote_launch)
    rc = mod.main(["--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", original["id"], *extra_flags,
                   "--", *provider_flags, "--no-wait", "Review PR"])
    assert rc == 1 and diagnostic in capsys.readouterr().err
    assert not any(c["argv"][0] == "run" for c in calls())
    assert json.loads(ledger_path.read_text())["r"] == [original]


def test_frontier_named_claude_rejects_pin_change_between_preflight_and_claim(tmp_path, monkeypatch):
    ledger_path, _, _ = _frontier_launch_env(tmp_path, monkeypatch, server_ids=[LOCAL_FRONTIER_SERVER] * 2)
    original = _write_ledger_row(ledger_path, pool="claude-mit", origin_server_id=LOCAL_FRONTIER_SERVER,
                                 target_server_id=LOCAL_FRONTIER_SERVER)
    mod = load_script(monkeypatch)
    _, router = mod._frontier_modules()
    monkeypatch.setattr(router, "classify_frontier_consumer", lambda *a, **kw: ("frontier", "claude-mit", None))
    plan = mod.plan_frontier_reservation(
        [("--provider", "claude-mit/fable")], original["id"], lead=LEAD, repo="repo", slice_name="rev1",
    )
    changed = dict(original, target_server_id=FOREIGN_FRONTIER_SERVER)
    ledger_path.write_text(json.dumps({"schema": 1, "r": [changed]}))

    with pytest.raises(mod.Refused, match="not pinned to local server"):
        mod.claim_frontier_slot(plan)
    assert json.loads(ledger_path.read_text())["r"] == [changed]


def test_frontier_launch_accepts_shares_pool_peer_reservation_and_attaches(tmp_path, monkeypatch):
    ledger_path, run, _ = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-neon-1", pool="antigravity-neon", state="held")
    res = run("--lead", LEAD, "--slice", "rev-c", "--cwd", "/repo", "--reservation", "fr-neon-1", "--",
              "--provider", "antigravity/gemini-4-carbon", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["agentId"] == AGENT and out["reservationAttached"] is True
    assert json.loads(ledger_path.read_text())["r"][0]["consumers"] == [AGENT]


@pytest.mark.parametrize("mode", ["corrupt", "drop", "release"])
def test_frontier_launch_warns_loudly_when_post_launch_attach_fails_without_hiding_agent_id(tmp_path, monkeypatch, mode):
    ledger_path, run, _ = _frontier_launch_env(tmp_path, monkeypatch, mutate_ledger_during_run=mode)
    _write_ledger_row(ledger_path, rid="fr-warn-1", pool="codex", state="held")
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-warn-1", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["agentId"] == AGENT and out["reservationId"] == "fr-warn-1"
    assert out["reservationAttached"] is False and "reservationAttachError" in out
    assert "warning:" in res.stderr and AGENT in res.stderr and "fr-warn-1" in res.stderr


@pytest.mark.parametrize("paseo_flags", [
    ["--provider", "antigravity/gemini-4-neon", "--label", "ade.kind=code"],
    ["--provider", "codex/gpt-6.2-sol", "--label", "ade.kind=judgment"],
    ["--provider", "claude/claude-opus-5-5", "--label", "ade.kind=judgment"],
    ["--provider", "claude-mit/claude-sonnet-5-5", "--label", "ade.kind=code"],
])
def test_non_frontier_launches_do_not_require_reservation(tmp_path, monkeypatch, paseo_flags):
    _, run, _ = _frontier_launch_env(tmp_path, monkeypatch)
    res = run("--lead", LEAD, "--slice", "code1", "--cwd", "/repo", "--", *paseo_flags, "--no-wait", "Do code")
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["agentId"] == AGENT and "reservationId" not in out


def test_frontier_launch_refuses_foreign_holder_and_blocks_sequential_reuse_of_same_slot(tmp_path, monkeypatch):
    """HIGH-1: foreign holder cannot use another lead's reservation, and a single held slot cannot launch twice."""
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-foreign", pool="codex", state="held", holder=OTHER_LEAD)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-foreign", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 1 and OTHER_LEAD in res.stderr and calls() == []

    _write_ledger_row(ledger_path, rid="fr-one", pool="codex", state="held", holder=LEAD)
    res1 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-one", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review 1")
    assert res1.returncode == 0, res1.stderr
    calls_after_first = len(calls())
    # Second launch attempting to reuse the same reservation ID must fail closed before paseo run
    res2 = run("--lead", LEAD, "--slice", "rev2", "--cwd", "/repo", "--reservation", "fr-one", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review 2")
    assert res2.returncode == 1 and "already claimed/assigned" in res2.stderr
    assert len(calls()) == calls_after_first


def test_frontier_launch_unclaims_only_on_pre_exec_failure_and_persists_claim_on_nonzero_or_uncertain_exit(tmp_path, monkeypatch):
    """Round-2 HIGH-2: only definite pre-exec failures unclaim; nonzero paseo exit and exit 0 w/o agentId keep claim and stub."""
    import importlib.machinery, importlib.util

    ledger_path, run, _ = _frontier_launch_env(tmp_path, monkeypatch)
    data_path = tmp_path / "data.json"
    _write_ledger_row(ledger_path, rid="fr-preexec", pool="codex", state="held", holder=LEAD)

    # 1. Definite pre-exec failure (PreExecRefused before subprocess.run) unclaims and drops stub so retry succeeds
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_frontier_preexec_t", str(SCRIPT))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ade_worker_run_frontier_preexec_t", loader))
    monkeypatch.syspath_prepend(str(ROOT / "bin"))
    loader.exec_module(mod)
    real_paseo = mod.paseo

    def fail_preexec_on_run(argv, timeout=None):
        if argv and argv[0] == "run":
            raise mod.PreExecRefused("execve ENOENT")
        return real_paseo(argv, timeout=timeout)

    monkeypatch.setattr(mod, "paseo", fail_preexec_on_run)
    rc = mod.main([
        "--lead", LEAD, "--slice", "rev-pre", "--cwd", "/repo", "--reservation", "fr-preexec", "--",
        "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review",
    ])
    assert rc == 1
    assert "launch_claim" not in json.loads(ledger_path.read_text())["r"][0]
    assert not (tmp_path / "reports" / LEAD / "rev-pre-report.md").exists()

    # 2. Nonzero paseo run exit (rc=1): MUST keep launch_claim AND report stub (daemon may have created the worker!)
    _write_ledger_row(ledger_path, rid="fr-rc1", pool="codex", state="held", holder=LEAD)
    d = json.loads(data_path.read_text())
    d["run_rc"] = 1
    data_path.write_text(json.dumps(d))
    res_rc1 = run("--lead", LEAD, "--slice", "rev-rc1", "--cwd", "/repo", "--reservation", "fr-rc1", "--",
                  "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review")
    assert res_rc1.returncode == 1
    assert f"route_agent.py recover fr-rc1 --holder {LEAD} --settle --operator-confirmed" in res_rc1.stderr
    assert "launcher has exited and cannot still submit" in res_rc1.stderr
    assert "no creation request is in flight on the daemon" in res_rc1.stderr
    assert json.loads(ledger_path.read_text())["r"][0].get("launch_claim")
    assert (tmp_path / "reports" / LEAD / "rev-rc1-report.md").exists()
    # Blind retry on the same reservation must be refused
    res_retry = run("--lead", LEAD, "--slice", "rev-rc1-b", "--cwd", "/repo", "--reservation", "fr-rc1", "--",
                    "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review 2")
    assert res_retry.returncode == 1 and "already claimed/assigned" in res_retry.stderr

    # 3. Uncertain outcome (rc=0, no stdout/agentId): pending launch_claim and stub also persist, blocking reuse
    _write_ledger_row(ledger_path, rid="fr-rc0", pool="codex", state="held", holder=LEAD)
    d["run_rc"] = 0
    d["run_no_stdout"] = True
    data_path.write_text(json.dumps(d))
    res_uncertain = run("--lead", LEAD, "--slice", "rev-rc0", "--cwd", "/repo", "--reservation", "fr-rc0", "--",
                        "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review")
    assert res_uncertain.returncode == 1 and "no agentId" in res_uncertain.stderr
    assert "launcher has exited and cannot still submit" in res_uncertain.stderr
    assert "no creation request is in flight on the daemon" in res_uncertain.stderr
    assert json.loads(ledger_path.read_text())["r"][0].get("launch_claim")
    assert (tmp_path / "reports" / LEAD / "rev-rc0-report.md").exists()


def test_operator_override_launch_is_audited_and_labelled(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    row = _write_ledger_row(ledger_path, rid="fr-override")
    row["operator_override"] = ["frontier2_min_left"]
    ledger_path.write_text(json.dumps({"schema": 1, "r": [row]}))
    args = ("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", row["id"])
    launch_flags = ("--", "--provider", "codex/gpt-6.2-astra", "--no-wait", "Review PR")
    blank = run(*args, "--operator-override", " ", *launch_flags)
    assert blank.returncode == 1 and "non-empty reason" in blank.stderr
    reason = "Operator approved frontier floor override"
    result = run(*args, "--operator-override", reason, *launch_flags)
    assert result.returncode == 0, result.stderr
    launched, = [call["argv"] for call in calls() if call["argv"][0] == "run"]
    assert "ade.frontier_override=1" in launched
    audit = tmp_path / ".local/state/djbclark-ade/frontier-overrides.jsonl"
    record, = [json.loads(line) for line in audit.read_text().splitlines()]
    assert record["operation"] == "launch" and record["reason"] == reason
    assert record["model"] == "gpt-6.2-astra" and record["reservation"] == row["id"]


def test_operator_override_launch_releases_claim_on_deleted_cwd_and_unexpected_audit_error(tmp_path, monkeypatch, capsys):
    """LOW-8: deleted cwd or any unexpected exception during launch override audit releases the pending launch_claim."""
    monkeypatch.setenv("HOME", str(tmp_path))
    ledger_path, _, calls = _frontier_launch_env(tmp_path, monkeypatch)
    row = _write_ledger_row(ledger_path, rid="fr-ov-cwd")
    row["operator_override"] = ["frontier2_min_left"]
    ledger_path.write_text(json.dumps({"schema": 1, "r": [row]}))
    mod = load_script(monkeypatch)
    led, _ = mod._frontier_modules()

    # 1. Deleted cwd during audit_operator_override -> clean Refused (rc=1) and launch_claim released.
    orig_audit = led.audit_operator_override

    def audit_with_deleted_cwd(**kw):
        with monkeypatch.context() as mp:
            def missing_cwd():
                raise FileNotFoundError(2, "No such file or directory")

            mp.setattr(led.os, "getcwd", missing_cwd)
            return orig_audit(**kw)

    monkeypatch.setattr(led, "audit_operator_override", audit_with_deleted_cwd)
    rc = mod.main([
        "--lead", LEAD, "--slice", "rev1", "--cwd", "/repo",
        "--reservation", row["id"], "--operator-override", "Operator approved",
        "--", "--provider", "codex/gpt-6.2-astra", "--no-wait", "Review PR",
    ])
    err = capsys.readouterr().err
    assert rc == 1 and "frontier override audit failed" in err
    assert not any(c["argv"][0] == "run" for c in calls())
    saved, = json.loads(ledger_path.read_text())["r"]
    assert "launch_claim" not in saved

    # 2. Any unexpected non-Refused exception during launch audit also releases launch_claim.
    def unexpected_audit_error(**_kw):
        raise RuntimeError("unexpected audit error")

    monkeypatch.setattr(led, "audit_operator_override", unexpected_audit_error)
    with pytest.raises(RuntimeError, match="unexpected audit error"):
        mod.main([
            "--lead", LEAD, "--slice", "rev1", "--cwd", "/repo",
            "--reservation", row["id"], "--operator-override", "Operator approved",
            "--", "--provider", "codex/gpt-6.2-astra", "--no-wait", "Review PR",
        ])
    saved2, = json.loads(ledger_path.read_text())["r"]
    assert "launch_claim" not in saved2
    assert not any(c["argv"][0] == "run" for c in calls())


def test_named_claude_operator_override_launch_is_audited_and_labelled(tmp_path, monkeypatch, capsys):
    """Issue #1623 test gap: launching a named-Claude (claude-mit) override reservation stamps ade.frontier_override=1
    and writes the launch audit line."""
    monkeypatch.setenv("HOME", str(tmp_path))
    ledger_path, _, calls = _frontier_launch_env(tmp_path, monkeypatch, server_ids=[LOCAL_FRONTIER_SERVER] * 2)
    row = _write_ledger_row(
        ledger_path, rid="fr-mit-ov", pool="claude-mit", state="held", holder=LEAD,
        origin_server_id=LOCAL_FRONTIER_SERVER, target_server_id=LOCAL_FRONTIER_SERVER,
    )
    row["operator_override"] = ["frontier1_window_min_left", "frontier1_min_left"]
    ledger_path.write_text(json.dumps({"schema": 1, "r": [row]}))
    mod = load_script(monkeypatch)
    _, router = mod._frontier_modules()
    monkeypatch.setattr(router, "classify_frontier_consumer", lambda *a, **kw: ("frontier", "claude-mit", None))
    reason = "Operator approved named-Claude launch override"
    rc = mod.main([
        "--lead", LEAD, "--slice", "rev1", "--cwd", "/repo",
        "--reservation", row["id"], "--operator-override", reason,
        "--", "--provider", "claude-mit/fable", "--label", "ade.kind=frontier", "--no-wait", "Review PR",
    ])
    streams = capsys.readouterr()
    assert rc == 0, streams.err
    launched, = [call["argv"] for call in calls() if call["argv"][0] == "run"]
    assert "ade.frontier_override=1" in launched
    audit = tmp_path / ".local/state/djbclark-ade/frontier-overrides.jsonl"
    record, = [json.loads(line) for line in audit.read_text().splitlines()]
    assert record["pool"] == "claude-mit" and record["model"] == "fable"
    assert record["operation"] == "launch" and record["reason"] == reason
    assert record["bypassed_gates"] == ["frontier1_window_min_left", "frontier1_min_left"]
    assert record["reservation"] == row["id"]
    saved, = json.loads(ledger_path.read_text())["r"]
    assert saved["consumers"] == [f"{LOCAL_FRONTIER_SERVER}:{AGENT}"]



def test_frontier_launch_stamps_launch_claim_label_and_refuses_spoofed_claim_label(tmp_path, monkeypatch):
    """Round-3 MEDIUM-2: frontier launches stamp --label ade.launch_claim=<token> and refuse user-supplied ade.launch_claim."""
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-lbl", pool="codex", state="held", holder=LEAD)

    # Spoofed --label ade.launch_claim=... refused before Paseo call (both frontier AND non-frontier launches)
    res_spoof = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-lbl", "--",
                    "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier",
                    "--label", "ade.launch_claim=spoofed", "--no-wait", "Review PR")
    assert res_spoof.returncode == 1 and "ade.launch_claim" in res_spoof.stderr and calls() == []
    res_spoof_nf = run("--lead", LEAD, "--slice", "code1", "--cwd", "/repo", "--",
                       "--provider", "claude/claude-sonnet-5-5",
                       "--label", "ade.launch_claim=spoofed", "--no-wait", "Code task")
    assert res_spoof_nf.returncode == 1 and "ade.launch_claim" in res_spoof_nf.stderr and calls() == []

    # Timeout (post-exec Refused) keeps pending launch_claim and prints recovery options (CodeRabbit #4817077310)
    mod = load_script(monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-to", pool="codex", state="held", holder=LEAD)

    def timeout_paseo(args, timeout=mod.CLI_TIMEOUT, *, env_override=None):
        if args and args[0] == "run":
            raise mod.Refused("paseo run timed out after 300s")
        if args[:2] == ["workspace", "ls"]:
            return 0, "[]", ""
        if args[:1] == ["ls"]:
            return 0, "[]", ""
        return 0, "{}", ""

    monkeypatch.setattr(mod, "paseo", timeout_paseo)
    import io as _io
    buf = _io.StringIO()
    monkeypatch.setattr(sys, "stderr", buf)
    rc_to = mod.main([
        "--lead", LEAD, "--slice", "rev-to", "--cwd", "/repo", "--reservation", "fr-to", "--",
        "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR",
    ])
    assert rc_to == 1
    to_err = buf.getvalue()
    assert "pending launch_claim kept on fr-to" in to_err and "--operator-confirmed" in to_err
    assert "launcher has exited and cannot still submit" in to_err
    assert "no creation request is in flight on the daemon" in to_err
    assert json.loads(ledger_path.read_text())["r"][0].get("launch_claim")
    _write_ledger_row(ledger_path, rid="fr-lbl", pool="codex", state="held", holder=LEAD)

    # Normal frontier launch stamps ade.launch_claim=<uuid> onto paseo run argv
    res_ok = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-lbl", "--",
                 "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res_ok.returncode == 0, res_ok.stderr
    run_calls = [c["argv"] for c in calls() if c["argv"][0] == "run"]
    assert len(run_calls) == 1
    assert any(a.startswith("ade.launch_claim=") and len(a) > len("ade.launch_claim=") + 10 for a in run_calls[0])


def test_frontier_launch_enforces_full_daemon_isolation_for_isolated_ledger(tmp_path, monkeypatch):
    """Round-3 MEDIUM-3: isolated ADE_FRONTIER_RESERVATIONS requires BOTH non-installed ADE_WORKER_RUN_PASEO AND non-default PASEO_HOME."""
    import shutil as _shutil

    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-iso", pool="codex", state="held", holder=LEAD)
    saved_paseo = os.environ["ADE_WORKER_RUN_PASEO"]
    saved_home = os.environ["PASEO_HOME"]

    # 1. ADE_WORKER_RUN_PASEO unset -> refused
    monkeypatch.delenv("ADE_WORKER_RUN_PASEO", raising=False)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-iso", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 1 and "isolated ADE_FRONTIER_RESERVATIONS" in res.stderr and calls() == []

    # 2. ADE_WORKER_RUN_PASEO explicitly targeting installed `paseo` -> refused
    installed_paseo = _shutil.which("paseo") or "paseo"
    monkeypatch.setenv("ADE_WORKER_RUN_PASEO", installed_paseo)
    res2 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-iso", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res2.returncode == 1 and "installed" in res2.stderr and calls() == []

    # 3. Non-installed ADE_WORKER_RUN_PASEO but PASEO_HOME unset -> refused
    monkeypatch.setenv("ADE_WORKER_RUN_PASEO", saved_paseo)
    monkeypatch.delenv("PASEO_HOME", raising=False)
    res3 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-iso", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res3.returncode == 1 and "PASEO_HOME" in res3.stderr and calls() == []

    # 4. Non-installed ADE_WORKER_RUN_PASEO but PASEO_HOME == ~/.paseo -> refused
    monkeypatch.setenv("PASEO_HOME", str(Path.home() / ".paseo"))
    res4 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-iso", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res4.returncode == 1 and "~/.paseo" in res4.stderr and calls() == []

    # 5. Isolated launcher & PASEO_HOME, but PASEO_HOST or production PASEO_DAEMON_URL/PASEO_TARGET (:7263) -> refused (Round-4 MEDIUM-4)
    monkeypatch.setenv("PASEO_HOME", saved_home)
    for var, bad_val in (
        ("PASEO_HOST", "http://127.0.0.1:7263"),
        ("PASEO_DAEMON_URL", "http://127.0.0.1:7263"),
        ("PASEO_DAEMON_URL", "http://localhost:7263"),
        ("PASEO_TARGET", "127.0.0.1:7263"),
    ):
        monkeypatch.setenv(var, bad_val)
        res_bad = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-iso", "--",
                      "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
        assert res_bad.returncode == 1 and var in res_bad.stderr and calls() == [], (var, bad_val, res_bad.stderr)
        monkeypatch.delenv(var, raising=False)

    # 6. Fully isolated (plus optional non-7263 PASEO_DAEMON_URL) -> allowed!
    monkeypatch.setenv("PASEO_DAEMON_URL", "http://127.0.0.1:19999")
    res5 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-iso", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res5.returncode == 0, res5.stderr


@pytest.mark.parametrize("env_flags,expect_sub", [
    (["--env", "CLAUDE_CONFIG_DIR=/tmp/alt-claude"], "billing/backend/account"),
    (["-e", "CODEX_HOME=/tmp/alt-codex"], "billing/backend/account"),
    (["--env", "GEMINI_CLI_HOME=/tmp/alt-gemini"], "billing/backend/account"),
    (["--env", "ANTHROPIC_API_KEY=sk-test"], "billing/backend/account"),
    (["-e", "OPENAI_API_KEY=sk-test"], "billing/backend/account"),
    (["--env", "CLAUDE_CODE_USE_BEDROCK=1"], "billing/backend/account"),
    (["--env", "CLAUDE_CODE_USE_VERTEX=1"], "billing/backend/account"),
    (["--env", "CLAUDE_CODE_USE_FOUNDRY=1"], "billing/backend/account"),
    (["--env", "ANTHROPIC_BASE_URL=https://proxy.example"], "billing/backend/account"),
    (["--env", "OPENAI_BASE_URL=https://proxy.example"], "billing/backend/account"),
    (["--env", "AWS_PROFILE=prod"], "billing/backend/account"),
    (["--env", "GOOGLE_CLOUD_PROJECT=my-proj"], "billing/backend/account"),
    (["--env", "CLOUD_ML_REGION=us-east5"], "billing/backend/account"),
    (["--env", "FOO=bar"], "non-allowlisted environment override"),
])
def test_frontier_launch_refuses_billing_backend_and_non_allowlisted_env_overrides(tmp_path, monkeypatch, env_flags, expect_sub):
    """Round-4 MEDIUM-5: billing/backend/account selectors and any non-allowlisted --env/-e fail closed on frontier launches."""
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-env", pool="codex", state="held", holder=LEAD)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-env", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", *env_flags, "--no-wait", "Review PR")
    assert res.returncode == 1 and expect_sub in res.stderr and calls() == []


def test_billing_backend_env_refused_before_non_frontier_return_and_malformed_env_never_echoes_secret(tmp_path, monkeypatch):
    """Round-4 MEDIUM-5 & LOW-8: backend selectors fail before non-frontier return; malformed --env never echoes value."""
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    # Non-frontier model (would otherwise take early return) still refuses billing backend selectors
    res_nf = run("--lead", LEAD, "--slice", "c1", "--cwd", "/repo", "--",
                 "--provider", "claude/claude-sonnet-5-5", "--env", "CLAUDE_CODE_USE_BEDROCK=1", "--no-wait", "Code")
    assert res_nf.returncode == 1 and "billing/backend/account" in res_nf.stderr and calls() == []
    # Malformed --env with empty key never echoes the secret value (LOW-8)
    secret = "SUPER_SECRET_TOKEN_XYZ"
    res_bad = run("--lead", LEAD, "--slice", "c2", "--cwd", "/repo", "--",
                  "--provider", "claude/claude-sonnet-5-5", "--env", f"={secret}", "--no-wait", "Code")
    assert res_bad.returncode == 1 and "missing or invalid environment variable name" in res_bad.stderr
    assert secret not in res_bad.stderr and calls() == []


def test_frontier_launch_allows_allowlisted_safe_env_overrides(tmp_path, monkeypatch):
    """Round-4 MEDIUM-5 positive control: allowlisted safe display/pacing env vars still launch cleanly."""
    ledger_path, run, _ = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-env-ok", pool="codex", state="held", holder=LEAD)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-env-ok", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--env", "NO_COLOR=1", "--no-wait", "Review PR")
    assert res.returncode == 0, res.stderr


def test_blank_positional_brief_is_refused_before_claiming_frontier_slot(tmp_path, monkeypatch):
    """CodeRabbit #4816843168: whitespace-only brief is refused locally before claiming a frontier slot."""
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-blank", pool="codex", state="held", holder=LEAD)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-blank", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "   ")
    assert res.returncode == 1 and "empty" in res.stderr and calls() == []
    assert "launch_claim" not in json.loads(ledger_path.read_text())["r"][0]


def test_production_ledger_refuses_non_default_daemon_overrides_in_ade_worker_run(tmp_path, monkeypatch):
    """Round-5 MEDIUM-3 & Round-6 MEDIUM-1: production ledger refuses non-default/whitespace PASEO_HOME and pins canonical PASEO_HOME."""
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    monkeypatch.delenv("ADE_FRONTIER_RESERVATIONS", raising=False)
    for bad_home in (str(tmp_path / "alt-home"), "", "   ", f" {Path.home() / '.paseo'} ", "~no_such_user_xyz"):
        monkeypatch.setenv("PASEO_HOME", bad_home)
        res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-prod", "--",
                  "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
        assert res.returncode == 1 and "production frontier ledger" in res.stderr and "Traceback" not in res.stderr and calls() == [], (bad_home, res.stderr)

    # Round-9 MEDIUM-1: literal `~otheruser` directory on a non-pinned launch without `--reservation` still reads
    # `./~otheruser/config.json` identically to native Paseo so a frontier profile cannot slip past classification.
    lit_dir = tmp_path / "~otheruser"
    lit_dir.mkdir()
    (lit_dir / "config.json").write_text(json.dumps({
        "agents": {"providers": {"lit-astra": {"extends": "codex", "models": [{"id": "gpt-6.2-astra", "isDefault": True}]}}},
    }))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PASEO_HOME", "~otheruser")
    res_lit = run("--lead", LEAD, "--slice", "rev-lit", "--cwd", "/repo", "--",
                  "--provider", "lit-astra", "--no-wait", "Review PR")
    assert res_lit.returncode == 1 and "Traceback" not in res_lit.stderr and calls() == []
    assert "frontier selection on named provider profile 'lit-astra' (extends 'codex')" in res_lit.stderr, res_lit.stderr

    # Round-10 MEDIUM-1: repeated slashes `~//.paseo` / `~///.paseo` stay under HOME (never root-reset to `/.paseo`)
    # on unpinned launches AND in `state_paths()`.
    fake_home = tmp_path / "slash-home"
    slash_paseo = fake_home / ".paseo"
    (slash_paseo / "agents" / "proj").mkdir(parents=True)
    agent_state = slash_paseo / "agents" / "proj" / f"{LEAD}.json"
    agent_state.write_text(json.dumps({"id": LEAD, "workspaceId": "wks_abc123"}))
    (slash_paseo / "config.json").write_text(json.dumps({
        "agents": {"providers": {"slash-astra": {"extends": "codex", "models": [{"id": "gpt-6.2-astra", "isDefault": True}]}}},
    }))
    monkeypatch.setenv("HOME", str(fake_home))
    mod = load_script(monkeypatch)
    for spell in ("~//.paseo", "~///.paseo"):
        monkeypatch.setenv("PASEO_HOME", spell)
        assert mod.state_paths(LEAD) == [agent_state], spell
        res_slash = run("--lead", LEAD, "--slice", "rev-slash", "--cwd", "/repo", "--",
                        "--provider", "slash-astra", "--no-wait", "Review PR")
        assert res_slash.returncode == 1 and "Traceback" not in res_slash.stderr and calls() == [], (spell, res_slash.stderr)
        assert "frontier selection on named provider profile 'slash-astra' (extends 'codex')" in res_slash.stderr, (spell, res_slash.stderr)


def test_production_frontier_launch_forwards_canonical_paseo_home_to_paseo_subprocess(tmp_path, monkeypatch):
    """Round-6 MEDIUM-1, Round-7 LOW-2 & Round-8 MEDIUM-2: canonical PASEO_HOME applies from early MCP lookup & preflight through post-launch checks."""
    ledger_path, _, _ = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-canon", pool="claude", state="held", holder=LEAD)
    mod = load_script(monkeypatch)
    led, _ = mod._frontier_modules()

    fake_home = tmp_path / "fake-home"
    fake_default = fake_home / ".paseo"
    fake_default.mkdir(parents=True)
    (fake_default / "config.json").write_text(json.dumps({
        "agents": {"providers": {"claude-mcp-chrome-devtools": {"extends": "claude", "defaultModel": "claude-fable-5-2"}}},
    }))
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setattr(led, "DEFAULT_PASEO_HOME", Path("~/.paseo"))
    monkeypatch.setenv("PASEO_HOME", "~/.paseo")
    for var in ("PASEO_HOST", "PASEO_DAEMON_URL", "PASEO_TARGET", "ADE_WORKER_RUN_PASEO", "ADE_PASEO_BIN",
                "ROUTE_AGENT_PASEO", "ROUTE_AGENT_PASEO_BIN", "ROUTE_AGENT_PASEO_LS_JSON"):
        monkeypatch.delenv(var, raising=False)
    # Simulate the production ledger inside tmp_path so real is_isolated_ledger() / _canonical_ledger_path() run
    monkeypatch.setattr(led, "DEFAULT_LEDGER_PATH", ledger_path)
    monkeypatch.delenv("ADE_FRONTIER_RESERVATIONS", raising=False)

    preflight_homes: list[str | None] = []
    real_plan_fr = mod.plan_frontier_reservation

    def spy_plan_fr(*a, **kw):
        preflight_homes.append(os.environ.get("PASEO_HOME"))
        return real_plan_fr(*a, **kw)

    monkeypatch.setattr(mod, "plan_frontier_reservation", spy_plan_fr)

    seen_calls: list[tuple[list[str], str | None]] = []
    launched = False
    real_run = mod.subprocess.run

    def fake_subprocess_run(cmd, *a, **kw):
        nonlocal launched
        if not cmd or Path(str(cmd[0])).name != "paseo":
            return real_run(cmd, *a, **kw)
        args = list(cmd[1:])
        eff_env = kw.get("env") if kw.get("env") is not None else os.environ
        seen_calls.append((args, eff_env.get("PASEO_HOME")))
        payload = "{}"
        if args[:2] == ["provider", "ls"]:
            payload = json.dumps([{"provider": "claude-mcp-chrome-devtools", "enabled": True, "status": "ready"}])
        elif args and args[0] == "run":
            launched = True
            payload = json.dumps({"agentId": "12345678-1234-4123-8123-123456789abc", "workspaceId": "wks_abc123"})
        elif args[:2] == ["workspace", "ls"]:
            rows = [{"workspaceId": "wks_abc123", "name": "new", "cwd": "/repo"}] if launched else []
            payload = json.dumps(rows)
        elif args[:1] == ["ls"]:
            payload = json.dumps([])
        elif args[:2] == ["agent", "inspect"]:
            payload = json.dumps({"Cwd": "/repo"})
        stdout = kw.get("stdout")
        if stdout is not None:
            stdout.write(payload)
        return type("Res", (), {"returncode": 0, "stdout": payload.encode("utf-8"), "stderr": b""})()

    monkeypatch.setattr(mod.subprocess, "run", fake_subprocess_run)
    rc = mod.main([
        "--lead", LEAD, "--slice", "rev-canon", "--cwd", "/repo", "--mcp", "chrome-devtools", "--reservation", "fr-canon", "--",
        "--provider", "claude/claude-fable-5-2", "--label", "ade.kind=frontier", "--no-wait", "Review PR",
    ])
    expected_home = str(fake_default.resolve())
    assert rc == 0
    # Verify early MCP lookup, plan_frontier_reservation(), create (`run`), and all placement/post-launch helpers
    # received the exact canonical PASEO_HOME, and os.environ was restored cleanly afterwards.
    assert preflight_homes == [expected_home]
    verbs = [tuple(args[:2]) for args, _ in seen_calls]
    assert ("provider", "ls") in verbs
    assert ("workspace", "ls") in verbs
    assert any(args and args[0] == "run" for args, _ in seen_calls)
    assert ("workspace", "rename") in verbs
    assert ("agent", "update") in verbs
    assert ("agent", "inspect") in verbs
    for args, got_home in seen_calls:
        assert got_home == expected_home, (args, got_home, expected_home)
    assert os.environ.get("PASEO_HOME") == "~/.paseo"


def test_malformed_bare_env_and_post_brief_inline_env_never_leak_secrets(tmp_path, monkeypatch):
    """Round-5 MEDIUM-4 & Round-6 LOW-2: bare `--env SECRET`, post-brief `--env=TOPSECRET`, attached `-eTOPSECRET=val`, and spaced `-e TOPSECRET=val` never echo secrets."""
    ledger_path, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    _write_ledger_row(ledger_path, rid="fr-sec", pool="codex", state="held", holder=LEAD)

    # 1. Bare `--env SECRET_TOKEN` (no `=`) rejected before claim, never echoes token
    res1 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--reservation", "fr-sec", "--",
               "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier",
               "--env", "SECRET_TOKEN_123", "--no-wait", "Review PR")
    assert res1.returncode == 1 and "expected KEY=VALUE" in res1.stderr
    assert "SECRET_TOKEN_123" not in res1.stderr and calls() == []
    assert "launch_claim" not in json.loads(ledger_path.read_text())["r"][0]

    # 2. Post-brief `--env=TOPSECRET_456` redacted in parser diagnostic
    res2 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--no-footer", "--",
               "--provider", "codex/gpt-6.2-astra", "--no-wait", "BRIEF", "--env=TOPSECRET_456")
    assert res2.returncode == 1 and "after a positional brief" in res2.stderr and "--env=<redacted>" in res2.stderr
    assert "TOPSECRET_456" not in res2.stderr and calls() == []

    # 3. Bundled `-eTOPSECRET_789` and attached `-eTOPSECRET_789=val` redacted in parser diagnostic
    res3 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--no-footer", "--",
               "--provider", "codex/gpt-6.2-astra", "-eTOPSECRET_789", "--no-wait", "BRIEF")
    assert res3.returncode == 1 and "-e<redacted>" in res3.stderr
    assert "TOPSECRET_789" not in res3.stderr and calls() == []

    res4 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--no-footer", "--",
               "--provider", "codex/gpt-6.2-astra", "--no-wait", "BRIEF", "-eTOPSECRET_EQ=val")
    assert res4.returncode == 1 and "-e<redacted>" in res4.stderr
    assert "TOPSECRET_EQ" not in res4.stderr and "val" not in res4.stderr and calls() == []

    # 4. Post-brief separate `-e TOPSECRET_SEP=val` and whitespace-containing single token `-e TOPSECRET_SP=val`
    res5 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--no-footer", "--",
               "--provider", "codex/gpt-6.2-astra", "--no-wait", "BRIEF", "-e", "TOPSECRET_SEP=val")
    assert res5.returncode == 1 and "after a positional brief" in res5.stderr
    assert "TOPSECRET_SEP" not in res5.stderr and calls() == []

    res6 = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--no-footer", "--",
               "--provider", "codex/gpt-6.2-astra", "--no-wait", "BRIEF", "-e TOPSECRET_SP=val")
    assert res6.returncode == 1 and "<malformed-option>" in res6.stderr
    assert "TOPSECRET_SP" not in res6.stderr and calls() == []

    # 5. Direct unit check on _redact_option_token ordering (Round-6 LOW-2)
    mod = load_script(monkeypatch)
    assert mod._redact_option_token("-eMY_SECRET=foo") == "-e<redacted>"
    assert mod._redact_option_token("-e MY_SECRET=foo") == "<malformed-option>"
    assert mod._redact_option_token("--env=MY_SECRET") == "--env=<redacted>"


@pytest.mark.parametrize("extra_flags,rest_args,expect", [
    (["--no-footer"], ["--no-wait", "BRIEF", "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier"], "after a positional brief"),
    ([], ["--no-wait", "BRIEF", "--provider", "codex/gpt-6.2-astra"], "after a positional brief"),
    (["--no-footer"], ["--no-wait", "--provider", "codex/gpt-6.2-sol", "--model", "gpt-6.2-astra", "BRIEF"], "conflicting model options"),
    (["--no-footer"], ["--no-wait", "--provider", "codex/", "BRIEF"], "invalid --provider"),
    (["--no-footer"], ["--no-wait", "--unknown-flag", "x", "BRIEF"], "unrecognized paseo run option"),
    (["--no-footer"], ["--no-wait", "--worktree", "wt1", "BRIEF"], "set by ade-worker-run"),
])
def test_canonical_passthrough_refuses_post_positional_and_ambiguous_flags(tmp_path, monkeypatch, extra_flags, rest_args, expect):
    """HIGH-2: options after a positional brief, conflicting models, and unknown flags are refused even under --no-footer."""
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", *extra_flags, "--", *rest_args)
    assert res.returncode == 1 and expect in res.stderr and calls() == []


@pytest.mark.parametrize("paseo_flags", [
    ["--provider", "codex"],
    ["--provider", "claude"],
    ["--provider", "claude-mit"],
    ["--provider", "claude-mit/claude-fable-5-2"],
    ["--provider", "claude-mit/fable", "--label", "ade.kind=frontier"],
    ["--provider", "unknown-prov/gpt-6.2-astra"],
    ["--provider", "unknown-prov/foo", "--label", "ade.kind=frontier"],
])
def test_frontier_launch_refuses_unset_models_and_unmapped_named_profiles(tmp_path, monkeypatch, paseo_flags):
    """MEDIUM-2 + LOW-7: unset model on codex/claude and unmapped named profiles fail closed with a non-executable hint."""
    _, run, calls = _frontier_launch_env(tmp_path, monkeypatch)
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", "/repo", "--", *paseo_flags, "--no-wait", "Review PR")
    assert res.returncode == 1 and "cannot verify frontier launch" in res.stderr and calls() == []
    assert "--pool <pool>" not in res.stderr  # LOW-7: no shell-redirectable placeholder command


def test_remediation_reserve_command_uses_shlex_quoting(tmp_path, monkeypatch):
    """LOW-7: printed reserve remediation command is built via shlex.join (quotes placeholders/paths safely)."""
    _, run, _ = _frontier_launch_env(tmp_path, monkeypatch)
    # Run from a directory with no repo (tmp_path with a space in its name) so shlex.join quotes it cleanly
    spaced = tmp_path / "dir with space"
    spaced.mkdir()
    res = run("--lead", LEAD, "--slice", "rev1", "--cwd", str(spaced), "--repo", "my-repo", "--",
              "--provider", "codex/gpt-6.2-astra", "--label", "ade.kind=frontier", "--no-wait", "Review PR")
    assert res.returncode == 1 and "reserve a slot first:" in res.stderr
    # Extract the printed command and confirm it parses cleanly with shlex.split
    import shlex as _sh
    cmd_str = res.stderr.split("reserve a slot first: ", 1)[1].strip()
    argv = _sh.split(cmd_str)
    assert argv[1:7] == ["reserve", "--kinds", "frontier", "--pool", "codex", "--holder"]
    assert argv[7] == LEAD and "--repo" in argv and "my-repo" in argv


# --- Carried 56: blocked acknowledged predecessor refusal reason for completed predecessors ---

GRANDPRED = "00000000-aaaa-4aaa-8aaa-aaaaaaaaaaa0"


def test_direct_blocked_acknowledged_predecessor_keeps_exact_refusal_wording(env):
    acked_window(env, {"Archived": False, "Status": "running"})
    ack_handoff(PRED1, LEAD)
    r = archive(env)
    assert r.returncode == 1
    assert (f"; its acknowledged handoff to {LEAD} is not followed because "
            "it is not archived and its status is 'running'") in r.stderr


def test_completed_predecessor_of_blocked_acknowledged_predecessor_explains_reason(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    env.data["inspect_agents"] = {PRED1: {"Archived": False, "Status": "running"}}
    own(GRANDPRED, "wks_win1")
    handoff(GRANDPRED, PRED1)  # completed handoff into PRED1
    ack_handoff(PRED1, LEAD)   # fresh acknowledged handoff from PRED1 to LEAD, blocked because running
    r = archive(env)
    assert r.returncode == 1
    assert f"registered to lead {GRANDPRED}, not {LEAD}" in r.stderr
    assert (f"; it belongs to predecessor {PRED1}'s completed chain, "
            f"whose acknowledged handoff to {LEAD} is not followed because "
            "it is not archived and its status is 'running'") in r.stderr


def test_cyclic_lineage_on_blocked_predecessor_fails_closed_without_traceback(env, monkeypatch):
    """A corrupt/cyclic lineage on a blocked predecessor is skipped in _blocked_adoption_reason so the refusal still fires cleanly."""
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    env.data["inspect_agents"] = {PRED1: {"Archived": False, "Status": "running"}}
    env.flush()
    own(GRANDPRED, "wks_win1")
    ack_handoff(PRED1, LEAD)

    mod = load_script(monkeypatch)
    orig_lineage = mod.succ.lineage
    raised_for = []

    def fake_lineage(agent_id, *args, **kwargs):
        if agent_id == PRED1:
            raised_for.append(agent_id)
            raise mod.succ.SuccessionError("lead succession reaches predicate again: the ledger is cyclic")
        return orig_lineage(agent_id, *args, **kwargs)

    monkeypatch.setattr(mod.succ, "lineage", fake_lineage)
    assert mod._blocked_adoption_reason(LEAD, GRANDPRED) is None
    assert raised_for == [PRED1]
    with pytest.raises(mod.Refused) as exc:
        mod.find_window(LEAD, "repo", "Wave 7", cwd="/repo")
    msg = str(exc.value)
    assert f"registered to lead {GRANDPRED}, not {LEAD}" in msg
    assert "SuccessionError" not in msg and "completed chain" not in msg and "acknowledged handoff" not in msg
    with pytest.raises(mod.Refused) as exc_clw:
        mod.check_lead_window(LEAD, {"workspaceId": "wks_win1", "name": WIN}, "rename-lead")
    assert f"registered to another lead {GRANDPRED}" in str(exc_clw.value)
    assert "completed chain" not in str(exc_clw.value) and "acknowledged handoff" not in str(exc_clw.value)


def test_unrelated_other_lead_produces_no_adoption_note(env):
    env.data["workspaces"] = [{"workspaceId": "wks_win1", "name": WIN, "cwd": "/repo"}]
    env.data["inspect_agents"] = {PRED1: {"Archived": False, "Status": "running"}}
    own(OTHER_LEAD, "wks_win1")
    handoff(GRANDPRED, PRED1)
    ack_handoff(PRED1, LEAD)
    r = archive(env)
    assert r.returncode == 1
    assert f"registered to lead {OTHER_LEAD}, not {LEAD}" in r.stderr
    assert "acknowledged handoff" not in r.stderr and "completed chain" not in r.stderr


