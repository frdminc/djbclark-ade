"""S7 completion is API proof, never a send receipt or a deadline registration."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))
import ade_browser_task as tasks
import ade_browser_task_state as state


def result(data=None, rc=0):
    return subprocess.CompletedProcess([], rc, json.dumps(data) if data is not None else "", "")


def registration(argv):
    assert argv[:4] == [sys.executable, "-I", str(state.DEADLINE), "start"]
    return result({"name": argv[4], "owner": argv[argv.index("--owner") + 1],
                   "state": "running", "on_expire": "notify",
                   "reg_id": "a" * 32,
                   "checkpoint": argv[argv.index("--checkpoint") + 1],
                   "budget_s": int(argv[argv.index("--budget") + 1])})


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "repo with spaces"
    (root / "prompts/browser").mkdir(parents=True)
    for template in ("pr-access.md", "issue-access.md", "github-app-create.md"):
        shutil.copyfile(REPO / "prompts/browser" / template, root / "prompts/browser" / template)
    return root, tmp_path / "state"


def tracked(layout, **kwargs):
    root, directory = layout
    params = dict(root=root, task_id="pr-access", name="restrict-prs", seconds=60,
                  notify_owner="agent-123", owner="alice", repo="project",
                  directory=directory, yes=True, runner=registration, clock=lambda: 1000)
    params.update(kwargs)
    return state.track(**params)


def proof(**updates):
    return {"full_name": "alice/project", "has_pull_requests": True,
            "pull_request_creation_policy": "collaborators_only", **updates}


def test_track_default_is_no_effect_plan(layout):
    forbidden = Mock(side_effect=AssertionError("plan executed subprocess"))
    payload, rc = tracked(layout, yes=False, runner=forbidden)
    assert rc == 0 and payload["status"] == "dry-run" and payload["completed"] is False
    assert payload["send"] is False
    assert "--on-expire" in payload["deadline_argv"]
    assert not layout[1].exists()
    forbidden.assert_not_called()


def test_track_binds_target_and_registers_existing_notify_deadline(layout):
    calls = []
    def runner(argv):
        calls.append(argv)
        return registration(argv)
    payload, rc = tracked(layout, runner=runner)
    assert rc == 0 and payload["state"] == "pending" and payload["monitoring"] == "registered"
    assert payload["completed"] is False and payload["deadline_at"] == 1060
    assert calls[0] == [sys.executable, "-I", str(state.DEADLINE), "start", payload["deadline_name"],
                        "--budget", "60", "--owner", "agent-123", "--on-expire", "notify",
                        "--checkpoint", str(layout[1] / "restrict-prs.json"), "--json"]
    saved = (layout[1] / "restrict-prs.json").read_text()
    assert "prompt" not in json.loads(saved) and "Bot" not in saved
    before = saved
    with pytest.raises(tasks.BrowserTaskError, match="already exists"):
        tracked(layout, owner="different-owner", runner=Mock(side_effect=AssertionError()))
    assert (layout[1] / "restrict-prs.json").read_text() == before


@pytest.mark.parametrize("response,monitoring", [
    (result(rc=2), "registration-failed"), (result({"status": "sent"}), "registration-unknown"),
    (OSError("missing deadline"), "registration-unknown"),
    (subprocess.TimeoutExpired([], 30), "registration-unknown"),
])
def test_partial_registration_is_visible_never_retried_or_completed(layout, response, monitoring):
    runner = Mock(side_effect=[response])
    payload, rc = tracked(layout, runner=runner)
    assert rc == 1 and payload["state"] == "pending" and payload["monitoring"] == monitoring
    assert not payload["completed"] and runner.call_count == 1
    # Even uncertain registration is durable and cannot be silently retried.
    with pytest.raises(tasks.BrowserTaskError, match="already exists"):
        tracked(layout, runner=runner)
    assert runner.call_count == 1


@pytest.mark.parametrize("change", [
    {"name": "../escape"}, {"name": "UPPER"}, {"seconds": 0}, {"seconds": 86401},
    {"notify_owner": "-"}, {"notify_owner": "agent with spaces"},
    {"task_id": "add-collaborator"}, {"task_id": "no-such-task"},
    {"task_id": "github-app-create", "app_name": "../escape"},
    {"task_id": "github-app-create", "app_name": "has_underscore"},
    {"owner": "other/repo"}, {"repo": "../escape"},
])
def test_invalid_identifiers_fail_before_files_or_processes(layout, change, monkeypatch):
    render = Mock(side_effect=AssertionError("read template before validation"))
    monkeypatch.setattr(tasks, "render_task", render)
    with pytest.raises(tasks.BrowserTaskError):
        tracked(layout, **change, runner=Mock(side_effect=AssertionError("subprocess")))
    assert not layout[1].exists()
    render.assert_not_called()


def test_completed_requires_exact_authoritative_get_and_cleanup(layout):
    tracked(layout)
    runner = Mock(side_effect=[result(proof(full_name="ALICE/Project")), result()])
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"] and payload["state"] == "completed"
    assert runner.call_args_list[0].args[0] == ["gh", "api", "--hostname", "github.com", "--method", "GET", "-H",
        "X-GitHub-Api-Version: 2026-03-10", "repos/alice/project"]
    assert runner.call_args_list[1].args[0] == [sys.executable, "-I", str(state.DEADLINE),
                                              "done", payload["deadline_name"]]
    assert payload["deadline_cleanup"] == "done"
    # Once completed this historical result is stable; no replay/send/network.
    again, rc = state.verify("restrict-prs", directory=layout[1], runner=Mock(side_effect=AssertionError()), clock=lambda: 2000)
    assert again["completed"] and rc == 0


def test_github_host_override_cannot_retarget_bound_template(layout, monkeypatch):
    monkeypatch.setenv("GH_HOST", "enterprise.example")
    tracked(layout)
    runner = Mock(side_effect=[result(proof()), result()])
    plan, rc = state.verify("restrict-prs", directory=layout[1], dry_run=True, runner=runner)
    assert rc == 0 and runner.call_count == 0
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"]
    get = runner.call_args_list[0].args[0]
    assert get == plan["verify_argv"]
    assert get[get.index("--hostname") + 1] == "github.com"
    assert get[-1] == "repos/alice/project"
    assert os.environ["GH_HOST"] == "enterprise.example"


@pytest.mark.parametrize("response", [
    result({"status": "sent"}), result({"status": "completed"}), result(proof(), rc=1),
    result(proof(full_name="alice/elsewhere")), result(proof(full_name=None)),
    result(proof(pull_request_creation_policy="all")), result(proof(has_pull_requests=False)),
    result(proof(pull_request_creation_policy=None)), result([proof()]),
    result(proof(has_pull_requests="true")), OSError("no gh"), subprocess.TimeoutExpired([], 30),
    subprocess.CompletedProcess([], 0, "bad json", "arbitrary API/bot error text"),
])
def test_nonproof_never_completes_and_does_not_store_payload(layout, response):
    tracked(layout)
    runner = Mock(side_effect=[response])
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 1 and payload["state"] == "pending" and payload["completed"] is False
    assert runner.call_count == 1
    assert "arbitrary API/bot" not in (layout[1] / "restrict-prs.json").read_text()


def test_expiry_before_and_during_get_cannot_be_reanimated(layout):
    tracked(layout)
    before = (layout[1] / "restrict-prs.json").read_bytes()
    assert state.status("restrict-prs", directory=layout[1], clock=lambda: 1060)["status"] == "expired"
    assert (layout[1] / "restrict-prs.json").read_bytes() == before  # status is pure
    clock = iter([1059, 1060])
    runner = Mock(side_effect=[result(proof())])
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: next(clock))
    assert rc == 1 and payload["state"] == "expired" and not payload["completed"]
    # Do not deregister an expired deadline: its notification may still be pending.
    assert runner.call_count == 1
    again, rc = state.verify("restrict-prs", directory=layout[1], runner=Mock(side_effect=AssertionError()), clock=lambda: 1050)
    assert rc == 1 and again["state"] == "expired"


def test_expired_record_does_not_execute_api(layout):
    tracked(layout)
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=Mock(side_effect=AssertionError()), clock=lambda: 1061)
    assert rc == 1 and payload["status"] == "expired"


@pytest.mark.parametrize("observed_at", [999, 1019, float("nan"), float("inf"), True])
def test_invalid_or_backwards_clock_never_writes_unreadable_completion(layout, observed_at):
    tracked(layout)
    clock = iter([1020, observed_at])
    runner = Mock(side_effect=[result(proof())])
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: next(clock))
    assert rc == 1 and not payload["completed"] and payload["state"] == "pending"
    assert payload["observation"]["reason"] == "clock-anomaly" and runner.call_count == 1
    assert state.status("restrict-prs", directory=layout[1], clock=lambda: 1020)["state"] == "pending"


def test_changed_template_or_config_does_not_retarget_record(layout):
    tracked(layout)
    root, directory = layout
    (root / "config").mkdir()
    (root / "config/github.toml").write_text('[github]\nowner="someone"\nrepository="other"\n')
    # Explicit recorded target wins over changed defaults.
    plan, rc = state.verify("restrict-prs", directory=directory, dry_run=True, runner=Mock(side_effect=AssertionError()))
    assert rc == 0 and plan["verify_argv"][-1] == "repos/alice/project"
    template = root / "prompts/browser/pr-access.md"
    template.write_text(template.read_text() + "\nChanged request.\n")
    payload, rc = state.verify("restrict-prs", directory=directory, runner=Mock(side_effect=AssertionError()), clock=lambda: 1020)
    assert rc == 1 and payload["observation"]["reason"] == "template-binding-changed"


def test_verify_dry_run_preserves_state_and_does_not_lock(layout):
    tracked(layout)
    lock = layout[1] / "restrict-prs.lock"
    lock.unlink()
    before = (layout[1] / "restrict-prs.json").read_bytes()
    payload, rc = state.verify("restrict-prs", directory=layout[1], dry_run=True,
                               runner=Mock(side_effect=AssertionError()))
    assert rc == 0 and payload["status"] == "dry-run" and not payload["completed"]
    assert not lock.exists() and (layout[1] / "restrict-prs.json").read_bytes() == before


@pytest.mark.parametrize("corrupt", [
    {"observation": None}, {"completed_at": None}, {"completed_at": float("nan")},
    {"completed_at": 1060}, {"completed_at": 999},
    {"observation": {"status": "sent"}},
    {"observation.policy": "all"}, {"observation.pull_requests_enabled": False},
    {"observation.source": "bot-reply"}, {"observation.observed_at": 1019},
    {"observation.hostname": None}, {"observation.hostname": "enterprise.example"},
    {"observation.target": "someone/other"}, {"observation.template_sha256": "0" * 64},
])
def test_malformed_completed_records_never_infer_success(layout, corrupt):
    tracked(layout)
    state.verify("restrict-prs", directory=layout[1], runner=Mock(side_effect=[result(proof()), result()]), clock=lambda: 1020)
    path = layout[1] / "restrict-prs.json"
    record = json.loads(path.read_text())
    for key, value in corrupt.items():
        if key.startswith("observation."):
            record["observation"][key.split(".")[1]] = value
        else:
            record[key] = value
    path.write_text(json.dumps(record))
    with pytest.raises(tasks.BrowserTaskError, match="proof"):
        state.status("restrict-prs", directory=layout[1])
    with pytest.raises(tasks.BrowserTaskError, match="proof"):
        state.verify("restrict-prs", directory=layout[1], runner=Mock(side_effect=AssertionError()))


def test_concurrent_failure_cannot_overwrite_completed(layout):
    tracked(layout)
    entered, release = threading.Event(), threading.Event()
    calls = []
    def first_runner(argv):
        calls.append(argv)
        if argv[0] == "gh":
            entered.set()
            assert release.wait(5)
            return result(proof())
        return result()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(state.verify, "restrict-prs", directory=layout[1], runner=first_runner, clock=lambda: 1020)
        assert entered.wait(5)
        second = pool.submit(state.verify, "restrict-prs", directory=layout[1], runner=Mock(side_effect=AssertionError("stale verifier called API")), clock=lambda: 1021)
        release.set()
        assert first.result(timeout=5)[1] == 0 and second.result(timeout=5)[1] == 0
    assert state.status("restrict-prs", directory=layout[1])["completed"]
    assert len(calls) == 2


@pytest.mark.parametrize("cleanup", [result(rc=1), OSError("deadline absent"), subprocess.TimeoutExpired([], 30)])
def test_completion_proof_independent_of_notice_cleanup(layout, cleanup):
    tracked(layout)
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=Mock(side_effect=[result(proof()), cleanup]), clock=lambda: 1020)
    assert rc == 0 and payload["completed"] and payload["monitoring"] == "registered"
    assert payload["deadline_cleanup"] in ("failed", "unknown")


def test_unconfirmed_registration_never_deregisters_other_work(layout):
    tracked(layout, runner=Mock(side_effect=[OSError("registration uncertain")]))
    runner = Mock(side_effect=[result(proof())])
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"] and runner.call_count == 1
    assert payload["deadline_cleanup"] == "not-attempted-unconfirmed-registration"


def test_cold_cli_default_track_creates_no_bytecode_or_state(layout, tmp_path):
    root, directory = layout
    (root / "bin").mkdir()
    for name in ("ade-browser-task", "ade_browser_task.py", "ade_browser_task_state.py"):
        shutil.copyfile(REPO / "bin" / name, root / "bin" / name)
    home = tmp_path / "home"
    home.mkdir()
    before = {str(p): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    proc = subprocess.run([sys.executable, "-I", str(root / "bin/ade-browser-task"), "track", "pr-access",
                           "--name", "restrict-prs", "--deadline-seconds", "60", "--notify-owner", "agent-123",
                           "--owner", "alice", "--repo", "project", "--state-dir", str(directory), "--json"],
                          env={**os.environ, "HOME": str(home), "PATH": ""}, capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["status"] == "dry-run"
    assert {str(p): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    assert not directory.exists() and list(home.iterdir()) == []


# --- W22 (2026-11-12): issue-access / github-app-create readbacks, poll ---


def issue_tracked(layout, **kwargs):
    root, directory = layout
    params = dict(root=root, task_id="issue-access", name="restrict-issues", seconds=60,
                  notify_owner="agent-123", owner="alice", repo="project",
                  directory=directory, yes=True, runner=registration, clock=lambda: 1000)
    params.update(kwargs)
    return state.track(**params)


def issue_proof(**updates):
    return {"full_name": "alice/project", "has_issues": True,
            "issue_creation_policy": "collaborators_only", **updates}


def test_issue_access_completes_from_repository_readback(layout):
    issue_tracked(layout)
    runner = Mock(side_effect=[result(issue_proof(full_name="ALICE/Project")), result()])
    payload, rc = state.verify("restrict-issues", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"] and payload["state"] == "completed"
    assert runner.call_args_list[0].args[0] == ["gh", "api", "--hostname", "github.com", "--method", "GET", "-H",
        "X-GitHub-Api-Version: 2026-03-10", "repos/alice/project"]
    obs = payload["observation"]
    assert obs["issue_creation_policy"] == "collaborators_only" and obs["issues_enabled"] is True
    assert obs["source"] == "github-rest-repository" and obs["hostname"] == "github.com"
    assert payload["deadline_cleanup"] == "done"
    again, rc = state.verify("restrict-issues", directory=layout[1],
                             runner=Mock(side_effect=AssertionError()), clock=lambda: 2000)
    assert again["completed"] and rc == 0


@pytest.mark.parametrize("response,reason,observed", [
    (result({"full_name": "alice/project", "has_issues": True}), "field-missing", "not-matched"),
    (result(issue_proof(issue_creation_policy=None)), None, "not-matched"),
    (result(issue_proof(issue_creation_policy="all")), None, "not-matched"),
    (result(issue_proof(issue_creation_policy="everyone")), None, "not-matched"),
    (result(issue_proof(has_issues=False)), None, "not-matched"),
    (result(issue_proof(has_issues="true")), None, "not-matched"),
    (result(issue_proof(full_name="alice/elsewhere")), "repository-identity-mismatch", "unknown"),
    (result(issue_proof(), rc=1), "api-unreadable", "unknown"),
    (OSError("no gh"), "api-unreadable", "unknown"),
    (subprocess.TimeoutExpired([], 30), "api-unreadable", "unknown"),
    (subprocess.CompletedProcess([], 0, "bad json", "arbitrary API/bot error text"), "api-unreadable", "unknown"),
])
def test_issue_access_nonproof_never_completes_or_stores_payload(layout, response, reason, observed):
    issue_tracked(layout)
    runner = Mock(side_effect=[response])
    payload, rc = state.verify("restrict-issues", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 1 and payload["state"] == "pending" and payload["completed"] is False
    if reason:
        assert payload["observation"]["reason"] == reason
    assert payload["observation"]["status"] == observed
    assert runner.call_count == 1
    assert "arbitrary API/bot" not in (layout[1] / "restrict-issues.json").read_text()


@pytest.mark.parametrize("corrupt", [
    {"observation": None}, {"completed_at": 1060},
    {"observation.issue_creation_policy": "all"},
    {"observation.issue_creation_policy": "unknown"},
    {"observation.issues_enabled": False},
    {"observation.source": "bot-reply"},
    {"observation.observed_at": 1019},
    {"observation.target": "someone/other"},
])
def test_issue_completed_records_never_infer_success(layout, corrupt):
    issue_tracked(layout)
    state.verify("restrict-issues", directory=layout[1],
                 runner=Mock(side_effect=[result(issue_proof()), result()]), clock=lambda: 1020)
    path = layout[1] / "restrict-issues.json"
    record = json.loads(path.read_text())
    for key, value in corrupt.items():
        if key.startswith("observation."):
            record["observation"][key.split(".")[1]] = value
        else:
            record[key] = value
    path.write_text(json.dumps(record))
    with pytest.raises(tasks.BrowserTaskError, match="proof"):
        state.status("restrict-issues", directory=layout[1])
    with pytest.raises(tasks.BrowserTaskError, match="proof"):
        state.verify("restrict-issues", directory=layout[1], runner=Mock(side_effect=AssertionError()))


def app_tracked(layout, **kwargs):
    root, directory = layout
    params = dict(root=root, task_id="github-app-create", name="create-app", seconds=60,
                  notify_owner="agent-123", owner="alice", repo="project",
                  directory=directory, yes=True, runner=registration, clock=lambda: 1000)
    params.update(kwargs)
    return state.track(**params)


def app_payload(**updates):
    payload = {"slug": "ade-merge-gate", "id": 123,
               "permissions": {"statuses": "write", "checks": "write", "pull_requests": "read"}}
    payload.update(updates)
    return payload


def installations_payload(**updates):
    row = {"id": 7, "app_id": 123, "app_slug": "ade-merge-gate",
           "account": "alice", "repository_selection": "selected"}
    row.update(updates)
    return [row]


def app_proof_responses():
    return [result(app_payload()), result(installations_payload()),
            result(["alice/project"]), result()]


def test_app_create_completes_from_app_and_installation_readback(layout):
    payload_track, _ = app_tracked(layout)
    assert payload_track["app_name"] == "ade-merge-gate"
    runner = Mock(side_effect=app_proof_responses())
    payload, rc = state.verify("create-app", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"] and payload["state"] == "completed"
    argvs = [call.args[0] for call in runner.call_args_list]
    assert argvs[0][:-1] == ["gh", "api", "--hostname", "github.com", "--method", "GET",
                             "-H", "X-GitHub-Api-Version: 2026-03-10"]
    assert argvs[0][-1] == "apps/ade-merge-gate"
    assert argvs[1][-3] == "user/installations?per_page=100"
    assert "account: .account.login" in argvs[1][-1]
    assert argvs[2][-3] == "user/installations/7/repositories?per_page=100"
    assert argvs[2][-1] == "[.repositories[].full_name]"
    assert argvs[3][:4] == [sys.executable, "-I", str(state.DEADLINE), "done"]
    obs = payload["observation"]
    assert obs["source"] == "github-rest-app-and-installations"
    assert obs["app_slug"] == "ade-merge-gate" and obs["app_found"] is True and obs["app_id"] == 123
    assert (obs["perm_statuses"], obs["perm_checks"], obs["perm_pull_requests"]) == ("write", "write", "read")
    assert obs["installation_found"] is True and obs["installation_id"] == 7
    assert obs["installation_account_match"] is True and obs["install_repos_exact"] is True
    assert obs["repository_selection"] == "selected" and obs["install_repos_count"] == 1
    again, rc = state.verify("create-app", directory=layout[1],
                             runner=Mock(side_effect=AssertionError()), clock=lambda: 2000)
    assert again["completed"] and rc == 0


def test_app_verify_dry_run_lists_readback_argv_without_executing(layout):
    app_tracked(layout)
    runner = Mock(side_effect=AssertionError("dry run executed a readback"))
    plan, rc = state.verify("create-app", directory=layout[1], dry_run=True, runner=runner)
    assert rc == 0 and plan["status"] == "dry-run"
    assert plan["verify_argv"][-1] == "apps/ade-merge-gate"
    assert len(plan["verify_argv_all"]) == 2
    runner.assert_not_called()


@pytest.mark.parametrize("responses,reason,observed", [
    ([result(rc=1)], "app-unreadable", "unknown"),
    ([result({"slug": "other-app", "id": 5})], "app-unreadable", "unknown"),
    ([result("bad json")], "app-unreadable", "unknown"),
    ([result(app_payload(permissions={"statuses": "read", "checks": "write", "pull_requests": "read"})),
      result(installations_payload()), result(["alice/project"])], "permissions-mismatch", "not-matched"),
    ([result(app_payload()), result(installations_payload()), result(["alice/other"])],
     "installation-repos-extra", "not-matched"),
    ([result(app_payload()), result(installations_payload()),
      result(["alice/project", "alice/other"])], "installation-repos-extra", "not-matched"),
    ([result(app_payload()), result(installations_payload()), result([])],
     "installation-repos-missing", "not-matched"),
    ([result(app_payload()), result(installations_payload(account="someone")),
      result(["alice/project"])], "installation-account-mismatch", "not-matched"),
    ([result(app_payload()), result(installations_payload(app_slug="other"))],
     "installation-missing", "not-matched"),
    ([result(app_payload()), result(rc=1)], "installations-unreadable", "unknown"),
    ([result(app_payload()), result(installations_payload()), result(rc=1)],
     "installation-repos-unreadable", "unknown"),
    ([result(app_payload()), result(installations_payload(id="x"))],
     "installation-repos-unreadable", "unknown"),
])
def test_app_nonproof_never_completes(layout, responses, reason, observed):
    app_tracked(layout)
    runner = Mock(side_effect=responses)
    payload, rc = state.verify("create-app", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 1 and payload["state"] == "pending" and payload["completed"] is False
    assert payload["observation"]["reason"] == reason
    assert payload["observation"]["status"] == observed


@pytest.mark.parametrize("corrupt", [
    {"observation": {"status": "matched"}},
    {"observation.app_slug": "other-app"},
    {"observation.app_found": False},
    {"observation.app_id": None},
    {"observation.perm_checks": "unknown"},
    {"observation.install_repos_exact": False},
    {"observation.installation_account_match": False},
    {"observation.source": "github-rest-repository"},
    {"app_name": "other-app"},
])
def test_app_completed_records_never_infer_success(layout, corrupt):
    app_tracked(layout)
    state.verify("create-app", directory=layout[1],
                 runner=Mock(side_effect=app_proof_responses()), clock=lambda: 1020)
    path = layout[1] / "create-app.json"
    record = json.loads(path.read_text())
    for key, value in corrupt.items():
        if key.startswith("observation."):
            record["observation"][key.split(".")[1]] = value
        else:
            record[key] = value
    path.write_text(json.dumps(record))
    with pytest.raises(tasks.BrowserTaskError, match="proof"):
        state.status("create-app", directory=layout[1])
    with pytest.raises(tasks.BrowserTaskError, match="proof"):
        state.verify("create-app", directory=layout[1], runner=Mock(side_effect=AssertionError()))


def not_matched_response():
    return result({"full_name": "alice/project", "has_pull_requests": True,
                   "pull_request_creation_policy": "all"})


def test_app_completion_driven_by_exact_repo_list_not_selection_flag(layout):
    # A selection of "all" with a single-repo visible list is the same end
    # state; the proof is the exact user-visible repository list, and the
    # selection flag is recorded but never required.
    app_tracked(layout)
    runner = Mock(side_effect=[result(app_payload()),
                               result(installations_payload(repository_selection="all")),
                               result(["alice/project"]), result()])
    payload, rc = state.verify("create-app", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"]
    assert payload["observation"]["repository_selection"] == "all"
    assert payload["observation"]["install_repos_exact"] is True


def test_poll_dry_run_is_a_pure_plan(layout):
    tracked(layout)
    root, directory = layout
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    runner = Mock(side_effect=AssertionError("plan executed a readback"))
    payload, rc = state.poll("restrict-prs", directory=directory, interval_seconds=30,
                             max_wait_seconds=120, dry_run=True, runner=runner, clock=lambda: 1000)
    assert rc == 0 and payload["status"] == "dry-run" and payload["completed"] is False
    assert payload["record_state"] == "pending" and payload["deadline_in_seconds"] == 60
    assert payload["planned_polls_upper_bound"] == 4
    assert payload["verify_argv"][-1] == "repos/alice/project"
    runner.assert_not_called()
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


def test_poll_stops_on_first_completion_without_sleeping(layout):
    tracked(layout)
    sleeps: list[float] = []
    runner = Mock(side_effect=[result(proof()), result()])
    payload, rc = state.poll("restrict-prs", directory=layout[1], runner=runner,
                             clock=lambda: 1005, sleeper=sleeps.append)
    assert rc == 0 and payload["completed"] and payload["state"] == "completed"
    assert payload["polls"] == 1 and payload["poll_stopped"] == "completed" and sleeps == []


def test_poll_repeats_verify_on_interval_until_completed(layout):
    tracked(layout)
    sleeps: list[float] = []
    runner = Mock(side_effect=[not_matched_response(), result(proof()), result()])
    payload, rc = state.poll("restrict-prs", directory=layout[1], interval_seconds=15,
                             max_wait_seconds=600, runner=runner,
                             clock=lambda: 1000 + 10 * len(sleeps), sleeper=sleeps.append)
    assert rc == 0 and payload["completed"] and payload["polls"] == 2
    assert payload["poll_stopped"] == "completed" and sleeps == [15]


def test_poll_respects_max_wait_and_reports_pending(layout):
    tracked(layout)
    sleeps: list[float] = []
    ticks = iter([1000, 1000, 1000, 1000, 1030, 1030, 1030, 1030])
    runner = Mock(side_effect=[not_matched_response(), not_matched_response()])
    payload, rc = state.poll("restrict-prs", directory=layout[1], interval_seconds=60,
                             max_wait_seconds=30, runner=runner,
                             clock=lambda: next(ticks), sleeper=sleeps.append)
    assert rc == 1 and payload["state"] == "pending" and not payload["completed"]
    # The wait cap stops on the verify already run; no third readback.
    assert payload["polls"] == 2 and payload["poll_stopped"] == "max-wait-reached" and sleeps == [30]
    assert runner.call_count == 2


def test_app_account_match_is_case_insensitive(layout):
    app_tracked(layout)
    runner = Mock(side_effect=[result(app_payload()),
                               result(installations_payload(account="ALICE")),
                               result(["alice/project"]), result()])
    payload, rc = state.verify("create-app", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 0 and payload["completed"]
    assert payload["observation"]["installation_account_match"] is True


def test_poll_stops_at_record_deadline_and_reports_expired(layout):
    tracked(layout)
    sleeps: list[float] = []
    ticks = iter([1000, 1000, 1000, 1000, 1060])
    runner = Mock(side_effect=[not_matched_response()])
    payload, rc = state.poll("restrict-prs", directory=layout[1], interval_seconds=60,
                             max_wait_seconds=600, runner=runner,
                             clock=lambda: next(ticks), sleeper=sleeps.append)
    assert rc == 1 and payload["state"] == "expired" and not payload["completed"]
    assert payload["polls"] == 2 and payload["poll_stopped"] == "expired" and sleeps == [60]
    runner.assert_called_once()  # the expiry pass never reaches the API


@pytest.mark.parametrize("kwargs", [
    {"interval_seconds": 4}, {"interval_seconds": 3601}, {"interval_seconds": True},
    {"max_wait_seconds": 0}, {"max_wait_seconds": 86401}, {"max_wait_seconds": False},
])
def test_poll_bounds_validated_before_any_read(layout, kwargs, monkeypatch):
    tracked(layout)
    read = Mock(side_effect=AssertionError("bounds checked after record read"))
    monkeypatch.setattr(state, "_read", read)
    with pytest.raises(tasks.BrowserTaskError):
        state.poll("restrict-prs", directory=layout[1], dry_run=True, **kwargs)
    read.assert_not_called()


def test_cold_cli_poll_dry_run_creates_no_bytecode_or_changes(layout, tmp_path):
    root, directory = layout
    (root / "bin").mkdir()
    for name in ("ade-browser-task", "ade_browser_task.py", "ade_browser_task_state.py"):
        shutil.copyfile(REPO / "bin" / name, root / "bin" / name)
    home = tmp_path / "home"
    home.mkdir()
    cli = [sys.executable, "-I", str(root / "bin/ade-browser-task")]
    env = {**os.environ, "HOME": str(home), "PATH": ""}

    def run(*args):
        return subprocess.run(cli + list(args) + ["--state-dir", str(directory), "--json"],
                              env=env, capture_output=True, text=True, timeout=10)

    proc = run("track", "pr-access", "--name", "restrict-prs", "--deadline-seconds", "60",
               "--notify-owner", "agent-123", "--owner", "alice", "--repo", "project", "--yes")
    assert proc.returncode == 1, proc.stderr
    # PATH is empty and root/bin has no `deadline` script: python exits 2 on the
    # missing file, so registration is reported failed (never silently retried).
    assert json.loads(proc.stdout)["monitoring"] == "registration-failed"
    after_track = {str(p): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    proc = run("poll", "restrict-prs", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "dry-run" and payload["record_state"] == "pending"
    assert {str(p): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == after_track
    assert list(home.iterdir()) == []


# --- Hardening: HOME/path, dir_fd/O_NOFOLLOW lock+IO, strict JSON, _run, validators ---


@pytest.mark.parametrize("bad_home", [
    "", "   ", " /example/home", "/example/home ", "relative/home",
    "/example/../other", "/example/home\x00x", "/example/home\x1bx",
    "/example/home\u200bx", "/example/home\u202ex", "/example/home\ud800x",
    "/example/home\u2028x", "/example/home\u2029x",
])
def test_state_directory_and_entrypoints_fail_closed_on_present_invalid_home(
    layout, monkeypatch, bad_home
):
    if "\x00" in bad_home or any("\ud800" <= ch <= "\udfff" for ch in bad_home):
        monkeypatch.setattr(os, "environ", {**os.environ, "HOME": bad_home})
    else:
        monkeypatch.setenv("HOME", bad_home)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/valid/fallback")))
    with pytest.raises(tasks.BrowserTaskError, match="HOME"):
        state.state_directory()
    with pytest.raises(tasks.BrowserTaskError, match="HOME"):
        tracked(layout, directory=None, yes=False)
    with pytest.raises(tasks.BrowserTaskError, match="HOME"):
        state.status("restrict-prs")
    with pytest.raises(tasks.BrowserTaskError, match="HOME"):
        state.verify("restrict-prs", dry_run=True)
    with pytest.raises(tasks.BrowserTaskError, match="HOME"):
        state.poll("restrict-prs", dry_run=True)


def test_state_directory_uses_validated_path_home_only_when_unset(monkeypatch, tmp_path):
    monkeypatch.delenv("HOME", raising=False)
    fallback = tmp_path / "fallback-home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fallback))
    assert state.state_directory() == fallback / ".local/state/ade/browser-tasks"

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("relative/bad")))
    with pytest.raises(tasks.BrowserTaskError, match="HOME"):
        state.state_directory()


@pytest.mark.parametrize("bad_path", [
    "", "   ", " /example/dir", "/example/dir ", "~other", "~other/state",
    "~//state", "~/\\state", "~/../escape", "/example/../escape",
    "relative/../escape", "/example/a\x00b", "/example/a\x07b",
    "/example/a\u202eb", "/example/a\ud800b", "/example/a\u2028b",
    "/example/a\u2029b",
])
def test_user_path_validation_rejects_malformed_paths(layout, bad_path):
    with pytest.raises(tasks.BrowserTaskError):
        tracked(layout, directory=bad_path, yes=False)
    with pytest.raises(tasks.BrowserTaskError):
        tracked(layout, root=bad_path, yes=False)
    with pytest.raises(tasks.BrowserTaskError):
        state.status("restrict-prs", directory=bad_path)
    with pytest.raises(tasks.BrowserTaskError):
        state.verify("restrict-prs", directory=bad_path, dry_run=True)
    with pytest.raises(tasks.BrowserTaskError):
        state.poll("restrict-prs", directory=bad_path, dry_run=True)


def test_tilde_directory_uses_validated_home(layout, monkeypatch, tmp_path):
    home = tmp_path / "my-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    payload, rc = tracked(layout, directory="~/custom-state", yes=True)
    assert rc == 0 and payload["state"] == "pending"
    assert (home / "custom-state/restrict-prs.json").is_file()
    assert state.status("restrict-prs", directory="~/custom-state")["state"] == "pending"


def test_locked_refuses_symlinks_fifo_and_hardlinks_and_enforces_0600(tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    target = tmp_path / "outside.lock"
    target.write_text("keep")

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym-state"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(tasks.BrowserTaskError, match="symlink|unsafe"):
        with state._locked(sym_dir / "task.json"):
            pytest.fail("entered lock via symlinked directory")

    sym_lock = state_dir / "symtask.lock"
    sym_lock.symlink_to(target)
    with pytest.raises(tasks.BrowserTaskError, match="lock"):
        with state._locked(state_dir / "symtask.json"):
            pytest.fail("entered lock via symlinked lock file")

    fifo_lock = state_dir / "fifotask.lock"
    os.mkfifo(fifo_lock)
    with pytest.raises(tasks.BrowserTaskError, match="regular file"):
        with state._locked(state_dir / "fifotask.json"):
            pytest.fail("entered lock via FIFO")

    hard_target = tmp_path / "shared-target"
    hard_target.write_text("secret")
    os.chmod(hard_target, 0o644)
    os.link(hard_target, state_dir / "hardtask.lock")
    with pytest.raises(tasks.BrowserTaskError, match="hard links"):
        with state._locked(state_dir / "hardtask.json"):
            pytest.fail("entered lock via hardlinked file")
    assert (hard_target.stat().st_mode & 0o777) == 0o644

    ok_lock = state_dir / "oktask.lock"
    ok_lock.write_text("")
    os.chmod(ok_lock, 0o644)
    with pytest.raises(RuntimeError, match="boom"):
        with state._locked(state_dir / "oktask.json"):
            assert (ok_lock.stat().st_mode & 0o777) == 0o600
            raise RuntimeError("boom")
    # Lock must have been released after the exception.
    with state._locked(state_dir / "oktask.json"):
        pass


def test_open_dir_nofollow_darwin_system_symlink_policy(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    closed: list[int] = []

    def make_stat(mode, uid):
        return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))

    class FakeOS:
        def __init__(self, target: str, link_uid: int = 0, dir_uid: int = 0):
            self.target = target
            self.link_uid = link_uid
            self.dir_uid = dir_uid
            self.next_fd = 10
            self.opened: list[tuple[str, int | None]] = []

        def open(self, path, flags, dir_fd=None):
            self.opened.append((path, dir_fd))
            fd = self.next_fd
            self.next_fd += 1
            return fd

        def lstat(self, path, dir_fd=None):
            assert path == "var"
            return make_stat(0o120777, self.link_uid)

        def readlink(self, path, dir_fd=None):
            assert path == "var"
            return self.target

        def fstat(self, fd):
            return make_stat(0o040755, self.dir_uid)

        def close(self, fd):
            closed.append(fd)

    good = FakeOS("private/var", link_uid=0, dir_uid=0)
    monkeypatch.setattr(state, "os", type("OSProxy", (), {
        **{k: getattr(os, k) for k in ("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "path", "fspath")},
        "open": good.open, "lstat": good.lstat, "readlink": good.readlink,
        "fstat": good.fstat, "close": good.close,
    }))
    fd = state._open_dir_nofollow(Path("/var/folders/demo"), create=False)
    assert fd >= 10
    assert [name for name, _ in good.opened] == ["/", "private", "var", "folders", "demo"]
    good.close(fd)

    for bad in (
        FakeOS("private/var", link_uid=501, dir_uid=0),
        FakeOS("evil/var", link_uid=0, dir_uid=0),
        FakeOS("private/var", link_uid=0, dir_uid=501),
    ):
        monkeypatch.setattr(state, "os", type("OSProxy", (), {
            **{k: getattr(os, k) for k in ("O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "path", "fspath")},
            "open": bad.open, "lstat": bad.lstat, "readlink": bad.readlink,
            "fstat": bad.fstat, "close": bad.close,
        }))
        with pytest.raises(tasks.BrowserTaskError, match="untrusted"):
            state._open_dir_nofollow(Path("/var/folders/demo"), create=False)


def test_write_preserializes_handles_short_writes_and_cleans_up_on_base_exception(tmp_path, monkeypatch):
    missing_dir = tmp_path / "never-created"
    for bad in (
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": "\ud800"},
        {"\udc00": "bad-key"},
        {"nested": [{"deep": "\ud801"}]},
    ):
        with pytest.raises(tasks.BrowserTaskError):
            state._write(missing_dir / "rec.json", bad)
        assert not missing_dir.exists()

    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    with pytest.raises(tasks.BrowserTaskError, match="cyclic"):
        state._write(missing_dir / "rec.json", cyclic)
    assert not missing_dir.exists()

    state_dir = tmp_path / "state"
    rec_path = state_dir / "rec.json"
    real_write = os.write
    real_fsync = os.fsync
    fsync_calls: list[int] = []

    def short_write(fd, data):
        return real_write(fd, data[:5])

    def track_fsync(fd):
        fsync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "write", short_write)
    monkeypatch.setattr(os, "fsync", track_fsync)
    state._write(rec_path, {"ok": True, "msg": "hello world"})
    assert (state_dir.stat().st_mode & 0o777) == 0o700
    assert (rec_path.stat().st_mode & 0o777) == 0o600
    assert json.loads(rec_path.read_text(encoding="utf-8")) == {"msg": "hello world", "ok": True}
    assert len(fsync_calls) >= 2

    def interrupt_write(fd, data):
        real_write(fd, data[:2])
        raise KeyboardInterrupt("interrupted")

    before = rec_path.read_bytes()
    monkeypatch.setattr(os, "write", interrupt_write)
    with pytest.raises(KeyboardInterrupt):
        state._write(rec_path, {"ok": False})
    assert rec_path.read_bytes() == before
    assert [p.name for p in state_dir.iterdir()] == ["rec.json"]


def test_track_refuses_dangling_symlink_record(layout):
    _, directory = layout
    directory.mkdir(mode=0o700)
    dangling = directory / "restrict-prs.json"
    dangling.symlink_to(directory / "does-not-exist")
    with pytest.raises(tasks.BrowserTaskError, match="already exists"):
        tracked(layout, runner=Mock(side_effect=AssertionError("should not register")))
    assert dangling.is_symlink()


def test_read_rejects_symlink_fifo_directory_and_oversized_file(layout):
    tracked(layout)
    _, directory = layout
    real_rec = directory / "restrict-prs.json"

    sym_rec = directory / "sym-rec.json"
    sym_rec.symlink_to(real_rec)
    with pytest.raises(tasks.BrowserTaskError, match="unreadable"):
        state.status("sym-rec", directory=directory)

    fifo_rec = directory / "fifo-rec.json"
    os.mkfifo(fifo_rec)
    with pytest.raises(tasks.BrowserTaskError, match="unreadable"):
        state.status("fifo-rec", directory=directory)

    dir_rec = directory / "dir-rec.json"
    dir_rec.mkdir()
    with pytest.raises(tasks.BrowserTaskError, match="unreadable"):
        state.status("dir-rec", directory=directory)

    big_rec = directory / "big-rec.json"
    big_rec.write_bytes(b" " * (state._MAX_JSON_BYTES + 1))
    with pytest.raises(tasks.BrowserTaskError, match="unreadable"):
        state.status("big-rec", directory=directory)


@pytest.mark.parametrize("raw", [
    "NaN",
    "Infinity",
    "-Infinity",
    "1e500",
    "-1e500",
    '{"a": 1, "a": 2}',
    '{"a": {"x": 1, "x": 2}}',
    '{"\\u0061": 1, "a": 2}',
    "[" * 65 + "]" * 65,
    "[" * 2000 + "]" * 2000,
    "[" + ",".join(["1"] * (state._MAX_JSON_NODES + 1)) + "]",
    '{"s": "\ud800"}',
    '{"s": "\\ud800"}',
    '{"\\udc00": 1}',
    '["\\ud801"]',
    "1" * 4301,
    b"\xff\xfe",
])
def test_strict_json_loads_rejects_malformed_and_dos_payloads(raw):
    with pytest.raises((ValueError, TypeError)):
        state._strict_json_loads(raw)


def test_strict_json_loads_accepts_valid_surrogate_pair_and_depth_limit():
    assert state._strict_json_loads('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "\U0001f600"}
    nested = "[" * 64 + "]" * 64
    assert isinstance(state._strict_json_loads(nested), list)


@pytest.mark.parametrize("bad_stdout", [
    '{"full_name": "alice/project", "has_pull_requests": true, "pull_request_creation_policy": "collaborators_only", "pull_request_creation_policy": "collaborators_only"}',
    '{"full_name": "alice/project", "has_pull_requests": true, "pull_request_creation_policy": "collaborators_only", "extra": NaN}',
    '{"full_name": "alice/project", "has_pull_requests": true, "pull_request_creation_policy": "collaborators_only", "extra": 1e500}',
    '{"full_name": "alice/project", "has_pull_requests": true, "pull_request_creation_policy": "collaborators_only", "extra": "\\ud800"}',
    '{"full_name": "alice/project", "has_pull_requests": true, "pull_request_creation_policy": "collaborators_only", "extra": ' + "9" * 4301 + "}",
])
def test_observe_task_rejects_nonstrict_json_readbacks(layout, bad_stdout):
    tracked(layout)
    runner = Mock(side_effect=[subprocess.CompletedProcess([], 0, bad_stdout, "")])
    payload, rc = state.verify("restrict-prs", directory=layout[1], runner=runner, clock=lambda: 1020)
    assert rc == 1 and payload["state"] == "pending" and payload["observation"]["reason"] == "api-unreadable"


def test_observe_app_and_track_reject_nonstrict_json_and_bool_spoofing(layout):
    app_tracked(layout)
    dup_app = '{"slug": "ade-merge-gate", "id": 123, "id": 123, "permissions": {"statuses": "write", "checks": "write", "pull_requests": "read"}}'
    payload, rc = state.verify(
        "create-app",
        directory=layout[1],
        runner=Mock(side_effect=[subprocess.CompletedProcess([], 0, dup_app, "")]),
        clock=lambda: 1020,
    )
    assert rc == 1 and payload["observation"]["reason"] == "app-unreadable"

    def bool_budget_runner(argv):
        return result({
            "name": argv[4], "owner": "alice", "state": "running", "on_expire": "notify",
            "reg_id": "a" * 32, "checkpoint": argv[argv.index("--checkpoint") + 1],
            "budget_s": True,
        })

    t_payload, t_rc = tracked(
        layout, name="bool-budget", seconds=1, notify_owner="alice", runner=bool_budget_runner
    )
    assert t_rc == 1 and t_payload["monitoring"] == "registration-unknown"

    def bool_rc_runner(argv):
        return subprocess.CompletedProcess(argv, False, json.dumps({
            "name": argv[4], "owner": "alice", "state": "running", "on_expire": "notify",
            "reg_id": "a" * 32, "checkpoint": argv[argv.index("--checkpoint") + 1],
            "budget_s": 60,
        }), "")

    t_payload2, t_rc2 = tracked(
        layout, name="bool-rc", notify_owner="alice", runner=bool_rc_runner
    )
    assert t_rc2 == 1 and t_payload2["monitoring"] == "registration-unknown"


def test_run_validates_timeout_decodes_utf8_replace_and_sanitizes_diagnostics():
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), "30"):
        with pytest.raises(tasks.BrowserTaskError, match="timeout"):
            state._run([sys.executable, "-c", "pass"], timeout=bad_timeout)

    for bad_argv in ([], [""], ["ok\x00bad"], ["ok\x1bbad"]):
        with pytest.raises(tasks.BrowserTaskError, match="argv"):
            state._run(bad_argv)

    script = (
        "import sys; "
        "sys.stdout.buffer.write(b'ok\\xff'); "
        "sys.stderr.buffer.write("
        "b'\\x1b[31mred\\x1b[0m \\xc2\\x9b32mgreen\\xc2\\x9b0m ' "
        "b'\\x1b]0;title\\x07 \\x1bP+q\\x1b\\\\ \\x1berr ' "
        "b'\\xc2\\x85\\x00\\xe2\\x80\\x8b\\xe2\\x80\\xae\\xe2\\x80\\xa8\\xe2\\x80\\xa9 ' "
        "b'https://" + "alice" + ":" + "s3cr3t" + "@example.com/org/repo ' "
        "b'https://" + "alice" + ":" + "pa/ss/word" + "@example.com/org/repo ' "
        "b'https://" + "alice" + ":" + "pass/" + "@example.com/org/repo ' "
        "b'https://github.com/@alice/repo ' "
        "b'https://example.com:8443/@alice/repo ' "
        "b'https://github.com/org/repo?email=a@b.com'"
        ")"
    )
    proc = state._run([sys.executable, "-I", "-c", script])
    assert proc.stdout == "ok\ufffd"
    assert "s3cr3t" not in proc.stderr
    assert "pa/ss/word" not in proc.stderr
    assert "pass/" not in proc.stderr
    assert "https://<redacted>@example.com/org/repo" in proc.stderr
    assert "https://github.com/@alice/repo" in proc.stderr
    assert "https://example.com:8443/@alice/repo" in proc.stderr
    assert "https://github.com/org/repo?email=a@b.com" in proc.stderr
    assert "\x1b" not in proc.stderr and "\x9b" not in proc.stderr and "\x00" not in proc.stderr
    assert "\u200b" not in proc.stderr and "\u202e" not in proc.stderr
    assert "\u2028" not in proc.stderr and "\u2029" not in proc.stderr

    timeout_arg = "https://" + "bob" + ":" + "pa/ss" + "@example.test/o/r"
    with pytest.raises(subprocess.TimeoutExpired) as exc_info:
        state._run(
            [sys.executable, "-I", "-c", "import time; time.sleep(5)", timeout_arg],
            timeout=0.1,
        )
    assert "pa/ss" not in str(exc_info.value.cmd)
    assert "https://<redacted>@example.test/o/r" in str(exc_info.value.cmd)


def test_validators_regexes_finite_time_and_argv_guards(layout):
    assert state.NAME.pattern.startswith(r"\A") and state.NAME.pattern.endswith(r"\Z")
    assert state.NOTIFY_OWNER.pattern.startswith(r"\A") and state.NOTIFY_OWNER.pattern.endswith(r"\Z")
    assert state.APP_NAME.pattern.startswith(r"\A") and state.APP_NAME.pattern.endswith(r"\Z")

    for bad_name in ("-lead", "a\x00b", "ok\n", "a..b"):
        with pytest.raises(tasks.BrowserTaskError):
            state.validate_name(bad_name)
        with pytest.raises(tasks.BrowserTaskError):
            state.validate_app_name(bad_name)

    for bad_time in (True, False, float("nan"), float("inf"), float("-inf"), 10**400, "100"):
        assert state._finite_time(bad_time) is False

    for bad_id in (True, False, 0, -1, 1.5, "7"):
        with pytest.raises(tasks.BrowserTaskError):
            state._installation_repos_argv(bad_id)

    for bad_path in (
        "", "-X", "/repos/a/b", "repos//a", "repos/../secret", "repos/a/..",
        "repos/-a/b", "repos/a/b?x=1?y=2", "repos/a/b?x=..", "repos/a/b#frag",
        "https://evil.example/x", "repos/a\\b", "repos/a/b\x00", "repos/a b",
    ):
        with pytest.raises(tasks.BrowserTaskError):
            state._api_argv(bad_path)

    with pytest.raises(tasks.BrowserTaskError):
        state._api_argv("repos/alice/project", jq="-bad")
    with pytest.raises(tasks.BrowserTaskError):
        state._api_argv("repos/alice/project", jq=".[0]\x00")

    for change in (
        {"owner": "-alice"}, {"owner": "a..b"}, {"repo": "-proj"},
        {"repo": "a..b"}, {"notify_owner": "agent..1"},
    ):
        with pytest.raises(tasks.BrowserTaskError):
            tracked(layout, **change, yes=False)

    tracked(layout)
    rec_path = layout[1] / "restrict-prs.json"
    record = json.loads(rec_path.read_text(encoding="utf-8"))
    for mutation in (
        {"schema_version": True},
        {"schema_version": 1.0},
        {"notify_owner": "agent..1"},
        {"root": "/example/../escape"},
        {"root": "~/relative"},
    ):
        bad_record = {**record, **mutation}
        rec_path.write_text(json.dumps(bad_record), encoding="utf-8")
        with pytest.raises(tasks.BrowserTaskError):
            state.status("restrict-prs", directory=layout[1])

    rec_path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(tasks.BrowserTaskError, match="clock"):
        state.status("restrict-prs", directory=layout[1], clock=lambda: True)
    with pytest.raises(tasks.BrowserTaskError, match="clock"):
        state.poll("restrict-prs", directory=layout[1], dry_run=True, clock=lambda: float("nan"))


def test_sanitize_diagnostic_strips_unicode_c1_and_surrogates_and_preserves_at_paths():
    raw = (
        "\x9b31mred\x9b0m \x9d0;title\x9cok \x90+q\x9c \x1b[33mwarn\x1b[0m \x1berr "
        "\x85\x00\x07\u200b\u202e\ud800\u2028\u2029 "
        + "https://" + "alice" + ":" + "pa/ss" + "@example.com/org/repo "
        + "https://" + ":s3cr3t/pw" + "@example.com/org/repo "
        + "https://github.com/@alice/repo "
        + "https://example.com:8443/@alice/repo"
    )
    cleaned = state._sanitize_diagnostic(raw)
    for forbidden in ("\x1b", "\x9b", "\x9d", "\x90", "\x9c", "\x85", "\x00", "\x07",
                      "\u200b", "\u202e", "\ud800", "\u2028", "\u2029",
                      "title", "+q", "pa/ss", "s3cr3t/pw"):
        assert forbidden not in cleaned
    assert "red" in cleaned and "ok" in cleaned and "warn" in cleaned and "err" in cleaned
    assert "https://<redacted>@example.com/org/repo" in cleaned
    assert "https://github.com/@alice/repo" in cleaned
    assert "https://example.com:8443/@alice/repo" in cleaned


def test_sanitize_diagnostic_url_and_query_edge_cases():
    def u(prefix, userinfo, host_path):
        return prefix + userinfo + "@" + host_path

    # @ + / passwords must not leak intermediate host/password fragments.
    out1 = state._sanitize_diagnostic(u("https://", "u:p@s/w", "example.test/x"))
    assert "s/w" not in out1 and "u:p" not in out1
    assert out1 == "https://<redacted>@example.test/x"

    out2 = state._sanitize_diagnostic(u("https://", "u:p@s.com/w", "example.com/x"))
    assert "s.com/w" not in out2 and "u:p" not in out2
    assert out2 == "https://<redacted>@example.com/x"

    # Dotted user + port, leading-zero port, and colon-less slash password.
    assert state._sanitize_diagnostic(u("https://", "alice.smith:1234/", "example.com/path")) == "https://<redacted>@example.com/path"
    assert state._sanitize_diagnostic(u("https://", "alice:080/", "example.com/path")) == "https://<redacted>@example.com/path"
    assert state._sanitize_diagnostic(u("https://", "alice/secret", "example.com/x")) == "https://<redacted>@example.com/x"

    # Comma/semicolon separated URLs (cred+cred and clean+cred).
    c1 = u("https://", "u1:pw1", "a.example.test/x") + "," + u("https://", "u2:pw2", "b.example.test/y")
    cleaned_c1 = state._sanitize_diagnostic(c1)
    assert "pw1" not in cleaned_c1 and "pw2" not in cleaned_c1
    assert "https://<redacted>@a.example.test/x,https://<redacted>@b.example.test/y" == cleaned_c1

    c2 = "https://example.com/clean;" + u("https://", "u2:pw2", "example.test/y")
    assert state._sanitize_diagnostic(c2) == "https://example.com/clean;https://<redacted>@example.test/y"

    # Nested URLs in path, underscore prefix, and query parameter.
    n1 = "proxy/" + u("https://", "u:p/w", "example.test/x")
    assert state._sanitize_diagnostic(n1) == "proxy/https://<redacted>@example.test/x"

    n2 = u("https://", "outer:pw1", "example.com/go_") + u("https://", "inner:pw2", "example.test/x")
    cleaned_n2 = state._sanitize_diagnostic(n2)
    assert "pw1" not in cleaned_n2 and "pw2" not in cleaned_n2
    assert cleaned_n2 == "https://<redacted>@example.com/go_https://<redacted>@example.test/x"

    n3 = "https://example.com/r?next=" + u("https://", "bob:pw2", "example.test/x") + "&token=SEC123"
    cleaned_n3 = state._sanitize_diagnostic(n3)
    assert "pw2" not in cleaned_n3 and "SEC123" not in cleaned_n3
    assert cleaned_n3 == "https://example.com/r?next=https://<redacted>@example.test/x&token=<redacted>"

    # Query secrets including percent-encoded keys.
    assert state._sanitize_diagnostic("https://example.com/x?access_token=SEC1") == "https://example.com/x?access_token=<redacted>"
    assert state._sanitize_diagnostic("https://example.com/x?token=SEC2") == "https://example.com/x?token=<redacted>"
    assert state._sanitize_diagnostic("https://example.com/x?access%5Ftoken=SEC3") == "https://example.com/x?access%5Ftoken=<redacted>"

    # Preserve clean IPv6 and single-label host:port @user paths.
    assert state._sanitize_diagnostic("https://[::1]:8080/@alice/repo") == "https://[::1]:8080/@alice/repo"
    assert state._sanitize_diagnostic("https://intranet:8080/@alice/repo") == "https://intranet:8080/@alice/repo"
    assert state._sanitize_diagnostic(u("https://", "u:p", "example.com/@alice/repo")) == "https://<redacted>@example.com/@alice/repo"

    # Truncated credential spanning _MAX_DIAGNOSTIC_SCAN must not leak.
    long_cred = "https://" + "alice" + ":" + "s" * (state._MAX_DIAGNOSTIC_SCAN + 100) + "@example.com/x"
    assert "sss" not in state._sanitize_diagnostic(long_cred)


def test_strip_ansi_edge_cases_and_linear_timing():
    assert state._strip_ansi("\x1b7") == ""
    assert state._strip_ansi("\x1b/def") == "ef"
    assert state._strip_ansi("\x1b !b") == ""
    assert state._strip_ansi("\x1b[123") == ""
    assert state._strip_ansi("\x9b123") == ""
    assert state._strip_ansi("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert state._strip_ansi("\x1b]0;line1\nline2\x07ok") == "ok"
    assert state._strip_ansi("\x1bPline1\nline2\x1b\\ok") == "ok"
    assert state._strip_ansi("\x1bXline1\nline2\x1b\\ok") == "ok"
    assert state._strip_ansi("\x1b^line1\nline2\x1b\\ok") == "ok"
    assert state._strip_ansi("\x1b_line1\nline2\x1b\\ok") == "ok"
    assert state._strip_ansi("\x98line1\nline2\x9cok") == "ok"
    assert state._strip_ansi("\x9eline1\nline2\x9cok") == "ok"
    assert state._strip_ansi("\x9fline1\nline2\x9cok") == "ok"

    # Sanity guard against quadratic regressions on adversarial inputs.
    for payload in (
        "a" * 50_000,
        "a" * 66_000,
        ("\x1b " * 25_000),
        "https://" + "/" * 30_000 + "@" + "a" * 10_000,
    ):
        t0 = time.monotonic()
        state._sanitize_diagnostic(payload)
        assert time.monotonic() - t0 < 1.0


def test_open_dir_nofollow_rejects_raw_parent_traversal():
    for bad in (Path("/example/../etc"), Path("a/../b"), Path("/example\\..\\etc")):
        with pytest.raises(tasks.BrowserTaskError, match="invalid directory path"):
            state._open_dir_nofollow(bad, create=False)


def test_strict_json_loads_prescans_before_calling_json_loads(monkeypatch):
    def forbid_loads(*args, **kwargs):
        raise AssertionError("json.loads must not be called for pre-scan-rejected payloads")

    monkeypatch.setattr(json, "loads", forbid_loads)
    for bad in ("[], " * 100_005, "[" * 65 + "]" * 65, "1" * 4301):
        with pytest.raises(ValueError):
            state._strict_json_loads(bad)


def test_rc_ok_rejects_float_zero_and_validators_reject_subclasses(layout, monkeypatch):
    class StrSub(str):
        pass

    class IntSub(int):
        pass

    assert state._is_positive_int(IntSub(1)) is False
    with pytest.raises(TypeError):
        state._strict_json_loads(StrSub("{}"))
    with pytest.raises(tasks.BrowserTaskError, match="argv"):
        state._run([StrSub(sys.executable), "-c", "pass"])
    with pytest.raises(tasks.BrowserTaskError, match="timeout"):
        state._run([sys.executable, "-c", "pass"], timeout=IntSub(5))

    tracked(layout)

    def float_rc_runner(argv):
        return subprocess.CompletedProcess(argv, 0.0, json.dumps({
            "name": argv[4], "owner": "alice", "state": "running", "on_expire": "notify",
            "reg_id": "a" * 32, "checkpoint": argv[argv.index("--checkpoint") + 1],
            "budget_s": 60,
        }), "")

    t_payload, t_rc = tracked(layout, name="float-rc", notify_owner="alice", runner=float_rc_runner)
    assert t_rc == 1 and t_payload["monitoring"] == "registration-unknown"

    v_runner = Mock(side_effect=[subprocess.CompletedProcess([], 0.0, json.dumps(proof()), "")])
    v_payload, v_rc = state.verify("restrict-prs", directory=layout[1], runner=v_runner, clock=lambda: 1020)
    assert v_rc == 1 and v_payload["state"] == "pending" and v_payload["observation"]["reason"] == "api-unreadable"

    rec_path = layout[1] / "restrict-prs.json"
    record = json.loads(rec_path.read_text(encoding="utf-8"))
    rec_path.write_text(json.dumps({**record, "schema_version": 1}), encoding="utf-8")
    monkeypatch.setattr(state, "_strict_json_loads", lambda raw, **kw: {**record, "schema_version": IntSub(1)})
    with pytest.raises(tasks.BrowserTaskError, match="identity/schema"):
        state._read(rec_path, "restrict-prs")
