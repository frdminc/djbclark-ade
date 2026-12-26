import json
import os
import plistlib
from pathlib import Path
import subprocess
import sys
import textwrap
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_ci_pools as pools  # noqa: E402

CONFIG = tomllib.loads((ROOT / "config/ci-pools.toml").read_text())
FAKE_TOKEN = "private-test-fixture"
CREATED = "2026-12-20T00:00:00Z"
STARTED = "2026-12-20T00:12:00Z"
COMPLETED = "2026-12-20T00:13:00Z"
NOW = "2026-12-20T00:20:00Z"
CHA = "a" * 40
CHB = "b" * 40
CHC = "c" * 40


def workflow():
    return {"id": 4, "run_attempt": 1, "path": ".github/workflows/test.yml", "event": "push",
            "head_branch": "master", "status": "in_progress", "updated_at": NOW}


def raw_job():
    return {"id": 5, "status": "completed", "conclusion": "success", "runner_id": 1,
            "runner_group_name": "GitHub Actions", "created_at": CREATED, "started_at": STARTED,
            "completed_at": COMPLETED}


def job():
    return pools.job_row("frdminc", "frdminc/demo", workflow(), raw_job())


def fake_binary(tmp_path, name, script):
    path = tmp_path / name
    path.write_text(f"#!{sys.executable}\n" + textwrap.dedent(script))
    path.chmod(0o700)
    return path


def test_compute_wait():
    row = job()
    assert row["wait_seconds"] == 720
    assert row["duration_seconds"] == 60
    assert row["runner"] == "hosted"
    assert row["workflow_path"] == ".github/workflows/test.yml"
    skipped = {**raw_job(), "runner_id": None, "conclusion": "skipped"}
    assert pools.job_row("frdminc", "frdminc/demo", workflow(), skipped)["wait_seconds"] is None
    assert pools.runner_type({"runner_group_name": "Default", "labels": ["self-hosted"]}) == "self-hosted"


def test_sample_deduplicates_jobs(tmp_path, monkeypatch):
    end = {**raw_job(), "completed_at": NOW}
    gh = fake_binary(tmp_path, "gh", f"""
        import json, sys
        endpoint = sys.argv[-1].split("?")[0]
        if endpoint == "rate_limit":
            data = {{"resources": {{"core": {{"remaining": 5000}}}}}}
        elif endpoint.endswith("/jobs"):
            data = {{"total_count": 1, "jobs": [{end!r}]}}
        elif endpoint.endswith("/runs"):
            data = {{"total_count": 1, "workflow_runs": [{workflow()!r}]}}
        else:
            data = [{{"full_name": "frdminc/demo"}}]
        print(json.dumps(data))
    """)
    monkeypatch.setenv("ADE_CI_POOLS_GH", str(gh))
    config = {**CONFIG, "pools": {"frdminc": CONFIG["pools"]["frdminc"]}}
    monkeypatch.setattr(pools, "utcnow", lambda: pools.stamp(NOW))
    assert pools.sample(config, tmp_path) == 0
    assert pools.sample(config, tmp_path) == 0
    assert len(pools.read_rows(tmp_path / "samples.jsonl")) == 1
    monkeypatch.setattr(pools, "utcnow", lambda: pools.stamp("2026-12-20T00:25:00Z"))
    assert pools.sample(config, tmp_path) == 0
    assert len(pools.read_rows(tmp_path / "jobs.jsonl")) == 1
    assert len(pools.read_rows(tmp_path / "samples.jsonl")) == 2


def test_append_rows_recovers_incomplete_tail(tmp_path):
    path = tmp_path / "jobs.jsonl"
    path.write_text('{"id":1}\n{"id":')
    assert pools.read_rows(path) == [{"id": 1}]
    pools.append_rows(path, [{"id": 2}])
    assert pools.read_rows(path) == [{"id": 1}, {"id": 2}]
    assert path.stat().st_mode & 0o777 == 0o600


def test_report_thresholds_and_shared_hosted_peak():
    rows = [job(), {**job(), "id": 6, "repo": "frdminc/other"},
            {**job(), "id": 7, "runner": "self-hosted"}]
    config = {**CONFIG, "pools": {**CONFIG["pools"], "frdminc": {"plan_limit": 40}}}
    data = pools.build_report(config, rows, [], pools.stamp(CREATED), pools.stamp(NOW))
    org = data["pools"]["frdminc"]
    assert org["queue_wait_minutes"] == dict.fromkeys(("p50", "p90", "p99", "max"), 12)
    assert org["slow_hours"] == {CREATED: 12}
    assert org["significant_hours"] == org["active_hours"] == 1
    assert org["runner_minutes"] == 3
    assert org["hosted_runner_minutes"] == org["peak_hosted"] == 2
    assert org["plan_limit"] == 40
    assert org["repos"]["frdminc/demo"]["peak_hosted"] == 1
    assert data["verdict"].startswith("Yes")
    config["thresholds"] = {**config["thresholds"], "significant_minutes": 12}
    assert pools.build_report(config, rows, [], pools.stamp(CREATED), pools.stamp(NOW))["verdict"].startswith("No")


@pytest.fixture
def binaries(tmp_path, monkeypatch):
    log = tmp_path / "calls.jsonl"
    gh = fake_binary(tmp_path, "gh", f"""
        import json, sys
        with open({str(log)!r}, "a") as out:
            print(json.dumps(sys.argv[1:]), file=out)
        if sys.argv[1:3] == ["auth", "token"]:
            print({FAKE_TOKEN!r})
        elif sys.argv[-1] == "rate_limit":
            print(json.dumps({{"resources": {{"core": {{"remaining": 5000}}}}}}))
        else:
            print(json.dumps({{"total_count":1,"workflow_runs":[{{"head_branch":"master","head_sha":{CHB!r}}}]}}))
    """)
    git = fake_binary(tmp_path, "git", f"""
        import json, os, sys
        from pathlib import Path
        args = sys.argv[1:]
        scenario = os.environ.get("TEST_CI_SCENARIO")
        with open({str(log)!r}, "a") as out:
            print(json.dumps(args), file=out)
        if args[0] == "init":
            Path(args[-1]).mkdir()
        elif "ls-remote" in args:
            if "--exit-code" in args:
                raise SystemExit(0 if scenario == "recreated" else 2)
            if scenario == "all-fail":
                raise SystemExit(1)
            if scenario != "empty" or "frdminc" in args[-2]:
                print("ref: refs/heads/master\tHEAD")
        elif "for-each-ref" in args:
            upstream = args[-1] == "refs/upstream/"
            ref = args[-1]
            if not upstream and scenario == "empty":
                raise SystemExit(0)
            print(({CHB!r} if upstream else {CHA!r}) + " " + ref + "master")
            print(({CHB!r} if upstream else {CHC!r}) + " " + ref + "split")
            if upstream:
                print({CHB!r} + " " + ref + "new")
            else:
                print({CHA!r} + " " + ref + "deleted")
                print({CHC!r} + " " + ref + "fork-only")
        elif "merge-base" in args:
            ahead = scenario == "ahead" and args[-2:] == [{CHB!r}, {CHC!r}]
            raise SystemExit(0 if ahead or args[-2:] == [{CHA!r}, {CHB!r}] else 1)
        elif "push" in args:
            assert os.environ["ADE_CI_PUSH_TOKEN"] == {FAKE_TOKEN!r}
            assert os.environ["ADE_CI_PUSH_USER"] == "danjcla"
            assert "GITHUB_TOKEN_DANJCLA_CI_MIRROR" not in os.environ
            assert "TEST_CI_UNRELATED_SECRET" not in os.environ
            assert os.environ["GIT_CONFIG_GLOBAL"] == os.devnull
            assert os.environ["GIT_CONFIG_NOSYSTEM"] == "1"
            assert os.environ["GIT_CONFIG_KEY_0"] == "core.hooksPath"
            assert os.environ["GIT_CONFIG_VALUE_0"] == os.devnull
            assert "GIT_CONFIG_PARAMETERS" not in os.environ
            assert args[2:6] == ["-c", "credential.helper=", "-c", "http.followRedirects=false"]
            if scenario == "race" and args[-1] == ":refs/heads/deleted":
                assert "--force-with-lease=refs/heads/deleted:" + {CHA!r} in args
                raise SystemExit(1)
    """)
    broker = fake_binary(tmp_path, "sudo-secretspec", f"""
        import json, os, sys
        args = sys.argv[1:]
        with open({str(log)!r}, "a") as out:
            print(json.dumps(args), file=out)
        assert args[:4] == ["run", "--reason", "authorize CI mirror push", "--"]
        assert args[5] == "--broker-push"
        assert args[6] not in os.environ
        assert "ADE_CI_PUSH_TOKEN" not in os.environ
        mode = os.environ.get("TEST_CI_BROKER", "missing")
        if mode == "denied":
            raise SystemExit(2)
        if mode == "unexpected":
            print("unexpected fixture receipt")
            raise SystemExit(0)
        if mode == "empty":
            os.environ[args[6]] = ""
        if mode == "present":
            os.environ[args[6]] = {FAKE_TOKEN!r}
            os.environ["TEST_CI_UNRELATED_SECRET"] = "unused synthetic fixture"
        os.execv(args[4], args[4:])
    """)
    monkeypatch.setenv("ADE_CI_POOLS_SECRETSPEC", str(broker))
    monkeypatch.setenv("ADE_CI_POOLS_GH", str(gh))
    monkeypatch.setenv("ADE_CI_POOLS_GIT", str(git))
    return log


@pytest.fixture
def sync_command(tmp_path):
    """Prepare a disposable cache and the previous upstream branch receipt."""
    config = tmp_path / "pools.toml"
    original = (ROOT / "config/ci-pools.toml").read_text()
    config.write_text(original.split("repos = ")[0] + 'repos = ["demo"]\n')
    state = tmp_path / "state"
    state.mkdir()
    histories = {"repos": {"demo": {"upstream_refs": ["refs/heads/deleted"]}}}
    (state / "sync.json").write_text(json.dumps(histories))
    command = [str(ROOT / "bin/ade-ci-pools"), "--config", str(config), "--state-dir", str(state),
               "--cache-dir", str(tmp_path / "mirrors"), "sync-forks"]
    return command, state, histories


@pytest.mark.parametrize("apply", [False, True])
def test_sync_pushes_only_safe_refs(binaries, sync_command, apply):
    command, state, histories = sync_command
    result = subprocess.run(command + (["--apply"] if apply else []), capture_output=True, text=True, check=False)
    assert result.returncode == 1  # Diverged branch is skipped.
    assert "skip diverged refs/heads/split" in result.stdout
    assert FAKE_TOKEN not in result.stdout + result.stderr + binaries.read_text()
    argv = [json.loads(line) for line in binaries.read_text().splitlines()]
    pushes = [args for args in argv if "push" in args]
    if apply:
        assert pushes[0][-1] == f"{CHB}:refs/heads/master"
        assert pushes[1][-1] == f"{CHB}:refs/heads/new"
        assert pushes[2][-1] == ":refs/heads/deleted"
        assert [ref for call in pushes for ref in call if ref.startswith("--force")] == [
            f"--force-with-lease=refs/heads/deleted:{CHA}"
        ]
        assert all("--porcelain" in call for call in pushes)
        assert not any("fork-only" in call[-1] for call in pushes)
        assert ["auth", "token", "--hostname", "github.com", "--user", "danjcla"] in argv
        assert "First sync: 1 matching push workflow runs (provisional)" in result.stdout
    else:
        assert not pushes
        assert not any(args[:2] == ["auth", "token"] for args in argv)
        assert json.loads((state / "sync.json").read_text()) == histories


@pytest.mark.parametrize(("scenario", "message", "code"), [
    ("all-fail", "failed: git exited 1", 1),
    ("ahead", "skip ahead refs/heads/split", 1),
    ("recreated", "skip recreated upstream ref refs/heads/deleted", 1),
    ("race", "failed delete refs/heads/deleted", 1),
    ("empty", "create=3", 0),
])
def test_sync_edge_cases(binaries, sync_command, monkeypatch, scenario, message, code):
    command, state, _ = sync_command
    monkeypatch.setenv("TEST_CI_SCENARIO", scenario)
    result = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
    assert result.returncode == code
    assert message in result.stdout
    assert "KeyError" not in result.stderr
    if scenario == "all-fail":
        assert "first" not in json.loads((state / "sync.json").read_text())
    if scenario == "recreated":
        assert ":refs/heads/deleted" not in binaries.read_text()
    if scenario in {"ahead", "race", "recreated"}:
        # A repeat only succeeds if no per-branch operation still fails.
        repeat = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
        assert "skip ahead refs/heads/split" not in repeat.stdout
        assert "skip diverged refs/heads/split" not in repeat.stdout
        assert repeat.returncode == (0 if scenario == "ahead" else 1)


@pytest.mark.parametrize("mode", ["present", "denied"])
def test_mirror_broker_preferred_and_errors_fail_closed(binaries, sync_command, monkeypatch, mode):
    command, state, _ = sync_command
    monkeypatch.setenv("TEST_CI_BROKER", mode)
    monkeypatch.setenv("GITHUB_TOKEN_DANJCLA_CI_MIRROR", "stale fixture value")
    result = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
    calls = [json.loads(line) for line in binaries.read_text().splitlines()]
    assert not any(args[:2] == ["auth", "token"] for args in calls)
    assert FAKE_TOKEN not in result.stdout + result.stderr + binaries.read_text() + (state / "sync.json").read_text()
    if mode == "present":
        assert result.returncode == 1  # Existing diverged fixture.
        assert "Push credential: broker GITHUB_TOKEN_DANJCLA_CI_MIRROR" in result.stdout
        assert any("push" in args for args in calls)
        assert not result.stderr
    else:
        assert result.returncode == 3
        assert "sudo-secretspec exited 2" in result.stderr
        assert not any("push" in args for args in calls)


@pytest.mark.parametrize(("mode", "error"), [
    ("empty", "sudo-secretspec exited 1"),
    ("unexpected", "unexpected mirror credential receipt"),
])
def test_broker_probe_fails_closed(binaries, sync_command, monkeypatch, mode, error):
    command, _, _ = sync_command
    monkeypatch.setenv("TEST_CI_BROKER", mode)
    result = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
    assert result.returncode == 3
    assert error in result.stderr
    assert "unexpected fixture receipt" not in result.stderr
    calls = [json.loads(line) for line in binaries.read_text().splitlines()]
    assert len(calls) == 1
    assert calls[0][0] == "run"


@pytest.mark.parametrize("name", ["PATH", "HOME"])
def test_mirror_secret_rejects_non_token_names(binaries, sync_command, name):
    command, _, _ = sync_command
    config_path = Path(command[2])
    config_path.write_text(config_path.read_text().replace(pools.MIRROR_SECRET, name))
    result = subprocess.run([*command, "--apply"], capture_output=True, text=True, check=False)
    assert result.returncode == 3
    assert "invalid configured mirror secret name" in result.stderr
    assert not binaries.exists()


def test_broker_push_with_empty_token_does_not_exec(tmp_path):
    marker = tmp_path / "push-attempted"
    git = fake_binary(tmp_path, "git", f"""
        from pathlib import Path
        Path({str(marker)!r}).touch()
    """)
    env = {**os.environ, pools.MIRROR_SECRET: ""}
    result = subprocess.run([str(ROOT / "bin/ade-ci-pools"), "--broker-push", pools.MIRROR_SECRET,
                             "danjcla", str(git), "push"],
                            env=env, capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert not marker.exists()
    assert not result.stdout
    assert not result.stderr


def test_password_helper():
    env = {**os.environ, "ADE_CI_PUSH_TOKEN": FAKE_TOKEN, "ADE_CI_PUSH_USER": "danjcla"}
    for kind, expected in (("Username", "danjcla"), ("Password", FAKE_TOKEN), ("Other", None)):
        result = subprocess.run([str(ROOT / "bin/ade-ci-pools"), f"{kind} for 'https://github.com':"],
                                env=env, capture_output=True, text=True, check=False)
        assert result.returncode == int(expected is None)
        assert result.stdout.strip() == (expected or "")
        assert not result.stderr


def test_budget_reserves_probes_and_rotation_converges(tmp_path, monkeypatch, capsys):
    repos = [f"frdminc/repo-{i}" for i in range(6)]
    monkeypatch.setattr(pools, "discover", lambda *args: {"frdminc": repos})
    calls = []

    def respond(argv, **kwargs):
        endpoint = argv[-1].split("?")[0]
        calls.append(endpoint)
        if endpoint == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif endpoint.endswith("/jobs"):
            data = {"total_count": 0, "jobs": []}
        else:
            runs = [workflow()] if endpoint.split("/")[2] == "repo-0" else []
            data = {"total_count": len(runs), "workflow_runs": runs}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "run", respond)
    now = pools.stamp(NOW)
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    config = {**CONFIG, "sample": {**CONFIG["sample"], "max_api_calls": 3, "repos_per_sample": 2}}
    assert pools.sample(config, tmp_path) == 0
    assert "3 runs at normal quota" in capsys.readouterr().out
    samples = pools.read_rows(tmp_path / "samples.jsonl")
    assert samples[0]["budget_limited"]
    data = pools.build_report(config, [], samples, pools.stamp(CREATED), now)
    assert "1/6 repositories" in data["verdict"]
    assert "1 budget-limited samples" in data["verdict"]
    config["sample"]["max_api_calls"] = 4
    for _ in range(2):
        now += pools.timedelta(minutes=5)
        assert pools.sample(config, tmp_path) == 0
    assert len({call for call in calls if call.endswith("/runs")}) == 6
    samples = pools.read_rows(tmp_path / "samples.jsonl")
    assert [sample["api_calls"] for sample in samples] == [3, 4, 3]
    # Preserve both records even when older writers used the same second.
    samples[1]["at"] = samples[0]["at"]
    data = pools.build_report(config, [], samples, pools.stamp(CREATED), now)
    coverage = data["pools"]["frdminc"]["coverage"]
    assert coverage["observed_repos"] == 6
    assert coverage["complete_repos"] == 6


def test_job_page_resumes_after_partial_sample(tmp_path, monkeypatch):
    repo = "frdminc/demo"
    monkeypatch.setattr(pools, "discover", lambda *args: {"frdminc": [repo]})
    now = pools.stamp(NOW)
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    pages = []

    def respond(argv, **kwargs):
        endpoint = argv[-1]
        if endpoint == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif "/jobs?" in endpoint:
            page = int(endpoint.rsplit("=", 1)[-1])
            pages.append(page)
            rows = range(1, 101) if page == 1 else [101]
            data = {"total_count": 101, "jobs": [{**raw_job(), "id": row} for row in rows]}
        else:
            data = {"total_count": 1, "workflow_runs": [{**workflow(), "status": "completed"}]}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "run", respond)
    config = {**CONFIG, "sample": {**CONFIG["sample"], "max_api_calls": 3}}
    assert pools.sample(config, tmp_path) == 0
    now += pools.timedelta(minutes=5)
    assert pools.sample(config, tmp_path) == 0
    assert pages == [1, 2]
    assert len(pools.read_rows(tmp_path / "jobs.jsonl")) == 101
    first, second = pools.read_rows(tmp_path / "samples.jsonl")
    assert first["budget_limited"]
    assert second["repos"][0]["complete"]


def test_sustained_busy_repos_catch_up_under_api_budget(tmp_path, monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    origin = pools.stamp(NOW)
    now = origin
    end = origin + pools.timedelta(hours=10)
    inventory = {pool: [f"{pool}/repo-{index:03}" for index in range(size)]
                 for pool, size in (("frdminc", 150), ("danjcla", 7))}
    rates = dict(zip(inventory["frdminc"][::20], (84, 36, 29, 18), strict=False))
    rates[inventory["danjcla"][0]] = 27
    runs = {}
    by_id = {}
    for repo, rate in rates.items():
        repo_runs = []
        for index in range(-2 * rate, 10 * rate):
            created = origin + pools.timedelta(seconds=index * 3600 // rate)
            run_id = len(by_id) + 1
            by_id[run_id] = created
            repo_runs.append({**workflow(), "id": run_id, "status": "completed",
                              "created_at": pools.iso(created), "updated_at": pools.iso(created)})
        runs[repo] = list(reversed(repo_runs))

    def respond(argv, **kwargs):
        endpoint = urlsplit(argv[-1])
        args = parse_qs(endpoint.query)
        if endpoint.path == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif endpoint.path.endswith("/jobs"):
            run_id = int(endpoint.path.split("/")[-4])
            created = by_id[run_id]
            data = {"total_count": 1, "jobs": [{**raw_job(), "id": run_id,
                    "created_at": pools.iso(created), "started_at": pools.iso(created),
                    "completed_at": pools.iso(created)}]}
        else:
            repo = "/".join(endpoint.path.split("/")[1:3])
            lower, upper = map(pools.stamp, args["created"][0].split(".."))
            rows = [row for row in runs.get(repo, [])
                    if lower <= pools.stamp(row["created_at"]) <= min(now, upper)]
            offset = (int(args["page"][0]) - 1) * 100
            data = {"total_count": len(rows), "workflow_runs": rows[offset:offset + 100]}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "discover", lambda *args: inventory)
    monkeypatch.setattr(pools, "run", respond)
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    for _ in range(120):
        assert pools.sample(CONFIG, tmp_path) == 0
        now += pools.timedelta(minutes=5)
    cursor = pools.load_json(tmp_path / "sample-cursor.json", {})
    busy = inventory["frdminc"][0]
    assert pools.stamp(cursor["repos"][busy]["complete_at"]) >= end - pools.timedelta(minutes=50)
    # Allow one sweep of normal observation lag, then demand all mature jobs.
    jobs = {row["id"] for row in pools.read_rows(tmp_path / "jobs.jsonl")}
    mature = {row["id"] for rows in runs.values() for row in rows
              if origin <= pools.stamp(row["created_at"]) < end - pools.timedelta(minutes=50)}
    assert mature <= jobs
    for _ in range(10):
        assert pools.sample(CONFIG, tmp_path) == 0
        now += pools.timedelta(minutes=5)
    jobs = {row["id"] for row in pools.read_rows(tmp_path / "jobs.jsonl")}
    assert {run_id for run_id, created in by_id.items() if origin <= created < end} <= jobs
    assert max(row["api_calls"] for row in pools.read_rows(tmp_path / "samples.jsonl")) <= 60


def test_discovery_recovers_late_run_and_rerun_after_window_closed(tmp_path, monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    origin = pools.stamp(NOW)
    now = origin
    repo = "frdminc/demo"
    prior = {**workflow(), "status": "completed", "created_at": pools.iso(origin - pools.timedelta(minutes=25))}
    late = {**prior, "id": 6, "created_at": pools.iso(origin - pools.timedelta(minutes=5))}
    fetched = []

    def respond(argv, **kwargs):
        endpoint = urlsplit(argv[-1])
        if endpoint.path == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif endpoint.path.endswith("/jobs"):
            run_id, attempt = map(int, endpoint.path.split("/")[-4:-1:2])
            fetched.append((run_id, attempt))
            data = {"total_count": 1, "jobs": [{**raw_job(), "id": 10 * run_id + attempt}]}
        else:
            start, end = map(pools.stamp, parse_qs(endpoint.query)["created"][0].split(".."))
            visible = [prior] if now == origin else [{**prior, "run_attempt": 2}, late]
            rows = [row for row in visible if start <= pools.stamp(row["created_at"]) <= end]
            data = {"total_count": len(rows), "workflow_runs": rows}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "discover", lambda *args: {"frdminc": [repo]})
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    monkeypatch.setattr(pools, "run", respond)
    for _ in range(3):
        assert pools.sample(CONFIG, tmp_path) == 0
        now += pools.timedelta(minutes=5)
    assert fetched == [(4, 1), (4, 2), (6, 1)]
    assert {row["id"] for row in pools.read_rows(tmp_path / "jobs.jsonl")} == {41, 42, 61}


@pytest.mark.parametrize("status", [404, 403])
def test_pending_run_http_errors(tmp_path, monkeypatch, status):
    repo = "frdminc/demo"
    now = pools.stamp(NOW)
    failed = False

    def respond(argv, **kwargs):
        endpoint = argv[-1].split("?")[0]
        if endpoint == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif endpoint.endswith("/jobs") and failed:
            return subprocess.CompletedProcess(argv, 1, "", f"gh: Request failed (HTTP {status})\n")
        else:
            data = {"total_count": 1, "workflow_runs": [workflow()]}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "discover", lambda *args: {"frdminc": [repo]})
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    monkeypatch.setattr(pools, "run", respond)
    config = {**CONFIG, "sample": {**CONFIG["sample"], "max_api_calls": 2}}
    assert pools.sample(config, tmp_path) == 0
    now += pools.timedelta(minutes=5)
    failed = True
    config["sample"]["max_api_calls"] = 3
    assert pools.sample(config, tmp_path) == int(status != 404)
    record = pools.read_rows(tmp_path / "samples.jsonl")[-1]
    entry = pools.load_json(tmp_path / "sample-cursor.json", {})["repos"][repo]
    assert record["deleted_runs"] == int(status == 404)
    assert bool(record["errors"]) == bool(entry["pending_runs"]) == (status != 404)
    assert bool(entry.get("complete_at")) == (status == 404)
    if status == 404:
        now += pools.timedelta(minutes=5)
        assert pools.sample(config, tmp_path) == 0
        assert pools.read_rows(tmp_path / "samples.jsonl")[-1]["deleted_runs"] == 0


@pytest.mark.parametrize("mode", ["listing_404", "metadata_404", "metadata_ok"])
def test_pending_detail_404_checks_repository_access(tmp_path, monkeypatch, mode):
    repo = "frdminc/demo"
    repos = [repo]
    now = pools.stamp(NOW)
    pending = False
    calls = []

    def respond(argv, **kwargs):
        endpoint = argv[-1].split("?")[0]
        calls.append(endpoint)
        if endpoint == "rate_limit":
            data = {"resources": {"core": {"remaining": 5000}}}
        elif endpoint == f"repos/{repo}" and mode == "metadata_ok":
            data = {"full_name": repo}
        elif pending and (endpoint in {f"repos/{repo}", f"repos/{repo}/actions/runs/4/attempts/1/jobs"}
                          or (endpoint == f"repos/{repo}/actions/runs" and mode == "listing_404")):
            return subprocess.CompletedProcess(argv, 1, "", "gh: Not Found (HTTP 404)\n")
        elif endpoint == f"repos/{repo}/actions/runs":
            data = {"total_count": 1, "workflow_runs": [workflow()]}
        else:
            assert endpoint == "repos/frdminc/other/actions/runs"
            data = {"total_count": 0, "workflow_runs": []}
        return subprocess.CompletedProcess(argv, 0, json.dumps(data))

    monkeypatch.setattr(pools, "discover", lambda *args: {"frdminc": repos})
    monkeypatch.setattr(pools, "utcnow", lambda: now)
    monkeypatch.setattr(pools, "run", respond)
    config = {**CONFIG, "sample": {**CONFIG["sample"], "max_api_calls": 2, "repos_per_sample": 1}}
    assert pools.sample(config, tmp_path) == 0
    now += pools.timedelta(minutes=5)
    pending = True
    if mode != "listing_404":
        repos.append("frdminc/other")  # Takes the only discovery slot.
    config["sample"]["max_api_calls"] = 5
    assert pools.sample(config, tmp_path) == int(mode != "metadata_ok")
    record = pools.read_rows(tmp_path / "samples.jsonl")[-1]
    entry = pools.load_json(tmp_path / "sample-cursor.json", {})["repos"][repo]
    assert record["deleted_runs"] == int(mode == "metadata_ok")
    assert bool(record["errors"]) == bool(entry["pending_runs"]) == (mode != "metadata_ok")
    assert (f"repos/{repo}" in calls) == (mode != "listing_404")


def test_opt_in_schedule_matches_config():
    catalog = tomllib.loads((ROOT / "config/ade.toml").read_text())
    cadence = CONFIG["sync"]["cadence_seconds"]
    for name, args in (("sample", ["sample"]), ("sync", ["sync-forks", "--apply"])):
        job_spec, = [job for job in catalog["install"]["jobs"] if job["name"] == f"ade-ci-pools-{name}"]
        assert not job_spec["chosen"]
        assert job_spec["platforms"] == ["linux"]
        assert job_spec["schedule"] == f"StartInterval {cadence}"
        plist = plistlib.loads((ROOT / job_spec["plist"]).read_bytes())
        assert plist["StartInterval"] == cadence
        assert plist["ProgramArguments"][-len(args):] == args


# ---------------------------------------------------------------------------
# Hardening tests (JSON, I/O & locks, macOS aliases, env, subprocess, HTTP,
# regexes, strict types, sanitizer probes & 50k timings)
# ---------------------------------------------------------------------------


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _make_50k(unit: str) -> str:
    return (unit * ((50_000 // len(unit)) + 1))[:50_000]


def test_json_preparse_gate_blocks_bombs_with_zero_loads(monkeypatch):
    calls = 0
    real_loads = pools.json.loads

    def spy(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(pools.json, "loads", spy)

    bad_payloads = [
        "[" * 50_000 + "]" * 50_000,
        "{" * 50_000,
        '{"a":' * 50_000,
        "[" * 200 + "]" * 200,
        "1" * 4301,
        "0." + "1" * 4300,
        '"\\ud800"',
        '"\\udc00"',
        '"\\ud800\\u0041"',
        '"\ud800"',
        '"\\x41"',
        '"' + "\\n" * 100_001 + '"',
        "NaN",
        "Infinity",
        "-Infinity",
        "[1,]",
        '{"a": 1,}',
        _StrSub('{"a": 1}'),
    ]
    for payload in bad_payloads:
        with pytest.raises(ValueError):
            pools._parse_json(payload)
    with pytest.raises(ValueError):
        pools._parse_json("[" + "1," * 10 + "1]", max_nodes=5)
    with pytest.raises(ValueError):
        pools._parse_json('{"k": "' + "a" * 64 + '"}', max_chars=32)
    assert calls == 0


def test_json_strict_hooks_and_valid_cases():
    assert pools._parse_json('"\\ud83d\\ude00"') == "😀"
    assert isinstance(pools._parse_json("[" * 64 + "]" * 64), list)
    assert pools._parse_json("1" * 4300) == int("1" * 4300)
    with pytest.raises(ValueError, match="duplicate"):
        pools._parse_json('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="duplicate"):
        pools._parse_json('{"\\u0061": 1, "a": 2}')
    with pytest.raises(ValueError, match="non-finite"):
        pools._parse_json("1e400")
    with pytest.raises(ValueError, match="constant"):
        pools._reject_json_constant("NaN")
    with pytest.raises(ValueError, match="digit limit"):
        pools._parse_json_int("9" * 4301)


def test_json_sites_use_preparse_and_strict_newline_splitting(tmp_path, monkeypatch):
    calls = 0
    real_loads = pools.json.loads

    def spy(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(pools.json, "loads", spy)

    bomb = "[" * 200 + "]" * 200
    bomb_json = tmp_path / "bomb.json"
    bomb_json.write_text(bomb, encoding="utf-8")
    with pytest.raises(ValueError):
        pools.load_json(bomb_json, {})

    bomb_jsonl = tmp_path / "bomb.jsonl"
    bomb_jsonl.write_text(bomb + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        pools.read_rows(bomb_jsonl)

    gh = pools.GitHub(5, 0)
    monkeypatch.setattr(
        pools, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, bomb, "")
    )
    with pytest.raises(ValueError):
        gh.request("rate_limit")
    assert calls == 0

    rows_path = tmp_path / "rows.jsonl"
    rows_path.write_text('{"k":"a\u2028b"}\n{"k":"c\x85d"}\n{"partial":', encoding="utf-8")
    assert pools.read_rows(rows_path) == [{"k": "a\u2028b"}, {"k": "c\x85d"}]


def test_io_locking_atomic_writes_and_symlink_guards(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()

    # Symlink file rejected by load_json, read_rows, atomic_lines, append_rows, lock.
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = state / "link.json"
    link.symlink_to(target)
    with pytest.raises(OSError):
        pools.load_json(link, {})
    with pytest.raises(OSError):
        pools.read_rows(link)
    with pytest.raises(OSError):
        pools.atomic_lines(link, [{"a": 1}])
    with pytest.raises(OSError):
        pools.append_rows(link, [{"a": 1}])
    with pytest.raises(OSError):
        with pools.lock(state, "link.json"):
            pass

    # Symlink directory rejected.
    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(state)
    with pytest.raises(OSError):
        pools._open_dir_walk(sym_dir)
    with pytest.raises(OSError):
        pools._open_dir_walk(state / ".." / "state")

    # FIFO rejected on read, append, and lock.
    fifo = state / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        pools._read_file_text_nofollow(fifo)
    with pytest.raises(OSError):
        pools.append_rows(fifo, [{"a": 1}])
    with pytest.raises(OSError):
        with pools.lock(state, "pipe"):
            pass

    # Atomic write orders fchmod(0o600) before fsync(fd) and tolerates specific dir fsync errnos.
    events = []
    real_fchmod = pools.os.fchmod
    real_fsync = pools.os.fsync

    def track_fchmod(fd, mode):
        events.append(("fchmod", mode))
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        events.append(("fsync", fd))
        return real_fsync(fd)

    monkeypatch.setattr(pools.os, "fchmod", track_fchmod)
    monkeypatch.setattr(pools.os, "fsync", track_fsync)
    out_file = state / "cursor.json"
    pools.atomic_lines(out_file, [{"ok": True}])
    assert out_file.stat().st_mode & 0o777 == 0o600
    fchmod_idx = next(i for i, e in enumerate(events) if e[0] == "fchmod")
    first_fsync_idx = next(i for i, e in enumerate(events) if e[0] == "fsync")
    assert events[fchmod_idx][1] == 0o600
    assert fchmod_idx < first_fsync_idx

    import errno as _errno

    for code in (_errno.EINVAL, _errno.EROFS, _errno.ENOTSUP, getattr(_errno, "EOPNOTSUPP", _errno.ENOTSUP)):
        monkeypatch.setattr(pools.os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "fs")))
        pools._fsync_dir_fd(0)
    monkeypatch.setattr(pools.os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError(_errno.EIO, "io")))
    with pytest.raises(OSError):
        pools._fsync_dir_fd(0)
    monkeypatch.setattr(pools.os, "fsync", real_fsync)

    # Temp cleanup on os.replace failure leaves no temp files.
    def fail_replace(*_a, **_kw):
        raise OSError(_errno.EIO, "boom")

    monkeypatch.setattr(pools.os, "replace", fail_replace)
    with pytest.raises(OSError):
        pools.atomic_lines(out_file, [{"ok": False}])
    assert [p.name for p in state.iterdir() if p.name.endswith(".tmp")] == []

    # Safe unlink refuses symlink and mismatched identity.
    dir_fd = pools._open_dir_walk(state)
    try:
        with pytest.raises(OSError):
            pools._safe_unlink_in_dir(dir_fd, "link.json")
        pools._safe_unlink_in_dir(dir_fd, "cursor.json", expected_dev_ino=(0, 0))
        assert out_file.exists()
    finally:
        os.close(dir_fd)

    # Lock creates 0o600 file and holds it cleanly.
    with pools.lock(state, "telemetry.lock"):
        assert (state / "telemetry.lock").stat().st_mode & 0o777 == 0o600


def test_macos_root_alias_helper_and_guards(monkeypatch):
    import errno as _errno
    import stat as _stat
    from types import SimpleNamespace

    def make_st(mode, uid=0):
        return SimpleNamespace(st_mode=mode, st_uid=uid)

    def run_alias(
        *,
        part="var",
        target=None,
        link_mode=_stat.S_IFLNK | 0o755,
        link_uid=0,
        priv_mode=_stat.S_IFDIR | 0o755,
        priv_uid=0,
        part_mode=_stat.S_IFDIR | 0o755,
        part_uid=0,
        platform="darwin",
    ):
        opened_flags = []
        closed = []
        fd_stats = {10: make_st(_stat.S_IFDIR | 0o755), 20: make_st(priv_mode, priv_uid), 30: make_st(part_mode, part_uid)}

        def fake_open(name, flags, dir_fd=None):
            opened_flags.append((name, flags, dir_fd))
            assert flags & os.O_NOFOLLOW
            if name == "/":
                return 10
            if dir_fd == 10 and name in ("var", "tmp", "etc", "opt"):
                raise OSError(_errno.ELOOP, "symlink")
            if dir_fd == 10 and name == "private":
                return 20
            if dir_fd == 20 and name == part:
                return 30
            raise OSError(_errno.ENOENT, name)

        def fake_lstat(name, dir_fd=None):
            assert dir_fd == 10 and name == part
            return make_st(link_mode, link_uid)

        def fake_readlink(name, dir_fd=None):
            assert dir_fd == 10 and name == part
            return target if target is not None else f"private/{part}"

        real_platform = pools.sys.platform
        real_open = pools.os.open
        real_lstat = pools.os.lstat
        real_readlink = pools.os.readlink
        real_fstat = pools.os.fstat
        real_close = pools.os.close
        pools.sys.platform = platform
        pools.os.open = fake_open
        pools.os.lstat = fake_lstat
        pools.os.readlink = fake_readlink
        pools.os.fstat = lambda fd: fd_stats[fd]
        pools.os.close = lambda fd: closed.append(fd)
        try:
            fd = pools._open_dir_walk(Path(f"/{part}"))
            closed.append(fd)
        finally:
            pools.sys.platform = real_platform
            pools.os.open = real_open
            pools.os.lstat = real_lstat
            pools.os.readlink = real_readlink
            pools.os.fstat = real_fstat
            pools.os.close = real_close
        return opened_flags, closed

    for part, pmode in (("var", _stat.S_IFDIR | 0o755), ("etc", _stat.S_IFDIR | 0o755), ("tmp", _stat.S_IFDIR | 0o1777)):
        for tgt in (f"private/{part}", f"/private/{part}"):
            flags, _ = run_alias(part=part, target=tgt, part_mode=pmode)
            assert all(f & os.O_NOFOLLOW for _, f, _ in flags)
            assert [n for n, _, _ in flags] == ["/", part, "private", part]

    # Reject non-allowlisted name, Linux platform, bad owner/mode/target/sticky.
    with pytest.raises(OSError):
        run_alias(part="opt", target="private/opt")
    with pytest.raises(OSError):
        run_alias(part="var", platform="linux")
    with pytest.raises(OSError):
        run_alias(part="var", link_mode=_stat.S_IFDIR | 0o755)
    with pytest.raises(OSError):
        run_alias(part="var", link_uid=501)
    with pytest.raises(OSError):
        run_alias(part="var", target="/evil/var")
    with pytest.raises(OSError):
        run_alias(part="var", priv_mode=_stat.S_IFDIR | 0o777)
    with pytest.raises(OSError):
        run_alias(part="var", priv_uid=501)
    with pytest.raises(OSError):
        run_alias(part="tmp", part_mode=_stat.S_IFDIR | 0o755)
    with pytest.raises(OSError):
        run_alias(part="tmp", part_mode=_stat.S_IFDIR | 0o777)
    with pytest.raises(OSError):
        run_alias(part="var", part_mode=_stat.S_IFDIR | 0o1777)
    with pytest.raises(OSError):
        run_alias(part="etc", part_mode=_stat.S_IFDIR | 0o775)


def test_env_validation_and_home_fallback(monkeypatch):
    # Absent HOME falls back to pwd entry.
    monkeypatch.setattr(pools.os, "environ", {})
    assert pools._validated_home().is_absolute()

    # Present-invalid HOME fails closed (dict replacement preserves StrSub and NUL).
    for bad in (
        "",
        _StrSub("/tmp/home"),
        "relative/home",
        "/tmp/../home",
        "/tmp/a\nb",
        "/tmp/a\x00b",
        "/tmp/a\x85b",
        "/tmp/a\ud800b",
        "/tmp/a\u202eb",
        "/tmp/a\ufeffb",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\u200bb",
    ):
        monkeypatch.setattr(pools.os, "environ", {"HOME": bad})
        with pytest.raises(pools.CommandError):
            pools._validated_home()

    # CLI exits 3 when default state-dir uses invalid HOME.
    monkeypatch.setattr(pools.os, "environ", {"HOME": "relative/home"})
    assert pools.main(["report"]) == 3

    # Binary overrides.
    monkeypatch.setattr(pools.os, "environ", {})
    assert pools._validated_env_binary("ADE_CI_POOLS_GH", "gh") == "gh"
    monkeypatch.setattr(pools.os, "environ", {"ADE_CI_POOLS_GH": "/usr/bin/gh"})
    assert pools._validated_env_binary("ADE_CI_POOLS_GH", "gh") == "/usr/bin/gh"
    for bad in ("", _StrSub("gh"), "rel/gh", "/tmp/../gh", "-x", "gh\n", "gh\u202e", "gh\u200b", ".", ".."):
        monkeypatch.setattr(pools.os, "environ", {"ADE_CI_POOLS_GH": bad})
        with pytest.raises(pools.CommandError):
            pools._validated_env_binary("ADE_CI_POOLS_GH", "gh")

    # Env map rejects non-dict, StrSub keys/values, invalid key chars.
    with pytest.raises(ValueError):
        pools._validated_env_map([("A", "1")])
    for bad_env in ({_StrSub("A"): "1"}, {"A": _StrSub("1")}, {"": "1"}, {"A=B": "1"}, {"A": "x\x00y"}):
        with pytest.raises(ValueError):
            pools._validated_env_map(bad_env)


def test_timeout_http_url_and_bounded_subprocess(tmp_path, monkeypatch):
    for bad in (True, False, _IntSub(5), _FloatSub(5.0), float("nan"), float("inf"), float("-inf"),
                0, 0.0, -1, 10**400, "5", None, 4000.0):
        with pytest.raises(ValueError):
            pools._validate_timeout(bad)
    assert pools._validate_timeout(1) == 1.0
    assert pools._validate_timeout(0.25) == 0.25

    good_url = "https://github.com/frdminc/demo.git"
    assert pools._validate_https_url(good_url) == good_url
    for bad_url in (
        "http://github.com/frdminc/demo.git",
        "file:///tmp/repo.git",
        _join("https", "://", "u:p", "@", "github.com/frdminc/demo.git"),
        "https://evil.test/frdminc/demo.git",
        "https://github.com:8443/frdminc/demo.git",
        "https://github.com/frdminc/demo.git#frag",
        "https://github.com/frdminc/demo.git?q=1",
        "https://github.com/frdminc\\demo.git",
        "https://github.com/frdminc/demo.git\n",
    ):
        with pytest.raises(pools.CommandError):
            pools._validate_https_url(bad_url)

    assert pools._validate_api_endpoint(
        "repos/frdminc/demo/actions/runs?created=2026-12-20T00%3A00%3A00Z..2026-12-20T00%3A20%3A00Z&per_page=100&page=1"
    )
    for bad_ep in ("/repos/a/b", "https://api.github.com/x", "a/b#c", "a/../b", "a@b/c", "a\nb"):
        with pytest.raises(pools.CommandError):
            pools._validate_api_endpoint(bad_ep)

    # Bounded Popen byte cap kills and reaps.
    spam = [sys.executable, "-c", "import sys; sys.stdout.write('a'*200); sys.stderr.write('b'*200)"]
    with pytest.raises(pools.CommandError, match="output exceeded limit"):
        pools.run(spam, max_bytes=128, timeout=5)

    # Bounded Popen kills process group on timeout even with grandchild.
    pid_file = tmp_path / "grandchild.pid"
    spawn = [
        sys.executable,
        "-c",
        (
            "import subprocess, sys, time; "
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            f"open({str(pid_file)!r}, 'w').write(str(p.pid)); time.sleep(30)"
        ),
    ]
    with pytest.raises(pools.CommandError, match="timed out"):
        pools.run(spawn, timeout=0.4)
    if pid_file.exists():
        gpid = int(pid_file.read_text().strip())
        # Give OS a brief moment to reap SIGKILLed grandchild.
        import time as _time

        for _ in range(20):
            try:
                os.kill(gpid, 0)
            except ProcessLookupError:
                break
            _time.sleep(0.05)

    # Explicit stdout/stderr None check without assert.
    class _NullPipeProc:
        pid = 999999
        stdout = None
        stderr = None

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(pools.subprocess, "Popen", lambda *a, **kw: _NullPipeProc())
    with pytest.raises(pools.CommandError, match="pipes unavailable"):
        pools.run(["echo", "hi"])


def test_mirror_redirects_disabled_and_symlink_rejected(tmp_path, monkeypatch):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(argv)
        if "ls-remote" in argv:
            return subprocess.CompletedProcess(argv, 0, "ref: refs/heads/master\tHEAD\n", "")
        if "for-each-ref" in argv:
            return subprocess.CompletedProcess(argv, 0, f"{CHA} refs/upstream/master\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    mirror_dir = tmp_path / "mirror.git"
    mirror_dir.mkdir()
    monkeypatch.setattr(pools, "run", fake_run)
    mirror = pools.GitMirror(mirror_dir, filtered=False)
    mirror.fetch("https://github.com/frdminc/demo.git", "upstream")
    mirror.absent("https://github.com/frdminc/demo.git", "refs/heads/x")
    ls_calls = [c for c in seen if "ls-remote" in c]
    fetch_calls = [c for c in seen if "fetch" in c]
    assert all("http.followRedirects=false" in c for c in ls_calls + fetch_calls)

    sym_mirror = tmp_path / "sym.git"
    sym_mirror.symlink_to(mirror_dir)
    with pytest.raises(pools.CommandError, match="non-symlink"):
        pools.GitMirror(sym_mirror, filtered=False)


def test_regex_50k_strict_lines_and_exact_types(tmp_path, monkeypatch):
    import time as _time

    inputs = [
        (pools.SHA, "a" * 50_000),
        (pools.SECRET_NAME, "GITHUB_TOKEN_" + "A" * 50_000 + "!"),
        (pools.NAME, "a" * 50_000 + "!"),
        (pools.HOSTED_LABEL, "ubuntu-" + "1" * 50_000 + "!"),
    ]
    for pat, txt in inputs:
        t0 = _time.perf_counter()
        assert pat.fullmatch(txt) is None
        assert _time.perf_counter() - t0 < 0.1

    t0 = _time.perf_counter()
    assert not pools._is_http_404_stderr("gh: " + "a" * 50_000)
    assert _time.perf_counter() - t0 < 0.1
    assert pools._is_http_404_stderr("gh: Not Found (HTTP 404)\n")
    assert not pools._is_http_404_stderr("gh: a\nb (HTTP 404)\n")

    assert pools._split_lines_strict("a\u2028b\nc\x85d\re\n") == ["a\u2028b", "c\x85d\re"]

    gh = pools.GitHub(5, 0)
    for bad_rem in (True, _IntSub(100), 100.0):
        monkeypatch.setattr(
            gh,
            "request",
            lambda _ep, r=bad_rem: {"resources": {"core": {"remaining": r}}},
        )
        with pytest.raises(pools.CommandError):
            gh.check_quota()

    with pytest.raises(ValueError):
        pools.stamp(_StrSub(NOW))

    assert pools.runner_type({"runner_group_name": _StrSub("GitHub Actions"), "labels": [_StrSub("ubuntu-latest")]}) == "unknown"

    cfg = {
        **CONFIG,
        "sample": {**CONFIG["sample"], "repos_per_sample": True},
    }
    with pytest.raises(ValueError):
        pools.sample(cfg, tmp_path / "invalid-cfg")


def test_sanitizer_46_secret_22_ansi_7_preservation_and_idempotency():
    s = pools._sanitize_text
    ex = _join("EX", "ID1")
    ak_tok = _join("AK", "IA") + "ABCDEFGHIJKLMNOP"
    as_tok = _join("AS", "IA") + "0123456789ABCDEF"
    gh_tok = _join("gh", "p_") + "1234567890abcdef"
    pat_tok = _join("github", "_pat_") + "1234567890abcdef"
    pem_hdr = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    pem_ftr = _join("-----", "EN", "D ", "PRIV", "ATE KEY", "-----")
    pem_46 = _join("KEY", "BODY", "46", "SAMPLE", "S1")
    pem_47 = _join("KEY", "BODY", "47", "SAMPLE", "S1")
    basic_32 = _join("dXNl", "cjpz", "ZWMz", "Mg==")
    basic_42 = _join("dXNl", "cjpz", "ZWM0", "Mg==")

    secret_probes = [
        (_join("https", "://", "u1:SEC01", "@", "example.test/p"), "SEC01"),
        (_join("https", "://", "u1:SEC02,a;b", "@", "example.test/p"), "SEC02"),
        (_join("https", "://", "u1:SEC03", "@", "example.test/,", "https", "://", "u2:SEC04", "@", "evil.test/"), "SEC03"),
        (_join("https", "://", "u1:SEC03", "@", "example.test/,", "https", "://", "u2:SEC04", "@", "evil.test/"), "SEC04"),
        (_join("https", "://", "u1:SEC05", "@", "example.test/;", "https", "://", "u2:SEC06", "@", "evil.test/"), "SEC06"),
        (_join("https", "://", "u1:SEC07", "@", "example.test/,", "go_http", "://", "u2:SEC08", "@", "evil.test/"), "SEC08"),
        (_join("go_custom", "://", "u:SEC09", "@", "evil.test/p"), "SEC09"),
        (_join("https", "://", "example.test/r?x=", "https", "://", "u:SEC10", "@", "evil.test/"), "SEC10"),
        (_join("https", "://", "u:", "http", "://", "SEC11", "@", "evil.test/"), "SEC11"),
        (_join("u:SEC12", "@", "s/w", "@", "evil.test/p"), "SEC12"),
        (_join("u:SEC13", "@", "s.test/w", "@", "evil.test/p"), "SEC13"),
        (_join("https", "://", "u:SEC14", "@", "s/w", "@", "evil.test/p"), "SEC14"),
        (_join("https", "://", "u:SEC15", "@", "s.test/w", "@", "evil.test/p"), "SEC15"),
        (_join("alice/", ex, "@", "evil.test"), ex),
        (_join("usr16:/", "@", "example.test"), "usr16"),
        (_join("usr17://", "@", "example.test"), "usr17"),
        (_join("https", "://", "usr18://", "@", "example.test"), "usr18"),
        (_join("https", "://", "example.test/app;", "jsess", "ionid=", "SEC19", "/home"), "SEC19"),
        (_join("https", "://", "example.test/app;", "php", "sessid=", "SEC20"), "SEC20"),
        (_join("https", "://", "example.test/app;", "JSESS", "IONID=", "SEC21", ";sort=asc"), "SEC21"),
        (_join("?acc", "ess%255F", "tok", "en=", "SEC22", "&page=2"), "SEC22"),
        (_join("?next=", "https", "%3A%2F%2F", "u%3A", "SEC23", "%40evil.test%2Fp"), "SEC23"),
        (_join("?next=", "https", "%253A%252F%252F", "evil.test%252F%253F", "tok", "en%253D", "SEC24"), "SEC24"),
        (_join("https", "://", "example.test/p%2523", "tok", "en%253D", "SEC25"), "SEC25"),
        (_join("https", "://", "example.test/p%2523a%253D1%2526", "tok", "en%253D", "SEC26"), "SEC26"),
        (_join("?tok", "en=", "SEC27", "&page=2"), "SEC27"),
        (_join("#acc", "ess_", "tok", "en=", "SEC28"), "SEC28"),
        (_join("pass", "word", "=", "SEC29"), "SEC29"),
        (_join("Author", "ization: q"), ": q"),
        (_join("Author", "ization: z9x"), "z9x"),
        (_join("Author", "ization: ", "Bear", "er SEC31"), "SEC31"),
        (_join("Author", "ization: ", "Bas", "ic ", basic_32), basic_32),
        (_join("Author", "ization: CustomScheme SEC33"), "SEC33"),
        (_join("Author", "ization: \"quoted \\\"SEC34\\\" val\""), "SEC34"),
        (_join("{\"", "Author", "ization\": \"", "Bear", "er \\\"SEC35\\\"\", \"ok\": 1}"), "SEC35"),
        (_join("Author", "ization: ", "Dig", "est username=\"u\", ", "resp", "onse=\"SEC36\""), "SEC36"),
        (_join("Author", "ization: ", "Ha", "wk id=\"1\", ts=\"2\", mac=\"SEC37\""), "SEC37"),
        (_join("Author", "ization: ", "AWS4", "-HMAC-SHA256 ", "Cred", "ential=", ex, "/d/", "aws4", "_request, ", "Sign", "ature=SEC38"), "SEC38"),
        (_join("Proxy-Author", "ization: ", "Bear", "er SEC39"), "SEC39"),
        (_join("Proxy-Author", "ization: ", "Dig", "est username=\"u\", ", "resp", "onse=\"SEC40\""), "SEC40"),
        (_join("Bear", "er SEC41"), "SEC41"),
        (_join("Bas", "ic ", basic_42), basic_42),
        (_join("Dig", "est username=\"u\", ", "resp", "onse=\"SEC43\""), "SEC43"),
        (_join("Ha", "wk id=\"1\", mac=\"SEC44\""), "SEC44"),
        (_join("AWS4", "-HMAC-SHA256 ", "Cred", "ential=", ex, "/d/", "aws4", "_request, ", "Sign", "ature=SEC45"), "SEC45"),
        (_join(pem_hdr, "\n", pem_46, "\n", pem_ftr), "KEYBODY46"),
    ]
    assert len(secret_probes) == 46
    for raw, banned in secret_probes:
        out = s(raw)
        idem = s(out)
        assert banned not in out, f"leak in {raw!r} -> {out!r}"
        assert idem == out, f"not idempotent: {out!r} vs {idem!r}"
        assert "]]" not in idem or "]]" in raw

    # Extra bare PEM & key prefix checks.
    assert "KEYBODY47" not in s(_join(pem_hdr, "\n", pem_47, "\nnext"))
    assert ak_tok not in s(f"key {ak_tok}")
    assert as_tok not in s(f"key {as_tok}")
    assert gh_tok not in s(f"tok {gh_tok}")
    assert pat_tok not in s(f"tok {pat_tok}")

    scheme_rel_probes = [
        (_join("https", "://", "a.example.test/r?x=", "//", "u:", "TOK48", "@", "evil.example.test/p"), "TOK48"),
        (_join("?next=", "//", "u:", "TOK49", "@", "evil.example.test/p"), "TOK49"),
        (_join("?x=", "//", "u:", "TOK50", "@", "evil.example.test/p"), "TOK50"),
        (_join("https", "://", "a.example.test/r?x=", "//", "u:", "TOK51", "@", "evil/p"), "TOK51"),
        (_join("https", "://", "a.example.test/r?x=", "%2F%2F", "u%3A", "TOK52", "%40", "evil.example.test%2Fp"), "TOK52"),
        (_join("https", "://", "a.example.test/r?x=", "//", "u:", "TOK53", "%40", "evil.example.test/p"), "TOK53"),
        (_join("https", "://", "a.example.test/r?x=", "%252F%252F", "u%253A", "TOK54", "%2540", "evil.example.test%252Fp"), "TOK54"),
        (_join("https", "://", "a.example.test/r?x=", "//", "u:", "TOK55", "@", "evil.example.test/p&page=2"), "TOK55"),
        (_join("https", "://", "a.example.test/r#x=", "//", "u:", "TOK56", "@", "evil.example.test/p"), "TOK56"),
        (_join("https", "://", "a.example.test/r%3Fx%3D", "//", "u:", "TOK57", "@", "evil.example.test/p"), "TOK57"),
        (_join("https", "://", "a.example.test/r?x=", "//", "example.test/p?redirect=", "//", "u:", "TOK58", "@", "evil.example.test/q"), "TOK58"),
        (_join("https", "://", "a.example.test/r?x=", "//", "TOK59", "@", "evil.example.test/p"), "TOK59"),
    ]
    for raw, banned in scheme_rel_probes:
        out = s(raw)
        idem = s(out)
        assert banned not in out, f"leak in {raw!r} -> {out!r}"
        assert idem == out, f"not idempotent: {out!r} vs {idem!r}"
        assert "]]" not in idem or "]]" in raw
    assert s(_join("https", "://", "a.example.test/r?x=", "//", "u:", "TOK55", "@", "evil.example.test/p&page=2")).endswith("&page=2")
    nested_sec = _join("?x=", "//", "a?x=//" * 1500, "u:", "TOK60", "@", "evil.example.test/")
    nested_out = s(nested_sec)
    assert "TOK60" not in nested_out and s(nested_out) == nested_out
    for raw_keep in (
        _join("https", "://", "a.example.test/r?x=", "//", "example.test/@alice/repo"),
        _join("https", "://", "a.example.test/r?x=", "//", "[::1]:8080/@alice/repo"),
        _join("https", "://", "a.example.test/r?email=alice", "@", "example.test"),
    ):
        assert s(raw_keep) == raw_keep

    ansi_probes = [
        ("\x1b[31mhi\x1b[0m", "hi"),
        ("\x1b[10;20Hhi", "hi"),
        ("\x1b[?25lhi", "hi"),
        ("\x9b31mhi\x9b0m", "hi"),
        ("\x1b[31;1", ""),
        ("\x9b31;1", ""),
        ("\x1b[31\x1b[0mhi", "hi"),
        ("\x1b[31\x18hi", "hi"),
        ("\x1b[31\x1ahi", "hi"),
        ("\x1b[31\nhi", "\nhi"),
        ("\x1b]0;title\x07hi", "hi"),
        ("\x1b]0;title\x1b\\hi", "hi"),
        ("\x9d0;title\x9chi", "hi"),
        ("\x1b]0;line1\nline2\x07hi", "hi"),
        ("\x1b]0;unterminated", ""),
        ("\x1bPline1\nline2\x1b\\hi", "hi"),
        ("\x1bPunterminated", ""),
        ("\x1bXsecret\x9chi", "hi"),
        ("\x1b^secret\x1b\\hi", "hi"),
        ("\x1b_secret\x1b\\hi", "hi"),
        ("\x1b/def", "/def"),
        ("a\x00\x07\x08\x0b\x0c\r\x7f\x80\x85\x99b", "ab"),
    ]
    assert len(ansi_probes) == 22
    assert s("\x9fsecret\x9chi") == "hi"
    for raw, expected in ansi_probes:
        out = s(raw)
        assert out == expected, f"ANSI {raw!r}: {out!r} != {expected!r}"
        assert s(out) == out

    pres_probes = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        _join("https", "://", "[::1]:8080/@alice/repo?page=2&sort=asc#section-2"),
    ]
    assert len(pres_probes) == 7
    for raw in pres_probes:
        assert s(raw) == raw


def test_sanitizer_18_50k_timings():
    import time as _time

    s = pools._sanitize_text
    benchmarks = [
        ("comma_urls", _make_50k(_join("https", "://", "u:p", "@", "example.test/,")), 0.05),
        ("semi_urls", _make_50k(_join("https", "://", "u:p", "@", "example.test/;")), 0.05),
        ("at_slash", _make_50k(_join("a", "@", "b.test/")), 0.05),
        ("pct25", _make_50k("%25"), 0.05),
        ("q_a1", _make_50k("?a=1&"), 0.05),
        ("pem_bare_5950", _join("-----BE", "GIN ") * 5950, 0.05),
        ("pem_lines_5950", _join("-----BE", "GIN \n") * 5950, 0.05),
        ("nested_go", _make_50k(_join("go_http", "://", "u:p", "@", "evil.test/,")), 0.1),
        ("matrix_50k", _make_50k(_join(";", "jsess", "ionid=", "abc/")), 0.1),
        ("ansi_csi_50k", _make_50k("\x1b[31m"), 0.1),
        ("ansi_c1_50k", _make_50k("\x9b31m"), 0.1),
        ("ansi_osc_50k", _make_50k("\x1b]0;x\x07"), 0.1),
        ("ansi_abort_50k", _make_50k("\x1b[31"), 0.1),
        ("auth_hdr_50k", _make_50k(_join("Author", "ization: x\n")), 0.1),
        ("digest_kw_50k", _make_50k(_join("Dig", "est ")), 0.1),
        ("hawk_kw_50k", _make_50k(_join("Ha", "wk ")), 0.1),
        ("aws4_kw_50k", _make_50k(_join("AWS4", "-HMAC-SHA256 ")), 0.1),
        ("plain_50k", "a" * 50_000, 0.1),
    ]
    assert len(benchmarks) == 18
    for name, payload, budget in benchmarks:
        t0 = _time.perf_counter()
        _ = s(payload)
        elapsed = _time.perf_counter() - t0
        assert elapsed < budget, f"{name} took {elapsed:.4f}s >= {budget}s"
