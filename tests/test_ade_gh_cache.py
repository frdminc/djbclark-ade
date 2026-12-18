"""Offline tests for bin/ade_gh_cache.py and GitHub REST quota reductions across ADE tools."""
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

import pytest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_fork_sync as fork_sync  # noqa: E402
import ade_gh_cache as gh_cache  # noqa: E402
import review_bots as rb  # noqa: E402


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_exe(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


# --- parse_http_response & rate-limit ledger --------------------------------------------------------------------------


def test_parse_http_response_handles_http2_redirects_and_raw_fallback():
    raw = (
        "HTTP/1.1 302 Found\r\n"
        "Location: https://api.github.com/final\r\n\r\n"
        "HTTP/2.0 200 OK\r\n"
        "ETag: W/\"abc-123\"\r\n"
        "X-Ratelimit-Limit: 5000\r\n"
        "X-Ratelimit-Remaining: 4200\r\n"
        "X-Ratelimit-Reset: 1900000000\r\n"
        "X-Ratelimit-Resource: core\r\n\r\n"
        '{"ok":true}'
    )
    status, headers, body = gh_cache.parse_http_response(raw)
    assert status == 200
    assert headers["etag"] == 'W/"abc-123"'
    assert headers["x-ratelimit-remaining"] == "4200"
    assert body == '{"ok":true}'

    # Raw JSON without HTTP header block (test mock without -i).
    st_raw, hdr_raw, b_raw = gh_cache.parse_http_response('{"raw":1}')
    assert st_raw is None
    assert hdr_raw == {}
    assert b_raw == '{"raw":1}'

    # M6: A 200 OK body starting with `HTTP/1.1 200 OK` must NOT be unwrapped as nested headers.
    spoof = (
        "HTTP/2.0 200 OK\r\n"
        "ETag: \"real\"\r\n"
        "X-Ratelimit-Remaining: 4500\r\n\r\n"
        "HTTP/1.1 404 Not Found\r\nX-Ratelimit-Remaining: 0\r\n\r\nspoofed"
    )
    st_sp, hdr_sp, b_sp = gh_cache.parse_http_response(spoof)
    assert st_sp == 200
    assert hdr_sp["etag"] == '"real"'
    assert hdr_sp["x-ratelimit-remaining"] == "4500"
    assert b_sp.startswith("HTTP/1.1 404 Not Found")


def test_rate_limit_ledger_tracks_core_only_and_enforces_20pct_reserve(tmp_path):
    now = 1_700_000_000.0
    reset = int(now + 1200)

    # Non-core resources (graphql/search) never overwrite core ledger.
    assert gh_cache.record_rate_limit(
        {
            "x-ratelimit-resource": "graphql",
            "x-ratelimit-limit": "5000",
            "x-ratelimit-remaining": "10",
            "x-ratelimit-reset": str(reset),
        },
        cache_dir=tmp_path,
        now=now,
    ) is False
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now).ok is True

    # Core at 999/5000 (<20% floor of 1000) -> blocked until reset.
    assert gh_cache.record_rate_limit(
        {
            "x-ratelimit-resource": "core",
            "x-ratelimit-limit": "5000",
            "x-ratelimit-remaining": "999",
            "x-ratelimit-reset": str(reset),
        },
        cache_dir=tmp_path,
        now=now,
    ) is True
    dec_low = gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now)
    assert dec_low.ok is False
    assert dec_low.remaining == 999
    assert dec_low.limit == 5000
    assert "999/5000" in dec_low.reason

    # After reset window passes -> ok again.
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=reset + 1).ok is True

    # Stale ledger (>3600s old) or backward clock skew -> fail-open ok.
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now + 4000).ok is True
    assert gh_cache.check_rest_reserve(cache_dir=tmp_path, now=now - 5).ok is True

    # M1: Out-of-order higher remaining within same reset window or older reset window must NOT overwrite.
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "1050", "x-ratelimit-reset": str(reset)},
        cache_dir=tmp_path,
        now=now + 1,
    ) is False
    assert gh_cache.read_rate_limit(cache_dir=tmp_path)["remaining"] == 999
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4999", "x-ratelimit-reset": str(reset - 100)},
        cache_dir=tmp_path,
        now=now + 2,
    ) is False
    assert gh_cache.read_rate_limit(cache_dir=tmp_path)["remaining"] == 999


# --- cached_rest_get (ETag 304, 404 TTL, reserve guard, path safety) --------------------------------------------------


def test_cached_rest_get_etag_304_and_passive_rate_limit(tmp_path):
    now = 1_700_000_000.0
    reset = int(now + 1800)
    seen_argvs: list[list[str]] = []

    def fake_runner(argv: list[str]) -> tuple[int, str, str]:
        seen_argvs.append(argv)
        if any("If-None-Match:" in a for a in argv):
            return (
                0,
                f"HTTP/2.0 304 Not Modified\r\n"
                f"ETag: \"v1\"\r\n"
                f"X-Ratelimit-Limit: 5000\r\n"
                f"X-Ratelimit-Remaining: 4999\r\n"
                f"X-Ratelimit-Reset: {reset}\r\n"
                f"X-Ratelimit-Resource: core\r\n\r\n",
                "",
            )
        return (
            0,
            f"HTTP/2.0 200 OK\r\n"
            f"ETag: \"v1\"\r\n"
            f"X-Ratelimit-Limit: 5000\r\n"
            f"X-Ratelimit-Remaining: 4999\r\n"
            f"X-Ratelimit-Reset: {reset}\r\n"
            f"X-Ratelimit-Resource: core\r\n\r\n"
            f'{{"tag_name":"v1.0.0","draft":false,"prerelease":false}}',
            "",
        )

    r1 = gh_cache.cached_rest_get("repos/o/r/releases/latest", fake_runner, cache_dir=tmp_path, now=now)
    assert r1.status == 200
    assert r1.from_cache is False
    assert r1.not_modified is False
    assert r1.etag == '"v1"'
    assert json.loads(r1.body)["tag_name"] == "v1.0.0"

    r2 = gh_cache.cached_rest_get("repos/o/r/releases/latest", fake_runner, cache_dir=tmp_path, now=now + 60)
    assert r2.status == 200
    assert r2.from_cache is True
    assert r2.not_modified is True
    assert r2.body == r1.body
    assert "-H" in seen_argvs[1]
    assert 'If-None-Match: "v1"' in seen_argvs[1]

    # Passive rate-limit ledger was recorded.
    rl = gh_cache.read_rate_limit(cache_dir=tmp_path)
    assert rl is not None
    assert rl["remaining"] == 4999

    # Real `gh api -i` on HTTP 304 may exit 1 with empty stdout and `gh: HTTP 304` on stderr.
    r3 = gh_cache.cached_rest_get(
        "repos/o/r/releases/latest",
        lambda _argv: (1, "", "gh: HTTP 304\n"),
        cache_dir=tmp_path,
        now=now + 120,
    )
    assert r3.status == 200
    assert r3.from_cache is True
    assert r3.not_modified is True
    assert r3.body == r1.body


def test_cached_rest_get_404_ttl_and_reserve_blocking_and_path_validation(tmp_path):
    now = 1_700_000_000.0
    reset = int(now + 1800)
    calls = 0

    def runner_404(argv: list[str]) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        return (1, "HTTP/2.0 404 Not Found\r\n\r\n{\"message\":\"Not Found\"}", "gh: Not Found (HTTP 404)")

    r1 = gh_cache.cached_rest_get(
        "repos/o/r/contents/.github/ade-review-bots.toml",
        runner_404,
        cache_404_ttl_s=300,
        cache_dir=tmp_path,
        now=now,
    )
    assert r1.status == 404
    assert r1.from_cache is False
    assert calls == 1

    # Second call within 300s TTL hits negative cache with 0 network calls.
    r2 = gh_cache.cached_rest_get(
        "repos/o/r/contents/.github/ade-review-bots.toml",
        runner_404,
        cache_404_ttl_s=300,
        cache_dir=tmp_path,
        now=now + 120,
    )
    assert r2.status == 404
    assert r2.from_cache is True
    assert calls == 1

    # Reserve floor blocks uncached request below 20% (500/5000).
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "500", "x-ratelimit-reset": str(reset)},
        cache_dir=tmp_path,
        now=now,
    )
    with pytest.raises(gh_cache.RestReserveLowError):
        gh_cache.cached_rest_get(
            "repos/o/r/releases/latest",
            lambda _argv: pytest.fail("runner must not be invoked when below reserve"),
            reserve_min_ratio=0.20,
            cache_dir=tmp_path,
            now=now + 5,
        )

    # Path traversal, scheme URLs, DEL char, leading dash, and duplicate If-None-Match rejected.
    for bad in ("../etc/passwd", "-X", "/leading/slash", "repos/o/r\ninjected", "https://api.github.com/repos/o/r", "repos/o/r\x7f"):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache.cached_rest_get(bad, lambda _argv: (0, "", ""), cache_dir=tmp_path, now=now)
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache.cached_rest_get("repos/o/r", lambda _argv: (0, "", ""), extra_headers=("If-None-Match: \"x\"",), cache_dir=tmp_path, now=now)

    # H5: Truncated HTTP 200 with rc != 0 MUST raise RestGetError and never cache the corrupt body.
    def truncated_runner(_argv: list[str]) -> tuple[int, str, str]:
        return (1, 'HTTP/2.0 200 OK\r\nETag: "poison"\r\n\r\n{"partial":', "unexpected EOF")

    with pytest.raises(gh_cache.RestGetError):
        gh_cache.cached_rest_get("repos/o/trunc", truncated_runner, cache_dir=tmp_path, now=now)
    assert not list((tmp_path / "etag").glob("*")) or all(
        "poison" not in p.read_text(errors="ignore") for p in (tmp_path / "etag").glob("*.json")
    )

    # H6: Real HTTP 500 mentioning "HTTP 404" in body/stderr MUST raise RestGetError, never return status=404.
    def err500_runner(_argv: list[str]) -> tuple[int, str, str]:
        return (1, 'HTTP/2.0 500 Internal Server Error\r\n\r\n{"error":"upstream HTTP 404"}', "proxy saw HTTP 404")

    with pytest.raises(gh_cache.RestGetError) as e500:
        gh_cache.cached_rest_get("repos/o/err500", err500_runner, cache_dir=tmp_path, now=now)
    assert e500.value.status == 500

    # M7: Different extra_headers (e.g. Accept: raw vs json) must NOT share one ETag entry.
    hdr_calls: list[list[str]] = []

    def hdr_runner(argv: list[str]) -> tuple[int, str, str]:
        hdr_calls.append(argv)
        is_raw = any("vnd.github.raw" in a for a in argv)
        body = "RAW_TEXT" if is_raw else '{"json":true}'
        return (0, f'HTTP/2.0 200 OK\r\nETag: "e-{int(is_raw)}"\r\n\r\n{body}', "")

    r_json = gh_cache.cached_rest_get("repos/o/rep", hdr_runner, cache_dir=tmp_path, now=now)
    r_raw = gh_cache.cached_rest_get("repos/o/rep", hdr_runner, extra_headers=("Accept: application/vnd.github.raw",), cache_dir=tmp_path, now=now)
    assert r_json.body == '{"json":true}'
    assert r_raw.body == "RAW_TEXT"
    assert not any("If-None-Match:" in a for a in hdr_calls[1])


def test_cached_gh_login_caches_per_binary_identity(tmp_path):
    now = 1_700_000_000.0
    fake_gh = _write_exe(tmp_path / "gh", "#!/bin/sh\necho djbclark\n")
    calls = 0

    def run_login(argv: list[str]) -> tuple[int, str, str]:
        nonlocal calls
        calls += 1
        assert argv == ["api", "user", "-q", ".login"]
        return 0, "djbclark\n", ""

    env = {"HOME": str(tmp_path), "GH_HOST": "github.com"}
    assert gh_cache.cached_gh_login(str(fake_gh), run_login, cache_dir=tmp_path / "cache", env=env, now=now) == "djbclark"
    assert gh_cache.cached_gh_login(str(fake_gh), run_login, cache_dir=tmp_path / "cache", env=env, now=now + 100) == "djbclark"
    assert calls == 1

    # Different GH_HOST invalidates cache key.
    assert gh_cache.cached_gh_login(
        str(fake_gh), run_login, cache_dir=tmp_path / "cache", env={**env, "GH_HOST": "ghe.example.com"}, now=now + 100
    ) == "djbclark"
    assert calls == 2

    # H3: Switching hosts.yml (gh auth switch / login / logout) invalidates cache immediately.
    cfg_dir = tmp_path / "gh-cfg"
    cfg_dir.mkdir()
    hosts_yml = cfg_dir / "hosts.yml"
    hosts_yml.write_text("github.com:\n  user: djbclark\n", encoding="utf-8")
    env_cfg = {"HOME": str(tmp_path), "GH_HOST": "github.com", "GH_CONFIG_DIR": str(cfg_dir)}
    cur_user = ["djbclark"]

    def run_switch(_argv: list[str]) -> tuple[int, str, str]:
        return 0, cur_user[0] + "\n", ""

    assert gh_cache.cached_gh_login(str(fake_gh), run_switch, cache_dir=tmp_path / "cache", env=env_cfg, now=now) == "djbclark"
    hosts_yml.write_text("github.com:\n  user: other-user\n", encoding="utf-8")
    cur_user[0] = "other-user"
    assert gh_cache.cached_gh_login(str(fake_gh), run_switch, cache_dir=tmp_path / "cache", env=env_cfg, now=now + 1) == "other-user"


# --- ade-merge-ready GraphQL statusCheckRollup migration --------------------------------------------------------------


def test_ade_merge_ready_uses_graphql_status_check_rollup_without_pr_checks(tmp_path, monkeypatch):
    mr = _load_script_module("ade_merge_ready_quota_test", BIN / "ade-merge-ready")

    rollup = [
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "FAILURE", "completedAt": "2026-12-10T10:00:00Z"},
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-10T10:30:00Z"},
        {"__typename": "CheckRun", "name": "adversary-marker", "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-10T10:31:00Z"},
    ]
    assert mr.check_status_from_rollup(rollup, "pytest-linux") == "pass"
    assert mr.check_status_from_rollup(rollup, "adversary-marker") == "pass"
    assert mr.check_status_from_rollup(rollup, "nonexistent") == "missing"
    assert mr.check_status_from_rollup([{"context": "adversary-marker", "state": "SUCCESS"}], "adversary-marker") == "pass"
    assert mr.check_status_from_rollup([{"name": "pytest-linux", "status": "IN_PROGRESS", "conclusion": ""}], "pytest-linux") == "pending"

    # H4: Newer IN_PROGRESS/QUEUED re-run (empty completedAt) must outrank an older completed SUCCESS.
    rerun_rollup = [
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "SUCCESS",
         "startedAt": "2026-12-10T10:00:00Z", "completedAt": "2026-12-10T10:15:00Z"},
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "IN_PROGRESS", "conclusion": "",
         "startedAt": "2026-12-10T10:30:00Z", "completedAt": ""},
    ]
    assert mr.check_status_from_rollup(rerun_rollup, "pytest-linux") == "pending"

    # H4: Multiple StatusContext entries ordered by createdAt; M5: STARTUP_FAILURE maps to fail.
    sc_rollup = [
        {"__typename": "StatusContext", "context": "adversary-marker", "state": "SUCCESS", "createdAt": "2026-12-10T10:00:00Z"},
        {"__typename": "StatusContext", "context": "adversary-marker", "state": "FAILURE", "createdAt": "2026-12-10T10:05:00Z"},
        {"__typename": "CheckRun", "name": "pytest-linux", "status": "COMPLETED", "conclusion": "STARTUP_FAILURE"},
    ]
    assert mr.check_status_from_rollup(sc_rollup, "adversary-marker") == "fail"
    assert mr.check_status_from_rollup(sc_rollup, "pytest-linux") == "fail"

    # M5: Rollup at GraphQL's 100-item page cap falls back to `gh pr checks`.
    big_rollup = [{"name": f"job-{k}", "status": "COMPLETED", "conclusion": "SUCCESS"} for k in range(100)]
    pr_big_json = json.dumps([
        {
            "number": 1000, "title": "100+ checks", "headRefOid": "b" * 40, "baseRefName": "master",
            "mergeable": "MERGEABLE", "headRefName": "feat/big",
            "headRepository": {"nameWithOwner": "frdminc/djbclark-ade"},
            "headRepositoryOwner": {"login": "frdminc"}, "isCrossRepository": False,
            "author": {"login": "djbclark", "is_bot": False}, "statusCheckRollup": big_rollup,
        }
    ])
    big_calls: list[list[str]] = []

    def fake_big_gh(_gh: str, args: list[str], timeout: int = 120):
        big_calls.append(args)
        if args[:2] == ["pr", "checks"]:
            return subprocess.CompletedProcess(["gh", *args], 0, "pytest-linux\tpass\t0\tx\nadversary-marker\tfail\t0\tx\n", "")
        return subprocess.CompletedProcess(["gh", *args], 0, pr_big_json, "")

    monkeypatch.setattr(mr, "run_gh", fake_big_gh)
    big_rows = mr.collect("gh", "frdminc/djbclark-ade", 1)
    assert any(a[:2] == ["pr", "checks"] for a in big_calls)
    assert big_rows[0]["pytest_linux"] == "pass"

    # End-to-end fetch_open_prs with statusCheckRollup present: `gh pr checks` MUST NOT be invoked.
    calls: list[list[str]] = []
    pr_list_json = json.dumps([
        {
            "number": 999,
            "title": "Test GraphQL rollup",
            "headRefOid": "a" * 40,
            "baseRefName": "master",
            "mergeable": "MERGEABLE",
            "headRefName": "feat/gql",
            "headRepository": {"nameWithOwner": "frdminc/djbclark-ade"},
            "headRepositoryOwner": {"login": "frdminc"},
            "isCrossRepository": False,
            "author": {"login": "djbclark", "is_bot": False},
            "statusCheckRollup": [
                {"name": "pytest-linux", "status": "COMPLETED", "conclusion": "SUCCESS"},
                {"name": "adversary-marker", "status": "COMPLETED", "conclusion": "FAILURE"},
            ],
        }
    ])

    def fake_run_gh(_gh: str, args: list[str], timeout: int = 120):
        calls.append(args)
        assert args[:2] != ["pr", "checks"], "must not invoke REST `gh pr checks` when statusCheckRollup is present"
        return subprocess.CompletedProcess(["gh", *args], 0, pr_list_json, "")

    monkeypatch.setattr(mr, "run_gh", fake_run_gh)
    rows = mr.collect("gh", "frdminc/djbclark-ade", 1)
    assert len(rows) == 1
    assert rows[0]["pytest_linux"] == "pass"
    assert rows[0]["adversary_marker"] == "fail"
    assert rows[0]["class"] == "needs_approve"
    assert len(calls) == 1


# --- review_bots.py ETag & 404 cache wiring ---------------------------------------------------------------------------


def test_review_bots_fetch_override_uses_etag_and_404_cache(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv(gh_cache.ENV_CACHE_DIR, str(cache_dir))
    log_file = tmp_path / "calls.log"
    content_b64 = base64.b64encode(b"pending_max_minutes = 15\n").decode("ascii")

    fake_gh = _write_exe(
        tmp_path / "fake-gh",
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
with open({str(log_file)!r}, "a") as f:
    f.write(json.dumps(args) + "\\n")
if "repos/o/no-override/" in " ".join(args):
    sys.stdout.write("HTTP/2.0 404 Not Found\\r\\n\\r\\n{{\\"message\\":\\"Not Found\\"}}")
    sys.exit(1)
if any("If-None-Match:" in a for a in args):
    sys.stdout.write('HTTP/2.0 304 Not Modified\\r\\nETag: "ov-1"\\r\\n\\r\\n')
    sys.exit(0)
body = json.dumps({{"type": "file", "encoding": "base64", "size": 25, "content": {content_b64!r}}})
sys.stdout.write('HTTP/2.0 200 OK\\r\\nETag: "ov-1"\\r\\n\\r\\n' + body)
sys.exit(0)
""",
    )
    gh = rb.make_gh(str(fake_gh))

    assert rb.fetch_override_text(gh, "o/r") == "pending_max_minutes = 15\n"
    assert rb.fetch_override_text(gh, "o/r") == "pending_max_minutes = 15\n"
    assert rb.fetch_override_text(gh, "o/no-override") is None
    assert rb.fetch_override_text(gh, "o/no-override") is None

    logged = [json.loads(line) for line in log_file.read_text().splitlines()]
    # 2 calls for o/r (second sent If-None-Match -> 304) + only 1 call for o/no-override (second hit 404 cache).
    assert len(logged) == 3
    assert any("If-None-Match:" in a for a in logged[1])


# --- ade_fork_sync.py ETag + 20% REST reserve wiring ------------------------------------------------------------------


def test_ade_fork_sync_discover_uses_etag_and_enforces_20pct_reserve(tmp_path):
    cache_dir = tmp_path / "cache"
    spec = fork_sync.SyncSpec(
        component="hermes-agent",
        fork="https://github.com/frdminc/hermes-agent",
        upstream="https://github.com/NousResearch/hermes-agent",
        channel="stable",
        strategy="merge",
        base_ref="refs/heads/main",
    )
    sha_a = "1" * 40
    sha_b = "2" * 40
    gh_calls: list[list[str]] = []

    def runner(argv: list[str], cwd=None):
        if argv[:2] == ["git", "check-ref-format"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["git", "ls-remote"]:
            ref = argv[4]
            sha = sha_a if "frdminc" in argv[3] else sha_b
            return subprocess.CompletedProcess(argv, 0, f"{sha}\t{ref}\n", "")
        if argv[0] == "gh":
            gh_calls.append(argv)
            if any("If-None-Match:" in a for a in argv):
                return subprocess.CompletedProcess(
                    argv, 0, 'HTTP/2.0 304 Not Modified\r\nETag: "rel-1"\r\n\r\n', ""
                )
            return subprocess.CompletedProcess(
                argv,
                0,
                'HTTP/2.0 200 OK\r\nETag: "rel-1"\r\n'
                'X-Ratelimit-Resource: core\r\nX-Ratelimit-Limit: 5000\r\n'
                'X-Ratelimit-Remaining: 4500\r\nX-Ratelimit-Reset: 1999999999\r\n\r\n'
                '{"tag_name":"v1.0.0","draft":false,"prerelease":false}',
                "",
            )
        raise AssertionError(f"unexpected argv: {argv}")

    sync = fork_sync.Sync(runner=runner, use_gh_cache=True, gh_cache_dir=cache_dir)
    p1 = sync.discover(spec)
    p2 = sync.discover(spec)
    assert p1.upstream_ref == "refs/tags/v1.0.0"
    assert p2.upstream_ref == "refs/tags/v1.0.0"
    assert any("If-None-Match:" in a for a in gh_calls[1])

    # Reserve below 20% on an uncached component holds with github_rest_reserve_low.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "400", "x-ratelimit-reset": "1999999999"},
        cache_dir=cache_dir,
    )
    spec2 = fork_sync.SyncSpec(
        component="other-fork",
        fork="https://github.com/frdminc/other",
        upstream="https://github.com/upstream/other",
        channel="stable",
        strategy="merge",
        base_ref="refs/heads/main",
    )
    with pytest.raises(fork_sync.Held) as exc_info:
        sync.discover(spec2)
    assert str(exc_info.value) == "github_rest_reserve_low"


# --- ade-gh-guard REST quota warning & shedding -----------------------------------------------------------------------


def test_classify_gh_rest_risk_and_gh_guard_quota_shedding(tmp_path, capsys):
    assert gh_cache.classify_gh_rest_risk(["pr", "checks", "1443", "--watch"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["pr", "-R", "frdminc/djbclark-ade", "checks", "1443", "--watch=true"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["run", "watch", "12345"]) == "poll_watch"
    assert gh_cache.classify_gh_rest_risk(["run", "-R", "frdminc/paseo", "watch", "12345"]) == "poll_watch"
    assert gh_cache.classify_gh_rest_risk(["pr", "checks", "1443"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["run", "list", "--limit", "5"]) == "rest_read"
    assert gh_cache.classify_gh_rest_risk(["run", "--repo", "frdminc/paseo", "list"]) == "rest_read"
    assert gh_cache.classify_gh_rest_risk(["api", "repos/frdminc/djbclark-ade/pulls"]) == "rest_read"
    assert gh_cache.classify_gh_rest_risk(["api", "repos/o/r/releases/latest", "-i", "-H", 'If-None-Match: "v1"']) == "conditional_read"
    assert gh_cache.classify_gh_rest_risk(["api", "graphql", "-f", "query={ viewer { login } }"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "rate_limit"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "https://api.github.com/rate_limit"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "-p", "corsair", "rate_limit"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["run", "list", "--help"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["event", "listen", "--resource", "https://github.com/a/b/pull/1"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "repos/a/b/issues/1/comments", "-f", "body=hi"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["api", "-X", "PATCH", "repos/a/b/pulls/1"]) == "safe"
    assert gh_cache.classify_gh_rest_risk(["pr", "merge", "1443"]) == "safe"

    guard = _load_script_module("ade_gh_guard_quota_test", BIN / "ade-gh-guard")
    cache_dir = tmp_path / "cache"
    env = {"ADE_GH_CACHE_DIR": str(cache_dir), "HOME": str(tmp_path)}
    future_reset = str(int(os.path.getmtime(tmp_path) + 3600))

    # M4: ADE_GH_SHED_REST=1 sheds unconditional rest_read even when quota is healthy / unrecorded,
    # while allowing conditional If-None-Match GETs and GraphQL.
    assert guard._check_rest_quota(["run", "list"], {**env, "ADE_GH_SHED_REST": "1"}) == guard.EXIT_REFUSED
    assert "ADE_GH_SHED_REST=1" in capsys.readouterr().err
    assert guard._check_rest_quota(["api", "repos/o/r", "-H", 'If-None-Match: "v1"'], {**env, "ADE_GH_SHED_REST": "1"}) is None

    # 15% remaining (750/5000): warns on rest_read, sheds --watch poll_watch, ignores graphql/rate_limit.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "750", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )
    assert guard._check_rest_quota(["run", "list"], env) is None
    assert "WARNING" in capsys.readouterr().err

    assert guard._check_rest_quota(["run", "watch", "12345"], env) == guard.EXIT_REFUSED
    assert "gh-pr-wait" in capsys.readouterr().err

    assert guard._check_rest_quota(["pr", "checks", "1443", "--watch"], env) is None
    assert guard._check_rest_quota(["pr", "checks", "1443"], env) is None
    assert guard._check_rest_quota(["api", "graphql", "-f", "query={viewer{login}}"], env) is None
    assert capsys.readouterr().err == ""

    # 3% remaining (150/5000): sheds unconditional rest_read, allows conditional If-None-Match GET (M2),
    # and respects ADE_GH_ALLOW_LOW_QUOTA=1.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "150", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )
    assert guard._check_rest_quota(["run", "list"], env) == guard.EXIT_REFUSED
    assert "shed non-essential REST read" in capsys.readouterr().err
    assert guard._check_rest_quota(["api", "repos/o/r", "-H", 'If-None-Match: "v1"'], env) is None
    assert guard._check_rest_quota(["run", "list"], {**env, "ADE_GH_ALLOW_LOW_QUOTA": "1"}) is None
    assert capsys.readouterr().err == ""

    # 0 remaining: sheds even conditional If-None-Match GET.
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "0", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )
    assert guard._check_rest_quota(["api", "repos/o/r", "-H", 'If-None-Match: "v1"'], env) == guard.EXIT_REFUSED
    assert "shed conditional REST read" in capsys.readouterr().err

    # Alternate host (--hostname or -R HOST/OWNER/REPO) is NOT affected by github.com core reserve (L4).
    assert guard._check_rest_quota(["api", "--hostname", "forgejo.mit.edu", "repos/a/b"], env) is None
    assert guard._check_rest_quota(["run", "list", "-R", "forgejo.mit.edu/a/b"], env) is None
    assert capsys.readouterr().err == ""


def test_real_gh_shim_enforces_rest_quota_under_isolated_python(tmp_path):
    """H1 + H2 end-to-end: execute `libexec/agent-bin/gh` (`python3 -I -B bin/ade-gh-guard`) as a real subprocess."""
    shim = ROOT / "libexec" / "agent-bin" / "gh"
    fake_real_gh = _write_exe(tmp_path / "real-gh", "#!/bin/sh\necho REAL_GH_RAN \"$*\"\n")
    cache_dir = tmp_path / "cache"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "ADE_REAL_GH": str(fake_real_gh),
        "ADE_PYTHON": sys.executable,
        "ADE_GH_CACHE_DIR": str(cache_dir),
        "ADE_GH_AUDIT": "0",
    }
    future_reset = str(int(os.path.getmtime(tmp_path) + 3600))
    gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "150", "x-ratelimit-reset": future_reset},
        cache_dir=cache_dir,
        env=env,
    )

    # H1 + H2: `gh run watch` and `gh run list` reach bin/ade-gh-guard under `-I -B` and are shed (exit 4).
    p_watch = subprocess.run([str(shim), "run", "watch", "999"], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_watch.returncode == 4, f"stdout={p_watch.stdout!r} stderr={p_watch.stderr!r}"
    assert "REAL_GH_RAN" not in p_watch.stdout
    assert "gh-pr-wait" in p_watch.stderr

    p_list = subprocess.run([str(shim), "run", "list"], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_list.returncode == 4, f"stdout={p_list.stdout!r} stderr={p_list.stderr!r}"
    assert "REAL_GH_RAN" not in p_list.stdout

    # GraphQL and conditional If-None-Match GETs still pass through to the real gh at 3% remaining.
    p_gql = subprocess.run([str(shim), "api", "graphql", "-f", "query={viewer{login}}"], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_gql.returncode == 0
    assert "REAL_GH_RAN" in p_gql.stdout

    p_etag = subprocess.run([str(shim), "api", "repos/o/r", "-H", 'If-None-Match: "v1"'], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p_etag.returncode == 0
    assert "REAL_GH_RAN" in p_etag.stdout
