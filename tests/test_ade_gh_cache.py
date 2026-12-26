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


# --- Hardening tests (file I/O, JSON, flock, subprocess, validation, O(N) sanitizer) -----------------------------------


def _join(*parts: str) -> str:
    return "".join(parts)


def test_file_io_symlinks_hardlinks_fifo_bounded_read_and_atomic_write(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)
    target = tmp_path / "outside.json"
    target.write_text('{"ok":true}', encoding="utf-8")

    # Symlink file rejected for read and atomic write.
    sym = cache_dir / "sym.json"
    sym.symlink_to(target)
    assert gh_cache._read_json_safe(sym, root=cache_dir) is None
    assert gh_cache._write_json_atomic(sym, {"a": 1}, root=cache_dir) is False
    assert gh_cache._unlink_safe(sym, root=cache_dir) is False

    # Symlink intermediate directory rejected.
    real_sub = tmp_path / "real_sub"
    real_sub.mkdir()
    sym_dir = cache_dir / "etag"
    sym_dir.symlink_to(real_sub)
    assert gh_cache._write_json_atomic(sym_dir / "entry.json", {"a": 1}, root=cache_dir) is False
    assert gh_cache._read_json_safe(sym_dir / "entry.json", root=cache_dir) is None
    sym_dir.unlink()

    # Hardlink rejected on read, atomic write, unlink, and lockfile.
    hl_src = tmp_path / "hl_src.json"
    hl_src.write_text('{"x":1}', encoding="utf-8")
    hl_dst = cache_dir / "hl.json"
    os.link(hl_src, hl_dst)
    assert gh_cache._read_json_safe(hl_dst, root=cache_dir) is None
    assert gh_cache._write_json_atomic(hl_dst, {"x": 2}, root=cache_dir) is False
    assert gh_cache._unlink_safe(hl_dst, root=cache_dir) is False
    assert json.loads(hl_src.read_text(encoding="utf-8")) == {"x": 1}

    # Lockfile hardlink refused by record_rate_limit.
    env = {"HOME": str(tmp_path), "GH_HOST": "github.com"}
    _, rl_path = gh_cache._rate_limit_path(cache_dir, env=env)
    lock_path = rl_path.with_suffix(".lock")
    hl_lock_src = tmp_path / "lock_src"
    hl_lock_src.write_text("", encoding="utf-8")
    os.link(hl_lock_src, lock_path)
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4000", "x-ratelimit-reset": "2000000000"},
        cache_dir=cache_dir,
        env=env,
        now=1_700_000_000.0,
    ) is False
    lock_path.unlink()

    # FIFO (named pipe) rejected non-blockingly without hanging.
    fifo = cache_dir / "pipe.json"
    os.mkfifo(fifo)
    assert gh_cache._read_bytes_safe(fifo, 1024, root=cache_dir) is None

    # Bounded read refuses MAX_BYTES + 1.
    big = cache_dir / "big.json"
    big.write_bytes(b"a" * 101)
    assert gh_cache._read_bytes_safe(big, 100, root=cache_dir) is None
    assert gh_cache._read_bytes_safe(big, 101, root=cache_dir) == b"a" * 101

    # Atomic write creates 0600 file, calls fsync, and cleans up temp file on replace failure.
    fsync_calls: list[int] = []
    real_fsync = os.fsync

    def tracking_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", tracking_fsync)
    good = cache_dir / "good.json"
    assert gh_cache._write_json_atomic(good, {"k": "v"}, root=cache_dir) is True
    assert stat.S_IMODE(good.stat().st_mode) == 0o600
    assert stat.S_IMODE(cache_dir.stat().st_mode) == 0o700
    assert len(fsync_calls) >= 1

    def fail_replace(*_args, **_kwargs):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    assert gh_cache._write_json_atomic(cache_dir / "fail.json", {"k": "v"}, root=cache_dir) is False
    assert not list(cache_dir.glob(".tmp-*.json"))


def test_json_depth_surrogate_nonfinite_and_flock_guards(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(mode=0o700)

    # Excessive nesting depth rejected before json.loads.
    deep = cache_dir / "deep.json"
    n = gh_cache.MAX_JSON_DEPTH + 10
    deep.write_text(("[" * n) + "1" + ("]" * n), encoding="utf-8")
    assert gh_cache._check_json_depth(deep.read_text(encoding="utf-8")) is False
    assert gh_cache._read_json_safe(deep, root=cache_dir) is None

    # Non-finite JSON constants, lone surrogates, invalid UTF-8, duplicate keys, huge ints, and non-dict rejected.
    huge_int = "9" * (gh_cache.MAX_JSON_INT_DIGITS + 1)
    for name, raw in (
        ("nan.json", b'{"updated_at":NaN}'),
        ("inf.json", b'{"updated_at":Infinity}'),
        ("surrogate.json", b'{"k":"\\ud800"}'),
        ("badutf8.json", b"\xff\xfe"),
        ("list.json", b"[1,2,3]"),
        ("dupkey.json", b'{"a":1,"a":2}'),
        ("nested_dupkey.json", b'{"nested":{"k":1,"k":2}}'),
        ("bigint.json", f'{{"n":{huge_int}}}'.encode("ascii")),
        ("neg_bigint.json", f'{{"n":-{huge_int}}}'.encode("ascii")),
    ):
        p = cache_dir / name
        p.write_bytes(raw)
        assert gh_cache._read_json_safe(p, root=cache_dir) is None, name
    ok_int = cache_dir / "ok_int.json"
    ok_int.write_text(f'{{"n":{"9" * gh_cache.MAX_JSON_INT_DIGITS}}}', encoding="utf-8")
    assert gh_cache._read_json_safe(ok_int, root=cache_dir) is not None

    # Boolean updated_at rejected by read_rate_limit; non-ASCII digits rejected by _parse_nonneg_int.
    env = {"HOME": str(tmp_path), "GH_HOST": "github.com"}
    _, rl_path = gh_cache._rate_limit_path(cache_dir, env=env)
    rl_path.write_text(json.dumps({"limit": 5000, "remaining": 4000, "reset": 2000000000, "updated_at": True}), encoding="utf-8")
    assert gh_cache.read_rate_limit(cache_dir=cache_dir, env=env) is None
    assert gh_cache._parse_nonneg_int("\u00b2") is None
    assert gh_cache._parse_nonneg_int("\u0661\u0662") is None
    assert gh_cache._parse_nonneg_int("9" * (gh_cache.MAX_INT_STR_LEN + 1)) is None

    # NaN payload rejected by _write_json_atomic.
    assert gh_cache._write_json_atomic(cache_dir / "nan_out.json", {"x": float("nan")}, root=cache_dir) is False

    # flock OSError and contention timeout return False without crashing.
    def fail_flock(_fd, _op):
        raise OSError("flock unsupported")

    monkeypatch.setattr(gh_cache.fcntl, "flock", fail_flock)
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4000", "x-ratelimit-reset": "2000000000"},
        cache_dir=cache_dir,
        env=env,
        now=1_700_000_000.0,
    ) is False

    monkeypatch.setattr(gh_cache, "LOCK_TIMEOUT_S", 0.01)

    def busy_flock(_fd, _op):
        raise BlockingIOError("locked")

    monkeypatch.setattr(gh_cache.fcntl, "flock", busy_flock)
    assert gh_cache.record_rate_limit(
        {"x-ratelimit-resource": "core", "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4000", "x-ratelimit-reset": "2000000000"},
        cache_dir=cache_dir,
        env=env,
        now=1_700_000_000.0,
    ) is False


def test_http_parsing_subprocess_and_validation_guards(tmp_path, monkeypatch):
    # Non-CRLF line separator (\x85) must not smuggle a header line.
    raw = "HTTP/2.0 200 OK\r\nX-Ratelimit-Remaining: 4500\x85X-Ratelimit-Remaining: 1\r\n\r\n{}"
    status, headers, _body = gh_cache.parse_http_response(raw)
    assert status == 200
    assert headers["x-ratelimit-remaining"].startswith("4500")

    # Chained redirects bounded by MAX_HTTP_CHAINS.
    chain = "HTTP/1.1 100 Continue\r\n\r\n" * (gh_cache.MAX_HTTP_CHAINS + 5) + "HTTP/2.0 200 OK\r\n\r\n{}"
    st_chain, _hdrs, _b = gh_cache.parse_http_response(chain)
    assert st_chain == 100

    # Validation guards for host, paths, headers, env, gh_bin, timeout, and numeric knobs.
    for bad_host in ("github.com\n", "..", "-bad.example", "bad..example", "bad\x00host", "bad.example."):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._resolve_host(bad_host, {})

    for bad_path in (
        "repos/o/r/%2e%2e/secret",
        "repos/o/r/%252e%252e/secret",
        "repos/o/r/..%2fsecret",
        "repos/o/r/./x",
        "repos/o/r\\x",
        "repos/o/r#frag",
        "repos/o/r%00x",
        "repos/o/r%0dx",
        "repos/o/r\x85x",
        "repos/o/r\n",
    ):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._validate_rest_path(bad_path)
    assert gh_cache._validate_rest_path("repos/o/r/contents/.github/file.toml?ref=feat%2Fbranch")

    secret_val = _join("Z9x", "Q7m", "K4p", "R2v")
    with pytest.raises(gh_cache.GhCacheError) as hdr_exc:
        gh_cache._normalize_extra_headers((_join("Author", "ization: Be", "arer ", secret_val, "\x85bad"),))
    assert secret_val not in str(hdr_exc.value)
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._normalize_extra_headers(("Bad Header: val",))
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._normalize_extra_headers(tuple(f"X-H-{i}: v" for i in range(gh_cache.MAX_HEADER_COUNT + 1)))

    for bad_timeout in (0, -1, float("nan"), float("inf"), True, gh_cache.MAX_TIMEOUT_S + 1):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._validate_timeout(bad_timeout)
    for bad_bin in ("", "-gh", "gh\x00", " gh"):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache._validate_gh_bin(bad_bin)
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._validate_env({"BAD=KEY": "1"})
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache._validate_env({"OK": "a\x00b"})
    with pytest.raises(gh_cache.GhCacheError):
        gh_cache.resolve_cache_dir(env={gh_cache.ENV_CACHE_DIR: "bad\x00dir"})

    # cached_rest_get places the validated endpoint right after `api` (no `--`), rejects leading `-`, and sanitizes error detail.
    seen: list[list[str]] = []

    def err_runner(argv: list[str]) -> tuple[int, str, str]:
        seen.append(argv)
        return 1, "", _join("Author", "ization: Be", "arer ", secret_val)

    with pytest.raises(gh_cache.RestGetError) as rest_exc:
        gh_cache.cached_rest_get("repos/o/r", err_runner, cache_dir=tmp_path / "c1", now=1_700_000_000.0)
    assert seen[0][:3] == ["api", "repos/o/r", "-i"]
    assert "--" not in seen[0]
    assert secret_val not in rest_exc.value.detail
    for opt_path in ("--", "-i", "-X", " --method=POST", " --hostname=evil.example"):
        with pytest.raises(gh_cache.GhCacheError):
            gh_cache.cached_rest_get(opt_path, err_runner, cache_dir=tmp_path / "c1", now=1_700_000_000.0)

    # Malformed runner tuple rejected cleanly.
    with pytest.raises(gh_cache.RestGetError):
        gh_cache.cached_rest_get("repos/o/r", lambda _a: "oops", cache_dir=tmp_path / "c1", now=1_700_000_000.0)

    # cached_gh_login sanitizes failure stderr and handles invalid GH_CONFIG_DIR/GH_HOST cleanly.
    with pytest.raises(RuntimeError) as login_exc:
        gh_cache.cached_gh_login(
            "gh",
            lambda _a: (1, "", _join("gh", "p_", secret_val, "1234")),
            cache_dir=tmp_path / "c2",
            env={"HOME": str(tmp_path), "GH_HOST": "bad\x00host", "GH_CONFIG_DIR": "bad\x00dir"},
            now=1_700_000_000.0,
        )
    assert secret_val not in str(login_exc.value)

    # _default_gh_runner uses Popen(start_new_session=True), killpg reaping, and wraps TimeoutExpired/OSError/SubprocessError.
    import signal

    captured_kwargs: dict[str, object] = {}
    killed_pgids: list[tuple[int, int]] = []

    class FakePopenTimeout:
        def __init__(self, _cmd, **kwargs):
            captured_kwargs.update(kwargs)
            self.pid = 999999
            self.returncode = None
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout=None):
            if timeout == 5.0 and killed_pgids:
                self.returncode = -9
                return "", ""
            raise subprocess.TimeoutExpired(
                cmd=["gh", "-H", _join("Author", "ization: ", secret_val)], timeout=timeout
            )

        def kill(self):
            self.returncode = -9

        def wait(self, timeout=None):
            self.returncode = -9
            return -9

    monkeypatch.setattr(subprocess, "Popen", FakePopenTimeout)
    monkeypatch.setattr(os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: killed_pgids.append((pgid, sig)))
    run_fn = gh_cache._default_gh_runner("gh", timeout=5.0, env={"PATH": "/usr/bin"})
    with pytest.raises(gh_cache.RestGetError) as to_exc:
        run_fn(["api", "--", "repos/o/r"])
    assert captured_kwargs["shell"] is False
    assert captured_kwargs["errors"] == "replace"
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert captured_kwargs["start_new_session"] is True
    assert killed_pgids == [(999999, signal.SIGKILL)]
    assert secret_val not in str(to_exc.value)

    def fake_popen_os(_cmd, **_kwargs):
        raise OSError(2, "No such file")

    monkeypatch.setattr(subprocess, "Popen", fake_popen_os)
    with pytest.raises(gh_cache.RestGetError):
        run_fn(["api", "--", "repos/o/r"])

    def fake_popen_sub(_cmd, **_kwargs):
        raise subprocess.SubprocessError("boom")

    monkeypatch.setattr(subprocess, "Popen", fake_popen_sub)
    with pytest.raises(gh_cache.RestGetError):
        run_fn(["api", "--", "repos/o/r"])

    # Real grandchild reap verification on timeout.
    monkeypatch.undo()
    pid_file = tmp_path / "grandchild.pid"
    slow_sh = _write_exe(
        tmp_path / "slow-gh",
        f"#!/bin/sh\nsleep 30 &\necho $! > {str(pid_file)!r}\nwait\n",
    )
    real_run = gh_cache._default_gh_runner(str(slow_sh), timeout=0.3, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    with pytest.raises(gh_cache.RestGetError):
        real_run(["api", "--", "repos/o/r"])
    if pid_file.exists():
        import time

        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.02)
        assert not alive, f"grandchild pid {gc_pid} survived killpg timeout reap"


def test_sanitize_diagnostic_leaks_idempotency_preservation_and_linear_time():
    import time

    secret = _join("Z9x", "Q7m", "K4p", "R2v")
    aws_key = _join("AK", "IA", "0123456789ABCDEF")
    leak_samples = [
        _join("gh\x1b[31mp_", secret, "1234"),
        _join("Be\x9d0;title\x9carer ", secret),
        _join("\x90dcs\x9c", "gh", "p_", secret, "1234"),
        _join("\x98sos\x9c", "sk", "-", secret, "5678"),
        _join("\x9epm\x9c", "xox", "b-", secret, "9999"),
        _join("\x9fapc\x9c", "glp", "at-", secret, "abcd"),
        _join("\x9b38;5;196m", "to", "ken=", secret),
        "\n".join([
            "pre",
            _join("-----BE", "GIN OPENSSH PRI", "VATE KEY-----"),
            _join("AAA", secret, "BBB"),
            _join("-----E", "ND OPENSSH PRI", "VATE KEY-----"),
            "post",
        ]),
        "\n".join([
            "err:",
            _join("-----BE", "GIN RSA PRI", "VATE KEY-----"),
            "Proc-Type: 4,ENCRYPTED",
            _join("MIIE", secret, "AAAA"),
        ]),
        "\n".join([
            _join("PuTTY-User-Key-", "File-2: ssh-rsa"),
            "Encryption: none",
            "Public-Lines: 2",
            _join("PUB1_", secret),
            _join("PUB2_", secret),
            "Private-Lines: 2",
            _join("PRIV1_", secret),
            _join("PRIV2_", secret),
            _join("Private-MAC: ", secret),
            "after-ppk",
        ]),
        "\n".join([
            _join("PuTTY-User-Key-", "File-3: ssh-ed25519"),
            "Key-Derivation: Argon2id",
            _join("Argon2-Salt: ", secret),
            "Private-Lines: 1",
            _join("P1_", secret),
            _join("Private-MAC: ", secret),
        ]),
        "\n".join(["Private-Lines: 2", _join("PART1_", secret), _join("PART2_", secret), "after-part"]),
        _join("https://", "alice:", secret, "@example.com/path"),
        _join("https%3A%2F%2F", "alice%3A", secret, "%40example.com%2Fpath"),
        _join("https%253A%252F%252F", "alice%253A", secret, "%2540example.com%252Fpath"),
        _join("https://", secret, "@/path"),
        _join("https://", secret, ":/@example.com/path"),
        _join("https%3A%2F%2F", secret, "%3A%2F%40example.com%2Fpath"),
        _join("https%253A%252F%252F", secret, "%253A%252F%2540example.com%252Fpath"),
        _join("https:// [REDACTED] ", secret, "@example.com/path"),
        _join("https%3A%2F%2F%5BREDACTED%5D%20", secret, "%40example.com%2Fpath"),
        _join("https%253A%252F%252F%255BREDACTED%255D%2520", secret, "%2540example.com%252Fpath"),
        _join("alice:", secret, "@example.com"),
        _join("alice%3A", secret, "%40example.com"),
        _join("https://example.com/?url=https%3A%2F%2Fevil.example%2Fcb%3Faccess_token%3D", secret, "%26page%3D2"),
        _join("https://example.com/?redirect=https%253A%252F%252Fevil.example%252Fcb%253Ftoken%253D", secret, "%2526ok%253D1"),
        _join("https://example.com/?href=https%3A%2F%2Fbob%3A", secret, "%40evil.example%2Fcb"),
        _join("Author", "ization: Di", 'gest username="mufasa", realm="r", nonce="n", response="', secret, '"'),
        _join("Di", 'gest username="mufasa", opaque="', secret, '", response="deadbeef"'),
        _join("Author", "ization: Be", "arer ", secret),
        _join("Author", "ization: Ba", "sic ", secret),
        _join("Author", "ization: To", "ken ", secret),
        _join("Api-K", "ey ", secret),
        _join("ApiK", "ey ", secret),
        _join("X-Api-K", "ey ", secret),
        _join("X-Goog-Api-K", "ey ", secret),
        _join("X-Api-K", "ey [REDACTED] ", secret),
        _join("cmd --api-", "key ", secret),
        _join("cmd --pass", "word=", secret),
        _join("to", "ken= [REDACTED] ", secret),
        _join("// [REDACTED] ", secret),
        _join("to", "ken=//[REDACTED] ", secret),
        _join("Be", "arer [[REDACTED]] ", secret),
        _join("Be", "arer [REDACTED] ", secret),
        _join("https://discord.com/api/webhooks/123456/", secret, "_tok"),
        _join("https://hooks.slack.com/services/T1/B2/", secret),
        _join("github_", "pat_", secret, "1234"),
        _join("sk-ant-", secret, "1234"),
        _join("AI", "za", secret, "123456"),
        aws_key,
        _join("eyJ", "aaaaaaaaaa.", secret, "bbb.cccccc"),
        # Wave 2 core leaks: env_tok, yaml_pw, der_b64_pkcs8_80 (multi-arg _join only)
        _join("API_", "TOKEN=", secret),
        _join("export MY_SEC", "RET_TO", "KEN=", secret),
        _join('API_', 'TOKEN="', secret, '"'),
        _join("DB_PASS", "WORD=", secret),
        _join("SERVICE_API_", "KEY=", secret),
        _join("pass", "word: ", secret),
        _join('pass', 'word: "', secret, '"'),
        _join("pass", "word: '", secret, "'"),
        _join("  db_pass", "word: ", secret),
        _join("pass", "word: ", secret, ", user: bob"),
        _join("to", "ken: ", secret),
        _join("pass", "word: // [REDACTED] ", secret),
        _join("k", "ey=", "MII", "EvgIBADANBgkqhkiG9w0", "BAQEFAASCBK", "A" * 47),
        _join("k", "ey=", "MC4CAQ", "AwBQYDK2VwBCIEI", "A" * 43),
        _join("k", "ey=", "MIG", "fMA0GCSqGSIb3DQEBAQU", "AA4GNADCBiQ", "B" * 46),
        # Wave 2 11 extra leaks + encoded/chained variants
        _join("https://[REDACTED]@/", secret, "@example.com/a"),
        _join("https://user:[REDACTED]/", secret, "@example.com/a"),
        _join("https://user:[REDACTED] /", secret, "@example.com/a"),
        _join("https://[REDACTED]/", secret, "@example.com/a"),
        _join("https%3A%2F%2F%5BREDACTED%5D%2F", secret, "%40example.com%2Fa"),
        _join("https%253A%252F%252F%255BREDACTED%255D%252F", secret, "%2540example.com%252Fa"),
        _join("https%3A%2F%2F%5BREDACTED%5D%40%2F", secret, "%40example.com%2Fa"),
        _join("https%3A%2F%2Fuser%3A%5BREDACTED%5D%2F", secret, "%40example.com%2Fa"),
        _join("https://%5BREDACTED%5D%2F", secret, "%40example.com/a"),
        _join("[REDACTED]/", secret, "@example.com/a"),
        _join("user:[REDACTED]/", secret, "@example.com/a"),
        _join("https://user:/", secret, "@example.com/a"),
        _join("https://user:///", secret, "@example.com/a"),
        _join("https%3A%2F%2Fuser%3A%2F", secret, "%40example.com%2Fa"),
        _join("https://:/", secret, "@example.com/a"),
        _join("https%3A%2F%2F%3A%2F", secret, "%40example.com%2Fa"),
        _join("https:///", secret, "@example.com/a"),
        _join("https%3A%2F%2F%2F", secret, "%40example.com%2Fa"),
        _join("https%253A%252F%252F%252F", secret, "%2540example.com%252Fa"),
        _join("https://@/", secret, "@example.com/a"),
        _join("https%3A%2F%2F%40%2F", secret, "%40example.com%2Fa"),
        _join("https%253A%252F%252F%2540%252F", secret, "%2540example.com%252Fa"),
        _join("@/", secret, "@example.com/a"),
        _join("%40%2F", secret, "%40example.com%2Fa"),
        _join("%2540%252F", secret, "%2540example.com%252Fa"),
        _join('{\\"to', 'ken\\": \\"', secret, '\\"}'),
        _join('{\\"to', 'ken\\": \\"', secret, '\\", \\"ok\\": \\"1\\"}'),
        _join('{"msg": "{\\"to', 'ken\\": \\"', secret, '\\"}"}'),
        _join('{\\"to', 'ken\\": \\"foo\\\\\\"', secret, '\\", \\"ok\\": \\"1\\"}'),
        _join('{\\"to', 'ken\\": \\"', secret),
        _join('{\\"Author', 'ization\\": \\"Be', 'arer ', secret, '\\"}'),
        _join("{\\'pass", "word\\': \\'", secret, "\\'}"),
        # Idempotency & chained double-slash vectors
        _join("to", "ken=//[REDACTED] ", secret, " [REDACTED]"),
        _join("to", "ken=//[REDACTED] be", "arer ", secret),
        _join("to", "ken=///[REDACTED] [REDACTED] ", secret),
        _join("to", "ken=//[REDACTED]  //[REDACTED] ", secret),
        _join("to", "ken=[[REDACTED]][[REDACTED]] ", secret),
        # Wave 3: age keys, relative Discord & slack-gov webhooks, OVH, headerless MAC-only PPK, Digest brackets
        _join("AGE-", "SECRET-", "KEY-1", "Q" * 25),
        _join("AGE-", "SECRET-", "KEY-1", "Q" * 43),
        _join("AGE-", "SECRET-", "KEY-1", "Q" * 58),
        _join("age-", "secret-", "key-1", "q" * 43),
        _join("AAAA", secret, "\rPri", "vate-MAC: deadbeef"),
        _join("AAAA", secret, "\nPri", "vate-MAC: deadbeef"),
        _join("AAAA", secret, "\\rPri", "vate-MAC: deadbeef"),
        _join("err: AAAA", secret, "\rPri", "vate-MAC: deadbeef"),
        _join("AAAA", secret, "\nQw==\nPri", "vate-MAC: deadbeef"),
        _join("[[Di", 'gest username="a", response="', secret, '"]]'),
        _join("Di", 'gest [REDACTED], response="', secret, '"'),
        _join("/api/web", "hooks/123456/", secret),
        _join("/api/web", "hooks/1/", secret),
        _join("/api/v9/web", "hooks/123456/", secret, "?wait=true"),
        _join("/api/web", "hooks/123456/", secret, "/"),
        _join("/api/web", "hooks/[REDACTED]/", secret),
        _join("https://", "hooks.slack-gov.com/ser", "vices/T1/B2/", secret),
        _join("https://", "hooks.slack-gov.com/ser", "vices/[REDACTED]/", secret),
        _join("https://", "hooks.slack-gov.com/work", "flows/T1/B2/", secret),
        _join("X-Ovh-", "Application: ", secret),
        _join("X-Ovh-", "Consumer: ", secret),
        _join("X-Ovh-", "Signature: $1$", secret),
        _join("X-Ovh-", "Consumer ", secret),
        _join("OVH_APPLI", "CATION_KEY=", secret),
        _join("OVH_CONSU", "MER_KEY=", secret),
        _join("export OVH_CONSU", 'MER_KEY="', secret, '"'),
        _join("cmd --ovh-", "consumer ", secret),
        # Wave 3: extra smuggled/bare/spaced userinfo, slashes, CLI flags, prose bearer
        _join("https://", "[REDACTED]@ /", secret, "@example.com/a"),
        _join("https://", "[REDACTED]@/ ", secret, "@example.com/a"),
        _join("https://", "[REDACTED]@/", secret),
        _join("https://", "[REDACTED]/ ", secret, "@example.com/a"),
        _join("// [REDACTED]/", secret),
        _join("https://", "[REDACTED]%2f", secret, "%40example.com/p"),
        _join("https://", "[REDACTED]%2f ", secret, "%40example.com/p"),
        _join("http://", "alice:", secret, "%2Fx@example.com/p"),
        _join("http://", "alice:", secret, "%2FX@example.com/p"),
        _join("https://", "alice:", secret, "%2Fx@example.com/p"),
        _join("https://", "alice:", secret, "%2Fx%40example.com/p"),
        _join("https://", "alice:", secret, "%252fx@example.com/p"),
        _join("http://", "alice:", secret, "%2Fx@foo@example.com/p"),
        _join("http://", "alice@foo:", secret, "%2Fx@example.com/p"),
        _join("https://", "user:/", secret, "%2Fx"),
        _join("https://", "[REDACTED]/", secret, "%2Fx@example.com/p"),
        _join("https://", "example.com/?url=https%3A%2F%2Falice%3A", secret, "%252Fx%40example.com%2Fp"),
        _join("https://", "example.com/?to", "ken=%5BREDACTED%5D ", secret),
        _join("https://", "alice:[REDACTED] ", secret, "@example.com/a"),
        _join("https://", "alice:%5BREDACTED%5D%20", secret, "@example.com/a"),
        _join("https://", "alice: [REDACTED] ", secret, "@example.com/a"),
        _join("Be", "arer [REDACTED] (", secret, ")"),
        _join("to", "ken [REDACTED] // ", secret),
        _join("//=[REDACTED] ", secret),
        _join("=//[REDACTED] [REDACTED] ", secret),
        _join("user:/", secret, "@example.com"),
        _join(":/", secret, "@example.com"),
        _join("user::/", secret, "@example.com"),
        _join("user:/ ", secret, "@example.com"),
        _join("https://", "user:/", secret),
        _join("https://", ":/", secret),
        _join("https://", "/", secret),
        _join("https://", "@/", secret),
        _join("https%3A%2F%2F", "%40%2F", secret),
        _join("@/", secret),
        _join("user@/", secret),
        _join("[REDACTED]@/", secret),
        _join("[REDACTED]@:", secret),
        _join("[REDACTED] @", secret),
        _join("[REDACTED]@ ", secret),
        _join("https://", "[REDACTED]@/", secret),
        _join("https://", "[REDACTED]@:", secret),
        _join("https://", "[REDACTED] @", secret),
        _join("https://", "[REDACTED]@ ", secret),
        _join("[REDACTED]@", secret, "@example.com/a"),
        _join("https://", "[REDACTED]@", secret, "@example.com/a"),
        _join("https:// ", secret, "@example.com/a"),
        _join("https://\t", secret, "@example.com/a"),
        _join("https://%20", secret, "@example.com/a"),
        _join("https://", "alice: ", secret, "@example.com/a"),
        _join("https://", "alice:%20", secret, "@example.com/a"),
        _join("https://", "alice@ ", secret, "@example.com/a"),
        _join("https://", "[REDACTED] @", secret, "@example.com/a"),
        _join("https:// ", secret, " @example.com/a"),
        _join("cu", "rl --oauth2-be", "arer //[REDACTED] ", secret),
        _join("cu", "rl --oauth2-be", "arer=//[REDACTED] [REDACTED] ", secret),
        _join("cu", "rl ", "-", "u alice :", secret),
        _join("cu", "rl ", "-", "u alice: ", secret),
        _join("cu", "rl ", "-", "u alice : ", secret),
        _join("cu", "rl ", "-", "u : ", secret),
        _join("cu", "rl ", "-", "u [REDACTED] :", secret),
        _join("[cu", "rl ", "-", "u alice:", secret, "]"),
        _join("the be", "arer ", secret, " arrived"),
        # Wave 5: OVH camelCase keys, smuggled slash userinfo, slash-only bare userinfo, bare [REDACTED]@<tok>
        _join('{"consumer', 'Key": "', secret, '"}'),
        _join("{'consumer", "Key': '", secret, "'}"),
        _join('{\\"consumer', 'Key\\": \\"', secret, '\\"}'),
        _join('{"application', 'Key": "', secret, '"}'),
        _join('{"application', 'Secret": "', secret, '"}'),
        _join("https://[REDACTED]/", secret, "/x@example.com/p"),
        _join("https://[REDACTED]/", secret, "/[REDACTED]@example.com/p"),
        _join("https%3A%2F%2F%5BREDACTED%5D%2F", secret, "%2Fx%40example.com%2Fp"),
        _join("https%253A%252F%252F%255BREDACTED%255D%252F", secret, "%252Fx%2540example.com%252Fp"),
        _join("/", secret, "@example.com/p"),
        _join("err: /", secret, "@example.com/p"),
        _join("%2F", secret, "%40example.com%2Fp"),
        _join("%252F", secret, "%2540example.com%252Fp"),
        _join("[REDACTED]@", secret),
        _join("[REDACTED]@", secret, " ok"),
        _join("[REDACTED]@", secret, "%20ok"),
        _join("https%253A%252F%252F", "https%253A%252F%252F%252F", secret),
        _join("--user alice:", secret, ", next"),
        _join("--user alice:", secret, "; done"),
        _join("--user alice:", secret, "."),
        _join("cu", "rl -u alice:", secret, ", next"),
        _join("cu", "rl -u alice:", secret, "; done"),
        _join("cu", "rl -u alice:", secret, "."),
        _join("cu", "rl -u ", secret, ", next"),
        _join("cu", "rl -u ", secret, "."),
        _join("cu", "rl -u ", secret, "; done"),
        _join("[cu", "rl -u alice:", secret, ",]"),
        _join("--to", "ken=[[REDACTED]][[REDACTED]] ", secret),
        # Wave 6: mixed-encoding userinfo, non-host [REDACTED]@<S>/p, hf_ token boundary
        _join("https%3A%2F%2F", "alice:", secret, "@example.com/p"),
        _join("https%253A%252F%252F", "alice:", secret, "@example.com/p"),
        _join("https%3A%2F%2F", "alice%3A", secret, "@example.com/p"),
        _join("https%253A%252F%252F", "alice%253A", secret, "@example.com/p"),
        _join("https://[REDACTED]@", secret, "/p"),
        _join("https://[REDACTED]@", secret),
        _join("https%3A%2F%2F[REDACTED]@", secret, "/p"),
        _join("https%3A%2F%2F%5BREDACTED%5D%40", secret, "%2Fp"),
        _join("https%253A%252F%252F%255BREDACTED%255D%2540", secret, "%252Fp"),
        _join("https://alice:", secret, "@", secret, "/p"),
        _join("hf", "_", secret, "1234"),
        # Wave 7: bare user:pass/tail@, 1x/2x pct-encoded headers & auth schemes, curl -u delimiters/quotes
        _join("u:", secret, "/x@example.com/p"),
        _join("u:", secret, "/x/y@example.com/p"),
        _join("err: u:", secret, "/x@example.com/p"),
        _join("foo/u:", secret, "/x@example.com/p"),
        _join("u%3A", secret, "%2Fx%40example.com%2Fp"),
        _join("u%253A", secret, "%252Fx%2540example.com%252Fp"),
        _join("u:", secret, "%2Fx@example.com/p"),
        _join("u:", secret, "/x%40example.com/p"),
        _join("u:", secret, "/[REDACTED]@example.com/p"),
        _join("example.com:8080/u:", secret, "/x@example.com/p"),
        _join("Author", "ization%3A%20Be", "arer%20", secret),
        _join("Author", "ization%3A+Be", "arer+", secret),
        _join("Author", "ization%3A Be", "arer ", secret),
        _join("Author", "ization%3ABe", "arer%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20%5BREDACTED%5D%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20", secret, "%26ok%3D1"),
        _join("Author", "ization%3A%20Di", "gest%20username%3D%22m%22%2C%20response%3D%22", secret, "%22"),
        _join("Author", "ization%253A%2520Be", "arer%2520", secret),
        _join("Author", "ization%253A%2520Be", "arer%2520", secret, "%2526ok%253D1"),
        _join("Be", "arer%20", secret),
        _join("Be", "arer%20%5BREDACTED%5D%20", secret),
        _join("Be", "arer%2520", secret),
        _join("Be", "arer%2520%255BREDACTED%255D%2520", secret),
        _join("Ba", "sic%20", secret),
        _join("To", "ken%2520", secret),
        _join("Coo", "kie%3A%20sid%3D", secret),
        _join("Coo", "kie%3A%20a%3D1%3B%20sid%3D", secret, "%26ok%3D1"),
        _join("Set-Coo", "kie%3A%20sid%3D", secret, "%3B%20HttpOnly"),
        _join("Coo", "kie%253A%2520sid%253D", secret),
        _join("X-Api-K", "ey%3A%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20", secret, "%0ACoo", "kie%3A%20sid%3D", secret),
        _join("https://example.com/?url=https%3A%2F%2Fe.example%2F%3Fh%3DAuthor", "ization%253A%2520Be", "arer%2520", secret),
        _join("(cu", "rl -u alice:", secret, ") ok"),
        _join("[cu", "rl -u alice:", secret, "] ok"),
        _join("{cu", "rl -u alice:", secret, "} ok"),
        _join("cu", 'rl -u "alice:', secret, '" ok'),
        _join("cu", "rl -u 'alice:", secret, "' ok"),
        _join("[cu", "rl -u [REDACTED] :", secret, "] ok"),
        _join("[cu", "rl -u [REDACTED] ", secret, "] ok"),
        _join("cu", "rl -u [REDACTED] ", secret),
        # Wave 8: cli_token_eq, tc_plain, slash_only_pw_bare, pct-encoded bearer smuggling, ovh_cons_key
        _join("cli --to", "ken=", secret, " ok"),
        _join("cli --to", "ken=[REDACTED] ", secret),
        _join("cli --to", "ken=[REDACTED] ", secret, " ok"),
        _join("cli --to", "ken=[REDACTED] // ", secret),
        _join("cli --to", "ken=[REDACTED]", secret),
        _join("cu", "rl -u user:", secret, " ok"),
        _join("cu", "rl -u [REDACTED] ", secret, " ok"),
        _join("u/", secret, "@example.com/p"),
        _join("err: u/", secret, "@example.com/p"),
        _join("u/", "sec", "ret", "pass", "@example.com/p"),
        _join("user/", secret, "@example.com/p"),
        _join("u%2F", secret, "%40example.com%2Fp"),
        _join("u%252F", secret, "%2540example.com%252Fp"),
        _join("u/", secret, "%40example.com%2Fp"),
        _join("u%2F", secret, "@example.com/p"),
        _join("Author", "ization%3A%20Be", "arer%20[REDACTED] ", secret),
        _join("Author", "ization%3A%20Be", "arer%20[REDACTED] ", secret, " ok"),
        _join("Author", "ization%3A%20Be", "arer%20[REDACTED]%20", secret),
        _join("Author", "ization%3A%20Be", "arer%20[REDACTED]%20", secret, "%20ok"),
        _join("Author", "ization%3A%20Be", "arer%20%5BREDACTED%5D ", secret),
        _join("Author", "ization%3A%20Be", "arer%20[REDACTED] [REDACTED] ", secret),
        _join("Author", "ization%3A%20Be", "arer%20[REDACTED] // ", secret),
        _join("Author", "ization%253A%2520Be", "arer%2520[REDACTED] ", secret),
        _join("Author", "ization%253A%2520Be", "arer%2520[REDACTED]%2520", secret),
        _join("Author", "ization%3A Be", "arer [REDACTED] ", secret),
        _join("Author", "ization%3A%20[REDACTED] ", secret),
        _join("Be", "arer%20[REDACTED] ", secret),
        _join("Be", "arer%20[REDACTED]%20", secret),
        _join("Be", "arer%2520[REDACTED] ", secret),
        _join("Be", "arer%20[REDACTED] %5BREDACTED%5D ", secret),
        _join("ovh_cons_", 'key="', secret, '"'),
        _join("ovh_cons_", "key='", secret, "'"),
        _join("ovh_cons_", "key=", secret),
        _join("ovh-cons-", "key=", secret),
        _join("ovhcons", "key=", secret),
        _join("export OVH_CONS_", 'KEY="', secret, '"'),
        _join("MY_OVH_CONS_", "KEY=", secret),
        _join('{"ovh_cons_', 'key": "', secret, '"}'),
        _join('{\\"ovh_cons_', 'key\\": \\"', secret, '\\"}'),
        _join("ovh_cons_", "key: ", secret),
        _join("cmd --ovh-cons-", "key ", secret),
        _join("X-Ovh-Cons-", "Key: ", secret),
        _join("X-Ovh-Cons-", "Key ", secret),
        _join("ovh_cons_", "key%3D", secret),
        _join("ovh_cons_", "key%253D", secret),
        _join("X-Ovh-Cons-", "Key%3A%20", secret),
        _join("ovh_app_", 'key="', secret, '"'),
        _join("ovh_app_", "key='", secret, "'"),
        _join("ovh_app_", "key=", secret),
        _join("ovh-app-", "key=", secret),
        _join("ovhapp", "key=", secret),
        _join("export OVH_APP_", 'KEY="', secret, '"'),
        _join("MY_OVH_APP_", "KEY=", secret),
        _join('{"ovh_app_', 'key": "', secret, '"}'),
        _join("cmd --ovh-app-", "key ", secret),
        _join("X-Ovh-App-", "Key: ", secret),
        _join("X-Ovh-App-", "Key ", secret),
        _join("ovh_app_", "key%3D", secret),
        _join("ovh_app_", "key%253D", secret),
        _join("X-Ovh-App-", "Key%3A%20", secret),
        _join("bob/", "sec", "ret", "pass", "@example.com/p"),
        _join("u/", "sec", "ret", "pass", "@example.com"),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _join("MII", "EvgIBADANBgkqhkiG9w0", "BAQEFAASCBK", "A" * 47),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
    ]
    der_fragments = (
        "EvgIBADANBgkqhkiG9w0",
        "AwBQYDK2VwBCIEI",
        "fMA0GCSqGSIb3DQEBAQU",
    )
    age_fragments = ("Q" * 16, "q" * 16)
    for sample in leak_samples:
        once = gh_cache.sanitize_diagnostic(sample)
        twice = gh_cache.sanitize_diagnostic(once)
        assert secret not in once, once
        assert aws_key not in once, once
        for frag in der_fragments:
            assert frag not in once, once
        for frag in age_fragments:
            assert frag not in once, once
        assert "[RE[REDACTED]" not in once, once
        assert once == twice, (once, twice)

    # ISO-2022 charset designation sequences, bidi marks, and lone surrogates stripped cleanly.
    for ansi_in, ansi_exp in (
        ("\x1b(Bhello", "hello"),
        ("\x1b)0hello", "hello"),
        ("\x1b#8hello", "hello"),
        ("\x1b$)0hello", "hello"),
        ("\x1b%Ghello", "hello"),
        ("a\u061cb", "ab"),
        ("a\u202eb", "ab"),
        ("a\ud800b\udfffc", "abc"),
        ("\x1b[31m\ud800ok", "ok"),
    ):
        assert gh_cache.sanitize_diagnostic(ansi_in) == ansi_exp

    # Exact Wave 3/5/6/7 formatting, trailing CLI delimiter, & bracket-preservation invariants.
    assert gh_cache.sanitize_diagnostic(_join("https://", "[REDACTED]%2f", secret, "%40example.com/p")) == "https://[REDACTED]%40example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("http://", "alice:", secret, "%2Fx@example.com/p")) == "http://[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https://", "alice:", secret, "%2Fx%40example.com/p")) == "https://[REDACTED]%40example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https://", "user:/", secret, "%2Fx")) == "https://[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("[cu", "rl ", "-", "u alice:", secret, "]")) == _join("[cu", "rl ", "-", "u [REDACTED]]")
    assert gh_cache.sanitize_diagnostic(_join("[/api/web", "hooks/123456/", secret, "]")) == "[/api/webhooks/[REDACTED]]"
    assert gh_cache.sanitize_diagnostic(_join("[REDACTED]@", secret, "@example.com/a")) == "[REDACTED]@example.com/a"
    assert gh_cache.sanitize_diagnostic(_join("the be", "arer ", secret, " arrived")) == "the bearer [REDACTED] arrived"
    assert "wait=true" in gh_cache.sanitize_diagnostic(_join("/api/v9/web", "hooks/123456/", secret, "?wait=true"))
    assert gh_cache.sanitize_diagnostic(_join("https://[REDACTED]/", secret, "/x@example.com/p")) == "https://[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https%3A%2F%2F%5BREDACTED%5D%2F", secret, "%2Fx%40example.com%2Fp")) == "https%3A%2F%2F[REDACTED]%40example.com%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("/", secret, "@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("[REDACTED]@", secret)) == "[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("--user alice:", secret, "; done")) == "--user [REDACTED]; done"
    assert gh_cache.sanitize_diagnostic(_join("--user alice:", secret, ", next")) == "--user [REDACTED], next"
    assert gh_cache.sanitize_diagnostic(_join("--user alice:", secret, ".")) == "--user [REDACTED]."
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u alice:", secret, "; done")) == "curl -u [REDACTED]; done"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u alice:", secret, ", next")) == "curl -u [REDACTED], next"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u alice:", secret, ".")) == "curl -u [REDACTED]."
    assert gh_cache.sanitize_diagnostic(_join("--to", "ken=eyJ", "aaaaaaaaaa.", secret, "bbb.cccccc; done")) == "--token=[REDACTED]; done"
    assert gh_cache.sanitize_diagnostic(_join("[cu", "rl -u alice:", secret, ",]")) == "[curl -u [REDACTED],]"
    assert gh_cache.sanitize_diagnostic(_join("https%3A%2F%2F", "alice:", secret, "@example.com/p")) == "https%3A%2F%2F[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https%253A%252F%252F", "alice:", secret, "@example.com/p")) == "https%253A%252F%252F[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("https://[REDACTED]@", secret, "/p")) == "https://[REDACTED]/p"
    assert gh_cache.sanitize_diagnostic(_join("https%3A%2F%2F%5BREDACTED%5D%40", secret, "%2Fp")) == "https%3A%2F%2F[REDACTED]%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("https%253A%252F%252F%255BREDACTED%255D%2540", secret, "%252Fp")) == "https%253A%252F%252F[REDACTED]%252Fp"
    assert gh_cache.sanitize_diagnostic(_join("https://alice:", secret, "@", secret, "/p")) == "https://[REDACTED]/p"
    assert gh_cache.sanitize_diagnostic(_join("hf", "_", secret, "1234")) == "[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("u:", secret, "/x@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("u%3A", secret, "%2Fx%40example.com%2Fp")) == "[REDACTED]%40example.com%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("u%253A", secret, "%252Fx%2540example.com%252Fp")) == "[REDACTED]%2540example.com%252Fp"
    assert gh_cache.sanitize_diagnostic(_join("u:", "12345", "/x@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%3A%20Be", "arer%20", secret, "%26ok%3D1")) == "Authorization%3A%20[REDACTED]%26ok%3D1"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%253A%2520Be", "arer%2520", secret, "%2526ok%253D1")) == "Authorization%253A%2520[REDACTED]%2526ok%253D1"
    assert gh_cache.sanitize_diagnostic(_join("Coo", "kie%3A%20a%3D1%3B%20sid%3D", secret, "%26ok%3D1")) == "Cookie%3A%20[REDACTED]%26ok%3D1"
    assert gh_cache.sanitize_diagnostic(_join("%22Author", "ization%3A%20Be", "arer%20", secret, "%22")) == "%22Authorization%3A%20[REDACTED]%22"
    assert gh_cache.sanitize_diagnostic(_join("(Author", "ization%3A%20Be", "arer%20", secret, ")")) == "(Authorization%3A%20[REDACTED])"
    assert gh_cache.sanitize_diagnostic(_join("(cu", "rl ", "-", "u ", "alice", ":", secret, ") ok")) == "(curl -u [REDACTED]) ok"
    assert gh_cache.sanitize_diagnostic(_join("(cu", "rl ", "-", "u ", secret, ") ok")) == "(curl -u [REDACTED]) ok"
    assert gh_cache.sanitize_diagnostic(_join("[cu", "rl ", "-", "u ", "alice", ":", secret, "] ok")) == "[curl -u [REDACTED]] ok"
    assert gh_cache.sanitize_diagnostic(_join("{cu", "rl ", "-", "u ", "alice", ":", secret, "} ok")) == "{curl -u [REDACTED]} ok"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl ", "-", 'u "', "alice", ":", secret, '" ok')) == 'curl -u "[REDACTED]" ok'
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl ", "-", "u '", "alice", ":", secret, "' ok")) == "curl -u '[REDACTED]' ok"
    assert gh_cache.sanitize_diagnostic(_join("([cu", "rl ", "-", "u ", "alice", ":", secret, ",]) ok")) == "([curl -u [REDACTED],]) ok"
    assert gh_cache.sanitize_diagnostic("curl -u [REDACTED] https://example.com/ok") == "curl -u [REDACTED] https://example.com/ok"
    # Wave 8 exact output & idempotency invariants.
    assert gh_cache.sanitize_diagnostic(_join("cli --to", "ken=", secret, " ok")) == "cli --token=[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic("cli --token=[REDACTED] ok") == "cli --token=[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic("cli --token=[[REDACTED]] ok") == "cli --token=[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("cli --to", "ken=[REDACTED] ", secret)) == "cli --token=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("cli --to", "ken=[REDACTED] ", secret, " ok")) == "cli --token=[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("cli --to", "ken=[REDACTED] // ", secret)) == "cli --token=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("cli --to", "ken=[REDACTED]", secret)) == "cli --token=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("cli --to", "ken=[REDACTED]ok")) == "cli --token=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u user:", secret, " ok")) == "curl -u [REDACTED] ok"
    assert gh_cache.sanitize_diagnostic("curl -u [REDACTED] ok") == "curl -u [REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("cu", "rl -u [REDACTED] ", secret, " ok")) == "curl -u [REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("u/", secret, "@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("u/", "sec", "ret", "pass", "@example.com/p")) == "[REDACTED]@example.com/p"
    assert gh_cache.sanitize_diagnostic(_join("u%2F", secret, "%40example.com%2Fp")) == "[REDACTED]%40example.com%2Fp"
    assert gh_cache.sanitize_diagnostic(_join("u%252F", secret, "%2540example.com%252Fp")) == "[REDACTED]%2540example.com%252Fp"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%3A%20Be", "arer%20[REDACTED] ", secret)) == "Authorization%3A%20[REDACTED]"
    assert gh_cache.sanitize_diagnostic("Authorization%3A%20Bearer%20[REDACTED] ok") == "Authorization%3A%20[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%3A%20Be", "arer%20[REDACTED] ", secret, " ok")) == "Authorization%3A%20[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic("Authorization%3A%20Bearer%20[REDACTED]%20ok") == "Authorization%3A%20[REDACTED]%20ok"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%3A%20Be", "arer%20[REDACTED]%20", secret, "%20ok")) == "Authorization%3A%20[REDACTED]%20ok"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%253A%2520Be", "arer%2520[REDACTED] ", secret)) == "Authorization%253A%2520[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("Author", "ization%3A Be", "arer [REDACTED] ", secret)) == "Authorization%3A [REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("Be", "arer%20[REDACTED] ", secret)) == "Bearer%20[REDACTED]"
    assert gh_cache.sanitize_diagnostic("Bearer%20[REDACTED] ok") == "Bearer%20[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("Be", "arer%2520[REDACTED] ", secret)) == "Bearer%2520[REDACTED]"
    assert gh_cache.sanitize_diagnostic("Bearer%2520[REDACTED] ok") == "Bearer%2520[REDACTED] ok"
    assert gh_cache.sanitize_diagnostic(_join("ovh_cons_", 'key="', secret, '"')) == 'ovh_cons_key="[REDACTED]"'
    assert gh_cache.sanitize_diagnostic(_join("ovh-cons-", "key=", secret)) == "ovh-cons-key=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("ovhcons", "key=", secret)) == "ovhconskey=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("export OVH_CONS_", 'KEY="', secret, '"')) == 'export OVH_CONS_KEY="[REDACTED]"'
    assert gh_cache.sanitize_diagnostic(_join("ovh_cons_", "key%3D", secret)) == "ovh_cons_key%3D[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("ovh_cons_", "key%253D", secret)) == "ovh_cons_key%253D[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("cmd --ovh-cons-", "key ", secret)) == "cmd --ovh-cons-key [REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("X-Ovh-Cons-", "Key: ", secret)) == "X-Ovh-Cons-Key: [REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("ovhapp", "key=", secret)) == "ovhappkey=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("ovh_app_", "key=", secret)) == "ovh_app_key=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("ovh-app-", "key=", secret)) == "ovh-app-key=[REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("cmd --ovh-app-", "key ", secret)) == "cmd --ovh-app-key [REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("X-Ovh-App-", "Key: ", secret)) == "X-Ovh-App-Key: [REDACTED]"
    assert gh_cache.sanitize_diagnostic(_join("X-Ovh-App-", "Key ", secret)) == "X-Ovh-App-Key [REDACTED]"
    # C1 Pass-2/3 idempotency invariants across all 4 handlers.
    for raw_inp, expected_out in (
        (_join("cli --to", "ken=", secret, " owner/repo"), "cli --token=[REDACTED] owner/repo"),
        (_join("cu", "rl -u user:", secret, " example.com/api"), "curl -u [REDACTED] example.com/api"),
        (_join("Author", "ization%3A%20Be", "arer%20", secret, "%20done"), "Authorization%3A%20[REDACTED]%20done"),
        (_join("Be", "arer%20", secret, "%20done"), "Bearer%20[REDACTED]%20done"),
        (_join("cli --to", "ken=[REDACTED] ", secret, " ok"), "cli --token=[REDACTED] ok"),
        ("cli --token=[REDACTED] retry", "cli --token=[REDACTED] retry"),
        ("cli --token=[REDACTED] Api.Example.com:8080", "cli --token=[REDACTED] Api.Example.com:8080"),
        ("cli --token=[REDACTED] page=2", "cli --token=[REDACTED] page=2"),
        (_join("cli --to", "ken=[REDACTED] ", "DEAD", "1234"), "cli --token=[REDACTED]"),
        (_join("cli --to", "ken=[REDACTED] ", "dG9r", "ZW4x=="), "cli --token=[REDACTED]"),
        (_join("cli --to", "ken=//[REDACTED] ", "retry"), "cli --token=[REDACTED] retry"),
        (_join("cli --to", "ken=[REDACTED] [REDACTED] ", "retry"), "cli --token=[REDACTED] retry"),
        ("curl -u [REDACTED] retry", "curl -u [REDACTED] retry"),
        (_join("cu", "rl -u [REDACTED] ", "DEAD", "1234 ok"), "curl -u [REDACTED] ok"),
        (_join("Author", "ization%3A%20Be", "arer%20[REDACTED] ", secret), "Authorization%3A%20[REDACTED]"),
        (_join("Author", "ization%3A%20Be", "arer%20[REDACTED]%20", secret), "Authorization%3A%20[REDACTED]"),
        ("Authorization%3A%20Bearer%20[REDACTED]%20retry", "Authorization%3A%20[REDACTED]%20retry"),
        ("Authorization%3A%20Bearer%20[REDACTED] retry", "Authorization%3A%20[REDACTED] retry"),
        ("Authorization%3A%20Bearer%20[REDACTED] [REDACTED] retry", "Authorization%3A%20[REDACTED] retry"),
        ("Bearer%20[REDACTED] retry", "Bearer%20[REDACTED] retry"),
        ("Bearer%2520[REDACTED] retry", "Bearer%2520[REDACTED] retry"),
        ("Bearer%20[REDACTED]%20[REDACTED]%20retry", "Bearer%20[REDACTED]%20retry"),
        (_join("bob/", "sec", "ret", "pass", "@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", "sec", "ret", "pass", "@example.com"), "[REDACTED]@example.com"),
        (_join("user/", "sec", "ret", "pass", "@example.com"), "[REDACTED]@example.com"),
        # Round 2 C1: repeated auth-scheme smuggling.
        (_join("Be", "arer [REDACTED] Be", "arer ", secret), "Bearer [REDACTED]"),
        (_join("Ba", "sic [REDACTED] Ba", "sic ", secret), "Basic [REDACTED]"),
        (_join("To", "ken [REDACTED] Be", "arer ", secret, " retry"), "Token [REDACTED] retry"),
        (_join("Be", "arer [REDACTED] Be", "arer ", secret, " Be", "arer ", secret), "Bearer [REDACTED]"),
        (_join("Be", "arer ", secret, " Be", "arer ", secret), "Bearer [REDACTED]"),
        (_join("Be", "arer%20[REDACTED]%20Be", "arer%20", secret), "Bearer%20[REDACTED]"),
        (_join("Be", "arer%2520[REDACTED]%2520Be", "arer%2520", secret), "Bearer%2520[REDACTED]"),
        (_join("Be", "arer%20[REDACTED]%20%5BREDACTED%5D%20Be", "arer%20", secret), "Bearer%20[REDACTED]"),
        (_join("Author", "ization%3A%20Be", "arer%20[REDACTED]%20[REDACTED]%20Be", "arer%20", secret), "Authorization%3A%20[REDACTED]"),
        (_join("Author", "ization%3A%20Be", "arer%20%5BREDACTED%5D%20%5BREDACTED%5D%20Be", "arer%20", secret), "Authorization%3A%20[REDACTED]"),
        (_join("Author", "ization%3A%20Be", "arer%20[REDACTED]%20Be", "arer%20", secret, "%20ok"), "Authorization%3A%20[REDACTED]%20ok"),
        ("Bearer [REDACTED] Bearer failed", "Bearer [REDACTED] Bearer failed"),
        ("Bearer [REDACTED] Bearer ok", "Bearer [REDACTED] Bearer ok"),
        # Round 2 Decision A: unified _looks_like_smuggled_secret & chained-stop rules.
        (_join("cli --to", "ken=[REDACTED] -", "s3cr", "3tTok99"), "cli --token=[REDACTED]"),
        (_join("Be", "arer [REDACTED] -", "s3cr", "3tTok99"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "Ab", "12c"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "tok", "123"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "MySec", "Tok"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "mysec", "ret"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "user", "passw"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "myapi", "key"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "mypriv", "key"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "long", "tokx"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "abc", "def=="), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "aaaaaa", ".bbbbbb", ".cccccc"), "Bearer [REDACTED]"),
        (_join("Be", "arer [REDACTED] ", "AbCd1234", "/EfGh5678"), "Bearer [REDACTED]"),
        ("Bearer [REDACTED] [REDACTED] ok", "Bearer [REDACTED] ok"),
        ("Bearer [REDACTED] [REDACTED] done", "Bearer [REDACTED] done"),
        ("Bearer [REDACTED] [REDACTED] retry", "Bearer [REDACTED] retry"),
        ("Bearer [REDACTED] [REDACTED] next", "Bearer [REDACTED] next"),
        ("Bearer [REDACTED] [REDACTED] end", "Bearer [REDACTED] end"),
        ("Bearer [REDACTED] [REDACTED] subcommand", "Bearer [REDACTED] subcommand"),
        ("Bearer [REDACTED] [REDACTED] --verbose", "Bearer [REDACTED] --verbose"),
        ("Bearer [REDACTED] [REDACTED] -v", "Bearer [REDACTED] -v"),
        ("Bearer [REDACTED] [REDACTED] X-Ok:", "Bearer [REDACTED] X-Ok:"),
        ("Bearer [REDACTED] [REDACTED] HTTPS://example.com", "Bearer [REDACTED] HTTPS://example.com"),
        ("Bearer [REDACTED] [REDACTED] page=2", "Bearer [REDACTED] page=2"),
        ("Bearer [REDACTED] sha256", "Bearer [REDACTED] sha256"),
        ("Bearer [REDACTED] oauth2", "Bearer [REDACTED] oauth2"),
        ("Bearer [REDACTED] ed25519", "Bearer [REDACTED] ed25519"),
        ("Bearer [REDACTED] rsa2048", "Bearer [REDACTED] rsa2048"),
        ("Bearer [REDACTED] x509", "Bearer [REDACTED] x509"),
        ("Bearer [REDACTED] ValueError", "Bearer [REDACTED] ValueError"),
        ("Bearer [REDACTED] RuntimeException", "Bearer [REDACTED] RuntimeException"),
        ("Bearer [REDACTED] DeprecationWarning", "Bearer [REDACTED] DeprecationWarning"),
        ("Bearer [REDACTED] owner/repo", "Bearer [REDACTED] owner/repo"),
        # Round 2 C4: AWS4 balanced brackets, %09, smuggled tail, opaque leading token.
        ("AWS4-HMAC-SHA256 Signature=[REDACTED]", "AWS4-HMAC-SHA256 [REDACTED]"),
        ("[AWS4-HMAC-SHA256 Signature=[REDACTED]]", "[AWS4-HMAC-SHA256 [REDACTED]]"),
        (_join("AWS4-HMAC-SHA256 Sig", "nature=[REDACTED] ", secret), "AWS4-HMAC-SHA256 [REDACTED]"),
        (_join("AWS4-HMAC-SHA256 Sig", "nature=[REDACTED] ", secret, " ok"), "AWS4-HMAC-SHA256 [REDACTED] ok"),
        ("AWS4-HMAC-SHA256 Signature=[REDACTED] [REDACTED] retry", "AWS4-HMAC-SHA256 [REDACTED] retry"),
        (_join("AWS4-HMAC-SHA256%09Cred", "ential=abc, SignedHeaders=host, Sig", "nature=", secret), "AWS4-HMAC-SHA256%09[REDACTED]"),
        (_join("AWS4-HMAC-SHA256%09Sig", "nature=[REDACTED]%09", secret), "AWS4-HMAC-SHA256%09[REDACTED]"),
        (_join("AWS4-HMAC-SHA256 opaque", "Tok99, Sig", "nature=", secret), "AWS4-HMAC-SHA256 [REDACTED]"),
        (_join("AWS4-HMAC-SHA256 [REDACTED], Sig", "nature=", secret), "AWS4-HMAC-SHA256 [REDACTED]"),
        ("AWS4-HMAC-SHA256 failed, see docs", "AWS4-HMAC-SHA256 failed, see docs"),
        # Round 2 I1: KV/YAML/enc/nocolon/colon-header idempotency & stopword preservation.
        (_join("to", "ken=", secret, " retry"), "token=[REDACTED] retry"),
        ("token=[REDACTED] [REDACTED] ok", "token=[REDACTED] ok"),
        ("token=[REDACTED] [REDACTED] retry", "token=[REDACTED] retry"),
        (_join("to", "ken: ", secret, " retry"), "token: [REDACTED] retry"),
        (_join("to", "ken%3D", secret, "%20retry"), "token%3D[REDACTED]%20retry"),
        (_join("to", "ken%253D", secret, "%2520retry"), "token%253D[REDACTED]%2520retry"),
        ("token%3D[REDACTED]%20[REDACTED]%20ok", "token%3D[REDACTED]%20ok"),
        (_join("X-Api-K", "ey ", secret, " retry"), "X-Api-Key [REDACTED] retry"),
        ("X-Api-Key [REDACTED] [REDACTED] ok", "X-Api-Key [REDACTED] ok"),
        ("X-Ovh-Cons-Key: [REDACTED] retry", "X-Ovh-Cons-Key: [REDACTED] retry"),
        ("X-Ovh-App-Key: [REDACTED] retry", "X-Ovh-App-Key: [REDACTED] retry"),
        ("X-Ovh-Cons-Key: [REDACTED] [REDACTED] ok", "X-Ovh-Cons-Key: [REDACTED] ok"),
        (_join("X-Ovh-Cons-Key: [REDACTED] ", secret), "X-Ovh-Cons-Key: [REDACTED]"),
        # Round 2 I2: trailing flags/args & uppercase scheme.
        ("cli --token=[REDACTED] --verbose", "cli --token=[REDACTED] --verbose"),
        ("cli --token=[REDACTED] [REDACTED] --verbose", "cli --token=[REDACTED] --verbose"),
        ("cli --token=[REDACTED] -v", "cli --token=[REDACTED] -v"),
        ("cli --token=[[REDACTED]] ok", "cli --token=[REDACTED] ok"),
        ("cli --token=[[REDACTED]] done", "cli --token=[REDACTED] done"),
        ("cli --token=[[REDACTED]] retry", "cli --token=[REDACTED] retry"),
        ("cli --token=[REDACTED] // retry", "cli --token=[REDACTED] retry"),
        ("curl -u [REDACTED] HTTPS://example.com", "curl -u [REDACTED] HTTPS://example.com"),
        ("curl -u [REDACTED] HTTP://example.com", "curl -u [REDACTED] HTTP://example.com"),
        ("curl -u [REDACTED] [REDACTED] retry", "curl -u [REDACTED] retry"),
        ("curl -u [REDACTED] [[REDACTED]] done", "curl -u [REDACTED] done"),
        # Round 2 I3: IPv6, 4-label numeric host, leading/nested/scheme slash-only bare userinfo.
        (_join("u/", secret, "@[::1]/p"), "[REDACTED]@[::1]/p"),
        (_join("u/", secret, "@[2001:db8::1]:8080/p"), "[REDACTED]@[2001:db8::1]:8080/p"),
        (_join("u/", secret, "@999.999.999.999/p"), "[REDACTED]@999.999.999.999/p"),
        (_join("/u/", secret, "@example.com/p"), "/[REDACTED]@example.com/p"),
        (_join("a/u/", secret, "@example.com/p"), "a/[REDACTED]@example.com/p"),
        (_join("https://u/", secret, "@example.com/p"), "https://[REDACTED]@example.com/p"),
        (_join("https://user/", secret, "@example.com/p"), "https://[REDACTED]@example.com/p"),
        ("/u/alice@example.com/p", "/u/alice@example.com/p"),
        ("a/u/alice@example.com/p", "a/u/alice@example.com/p"),
        ("https://u/alice@example.com/p", "https://u/alice@example.com/p"),
        # Round 3 C1: YAML [REDACTED] Bearer/Basic/token chains without stray ']'.
        (_join("to", "ken: [REDACTED] Be", "arer ", secret), "token: [REDACTED]"),
        (_join("to", "ken: [REDACTED] Ba", "sic ", secret), "token: [REDACTED]"),
        (_join("to", "ken: [REDACTED] to", "ken ", secret), "token: [REDACTED]"),
        (_join("to", "ken: [REDACTED] Be", "arer ", secret, " ok"), "token: [REDACTED] ok"),
        (_join("to", "ken: [REDACTED] Ba", "sic ", secret, " ok"), "token: [REDACTED] ok"),
        (_join("to", "ken: [REDACTED] to", "ken ", secret, " ok"), "token: [REDACTED] ok"),
        ("token: [REDACTED] Bearer [[REDACTED]]", "token: [REDACTED]"),
        ("token: [REDACTED] Basic [[REDACTED]] ok", "token: [REDACTED] ok"),
        ("token: [REDACTED] token [[REDACTED]]", "token: [REDACTED]"),
        ("token: [REDACTED] Bearer [REDACTED]", "token: [REDACTED]"),
        ("token: [REDACTED] Bearer [REDACTED] ok", "token: [REDACTED] ok"),
        # Round 3 C2: AWS4 standalone opaque b64 with trailing '=' padding.
        (_join("AWS4-HMAC-SHA256 AbCd", "1234==, Sig", "nature=", secret), "AWS4-HMAC-SHA256 [REDACTED]"),
        (_join("AWS4-HMAC-SHA256 AbCd", "1234=, Sig", "nature=", secret), "AWS4-HMAC-SHA256 [REDACTED]"),
        ("AWS4-HMAC-SHA256 SignedHeaders=, Signature=[REDACTED]", "AWS4-HMAC-SHA256 SignedHeaders=, Signature=[REDACTED]"),
        ("AWS4-HMAC-SHA256 a=b, Signature=[REDACTED]", "AWS4-HMAC-SHA256 a=b, Signature=[REDACTED]"),
        # Round 3 C3: bare userinfo optional ws + :// before [REDACTED]@ and two-segment u/<S>/p@.
        (_join("u/", secret, ": [REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", secret, " :[REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", secret, " : [REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", secret, "/ [REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", secret, " /[REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", secret, "/[REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("users/", secret, "/[REDACTED]@example.com/p"), "users/[REDACTED]@example.com/p"),
        (_join("users/", secret, "/ [REDACTED]@example.com/p"), "users/[REDACTED]@example.com/p"),
        (_join("u/", secret, "/p@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", "sec", "ret", "pass", "/p@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("err: u/", secret, ": [REDACTED]@example.com/p"), "err: [REDACTED]@example.com/p"),
        (_join("u%2F", secret, "%2F%5BREDACTED%5D%40example.com%2Fp"), "[REDACTED]%40example.com%2Fp"),
        (_join("users%2F", secret, "%2F%5BREDACTED%5D%40example.com%2Fp"), "users%2F[REDACTED]%40example.com%2Fp"),
        (_join("u%2F", secret, "%2Fp%40example.com%2Fp"), "[REDACTED]%40example.com%2Fp"),
        ("email: [REDACTED]@example.com", "email: [REDACTED]@example.com"),
        ("err: alice: [REDACTED]@example.com", "err: alice: [REDACTED]@example.com"),
        ("u/alice/p@example.com/p", "u/alice/p@example.com/p"),
        ("u/alice/[REDACTED]@example.com/p", "u/alice/[REDACTED]@example.com/p"),
        ("users/alice/[REDACTED]@example.com/p", "users/alice/[REDACTED]@example.com/p"),
        # Round 3 I1: trailing :/%3a/%253a, non-ASCII lowercase stem, and key= before quotes/[REDACTED].
        (_join("to", "ken=[REDACTED] mypar", "am1=\"hello\""), "token=[REDACTED] myparam1=\"hello\""),
        (_join("to", "ken=[REDACTED] mysec", "ret=\"hello\""), "token=[REDACTED] mysecret=\"hello\""),
        (_join("to", "ken=[REDACTED] my_sec", "ret=\"", secret, "\""), "token=[REDACTED] my_secret=\"[REDACTED]\""),
        (_join("to", "ken=[REDACTED] mypar", "am1='hello'"), "token=[REDACTED] myparam1='hello'"),
        (_join("to", "ken%3D[REDACTED]%20mypar", "am1%3D%22hello%22"), "token%3D[REDACTED]%20myparam1%3D%22hello%22"),
        (_join("to", "ken%253D[REDACTED]%2520mypar", "am1%253D%2522hello%2522"), "token%253D[REDACTED]%2520myparam1%253D%2522hello%2522"),
        (_join("Be", "arer [REDACTED] caf\u00e9sec", "ret"), "Bearer [REDACTED] caf\u00e9secret"),
        ("Bearer [REDACTED] X-Ok%3A", "Bearer [REDACTED] X-Ok%3A"),
        ("Bearer [REDACTED] X-Ok%253A", "Bearer [REDACTED] X-Ok%253A"),
        ("Bearer [REDACTED] Note:", "Bearer [REDACTED] Note:"),
        # Round 3 I2: stop_fn before _looks_like_smuggled_secret in _consume_secret_red_chain.
        (_join("to", "ken%3D", secret, "%20X-Ok%3A%201"), "token%3D[REDACTED]%20X-Ok%3A%201"),
        (_join("to", "ken%253D", secret, "%2520X-Ok%253A%25201"), "token%253D[REDACTED]%2520X-Ok%253A%25201"),
        ("token%3D[REDACTED]%20X-Ok%3A%201", "token%3D[REDACTED]%20X-Ok%3A%201"),
        ("token%253D[REDACTED]%2520X-Ok%253A%25201", "token%253D[REDACTED]%2520X-Ok%253A%25201"),
        # Round 3 I3: _is_chained_stop_tok_enc before _looks_like_smuggled_secret in _redact_auth_scheme_enc.
        ("Bearer%20%5BREDACTED%5D%20HTTPS%3A%2F%2Fexample.com", "Bearer%20%5BREDACTED%5D%20HTTPS%3A%2F%2Fexample.com"),
        ("Bearer%2520%255BREDACTED%255D%2520HTTPS%253A%252F%252Fexample.com", "Bearer%2520%255BREDACTED%255D%2520HTTPS%253A%252F%252Fexample.com"),
        # Round 3 I4: trailing punctuation after Bearer [REDACTED], non-secret kv, and auth scheme headers.
        ("Bearer [REDACTED].", "Bearer [REDACTED]."),
        ("Bearer [REDACTED]:", "Bearer [REDACTED]:"),
        ("X-Api-Key: [REDACTED] key=val", "X-Api-Key: [REDACTED] key=val"),
        ("X-Api-Key: [REDACTED] [REDACTED] key=val", "X-Api-Key: [REDACTED] key=val"),
        ("Authorization: Bearer [REDACTED] retry", "Authorization: [REDACTED] retry"),
        ("Authorization: Bearer [REDACTED] ok", "Authorization: [REDACTED] ok"),
        ("Authorization: Bearer [REDACTED] done", "Authorization: [REDACTED] done"),
        ("Authorization: Bearer [REDACTED] --verbose", "Authorization: [REDACTED] --verbose"),
        ("Authorization: Bearer [REDACTED] HTTPS://example.com", "Authorization: [REDACTED] HTTPS://example.com"),
    ):
        p1 = gh_cache.sanitize_diagnostic(raw_inp)
        p2 = gh_cache.sanitize_diagnostic(p1)
        p3 = gh_cache.sanitize_diagnostic(p2)
        assert p1 == expected_out, (raw_inp, p1, expected_out)
        assert p2 == p1, (raw_inp, p1, p2)
        assert p3 == p2, (raw_inp, p2, p3)

    # I1: strict ASN.1 DER SPKI / PKCS#1 builders and forgery rejection.
    def _der_len(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(raw)]) + raw

    def _der_tlv(tag: int, body: bytes) -> bytes:
        return bytes([tag]) + _der_len(len(body)) + body

    def _wrap_b64(data: bytes, width: int = 64) -> str:
        encoded = base64.b64encode(data).decode("ascii")
        return "\n".join(encoded[i:i + width] for i in range(0, len(encoded), width))

    rsa_mod = b"\x00\xc5" + bytes(range(1, 255)) + b"\x01"
    valid_pkcs1_rsa_der = _der_tlv(0x30, _der_tlv(0x02, rsa_mod) + _der_tlv(0x02, b"\x01\x00\x01"))
    valid_pkcs1_rsa_b64 = base64.b64encode(valid_pkcs1_rsa_der).decode("ascii")
    rsa_alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    valid_rsa_spki_der = _der_tlv(0x30, rsa_alg_id + _der_tlv(0x03, b"\x00" + valid_pkcs1_rsa_der))
    valid_rsa_spki_b64 = base64.b64encode(valid_rsa_spki_der).decode("ascii")
    ed25519_alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2b6570")))
    valid_ed25519_spki_der = _der_tlv(0x30, ed25519_alg_id + _der_tlv(0x03, b"\x00" + bytes(range(32))))
    valid_ed25519_spki_b64 = base64.b64encode(valid_ed25519_spki_der).decode("ascii")
    ec_alg_id = _der_tlv(
        0x30,
        _der_tlv(0x06, bytes.fromhex("2a8648ce3d0201"))
        + _der_tlv(0x06, bytes.fromhex("2a8648ce3d030107")),
    )
    valid_ec_spki_der = _der_tlv(0x30, ec_alg_id + _der_tlv(0x03, b"\x00\x04" + bytes(range(64))))
    valid_ec_spki_b64 = base64.b64encode(valid_ec_spki_der).decode("ascii")
    valid_ec_comp_der = _der_tlv(0x30, ec_alg_id + _der_tlv(0x03, b"\x00\x02" + bytes(range(32))))
    x25519_alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2b656e")))
    valid_x25519_spki_der = _der_tlv(0x30, x25519_alg_id + _der_tlv(0x03, b"\x00" + bytes(range(32))))
    ed448_alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2b6571")))
    valid_ed448_spki_der = _der_tlv(0x30, ed448_alg_id + _der_tlv(0x03, b"\x00" + bytes(57)))
    x448_alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2b656f")))
    valid_x448_spki_der = _der_tlv(0x30, x448_alg_id + _der_tlv(0x03, b"\x00" + bytes(56)))
    dsa_p = b"\x00\xc5" + bytes(62) + b"\x01"
    dsa_q = b"\x00\x91" + bytes(18) + b"\x01"
    dsa_g = b"\x02"
    dsa_params = _der_tlv(0x30, _der_tlv(0x02, dsa_p) + _der_tlv(0x02, dsa_q) + _der_tlv(0x02, dsa_g))
    dsa_alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a8648ce380401")) + dsa_params)
    valid_dsa_spki_der = _der_tlv(0x30, dsa_alg_id + _der_tlv(0x03, b"\x00" + _der_tlv(0x02, b"\x05")))
    fake_oid_der = _der_tlv(
        0x30,
        _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a0304"))) + _der_tlv(0x03, b"\x00" + bytes(140)),
    )
    fake_oid_b64 = base64.b64encode(fake_oid_der).decode("ascii")
    # C2 adversarial forgeries.
    ed25519_short_b64 = base64.b64encode(
        _der_tlv(0x30, ed25519_alg_id + _der_tlv(0x03, b"\x00" + bytes(31)))
    ).decode("ascii")
    ed25519_long_b64 = base64.b64encode(
        _der_tlv(0x30, ed25519_alg_id + _der_tlv(0x03, b"\x00" + bytes(33)))
    ).decode("ascii")
    ed25519_with_null_b64 = base64.b64encode(
        _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2b6570")) + b"\x05\x00") + _der_tlv(0x03, b"\x00" + bytes(32)))
    ).decode("ascii")
    x25519_wrong_len_b64 = base64.b64encode(
        _der_tlv(0x30, x25519_alg_id + _der_tlv(0x03, b"\x00" + bytes(31)))
    ).decode("ascii")
    ed448_wrong_len_b64 = base64.b64encode(
        _der_tlv(0x30, ed448_alg_id + _der_tlv(0x03, b"\x00" + bytes(56)))
    ).decode("ascii")
    x448_wrong_len_b64 = base64.b64encode(
        _der_tlv(0x30, x448_alg_id + _der_tlv(0x03, b"\x00" + bytes(57)))
    ).decode("ascii")
    rsa_no_null_b64 = base64.b64encode(
        _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a864886f70d010101"))) + _der_tlv(0x03, b"\x00" + valid_pkcs1_rsa_der))
    ).decode("ascii")
    rsa_garbage_bits_b64 = base64.b64encode(
        _der_tlv(0x30, rsa_alg_id + _der_tlv(0x03, b"\x00" + bytes(range(140))))
    ).decode("ascii")
    even_mod = b"\x00\xc5" + bytes(62) + b"\x02"
    even_mod_rsa = rsa_mod[:-1] + b"\x02"
    short_mod = b"\x00\xc5" + bytes(61) + b"\x01"
    pkcs1_even_mod = _der_tlv(0x30, _der_tlv(0x02, even_mod_rsa) + _der_tlv(0x02, b"\x01\x00\x01"))
    pkcs1_e1 = _der_tlv(0x30, _der_tlv(0x02, rsa_mod) + _der_tlv(0x02, b"\x01"))
    pkcs1_e2 = _der_tlv(0x30, _der_tlv(0x02, rsa_mod) + _der_tlv(0x02, b"\x02"))
    pkcs1_short_mod = _der_tlv(0x30, _der_tlv(0x02, short_mod) + _der_tlv(0x02, b"\x01\x00\x01"))
    rsa_even_mod_b64 = base64.b64encode(_der_tlv(0x30, rsa_alg_id + _der_tlv(0x03, b"\x00" + pkcs1_even_mod))).decode("ascii")
    rsa_e1_b64 = base64.b64encode(_der_tlv(0x30, rsa_alg_id + _der_tlv(0x03, b"\x00" + pkcs1_e1))).decode("ascii")
    rsa_e2_b64 = base64.b64encode(_der_tlv(0x30, rsa_alg_id + _der_tlv(0x03, b"\x00" + pkcs1_e2))).decode("ascii")
    ec_fake_curve_b64 = base64.b64encode(
        _der_tlv(
            0x30,
            _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a8648ce3d0201")) + _der_tlv(0x06, bytes.fromhex("2a0304")))
            + _der_tlv(0x03, b"\x00\x04" + bytes(64)),
        )
    ).decode("ascii")
    ec_bad_prefix_b64 = base64.b64encode(
        _der_tlv(0x30, ec_alg_id + _der_tlv(0x03, b"\x00\x05" + bytes(64)))
    ).decode("ascii")
    ec_wrong_len_b64 = base64.b64encode(
        _der_tlv(0x30, ec_alg_id + _der_tlv(0x03, b"\x00\x04" + bytes(63)))
    ).decode("ascii")
    dsa_no_params_b64 = base64.b64encode(
        _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a8648ce380401"))) + _der_tlv(0x03, b"\x00" + _der_tlv(0x02, b"\x05")))
    ).decode("ascii")
    dsa_bad_params_b64 = base64.b64encode(
        _der_tlv(
            0x30,
            _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a8648ce380401")) + _der_tlv(0x30, b"\x04\x40" + bytes(64)))
            + _der_tlv(0x03, b"\x00" + _der_tlv(0x02, b"\x05")),
        )
    ).decode("ascii")
    dsa_even_p_params = _der_tlv(0x30, _der_tlv(0x02, even_mod) + _der_tlv(0x02, dsa_q) + _der_tlv(0x02, dsa_g))
    dsa_even_p_b64 = base64.b64encode(
        _der_tlv(
            0x30,
            _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex("2a8648ce380401")) + dsa_even_p_params)
            + _der_tlv(0x03, b"\x00" + _der_tlv(0x02, b"\x05")),
        )
    ).decode("ascii")
    dsa_bad_y_b64 = base64.b64encode(
        _der_tlv(0x30, dsa_alg_id + _der_tlv(0x03, b"\x00" + _der_tlv(0x02, b"\x00")))
    ).decode("ascii")
    trailing_rsa_spki_b64 = base64.b64encode(valid_rsa_spki_der + b"\x01\x02\x03\x04").decode("ascii")
    truncated_rsa_b64 = _join("MIIBIjAN", "BgkqhkiG9w0BAQEFAAOCAQ8A", "A" * 40)
    forged_pkcs1_b64 = _join("MIIBCg", "KCAQEA", "A" * 64)

    all_c2_spki_forgeries = (
        ed25519_short_b64,
        ed25519_long_b64,
        ed25519_with_null_b64,
        x25519_wrong_len_b64,
        ed448_wrong_len_b64,
        x448_wrong_len_b64,
        rsa_no_null_b64,
        rsa_garbage_bits_b64,
        rsa_even_mod_b64,
        rsa_e1_b64,
        rsa_e2_b64,
        ec_fake_curve_b64,
        ec_bad_prefix_b64,
        ec_wrong_len_b64,
        dsa_no_params_b64,
        dsa_bad_params_b64,
        dsa_even_p_b64,
        dsa_bad_y_b64,
    )
    all_c2_pkcs1_forgeries = (
        base64.b64encode(pkcs1_even_mod).decode("ascii"),
        base64.b64encode(pkcs1_e1).decode("ascii"),
        base64.b64encode(pkcs1_e2).decode("ascii"),
        base64.b64encode(pkcs1_short_mod).decode("ascii"),
    )
    for bad_b64 in all_c2_spki_forgeries:
        assert not gh_cache._is_valid_spki_der(bad_b64, allow_pkcs1_rsa=True), bad_b64
        pem_bad = "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), bad_b64, _join("-----E", "ND PUB", "LIC KEY-----")])
        assert gh_cache.sanitize_diagnostic(pem_bad) == "[REDACTED]", bad_b64
    for bad_b64 in all_c2_pkcs1_forgeries:
        assert not gh_cache._is_valid_spki_der(bad_b64, allow_pkcs1_rsa=True), bad_b64
        assert not gh_cache._is_valid_spki_der(bad_b64, pkcs1_only=True), bad_b64
        pem_bad = "\n".join([_join("-----BE", "GIN RSA PUB", "LIC KEY-----"), bad_b64, _join("-----E", "ND RSA PUB", "LIC KEY-----")])
        assert gh_cache.sanitize_diagnostic(pem_bad) == "[REDACTED]", bad_b64
    assert gh_cache._is_valid_spki_der(valid_rsa_spki_b64)
    assert gh_cache._is_valid_spki_der(valid_pkcs1_rsa_b64, pkcs1_only=True)
    assert gh_cache._is_valid_spki_der(valid_ed25519_spki_b64)
    assert gh_cache._is_valid_spki_der(valid_ec_spki_b64)
    assert gh_cache._is_valid_spki_der(base64.b64encode(valid_ec_comp_der).decode("ascii"))
    assert gh_cache._is_valid_spki_der(base64.b64encode(valid_x25519_spki_der).decode("ascii"))
    assert gh_cache._is_valid_spki_der(base64.b64encode(valid_ed448_spki_der).decode("ascii"))
    assert gh_cache._is_valid_spki_der(base64.b64encode(valid_x448_spki_der).decode("ascii"))
    assert gh_cache._is_valid_spki_der(base64.b64encode(valid_dsa_spki_der).decode("ascii"))

    for forged_spki in (
        truncated_rsa_b64,
        trailing_rsa_spki_b64,
        fake_oid_b64,
        forged_pkcs1_b64,
        rsa_no_null_b64,
        rsa_garbage_bits_b64,
        rsa_even_mod_b64,
        rsa_e1_b64,
        rsa_e2_b64,
        "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), truncated_rsa_b64, _join("-----E", "ND PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), trailing_rsa_spki_b64, _join("-----E", "ND PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), fake_oid_b64, _join("-----E", "ND PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN RSA PUB", "LIC KEY-----"), forged_pkcs1_b64, _join("-----E", "ND RSA PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), valid_rsa_spki_b64, _join("-----E", "ND RSA PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN RSA PUB", "LIC KEY-----"), valid_rsa_spki_b64, _join("-----E", "ND RSA PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), valid_pkcs1_rsa_b64, _join("-----E", "ND PUB", "LIC KEY-----")]),
        "\n".join([_join("-----BE", "GIN PUB", "LIC KEY-----"), valid_rsa_spki_b64[:64], "BBBB" * 10]),
        "\n".join([_join("-----BE", "GIN EC PUB", "LIC KEY-----"), valid_ec_spki_b64, _join("-----E", "ND EC PUB", "LIC KEY-----")]),
        # Round 2 C3: forged multiline PUBLIC KEY PEM body lines must never leak.
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _join("MIIBIjAN", "BgkqhkiG9w0BAQEFAAOCAQ8A ", secret),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN RSA PUB", "LIC KEY-----"),
            _join("MIIBCg", "KCAQEA ", secret),
            _join("-----E", "ND RSA PUB", "LIC KEY-----"),
        ]),
    ):
        cleaned = gh_cache.sanitize_diagnostic(forged_spki)
        assert cleaned == "[REDACTED]", (forged_spki, cleaned)
        assert gh_cache.sanitize_diagnostic(cleaned) == cleaned

    forged_pub_then_priv = "\n".join([
        _join("-----BE", "GIN PUB", "LIC KEY-----"),
        _join("MIIBIjAN ", secret),
        _join("-----BE", "GIN PRI", "VATE KEY-----"),
        secret,
        _join("-----E", "ND PRI", "VATE KEY-----"),
    ])
    fptp_cleaned = gh_cache.sanitize_diagnostic(forged_pub_then_priv)
    assert fptp_cleaned == "[REDACTED]\n[REDACTED]" and secret not in fptp_cleaned
    forged_pub_tail = "\n".join([
        _join("-----BE", "GIN PUB", "LIC KEY-----"),
        _join("MIIBIjAN ", secret),
        _join("-----E", "ND PUB", "LIC KEY----- after"),
    ])
    assert gh_cache.sanitize_diagnostic(forged_pub_tail) == "[REDACTED]\nafter"

    mixed_pem = _join(
        "-----BE", "GIN PUB", "LIC KEY----- ",
        valid_rsa_spki_b64,
        " -----E", "ND PUB", "LIC KEY----- ",
        "-----BE", "GIN PRI", "VATE KEY----- ", secret, " -----E", "ND PRI", "VATE KEY-----",
    )
    mixed_cleaned = gh_cache.sanitize_diagnostic(mixed_pem)
    assert "PUBLIC KEY" in mixed_cleaned and valid_rsa_spki_b64 in mixed_cleaned
    assert "PRIVATE KEY" not in mixed_cleaned and secret not in mixed_cleaned
    assert gh_cache.sanitize_diagnostic(mixed_cleaned) == mixed_cleaned

    # Curl URL preservation.
    for curl_sample in (
        _join("cu", "rl ", "-", "u ", "alice", ":", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", "U ", "alice", ":", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", "u ", "alice :", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", "U ", "alice: ", secret, " https://example.com/ok"),
        _join("cu", "rl ", "-", 'u "', "alice", ":", secret, '" https://example.com/ok'),
        _join("cu", "rl ", "-", "u '", "alice", ":", secret, "' https://example.com/ok"),
        _join("cu", "rl ", "--oauth2-be", "arer ", secret, " https://example.com/ok"),
        _join("cu", "rl ", '-H "Author', "ization: Be", "arer ", secret, '" https://example.com/ok'),
        _join("cu", "rl ", '-H "X-Api-K', "ey: ", secret, '" https://example.com/ok'),
        _join("cu", "rl ", '-H "X-Api-K', "ey ", secret, '" https://example.com/ok'),
    ):
        cleaned = gh_cache.sanitize_diagnostic(curl_sample)
        assert secret not in cleaned
        assert "https://example.com/ok" in cleaned
        assert gh_cache.sanitize_diagnostic(cleaned) == cleaned

    # Benign inputs preserved unchanged.
    for benign in (
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://example.com/?url=https%3A%2F%2Fexample.com%2F%40alice%2Fpost",
        "https://example.com/a%2Fb/c",
        "https://example.com/foo%2F@alice",
        "https://example.com/?x=https%3A%2F%2Ffoo%2Fbar@baz",
        "https://example.com/foo@bar",
        "/srv/app/repo/git@github.com",
        "https%3A%2F%2Fexample.com%3A8443%2F%40alice%2Fpost",
        "http://example.com%2Ffoo",
        "https://[REDACTED]/path",
        "https://[REDACTED]/path?user=bob@example.com",
        "https://[REDACTED]@example.com/path",
        "https://[REDACTED]@example.com/p",
        "https://[REDACTED]@example.com:8080/p",
        "https://[REDACTED]@localhost/p",
        "https://[REDACTED]@localhost:8080/p",
        "https%3A%2F%2Fexample.com/@alice/post",
        "https%253A%252F%252Fexample.com/@alice/post",
        "https%253A%252F%252Fexample.com:8443/@alice/post",
        "https%3A%2F%2F[REDACTED]%40example.com%2Fp",
        "[REDACTED]@example.com/a",
        "example.com:8080/foo@bar",
        "localhost:8080/a/b@c",
        "mailto:alice/x@example.com",
        "mailto%3Aalice%2Fx%40example.com",
        "Content-Type%3A%20application%2Fjson",
        "Bearer%20authentication%20failed",
        "Bearer%20[REDACTED]%20arrived",
        "Bearer%20%5BREDACTED%5D",
        "Authorization%3A%20[REDACTED]",
        "myAuthorization%3A%20foo",
        "hf_download_file_helper",
        "hf_1234567890_foo",
        "file:///etc/passwd",
        "git@github.com:org/repo.git",
        "mailto:alice@example.com",
        "git push -u origin main",
        "key=val&page=2&sort=updated",
        "Content-Type: application/json\nAccept: application/vnd.github+json",
        "failed to fetch repo: HTTP 404 Not Found",
        "Bearer authentication failed",
        "Bearer [REDACTED] arrived",
        "Bearer [REDACTED] (expired)",
        "the bearer of good news arrived",
        "the token [REDACTED] is 42 items",
        "rate limit token bucket exhausted",
        "rate limit token quota exhausted",
        "rate limit token [REDACTED] exhausted",
        "Token expired",
        "Digest mismatch",
        "alice@example.com",
        "/srv/users/alice@example.com/file",
        "org/repo/git@github.com",
        "https://example.com/u/alice@example.com/p",
        "alice/bob@example.com",
        "team/user1@example.com",
        "users/alice@example.com/profile",
        "users/alice@example.com",
        "docs/alice@example.com/p",
        "u/git@github.com/org/repo",
        "u/alice@example.com/p",
        "org/repo@main",
        "dir/file@2x.png",
        "from/alice_smith@example.com",
        "example.com/alice@example.com/p",
        "packages/foo@1.2.3/bar",
        "https%3A%2F%2Fexample.com%2Fu%2Falice%40example.com%2Fp",
        valid_rsa_spki_b64,
        valid_pkcs1_rsa_b64,
        valid_ed25519_spki_b64,
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_rsa_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN RSA PUB", "LIC KEY-----"),
            _wrap_b64(valid_pkcs1_rsa_der),
            _join("-----E", "ND RSA PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_ed25519_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_ec_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_ec_comp_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_x25519_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_ed448_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_x448_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
        "\n".join([
            _join("-----BE", "GIN PUB", "LIC KEY-----"),
            _wrap_b64(valid_dsa_spki_der),
            _join("-----E", "ND PUB", "LIC KEY-----"),
        ]),
    ):
        assert gh_cache.sanitize_diagnostic(benign) == benign

    # O(N) linear scaling sanity check (median-of-3 with jitter floor).
    def _median_elapsed(sample: str, trials: int = 3) -> float:
        samples: list[float] = []
        for _ in range(trials):
            t0 = time.perf_counter()
            gh_cache.sanitize_diagnostic(sample)
            samples.append(time.perf_counter() - t0)
        samples.sort()
        return samples[len(samples) // 2]

    for probe in (
        lambda n: "https://" + "@" * (n - 8),
        lambda n: "https://" + "@ " * (n // 2),
        lambda n: "https://" + "a@" * (n // 10),
        lambda n: "https://" + "%252f%2540" * (n // 10) + "example.com",
        lambda n: "https%253A%252F%252F" + "%252f%2540" * (n // 20) + "x",
        lambda n: "https%3A%2F%2F" + "%40" * ((n - 14) // 3),
        lambda n: "http://alice:" + "a%2f" * (n // 4) + "@example.com/p",
        lambda n: "http://alice:" + "a%2f" * (n // 4),
        lambda n: "a%2f@" * (n // 5),
        lambda n: "https://" + "[" * (n - 8),
        lambda n: "https://" + "[REDACTED]/" * (n // 11),
        lambda n: "https://a.example/?" + "a=1&" * (n // 4),
        lambda n: "a:b@" * (n // 4),
        lambda n: "a@/" * (n // 3),
        lambda n: "token=" + "[" * n,
        lambda n: "token:" + "[[" * (n // 2),
        lambda n: "token=" + "[[" * (n // 2),
        lambda n: "token=[" * (n // 7),
        lambda n: r'{\"a\": \"b\", ' * (n // 13),
        lambda n: "Digest " + "a=b," * (n // 4),
        lambda n: "url=https://a/?x=1%20" * (n // 21),
        lambda n: "curl " + "-u " * (n // 3),
        lambda n: _join("PuTTY-User-Key-", "File-2: ssh-rsa\nPublic-Lines: 999999\n") + "a\n" * (n // 2),
        lambda n: "https%253A%252F%252F" * (n // 20),
        lambda n: "https%3A%2F%2F" * (n // 14),
        lambda n: "https%253A%252F%252Fa%2540" + "https%253A%252F%252F" * (n // 20),
        lambda n: "https://a@" + "https%253A%252F%252F" * (n // 20),
        lambda n: "https%253A%252F%252F[REDACTED]x" * (n // 31),
        lambda n: "https://[REDACTED]/a/" * (n // 21),
        lambda n: "https%253A%252F%252Fa:b" * (n // 23),
        lambda n: "https%253A%252F%252Fa@" * (n // 22),
        lambda n: "https%3A%2F%2Fa:b" * (n // 17),
        lambda n: "https%3A%2F%2Fa@" * (n // 16),
        lambda n: "https%3A%2F%2F[REDACTED]@x/" * (n // 27),
        lambda n: "a:b/" * (n // 4) + "@",
        lambda n: "a%3Ab%2F" * (n // 8) + "%40",
        lambda n: "Authorization%3A" + "%20" * ((n - 16) // 3),
        lambda n: "Cookie%3A%20a%3D1%3B%20" * (n // 23),
        lambda n: "Bearer" + "%20" * ((n - 6) // 3),
        lambda n: "[curl -u a:b] " * (n // 14),
        lambda n: "curl -u " + "[REDACTED] " * (n // 11),
        lambda n: "cli --token=" + "[REDACTED] " * (n // 11),
        lambda n: "cli --token=" + "[[REDACTED]]" * (n // 12),
        lambda n: "curl -u " + "[REDACTED] ok " * (n // 14),
        lambda n: "u/a@" * (n // 4),
        lambda n: "u%2Fa%40" * (n // 8),
        lambda n: "Authorization%3A%20Bearer%20" + "[REDACTED]%20" * (n // 13),
        lambda n: "Authorization%3A%20Bearer%20" + "[REDACTED] " * (n // 11),
        lambda n: "Bearer%20" + "[REDACTED]%20" * (n // 13),
        lambda n: "Bearer%20" + "%5BREDACTED%5D%20" * (n // 17),
        lambda n: "Bearer%2520" + "[REDACTED]%2520" * (n // 15),
        lambda n: _join("-----BE", "GIN PUB", "LIC KEY----- ") * (n // 27),
        lambda n: "MIIBIjAN" + "A" * n,
        lambda n: "Bearer " + "[REDACTED] Bearer " * (n // 18),
        lambda n: "Bearer%20" + "[REDACTED]%20Bearer%20" * (n // 22),
        lambda n: "Authorization%3A%20Bearer%20" + "[REDACTED]%20Bearer%20" * (n // 22),
        lambda n: "AWS4-HMAC-SHA256 " + "[REDACTED], " * (n // 12),
        lambda n: "X-Api-Key " + "[REDACTED] " * (n // 11) + "ok",
        lambda n: "X-Ovh-Cons-Key: " + "[REDACTED] " * (n // 11) + "retry",
        lambda n: "token=" + "[REDACTED] " * (n // 11) + "retry",
        lambda n: "token%3D" + "[REDACTED]%20" * (n // 13) + "retry",
        lambda n: "token: " + "[REDACTED] " * (n // 11) + "retry",
    ):
        s50 = probe(50_000)
        s100 = probe(100_000)
        t50 = _median_elapsed(s50)
        t100 = _median_elapsed(s100)
        assert t50 < 0.5, f"50k probe too slow: {t50:.3f}s"
        assert t100 < max(t50 * 6.0, 0.05), f"superlinear scaling: 50k={t50:.3f}s 100k={t100:.3f}s"

    # Explicit enc2_https_rep_2630 regression: <0.30s median-of-3 and linear 4x scaling ratio.
    t_enc2_2630 = _median_elapsed("https%253A%252F%252F" * 2630)
    assert t_enc2_2630 < 0.30, f"enc2_https_rep_2630 too slow: {t_enc2_2630:.3f}s"
    t_enc2_800 = _median_elapsed("https%253A%252F%252F" * 800)
    t_enc2_3200 = _median_elapsed("https%253A%252F%252F" * 3200)
    assert t_enc2_3200 < max(t_enc2_800 * 6.5, 0.05), (
        f"enc2_https_rep 4x scaling superlinear: 800={t_enc2_800:.3f}s 3200={t_enc2_3200:.3f}s"
    )


def test_round4_cli_flag_yaml_auth_and_encoded_ws_userinfo():
    import time

    tok = _join("s3c", "r3t", "Tok99", "XyZ")
    flag_abc = _join("-", "abc", "123")
    flag_sec = _join("-", "s3c", "r3t")
    flag_hex = _join("-", "dead", "beef", "1234")

    # I1: CLI flag preservation rejects digits and non-ASCII lowercase chars.
    assert gh_cache._is_cli_flag_tok(flag_abc) is False
    assert gh_cache._is_cli_flag_tok(flag_sec) is False
    assert gh_cache._is_cli_flag_tok(flag_hex) is False
    assert gh_cache._is_cli_flag_tok("-__") is False
    assert gh_cache._is_cli_flag_tok("-a\u00e9") is False
    for benign_flag in ("-v", "-flag", "-dry-run", "--verbose", "-foo_bar"):
        assert gh_cache._is_cli_flag_tok(benign_flag) is True

    for sample, leaked in (
        (_join("cli --to", "ken=[REDACTED] ", flag_abc), flag_abc),
        (_join("cli --to", "ken=[REDACTED] ", flag_sec), flag_sec),
        (_join("cli --to", "ken=[REDACTED] ", flag_hex), flag_hex),
        (_join("to", "ken: [REDACTED] ", flag_sec), flag_sec),
        (_join("to", "ken: [REDACTED] ", flag_hex), flag_hex),
    ):
        p1 = gh_cache.sanitize_diagnostic(sample)
        p2 = gh_cache.sanitize_diagnostic(p1)
        p3 = gh_cache.sanitize_diagnostic(p2)
        assert leaked not in p1, f"leaked {leaked!r} in {p1!r}"
        assert p1 == p2 == p3

    for benign_sample in (
        _join("cli --to", "ken=[REDACTED] -v"),
        _join("cli --to", "ken=[REDACTED] -flag"),
        _join("cli --to", "ken=[REDACTED] -dry-run"),
        _join("cli --to", "ken=[REDACTED] --verbose"),
    ):
        assert gh_cache.sanitize_diagnostic(benign_sample) == benign_sample

    # C1: YAML secret key with auth scheme collapses to a single [REDACTED] on Pass 1.
    for sample, expected in (
        (_join("to", "ken: Bea", "rer [REDACTED]"), _join("to", "ken: [REDACTED]")),
        (_join("to", "ken: to", "ken ", tok), _join("to", "ken: [REDACTED]")),
        (_join("to", "ken: Ba", "sic ", tok), _join("to", "ken: [REDACTED]")),
        (_join("to", "ken: Bea", "rer ", tok, " ok"), _join("to", "ken: [REDACTED] ok")),
        (_join("api_", "key: Bea", "rer ", tok), _join("api_", "key: [REDACTED]")),
        (_join("to", "ken: Bea", "rer [REDACTED] ok"), _join("to", "ken: [REDACTED] ok")),
        (_join("to", "ken: Bea", "rer [REDACTED] ", tok), _join("to", "ken: [REDACTED]")),
    ):
        p1 = gh_cache.sanitize_diagnostic(sample)
        p2 = gh_cache.sanitize_diagnostic(p1)
        p3 = gh_cache.sanitize_diagnostic(p2)
        assert tok not in p1
        assert p1 == expected, f"{sample!r}: expected {expected!r}, got {p1!r}"
        assert p1 == p2 == p3

    # C2: Bare userinfo expansion across encoded/raw whitespace and colon/slash separators.
    for sample, expected in (
        (_join("u%2F", tok, "%3A%20[REDACTED]%40example.com/p"), "[REDACTED]%40example.com/p"),
        (_join("u%2F", tok, "%2F%20[REDACTED]%40example.com/p"), "[REDACTED]%40example.com/p"),
        (_join("u%2F", tok, "%20%3A[REDACTED]%40example.com/p"), "[REDACTED]%40example.com/p"),
        (_join("u%2F", tok, "%20%2F[REDACTED]%40example.com/p"), "[REDACTED]%40example.com/p"),
        (_join("u%252F", tok, "%253A%2520[REDACTED]%2540example.com/p"), "[REDACTED]%2540example.com/p"),
        (_join("u%252F", tok, "%252F%2520[REDACTED]%2540example.com/p"), "[REDACTED]%2540example.com/p"),
        (_join("u/", tok, "%3a [REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u/", tok, "%2f [REDACTED]@example.com/p"), "[REDACTED]@example.com/p"),
        (_join("u%252F", tok, "%2520%253A[REDACTED]%2540example.com/p"), "[REDACTED]%2540example.com/p"),
        (_join("u%252F", tok, "%2520%252F[REDACTED]%2540example.com/p"), "[REDACTED]%2540example.com/p"),
    ):
        p1 = gh_cache.sanitize_diagnostic(sample)
        p2 = gh_cache.sanitize_diagnostic(p1)
        p3 = gh_cache.sanitize_diagnostic(p2)
        assert tok not in p1, f"leaked in {sample!r} -> {p1!r}"
        assert p1 == expected, f"{sample!r}: expected {expected!r}, got {p1!r}"
        assert p1 == p2 == p3

    for benign in (
        "a%20%20%20[REDACTED]%40example.com/p",
        "u%2Fpath%20%2F[REDACTED]%40example.com/p",
    ):
        assert gh_cache.sanitize_diagnostic(benign) == benign

    # O(N) linear scaling sanity for new %20/%2520 backward walks.
    def _median_elapsed(sample: str, trials: int = 3) -> float:
        samples: list[float] = []
        for _ in range(trials):
            t0 = time.perf_counter()
            gh_cache.sanitize_diagnostic(sample)
            samples.append(time.perf_counter() - t0)
        samples.sort()
        return samples[len(samples) // 2]

    for probe in (
        lambda n: "a" + "%20" * (n // 3) + "%3A[REDACTED]%40x.com/p",
        lambda n: "a%3A" + "%20" * (n // 3) + "[REDACTED]%40x.com/p",
        lambda n: "u%2Fa%20%3A[REDACTED]%40" * (n // 23),
        lambda n: "u%2Fa%20%2F[REDACTED]%40" * (n // 23),
        lambda n: "u%252Fa%2520%252F[REDACTED]%2540" * (n // 33),
        lambda n: "to" + "ken: Bea" + "rer " + "[REDACTED] " * (n // 11),
    ):
        t50 = _median_elapsed(probe(50_000))
        t100 = _median_elapsed(probe(100_000))
        assert t50 < 0.5, f"50k probe too slow: {t50:.3f}s"
        assert t100 < max(t50 * 6.0, 0.05), f"superlinear scaling: 50k={t50:.3f}s 100k={t100:.3f}s"


def test_round5_yaml_auth_schemes_and_colon():
    tok = _join("s3c", "r3t", "Tok99", "XyZ")
    sig = _join("AbCd", "EfGh", "1234", "5678")
    cases = (
        (
            _join("to", "ken: AWS4-HMAC-SHA256 Credential=", tok, ", Signature=", sig),
            _join("to", "ken: [REDACTED]"),
        ),
        (
            _join("to", "ken: Digest username=alice, response=", tok),
            _join("to", "ken: [REDACTED]"),
        ),
        (
            _join("to", "ken: AWS4-HMAC-SHA256 Credential=[REDACTED], Signature=[REDACTED]"),
            _join("to", "ken: [REDACTED]"),
        ),
        (
            _join("to", "ken: Bea", "rer: [REDACTED] ok"),
            _join("to", "ken: [REDACTED] ok"),
        ),
        (
            _join("to", "ken: Bea", "rer: [REDACTED] ", tok),
            _join("to", "ken: [REDACTED]"),
        ),
        (
            _join("api_", "key: AWS4-HMAC-SHA256 Credential=", tok, ", Signature=", sig),
            _join("api_", "key: [REDACTED]"),
        ),
        (
            _join("to", "ken: Digest [REDACTED]"),
            _join("to", "ken: [REDACTED]"),
        ),
        (
            _join("to", "ken: AWS4-HMAC-SHA256 [REDACTED]"),
            _join("to", "ken: [REDACTED]"),
        ),
    )
    for sample, expected in cases:
        p1 = gh_cache.sanitize_diagnostic(sample)
        p2 = gh_cache.sanitize_diagnostic(p1)
        p3 = gh_cache.sanitize_diagnostic(p2)
        assert tok not in p1, f"secret leaked in {sample!r} -> {p1!r}"
        assert sig not in p1, f"signature leaked in {sample!r} -> {p1!r}"
        assert p1 == expected, f"{sample!r}: expected {expected!r}, got {p1!r}"
        assert p1 == p2 == p3


def test_round9_digest_redos_linear_and_functional():
    import time

    def _median_elapsed(fn, trials: int = 3) -> float:
        samples: list[float] = []
        for _ in range(trials):
            t0 = time.perf_counter()
            fn()
            samples.append(time.perf_counter() - t0)
        samples.sort()
        return samples[len(samples) // 2]

    # Exact CodeQL witness (500 repetitions) must complete fast without exponential blowup.
    witness_500 = "Digest\t[REDACTED]" + "\t\t[REDACTED]" * 500 + "!"
    t_500 = _median_elapsed(lambda: gh_cache._DIGEST_RE.search(witness_500))
    assert gh_cache._DIGEST_RE.search(witness_500) is None
    assert t_500 < 0.5, f"500-rep witness too slow: {t_500:.3f}s"

    # End-to-end sanitize_diagnostic path (with '=' so _DIGEST_RE runs).
    witness_e2e = witness_500 + " nonce=" + _join("ab", "cd", "12")
    t_e2e = _median_elapsed(lambda: gh_cache.sanitize_diagnostic(witness_e2e))
    assert t_e2e < 0.5, f"sanitize_diagnostic witness too slow: {t_e2e:.3f}s"

    # 4k -> 32k linear scaling check (ratio must stay well below quadratic 64x, cap at 16x).
    witness_4k = "Digest\t[REDACTED]" + "\t\t[REDACTED]" * 4_000 + "!"
    witness_32k = "Digest\t[REDACTED]" + "\t\t[REDACTED]" * 32_000 + "!"
    t_4k = _median_elapsed(lambda: gh_cache._DIGEST_RE.search(witness_4k))
    t_32k = _median_elapsed(lambda: gh_cache._DIGEST_RE.search(witness_32k))
    assert t_4k < 0.5, f"4k witness too slow: {t_4k:.3f}s"
    assert t_32k < max(t_4k * 16.0, 0.05), (
        f"_DIGEST_RE 4k->32k scaling superlinear: 4k={t_4k:.4f}s 32k={t_32k:.4f}s"
    )

    # Functional Digest redaction and idempotency.
    nonce = _join("9f", "8e", "7d", "6c")
    resp = _join("1a", "2b", "3c", "4d")
    for sample, expected in (
        (f"Digest [REDACTED], [REDACTED] nonce={nonce}", "Digest [REDACTED]"),
        (f'Digest [REDACTED], [REDACTED] nonce="{nonce}", response="{resp}"', "Digest [REDACTED]"),
        (f"Digest\t[REDACTED]\t\t[REDACTED]\t\tnonce={nonce}", "Digest\t[REDACTED]"),
        (f"Digest [REDACTED] , \t[REDACTED]\t,\tnonce={nonce}", "Digest [REDACTED]"),
        (f"Digest [REDACTED], [REDACTED], nonce={nonce}, qop=auth", "Digest [REDACTED]"),
    ):
        p1 = gh_cache.sanitize_diagnostic(sample)
        p2 = gh_cache.sanitize_diagnostic(p1)
        p3 = gh_cache.sanitize_diagnostic(p2)
        assert nonce not in p1, f"nonce leaked in {sample!r} -> {p1!r}"
        assert resp not in p1, f"response leaked in {sample!r} -> {p1!r}"
        assert p1 == expected, f"{sample!r}: expected {expected!r}, got {p1!r}"
        assert p1 == p2 == p3
