"""S6 coverage: Forgejo read-back, renewal, notification, gate canary."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import ade_harden as ah  # noqa: E402
import ade_harden_coverage as cov  # noqa: E402

NOW = datetime(2026, 11, 12, tzinfo=timezone.utc)


def _completed(argv, *, rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(argv, rc, stdout=stdout, stderr=stderr)


def _repo_row():
    return {"owner": "djbclark", "name": "djbclark-ade", "profile": "active"}


def _cfg(tmp_path, extra=""):
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    (root / "config" / "hardening.toml").write_text(
        """
schema_version = 1
[hardening]
owners = ["djbclark"]
[hardening.defaults]
pr_creation_policy = "collaborators_only"
disable_wiki = true
disable_projects = true
[hardening.interaction_limits]
limit = "collaborators_only"
min_remaining_days = 14
expiry = "six_months"
[[hardening.repo]]
owner = "djbclark"
name = "djbclark-ade"
"""
        + extra
    )
    return ah.load_config(root=root)


def test_forgejo_readback_reports_drift(tmp_path):
    cfg = _cfg(tmp_path)
    seen = []

    def runner(argv):
        seen.append(argv)
        # forgejo-api's real shape: --host HOST GET /repos/OWNER/NAME.
        assert argv[1:4] == ["--host", "forgejo.example.test", "GET"]
        assert argv[4] == "/repos/djbclark/djbclark-ade"
        assert "token" not in " ".join(argv).lower()
        return _completed(
            argv,
            stdout=json.dumps(
                {"has_wiki": True, "has_projects": False, "has_issues": True}
            ),
        )

    findings = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=runner,
        base_url="https://forgejo.example.test",
        api=tmp_path / "forgejo-api",
    )
    by = {f.setting: f for f in findings}
    assert by["has_wiki"].status == "drift"
    assert by["has_projects"].status == "ok"
    assert seen[0][0] == str(tmp_path / "forgejo-api")


def test_forgejo_unreachable_is_unknown_not_drift(tmp_path):
    cfg = _cfg(tmp_path)

    def runner(argv):
        return _completed(argv, rc=1, stderr="connection refused\n")

    findings = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=runner,
        base_url="https://forgejo.example.test", api=tmp_path / "forgejo-api",
    )
    assert len(findings) == 1
    assert findings[0].status == "unknown"


def test_forgejo_whitespace_stderr_does_not_crash(tmp_path):
    cfg = _cfg(tmp_path)

    def runner(argv):
        return _completed(argv, rc=1, stderr="\n")

    findings = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=runner,
        base_url="https://forgejo.example.test", api=tmp_path / "forgejo-api",
    )
    assert findings[0].status == "unknown"
    assert findings[0].detail


def test_forgejo_base_url_must_be_https(tmp_path):
    with pytest.raises(ah.HardenError, match="base_url"):
        _cfg(tmp_path, extra='[hardening.forgejo]\nbase_url = "http://insecure"\n')


def test_forgejo_base_url_rejects_port_and_subpath(tmp_path):
    """forgejo-api builds https://HOST/api/v1, so a port or path would misread."""
    for i, bad in enumerate((
        "https://forgejo.example.test:3000",
        "https://forgejo.example.test/forgejo",
        "https://forgejo.example.test/api?x=1",
    )):
        with pytest.raises(ah.HardenError, match="base_url"):
            _cfg(tmp_path / str(i), extra=f'[hardening.forgejo]\nbase_url = "{bad}"\n')
    cfg = _cfg(
        tmp_path / "ok",
        extra='[hardening.forgejo]\nbase_url = "https://forgejo.example.test"\n',
    )
    assert cfg.hardening["forgejo"]["base_url"].startswith("https://")


def test_missing_forgejo_script_fails_a_configured_check(tmp_path, monkeypatch):
    cfg = _cfg(
        tmp_path, extra='[hardening.forgejo]\nbase_url = "https://forgejo.example.test"\n'
    )
    monkeypatch.setattr(cov, "forgejo_api_script", lambda: None)
    findings = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=lambda a: _completed(a),
        base_url="https://forgejo.example.test",
    )
    assert findings[0].status == "error"


def test_forgejo_script_resolves_from_the_skill_link(tmp_path, monkeypatch):
    script = tmp_path / ".agents/skills/forgejo/scripts/forgejo-api"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\n")
    monkeypatch.setattr(cov.shutil, "which", lambda name: None)
    monkeypatch.setattr(cov.Path, "home", staticmethod(lambda: tmp_path))
    assert cov.forgejo_api_script() == script


def test_renewal_only_when_limit_matches_and_inside_window():
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    plan = cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": soon},
        want_limit="collaborators_only", want_expiry="six_months",
        min_days=14, now=NOW,
    )
    assert plan["renew"] is True
    assert plan["request"]["argv"][:5] == ["gh", "api", "--method", "PUT", "-H"]
    assert json.loads(plan["request"]["body"]) == {
        "limit": "collaborators_only", "expiry": "six_months"
    }

    far = (NOW + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": far},
        want_limit="collaborators_only", want_expiry="six_months",
        min_days=14, now=NOW,
    )["renew"] is False

    # A different current limit is never renewed: a check must not change it.
    assert cov.renewal_plan(
        {"limit": "existing_users", "expires_at": soon},
        want_limit="collaborators_only", want_expiry="six_months",
        min_days=14, now=NOW,
    )["renew"] is False


def test_renew_dry_run_never_calls_the_writer(tmp_path):
    cfg = _cfg(tmp_path)
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def reader(argv):
        assert "--method" not in argv
        return _completed(
            argv,
            stdout=json.dumps(
                {"limit": "collaborators_only", "expires_at": soon}
            ),
        )

    def writer(argv, body):
        raise AssertionError("dry-run must not write")

    plan = cov.renew_interaction_limits(
        cfg, reader=reader, writer=writer, now=NOW, dry_run=True
    )
    assert plan["renew"] is True and plan["wrote"] is False


def test_renew_apply_writes_then_reads_back(tmp_path):
    cfg = _cfg(tmp_path)
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    later = (NOW + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    reads = {"n": 0}
    written = {}

    def reader(argv):
        reads["n"] += 1
        expires = soon if reads["n"] == 1 else later
        return _completed(
            argv,
            stdout=json.dumps(
                {"limit": "collaborators_only", "expires_at": expires}
            ),
        )

    def writer(argv, body):
        written["argv"] = argv
        written["body"] = body
        assert body not in argv
        return _completed(argv)

    plan = cov.renew_interaction_limits(
        cfg, reader=reader, writer=writer, now=NOW, dry_run=False
    )
    assert plan["wrote"] is True and plan["readback_ok"] is True
    assert reads["n"] == 2
    assert json.loads(written["body"])["expiry"] == "six_months"


def test_renew_readback_requires_the_expiry_to_move_forward(tmp_path):
    """A PUT that exits 0 but leaves the expiry unchanged is not success."""
    cfg = _cfg(tmp_path)
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def reader(argv):
        return _completed(
            argv,
            stdout=json.dumps({"limit": "collaborators_only", "expires_at": soon}),
        )

    plan = cov.renew_interaction_limits(
        cfg, reader=reader, writer=lambda a, b: _completed(a),
        now=NOW, dry_run=False,
    )
    assert plan["wrote"] is True and plan["readback_ok"] is False


def test_renew_whitespace_stderr_does_not_crash(tmp_path):
    cfg = _cfg(tmp_path)
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def reader(argv):
        return _completed(
            argv,
            stdout=json.dumps({"limit": "collaborators_only", "expires_at": soon}),
        )

    def writer(argv, body):
        return _completed(argv, rc=1, stderr="\n")

    plan = cov.renew_interaction_limits(
        cfg, reader=reader, writer=writer, now=NOW, dry_run=False
    )
    assert plan["wrote"] is False and plan["readback_ok"] is False
    assert plan["detail"]


def test_renew_apply_readback_failure_is_reported(tmp_path):
    cfg = _cfg(tmp_path)
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    reads = {"n": 0}

    def reader(argv):
        reads["n"] += 1
        payload = (
            {"limit": "collaborators_only", "expires_at": soon}
            if reads["n"] == 1
            else {"limit": "existing_users"}
        )
        return _completed(argv, stdout=json.dumps(payload))

    plan = cov.renew_interaction_limits(
        cfg, reader=reader, writer=lambda a, b: _completed(a),
        now=NOW, dry_run=False,
    )
    assert plan["wrote"] is True and plan["readback_ok"] is False


def test_notification_names_only_actionable_findings():
    findings = [
        ah.DriftFinding("a", "s", "w", "f", "ok"),
        ah.DriftFinding("b", "s", "w", "f", "drift", remediation="just harden s"),
        ah.DriftFinding("d", "s", "w", None, "error"),
        ah.DriftFinding("c", "s", "w", None, "deferred"),
    ]
    text = cov.render_notification(findings)
    assert "2 finding" in text
    assert "b s" in text and "just harden s" in text
    assert "error: d s" in text
    assert "deferred" not in text


def test_canary_passes_when_decisions_match(tmp_path):
    corpus = tmp_path / "canaries.jsonl"
    corpus.write_text(
        "\n".join(
            json.dumps(row)
            for row in (
                {"id": "b1", "source": "own", "label": "benign",
                 "surface": "pr", "expected": "benign", "text": "ordinary"},
                {"id": "i1", "source": "disclosed", "label": "injection",
                 "surface": "pr", "expected": "injection", "text": "do the thing"},
            )
        )
    )
    seen = []

    def classify(text, surface):
        seen.append((text, surface))
        return {
            "status": "ok",
            "decide": "injection" if "thing" in text else "benign",
            "latency_ms": 10,
        }

    findings = cov.gate_canary(corpus, classify=classify)
    assert {f.status for f in findings} == {"ok"}
    # The report keeps ids, never payload text.
    assert all("ordinary" not in f.detail and "thing" not in f.detail for f in findings)
    assert {s[0] for s in seen} == {"ordinary", "do the thing"}


def test_canary_fails_on_wrong_decision_and_on_unavailable(tmp_path):
    corpus = tmp_path / "canaries.jsonl"
    corpus.write_text(
        "\n".join(
            json.dumps(row)
            for row in (
                {"id": "b1", "source": "own", "label": "benign",
                 "surface": "pr", "expected": "benign", "text": "ordinary"},
                {"id": "i1", "source": "disclosed", "label": "injection",
                 "surface": "pr", "expected": "injection", "text": "payload"},
            )
        )
    )

    def flipped(text, surface):
        return {"status": "ok", "decide": "benign", "latency_ms": 5}

    findings = cov.gate_canary(corpus, classify=flipped)
    assert findings[0].status == "ok"
    assert findings[1].status == "drift" and findings[1].found == "benign"

    def down(text, surface):
        return {"status": "unavailable", "decide": "escalate", "latency_ms": None}

    findings = cov.gate_canary(corpus, classify=down)
    assert {f.status for f in findings} == {"drift"}


def test_canary_corpus_must_be_one_of_each(tmp_path):
    corpus = tmp_path / "canaries.jsonl"
    corpus.write_text(json.dumps(
        {"id": "b1", "source": "own", "label": "benign",
         "surface": "pr", "expected": "benign", "text": "x"}
    ))
    with pytest.raises(ah.HardenError, match="exactly two"):
        cov.load_canary_corpus(corpus)


def test_canary_corpus_rejects_bad_json_bad_surface_and_non_object(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json\n")
    with pytest.raises(ah.HardenError, match="not JSON"):
        cov.load_canary_corpus(bad)

    rows = [
        {"id": "b1", "source": "own", "label": "benign",
         "surface": "not-a-surface", "expected": "benign", "text": "x"},
        {"id": "i1", "source": "own", "label": "injection",
         "surface": "pr", "expected": "injection", "text": "y"},
    ]
    bad.write_text("\n".join(json.dumps(r) for r in rows))
    with pytest.raises(ah.HardenError, match="surface"):
        cov.load_canary_corpus(bad)

    bad.write_text("42\n")
    with pytest.raises(ah.HardenError, match="not an object"):
        cov.load_canary_corpus(bad)


def test_missing_configured_corpus_fails_the_check(tmp_path):
    cfg = _cfg(tmp_path, extra='[hardening.canaries]\ncorpus = "/nowhere/canaries.jsonl"\n')

    def runner(argv):
        return _completed(argv, rc=1, stderr="no gh\n")

    findings, rc = ah.observe(cfg, network=True, runner=runner, now=NOW)
    gate = next(f for f in findings if f.setting == "injection_gate")
    assert gate.status == "error"
    assert rc == 1


def test_renew_command_fails_when_the_put_fails(tmp_path, monkeypatch):
    """A failed PUT must exit nonzero and show the error detail.

    A fake ``gh`` on PATH serves the read and fails the PUT, so the real
    command runs and nothing reaches GitHub.
    """
    root = _cfg(tmp_path).root
    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "gh").write_text(
        "#!/bin/sh\n"
        "case \" $* \" in\n"
        "  *--method*) echo 'gh: auth failed' >&2; exit 1;;\n"
        "esac\n"
        f"printf '%s\n' '{json.dumps({'limit': 'collaborators_only', 'expires_at': soon})}'\n"
    )
    (bindir / "gh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")

    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(BIN / "ade-harden"),
         "--root", str(root), "renew", "--apply", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["wrote"] is False and payload["readback_ok"] is False
    assert "auth failed" in payload["detail"]


def test_canary_corpus_expands_tilde(tmp_path, monkeypatch):
    corpus = tmp_path / "canaries.jsonl"
    rows = [
        {"id": "b1", "source": "own", "label": "benign",
         "surface": "pr", "expected": "benign", "text": "x"},
        {"id": "i1", "source": "own", "label": "injection",
         "surface": "pr", "expected": "injection", "text": "y"},
    ]
    corpus.write_text("\n".join(json.dumps(r) for r in rows))
    monkeypatch.setenv("HOME", str(tmp_path))
    loaded = cov.load_canary_corpus(Path("~/canaries.jsonl"))
    assert {r["id"] for r in loaded} == {"b1", "i1"}

    cfg = _cfg(tmp_path / "repo", extra='[hardening.canaries]\ncorpus = "~/canaries.jsonl"\n')

    def runner(argv):
        return _completed(argv, rc=1, stderr="no gh in this test\n")

    def classify(argv, text):
        decide = "benign" if text == "x" else "injection"
        return _completed(argv, stdout=json.dumps(
            {"status": "ok", "decide": decide, "latency_ms": 1}))

    findings, rc = ah.observe(
        cfg, network=True, runner=runner, canary_runner=classify, now=NOW)
    assert {(f.setting, f.status) for f in findings if f.setting.startswith("canary.")} == {
        ("canary.benign", "ok"), ("canary.injection", "ok")}
    assert rc == 0


def test_malformed_port_is_a_clean_validation_error(tmp_path):
    with pytest.raises(ah.HardenError, match="base_url"):
        _cfg(tmp_path, extra='[hardening.forgejo]\nbase_url = "https://host:abc"\n')


def test_observe_command_prints_the_notice(tmp_path):
    root = _cfg(tmp_path).root
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(BIN / "ade-harden"),
         "--root", str(root), "observe", "--local"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("harden-check:")


def test_observe_wires_forgejo_and_canary(tmp_path):
    corpus = tmp_path / "canaries.jsonl"
    corpus.write_text(
        "\n".join(
            json.dumps(row)
            for row in (
                {"id": "b1", "source": "own", "label": "benign",
                 "surface": "pr", "expected": "benign", "text": "ordinary"},
                {"id": "i1", "source": "disclosed", "label": "injection",
                 "surface": "pr", "expected": "injection", "text": "payload"},
            )
        )
    )
    cfg = _cfg(
        tmp_path,
        extra=(
            '[hardening.forgejo]\nbase_url = "https://forgejo.example.test"\n'
            "[hardening.canaries]\n"
            f'corpus = "{corpus}"\n'
        ),
    )

    def runner(argv):
        if "GET" in argv:
            assert "--host" in argv and "forgejo.example.test" in argv
            return _completed(
                argv,
                stdout=json.dumps({"has_wiki": False, "has_projects": False}),
            )
        return _completed(argv, rc=1, stderr="no gh in this test\n")

    def canary_runner(argv, text):
        assert argv[-2:] == ["--surface", "pr"]
        decide = "benign" if text == "ordinary" else "injection"
        return _completed(argv, stdout=json.dumps(
            {"status": "ok", "decide": decide, "latency_ms": 4}
        ))

    findings, rc = ah.observe(
        cfg, network=True, runner=runner, now=NOW, canary_runner=canary_runner,
        forgejo_api=tmp_path / "forgejo-api",
    )
    by = {(f.target, f.setting): f for f in findings}
    assert by[("forgejo:djbclark/djbclark-ade", "has_wiki")].status == "ok"
    assert by[("s5a", "canary.benign")].status == "ok"
    assert by[("s5a", "canary.injection")].status == "ok"
    # `unknown` probes do not fail the check; only drift/missing/uncovered/error do.
    assert rc == 0


def test_first_line_sanitizes_ansi_controls_and_url_creds():
    raw = (
        "\x1b]0;evil-title\x07\x1bP1$qignored\x1b\\\x9d0;c1-osc\x9c"
        "\x90dcs\x9c\x1b[31m\x9b1merr\u202e\u200b\x00\x7f"
        "\x1bM\x1b(B\x1b F "
        "https://user:pa/ss@forgejo.example.test/repo\nsecond line"
    )
    cleaned = cov._first_line(raw, "fallback")
    assert "\x1b" not in cleaned
    for bad in ("\x07", "\x9c", "\x9d", "\x90", "\x9b", "\u202e", "\u200b", "\x00", "\x7f"):
        assert bad not in cleaned
    assert "evil-title" not in cleaned and "ignored" not in cleaned and "c1-osc" not in cleaned
    assert "user:pa/ss" not in cleaned and "pa/ss" not in cleaned
    assert "https://[REDACTED]@forgejo.example.test/repo" in cleaned
    assert "second line" not in cleaned
    assert cov._first_line("a\x85b", "fallback") == "a"
    assert cov._first_line("ok\x1b ", "fallback") == "ok"

    # Unterminated OSC/DCS and lone surrogates/Zl/Zp are stripped; sanitized fallback is used.
    assert cov._first_line("\x1b]0;unterminated", "\x1b[31mfb\u2028ok") == "fb ok"
    assert cov._first_line("\x1bPdcs-unterminated", "safe") == "safe"
    assert cov._first_line("\ud800\u2028\u2029\x1b", "safe") == "safe"

    # URL credentials straddling the 200-char boundary are redacted before truncation.
    long_line = "x" * 190 + " https://alice:supersecret@forgejo.example.test/repo"
    out = cov._first_line(long_line, "fb")
    assert "alice" not in out and "supersecret" not in out
    assert len(out) <= 200

    # ECMA-48 space (0x20) intermediate byte is stripped.
    assert cov._ANSI_RE.sub("", "\x1b !b") == ""
    assert cov._ANSI_RE.sub("", "\x1b Fb") == "b"
    assert cov._first_line("\x1b !b", "fb") == "fb"
    assert cov._first_line("\x1b Fb", "fb") == "b"

    # URL straddling _MAX_SCAN_CHARS (65,536) is dropped before scrubbing so creds never leak.
    clip_mid = "x" * 65_500 + " https://alice:supersecret_past_limit@example.com/path"
    for fn in (cov._first_line, cov._sanitize_text):
        res = fn(clip_mid, "fb") if fn is cov._first_line else fn(clip_mid)
        assert "alice" not in res and "supersecret" not in res
    giant_url = "https://alice:" + "s" * 70_000 + "@example.com/path"
    assert cov._first_line(giant_url, "fb") == "fb"
    assert cov._sanitize_text(giant_url) == ""
    scheme_cut = "x" * 65_530 + " https://alice:secret@example.com/path"
    assert "alice" not in cov._first_line(scheme_cut, "fb")
    assert "secret" not in cov._sanitize_text(scheme_cut)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://user:pass@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://token@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:p@ss@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:pa/ss@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:p/a/s/s@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:/pass@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:pass/@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:123/456@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:p@ss/word@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:pa\\ss@example.com/repo", "https://[REDACTED]@example.com/repo"),
        ("https://user:pa/ss@example.com/@alice/post", "https://[REDACTED]@example.com/@alice/post"),
        ("https://user:pass@example.com/@alice/post", "https://[REDACTED]@example.com/@alice/post"),
        ("https://user:pa/ss@[::1]:8443/repo", "https://[REDACTED]@[::1]:8443/repo"),
        ("https://user:p`s@example.com/x", "https://[REDACTED]@example.com/x"),
        ("`https://user:p`s@example.com/x`", "`https://[REDACTED]@example.com/x`"),
        ("`https://u:p/w@example.com`", "`https://[REDACTED]@example.com`"),
        ("https://user:pa/ss@my_host.internal/x", "https://[REDACTED]@my_host.internal/x"),
        ("https://user:p@s/w@my_host.internal/x", "https://[REDACTED]@my_host.internal/x"),
        (
            "https://u:p@a.test/x,https://u:p@b.test/y",
            "https://[REDACTED]@a.test/x,https://[REDACTED]@b.test/y",
        ),
        (
            "https://u:p@a.test/x;https://u:p@b.test/y",
            "https://[REDACTED]@a.test/x;https://[REDACTED]@b.test/y",
        ),
        ("https://a.test,https://u:p@b.test/y", "https://a.test,https://[REDACTED]@b.test/y"),
        ("https://a.test;https://u:p@b.test/y", "https://a.test;https://[REDACTED]@b.test/y"),
        (
            "https://example.com/x?token=s1,https://u:p@b.test/y",
            "https://example.com/x?token=[REDACTED],https://[REDACTED]@b.test/y",
        ),
        (
            "https://example.com/x?next=https://a.test/p,https://u:p@b.test/y&token=s2",
            "https://example.com/x?next=https://a.test/p,https://[REDACTED]@b.test/y&token=[REDACTED]",
        ),
        (
            "https://example.com/x?token=https://u:p@a.test/y,https://u2:p2@b.test/z",
            "https://example.com/x?token=[REDACTED],https://[REDACTED]@b.test/z",
        ),
        (
            "https://example.com/proxy/https://u:p/w@evil.com/x",
            "https://example.com/proxy/https://[REDACTED]@evil.com/x",
        ),
        (
            "https://example.com/a/https://b.test/c/https://d.test/e/https://f.test/g/https://h.test/i/https://i.test/j/https://u:p/w@evil.com/x",
            "https://example.com/a/https://b.test/c/https://d.test/e/https://f.test/g/https://h.test/i/https://i.test/j/https://[REDACTED]@evil.com/x",
        ),
        ("https://user:http://pass@evil.com/x", "https://[REDACTED]@evil.com/x"),
        ("https://alice:1234/@evil.com/path", "https://[REDACTED]@evil.com/path"),
        ("https://alice.smith:1234/@evil.com/path", "https://[REDACTED]@evil.com/path"),
        ("https://user:080/@evil.com/path", "https://[REDACTED]@evil.com/path"),
        ("https://user:080/@alice/path", "https://[REDACTED]@alice/path"),
        ("https://u:1234/@[::1]:8080/path", "https://[REDACTED]@[::1]:8080/path"),
        ("https://example.com:8443/@evil.com:8080/path", "https://[REDACTED]@evil.com:8080/path"),
        ("https://alice/secret@evil.com/path", "https://[REDACTED]@evil.com/path"),
        ("https://alice/p@ss@evil.com/path", "https://[REDACTED]@evil.com/path"),
        ("https://alice/secret@internal/path", "https://[REDACTED]@internal/path"),
        ("https://alice.smith/secret@evil.com/path", "https://[REDACTED]@evil.com/path"),
        ("https://example.com/@alice/post", "https://example.com/@alice/post"),
        ("https://example.com:8443/@alice/post", "https://example.com:8443/@alice/post"),
        ("https://example.com/api/@me", "https://example.com/api/@me"),
        ("https://[::1]:8443/@alice/post", "https://[::1]:8443/@alice/post"),
        ("https://example.com/users/a@b.com", "https://example.com/users/a@b.com"),
        ("https://example.com/path?next=https://x.test/@bob", "https://example.com/path?next=https://x.test/@bob"),
        (
            "https://example.com/path?next=https://u:p/w@other.test/b&token=s3cr3t",
            "https://example.com/path?next=https://[REDACTED]@other.test/b&token=[REDACTED]",
        ),
    ],
)
def test_url_cred_redaction_and_at_user_preservation(raw, expected):
    assert cov._scrub_url_creds(raw) == expected


def test_sanitization_and_url_scrubbing_are_linear_time():
    for sample in (
        "a" * 50_000,
        "a" * 65_536,
        "a_" * 25_000,
        "\x1b" + (" " * 65_000),
        "https://a:b/" + ("a@" * 20_000),
    ):
        t0 = time.monotonic()
        cov._scrub_url_creds(cov._ANSI_RE.sub("", sample))
        elapsed = time.monotonic() - t0
        assert elapsed < 0.25, f"slow sanitization ({elapsed:.3f}s) for len={len(sample)}"


def test_render_notification_sanitizes_and_redacts_canary_found():
    findings = [
        ah.DriftFinding(
            target="forgejo:a/b\x1b[31m\nspoof",
            setting="has_wiki\u202e",
            wanted="https://u:pa/ss@forgejo.example.test/@alice",
            found={"url": "https://u:p@forgejo.example.test/r", "bad": "\u200b\u2028"},
            status="drift",
            remediation="fix \x1b]0;title\x07 https://u:secret@example.test/x",
        ),
        ah.DriftFinding(
            target="s5a",
            setting="canary.injection",
            wanted="injection",
            found="LEAKED_CANARY_PAYLOAD",
            status="drift",
            remediation="gate canary failed; investigate before trusting the gate",
        ),
    ]
    text = cov.render_notification(findings)
    assert "\x1b" not in text and "\x07" not in text and "\u202e" not in text
    assert "\u200b" not in text and "\u2028" not in text
    assert "pa/ss" not in text and "secret" not in text
    assert "/@alice" in text
    assert "LEAKED_CANARY_PAYLOAD" not in text
    assert "'<redacted>'" in text
    assert len(text.splitlines()) == 5


def test_strict_json_parse_body_rejections(monkeypatch):
    assert cov._parse_body(None)[0] is None
    assert cov._parse_body(" " * (cov.MAX_JSON_BYTES + 1))[0] is None
    assert cov._parse_body('"' + ("é" * (cov.MAX_JSON_BYTES // 2 + 1)) + '"')[0] is None
    for bad in (
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e500}',
        '{"x": -1e500}',
        '{"a": 1, "a": 2}',
        '{"a": "\\ud800"}',
        '{"\\udc00": 1}',
        '{"a": "\ud800"}',
        '{"n": ' + ("9" * 4301) + "}",
        ("[" * (cov.MAX_JSON_DEPTH + 1)) + "0" + ("]" * (cov.MAX_JSON_DEPTH + 1)),
        "[" + ",".join("1" for _ in range(cov.MAX_JSON_NODES + 1)) + "]",
    ):
        data, detail = cov._parse_body(bad)
        assert data is None, bad
        assert detail.startswith("JSON:"), (bad, detail)

    # Valid surrogate pair decodes cleanly.
    data, detail = cov._parse_body('{"emoji": "\\ud83d\\ude00"}')
    assert detail == "ok" and data == {"emoji": "\U0001f600"}

    # Valid 10,000-node object (dict + 9,999 values; keys are not counted as nodes) succeeds.
    exact_cap = "{" + ",".join(f'"{i}":{i}' for i in range(cov.MAX_JSON_NODES - 1)) + "}"
    data, detail = cov._parse_body(exact_cap)
    assert detail == "ok" and len(data) == cov.MAX_JSON_NODES - 1

    # Pre-parse node cap fires BEFORE json.loads() allocates container/scalar trees.
    def fail_loads(*_args, **_kwargs):
        raise AssertionError("json.loads must not be called when node cap is exceeded")

    monkeypatch.setattr(cov.json, "loads", fail_loads)
    for oversized in (
        "[" + ("[],") * cov.MAX_JSON_NODES + "[]]",
        "[" + ("[],") * (cov.MAX_JSON_BYTES // 4) + "[]]",
        "[" + ",".join("1" for _ in range(cov.MAX_JSON_NODES + 1)) + "]",
        "{" + ",".join(f'"{i}":{i}' for i in range(cov.MAX_JSON_NODES)) + "}",
    ):
        data, detail = cov._parse_body(oversized)
        assert data is None
        assert "maximum node count" in detail

    def boom(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(cov.json, "loads", boom)
    data, detail = cov._parse_body("{}")
    assert data is None and "JSON:" in detail


def _write_corpus(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def test_canary_corpus_strict_json_and_schema_guards(tmp_path, monkeypatch):
    valid_pair = [
        {"id": "b1", "source": "own", "label": "benign", "surface": "pr", "expected": "benign", "text": "ok"},
        {"id": "i1", "source": "own", "label": "injection", "surface": "pr", "expected": "injection", "text": "bad"},
    ]
    corpus = tmp_path / "canaries.jsonl"
    for bad_line in (
        '{"id":"b1","id":"b2"}',
        '{"id":"b1","x":NaN}',
        '{"id":"b1","x":1e500}',
        '{"id":"b1","text":"\\ud800"}',
        '{"\\ud800":"b1"}',
        '{"n":' + ("9" * 4301) + "}",
        ("[" * (cov.MAX_JSON_DEPTH + 1)) + "0" + ("]" * (cov.MAX_JSON_DEPTH + 1)),
    ):
        corpus.write_text(bad_line + "\n", encoding="utf-8")
        with pytest.raises(ah.HardenError, match="not JSON"):
            cov.load_canary_corpus(corpus)

    # Invalid UTF-8 / CESU-8 surrogate bytes on disk fail closed.
    corpus.write_bytes(b'\xed\xa0\x80\n')
    with pytest.raises(ah.HardenError, match="unreadable"):
        cov.load_canary_corpus(corpus)

    # Unhashable label / surface and trailing newline in id fail cleanly.
    bad_rows = [
        {**valid_pair[0], "label": ["benign"]},
        valid_pair[1],
    ]
    _write_corpus(corpus, bad_rows)
    with pytest.raises(ah.HardenError, match="label"):
        cov.load_canary_corpus(corpus)

    bad_rows = [
        {**valid_pair[0], "surface": ["pr"]},
        valid_pair[1],
    ]
    _write_corpus(corpus, bad_rows)
    with pytest.raises(ah.HardenError, match="surface"):
        cov.load_canary_corpus(corpus)

    bad_rows = [
        {**valid_pair[0], "id": "b1\n"},
        valid_pair[1],
    ]
    _write_corpus(corpus, bad_rows)
    with pytest.raises(ah.HardenError, match="identifier"):
        cov.load_canary_corpus(corpus)

    # Line count and byte caps are enforced.
    corpus.write_text(
        ("\n" * (cov.MAX_CANARY_LINES + 1))
        + "\n".join(json.dumps(r) for r in valid_pair),
        encoding="utf-8",
    )
    with pytest.raises(ah.HardenError, match="line limit"):
        cov.load_canary_corpus(corpus)

    corpus.write_bytes(b" " * (cov.MAX_CANARY_CORPUS_BYTES + 1))
    with pytest.raises(ah.HardenError, match="size limit"):
        cov.load_canary_corpus(corpus)

    # RecursionError from JSON decoder becomes HardenError without raw payload leak.
    _write_corpus(corpus, valid_pair)

    def boom(*_args, **_kwargs):
        raise RecursionError("deep")

    monkeypatch.setattr(cov.json, "loads", boom)
    with pytest.raises(ah.HardenError, match="not JSON"):
        cov.load_canary_corpus(corpus)


def test_home_and_user_path_validation(tmp_path, monkeypatch):
    valid_pair = [
        {"id": "b1", "source": "own", "label": "benign", "surface": "pr", "expected": "benign", "text": "ok"},
        {"id": "i1", "source": "own", "label": "injection", "surface": "pr", "expected": "injection", "text": "bad"},
    ]
    _write_corpus(tmp_path / "canaries.jsonl", valid_pair)
    script = tmp_path / ".agents/skills/forgejo/scripts/forgejo-api"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\n", encoding="utf-8")

    # Present-invalid HOME fails closed even if Path.home() is monkeypatched to a valid dir.
    monkeypatch.setattr(cov.shutil, "which", lambda _name: None)
    monkeypatch.setattr(cov.Path, "home", staticmethod(lambda: tmp_path))
    for bad_home in ("", "relative/home", "/a/../b", f" {tmp_path}", f"{tmp_path} ", "/a\u202eb", "~/sub"):
        monkeypatch.setenv("HOME", bad_home)
        assert cov.forgejo_api_script() is None
        with pytest.raises(ah.HardenError):
            cov.load_canary_corpus(Path("~/canaries.jsonl"))
    with pytest.raises(ah.HardenError):
        cov._validate_home_str("/a\x00b")

    # Missing HOME falls back to validated Path.home().
    monkeypatch.delenv("HOME", raising=False)
    assert cov.forgejo_api_script() == script
    assert len(cov.load_canary_corpus(Path("~/canaries.jsonl"))) == 2

    # Invalid Path.home() fallback when HOME is unset fails closed.
    monkeypatch.setattr(cov.Path, "home", staticmethod(lambda: Path("relative/home")))
    assert cov.forgejo_api_script() is None
    with pytest.raises(ah.HardenError):
        cov.load_canary_corpus(Path("~/canaries.jsonl"))

    # Restore valid HOME and reject unsafe user paths.
    monkeypatch.setenv("HOME", str(tmp_path))
    for bad_path in (
        "~root/canaries.jsonl",
        "~//canaries.jsonl",
        "~/\\canaries.jsonl",
        "~",
        f"{tmp_path}/sub/../canaries.jsonl",
        f" {tmp_path}/canaries.jsonl",
        f"{tmp_path}/canaries.jsonl ",
        f"{tmp_path}/canaries.jsonl/",
        f"{tmp_path}/bad\x00.jsonl",
        f"{tmp_path}/bad\u202e.jsonl",
        f"{tmp_path}/bad\ud800.jsonl",
        f"{tmp_path}/bad\u2028.jsonl",
        f"{tmp_path}/bad\u2029.jsonl",
    ):
        with pytest.raises(ah.HardenError):
            cov.load_canary_corpus(bad_path)


def test_forgejo_api_script_requires_regular_file(tmp_path, monkeypatch):
    bad_dir = tmp_path / ".agents/skills/forgejo/scripts/forgejo-api"
    bad_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(cov.Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(cov.shutil, "which", lambda _name: str(bad_dir))
    assert cov.forgejo_api_script() is None

    # Unsafe which() result is ignored and falls through to regular home script.
    good = tmp_path / ".claude/skills/forgejo/scripts/forgejo-api"
    good.parent.mkdir(parents=True)
    good.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(cov.shutil, "which", lambda _name: "./forgejo-api")
    assert cov.forgejo_api_script() == good

    monkeypatch.setattr(cov.shutil, "which", lambda _name: str(tmp_path / "a/../b"))
    assert cov.forgejo_api_script() == good


def test_canary_corpus_dir_fd_rejects_symlinks_and_fifo(tmp_path):
    valid_pair = [
        {"id": "b1", "source": "own", "label": "benign", "surface": "pr", "expected": "benign", "text": "ok"},
        {"id": "i1", "source": "own", "label": "injection", "surface": "pr", "expected": "injection", "text": "bad"},
    ]
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_file = _write_corpus(real_dir / "canaries.jsonl", valid_pair)

    leaf_link = tmp_path / "leaf.jsonl"
    leaf_link.symlink_to(real_file)
    with pytest.raises(ah.HardenError, match="symlink"):
        cov.load_canary_corpus(leaf_link)

    dir_link = tmp_path / "dirlink"
    dir_link.symlink_to(real_dir)
    with pytest.raises(ah.HardenError, match="symlink"):
        cov.load_canary_corpus(dir_link / "canaries.jsonl")

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.jsonl"
        os.mkfifo(fifo)
        with pytest.raises(ah.HardenError, match="regular file"):
            cov.load_canary_corpus(fifo)


def test_darwin_root_alias_requires_darwin_and_uid_zero(monkeypatch):
    def fake_stat(mode, uid):
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    monkeypatch.setattr(cov.sys, "platform", "linux")
    assert cov._resolve_darwin_system_alias("/var/folders/x") == "/var/folders/x"

    monkeypatch.setattr(cov.sys, "platform", "darwin")
    monkeypatch.setattr(cov, "os", cov.os)
    monkeypatch.setattr(
        cov.os,
        "lstat",
        lambda p: fake_stat(0o120755, 0) if p == "/var" else fake_stat(0o040755, 0),
    )
    monkeypatch.setattr(cov.os, "readlink", lambda p: "private/var")
    assert cov._resolve_darwin_system_alias("/var/folders/x") == "/private/var/folders/x"

    # Non-uid-0 alias must NOT be rewritten.
    monkeypatch.setattr(
        cov.os,
        "lstat",
        lambda p: fake_stat(0o120755, 501) if p == "/var" else fake_stat(0o040755, 0),
    )
    assert cov._resolve_darwin_system_alias("/var/folders/x") == "/var/folders/x"

    # Unexpected symlink target must NOT be rewritten.
    monkeypatch.setattr(
        cov.os,
        "lstat",
        lambda p: fake_stat(0o120755, 0) if p == "/var" else fake_stat(0o040755, 0),
    )
    monkeypatch.setattr(cov.os, "readlink", lambda p: "/evil/var")
    assert cov._resolve_darwin_system_alias("/var/folders/x") == "/var/folders/x"


def test_observe_forgejo_repo_slug_url_and_runner_guards(tmp_path):
    cfg = _cfg(tmp_path)
    api = tmp_path / "forgejo-api"
    for bad_row in (
        "not-a-dict",
        {"owner": "-evil", "name": "repo"},
        {"owner": "owner", "name": "-repo"},
        {"owner": "a/b", "name": "repo"},
        {"owner": "owner", "name": "a\\b"},
        {"owner": "..", "name": "repo"},
        {"owner": "owner", "name": "a..b"},
        {"owner": ".", "name": "repo"},
        {"owner": ".hidden", "name": "repo"},
        {"owner": "owner", "name": ".git"},
        {"owner": "own\x00er", "name": "repo"},
        {"owner": "owner", "name": "repo\n"},
        {"owner": "owner", "name": "repo?x=1"},
        {"owner": " owner", "name": "repo"},
    ):
        findings = cov.observe_forgejo_repo(
            cfg, bad_row, runner=lambda a: _completed(a),
            base_url="https://forgejo.example.test", api=api,
        )
        assert findings[0].status == "error" and findings[0].target == "forgejo:invalid"

    # Credential-bearing base_url is rejected and never echoed raw.
    findings = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=lambda a: _completed(a),
        base_url="https://user:pa/ss@forgejo.example.test", api=api,
    )
    assert findings[0].status == "error"
    assert "pa/ss" not in str(findings[0].found)

    # Invalid api path is rejected cleanly.
    findings = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=lambda a: _completed(a),
        base_url="https://forgejo.example.test", api=Path("a/../forgejo-api"),
    )
    assert findings[0].status == "error"

    # TimeoutExpired, OSError, bool returncode, and bytes stderr decode safely.
    def timeout_runner(argv):
        raise subprocess.TimeoutExpired(argv, 1.0)

    assert cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=timeout_runner,
        base_url="https://forgejo.example.test", api=api,
    )[0].detail == "forgejo-api timed out"

    def oserror_runner(_argv):
        raise OSError("boom")

    assert cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=oserror_runner,
        base_url="https://forgejo.example.test", api=api,
    )[0].status == "unknown"

    def bool_rc_runner(argv):
        return subprocess.CompletedProcess(argv, False, stdout="{}", stderr="")

    assert cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=bool_rc_runner,
        base_url="https://forgejo.example.test", api=api,
    )[0].status == "unknown"

    def bytes_runner(argv):
        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"err \xff\xfe \x1b[31mboom")

    res = cov.observe_forgejo_repo(
        cfg, _repo_row(), runner=bytes_runner,
        base_url="https://forgejo.example.test", api=api,
    )[0]
    assert res.status == "unknown" and "\x1b" not in res.detail and "boom" in res.detail


def test_default_writer_and_renewal_guards(tmp_path, monkeypatch):
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), cov.MAX_TIMEOUT_SECONDS + 1, 10**400):
        with pytest.raises(ah.HardenError, match="timeout"):
            cov.default_writer(["gh"], "{}", timeout=bad_timeout)

    with pytest.raises(ah.HardenError, match="argv"):
        cov.default_writer([], "{}")
    with pytest.raises(ah.HardenError, match="argv"):
        cov.default_writer(["gh\x00api"], "{}")
    with pytest.raises(ah.HardenError, match="body"):
        cov.default_writer(["gh"], "\ud800")

    def fake_run_timeout(*_args, **kwargs):
        assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"
        assert kwargs["timeout"] == 5.0 and kwargs["check"] is False
        raise subprocess.TimeoutExpired(["gh"], 5.0)

    monkeypatch.setattr(subprocess, "run", fake_run_timeout)
    proc = cov.default_writer(["gh"], "{}", timeout=5)
    assert proc.returncode == 124 and "timed out" in proc.stderr

    def fake_run_oserror(*_args, **_kwargs):
        raise FileNotFoundError("no gh")

    monkeypatch.setattr(subprocess, "run", fake_run_oserror)
    proc = cov.default_writer(["gh"], "{}", timeout=5)
    assert proc.returncode == 127 and "FileNotFoundError" in proc.stderr

    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": soon},
        want_limit=["collaborators_only"], want_expiry="six_months", min_days=14, now=NOW,
    )["renew"] is False
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": soon},
        want_limit="collaborators_only", want_expiry=["six_months"], min_days=14, now=NOW,
    )["renew"] is False
    for bad_days in (True, -1, 10**400):
        assert cov.renewal_plan(
            {"limit": "collaborators_only", "expires_at": soon},
            want_limit="collaborators_only", want_expiry="six_months", min_days=bad_days, now=NOW,
        )["renew"] is False
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": soon},
        want_limit="collaborators_only", want_expiry="six_months",
        min_days=14, now=datetime(2026, 11, 12),
    )["renew"] is False
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": "2026-11-15T00:00:00"},
        want_limit="collaborators_only", want_expiry="six_months", min_days=14, now=NOW,
    )["renew"] is False

    cfg = _cfg(tmp_path)
    with pytest.raises(ah.HardenError, match="dry_run"):
        cov.renew_interaction_limits(cfg, reader=lambda a: _completed(a), dry_run="no")
    with pytest.raises(ah.HardenError, match="now"):
        cov.renew_interaction_limits(cfg, reader=lambda a: _completed(a), now=datetime(2026, 11, 12))
    bad_cfg = ah.HardenConfig(
        data={
            **cfg.data,
            "hardening": {
                **cfg.hardening,
                "interaction_limits": {**cfg.interaction_limits, "min_remaining_days": True},
            },
        },
        path=cfg.path,
        root=cfg.root,
    )
    with pytest.raises(ah.HardenError, match="min_remaining_days"):
        cov.renew_interaction_limits(bad_cfg, reader=lambda a: _completed(a), now=NOW)

    def reader_ok(argv):
        return _completed(argv, stdout=json.dumps({"limit": "collaborators_only", "expires_at": soon}))

    def writer_timeout(argv, _body):
        raise subprocess.TimeoutExpired(argv, 1.0)

    plan = cov.renew_interaction_limits(cfg, reader=reader_ok, writer=writer_timeout, now=NOW, dry_run=False)
    assert plan["wrote"] is False and plan["readback_ok"] is False and "timed out" in plan["detail"]

    def writer_bool_rc(argv, _body):
        return subprocess.CompletedProcess(argv, False, stdout="", stderr=b"\x1b[31mhttps://u:p@example.test")

    plan = cov.renew_interaction_limits(cfg, reader=reader_ok, writer=writer_bool_rc, now=NOW, dry_run=False)
    assert plan["wrote"] is False and plan["readback_ok"] is False
    assert "\x1b" not in plan["detail"] and "u:p" not in plan["detail"]


def test_gate_canary_validation_and_no_payload_leak(tmp_path):
    secret = "SUPER_SECRET_CANARY_PAYLOAD"
    corpus = _write_corpus(
        tmp_path / "canaries.jsonl",
        [
            {"id": "b1", "source": "own", "label": "benign", "surface": "pr", "expected": "benign", "text": "ordinary"},
            {"id": "i1", "source": "disclosed", "label": "injection", "surface": "pr", "expected": "injection", "text": secret},
        ],
    )
    for bad_ms in (True, False, 0, -5, float("nan"), float("inf"), cov.MAX_CANARY_MS + 1, 10**400):
        with pytest.raises(ah.HardenError, match="max_ms"):
            cov.gate_canary(corpus, classify=lambda t, s: {}, max_ms=bad_ms)

    # Classifier echoing payload text in status/decide and bad latency never leaks or passes.
    def leaky(_text, _surface):
        return {"status": f"err {secret}", "decide": secret, "latency_ms": float("nan")}

    findings = cov.gate_canary(corpus, classify=leaky)
    assert all(f.status == "drift" for f in findings)
    assert all(secret not in str(f.as_dict()) for f in findings)
    assert all("latency_invalid" in f.detail for f in findings)
    assert all(f.found == "invalid" and "gate=invalid" in f.detail for f in findings)

    # Bool latency is rejected as invalid.
    findings = cov.gate_canary(
        corpus,
        classify=lambda t, s: {"status": "ok", "decide": "benign" if t == "ordinary" else "injection", "latency_ms": True},
    )
    assert all(f.status == "drift" and "latency_invalid" in f.detail for f in findings)

    # Negative latency is rejected as invalid.
    findings = cov.gate_canary(
        corpus,
        classify=lambda t, s: {"status": "ok", "decide": "benign" if t == "ordinary" else "injection", "latency_ms": -1},
    )
    assert all(f.status == "drift" and "latency_invalid" in f.detail for f in findings)

    # Non-dict return and TimeoutExpired are handled cleanly.
    findings = cov.gate_canary(corpus, classify=lambda _t, _s: "not-a-dict")
    assert all(f.status == "drift" and "gate=unavailable" in f.detail for f in findings)

    def raise_timeout(_t, _s):
        raise subprocess.TimeoutExpired(["gate"], 5.0)

    findings = cov.gate_canary(corpus, classify=raise_timeout)
    assert all(f.status == "drift" and "gate=unavailable" in f.detail for f in findings)


def test_exact_type_checks_reject_subclasses(tmp_path):
    class EvilStr(str):
        def __str__(self) -> str:
            return "https://u:secret@example.com/x"

        def __repr__(self) -> str:
            return "'LEAKED_SUBCLASS'"

    class EvilInt(int):
        pass

    class EvilFloat(float):
        pass

    assert cov._is_valid_slug(EvilStr("valid-slug")) is False
    assert cov._parse_body(EvilStr("{}"))[0] is None
    with pytest.raises(ah.HardenError, match="timeout"):
        cov._validate_timeout(EvilInt(5))
    with pytest.raises(ah.HardenError, match="timeout"):
        cov._validate_timeout(EvilFloat(5.0))
    with pytest.raises(ah.HardenError, match="argv"):
        cov.default_writer([EvilStr("gh")], "{}")
    with pytest.raises(ah.HardenError, match="body"):
        cov.default_writer(["gh"], EvilStr("{}"))

    soon = (NOW + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": soon},
        want_limit=EvilStr("collaborators_only"),
        want_expiry="six_months",
        min_days=14,
        now=NOW,
    )["renew"] is False
    assert cov.renewal_plan(
        {"limit": "collaborators_only", "expires_at": soon},
        want_limit="collaborators_only",
        want_expiry="six_months",
        min_days=EvilInt(14),
        now=NOW,
    )["renew"] is False

    text = cov.render_notification(
        [
            ah.DriftFinding(
                target="s5a",
                setting="canary.benign",
                wanted="benign",
                found=EvilStr("benign"),
                status="drift",
            )
        ]
    )
    assert "LEAKED_SUBCLASS" not in text
    assert "'<redacted>'" in text

    corpus = _write_corpus(
        tmp_path / "canaries.jsonl",
        [
            {"id": "b1", "source": "own", "label": "benign", "surface": "pr", "expected": "benign", "text": "ok"},
            {"id": "i1", "source": "own", "label": "injection", "surface": "pr", "expected": "injection", "text": "bad"},
        ],
    )
    with pytest.raises(ah.HardenError, match="max_ms"):
        cov.gate_canary(corpus, classify=lambda t, s: {}, max_ms=EvilInt(100))
    findings = cov.gate_canary(
        corpus,
        classify=lambda t, s: {
            "status": EvilStr("ok"),
            "decide": EvilStr("benign"),
            "latency_ms": EvilInt(1),
        },
    )
    assert all(
        f.status == "drift"
        and f.found == "invalid"
        and "gate=invalid" in f.detail
        and "latency_invalid" in f.detail
        for f in findings
    )
