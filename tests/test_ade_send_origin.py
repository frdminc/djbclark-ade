"""bin/ade_send_origin.py: Fork 15+ system send origin helper (2026-12-18). Offline: an injected probe, a throwaway cache dir."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_send_origin as so  # noqa: E402


@pytest.fixture(autouse=True)
def fresh(monkeypatch, tmp_path):
    monkeypatch.delenv("ADE_SEND_ORIGIN_OFF", raising=False)  # tests/conftest.py turns the helper off for the other suites
    monkeypatch.delenv("PASEO_SEND_ORIGIN", raising=False)
    monkeypatch.delenv("PASEO_AGENT_ID", raising=False)  # a test run by an agent must not look like a peer send
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "state"))
    so._MEMO.clear()
    yield
    so._MEMO.clear()


def counting(answer):
    calls = []

    def probe(paseo, host_args, env):
        calls.append((paseo, tuple(host_args)))
        return answer
    probe.calls = calls
    return probe


@pytest.mark.parametrize("label,ok", [("ade:queue-age", True), ("ade:x", True), ("", False), ("Bad Label", False),
                                      ("ade:\nx", False), ("-ade", False), ("a" * 49, False), (None, False), (7, False)])
def test_valid_label(label, ok):
    assert so.valid_label(label) is ok


def test_supported_daemon_adds_the_variable_and_nothing_else():
    p = counting(True)
    env = so.origin_env("ade:t", {"A": "1"}, probe=p, cache=False)
    assert env == {"A": "1", "PASEO_SEND_ORIGIN": "ade:t"}


def test_old_or_unreadable_daemon_leaves_the_environment_exactly_as_it_was():
    for answer in (False, None):
        env = so.origin_env("ade:t", {"A": "1"}, probe=counting(answer), cache=False)
        assert env == {"A": "1"}


def test_a_probe_that_raises_never_breaks_a_send():
    def boom(*_):
        raise RuntimeError("daemon exploded")
    assert so.origin_env("ade:t", {"A": "1"}, probe=boom, cache=False) == {"A": "1"}


def test_a_preset_origin_and_a_bad_label_win_over_the_helper():
    p = counting(True)
    assert so.origin_env("ade:t", {"PASEO_SEND_ORIGIN": "mine"}, probe=p, cache=False)["PASEO_SEND_ORIGIN"] == "mine"
    assert "PASEO_SEND_ORIGIN" not in so.origin_env("Bad Label", {}, probe=p, cache=False)
    assert p.calls == []


def test_a_send_with_an_agent_id_is_a_peer_message_and_never_probes():
    p = counting(True)
    assert so.origin_env("ade:t", {"PASEO_AGENT_ID": "x"}, probe=p, cache=False) == {"PASEO_AGENT_ID": "x"}
    assert p.calls == []


def test_the_off_switch_never_probes():
    p = counting(True)
    assert "PASEO_SEND_ORIGIN" not in so.origin_env("ade:t", {"ADE_SEND_ORIGIN_OFF": "1"}, probe=p, cache=False)
    assert p.calls == []


def test_one_probe_per_process_then_the_disk_cache_with_ttls(tmp_path):
    env = {"HOME": str(tmp_path), "ADE_STATE_DIR": str(tmp_path / "s")}
    p = counting(True)
    t = [1000.0]
    assert so.origin_supported("paseo", [], env, probe=p, now=lambda: t[0])
    assert so.origin_supported("paseo", [], env, probe=p, now=lambda: t[0])
    assert len(p.calls) == 1
    so._MEMO.clear()  # a new process: the disk cache answers inside the positive TTL
    t[0] += so.POSITIVE_TTL_S - 1
    assert so.origin_supported("paseo", [], env, probe=p, now=lambda: t[0])
    assert len(p.calls) == 1
    so._MEMO.clear()
    t[0] += 5  # past the TTL: probe again
    assert so.origin_supported("paseo", [], env, probe=p, now=lambda: t[0])
    assert len(p.calls) == 2
    cache = tmp_path / "s" / "send-origin" / "capability.json"
    assert oct(cache.stat().st_mode & 0o777) == "0o600"


def test_a_negative_answer_is_cached_only_briefly(tmp_path):
    env = {"ADE_STATE_DIR": str(tmp_path / "s")}
    p = counting(False)
    t = [50.0]
    assert not so.origin_supported("paseo", [], env, probe=p, now=lambda: t[0])
    so._MEMO.clear()
    t[0] += so.NEGATIVE_TTL_S + 1
    assert not so.origin_supported("paseo", [], env, probe=p, now=lambda: t[0])
    assert len(p.calls) == 2


def test_each_daemon_has_its_own_cache_key(tmp_path):
    env = {"ADE_STATE_DIR": str(tmp_path / "s")}
    p = counting(True)
    so.origin_supported("paseo", [], env, probe=p)
    so.origin_supported("paseo", ["--host", "h:1"], env, probe=p)
    assert [c[1] for c in p.calls] == [(), ("--host", "h:1")]


def test_send_argv_parts_finds_the_host_and_ignores_non_sends():
    assert so.send_argv_parts(["paseo", "send", "--json", "x"]) == ("paseo", [])
    assert so.send_argv_parts(["paseo", "--host", "h:1", "send", "x"]) == ("paseo", ["--host", "h:1"])
    assert so.send_argv_parts(["paseo", "ls", "--json"]) is None
    assert so.send_argv_parts(["paseo"]) is None


def test_origin_env_for_argv_keeps_none_for_a_non_send_or_an_old_daemon():
    p = counting(True)
    assert so.origin_env_for_argv("ade:t", ["paseo", "ls"], None, probe=p, cache=False) is None
    assert p.calls == []
    assert so.origin_env_for_argv("ade:t", ["paseo", "send", "x"], None, probe=counting(False), cache=False) is None
    got = so.origin_env_for_argv("ade:t", ["paseo", "send", "x"], None, probe=counting(True), cache=False)
    assert got is not None and got["PASEO_SEND_ORIGIN"] == "ade:t"
    kept = so.origin_env_for_argv("ade:t", ["paseo", "ls"], {"K": "v"}, probe=p, cache=False)
    assert kept == {"K": "v"}


def test_the_probe_for_a_guard_argv_uses_the_real_paseo_named_by_the_caller():
    p = counting(True)
    so.origin_env_for_argv("ade:t", ["/x/guard", "--host", "h:1", "send", "t"], {}, probe=p, cache=False, paseo="/real/paseo")
    assert p.calls == [("/real/paseo", ("--host", "h:1"))]


def _fake_paseo(tmp_path, feature):
    fake = tmp_path / "paseo"
    fake.write_text("#!/bin/sh\nif [ \"$1 $2\" = \"daemon status\" ]; then echo '{\"features\": {\"systemMessageOrigin\": %s}}'; exit 0; fi\nexit 1\n"
                    % ("true" if feature else "false"))
    fake.chmod(0o755)
    return str(fake)


def test_the_real_probe_reads_features_from_daemon_status_json(tmp_path):
    env = {"ADE_STATE_DIR": str(tmp_path / "s1")}
    assert so.origin_supported(_fake_paseo(tmp_path, True), [], env)
    so._MEMO.clear()
    assert not so.origin_supported(_fake_paseo(tmp_path, False), [], {"ADE_STATE_DIR": str(tmp_path / "s2")})
    so._MEMO.clear()
    assert not so.origin_supported(str(tmp_path / "missing"), [], {"ADE_STATE_DIR": str(tmp_path / "s3")})  # no CLI: False, no raise


def test_cli_value_prints_the_label_only_when_supported(tmp_path):
    env = {**os.environ, "ADE_STATE_DIR": str(tmp_path / "st"), "ADE_SEND_ORIGIN_OFF": ""}
    for feature, expect in ((True, "ade:t\n"), (False, "")):
        bindir = tmp_path / f"bin{int(feature)}"
        bindir.mkdir()
        fake = Path(_fake_paseo(tmp_path, feature))
        (bindir / "paseo").write_text(fake.read_text())
        (bindir / "paseo").chmod(0o755)
        e = {**env, "PATH": f"{bindir}:{os.environ['PATH']}", "ADE_STATE_DIR": str(tmp_path / f"st{int(feature)}")}
        r = subprocess.run([sys.executable, str(ROOT / "bin" / "ade_send_origin.py"), "value", "ade:t"], env=e,
                           capture_output=True, text=True, check=False)
        assert (r.returncode, r.stdout) == (0, expect)
    bad = subprocess.run([sys.executable, str(ROOT / "bin" / "ade_send_origin.py"), "value", "Bad Label"], capture_output=True, text=True,
                         env=env, check=False)
    assert bad.returncode == 2


def test_send_argv_parts_reads_the_host_wherever_it_sits():
    assert so.send_argv_parts(["paseo", "send", "--host", "h:1", "--", "id", "hi"]) == ("paseo", ["--host", "h:1"])  # after `send`
    assert so.send_argv_parts(["paseo", "--host=h:2", "send", "id", "hi"]) == ("paseo", ["--host", "h:2"])
    assert so.send_argv_parts(["paseo", "send", "--host=h:3", "id", "hi"]) == ("paseo", ["--host", "h:3"])
    assert so.send_argv_parts(["paseo", "send", "--", "id", "--host", "not-a-flag"]) == ("paseo", [])  # after `--` it is message text
    assert so.send_argv_parts(["paseo", "ls", "--host", "h"]) is None


def test_the_memoised_verdict_expires_with_its_ttl():
    t = [1000.0]
    p = counting(True)
    for _ in range(2):
        so.origin_supported("paseo", (), {}, probe=p, now=lambda: t[0], cache=True)
    assert len(p.calls) == 1
    t[0] += so.POSITIVE_TTL_S + 1  # the same process, a minute later: asks the daemon again (a rollback shows within a TTL)
    so.origin_supported("paseo", (), {}, probe=p, now=lambda: t[0], cache=True)
    assert len(p.calls) == 2


def test_clear_cache_forgets_memory_and_disk(tmp_path):
    env = {"ADE_STATE_DIR": str(tmp_path)}
    p = counting(True)
    so.origin_supported("paseo", (), env, probe=p, cache=True)
    assert (tmp_path / "send-origin" / "capability.json").exists()
    so.clear_cache(env)
    assert not (tmp_path / "send-origin" / "capability.json").exists()
    so.origin_supported("paseo", (), env, probe=p, cache=True)
    assert len(p.calls) == 2
    assert so.main(["clear"]) == 0
