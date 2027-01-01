"""bin/ade_send_origin.py: Fork 15+ system send origin helper (2026-12-18). Offline: an injected probe, a throwaway cache dir."""
import json
import os
from pathlib import Path
import shutil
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
    config = tmp_path / "ade.toml"
    config.write_text('[messaging]\nsystem_origin_hosts = ["local-test", "h:1"]\n')
    monkeypatch.setattr(so, "CONFIG_PATH", config)
    monkeypatch.setattr(so.socket, "gethostname", lambda: "local-test.example")
    monkeypatch.delenv("PASEO_HOST", raising=False)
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
    checkout = tmp_path / "checkout"
    cli = checkout / "bin" / "ade_send_origin.py"
    cli.parent.mkdir(parents=True)
    shutil.copy(ROOT / "bin" / cli.name, cli)
    config = checkout / "config" / "ade.toml"
    config.parent.mkdir()
    host = subprocess.check_output([sys.executable, "-c", "import socket; print(socket.gethostname())"], text=True).strip().split(".", 1)[0].lower()
    config.write_text(f"[messaging]\nsystem_origin_hosts = {json.dumps([host])}")
    env = {**os.environ, "ADE_STATE_DIR": str(tmp_path / "st"), "ADE_SEND_ORIGIN_OFF": ""}
    for feature, expect in ((True, "ade:t\n"), (False, "")):
        bindir = tmp_path / f"bin{int(feature)}"
        bindir.mkdir()
        fake = Path(_fake_paseo(tmp_path, feature))
        (bindir / "paseo").write_text(fake.read_text())
        (bindir / "paseo").chmod(0o755)
        e = {**env, "PATH": f"{bindir}:{os.environ['PATH']}", "ADE_STATE_DIR": str(tmp_path / f"st{int(feature)}")}
        r = subprocess.run([sys.executable, str(cli), "value", "ade:t"], env=e,
                           capture_output=True, text=True, check=False)
        assert (r.returncode, r.stdout) == (0, expect)
    bad = subprocess.run([sys.executable, str(cli), "value", "Bad Label"], capture_output=True, text=True,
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


@pytest.mark.parametrize("config", [
    "",
    '[messaging]\nsystem_origin_hosts = []',
    '[messaging]\nsystem_origin_hosts = "local-test"',
    '[messaging]\nsystem_origin_hosts = ["local-test", true]',
    '[messaging]\nsystem_origin_hosts = [',
])
def test_unapproved_or_invalid_config_does_not_add_an_origin(config):
    so.CONFIG_PATH.write_text(config)
    p = counting(True)
    assert so.origin_env("ade:t", {}, probe=p) == {}
    assert so.origin_args("ade:t", env={}, probe=p) == []
    assert p.calls == []


def test_allowlist_applies_to_the_target_daemon_and_is_checked_before_the_cache():
    p = counting(True)
    local = {"ADE_STATE_DIR": os.environ["ADE_STATE_DIR"]}
    assert so.origin_args("ade:t", env=local, probe=p) == ["--origin", "ade:t"]
    assert so.origin_env("ade:t", local, host_args=["--host", "unapproved"], probe=p) == local
    remote = {**local, "PASEO_HOST": "unapproved"}
    assert so.origin_env("ade:t", remote, probe=p) == remote
    assert so.origin_env("ade:t", remote, host_args=["--host", "h:1"], probe=p)["PASEO_SEND_ORIGIN"] == "ade:t"
    so.CONFIG_PATH.write_text("[messaging]\nsystem_origin_hosts = []")
    assert so.origin_env("ade:t", local, probe=p) == local
    assert p.calls == [("paseo", ()), ("paseo", ("--host", "h:1"))]


def test_inherited_legacy_override_cannot_enable_an_unlisted_daemon():
    so.CONFIG_PATH.write_text("[messaging]\nsystem_origin_hosts = []")
    env = {"ADE_SYSTEM_ORIGIN": "on"}
    probe = counting(True)
    assert so.origin_env("ade:t", env, probe=probe) == env
    assert so.origin_args("ade:t", env=env, probe=probe) == []
    assert probe.calls == []


def test_origin_args_does_not_promote_a_preexisting_label_to_a_flag():
    assert so.origin_args("ade:t", env={"PASEO_SEND_ORIGIN": "ade:t"}, probe=counting(True)) == []


def test_registry_target_does_not_inherit_the_local_host_allow():
    p = counting(True)
    assert so.origin_env_for_argv("ade:t", ["paseo", "send", "--server", "srv_other", "x"], {}, probe=p) == {}
    assert p.calls == []

@pytest.mark.parametrize("selector", [
    "", "local", "localhost", "https://LOCALHOST.:6767", "127.0.0.1:6767", "127.1",
    "ws://[::1]:6767", "[::ffff:127.0.0.1]", "0.0.0.0", "0x7f000001", "*", "host-*", "ws://[::]:6767",
])
def test_non_unique_selector_invalidates_allowlist_and_warns_once(selector, monkeypatch, capsys):
    monkeypatch.setattr(so, "_warned_invalid_hosts", False)
    so.CONFIG_PATH.write_text(f"[messaging]\nsystem_origin_hosts = {json.dumps(['local-test', selector])}")
    for _ in range(2):
        assert not so.clients_compatible([], {})
    assert capsys.readouterr().err.count("invalid system_origin_hosts entry") == 1


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


def test_no_prod_assert_statements():
    import ast
    src = (ROOT / "bin" / "ade_send_origin.py").read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 10))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]


@pytest.mark.parametrize("bad", ["", "\x85", "\ud800", "\u202e", "\ufeff", "\u2028", "\u2029", "\u200b", "\x00", "\x1b"])
def test_bad_unicode_rejected_in_env_paths_hosts_and_cli(bad, tmp_path):
    p = counting(True)
    if not bad:
        assert not so.valid_label("")
        assert not so._unique_host_selector("")
        assert p.calls == []
        return
    assert not so.valid_label(_join("ade:a", bad))
    assert not so._unique_host_selector(_join("host-a", bad))
    bad_dir = str(tmp_path / _join("st", bad))
    with pytest.raises(ValueError):
        so._state_dir({"ADE_STATE_DIR": bad_dir})
    with pytest.raises(ValueError):
        so._state_dir({"HOME": bad_dir})
    assert not so.origin_supported("paseo", [], {"ADE_STATE_DIR": bad_dir}, probe=p)
    assert not so.origin_supported("paseo", [], {"HOME": bad_dir}, probe=p)
    assert not so.origin_supported("paseo", [], {"ADE_STATE_DIR": str(tmp_path / "ok"), "PASEO_HOST": _join("h", bad)}, probe=p)
    assert not so.origin_supported("paseo", [], {"ADE_STATE_DIR": str(tmp_path / "ok"), "PASEO_HOME": _join("p", bad)}, probe=p)
    assert not so.origin_supported(_join("paseo", bad), [], {"ADE_STATE_DIR": str(tmp_path / "ok")}, probe=p)
    assert so.send_argv_parts(["paseo", "send", "--host", _join("h", bad), "x"]) is None
    assert so.main(["value", "ade:t", "--host", _join("h", bad)]) == 2
    assert p.calls == []


def test_str_subclasses_rejected_everywhere(tmp_path):
    p = counting(True)
    st = str(tmp_path / "st")
    assert not so.valid_label(_StrSub("ade:t"))
    assert not so._unique_host_selector(_StrSub("local-test"))
    assert not so.clients_compatible([_StrSub("--host"), "h:1"], {"ADE_STATE_DIR": st})
    assert not so.clients_compatible(["--host", _StrSub("h:1")], {"ADE_STATE_DIR": st})
    assert not so.clients_compatible([], {"PASEO_HOST": _StrSub("local-test")})
    with pytest.raises(ValueError):
        so._state_dir({"ADE_STATE_DIR": _StrSub(st)})
    assert not so.origin_supported(_StrSub("paseo"), [], {"ADE_STATE_DIR": st}, probe=p)
    assert so.send_argv_parts([_StrSub("paseo"), "send", "x"]) is None
    assert so.uses_server_selector([_StrSub("send")]) is True
    assert so.main(["value", _StrSub("ade:t")]) == 2
    assert p.calls == []


def test_relative_and_traversal_state_dirs_rejected(tmp_path):
    for bad in ("relative/dir", str(tmp_path / "a" / ".." / "b"), "   "):
        with pytest.raises(ValueError):
            so._state_dir({"ADE_STATE_DIR": bad})
        assert not so.origin_supported("paseo", [], {"ADE_STATE_DIR": bad}, probe=counting(True))


def test_symlink_fifo_oversized_and_bad_perm_cache_and_config_rejected(tmp_path):
    state = tmp_path / "state" / "send-origin"
    state.mkdir(parents=True, mode=0o700)
    target = tmp_path / "target.json"
    target.write_text('{"k":{"ok":true,"at":1}}')
    cache = state / "capability.json"
    cache.symlink_to(target)
    assert so._read_cache(cache) == {}
    cache.unlink()

    fifo = state / "capability.json"
    os.mkfifo(fifo)
    assert so._read_cache(fifo) == {}
    fifo.unlink()

    cache.write_text("x" * (so._MAX_CACHE_BYTES + 10))
    cache.chmod(0o600)
    assert so._read_cache(cache) == {}
    cache.unlink()

    cache.write_text('{"k":{"ok":true,"at":1}}')
    cache.chmod(0o666)
    assert so._read_cache(cache) == {}
    cache.chmod(0o600)
    hard = tmp_path / "hard.json"
    os.link(cache, hard)
    assert so._read_cache(cache) == {}
    hard.unlink()

    cfg_link = tmp_path / "cfg_link.toml"
    cfg_link.symlink_to(so.CONFIG_PATH)
    assert so._read_config(cfg_link) is None
    big_cfg = tmp_path / "big.toml"
    big_cfg.write_text("#" * (so._MAX_CONFIG_BYTES + 10))
    assert so._read_config(big_cfg) is None
    ww_cfg = tmp_path / "ww.toml"
    ww_cfg.write_text('[messaging]\nsystem_origin_hosts = ["local-test"]\n')
    ww_cfg.chmod(0o666)
    assert so._read_config(ww_cfg) is None


def test_strict_json_rejects_dup_keys_nonfinite_deep_and_bad_schema(tmp_path):
    state = tmp_path / "state" / "send-origin"
    state.mkdir(parents=True, mode=0o700)
    cache = state / "capability.json"
    bad_payloads = [
        '{"k":{"ok":true,"at":1},"k":{"ok":false,"at":2}}',
        '{"k":{"ok":true,"at":NaN}}',
        '{"k":{"ok":true,"at":Infinity}}',
        '{"k":{"ok":true,"at":1e500}}',
        '{"k":{"ok":true,"at":true}}',
        '{"k":{"ok":true,"at":1,"extra":2}}',
        '{"k":{"ok":1,"at":1}}',
        "[" * 80 + "]" * 80,
        '{"k":{"ok":true,"at":' + ("9" * 400) + "}}",
        "[]",
    ]
    for payload in bad_payloads:
        cache.write_text(payload)
        cache.chmod(0o600)
        assert so._read_cache(cache) == {}


def test_json_preparse_rejects_invalid_vectors_before_json_loads():
    from unittest.mock import patch

    orig_loads = json.loads
    preparse_reject = [
        ("depth_65", "[" * 65 + "]" * 65),
        ("depth_129", "[" * 129 + "]" * 129),
        ("float_ovf", '{"a":1e309}'),
        ("float_ovf_neg", '{"a":-1e309}'),
        ("float_nan", '{"a":NaN}'),
        ("float_inf", '{"a":Infinity}'),
        ("float_ninf", '{"a":-Infinity}'),
        ("int_4301", '{"a":1' + ("0" * 4300) + "}"),
        ("surr_esc_high", '{"s":"\\uD800"}'),
        ("surr_esc_low", '{"s":"\\uDC00"}'),
        ("surr_esc_pair", '{"s":"\\uD83D\\uDE00"}'),
        ("surr_raw", '{"s":"\ud800"}'),
        ("trailing_garbage", '{"a":1} trailing'),
        ("trailing_obj", '{"a":1}{}'),
        ("trailing_comma", '{"a":1,}'),
        ("leading_zero", '{"a":01}'),
        ("empty", ""),
        ("unterm_obj", '{"a":1'),
    ]
    for name, payload in preparse_reject:
        calls = [0]

        def _spy(*args, _calls=calls, **kwargs):
            _calls[0] += 1
            return orig_loads(*args, **kwargs)

        with patch.object(so.json, "loads", side_effect=_spy), pytest.raises(ValueError):
            so._loads_strict_json(payload, max_bytes=1024 * 1024)
        assert calls[0] == 0, f"{name}: reached json.loads {calls[0]} time(s)"

    dup_calls = [0]

    def _dup_spy(*args, **kwargs):
        dup_calls[0] += 1
        return orig_loads(*args, **kwargs)

    with patch.object(so.json, "loads", side_effect=_dup_spy), pytest.raises(ValueError):
        so._loads_strict_json('{"a":1,"a":2}', max_bytes=1024 * 1024)
    assert dup_calls[0] == 1

    valid = so._loads_strict_json(
        '{"features":{"systemMessageOrigin":true},"n":1e308,"s":"ok\\\\uD800"}',
        max_bytes=1024 * 1024,
    )
    assert valid["features"]["systemMessageOrigin"] is True
    assert valid["n"] == 1e308
    assert valid["s"] == "ok\\uD800"


def test_probe_rejects_dup_keys_nonfinite_oversize_timeout_and_bad_argv(tmp_path, monkeypatch):
    def _mk(name: str, body: str) -> str:
        p = tmp_path / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)
        return str(p)

    dup = _mk("p_dup", 'printf \'{"features":{"systemMessageOrigin":false,"systemMessageOrigin":true}}\\n\'')
    nan_p = _mk("p_nan", 'printf \'{"features":{"systemMessageOrigin":true},"x":NaN}\\n\'')
    num_p = _mk("p_num", 'printf \'{"features":{"systemMessageOrigin":1}}\\n\'')
    deep_p = _mk("p_deep", 'python3 -c "print(\'{\'*100 + \'}\'*100)"')
    big_p = _mk("p_big", 'python3 -c "import sys; sys.stdout.write(\'x\' * 1200000)"')
    slow_p = _mk("p_slow", "sleep 2")
    assert not so._probe(dup, [], {})
    assert not so._probe(nan_p, [], {})
    assert not so._probe(num_p, [], {})
    assert not so._probe(deep_p, [], {})
    assert not so._probe(big_p, [], {})
    monkeypatch.setattr(so, "PROBE_TIMEOUT_S", 0.2)
    assert not so._probe(slow_p, [], {})
    assert not so._probe("-bad", [], {})
    assert not so._probe("paseo", ["--host", "-bad"], {})
    assert not so._probe("paseo", [], {"BAD=KEY": "1"})
    assert not so._probe("paseo", [], {"K": "v\x00x"})


def test_argv_helpers_and_cli_strictness():
    assert so.send_argv_parts(["paseo", "--host", "send", "ls"]) is None
    assert so.send_argv_parts(["paseo", "send", "--host"]) is None
    assert so.send_argv_parts(["paseo", "send", "--host", ""]) is None
    assert so.send_argv_parts(["paseo", "send", "--host="]) is None
    assert so.send_argv_parts("paseo send x") is None
    assert so.uses_server_selector("send") is True
    assert so.main(["value", "ade:t", "--host", "h:1", "--host", "h:2"]) == 2
    assert so.main(["value", "ade:t", "--host", "-bad"]) == 2
    assert so.main(["value", "ade:t", "--host", ""]) == 2
    assert so.main(["status", "extra"]) == 2
    assert so.main(["clear", "extra"]) == 2


def test_origin_supported_skips_bad_now_and_invalid_env_mapping():
    p = counting(True)
    assert not so.origin_supported("paseo", (), {}, probe=p, now=lambda: float("nan"))
    assert not so.origin_supported("paseo", (), {}, probe=p, now=lambda: True)
    assert not so.origin_supported("paseo", (), "not-a-mapping", probe=p)
    assert p.calls == []


def test_unique_host_selector_rejects_userinfo_query_fragment_and_dotdot():
    for bad in ("user:pw@remote", "https://u:p@remote", "https://remote/?q=1", "https://remote/#f", "a..b", "fe80::1%25eth0"):
        assert not so._unique_host_selector(bad)


def test_sanitize_secret_probes_and_idempotency():
    # 52 distinct probes covering URI creds, slash_only_pw, pct1/pct2, bare_q_next_enc,
    # at_slash_bare, [REDACTED]://, =// & bare token=//, auth JSON/escaped/[REDACTED] smuggling,
    # Bearer/Basic/Digest/SigV4/PEM, and vendor tokens/webhooks/JWTs.
    probes = [
        ("uri_https", _join("https://", "alice", ":", "s3cr3tPw9", "@", "example.test/api"), "s3cr3tPw9"),
        ("uri_http_tok", _join("http://", "tok987654", "@", "example.test/"), "tok987654"),
        ("uri_pg", _join("postgres://", "admin", ":", "pgSecret42", "@", "db.test:5432/app"), "pgSecret42"),
        ("uri_redis", _join("redis://", ":", "rdSecret42", "@", "cache.test:6379/0"), "rdSecret42"),
        ("uri_wss", _join("wss://", "wsusr", ":", "wsPass88", "@", "stream.test/ws"), "wsPass88"),
        ("uri_socks", _join("socks5://", "su", ":", "sPass77", "@", "proxy.test:1080"), "sPass77"),
        ("uri_at_enc", _join("https://", "u", ":", "encAtSec", "%40", "example.test/p"), "encAtSec"),
        ("uri_double_at", _join("https://", "u", ":", "dblAtSec", "@a:b@", "host.test/p"), "dblAtSec"),
        ("uri_eof_at", _join("https://", "u", ":", "eofAtSec", "@"), "eofAtSec"),
        ("uri_json_esc", _join("https:\\/\\/", "u", ":", "escUriSec", "@", "example.test\\/p"), "escUriSec"),
        ("slash_only_pw_1", _join("https://", "u", ":/@", "host.test"), "u:/"),
        ("slash_only_pw_2", _join("https://", ":/@", "host.test"), ":/@"),
        ("slash_only_pw_3", _join("https://", "u", "://@", "host.test"), "u://"),
        ("slash_only_pw_4", _join("https://", ":", "slPwSec", "/@", "host.test"), "slPwSec"),
        ("slash_only_pw_5", _join("https://", "u", ":", "slPwWord", "/@", "host.test"), "slPwWord"),
        ("slash_only_pw_6", _join("https://", "u", ":", "slA", "/slB@", "host.test"), "slA/slB"),
        ("slash_only_pw_7", _join("https://", "u", ":", "1234", "/numSec@", "host.test"), "numSec"),
        ("slash_only_pw_8", _join("https://", "u", ":", "encSlA", "%2F", "encSlB@", "host.test"), "encSlB"),
        ("slash_only_pw_9", _join("https://", "u", ":", "encSlC", "%2F%2F@", "host.test"), "encSlC"),
        ("q_next_pct1", _join("https://app.test/?next=https%3A%2F%2F", "u1", "%3A", "pct1Sec", "%40evil.test%2F"), "pct1Sec"),
        ("q_next_pct1_low", _join("https://app.test/?next=http%3a%2f%2f", "u1", "%3a", "pct1LowSec", "%40evil.test"), "pct1LowSec"),
        ("q_next_pct2", _join("https://app.test/?next=https%253A%252F%252F", "u2", "%253A", "pct2Sec", "%2540evil.test"), "pct2Sec"),
        ("q_next_mixed", _join("https://app.test/?next=https%3A%2F%2F", "um", ":", "mixSec", "%40evil.test"), "mixSec"),
        ("bare_q_next_enc1", _join("https://app.test/?next=%2F%2F", "ub1", "%3A", "bEnc1Sec", "%40evil.test"), "bEnc1Sec"),
        ("bare_q_next_enc2", _join("https://app.test/?next=%252F%252F", "ub2", "%253A", "bEnc2Sec", "%2540evil.test"), "bEnc2Sec"),
        ("bare_q_next_raw", _join("https://app.test/?next=//", "ubr", ":", "bRawSec", "@evil.test"), "bRawSec"),
        ("at_slash_bare_1", _join("https://", "abUsr", ":", "abSec", "@/path"), "abSec"),
        ("at_slash_bare_2", _join("https://", "abTok", "@/path"), "abTok"),
        ("at_slash_bare_3", _join("//", "abUsr2", ":", "abSec2", "@/path"), "abSec2"),
        ("at_slash_bare_4", _join("//", "abTok2", "@/path"), "abTok2"),
        ("redacted_scheme", _join("[REDACTED]://", "rsUsr", ":", "rsSec", "@host.test"), "rsSec"),
        ("eq_slash_query", _join("https://app.test/?to", "ken", "=//", "qSlSec", "&ok=1"), "qSlSec"),
        ("eq_slash_api_key", _join("https://app.test/?api_", "key", "=//", "akSlSec", "&ok=1"), "akSlSec"),
        ("eq_slash_secret", _join("https://app.test/?sec", "ret", "=//", "sSlSec", "#frag"), "sSlSec"),
        ("bare_token_slash", _join("to", "ken", "=//", "bareSlSec"), "bareSlSec"),
        ("bare_token_pct_slash", _join("to", "ken", "=%2F%2F", "barePctSlSec"), "barePctSlSec"),
        ("bearer_hdr", _join("Authorization: ", "Bearer ", "brSecValue99"), "brSecValue99"),
        ("basic_hdr", _join("Authorization: ", "Basic ", "dXNlcjpzZWNyZXQ="), "dXNlcjpzZWNyZXQ="),
        ("digest_hdr", _join("Authorization: Digest username=\"alice\", realm=\"api\", nonce=\"n1\", response=\"", "digResp99", "\""), "digResp99"),
        ("sigv4_hdr", _join("Authorization: AWS4-HMAC-SHA256 Credential=id/d/r/s/aws4_request, SignedHeaders=host, Signature=", "sigv4Deadbeef"), "sigv4Deadbeef"),
        ("proxy_auth", _join("Proxy-Authorization: ", "Bearer ", "pxSecValue99"), "pxSecValue99"),
        ("auth_quoted", _join('"Authorization": "', "Bearer ", "aqSecValue99", '"'), "aqSecValue99"),
        ("auth_json_esc", _join('\\"Authorization\\": \\"', "Bearer ", "ajeSecValue99", '\\"'), "ajeSecValue99"),
        ("auth_json_esc2", _join('\\\\"Proxy-Authorization\\\\": \\\\"', "Basic ", "aje2Sec99", '\\\\"'), "aje2Sec99"),
        ("auth_outer_quoted", _join('"Authorization: ', "Bearer ", "aoqSec99", '"'), "aoqSec99"),
        ("auth_nl_esc", _join("GET /\\nAuthorization: ", "Bearer ", "anlSec99", "\\nHost: x"), "anlSec99"),
        ("auth_smuggle_bearer", _join("Authorization: Bearer [REDACTED] ", "smugTok1"), "smugTok1"),
        ("auth_smuggle_bare", _join("Authorization: [REDACTED] ", "smugTok2"), "smugTok2"),
        ("auth_smuggle_glue", _join("Authorization: Bearer [REDACTED]", "smugGlue3"), "smugGlue3"),
        ("auth_smuggle_json", _join('\\"Authorization\\": \\"Bearer [REDACTED] ', "smugJson4", '\\"'), "smugJson4"),
        ("auth_smuggle_bracket", _join("Authorization: Bearer [[REDACTED]]"), "]]"),
        ("pem_block", _join("-----", "BEGIN RSA PRIVATE ", "KEY", "----- ", "ABC", "DEF", "123", "456 ", "-----", "END RSA PRIVATE ", "KEY", "-----"), _join("ABC", "DEF", "123", "456")),
        ("pem_trunc", _join("-----", "BEGIN EC PRIVATE ", "KEY", "----- ", "TRU", "NC", "987", "654"), _join("TRU", "NC", "987", "654")),
        ("aws_id", _join("AK", "IA", "IOSFODNN7EXAMPLE"), "IOSFODNN7EXAMPLE"),
        ("aws_sts", _join("AS", "IA", "IOSFODNN7EXAMPLE"), "IOSFODNN7EXAMPLE"),
        ("gh_classic", _join("gh", "p_", "1234567890abcdefghij123456"), "1234567890abcdefghij"),
        ("gh_pat", _join("github", "_pat_", "11AAAAAA_0123456789abcdef"), "0123456789abcdef"),
        ("sk_proj", _join("sk-", "proj-", "abcdefghijklmnopqrstuvwx"), "abcdefghijklmnopqrst"),
        ("sk_ant", _join("sk-", "ant-", "abcdefghijklmnopqrstuvwx"), "abcdefghijklmnopqrst"),
        ("stripe_live", _join("sk_", "live_", "0123456789abcdef0123"), "0123456789abcdef"),
        ("google_api", _join("AI", "za", "0123456789abcdef0123456789abcdef123"), "0123456789abcdef01234"),
        ("slack_tok", _join("xox", "b-", "1234567890-abcdef12345"), "1234567890-abcdef"),
        ("slack_hook", _join("https://hooks.", "slack.com", "/services/", "T001", "/B002", "/hookSec99"), "hookSec99"),
        ("jwt_tok", _join("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3OCJ9", ".", "sigPart12345678"), "sigPart12345678"),
        ("x_api_key_q", _join("https://app.test/?x-api-key=", "xakQuerySec"), "xakQuerySec"),
        ("pw_eq", _join("pass", "word", "=", "pwFieldSec99"), "pwFieldSec99"),
        ("bare_bearer_smug", _join("Bearer [REDACTED] ", "bareSmug99"), "bareSmug99"),
        ("auth_bearer_then_hdr", _join("Authorization: ", "Bearer ", "secHdrA99 X-Trace: ok"), "secHdrA99"),
        ("auth_smuggle_hdr", _join("Authorization: Bearer [REDACTED] ", "smgHdr99 X-Trace: ok"), "smgHdr99"),
        ("amz_sig", _join("https://app.test/?X-Amz-Signature=", "amzSigDeadbeef"), "amzSigDeadbeef"),
    ]
    assert len(probes) >= 46
    for name, raw, forbidden in probes:
        out = so.sanitize_diagnostic(raw)
        assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        assert "[REDACTED]" in out, f"{name}: missing redaction marker in {out!r}"
        assert "]]" not in out, f"{name}: bracket doubling in {out!r}"
        assert so.sanitize_diagnostic(out) == out, f"{name}: not idempotent: {out!r}"

    # Existing already-redacted headers stay untouched without doubling.
    for clean in (
        "Authorization: Bearer [REDACTED]",
        "Authorization: [REDACTED]",
        "Authorization: Bearer [REDACTED] X-Trace: ok",
        "Bearer [REDACTED] X-Trace: ok",
        "[REDACTED]://[REDACTED]@host.test/path",
        "https://app.test/?token=[REDACTED]&ok=1",
        "https://hooks." + "slack.com/services/[REDACTED]",
    ):
        assert so.sanitize_diagnostic(clean) == clean


def test_sanitize_ansi_controls_bidi_and_line_separators():
    import unicodedata
    seqs = [
        ("sgr", "a\x1b[31;1mb\x1b[0mc"),
        ("cursor", "a\x1b[2Jb"),
        ("csi_8bit", "a\x9b32mb\x9b0mc"),
        ("osc_bel", "a\x1b]0;evil\x07b"),
        ("osc_st", "a\x1b]52;c;AAAA\x1b\\b"),
        ("osc_8bit", "a\x9d0;evil\x9cb"),
        ("dcs_st", "a\x1bP+q544e\x1b\\b"),
        ("dcs_8bit", "a\x90+q544e\x9cb"),
        ("sos_st", "a\x1bXhidden\x1b\\b"),
        ("pm_st", "a\x1b^hidden\x1b\\b"),
        ("apc_st", "a\x1b_hidden\x1b\\b"),
        ("unterm_osc", "ok\x1b]0;leaked-osc"),
        ("unterm_dcs", "ok\x1bPleaked-dcs"),
        ("unterm_sos", "ok\x1bXleaked-sos"),
        ("unterm_pm", "ok\x1b^leaked-pm"),
        ("unterm_apc", "ok\x1b_leaked-apc"),
        ("unterm_csi", "ok\x1b[31;1;2"),
        ("esc_2byte", "a\x1b(Bb\x1b=c"),
        ("nel", "a\x85b"),
        ("ls", "a\u2028b"),
        ("ps", "a\u2029b"),
        ("rlo", "a\u202eb"),
        ("zwsp", "a\u200bb"),
        ("bom", "a\ufeffb"),
        ("surrogate", "a\ud800b"),
        ("nul", "a\x00b"),
    ]
    assert len(seqs) >= 22
    for name, raw in seqs:
        out = so.sanitize_diagnostic(raw)
        assert not any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in out), f"{name}: {out!r}"
        assert "leaked-" not in out, f"{name}: leaked unterminated payload {out!r}"
        assert so.sanitize_diagnostic(out) == out, f"{name}: not idempotent"


def test_sanitize_benign_probes_preserved():
    benign = [
        "alice@example.com",
        "user.name+tag@sub.example.org",
        "org/pkg@1.2.3",
        "@scope/pkg@2.0.0",
        "//example.test:8080/@alice/repo",
        "//[::1]:8080/@alice/repo",
        "https://example.test/@alice/repo",
        "https://example.test:8080/users/alice@example.com",
        "file:///tmp/some/path",
        "file://localhost/etc/hosts",
        "git@github.com:org/repo.git",
        "https://example.com/api/v1/items?page=2&sort=asc",
        "bearer token missing",
        "authorization required",
        "token_count=42",
    ]
    assert len(benign) >= 7
    for raw in benign:
        assert so.sanitize_diagnostic(raw) == raw


def test_sanitize_adversarial_inputs_under_100ms():
    import time
    cases = [
        ("slash_flood", "https://" + "/" * 60000),
        ("dslash_flood", "//" * 30000),
        ("url_no_at", "https://a:b/c/d/" * 4000),
        ("url_colon_flood", "https://" + "a:" * 30000),
        ("url_long_pw", "https://u:" + "p" * 60000 + "@h"),
        ("url_slash_pw", "https://u:p/" + "a/" * 30000 + "@h"),
        ("at_flood", "u:p@" * 15000),
        ("pct_flood", "%253A%252F%252F" * 4000),
        ("esc_csi_unterm", "\x1b[" + "1;" * 30000),
        ("esc_osc_unterm", "\x1b]0;" + "x" * 60000),
        ("esc_dcs_unterm", "\x1bP" + "x" * 60000),
        ("pem_unterm", _join("-----", "BEGIN PRIVATE ", "KEY-----") + "A" * 60000),
        ("pem_repeat", _join("-----", "BEGIN PRIVATE ", "KEY-----") * 2000),
        ("auth_bs_flood", "Authorization: " + "\\" * 60000 + "x"),
        ("auth_quote_unterm", 'Authorization: "' + "a" * 60000),
        ("auth_redact_repeat", "Authorization: Bearer " + "[REDACTED] " * 5000),
        ("bearer_space_flood", "Bearer " + "abcdef " * 8000),
        ("kv_repeat", _join("to", "ken=a&") * 8000),
    ]
    assert len(cases) == 18
    for name, payload in cases:
        assert 50000 <= len(payload) <= 66000, f"{name}: len={len(payload)}"
        t0 = time.perf_counter()
        out = so.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name}: took {elapsed:.3f}s"
        assert so.sanitize_diagnostic(out) == out, f"{name}: not idempotent"


def test_sanitize_wave2_core_and_smuggling_probes():
    probes = [
        ("at_slash_bare_raw", _join("u_rev", ":", "w2AsbRaw", "@/repo"), "w2AsbRaw"),
        ("at_slash_bare_pct1", _join("u_rev", "%3A", "w2AsbP1", "%40%2Frepo"), "w2AsbP1"),
        ("at_slash_bare_pct2", _join("u_rev", "%253A", "w2AsbP2", "%2540%252Frepo"), "w2AsbP2"),
        ("at_slash_bare_eq", _join("url=u_rev", ":", "w2AsbEq", "@/repo"), "w2AsbEq"),
        ("q_pct5f_api", _join("https://app.test/?api", "%5F", "key=", "w2Pct5fA"), "w2Pct5fA"),
        ("q_pct5f_acc", _join("https://app.test/?access", "%5f", "token=", "w2Pct5fB"), "w2Pct5fB"),
        ("q_pct255f_api", _join("https://app.test/?api", "%255F", "key=", "w2Pct255fA"), "w2Pct255fA"),
        ("q_pct255f_acc", _join("https://app.test/?access", "%255f", "token%253D", "w2Pct255fB"), "w2Pct255fB"),
        ("q_pct2d_hdr", _join("https://app.test/?x", "%2D", "api", "%2D", "key=", "w2Pct2dA"), "w2Pct2dA"),
        ("q_pct252d_hdr", _join("https://app.test/?x", "%252D", "api", "%252D", "key%253D", "w2Pct252dA"), "w2Pct252dA"),
        ("matrix_jsess_raw", _join("https://app.test/api;j", "sessionid=", "w2JsessRaw", "?x=1"), "w2JsessRaw"),
        ("matrix_jsess_upper", _join("https://app.test/api;J", "SESSIONID=", "w2JsessUp", ";v=1"), "w2JsessUp"),
        ("matrix_jsess_pct1", _join("https://app.test/api%3Bj", "sessionid%3D", "w2JsessP1", "%3Fx=1"), "w2JsessP1"),
        ("matrix_jsess_pct2", _join("https://app.test/api%253Bj", "sessionid%253D", "w2JsessP2", "%253Fx=1"), "w2JsessP2"),
        ("bare_pct23_id", _join("app%23id", "_token=", "w2Pct23Id"), "w2Pct23Id"),
        ("bare_pct23_id_eq", _join("app%23id", "_token%3D", "w2Pct23IdEq"), "w2Pct23IdEq"),
        ("bare_pct2523_id", _join("app%2523id", "_token=", "w2Pct2523Id"), "w2Pct2523Id"),
        ("bare_pct2523_id_eq", _join("app%2523id", "_token%253D", "w2Pct2523IdEq"), "w2Pct2523IdEq"),
        ("bare_q_acc_pct_q", _join("?access", "_token%3D", "w2BqAcc1"), "w2BqAcc1"),
        ("bare_q_acc_pct_3f", _join("app%3Faccess", "_token%3D", "w2BqAcc2"), "w2BqAcc2"),
        ("bare_q_acc_pct_253f", _join("app%253Faccess", "_token%253D", "w2BqAcc3"), "w2BqAcc3"),
        ("bare_q_acc_pct_26", _join("app?x=1%26access", "_token%3D", "w2BqAcc4"), "w2BqAcc4"),
        ("bare_q_acc_pct_3f_5f", _join("app%3Faccess", "%5F", "token%3D", "w2BqAcc5"), "w2BqAcc5"),
        ("eq_dbl_slash_next", _join("https://app.test/?next=//", "u", ":", "w2EqNext", "@evil.test"), "w2EqNext"),
        ("red_smug_auth_quote", _join('Authorization: "[REDACTED]" ', "w2AqSmug1"), "w2AqSmug1"),
        ("red_smug_auth_quote_br", _join('Authorization: "Bearer [REDACTED]" ', "w2AqSmug2"), "w2AqSmug2"),
        ("red_smug_auth_quote_in", _join('Authorization: Bearer "[REDACTED]" ', "w2AqSmug3"), "w2AqSmug3"),
        ("red_smug_auth_quote_ns", _join('Authorization: "[REDACTED]"', "w2AqSmug4"), "w2AqSmug4"),
        ("red_smug_auth_quote_esc", _join('\\"Authorization\\": \\"[REDACTED]\\" ', "w2AqSmug5"), "w2AqSmug5"),
        ("red_smug_next_at_slash", _join("https://app.test/?next=https://[REDACTED]/", "u", ":", "w2Na1", "@evil.test"), "w2Na1"),
        ("red_smug_next_at_dbl", _join("https://app.test/?next=https://[REDACTED]//", "u", ":", "w2Na2", "@evil.test"), "w2Na2"),
        ("red_smug_next_at_sa", _join("https://app.test/?next=https://[REDACTED]/@", "u", ":", "w2Na3", "@evil.test"), "w2Na3"),
        ("red_smug_next_at_port", _join("https://app.test/?next=https://[REDACTED]:443/@", "u", ":", "w2Na4", "@evil.test"), "w2Na4"),
        ("red_smug_next_at_bs", _join("https://app.test/?next=https://[REDACTED]\\@", "u", ":", "w2Na5", "@evil.test"), "w2Na5"),
        ("red_smug_next_at_bare", _join("https://app.test/?next=[REDACTED]@", "u", ":", "w2Na6", "@evil.test"), "w2Na6"),
        ("red_smug_next_at_col", _join("https://app.test/?next=[REDACTED]:", "w2Na7", "@evil.test"), "w2Na7"),
        ("red_smug_next_at_bsl", _join("https://app.test/?next=[REDACTED]/", "u", ":", "w2Na8", "@evil.test"), "w2Na8"),
        ("red_smug_next_at_pct", _join("https://app.test/?next=https%3A%2F%2F[REDACTED]%2F", "u%3A", "w2Na9", "%40evil.test"), "w2Na9"),
        ("red_smug_next_at_amp", _join("https://app.test/?next=https://[REDACTED]%26", "u", ":", "w2Na10", "@evil.test"), "w2Na10"),
        ("red_smug_next_at_np", _join("https://app.test/?next=https://[REDACTED]@", "u", ":", "w2Na11", "/x"), "w2Na11"),
        ("red_smug_next_at_rr", _join("https://app.test/?next=https://[REDACTED]@[REDACTED]/", "u", ":", "w2Na12", "@evil.test"), "w2Na12"),
        ("red_smug_next_at_ra", _join("https://app.test/?next=https://[REDACTED]@/", "u", ":", "w2Na13", "@evil.test"), "w2Na13"),
        ("red_smug_next_at_hp", _join("https://app.test/?next=https://a.test:443/@", "u", ":", "w2Na14", "@evil.test"), "w2Na14"),
        ("red_smug_next_at_hps", _join("https://app.test/?next=https://a.test:443/", "u", ":", "w2Na15", "@evil.test"), "w2Na15"),
        ("red_smug_next_at_enc", _join("https://app.test/?next=https://a%2Fb:", "w2Na16", "@evil.test"), "w2Na16"),
        ("red_smug_next_at_br", _join("Bearer [REDACTED] ", "next@evil.test"), "next@evil.test"),
    ]
    for name, raw, forbidden in probes:
        out = so.sanitize_diagnostic(raw)
        assert forbidden not in out, f"{name}: leaked {forbidden!r} in {out!r}"
        assert "[REDACTED]" in out, f"{name}: missing marker in {out!r}"
        assert "]]" not in out, f"{name}: bracket doubling in {out!r}"
        assert so.sanitize_diagnostic(out) == out, f"{name}: not idempotent: {out!r}"

    # Verify trailing headers and query suffixes survive scrubbing.
    assert so.sanitize_diagnostic(_join('Authorization: "[REDACTED]" ', "w2HdrTok", " X-Trace: ok")) == "Authorization: [REDACTED] X-Trace: ok"
    assert so.sanitize_diagnostic(_join("https://app.test/api;j", "sessionid=", "w2JTok", "?x=1")) == "https://app.test/api;jsessionid=[REDACTED]?x=1"
    for clean in (
        '{"Authorization": "Bearer [REDACTED]", "other": "ok"}',
        "https://app.test/?next=https://[REDACTED]@host.test:8080/x",
        "https://[REDACTED]@example.test/users/alice@example.com",
        "mailto:alice@example.com",
    ):
        assert so.sanitize_diagnostic(clean) == clean


def test_sanitize_wave2_adversarial_under_100ms():
    import time

    cases = [
        ("at_slash_flood", _join("u", ":", "p@/") * 10000),
        ("red_at_flood", "[REDACTED]@a@" * 4000),
        ("pct5f_repeat", _join("api", "%5F", "key=a&") * 4500),
        ("pct23_repeat", _join("x%23id", "_token=a&") * 3500),
        ("jsess_repeat", _join("x;j", "sessionid=a;") * 3500),
        ("bearer_red_at_flood", "Bearer [REDACTED] " + "a@b.c " * 8500),
        ("auth_q_smug_flood", 'Authorization: "[REDACTED]" ' + "a " * 25000),
    ]
    for name, payload in cases:
        assert 50000 <= len(payload) <= 66000, f"{name}: len={len(payload)}"
        t0 = time.perf_counter()
        out = so.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name}: took {elapsed:.3f}s"
        assert so.sanitize_diagnostic(out) == out, f"{name}: not idempotent"
