"""Managed profiles reconcile by ID and verify both daemon and disk."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_paseo_profiles as profiles  # noqa: E402


class Daemon:
    def __init__(self, path):
        self.path = path
        self.live = [
            {"id": "local", "provider": "pi", "name": "Local", "custom": {"keep": True}},
            {"id": "ade-advisor-codex", "provider": "codex", "name": "Old"},
        ]
        self.models = ["gpt-6.2-sol", "gpt-6.2-astra"]
        self.patches = []
        self.mcp = self
        self.save()

    def save(self):
        self.path.write_text(json.dumps({"daemon": {"agentProfiles": self.live, "other": 1}, "plugins": {}}))

    def list_providers(self):
        return [{"id": "codex", "enabled": True, "status": "available"}]

    def list_models(self, provider):
        assert provider == "codex"
        return [{"id": model, "thinkingOptions": [{"id": "high"}]} for model in self.models]

    def call_tool(self, name, args=None):
        if name == "list_profiles":
            return {"profiles": [{"options": None, "thinkingOptionId": None, **row} for row in self.live]}
        assert name == "inspect_provider"
        return {"provider": args["provider"], "selectedModel": args["settings"]["model"],
                "enabled": True, "modes": [{"id": "full-access"}]}

    def _ws(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def rpc(self, message, *, expected_type):
        assert message["type"] == "set_daemon_config_request"
        assert expected_type == "set_daemon_config_response"
        assert set(message["config"]) == {"agentProfiles"}
        self.patches.append(message)
        self.live = message["config"]["agentProfiles"]
        self.save()
        return {"config": message["config"]}, []


@pytest.fixture
def daemon(monkeypatch, tmp_path):
    instance = Daemon(tmp_path / "config.json")
    monkeypatch.setattr(profiles, "PaseoClient", lambda **kwargs: instance)
    return instance


def test_preview_apply_and_noop(daemon, tmp_path):
    preview = profiles.provision(ROOT, home=tmp_path)
    assert preview["action"] == "preview"
    assert not daemon.patches

    applied = profiles.provision(ROOT, apply=True, home=tmp_path)
    assert applied["action"] == "applied"
    saved = json.loads(daemon.path.read_bytes())
    assert saved["daemon"]["other"] == 1
    assert saved["plugins"] == {}
    assert daemon.live[0]["custom"] == {"keep": True}
    assert [row["id"] for row in daemon.live] == ["local", "ade-advisor-codex", "ade-advisor-astra"]
    assert daemon.live[-1]["thinkingOptionId"] == "high"

    noop = profiles.provision(ROOT, apply=True, home=tmp_path)
    assert noop["action"] == "unchanged"
    assert len(daemon.patches) == 1


def test_unsupported_model_is_skipped(daemon, tmp_path):
    daemon.models = ["gpt-6.2-sol"]
    result = profiles.provision(ROOT, apply=True, home=tmp_path)
    assert result["skipped"] == {"ade-advisor-astra": "model unavailable"}
    assert len(daemon.live) == 2


def test_persisted_drift_refuses_patch(daemon, tmp_path):
    daemon.path.write_text('{"daemon":{"agentProfiles":[{"id":"new-local"}]}}')
    with pytest.raises(profiles.ProfilesError, match="live and persisted profiles differ"):
        profiles.provision(ROOT, apply=True, home=tmp_path)
    assert not daemon.patches


def _write_managed_toml(root: Path, overrides: dict[str, str] | None = None) -> Path:
    fields = {
        "id": "ade-advisor-codex",
        "name": "ADE Codex Advisor",
        "provider": "codex",
        "model": "gpt-6.2-sol",
        "modeId": "full-access",
        "thinkingOptionId": "high",
        "notes": "Test profile.",
    }
    if overrides:
        fields.update(overrides)
    cfg = root / "config"
    cfg.mkdir(parents=True, exist_ok=True)
    toml_path = cfg / "paseo-profiles.toml"
    lines = ["[[profile]]"] + [f"{key} = {json.dumps(val)}" for key, val in fields.items()]
    toml_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return toml_path


def test_shared_profiles_rejects_symlink_fifo_and_oversized_toml(tmp_path):
    import os

    real_root = tmp_path / "real"
    real_toml = _write_managed_toml(real_root)

    sym_root = tmp_path / "sym"
    (sym_root / "config").mkdir(parents=True)
    (sym_root / "config/paseo-profiles.toml").symlink_to(real_toml)
    with pytest.raises(profiles.ProfilesError, match="cannot read shared profile definitions"):
        profiles.shared_profiles(sym_root)

    if hasattr(os, "mkfifo"):
        fifo_root = tmp_path / "fifo"
        (fifo_root / "config").mkdir(parents=True)
        os.mkfifo(fifo_root / "config/paseo-profiles.toml")
        with pytest.raises(profiles.ProfilesError, match="cannot read shared profile definitions"):
            profiles.shared_profiles(fifo_root)

    big_root = tmp_path / "big"
    big_toml = _write_managed_toml(big_root)
    padding = "#" * (profiles.MAX_CONFIG_BYTES + 1)
    big_toml.write_text(big_toml.read_text(encoding="utf-8") + padding, encoding="utf-8")
    with pytest.raises(profiles.ProfilesError, match="cannot read shared profile definitions"):
        profiles.shared_profiles(big_root)


@pytest.mark.parametrize("bad_char", ["\x00", "\n", "\x1f", "\x7f", "\x80", "\x85", "\x9f"])
def test_control_chars_rejected_in_fields_and_ids(tmp_path, bad_char):
    field_root = tmp_path / f"field-{ord(bad_char)}"
    _write_managed_toml(field_root, {"notes": f"bad{bad_char}note"})
    with pytest.raises(profiles.ProfilesError, match="invalid managed advisor profile definition"):
        profiles.shared_profiles(field_root)

    with pytest.raises(profiles.ProfilesError, match="missing, invalid, or duplicate ID"):
        profiles.profile_rows([{"id": f"local{bad_char}x"}])


@pytest.mark.parametrize("bad_id", ["", "   ", "\t"])
def test_whitespace_and_empty_profile_ids_rejected(bad_id):
    with pytest.raises(profiles.ProfilesError, match="missing, invalid, or duplicate ID"):
        profiles.profile_rows([{"id": bad_id}])


def test_shared_profiles_rejects_bad_utf8_and_non_dict_or_toml_error(monkeypatch, tmp_path):
    bad_utf8 = tmp_path / "utf8"
    (bad_utf8 / "config").mkdir(parents=True)
    (bad_utf8 / "config/paseo-profiles.toml").write_bytes(b"\xff\xfe")
    with pytest.raises(profiles.ProfilesError, match="cannot read shared profile definitions"):
        profiles.shared_profiles(bad_utf8)

    bad_toml = tmp_path / "toml"
    (bad_toml / "config").mkdir(parents=True)
    (bad_toml / "config/paseo-profiles.toml").write_text("[[profile]\nbroken", encoding="utf-8")
    with pytest.raises(profiles.ProfilesError, match="cannot read shared profile definitions"):
        profiles.shared_profiles(bad_toml)

    non_dict = tmp_path / "nondict"
    _write_managed_toml(non_dict)
    monkeypatch.setattr(profiles.tomllib, "loads", lambda _text: ["not", "a", "dict"])
    with pytest.raises(profiles.ProfilesError, match="cannot read shared profile definitions"):
        profiles.shared_profiles(non_dict)


@pytest.mark.parametrize(
    "payload",
    [
        '{"daemon":{"agentProfiles":[]},"daemon":{"agentProfiles":[]}}',
        '{"daemon":{"agentProfiles":[],"agentProfiles":[]}}',
        '{"daemon":{"agentProfiles":[{"id":"x","meta":{"a":1,"a":2}}]}}',
        '{"daemon":{"agentProfiles":[]},"x":NaN}',
        '{"daemon":{"agentProfiles":[]},"x":Infinity}',
        '{"daemon":{"agentProfiles":[]},"x":-Infinity}',
        '[]',
        '"string"',
        '{"daemon":[]}',
        '{"daemon":"invalid"}',
        '{"daemon":{"agentProfiles":null}}',
    ],
)
def test_persisted_profiles_rejects_malformed_json_and_shapes(tmp_path, payload):
    (tmp_path / "config.json").write_text(payload, encoding="utf-8")
    with pytest.raises(profiles.ProfilesError):
        profiles.persisted_profiles(tmp_path)


def test_persisted_profiles_rejects_deep_recursion_and_symlink_and_allows_null_daemon(tmp_path):
    deep = ("[" * 2500) + ("]" * 2500)
    deep_home = tmp_path / "deep"
    deep_home.mkdir()
    (deep_home / "config.json").write_text(deep, encoding="utf-8")
    with pytest.raises(profiles.ProfilesError, match="cannot verify persisted Paseo profiles"):
        profiles.persisted_profiles(deep_home)

    target = tmp_path / "target.json"
    target.write_text('{"daemon":{"agentProfiles":[]}}', encoding="utf-8")
    sym_home = tmp_path / "sym"
    sym_home.mkdir()
    (sym_home / "config.json").symlink_to(target)
    with pytest.raises(profiles.ProfilesError, match="not a bounded regular file"):
        profiles.persisted_profiles(sym_home)

    null_daemon = tmp_path / "null_daemon"
    null_daemon.mkdir()
    (null_daemon / "config.json").write_text('{"daemon":null}', encoding="utf-8")
    assert profiles.persisted_profiles(null_daemon) == {}


def test_supported_profiles_validates_provider_model_and_inspect_shapes(monkeypatch):
    managed = {
        "ade-advisor-codex": {
            "id": "ade-advisor-codex",
            "name": "Advisor",
            "provider": "codex",
            "model": "gpt-6.2-sol",
            "modeId": "full-access",
            "thinkingOptionId": "high",
            "notes": "n",
        }
    }

    class FakeMcp:
        def __init__(self, providers=None, models=None, inspect=None):
            self._providers = providers
            self._models = models
            self._inspect = inspect

        def list_providers(self):
            return self._providers

        def list_models(self, _provider):
            return self._models

        def call_tool(self, name, _args=None):
            assert name == "inspect_provider"
            return self._inspect

    ok_provider = [{"id": "codex", "enabled": True, "status": "available"}]
    ok_models = [{"id": "gpt-6.2-sol", "thinkingOptions": [{"id": "high"}]}]
    ok_inspect = {
        "provider": "codex",
        "selectedModel": "gpt-6.2-sol",
        "enabled": True,
        "modes": [{"id": "full-access"}],
    }

    for bad_providers in [{}, ["codex"], [{"id": ""}], [{"id": "   "}], [{"id": 1}], [{}]]:
        with pytest.raises(profiles.ProfilesError, match="unexpected providers shape"):
            profiles.supported_profiles(FakeMcp(bad_providers, ok_models, ok_inspect), managed)

    for bad_models in [{}, ["gpt-6.2-sol"], [{"id": ""}], [{"id": "   "}], [{"id": 2}], [{}]]:
        with pytest.raises(profiles.ProfilesError, match="unexpected models shape"):
            profiles.supported_profiles(FakeMcp(ok_provider, bad_models, ok_inspect), managed)

    for bad_thinking in [{}, "high", False, [1], [{}], [{"id": 1}]]:
        models = [{"id": "gpt-6.2-sol", "thinkingOptions": bad_thinking}]
        with pytest.raises(profiles.ProfilesError, match="unexpected thinkingOptions shape"):
            profiles.supported_profiles(FakeMcp(ok_provider, models, ok_inspect), managed)

    for bad_inspect in [None, [], "bad"]:
        with pytest.raises(profiles.ProfilesError, match="unexpected inspect_provider shape"):
            profiles.supported_profiles(FakeMcp(ok_provider, ok_models, bad_inspect), managed)

    for bad_modes in [{}, "full-access", False, [1], [{}], [{"id": 1}]]:
        inspect = {**ok_inspect, "modes": bad_modes}
        with pytest.raises(profiles.ProfilesError, match="unexpected modes shape"):
            profiles.supported_profiles(FakeMcp(ok_provider, ok_models, inspect), managed)

    # None thinkingOptions / modes are treated as empty (skipped, not crashing).
    avail, skipped = profiles.supported_profiles(
        FakeMcp(ok_provider, [{"id": "gpt-6.2-sol", "thinkingOptions": None}], ok_inspect),
        managed,
    )
    assert avail == {}
    assert skipped == {"ade-advisor-codex": "thinking option unavailable"}

    avail, skipped = profiles.supported_profiles(
        FakeMcp(ok_provider, ok_models, {**ok_inspect, "modes": None}),
        managed,
    )
    assert avail == {}
    assert skipped == {"ade-advisor-codex": "mode unavailable"}

    def failing_cwd():
        raise OSError("missing cwd")

    monkeypatch.setattr(profiles.Path, "cwd", staticmethod(failing_cwd))
    with pytest.raises(profiles.ProfilesError, match="cannot determine current working directory"):
        profiles.supported_profiles(FakeMcp(ok_provider, ok_models, ok_inspect), managed)


def test_live_profiles_and_rpc_response_shape_validation(daemon, tmp_path):
    class BadListMcp:
        def call_tool(self, _name):
            return ["not-a-dict"]

    with pytest.raises(profiles.ProfilesError, match="unexpected list_profiles shape"):
        profiles.live_profiles(BadListMcp())

    for bad_response in [None, [], {"config": None}, {"config": []}]:
        def bad_rpc(_message, *, expected_type, _resp=bad_response):
            return _resp, []

        daemon.rpc = bad_rpc
        with pytest.raises(profiles.ProfilesError, match="daemon did not confirm the requested profile patch"):
            profiles.provision(ROOT, apply=True, home=tmp_path)


def test_lockfile_rejects_symlink_fifo_and_enforces_0600_mode(daemon, monkeypatch, tmp_path):
    import os
    import stat

    seen_flags: list[int] = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        if Path(path).name == ".ade-agent-profiles.lock":
            seen_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(profiles.os, "open", spy_open)

    sym_home = tmp_path / "sym"
    sym_home.mkdir()
    sym_daemon = Daemon(sym_home / "config.json")
    target = tmp_path / "outside.lock"
    target.write_bytes(b"")
    (sym_home / ".ade-agent-profiles.lock").symlink_to(target)
    daemon.path = sym_daemon.path
    daemon.live = sym_daemon.live
    daemon.save()
    with pytest.raises(profiles.ProfilesError, match="failed"):
        profiles.provision(ROOT, apply=True, home=sym_home)
    assert not daemon.patches
    if profiles._O_NONBLOCK:
        assert seen_flags and (seen_flags[-1] & profiles._O_NONBLOCK)

    if hasattr(os, "mkfifo"):
        fifo_home = tmp_path / "fifo"
        fifo_home.mkdir()
        fifo_daemon = Daemon(fifo_home / "config.json")
        os.mkfifo(fifo_home / ".ade-agent-profiles.lock")
        daemon.path = fifo_daemon.path
        daemon.live = fifo_daemon.live
        daemon.save()
        with pytest.raises(profiles.ProfilesError, match="not a regular file"):
            profiles.provision(ROOT, apply=True, home=fifo_home)
        assert not daemon.patches
        if profiles._O_NONBLOCK:
            assert seen_flags[-1] & profiles._O_NONBLOCK

    ok_home = tmp_path / "ok"
    ok_home.mkdir()
    ok_daemon = Daemon(ok_home / "config.json")
    lock_file = ok_home / ".ade-agent-profiles.lock"
    lock_file.write_bytes(b"")
    os.chmod(lock_file, 0o644)
    daemon.path = ok_daemon.path
    daemon.live = ok_daemon.live
    daemon.save()
    result = profiles.provision(ROOT, apply=True, home=ok_home)
    assert result["action"] == "applied"
    assert stat.S_IMODE(lock_file.lstat().st_mode) == 0o600
    if profiles._O_NONBLOCK:
        assert seen_flags[-1] & profiles._O_NONBLOCK


def test_reconcile_default_home_validates_env_and_resolved_path(daemon, monkeypatch, tmp_path):
    called = False

    def fail_client(**_kwargs):
        nonlocal called
        called = True
        return daemon

    monkeypatch.setattr(profiles, "PaseoClient", fail_client)

    monkeypatch.delenv("PASEO_HOME", raising=False)
    for bad_home_env in ["", "   "]:
        monkeypatch.setenv("HOME", bad_home_env)
        with pytest.raises(profiles.ProfilesError, match="invalid home path"):
            profiles.reconcile(ROOT, home=None)
    assert not called

    for bad_paseo_home in ["", "   ", " ~/x", "bad\x1bdir", "~/x"]:
        monkeypatch.setenv("HOME", "   ")
        monkeypatch.setenv("PASEO_HOME", bad_paseo_home)
        with pytest.raises(profiles.ProfilesError, match="invalid home path"):
            profiles.reconcile(ROOT, home=None)
    assert not called

    valid_home = tmp_path / "paseo"
    valid_home.mkdir()
    daemon.path = valid_home / "config.json"
    daemon.save()
    monkeypatch.setenv("HOME", "   ")
    monkeypatch.setenv("PASEO_HOME", str(valid_home))
    seen_homes: list[Path] = []

    def ok_client(**kwargs):
        seen_homes.append(kwargs["paseo_home"])
        return daemon

    monkeypatch.setattr(profiles, "PaseoClient", ok_client)
    preview = profiles.reconcile(ROOT, home=None)
    assert preview["action"] == "preview"
    assert seen_homes == [valid_home.resolve()]

    # Also validate the resolved path even if resolve_paseo_home returns control chars.
    monkeypatch.delenv("PASEO_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(profiles, "resolve_paseo_home", lambda _home=None: Path("bad\x1bresolved"))
    with pytest.raises(profiles.ProfilesError, match="invalid home path"):
        profiles.reconcile(ROOT, home=None)


def test_id_rows_rejects_duplicate_ids():
    with pytest.raises(profiles.ProfilesError, match="duplicate providers id"):
        profiles._id_rows(
            [{"id": "codex", "enabled": True}, {"id": "codex", "enabled": False}],
            "providers",
        )
    with pytest.raises(profiles.ProfilesError, match="duplicate models id"):
        profiles._id_rows([{"id": "m1"}, {"id": "m1"}], "models")
    with pytest.raises(profiles.ProfilesError, match="duplicate thinkingOptions id"):
        profiles._id_rows([{"id": "high"}, {"id": "high"}], "thinkingOptions", require_nonempty=False)
    with pytest.raises(profiles.ProfilesError, match="duplicate modes id"):
        profiles._id_rows([{"id": "full-access"}, {"id": "full-access"}], "modes", require_nonempty=False)


def test_path_coercion_rejects_invalid_and_unexpanded_paths(monkeypatch):
    class BadFspath:
        def __fspath__(self):
            return b"home"

    class RaisingFspath:
        def __fspath__(self):
            raise ValueError("bad")

    bad_values = [
        b"home",
        bytearray(b"home"),
        True,
        False,
        123,
        None,
        "",
        "   ",
        "dir\x00name",
        "dir\x7fname",
        "dir\x85name",
        " ~",
        " ~/sub",
        "\t~",
        "~nosuchuser_ade_test/dir",
        BadFspath(),
        RaisingFspath(),
    ]
    for bad in bad_values:
        with pytest.raises(profiles.ProfilesError, match="invalid root path"):
            profiles.shared_profiles(bad)
        with pytest.raises(profiles.ProfilesError, match="invalid home path"):
            profiles.persisted_profiles(bad)
        with pytest.raises(profiles.ProfilesError, match="invalid root path"):
            profiles.provision(bad)

    for bad_home_arg in [b"home", " ~", "dir\x00name", "~nosuchuser_ade_test/dir"]:
        with pytest.raises(profiles.ProfilesError, match="invalid home path"):
            profiles.provision(ROOT, home=bad_home_arg)

    for env_val in [None, "", "   "]:
        if env_val is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", env_val)
        for tilde in ["~", "~/sub"]:
            with pytest.raises(profiles.ProfilesError, match="invalid root path"):
                profiles.shared_profiles(tilde)
            with pytest.raises(profiles.ProfilesError, match="invalid home path"):
                profiles.persisted_profiles(tilde)

    monkeypatch.setenv("HOME", "relative-home")

    def boom_expanduser(self):
        raise RuntimeError("no home")

    monkeypatch.setattr(profiles.Path, "expanduser", boom_expanduser)
    with pytest.raises(profiles.ProfilesError, match="invalid root path"):
        profiles.shared_profiles("~")


def test_provision_wraps_attribute_and_recursion_errors(monkeypatch, tmp_path):
    for exc in (AttributeError("boom"), RecursionError("deep")):
        def failing_reconcile(*_args, _exc=exc, **_kwargs):
            raise _exc

        monkeypatch.setattr(profiles, "reconcile", failing_reconcile)
        with pytest.raises(profiles.ProfilesError, match="local Paseo profile catalog or configuration RPC failed"):
            profiles.provision(ROOT, home=tmp_path)
