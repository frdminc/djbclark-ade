"""Unit tests for config/fleet.toml and bin/ade_fleet_config.py."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))

import ade_fleet_config as fc  # noqa: E402


VALID_OVERLAY = """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[fleet.profiles.headless]
bg_cpus = 6

[fleet.sync_deny]
patterns = ["*.custom-secret"]

[[fleet.host]]
name = "bigmac"
server_id = "srv_BIGMAC_TEST"
ssh_alias = "bigmac"
os = "macos"
arch = "arm64"
eligible_workers = true
eligible_builds = true
interactive_candidate = true
allow_private_repos = true
max_agents_interactive = 6
max_agents_headless = 20
memory_cap_gb = 64
memory_preferred = true
exec_path = "/opt/homebrew/bin:/usr/bin:/bin"
capabilities = ["macos", "swift", "xcode", "browser"]
repo_roots = ["~/src", "~/ops"]
min_free_mb_interactive = 2048
min_free_mb_headless = 980
admit_per_core_headless = 6.0
boost_per_core_headless = 6.0
bg_cpus_headless = 4
bg_test_slots_headless = 3

[[fleet.host]]
name = "mac"
server_id = "srv_MAC_TEST"
ssh_alias = "mac"
os = "macos"
arch = "arm64"
eligible_workers = true
eligible_builds = true
interactive_candidate = true
allow_private_repos = true
max_agents_interactive = 4
max_agents_headless = 10
memory_cap_gb = 16
capabilities = ["macos", "swift"]
repo_roots = ["~/src"]

[[fleet.host]]
name = "vps-hub"
server_id = "srv_VPS_TEST"
ssh_alias = "vps-hub"
os = "linux"
arch = "x86_64"
eligible_workers = true
eligible_builds = true
interactive_candidate = false
allow_private_repos = true
max_agents_headless = 14
memory_cap_gb = 18
cgroup_slice = "agents.slice"
capabilities = ["linux", "nixos"]
repo_roots = ["~/src"]

[[fleet.host]]
name = "dann"
server_id = "srv_DANN_TEST"
os = "linux"
arch = "x86_64"
eligible_workers = false
eligible_builds = false
interactive_candidate = false
allow_private_repos = false
"""


def _write_overlay(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


def test_tracked_fleet_toml_defaults_and_no_hosts():
    cfg = fc.load_fleet_config(root=REPO, include_overlay=False)
    assert cfg.schema_version == 1
    assert cfg.enabled is True
    assert cfg.nats_prefix == "ade.fleet.v1"
    assert cfg.beacon_stale_seconds == 90.0
    assert cfg.beacon_future_skew_seconds == 10.0
    assert cfg.probe_cache_seconds == 15.0
    assert cfg.ssh_connect_timeout_s == 3.0
    assert cfg.build_shadow_ttl_days == 7
    assert cfg.max_host_rank_tradeoff == 2
    assert cfg.default_build_os == "same"
    assert cfg.headless_mac_min_battery_pct == 40.0
    assert cfg.headless_mac_require_ac_for_builds is True
    assert cfg.hosts == ()
    assert "cargo build *" in cfg.heavy_commands
    assert cfg.profiles["interactive"]["admit_per_core"] == 2.5
    assert cfg.profiles["interactive"]["boost_per_core"] == 2.5
    assert cfg.profiles["interactive"]["gui_hog"] is True
    assert cfg.profiles["headless"]["admit_per_core"] == 2.0
    assert cfg.profiles["headless"]["gui_hog"] is False
    assert "*credentials*" in cfg.sync_deny_patterns
    assert ".env" in cfg.sync_deny_patterns
    assert ".env.*" in cfg.sync_deny_patterns
    assert "*.keystore" in cfg.sync_deny_patterns


def test_overlay_merges_hosts_profiles_and_sync_deny(tmp_path: Path):
    ov = _write_overlay(tmp_path / "fleet.toml", VALID_OVERLAY)
    cfg = fc.load_fleet_config(root=REPO, overlay_path=ov)
    assert cfg.overlay_path == str(ov)
    assert cfg.default_interactive == "bigmac"
    assert len(cfg.hosts) == 4
    assert cfg.interactive_candidates() == ("bigmac", "mac")
    assert cfg.host_by_name("dann").excluded is True
    assert cfg.host_by_name("bigmac").to_dict()["memory_preferred"] is True
    assert cfg.host_by_name("mac").memory_preferred is False
    assert cfg.host_by_server_id("srv_VPS_TEST").cgroup_slice == "agents.slice"
    assert cfg.profiles["headless"]["bg_cpus"] == 6
    assert cfg.profiles["headless"]["admit_per_core"] == 2.0
    assert "*.custom-secret" in cfg.sync_deny_patterns
    assert "*credentials*" in cfg.sync_deny_patterns


def test_overlay_env_override_and_missing_overlay_allowed(tmp_path: Path):
    missing = tmp_path / "does-not-exist.toml"
    cfg = fc.load_fleet_config(root=REPO, environ={"ADE_FLEET_OVERLAY": str(missing)})
    assert cfg.overlay_path is None
    assert cfg.hosts == ()

    ov = _write_overlay(tmp_path / "env-fleet.toml", VALID_OVERLAY)
    cfg2 = fc.load_fleet_config(root=REPO, environ={"ADE_FLEET_OVERLAY": str(ov)})
    assert len(cfg2.hosts) == 4


def test_overlay_rejects_symlink_and_dangling_symlink(tmp_path: Path):
    target = _write_overlay(tmp_path / "real.toml", VALID_OVERLAY)
    link = tmp_path / "link.toml"
    link.symlink_to(target)
    with pytest.raises(fc.FleetConfigError, match="symlink"):
        fc.load_fleet_config(root=REPO, overlay_path=link)

    dangling = tmp_path / "dangling.toml"
    dangling.symlink_to(tmp_path / "missing.toml")
    with pytest.raises(fc.FleetConfigError, match="symlink"):
        fc.load_fleet_config(root=REPO, overlay_path=dangling)


@pytest.mark.parametrize("bad_mode", [0o660, 0o664, 0o646, 0o666])
def test_overlay_rejects_group_or_world_writable(tmp_path: Path, bad_mode: int):
    ov = _write_overlay(tmp_path / "writable.toml", VALID_OVERLAY, mode=bad_mode)
    with pytest.raises(fc.FleetConfigError, match="unsafe permissions"):
        fc.load_fleet_config(root=REPO, overlay_path=ov)


def test_overlay_rejects_non_same_uid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ov = _write_overlay(tmp_path / "uid.toml", VALID_OVERLAY)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(ov).st_uid + 1)
    with pytest.raises(fc.FleetConfigError, match="unsafe owner uid"):
        fc.load_fleet_config(root=REPO, overlay_path=ov)


def test_rejects_duplicate_host_name_and_server_id(tmp_path: Path):
    dup_name = """
[[fleet.host]]
name = "mac"
server_id = "srv_1"
os = "macos"
arch = "arm64"

[[fleet.host]]
name = "mac"
server_id = "srv_2"
os = "macos"
arch = "arm64"
"""
    ov1 = _write_overlay(tmp_path / "dup-name.toml", dup_name)
    with pytest.raises(fc.FleetConfigError, match="duplicate host name"):
        fc.load_fleet_config(root=REPO, overlay_path=ov1)

    dup_sid = """
[[fleet.host]]
name = "mac1"
server_id = "srv_SAME"
os = "macos"
arch = "arm64"

[[fleet.host]]
name = "mac2"
server_id = "srv_SAME"
os = "macos"
arch = "arm64"
"""
    ov2 = _write_overlay(tmp_path / "dup-sid.toml", dup_sid)
    with pytest.raises(fc.FleetConfigError, match="duplicate host server_id"):
        fc.load_fleet_config(root=REPO, overlay_path=ov2)


@pytest.mark.parametrize(
    "bad_toml,match",
    [
        ("extra_top = 1\n", "unknown key"),
        ("[fleet]\nbogus_flag = true\n", "unknown key"),
        ("[fleet.profiles.interactive]\nunknown_knob = 1\n", "unknown key"),
        (
            '[[fleet.host]]\nname = "a"\nserver_id = "s1"\nos = "macos"\narch = "arm64"\nextra = 1\n',
            "unknown key",
        ),
        (
            '[[fleet.host]]\nname = "none"\nserver_id = "s1"\nos = "macos"\narch = "arm64"\n',
            "reserved",
        ),
        (
            '[[fleet.host]]\nname = "a"\nserver_id = "s1"\nssh_alias = "-oProxyCommand=bad"\nos = "macos"\narch = "arm64"\n',
            "invalid ssh_alias",
        ),
        (
            '[fleet]\ndefault_interactive = "vps"\n[[fleet.host]]\nname = "vps"\nserver_id = "s1"\nos = "linux"\narch = "x86_64"\ninteractive_candidate = false\n',
            "default_interactive",
        ),
    ],
)
def test_strict_validation_fail_closed(tmp_path: Path, bad_toml: str, match: str):
    ov = _write_overlay(tmp_path / "bad.toml", bad_toml)
    with pytest.raises(fc.FleetConfigError, match=match):
        fc.load_fleet_config(root=REPO, overlay_path=ov)


def test_repo_fleet_config_absent_valid_and_invalid(tmp_path: Path):
    repo = tmp_path / "myrepo"
    repo.mkdir()
    absent = fc.load_repo_fleet_config(repo)
    assert absent["present"] is False
    assert absent["worker_os"] == "any"
    assert absent["build_os"] == "same"
    assert absent["memory_class"] == "normal"
    assert absent["heavy_commands"] == []
    assert absent["max_untracked_file_mib"] == 10

    ade = repo / ".ade"
    ade.mkdir()
    (ade / "fleet.toml").write_text(
        """
schema = 1
worker_os = "linux"
build_os = "any"
memory_class = "heavy"
heavy_commands = ["just package *"]
required_capabilities = ["linux", "nixos"]
local_only_paths = ["qa/**"]
macos_only_paths = ["tests/test_gui_hog*.py", "macos/**"]
extra_sync_excludes = ["scratch/**"]
max_untracked_file_mib = 25
""",
        encoding="utf-8",
    )
    loaded = fc.load_repo_fleet_config(repo, known_capabilities=frozenset({"linux", "nixos", "macos"}))
    assert loaded["present"] is True
    assert loaded["worker_os"] == "linux"
    assert loaded["build_os"] == "any"
    assert loaded["memory_class"] == "heavy"
    assert loaded["heavy_commands"] == ["just package *"]
    assert loaded["max_untracked_file_mib"] == 25

    with pytest.raises(fc.FleetConfigError, match="unknown `required_capabilities`"):
        fc.load_repo_fleet_config(repo, known_capabilities=frozenset({"macos"}))


@pytest.mark.parametrize(
    "body,match",
    [
        ("schema = 2\n", "unsupported `schema`"),
        ("worker_os = 'any'\n", "missing required `schema`"),
        ("schema = 1\nmemory_class = 'large'\n", "memory_class must be one of"),
        ("schema = 1\nheavy_commands = [true]\n", "heavy_commands must be a list"),
        ("schema = 1\nunknown_field = 1\n", "unknown key"),
        ("schema = 1\nmax_untracked_file_mib = 0\n", "between 1 and 25"),
        ("schema = 1\nmax_untracked_file_mib = 26\n", "between 1 and 25"),
        ("schema = 1\nmax_untracked_file_mib = true\n", "between 1 and 25"),
        ('schema = 1\nlocal_only_paths = ["../escape"]\n', "path traversal"),
        ('schema = 1\nmacos_only_paths = ["/etc/passwd"]\n', "repo-relative"),
    ],
)
def test_repo_fleet_config_rejects_bad_values(tmp_path: Path, body: str, match: str):
    repo = tmp_path / "badrepo"
    (repo / ".ade").mkdir(parents=True)
    (repo / ".ade" / "fleet.toml").write_text(body, encoding="utf-8")
    with pytest.raises(fc.FleetConfigError, match=match):
        fc.load_repo_fleet_config(repo)


def test_frontier_nats_ledger_config_default_and_overlay(tmp_path: Path):
    base = fc.load_fleet_config(root=REPO, include_overlay=False)
    assert base.frontier_nats_ledger is False
    assert base.to_dict()["fleet"]["frontier_nats_ledger"] is False

    ov_ok = _write_overlay(tmp_path / "ok.toml", "[fleet]\nfrontier_nats_ledger = true\n")
    merged = fc.load_fleet_config(root=REPO, overlay_path=ov_ok)
    assert merged.frontier_nats_ledger is True

    ov_bad = _write_overlay(tmp_path / "bad.toml", '[fleet]\nfrontier_nats_ledger = "yes"\n')
    with pytest.raises(fc.FleetConfigError, match="frontier_nats_ledger must be a boolean"):
        fc.load_fleet_config(root=REPO, overlay_path=ov_bad)



def test_repo_fleet_config_rejects_symlinks(tmp_path: Path):
    repo = tmp_path / "symrepo"
    (repo / ".ade").mkdir(parents=True)
    ext = tmp_path / "ext.toml"
    ext.write_text("schema = 1\n", encoding="utf-8")
    (repo / ".ade" / "fleet.toml").symlink_to(ext)
    with pytest.raises(fc.FleetConfigError, match="symlink"):
        fc.load_repo_fleet_config(repo)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (VALID_OVERLAY.replace("memory_preferred = true", 'memory_preferred = "true"'),
         "memory_preferred.*boolean"),
        (VALID_OVERLAY.replace("memory_preferred", "memory_prefered"), "unknown key"),
        ("[fleet.memory]\nheavy_command = []\n", "unknown key"),
        ('[fleet.memory]\nheavy_commands = "gradle *"\n', "heavy_commands.*list"),
    ],
)
def test_memory_settings_are_strict(tmp_path: Path, body: str, match: str):
    overlay = _write_overlay(tmp_path / "fleet.toml", body)
    with pytest.raises(fc.FleetConfigError, match=match):
        fc.load_fleet_config(root=REPO, overlay_path=overlay)


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "   ",
        " /valid/path",
        "/valid/path ",
        "/valid/path\n",
        "relative/home",
        "~/home",
        "/example/\x00bad",
        "/example/\x1bhome",
        "/example/\u202ehome",
        "/example/\ud800home",
        "/example/\u2028home",
        "/example/\u2029home",
    ],
)
def test_safe_home_rejects_bad_home_without_pwd_fallback(
    monkeypatch: pytest.MonkeyPatch, bad_home: str | None
):
    import pwd

    monkeypatch.setattr(
        pwd,
        "getpwuid",
        lambda _uid: (_ for _ in ()).throw(AssertionError("pwd fallback must not be used")),
    )
    monkeypatch.setattr(
        Path,
        "home",
        staticmethod(lambda: (_ for _ in ()).throw(AssertionError("Path.home must not be used"))),
    )
    env: dict[str, str] = {} if bad_home is None else {"HOME": bad_home}
    with pytest.raises(fc.FleetConfigError):
        fc._safe_home(env)
    with pytest.raises(fc.FleetConfigError):
        fc.default_overlay_path(environ=env)
    with pytest.raises(fc.FleetConfigError):
        fc.default_overlay_path(environ={**env, "ADE_FLEET_OVERLAY": "~/fleet.toml"})


def test_default_overlay_path_expands_safe_tilde(tmp_path: Path):
    env = {"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": "~/custom/fleet.toml"}
    assert fc.default_overlay_path(environ=env) == tmp_path / "custom" / "fleet.toml"
    assert fc.default_overlay_path(environ={"HOME": str(tmp_path)}) == (
        tmp_path / ".config" / "djbclark-ade" / "fleet.toml"
    )
    assert fc.default_overlay_path(environ={"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": ""}) == (
        tmp_path / ".config" / "djbclark-ade" / "fleet.toml"
    )


@pytest.mark.parametrize(
    "bad_overlay",
    [
        "   ",
        " /abs/fleet.toml",
        "/abs/fleet.toml ",
        "/abs/fleet.toml\n",
        "/abs/\x00fleet.toml",
        "/abs/\x07fleet.toml",
        "/abs/\u202efleet.toml",
        "/abs/\ud800fleet.toml",
        "/abs/\u2028fleet.toml",
        "/abs/\u2029fleet.toml",
        "~root/fleet.toml",
        "~user/.config/fleet.toml",
        "~//etc/passwd",
        "~/\\etc/passwd",
        "~\\fleet.toml",
    ],
)
def test_default_overlay_path_rejects_unsafe_overlay_env(tmp_path: Path, bad_overlay: str):
    env = {"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": bad_overlay}
    with pytest.raises(fc.FleetConfigError):
        fc.default_overlay_path(environ=env)


@pytest.mark.parametrize(
    "bad_path",
    [
        123,
        b"/etc/hosts",
        "",
        "/example/\x00fleet.toml",
        "/example/\x1bfleet.toml",
        "/example/\u202efleet.toml",
        "/example/\ud800fleet.toml",
        "/example/\u2028fleet.toml",
    ],
)
def test_toml_readers_and_repo_loader_reject_invalid_paths(bad_path: object):
    with pytest.raises(fc.FleetConfigError):
        fc.read_base_toml(bad_path)  # type: ignore[arg-type]
    with pytest.raises(fc.FleetConfigError):
        fc.read_safe_toml(bad_path, check_uid_and_mode=True)  # type: ignore[arg-type]
    with pytest.raises(fc.FleetConfigError):
        fc.load_repo_fleet_config(bad_path)  # type: ignore[arg-type]


def test_toml_readers_reject_fifo_symlink_and_oversized(tmp_path: Path):
    fifo = tmp_path / "pipe.toml"
    os.mkfifo(fifo)
    with pytest.raises(fc.FleetConfigError, match="not a regular file"):
        fc.read_safe_toml(fifo, check_uid_and_mode=True)
    with pytest.raises(fc.FleetConfigError, match="not a regular file"):
        fc.read_base_toml(fifo)

    real = _write_overlay(tmp_path / "real.toml", "schema_version = 1\n")
    link = tmp_path / "link.toml"
    link.symlink_to(real)
    with pytest.raises(fc.FleetConfigError, match="symlink"):
        fc.read_base_toml(link)

    big = tmp_path / "big.toml"
    big.write_bytes(b"\xff" * (fc.MAX_CONFIG_BYTES + 1))
    os.chmod(big, 0o600)
    with pytest.raises(fc.FleetConfigError, match="exceeds maximum size"):
        fc.read_safe_toml(big, check_uid_and_mode=True)
    with pytest.raises(fc.FleetConfigError, match="exceeds maximum size"):
        fc.read_base_toml(big)

    fd = os.open(big, os.O_RDONLY)
    with pytest.raises(fc.FleetConfigError, match="exceeds maximum size"):
        fc._read_toml_bytes(fd, big)


def test_read_toml_bytes_closes_fd_when_fdopen_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    cfg = _write_overlay(tmp_path / "ok.toml", "schema_version = 1\n")
    fd = os.open(cfg, os.O_RDONLY)
    closed: list[int] = []
    orig_close = os.close

    def _fail_fdopen(_fd: int, _mode: str):
        raise OSError(12, "cannot allocate memory")

    def _track_close(target_fd: int) -> None:
        closed.append(target_fd)
        orig_close(target_fd)

    monkeypatch.setattr(os, "fdopen", _fail_fdopen)
    monkeypatch.setattr(os, "close", _track_close)
    with pytest.raises(fc.FleetConfigError, match="read failed"):
        fc._read_toml_bytes(fd, cfg)
    assert closed == [fd]


def test_close_fd_swallows_oserror(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(os, "close", lambda _fd: (_ for _ in ()).throw(OSError(9, "bad fd")))
    fc._close_fd(999)


def test_repo_fleet_config_rejects_symlinked_and_non_dir_ade(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "fleet.toml").write_text("schema = 1\n", encoding="utf-8")
    (repo / ".ade").symlink_to(outside)
    with pytest.raises(fc.FleetConfigError, match="symlinked .ade directory"):
        fc.load_repo_fleet_config(repo)

    dangling_repo = tmp_path / "dangling-repo"
    dangling_repo.mkdir()
    (dangling_repo / ".ade").symlink_to(tmp_path / "does-not-exist")
    with pytest.raises(fc.FleetConfigError, match="symlinked .ade directory"):
        fc.load_repo_fleet_config(dangling_repo)

    fifo_repo = tmp_path / "fifo-repo"
    fifo_repo.mkdir()
    os.mkfifo(fifo_repo / ".ade")
    with pytest.raises(fc.FleetConfigError, match="not a directory"):
        fc.load_repo_fleet_config(fifo_repo)


def test_is_num_and_huge_int_config_rejection(tmp_path: Path):
    huge = 10**400
    assert fc._is_num(huge) is False
    assert fc._is_num(-huge) is False
    assert fc._is_num(float("inf")) is False
    assert fc._is_num(float("nan")) is False
    assert fc._is_num(True) is False
    assert fc._is_num(42.5) is True

    ov_huge = _write_overlay(tmp_path / "huge.toml", f"[fleet]\nbeacon_stale_seconds = {huge}\n")
    with pytest.raises(fc.FleetConfigError, match="positive number"):
        fc.load_fleet_config(root=REPO, overlay_path=ov_huge)

    ov_huge_timeout = _write_overlay(
        tmp_path / "huge-timeout.toml", f"[fleet]\nssh_connect_timeout_s = {huge}\n"
    )
    with pytest.raises(fc.FleetConfigError, match="ssh_connect_timeout_s"):
        fc.load_fleet_config(root=REPO, overlay_path=ov_huge_timeout)

    ov_huge_profile = _write_overlay(
        tmp_path / "huge-prof.toml", f"[fleet.profiles.headless]\nmax_compressor_s = {huge}\n"
    )
    with pytest.raises(fc.FleetConfigError, match="non-negative number"):
        fc.load_fleet_config(root=REPO, overlay_path=ov_huge_profile)


def test_ssh_connect_timeout_s_upper_bound(tmp_path: Path):
    ov_ok = _write_overlay(tmp_path / "ok.toml", "[fleet]\nssh_connect_timeout_s = 86400\n")
    assert fc.load_fleet_config(root=REPO, overlay_path=ov_ok).ssh_connect_timeout_s == 86400.0

    ov_over = _write_overlay(tmp_path / "over.toml", "[fleet]\nssh_connect_timeout_s = 86400.5\n")
    with pytest.raises(fc.FleetConfigError, match="86400"):
        fc.load_fleet_config(root=REPO, overlay_path=ov_over)


def test_load_fleet_config_guards_pick_float_overflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ov = _write_overlay(tmp_path / "ok.toml", "[fleet]\nssh_connect_timeout_s = 5\n")
    orig_validate = fc._validate_fleet_document

    def _inject_huge(data: dict, source: str, **kwargs):
        out = orig_validate(data, source, **kwargs)
        if "ssh_connect_timeout_s" in out and source == str(ov):
            out["ssh_connect_timeout_s"] = 10**400
        return out

    monkeypatch.setattr(fc, "_validate_fleet_document", _inject_huge)
    with pytest.raises(fc.FleetConfigError, match="invalid number"):
        fc.load_fleet_config(root=REPO, overlay_path=ov)


@pytest.mark.parametrize("bad_char", ["\x00", "\x1b", "\n", "\u202e", "\u2028", "\ud800"])
def test_control_bidi_surrogate_chars_rejected(bad_char: str):
    assert fc.valid_host_name(f"host{bad_char}1") is False
    assert fc.valid_host_name(123) is False  # type: ignore[arg-type]

    with pytest.raises(fc.FleetConfigError):
        fc._require_nonempty_str({"k": f"val{bad_char}"}, "k", "test")
    with pytest.raises(fc.FleetConfigError):
        fc._validate_str_list([f"item{bad_char}"], "test")

    for field in ("name", "ssh_alias", "exec_path", "cgroup_slice"):
        entry = {
            "name": "ok-host",
            "server_id": "srv_1",
            "os": "linux",
            "arch": "x86_64",
        }
        entry[field] = f"ok{bad_char}bad"
        with pytest.raises(fc.FleetConfigError):
            fc._validate_host(entry, 0, "test")

    with pytest.raises(fc.FleetConfigError):
        fc._validate_fleet_document(
            {"fleet": {"nats_prefix": f"ade{bad_char}.v1"}},
            "test",
            require_schema=False,
            require_base_defaults=False,
        )


def test_read_toml_bytes_catches_recursion_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = _write_overlay(tmp_path / "rec.toml", "schema_version = 1\n")

    def _boom(_text: str):
        raise RecursionError("too deep")

    monkeypatch.setattr(fc.tomllib, "loads", _boom)
    with pytest.raises(fc.FleetConfigError, match="invalid TOML"):
        fc.read_safe_toml(cfg, check_uid_and_mode=True)
