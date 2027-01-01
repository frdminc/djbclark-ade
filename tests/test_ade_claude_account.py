"""Tests for bin/ade_claude_account.py and bin/ade-claude-account (2026-12-05): per-account Claude profiles, no cswap.

Everything runs on temp dirs and a fake `security` runner: no real Keychain, no real ~/.paseo/config.json, no sign-in.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import unicodedata
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))
import ade_claude_account as A  # noqa: E402

CLI = REPO / "bin" / "ade-claude-account"


def _toml(tmp_path: Path, **over: str) -> Path:
    f = {"id": "pro", "email": "Pro@Example.org", "config_dir": "~/.claude-accounts/pro", "paseo_provider": "claude-mit",
         "label": "Claude (Pro)", "plan": "Pro"}
    f.update(over)
    path = tmp_path / "accounts.toml"
    path.write_text("[[account]]\n" + "".join(f'{k} = "{v}"\n' for k, v in f.items()))
    return path


def _runner(exists: bool, seen: list[list[str]] | None = None):
    def run(argv, **_kw):
        if seen is not None:
            seen.append(list(argv))
        return SimpleNamespace(returncode=0 if exists else 44, stdout="", stderr="")
    return run


def test_default_config_loads_and_is_not_the_default_login():
    accounts = A.load_accounts(A.DEFAULT_CONFIG, home=Path("/h"))
    assert [a.id for a in accounts] == ["pro"]
    assert accounts[0].email == "djbclark@mit.edu" and accounts[0].paseo_provider == "claude-mit"
    assert accounts[0].config_dir == "/h/.claude-accounts/pro"


def test_tilde_expands_under_home_and_nothing_else_is_rewritten(tmp_path):
    (acct,) = A.load_accounts(_toml(tmp_path, config_dir="~/x/../y/"), home=Path("/home/u"))
    assert acct.config_dir == "/home/u/x/../y/"          # raw string: Claude hashes it verbatim, so no normalisation
    assert acct.email == "pro@example.org"


@pytest.mark.parametrize("over", [{"config_dir": "relative/dir"}, {"paseo_provider": "Claude_Pro"}, {"paseo_provider": "claude"},
                                  {"id": "9x"}, {"config_dir": "~/.claude"}, {"email": " "}])
def test_bad_entries_are_refused(tmp_path, over):
    with pytest.raises(A.AccountConfigError):
        A.load_accounts(_toml(tmp_path, **over), home=Path("/h"))


def test_duplicate_dirs_are_refused(tmp_path):
    path = _toml(tmp_path)
    path.write_text(path.read_text() * 2)
    with pytest.raises(A.AccountConfigError, match="duplicate"):
        A.load_accounts(path, home=Path("/h"))


def test_keychain_service_is_the_documented_hash():
    raw = "/Users/x/.claude-accounts/pro"
    want = "Claude Code-credentials-" + hashlib.sha256(raw.encode()).hexdigest()[:8]
    assert A.keychain_service(raw) == want
    assert len(want.rsplit("-", 1)[1]) == 8
    # NFC-normalised, not resolved: a decomposed path hashes like its composed form, a trailing slash differs
    assert A.keychain_service("/u/é") == A.keychain_service(unicodedata.normalize("NFC", "/u/é"))
    assert A.keychain_service("/u/a/") != A.keychain_service("/u/a")


def test_provider_entry_shape_matches_paseos_profile_format():
    acct = A.Account("pro", "p@x.org", "/d", "claude-pro", "Claude (Pro)")
    assert A.provider_entry(acct) == {"extends": "claude", "label": "Claude (Pro)", "env": {"CLAUDE_CONFIG_DIR": "/d"}}
    assert A.login_command(acct) == ["env", "CLAUDE_CONFIG_DIR=/d", "claude", "auth", "login"]


def test_profile_identity_reads_only_the_email_and_survives_junk(tmp_path):
    assert A.profile_identity(str(tmp_path)) is None
    (tmp_path / ".claude.json").write_text("{not json")
    assert A.profile_identity(str(tmp_path)) is None
    (tmp_path / ".claude.json").write_text(json.dumps({"oauthAccount": {"emailAddress": " Me@X.org "}, "secret": "no"}))
    assert A.profile_identity(str(tmp_path)) == "me@x.org"
    (tmp_path / ".claude.json").write_text(json.dumps({"oauthAccount": {"emailAddress": 5}}))
    assert A.profile_identity(str(tmp_path)) is None


def test_keychain_lookup_is_attribute_only_never_dash_w():
    seen: list[list[str]] = []
    assert A.keychain_item_exists("svc", run=_runner(True, seen)) is (Path(A.SECURITY).exists())
    if Path(A.SECURITY).exists():
        assert seen == [[A.SECURITY, "find-generic-password", "-s", "svc"]] and "-w" not in seen[0]
    assert A.keychain_item_exists("svc", run=_runner(False)) is False


def _ready_fixture(tmp_path: Path, *, keychain: bool = True, plain: bool = False, email: str = "pro@example.org"):
    """A fake HOME with a default login (settings.json, CLAUDE.md, skills/) and a profile prepared the way `prepare` does."""
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"hooks": {}}')
    (home / ".claude" / "CLAUDE.md").write_text("rules")
    parent = home / ".claude-accounts"
    d = parent / "prof"
    for path in (parent, d):
        path.mkdir(mode=0o700)
        path.chmod(0o700)
    (d / ".claude.json").write_text(json.dumps({"oauthAccount": {"emailAddress": email}}))
    if plain:
        (d / ".credentials.json").write_text(json.dumps({"claudeAiOauth": {}}))
    acct = A.Account("pro", "pro@example.org", str(d), "claude-mit", "Claude (Pro)")
    A.prepare(acct, home)
    cfg = tmp_path / "paseo.json"
    cfg.write_text(json.dumps({"agents": {"providers": {"claude-mit": A.provider_entry(acct)}}}))
    return acct, cfg, _runner(keychain), home


@pytest.mark.skipif(not Path(A.SECURITY).exists(), reason="macOS security CLI only")
def test_ready_when_signed_in_right_account_credential_stored_and_provider_points_here(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path)
    row = A.status_row(acct, paseo_config=cfg, run=run, home=home)
    assert row["ready"] is True and row["next"] is None and all(row["checks"].values())
    assert row["keychain_service"] == A.keychain_service(acct.config_dir)
    assert "token" not in json.dumps(row).lower()


def test_plain_credentials_file_counts_without_any_keychain_item(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, keychain=False, plain=True)
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["ready"] is True


def test_wrong_account_signed_in_is_not_ready_and_asks_for_a_sign_in(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True, email="other@x.org")
    row = A.status_row(acct, paseo_config=cfg, run=run, home=home)
    assert row["ready"] is False and row["checks"]["signed_in_as_expected"] is False
    assert row["next"].startswith("operator: sign in once: env CLAUDE_CONFIG_DIR=")


def test_no_credential_is_not_ready(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, keychain=False, plain=False)
    row = A.status_row(acct, paseo_config=cfg, run=run, home=home)
    assert row["ready"] is False and row["checks"]["credential_stored"] is False


def test_provider_missing_or_pointing_elsewhere_is_not_ready(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    cfg.write_text(json.dumps({"agents": {"providers": {"claude-mit": {"extends": "claude", "env": {"CLAUDE_CONFIG_DIR": "/elsewhere"}}}}}))
    row = A.status_row(acct, paseo_config=cfg, run=run, home=home)
    assert row["checks"]["paseo_provider_defined"] and not row["checks"]["paseo_provider_points_here"]
    assert "paseo reload" in row["next"]
    cfg.write_text("{}")
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["checks"]["paseo_provider_defined"] is False


def _cli(*args: str, home: Path) -> subprocess.CompletedProcess[str]:
    """Hermetic: HOME is a temp dir, so the operator's real ~/.paseo/config.json and ~/.claude are never read."""
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    return subprocess.run([sys.executable, "-I", str(CLI), *args], capture_output=True, text=True, timeout=60, env=env)


def test_cli_provider_and_login_print_without_writing(tmp_path):
    cfg = _toml(tmp_path)
    r = _cli("provider", "pro", "--config", str(cfg), home=tmp_path)
    assert r.returncode == 0
    entry = json.loads(r.stdout)["agents"]["providers"]["claude-mit"]
    assert entry["extends"] == "claude" and entry["env"]["CLAUDE_CONFIG_DIR"].endswith("/.claude-accounts/pro")
    r = _cli("login", "pro", "--config", str(cfg), home=tmp_path)
    assert r.returncode == 0 and r.stdout.split()[:2] == ["env", f"CLAUDE_CONFIG_DIR={entry['env']['CLAUDE_CONFIG_DIR']}"]
    assert r.stdout.strip().endswith("claude auth login")


def test_cli_status_exit_codes(tmp_path):
    cfg = _toml(tmp_path, config_dir=str(tmp_path / "missing"))
    r = _cli("status", "--config", str(cfg), "--json", home=tmp_path)
    assert r.returncode == 1 and json.loads(r.stdout)[0]["ready"] is False
    assert _cli("status", "nope", "--config", str(cfg), home=tmp_path).returncode == 2
    assert _cli("status", "--config", str(tmp_path / "absent.toml"), home=tmp_path).returncode == 2


# --- repair round (adversary BLOCK on 4f44553): shared settings, private dir, guard, quoting, credential shape -------------

def test_bare_profile_without_the_shared_settings_is_not_ready(tmp_path):
    """HIGH 1: a profile with its own empty settings runs workers without the machine's hooks, deny rules and CLAUDE.md."""
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["ready"] is True
    for name in A.REQUIRED_LINKS:
        link = Path(acct.config_dir) / name
        link.unlink()
        row = A.status_row(acct, paseo_config=cfg, run=run, home=home)
        assert row["ready"] is False and row["checks"]["shared_settings"] is False, name
        assert "prepare pro" in row["next"]
        link.symlink_to(home / ".claude" / name)


def test_link_to_another_file_or_a_copy_is_not_shared_settings(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    other = tmp_path / "other-settings.json"
    other.write_text("{}")
    link = Path(acct.config_dir) / "settings.json"
    link.unlink()
    link.symlink_to(other)
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["checks"]["shared_settings"] is False
    link.unlink()
    link.write_text('{"hooks": {}}')                       # a real copy drifts from ~/.claude: not shared either
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["checks"]["shared_settings"] is False


def test_optional_links_are_advisory_only(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    row = A.status_row(acct, paseo_config=cfg, run=run, home=home)
    assert row["optional_links"]["skills"] is True and row["optional_links"]["agents"] is False   # fixture has no agents/
    assert row["ready"] is True


def test_prepare_creates_private_dirs_links_inside_the_profile_and_never_overwrites(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("S")
    (home / ".claude" / "CLAUDE.md").write_text("C")
    acct = A.Account("pro", "p@x.org", str(home / ".claude-accounts" / "pro"), "claude-pro", "L")
    before = {p: p.read_text() for p in (home / ".claude").iterdir()}
    out = A.prepare(acct, home)
    assert A.dir_private(Path(acct.config_dir)) and A.dir_private(Path(acct.config_dir).parent)
    assert all(A.link_state(acct, n, home) for n in A.REQUIRED_LINKS)
    assert {p: p.read_text() for p in (home / ".claude").iterdir()} == before          # ~/.claude untouched
    assert any("skipped agents" in line for line in out)
    assert A.prepare(acct, home) == [line for line in A.prepare(acct, home)]            # idempotent
    real = Path(acct.config_dir) / "settings.json"
    real.unlink()
    real.write_text("mine")
    assert any(line.startswith("LEFT") for line in A.prepare(acct, home)) and real.read_text() == "mine"


def test_loose_profile_dir_or_unsafe_parent_is_not_ready(tmp_path):
    """MEDIUM 2 (first round): Claude creates transcripts at 755 inside the dir, so the PROFILE dir must be 0700. Its parent may be
    world-readable (HOME is) but not group/other-writable and not a symlink."""
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    d = Path(acct.config_dir)

    def ready() -> dict:
        return A.status_row(acct, paseo_config=cfg, run=run, home=home)

    d.chmod(0o755)
    assert ready()["checks"]["dir_private"] is False and ready()["ready"] is False
    d.chmod(0o700)
    d.parent.chmod(0o755)                                   # readable parent is fine: the profile dir's 0700 protects it
    assert ready()["ready"] is True
    d.parent.chmod(0o775)                                   # group-writable parent: someone else could swap the profile dir
    assert ready()["checks"]["dir_private"] is False
    d.parent.chmod(0o700)
    moved = tmp_path / "elsewhere"
    d.rename(moved)
    d.symlink_to(moved)
    assert ready()["checks"]["dir_private"] is False


@pytest.mark.parametrize("raw", ["~/.Claude", "~/.CLAUDE/sub", "~", "~/", "~/.claude", "~/.claude/", "~/.claude/.", "~/.claude/sub", "~/x/../.claude", "/h/.claude//"])
def test_default_login_dir_is_refused_in_every_spelling(tmp_path, raw):
    """LOW 3."""
    with pytest.raises(A.AccountConfigError, match="default login"):
        A.load_accounts(_toml(tmp_path, config_dir=raw), home=Path("/h"))


def test_symlink_to_the_default_login_dir_is_refused(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / "alias").symlink_to(home / ".claude")
    with pytest.raises(A.AccountConfigError, match="default login"):
        A.load_accounts(_toml(tmp_path, config_dir=str(home / "alias")), home=home)


def test_next_step_quotes_a_hostile_config_dir_like_the_login_command(tmp_path):
    """LOW 4."""
    d = tmp_path / "a b; touch pwned"
    acct = A.Account("pro", "p@x.org", str(d), "claude-pro", "L")
    checks = {k: True for k in ("dir_exists", "dir_private", "shared_settings")} | {"credential_stored": False, "signed_in_as_expected": False}
    text = A.next_step(acct, checks)
    assert text == "operator: sign in once: " + shlex.join(A.login_command(acct))
    assert shlex.split(text.split(": ", 2)[2])[1] == f"CLAUDE_CONFIG_DIR={d}"


def test_a_stray_empty_credentials_file_is_not_a_sign_in(tmp_path):
    """LOW 7."""
    acct, cfg, run, home = _ready_fixture(tmp_path, keychain=False, plain=False)
    (Path(acct.config_dir) / ".credentials.json").write_text("{}")
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["checks"]["credential_stored"] is False
    (Path(acct.config_dir) / ".credentials.json").write_text("")
    assert A.status_row(acct, paseo_config=cfg, run=run, home=home)["checks"]["credential_stored"] is False


def test_cli_status_never_reads_the_real_home(tmp_path):
    """LOW 5: with HOME pointing at an empty temp dir the default login's files are absent, so nothing can be ready."""
    r = _cli("status", "--json", home=tmp_path)
    rows = json.loads(r.stdout)
    assert r.returncode == 1 and rows[0]["checks"]["paseo_provider_defined"] is False
    assert rows[0]["config_dir"].startswith(str(tmp_path))


def _home_with_login(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("S")
    (home / ".claude" / "CLAUDE.md").write_text("C")
    return home


def _mode(path: Path) -> int:
    return os.lstat(path).st_mode & 0o777


def test_prepare_tightens_only_the_profile_dir_never_an_existing_parent(tmp_path):
    """MEDIUM 2 (delta): the parent may be HOME or ~/.claude; chmodding it to 0700 would damage the machine."""
    home = _home_with_login(tmp_path)
    acct = A.Account("pro", "p@x.org", str(home / ".claude-accounts" / "pro"), "claude-pro", "L")
    Path(acct.config_dir).mkdir(parents=True)
    Path(acct.config_dir).chmod(0o755)
    Path(acct.config_dir).parent.chmod(0o755)
    out = A.prepare(acct, home)
    assert _mode(Path(acct.config_dir)) == 0o700 and _mode(Path(acct.config_dir).parent) == 0o755
    assert sum(line.startswith("tightened") for line in out) == 1


def test_prepare_with_home_as_the_parent_leaves_home_alone(tmp_path):
    home = _home_with_login(tmp_path)
    home.chmod(0o755)
    acct = A.Account("pro", "p@x.org", str(home / "pro"), "claude-pro", "L")
    A.prepare(acct, home)
    assert _mode(home) == 0o755 and _mode(home / "pro") == 0o700


def test_prepare_creates_a_missing_parent_private(tmp_path):
    home = _home_with_login(tmp_path)
    acct = A.Account("pro", "p@x.org", str(home / "new" / "pro"), "claude-pro", "L")
    A.prepare(acct, home)
    assert _mode(home / "new") == 0o700 and _mode(home / "new" / "pro") == 0o700


def _tree(path: Path) -> list[str]:
    return sorted(str(p.relative_to(path)) for p in path.rglob("*")) if path.exists() else []


@pytest.mark.parametrize("kind", ["symlinked-parent", "symlinked-profile", "dangling-profile", "plain-file-profile",
                                  "group-writable-parent"])
def test_prepare_refuses_before_any_write_and_the_cli_exits_nonzero(tmp_path, kind):
    """MEDIUM 1 + LOW 4: a REFUSED path stops prepare before it creates or links anything, never a traceback."""
    home = _home_with_login(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    parent = home / "accts"
    prof = parent / "pro"
    if kind == "symlinked-parent":
        parent.symlink_to(real)
    elif kind == "symlinked-profile":
        parent.mkdir(mode=0o700)
        prof.symlink_to(real)
    elif kind == "dangling-profile":
        parent.mkdir(mode=0o700)
        prof.symlink_to(tmp_path / "nowhere")
    elif kind == "plain-file-profile":
        parent.mkdir(mode=0o700)
        prof.write_text("x")
    else:
        parent.mkdir()
        parent.chmod(0o775)
    acct = A.Account("pro", "p@x.org", str(prof), "claude-pro", "L")
    before_real, before_home = _tree(real), _tree(home)
    with pytest.raises(A.PrepareRefused, match="REFUSED"):
        A.prepare(acct, home)
    assert _tree(real) == before_real and _tree(home) == before_home          # nothing created, nothing linked
    cfg = _toml(tmp_path, config_dir=str(prof))
    r = _cli("prepare", "pro", "--config", str(cfg), home=home)
    assert r.returncode == 3 and "REFUSED" in r.stderr and "Traceback" not in r.stderr
    assert _tree(real) == before_real


def test_prepare_tighten_uses_a_nofollow_descriptor(tmp_path, monkeypatch):
    """INFO 6: if the profile dir is swapped for a symlink between the check and the chmod, the chmod must not follow it."""
    home = _home_with_login(tmp_path)
    acct = A.Account("pro", "p@x.org", str(home / "pro"), "claude-pro", "L")
    target = tmp_path / "victim"
    target.mkdir()
    target.chmod(0o755)
    (home / "pro").symlink_to(target)
    with pytest.raises(OSError):
        A._tighten(Path(acct.config_dir))
    assert _mode(target) == 0o755


def test_guard_refuses_a_firmlink_or_hardlink_style_alias_of_the_default_login(tmp_path):
    """LOW 3: compare by (st_dev, st_ino), not by string. A symlinked HOME alias stands in for /System/Volumes/Data/Users/x."""
    real_home = tmp_path / "real-home"
    (real_home / ".claude").mkdir(parents=True)
    alias = tmp_path / "alias-home"
    alias.symlink_to(real_home)
    for raw in (str(alias / ".claude"), str(alias / ".claude" / "sub"), str(alias)):
        with pytest.raises(A.AccountConfigError, match="default login"):
            A.load_accounts(_toml(tmp_path, config_dir=raw), home=real_home)
    # a sibling of ~/.claude under HOME is still a legitimate profile location
    (acct,) = A.load_accounts(_toml(tmp_path, config_dir=str(alias / ".claude-accounts" / "pro")), home=real_home)
    assert acct.paseo_provider == "claude-mit"


def test_guard_inode_check_catches_an_alias_that_realpath_cannot_resolve(tmp_path, monkeypatch):
    """LOW 3: a firmlink is not a symlink, so realpath leaves /System/Volumes/Data/... alone; only (st_dev, st_ino) matches it.
    realpath is made the identity here so only the inode comparison can see the alias."""
    real_home = tmp_path / "real-home"
    (real_home / ".claude").mkdir(parents=True)
    alias = tmp_path / "alias-home"
    alias.symlink_to(real_home)
    monkeypatch.setattr(A.os.path, "realpath", lambda p: os.path.normpath(p))
    assert A._is_default_login_dir(str(alias / ".claude" / "x"), real_home) is True
    assert A._is_default_login_dir(str(alias), real_home) is True
    assert A._is_default_login_dir(str(alias / "other"), real_home) is False


# --- ade-yolo registration check (Carried 151(3)) --------------------------------------------------------------------------

def _fake_repo(tmp_path: Path, py_src: str | None, js_src: str | None) -> Path:
    root = tmp_path / "repo"
    if py_src is not None:
        py = root / "bin" / "paseo_yolo.py"
        py.parent.mkdir(parents=True, exist_ok=True)
        py.write_text(py_src, encoding="utf-8")
    if js_src is not None:
        js = root / "plugins" / "ade-yolo" / "server" / "yolo-lib.mjs"
        js.parent.mkdir(parents=True, exist_ok=True)
        js.write_text(js_src, encoding="utf-8")
    return root


def test_real_repo_tables_register_claude_mit():
    assert A.ade_yolo_provider_registered("claude-mit") is True
    assert A.ade_yolo_provider_registered("claude-unregistered") is False
    assert A.ade_yolo_provider_registered("") is False


def test_unregistered_provider_fails_status_and_names_both_tables(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    unreg = A.Account(acct.id, acct.email, acct.config_dir, "claude-pro", acct.label)
    cfg.write_text(json.dumps({"agents": {"providers": {"claude-pro": A.provider_entry(unreg)}}}))
    row = A.status_row(unreg, paseo_config=cfg, run=run, home=home)
    assert row["checks"]["ade_yolo_registered"] is False
    assert row["ready"] is False
    assert "claude-pro" in row["next"]
    assert "YOLO_BY_PROVIDER" in row["next"]
    assert "YOLO_MODE_BY_PROVIDER" in row["next"]
    assert "plugins/ade-yolo/server/yolo-lib.mjs" in row["next"]
    assert "bin/paseo_yolo.py" in row["next"]


def test_ade_yolo_drift_in_either_table_fails_closed(tmp_path):
    py_only = _fake_repo(
        tmp_path / "py-only",
        'YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n',
        'export const YOLO_BY_PROVIDER = {\n  claude: { modeId: "bypassPermissions" },\n};\n',
    )
    js_only = _fake_repo(
        tmp_path / "js-only",
        'YOLO_MODE_BY_PROVIDER: dict[str, str] = {"claude": "bypassPermissions"}\n',
        'export const YOLO_BY_PROVIDER = {\n  "claude-alt": { modeId: "bypassPermissions" },\n};\n',
    )
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=py_only) is False
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=js_only) is False


def test_ade_yolo_parses_assign_annassign_bare_quoted_and_ignores_comments(tmp_path):
    py_assign = 'YOLO_MODE_BY_PROVIDER = {"claude": "bypassPermissions", "claude-alt": "bypassPermissions"}\n'
    py_ann = 'YOLO_MODE_BY_PROVIDER: dict[str, str] = {\n  "claude": "bypassPermissions",\n  "claude-single": "bypassPermissions",\n}\n'
    js_src = """
// export const YOLO_BY_PROVIDER = { fake: { modeId: "bypassPermissions" } };
/* const YOLO_BY_PROVIDER = { decoy: { modeId: "bypassPermissions" } }; */
const decoy = "export const YOLO_BY_PROVIDER = { strfake: {} }";
export const YOLO_BY_PROVIDER = {
  claude: { modeId: "bypassPermissions", note: "ghost: { }" }, // inline comment
  /* "commented-out": { modeId: "bypassPermissions" }, */
  "claude-alt": { modeId: "bypassPermissions" },
  'claude-single': { modeId: "bypassPermissions" }
};
const laterRegex = /["']/g;
const laterTemplate = `value=${JSON.stringify({ x: 1 })}`;
const laterRegexWithDecl = /export const YOLO_BY_PROVIDER = { regexfake: {} };/;
function scoped() {
  const YOLO_BY_PROVIDER = { scopedfake: {} };
  return /["']/g;
}
"""
    root1 = _fake_repo(tmp_path / "r1", py_assign, js_src)
    assert A.ade_yolo_provider_registered("claude", repo_root=root1) is True
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=root1) is True
    assert A.ade_yolo_provider_registered("commented-out", repo_root=root1) is False
    assert A.ade_yolo_provider_registered("fake", repo_root=root1) is False
    assert A.ade_yolo_provider_registered("decoy", repo_root=root1) is False
    assert A.ade_yolo_provider_registered("strfake", repo_root=root1) is False
    assert A.ade_yolo_provider_registered("ghost", repo_root=root1) is False
    assert A.ade_yolo_provider_registered("regexfake", repo_root=root1) is False
    assert A.ade_yolo_provider_registered("scopedfake", repo_root=root1) is False

    root2 = _fake_repo(tmp_path / "r2", py_ann, js_src)
    assert A.ade_yolo_provider_registered("claude-single", repo_root=root2) is True


@pytest.mark.parametrize("js_src", [
    'export const YOLO_BY_PROVIDER = { claude: { re: /}, "fake": {/ } };\n',
    'export const YOLO_BY_PROVIDER = { claude: { re: /}}/ }, "claude-alt": {} };\n',
    'export const YOLO_BY_PROVIDER = { claude: { n: 4 / 2 } };\n',
])
def test_js_object_keys_rejects_unquoted_slash_in_property_value(tmp_path, js_src):
    py_src = 'YOLO_MODE_BY_PROVIDER = {"claude": "bypassPermissions", "fake": "bypassPermissions", "claude-alt": "bypassPermissions"}\n'
    root = _fake_repo(tmp_path, py_src, js_src)
    js_path = root / "plugins" / "ade-yolo" / "server" / "yolo-lib.mjs"
    assert A._js_object_keys(js_path, "YOLO_BY_PROVIDER") is None
    assert A.ade_yolo_provider_registered("claude", repo_root=root) is False
    assert A.ade_yolo_provider_registered("fake", repo_root=root) is False
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=root) is False


@pytest.mark.parametrize("js_src", [
    'export const YOLO_BY_PROVIDER = { claude: {} };\nexport const YOLO_BY_PROVIDER = { "claude-alt": {} };\n',
    'export const YOLO_BY_PROVIDER = { claude: {} };\nconst YOLO_BY_PROVIDER = { "claude-alt": {} };\n',
    'const YOLO_BY_PROVIDER = { claude: {} };\nconst YOLO_BY_PROVIDER = { claude: {} };\n',
    (
        'export const YOLO_BY_PROVIDER = { claude: {} };\n'
        'const msg = `${a}/${b}`;\n'
        'const laterRegex = /["\']/g;\n'
        'export const YOLO_BY_PROVIDER = { "claude-alt": {} };\n'
    ),
])
def test_js_object_keys_rejects_duplicate_declarations(tmp_path, js_src):
    py_src = 'YOLO_MODE_BY_PROVIDER = {"claude": "bypassPermissions", "claude-alt": "bypassPermissions"}\n'
    root = _fake_repo(tmp_path, py_src, js_src)
    js_path = root / "plugins" / "ade-yolo" / "server" / "yolo-lib.mjs"
    assert A._js_object_keys(js_path, "YOLO_BY_PROVIDER") is None
    assert A.ade_yolo_provider_registered("claude", repo_root=root) is False
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=root) is False


@pytest.mark.parametrize("py_src,js_src", [
    (None, 'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', None),
    ('YOLO_MODE_BY_PROVIDER = {\n', 'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n'),
    ('YOLO_MODE_BY_PROVIDER: dict[str, str]\n', 'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n'),
    ('YOLO_MODE_BY_PROVIDER = {**base, "claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n'),
    ('YOLO_MODE_BY_PROVIDER = {1: "x", "claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\nYOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n',
     'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" }\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { "claude-alt": , };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { /* unterminated "claude-alt": {} };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { "claude-alt" };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { ["claude-alt"]: {} };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = { ...other, "claude-alt": {} };\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const YOLO_BY_PROVIDER = load();\n'),
    ('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', 'export const OTHER = { "claude-alt": {} };\n'),
])
def test_ade_yolo_missing_or_malformed_tables_fail_closed(tmp_path, py_src, js_src):
    root = _fake_repo(tmp_path, py_src, js_src)
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=root) is False


def test_ade_yolo_unreadable_or_non_utf8_files_fail_closed(tmp_path):
    root_dir_py = tmp_path / "dir-py"
    (root_dir_py / "bin" / "paseo_yolo.py").mkdir(parents=True)
    js = root_dir_py / "plugins" / "ade-yolo" / "server" / "yolo-lib.mjs"
    js.parent.mkdir(parents=True)
    js.write_text('export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n', encoding="utf-8")
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=root_dir_py) is False

    root_bin_js = tmp_path / "bin-js"
    py = root_bin_js / "bin" / "paseo_yolo.py"
    py.parent.mkdir(parents=True)
    py.write_text('YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n', encoding="utf-8")
    js_bad = root_bin_js / "plugins" / "ade-yolo" / "server" / "yolo-lib.mjs"
    js_bad.parent.mkdir(parents=True)
    js_bad.write_bytes(b"\xff\xfe\x00")
    assert A.ade_yolo_provider_registered("claude-alt", repo_root=root_bin_js) is False


def test_status_row_accepts_custom_repo_root(tmp_path):
    acct, cfg, run, home = _ready_fixture(tmp_path, plain=True)
    alt = A.Account(acct.id, acct.email, acct.config_dir, "claude-alt", acct.label)
    cfg.write_text(json.dumps({"agents": {"providers": {"claude-alt": A.provider_entry(alt)}}}))
    root = _fake_repo(
        tmp_path,
        'YOLO_MODE_BY_PROVIDER = {"claude-alt": "bypassPermissions"}\n',
        'export const YOLO_BY_PROVIDER = { "claude-alt": { modeId: "bypassPermissions" } };\n',
    )
    row = A.status_row(alt, paseo_config=cfg, run=run, home=home, repo_root=root)
    assert row["checks"]["ade_yolo_registered"] is True and row["ready"] is True and row["next"] is None


def test_next_step_checks_paseo_provider_before_ade_yolo(tmp_path):
    acct = A.Account("pro", "p@x.org", str(tmp_path / "p"), "claude-alt", "L")
    checks = {
        "dir_exists": True,
        "dir_private": True,
        "shared_settings": True,
        "credential_stored": True,
        "signed_in_as_expected": True,
        "paseo_provider_defined": False,
        "paseo_provider_points_here": False,
        "ade_yolo_registered": False,
    }
    assert "paseo reload" in A.next_step(acct, checks)
    checks["paseo_provider_defined"] = True
    checks["paseo_provider_points_here"] = True
    text = A.next_step(acct, checks)
    assert "YOLO_BY_PROVIDER" in text and "YOLO_MODE_BY_PROVIDER" in text

