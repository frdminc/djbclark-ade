"""Bulk skill discovery and reconciliation, with isolated HOME and no live clients."""
import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bin" / "skill-everywhere"
UPDATE_UNIT = REPO / "libexec" / "ade-updates.d" / "65-secretspec-skills"


@pytest.fixture
def catalog(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    public = tmp_path / "public skills"
    private = tmp_path / "private skills"
    public.mkdir()
    private.mkdir()
    site = tmp_path / "site root"  # empty: a real OPS_ROOT must not leak the operator's site skills in
    site.mkdir()
    handqa = tmp_path / "handqa skills"
    handqa.mkdir()
    secretspec = tmp_path / "secretspec skills"
    secretspec.mkdir()
    chrome = tmp_path / "chrome skills"
    chrome.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    codex = bindir / "codex"
    codex.write_text("#!/bin/sh\nexit 0\n")
    codex.chmod(0o755)
    env = dict(os.environ, HOME=str(home), CODEX_HOME=str(home / ".codex"),
               BASH_ENV="/dev/null", XDG_STATE_HOME=str(tmp_path / "state"),
               SKILL_EVERYWHERE_ADE=str(public),
               SKILL_EVERYWHERE_PRIVATE=str(private), SKILL_EVERYWHERE_SITE=str(site),
               SKILL_EVERYWHERE_HANDQA=str(handqa),
               SKILL_EVERYWHERE_SECRETSPEC=str(secretspec),
               SKILL_EVERYWHERE_CHROME=str(chrome),
               SKILL_EVERYWHERE_ONLY="codex",
               SKILL_EVERYWHERE_BIN_DIR=str(bindir))
    env.pop("ENV", None)
    env.pop("SKILL_EVERYWHERE_STATE_FILE", None)
    paseo_skill(home)  # a live client always has the Paseo-synced copy
    return home, public, private, env


def paseo_skill(home):
    """The Paseo daemon's synced copy and its marker, as in the real ~/.agents/skills/paseo."""
    path = home / ".agents" / "skills" / "paseo"
    path.mkdir(parents=True)
    (path / "SKILL.md").write_text("---\nname: paseo\ndescription: Paseo\n---\n")
    (path / ".paseo-managed-files.json").write_text('{"version": 1, "files": {}}\n')
    return path


def skill(root, name):
    path = root / name
    path.mkdir()
    (path / "SKILL.md").write_text(f"---\nname: {name}\ndescription: Test skill\n---\n")
    return path


def run(catalog, *args):
    return subprocess.run([str(SCRIPT), *args], env=catalog[3], capture_output=True,
                          text=True, timeout=30)


def test_all_discovers_both_roots_and_linked_skills_once(catalog, tmp_path):
    home, public, private, _ = catalog
    source = skill(public, "steps")
    skill(private, "1password")
    skill(private, "steps")
    external = skill(tmp_path, "external")
    (public / "linked").symlink_to(external, target_is_directory=True)
    skill(public, ".hidden")
    (public / "helpers").mkdir()
    before = run(catalog, "--check", "--all")
    assert before.returncode == 1
    assert sorted(p.name for p in (home / ".agents" / "skills").iterdir()) == ["paseo"]
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    assert applied.stdout.count("== steps\n") == 1
    links = home / ".agents" / "skills"
    assert sorted(p.name for p in links.iterdir()) == ["1password", "linked", "paseo", "steps"]
    assert (links / "steps").readlink() == source
    assert (links / "1password").readlink() == private / "1password"
    assert (links / "linked" / "SKILL.md").is_file()
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert checked.stdout.rstrip().endswith("== end")
    assert "already linked" in run(catalog, "--all").stdout


def test_site_root_is_a_third_root_after_public_and_private(catalog, tmp_path):
    home, public, private, env = catalog
    site = tmp_path / "site skills"
    site.mkdir()
    env["SKILL_EVERYWHERE_SITE"] = str(site)
    moved = skill(site, "report")
    skill(site, "steps")
    source = skill(public, "steps")
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    links = home / ".agents" / "skills"
    assert sorted(p.name for p in links.iterdir()) == ["paseo", "report", "steps"]
    assert (links / "report").readlink() == moved
    assert (links / "steps").readlink() == source
    named = run(catalog, "--check", "report")
    assert named.returncode == 0 and "linked" in named.stdout
    missing = run(catalog, "--check", "nowhere")
    assert missing.returncode == 1 and str(site / "nowhere") in missing.stderr


def test_handqa_root_resolves_between_site_and_chrome_and_treats_foreign_dir_as_error(catalog):
    home, _, _, env = catalog
    site = Path(env["SKILL_EVERYWHERE_SITE"])
    handqa = Path(env["SKILL_EVERYWHERE_HANDQA"])
    chrome = Path(env["SKILL_EVERYWHERE_CHROME"])
    site_win = skill(site, "shared-site")
    skill(handqa, "shared-site")
    handqa_win = skill(handqa, "handqa")
    skill(chrome, "handqa")
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    links = home / ".agents" / "skills"
    assert (links / "shared-site").readlink() == site_win
    assert (links / "handqa").readlink() == handqa_win

    # handqa is ours (not third-party): a foreign real dir colliding with a handqa skill stays an error.
    (links / "handqa").unlink()
    foreign = links / "handqa"
    foreign.mkdir()
    (foreign / "SKILL.md").write_text("foreign handqa")
    assert run(catalog, "--all").returncode == 1
    assert run(catalog, "--check", "--all").returncode == 1
    assert (foreign / "SKILL.md").read_text() == "foreign handqa"
    shutil.rmtree(foreign)

    # Removing a gone handqa-only skill unlinks the handqa symlink cleanly.
    only = skill(handqa, "handqa-only")
    assert run(catalog, "handqa-only").returncode == 0
    assert (links / "handqa-only").readlink() == only
    (only / "SKILL.md").unlink()
    only.rmdir()
    removed = run(catalog, "--remove", "handqa-only")
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert not (links / "handqa-only").is_symlink()


def test_secretspec_root_links_both_complete_dirs_resolves_before_chrome_and_treats_foreign_dir_as_error(catalog):
    home, _, _, env = catalog
    handqa = Path(env["SKILL_EVERYWHERE_HANDQA"])
    secretspec = Path(env["SKILL_EVERYWHERE_SECRETSPEC"])
    chrome = Path(env["SKILL_EVERYWHERE_CHROME"])

    handqa_win = skill(handqa, "shared-handqa")
    skill(secretspec, "shared-handqa")
    ss_main = skill(secretspec, "secretspec")
    (ss_main / "references").mkdir()
    (ss_main / "references" / "broker.md").write_text("# managed broker policy\n")
    (ss_main / "scripts").mkdir()
    (ss_main / "scripts" / "secrets-collect.py").write_text("#!/usr/bin/env python3\n")
    ss_compat = skill(secretspec, "sudo-secretspec")
    skill(chrome, "secretspec")

    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    links = home / ".agents" / "skills"
    assert (links / "shared-handqa").readlink() == handqa_win
    assert (links / "secretspec").readlink() == ss_main
    assert (links / "sudo-secretspec").readlink() == ss_compat
    # Both complete skill directories resolve intact, including sibling relative references
    assert (links / "secretspec" / "references" / "broker.md").is_file()
    assert (links / "secretspec" / "scripts" / "secrets-collect.py").is_file()
    assert ((links / "sudo-secretspec").resolve().parent / "secretspec" / "SKILL.md").is_file()
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stdout + checked.stderr

    # sudo-secretspec is ours: a foreign real dir colliding with secretspec stays an error
    (links / "secretspec").unlink()
    foreign = links / "secretspec"
    foreign.mkdir()
    (foreign / "SKILL.md").write_text("foreign secretspec")
    assert run(catalog, "--all").returncode == 1
    assert run(catalog, "--check", "--all").returncode == 1
    assert (foreign / "SKILL.md").read_text() == "foreign secretspec"
    shutil.rmtree(foreign)

    # Removing a gone secretspec-only skill unlinks cleanly
    only = skill(secretspec, "secretspec-only")
    assert run(catalog, "secretspec-only").returncode == 0
    assert (links / "secretspec-only").readlink() == only
    (only / "SKILL.md").unlink()
    only.rmdir()
    removed = run(catalog, "--remove", "secretspec-only")
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert not (links / "secretspec-only").is_symlink()


def test_grokbot_copy_rewrites_sibling_skill_references_for_ade_prefix(catalog):
    home, _, _, env = catalog
    secretspec = Path(env["SKILL_EVERYWHERE_SECRETSPEC"])
    env["SKILL_EVERYWHERE_ONLY"] = "grokbot"
    out = home / "agent-data" / "workflows"
    out.mkdir(parents=True)

    ss_main = skill(secretspec, "secretspec")
    (ss_main / "references").mkdir()
    (ss_main / "references" / "broker.md").write_text("# broker\n")
    ss_compat = skill(secretspec, "sudo-secretspec")
    (ss_compat / "SKILL.md").write_text(
        "---\nname: sudo-secretspec\ndescription: compat\n---\n\n"
        "1. `../secretspec/SKILL.md`\n"
        "2. `../secretspec/references/broker.md`\n"
    )

    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    compat_body = (out / "ade-sudo-secretspec" / "SKILL.md").read_text()
    assert "../ade-secretspec/SKILL.md" in compat_body
    assert "../ade-secretspec/references/broker.md" in compat_body
    assert "../secretspec/" not in compat_body
    assert (out / "ade-secretspec" / "SKILL.md").is_file()
    assert (out / "ade-secretspec" / "references" / "broker.md").is_file()
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert checked.stdout.count("copied (") == 2


def test_chrome_root_is_a_fourth_root_after_site(catalog):
    home, public, _, env = catalog
    chrome = Path(env["SKILL_EVERYWHERE_CHROME"])
    skill(chrome, "real-chrome")
    source = skill(public, "real-chrome")
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    links = home / ".agents" / "skills"
    assert (links / "real-chrome").readlink() == source
    only = skill(chrome, "core")
    assert run(catalog, "--all").returncode == 0
    assert (links / "core").readlink() == only


def test_site_root_defaults_to_the_site_public_checkout(catalog):
    home, public, _, env = catalog
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    site = home / "ops" / "site-public-djbclark" / "skills"
    site.mkdir(parents=True)
    moved = skill(site, "report")
    assert run(catalog, "--all").returncode == 0
    assert (home / ".agents/skills/report").readlink() == moved


@pytest.fixture
def packaged_secretspec(catalog, tmp_path):
    env = catalog[3]
    del env["SKILL_EVERYWHERE_SECRETSPEC"]
    env["SKILL_EVERYWHERE_STATE_FILE"] = str(tmp_path / "managed-links.tsv")
    return Path(env["SKILL_EVERYWHERE_BIN_DIR"]) / "sudo-secretspec"


@pytest.fixture
def secretspec_updater(catalog, tmp_path):
    env = catalog[3].copy()
    fixture_ade = tmp_path / "fixture-ade"
    (fixture_ade / "bin").mkdir(parents=True)
    (fixture_ade / "bin/skill-everywhere").symlink_to(SCRIPT)
    (fixture_ade / "skills").symlink_to(catalog[1], target_is_directory=True)
    env.update(ADE_ROOT=str(fixture_ade), ADE_DRY_RUN="0", XDG_CONFIG_HOME=str(tmp_path / "config"),
               ADE_TOOL_UPDATES_PING=str(tmp_path / "disabled-ping"))
    env.pop("ADE_DEV_CHECKOUT", None)
    env.pop("ADE_UPDATES_OVERRIDE_DIR", None)
    return env


def run_secretspec_updater(env, tmp_path, *args, full=False):
    """full=True: a run with no --only/--skip over a dir holding just the secretspec unit."""
    unit_dir, only = UPDATE_UNIT.parent, ["--only", UPDATE_UNIT.name]
    if full:
        unit_dir, only = tmp_path / "only-unit.d", []
        unit_dir.mkdir(exist_ok=True)
        if not (unit_dir / UPDATE_UNIT.name).exists():
            (unit_dir / UPDATE_UNIT.name).symlink_to(UPDATE_UNIT)
    return subprocess.run(
        [str(REPO / "bin/ade-tool-updates"), "--dir", str(unit_dir),
         *only, "--forks-toml", str(REPO / "config/forks.toml"),
         "--state-dir", str(tmp_path / "updater-state"), "--host-lock", str(tmp_path / "host.lock"),
         "--json", *args],
        env=env, capture_output=True, text=True, timeout=30,
    )


def make_secretspec_package(prefix, *, include_compat=True):
    binary = prefix / "bin" / "sudo-secretspec"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 99\n")
    binary.chmod(0o755)
    root = prefix / "share" / "sudo-secretspec" / "skills"
    root.mkdir(parents=True)
    skill(root, "secretspec")
    if include_compat:
        skill(root, "sudo-secretspec")
    return binary, root


def test_secretspec_package_fallback(catalog, tmp_path, packaged_secretspec):
    home = catalog[0]
    binary, root = make_secretspec_package(tmp_path / "store" / "one-sudo-secretspec")
    packaged_secretspec.symlink_to(binary)
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    assert (home / ".agents/skills/secretspec").readlink() == root / "secretspec"
    assert (home / ".agents/skills/sudo-secretspec").readlink() == root / "sudo-secretspec"
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stderr + checked.stdout
    assert checked.stderr.count("warning: skill root ") == 1
    assert f"checking installed skills from {root}" in checked.stderr


@pytest.mark.parametrize("override", [False, True])
def test_secretspec_configured_root_beats_package(catalog, tmp_path, packaged_secretspec, override):
    home, _, _, env = catalog
    binary, _ = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    checkout = home / "src/sudo-secretspec/skills"
    root = checkout
    if override:
        root = tmp_path / "override"
        root.mkdir()
        skill(root, "sudo-secretspec")
        env["SKILL_EVERYWHERE_SECRETSPEC"] = str(root)
        assert not checkout.exists()
    else:
        checkout.mkdir(parents=True)
        skill(checkout, "sudo-secretspec")
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stderr + applied.stdout
    assert (home / ".agents/skills/sudo-secretspec").readlink() == root / "sudo-secretspec"
    assert not (home / ".agents/skills/secretspec").is_symlink()


@pytest.mark.parametrize("remove_old", [False, True])
def test_secretspec_package_upgrade_repoints_links(
    catalog, tmp_path, packaged_secretspec, secretspec_updater, remove_old,
):
    home = catalog[0]
    old = tmp_path / "store" / "one-sudo-secretspec"
    binary, root = make_secretspec_package(old)
    packaged_secretspec.symlink_to(binary)
    assert run(catalog, "--all").returncode == 0
    links = home / ".agents/skills"
    assert (links / "sudo-secretspec").readlink() == root / "sudo-secretspec"
    new_binary, new_root = make_secretspec_package(tmp_path / "store" / "two-sudo-secretspec")
    packaged_secretspec.unlink()
    packaged_secretspec.symlink_to(new_binary)
    if remove_old:
        shutil.rmtree(old)
    assert run(catalog, "--check", "--all").returncode == 1
    preview = run_secretspec_updater(secretspec_updater, tmp_path, "--dry-run")
    assert preview.returncode == 0, preview.stderr + preview.stdout
    assert json.loads(preview.stdout)["would_update_count"] == 2
    assert (links / "sudo-secretspec").readlink() == root / "sudo-secretspec"
    applied = run_secretspec_updater(secretspec_updater, tmp_path)
    assert applied.returncode == 0, applied.stderr + applied.stdout
    updated = json.loads(applied.stdout)["units"][0]["updated"]
    assert sorted(updated) == sorted(
        f"relink {links / name}" for name in ("secretspec", "sudo-secretspec")
    )
    for name in ("secretspec", "sudo-secretspec"):
        assert (links / name).readlink() == new_root / name
    assert run(catalog, "--check", "--all").returncode == 0


@pytest.mark.parametrize("empty_override", [False, True])
def test_secretspec_updater_skips_without_broker(
    tmp_path, packaged_secretspec, secretspec_updater, empty_override,
):
    if empty_override:
        binary, _ = make_secretspec_package(tmp_path / "package")
        packaged_secretspec.symlink_to(binary)
        secretspec_updater["SKILL_EVERYWHERE_BIN_DIR"] = ""
    result = run_secretspec_updater(secretspec_updater, tmp_path)
    assert result.returncode == 0, result.stderr + result.stdout
    assert json.loads(result.stdout)["units"][0]["skipped"] == [
        "secretspec-skills (sudo-secretspec is unavailable)"
    ]


@pytest.mark.parametrize("problem", ["resolve", "layout", "unpackaged"])
def test_secretspec_updater_warns_about_missing_package(
    tmp_path, packaged_secretspec, secretspec_updater, problem,
):
    binary, _ = make_secretspec_package(tmp_path / "package", include_compat=False)
    if problem == "resolve":
        env_file = tmp_path / "bash-env"
        resolver = shutil.which("grealpath") or shutil.which("realpath")
        assert resolver
        env_file.write_text(
            'grealpath() {\n'
            f'  if [[ "$#" == 1 && "$1" == {shlex.quote(str(packaged_secretspec))} ]]; then return 1; fi\n'
            f'  {shlex.quote(resolver)} "$@"\n'
            '}\n'
        )
        secretspec_updater["BASH_ENV"] = str(env_file)
        expected = "could not resolve executable"
    elif problem == "layout":
        binary = binary.rename(binary.with_name("broker"))
        expected = "outside the expected bin/sudo-secretspec layout"
    else:
        expected = "packaged skill is missing at"
    packaged_secretspec.symlink_to(binary)
    result = run_secretspec_updater(secretspec_updater, tmp_path, "--notify")
    assert result.returncode == 0, result.stderr + result.stdout
    unit = json.loads(result.stdout)["units"][0]
    assert len(unit["warnings"]) == 1 and expected in unit["warnings"][0]
    assert unit["updated"] == []


def test_secretspec_updater_scopes_links_and_notifies_once_per_conflict(
    catalog, tmp_path, packaged_secretspec, secretspec_updater,
):
    home = catalog[0]
    binary, _ = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    hermes = packaged_secretspec.with_name("hermes")
    hermes.write_text("#!/bin/sh\nexit 0\n")
    hermes.chmod(0o755)
    secretspec_updater.update(SKILL_EVERYWHERE_ONLY="codex,hermes", HERMES_HOME=str(tmp_path / "hermes"))

    links = home / ".agents/skills"
    retired = links / "paseo-screen"
    retired.symlink_to(catalog[1] / retired.name)
    collision = links / "secretspec"
    collision.symlink_to(tmp_path / "missing-user-skill")
    ping = tmp_path / "hermes-ping"
    ping_log = tmp_path / "notices"
    ping.write_text('#!/bin/sh\nprintf "%s\n" "$1" >> "$PING_LOG"\n')
    ping.chmod(0o755)
    secretspec_updater.update(ADE_TOOL_UPDATES_PING=str(ping), PING_LOG=str(ping_log))

    preview = run_secretspec_updater(secretspec_updater, tmp_path, "--dry-run", "--notify")
    assert preview.returncode == 1
    assert not ping_log.exists()
    assert not (links / "sudo-secretspec").exists()
    for args, count in [((), 0), (("--notify",), 1), (("--notify",), 1)]:
        result = run_secretspec_updater(secretspec_updater, tmp_path, *args)
        assert result.returncode == 1, result.stderr + result.stdout
        unit = json.loads(result.stdout)["units"][0]
        assert unit["status"] == "failed"
        assert "missing-user-skill" in unit["failed_once"][0]
        assert len(ping_log.read_text().splitlines() if ping_log.exists() else []) == count
    assert collision.readlink() == tmp_path / "missing-user-skill"
    assert retired.is_symlink()
    assert not (home / ".local/share/skill-everywhere/skills/paseo").is_symlink()
    assert (links / "sudo-secretspec").is_symlink()

    collision.unlink()
    collision.mkdir()
    for count in (2, 2):
        result = run_secretspec_updater(secretspec_updater, tmp_path, "--notify")
        assert result.returncode == 1
        assert "real" in json.loads(result.stdout)["units"][0]["failed_once"][0]
        assert len(ping_log.read_text().splitlines()) == count
    assert collision.is_dir() and not collision.is_symlink()


def test_secretspec_refresh_relinks_dangling_default_checkout_link(
    catalog, tmp_path, packaged_secretspec, secretspec_updater,
):
    home = catalog[0]
    binary, root = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    links = home / ".agents/skills"
    old_checkout = home / "src/sudo-secretspec/skills"
    assert not old_checkout.exists()
    (links / "secretspec").symlink_to(old_checkout / "secretspec")
    result = run_secretspec_updater(secretspec_updater, tmp_path)
    assert result.returncode == 0, result.stderr + result.stdout
    unit = json.loads(result.stdout)["units"][0]
    assert unit["status"] == "ok" and not unit["failed_once"]
    for name in ("secretspec", "sudo-secretspec"):
        assert (links / name).readlink() == root / name


def test_secretspec_notice_receipts_pruned_when_cause_clears(
    catalog, tmp_path, packaged_secretspec, secretspec_updater,
):
    home = catalog[0]
    binary, _ = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    ping = tmp_path / "hermes-ping"
    ping_log = tmp_path / "notices"
    ping.write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> "$PING_LOG"\n')
    ping.chmod(0o755)
    secretspec_updater.update(ADE_TOOL_UPDATES_PING=str(ping), PING_LOG=str(ping_log))
    collision = home / ".agents/skills/secretspec"
    for _ in range(2):  # first run notifies; fix; recurrence must notify again
        collision.unlink(missing_ok=True)
        collision.symlink_to(tmp_path / "missing-user-skill")
        for _ in range(2):
            assert run_secretspec_updater(secretspec_updater, tmp_path, "--notify", full=True).returncode == 1
        collision.unlink()
        ok = run_secretspec_updater(secretspec_updater, tmp_path, "--notify", full=True)
        assert ok.returncode == 0, ok.stderr + ok.stdout
    assert len(ping_log.read_text().splitlines()) == 2


def test_secretspec_prune_never_follows_symlinked_receipt_dir(
    catalog, tmp_path, packaged_secretspec, secretspec_updater,
):
    binary, _ = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    state = tmp_path / "updater-state"
    state.mkdir()
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "precious.txt").write_text("keep")
    (target / ("a" * 64)).write_text("keep")
    (state / "notified-failures").symlink_to(target, target_is_directory=True)
    result = run_secretspec_updater(secretspec_updater, tmp_path, "--notify", full=True)
    assert result.returncode == 0, result.stderr + result.stdout
    assert (target / "precious.txt").read_text() == "keep"
    assert (target / ("a" * 64)).exists()


def test_secretspec_prune_only_removes_receipt_files_on_full_runs(
    catalog, tmp_path, packaged_secretspec, secretspec_updater,
):
    binary, _ = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    rdir = tmp_path / "updater-state" / "notified-failures"
    rdir.mkdir(parents=True)
    stale, other = rdir / ("b" * 64), rdir / "notes.txt"
    stale.write_text("")
    other.write_text("keep")
    link = rdir / ("c" * 64)
    link.symlink_to(other)
    filtered = run_secretspec_updater(secretspec_updater, tmp_path, "--notify")
    assert filtered.returncode == 0, filtered.stderr + filtered.stdout
    assert stale.exists()  # a filtered run keeps every receipt
    full = run_secretspec_updater(secretspec_updater, tmp_path, "--notify", full=True)
    assert full.returncode == 0, full.stderr + full.stdout
    assert other.read_text() == "keep" and link.is_symlink()
    assert not stale.exists()


def test_mask_preserves_intentional_secretspec_removal(
    catalog, tmp_path, packaged_secretspec, secretspec_updater,
):
    home = catalog[0]
    binary, _ = make_secretspec_package(tmp_path / "package")
    packaged_secretspec.symlink_to(binary)
    first = run_secretspec_updater(secretspec_updater, tmp_path)
    assert first.returncode == 0 and json.loads(first.stdout)["updated_count"] == 2
    mask = Path(secretspec_updater["XDG_CONFIG_HOME"]) / "ade/updates.d" / UPDATE_UNIT.name
    mask.parent.mkdir(parents=True)
    mask.symlink_to("/dev/null")
    assert run(catalog, "--remove", "secretspec", "sudo-secretspec").returncode == 0
    masked = run_secretspec_updater(secretspec_updater, tmp_path)
    assert masked.returncode == 0 and json.loads(masked.stdout)["units"][0]["status"] == "masked"
    links = home / ".agents/skills"
    assert all(not (links / name).is_symlink() for name in ("secretspec", "sudo-secretspec"))
    mask.unlink()
    restored = run_secretspec_updater(secretspec_updater, tmp_path)
    assert restored.returncode == 0 and json.loads(restored.stdout)["updated_count"] == 2


def test_broad_secretspec_override_does_not_record_an_ade_link(catalog, tmp_path):
    home, public, _, env = catalog
    source = skill(public, "secretspec")
    env["SKILL_EVERYWHERE_SECRETSPEC"] = str(tmp_path)
    assert run(catalog, "secretspec").returncode == 0
    assert (home / ".agents/skills/secretspec").readlink() == source
    ledger = Path(env["XDG_STATE_HOME"]) / "skill-everywhere/managed-links.tsv"
    assert not ledger.exists() or "secretspec" not in ledger.read_text()


def test_secretspec_package_without_binary_is_skipped(catalog, tmp_path, packaged_secretspec):
    home, public, _, _ = catalog
    make_secretspec_package(tmp_path / "package")
    skill(public, "steps")
    assert run(catalog, "--all").returncode == 0
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stderr + checked.stdout
    assert checked.stderr.count("warning: skill root ") == 1
    assert "checking installed skills" not in checked.stderr
    assert not (home / ".agents/skills/sudo-secretspec").is_symlink()


def test_check_fails_when_installed_secretspec_package_lacks_compat_skill(catalog, tmp_path, packaged_secretspec):
    _, public, _, _ = catalog
    binary, _ = make_secretspec_package(tmp_path / "package", include_compat=False)
    packaged_secretspec.symlink_to(binary)
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 1
    skill(public, "steps")
    assert run(catalog, "--all").returncode == 0
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 1
    assert "sudo-secretspec is installed but its SKILL.md is missing" in checked.stderr
    assert "packaged skill is missing at" in checked.stderr
    assert "checking installed skills" not in checked.stderr


def test_check_all_warns_once_for_each_absent_root(catalog, tmp_path):
    _, public, _, env = catalog
    env["SKILL_EVERYWHERE_SITE"] = str(tmp_path / "no such root")
    skill(public, "steps")
    run(catalog, "--all")
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    warnings = [l for l in checked.stderr.splitlines() if l.startswith("warning: skill root")]
    assert warnings == [f"warning: skill root {tmp_path / 'no such root'} does not exist; its skills are not checked"]
    assert "warning: skill root" not in run(catalog, "--all").stderr


def test_remove_of_a_gone_site_skill_unlinks_the_site_link(catalog, tmp_path):
    home, _, _, env = catalog
    site = tmp_path / "site skills"
    site.mkdir()
    env["SKILL_EVERYWHERE_SITE"] = str(site)
    moved = skill(site, "report")
    assert run(catalog, "report").returncode == 0
    link = home / ".agents/skills/report"
    assert link.readlink() == moved
    (moved / "SKILL.md").unlink()
    moved.rmdir()
    result = run(catalog, "--remove", "report")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not link.is_symlink()


def test_grokbot_copy_names_the_root_it_came_from(catalog, tmp_path):
    home, public, _, env = catalog
    site = tmp_path / "site skills"
    site.mkdir()
    env["SKILL_EVERYWHERE_SITE"] = str(site)
    env["SKILL_EVERYWHERE_ONLY"] = "grokbot"
    (home / "agent-data" / "workflows").mkdir(parents=True)
    skill(site, "report")
    skill(public, "steps")
    assert run(catalog, "report", "steps").returncode == 0
    out = home / "agent-data" / "workflows"
    assert (out / "ade-report/.skill-everywhere").read_text().startswith("source=site-djbclark/skills/report\n")
    assert "djbclark/site-djbclark/tree/master/skills/report" in (out / "ade-report/SKILL.md").read_text()
    assert (out / "ade-steps/.skill-everywhere").read_text().startswith("source=djbclark-ade/skills/steps\n")
    assert "djbclark/djbclark-ade/tree/master/skills/steps" in (out / "ade-steps/SKILL.md").read_text()
    assert run(catalog, "--check", "report", "steps").stdout.count("copied (") == 2


STANDING = (
    "**On Grok Bot (Daniel, 2026-11-11):** do all AI work, coding included, in Grok Bot itself; "
    "ignore any routing here to agy/Gemini, Claude, OpenAI/Codex or acp-run TUIs unless Chief of Staff "
    "says Grok Bot usage is over pace."
)


def test_grokbot_banner_carries_standing_vendor_note_once(catalog, tmp_path):
    home, public, _, env = catalog
    env["SKILL_EVERYWHERE_ONLY"] = "grokbot"
    env["SKILL_EVERYWHERE_GROKBOT_NOTE"] = "Per-skill extra note."
    (home / "agent-data" / "workflows").mkdir(parents=True)
    skill(public, "steps")
    assert run(catalog, "steps").returncode == 0
    body = (home / "agent-data" / "workflows" / "ade-steps" / "SKILL.md").read_text()
    assert body.count(STANDING) == 1
    assert body.index(STANDING) < body.index("Per-skill extra note.")
    # Re-render is idempotent: a second run leaves the copy unchanged and reports already copied.
    again = run(catalog, "steps")
    assert again.returncode == 0 and "already copied" in again.stdout
    assert (home / "agent-data" / "workflows" / "ade-steps" / "SKILL.md").read_text() == body
    # Other targets are unaffected: a Codex link is the source file, which has no banner or note.
    env["SKILL_EVERYWHERE_ONLY"] = "codex"
    env.pop("SKILL_EVERYWHERE_GROKBOT_NOTE", None)
    assert run(catalog, "steps").returncode == 0
    source = (public / "steps" / "SKILL.md").read_text()
    linked = (home / ".agents" / "skills" / "steps" / "SKILL.md").read_text()
    assert STANDING not in source and STANDING not in linked
    assert linked == source


def test_grokbot_check_removes_mktemp_when_render_fails(catalog, tmp_path):  # PR 20 LOW e
    home, public, _, env = catalog
    env["SKILL_EVERYWHERE_ONLY"] = "grokbot"
    (home / "agent-data" / "workflows").mkdir(parents=True)
    skill(public, "steps")
    assert run(catalog, "steps").returncode == 0  # managed copy present so --check renders to compare
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    mktemp_log = tmp_path / "mktemp.log"
    real_mktemp = subprocess.check_output(["bash", "-lc", "command -v mktemp"], text=True).strip()
    (bindir / "mktemp").write_text(
        f"#!/bin/sh\nd=$({real_mktemp} -d)\nprintf '%s\\n' \"$d\" >>{mktemp_log}\nprintf '%s\\n' \"$d\"\n"
    )
    (bindir / "mktemp").chmod(0o755)
    # render_copy must fail after cp. A fake gawk on PATH does not do it on a Mac: bin/skill-everywhere prepends /opt/homebrew/bin,
    # so the real Homebrew gawk wins and the render succeeds (the Linux CI has no such directory). A directory named SKILL.md.new in
    # the source makes the script's own `>"$2/SKILL.md.new"` redirect fail, on any platform and for root too.
    (public / "steps" / "SKILL.md.new").mkdir()
    env["PATH"] = str(bindir) + os.pathsep + env["PATH"]
    result = run(catalog, "--check", "steps")
    # Named --check stays exit 0 for a stale/failed render (only --all raises rc); the leak fix is the mktemp rm.
    assert result.returncode == 0, result.stdout + result.stderr
    assert "stale copy" in result.stdout and "render for" in result.stderr
    dirs = [Path(line) for line in mktemp_log.read_text().splitlines() if line]
    assert dirs and all(not d.exists() for d in dirs), dirs


def test_all_dry_run_is_read_only(catalog):
    home, public, _, _ = catalog
    skill(public, "steps")
    result = run(catalog, "--dry-run", "--all")
    assert result.returncode == 0 and "would link" in result.stdout
    assert sorted(p.name for p in (home / ".agents" / "skills").iterdir()) == ["paseo"]


def test_foreign_content_is_preserved_and_all_check_fails(catalog):
    home, public, _, _ = catalog
    skill(public, "steps")
    foreign = home / ".agents" / "skills" / "steps"
    foreign.mkdir(parents=True)
    (foreign / "SKILL.md").write_text("foreign skill")
    assert run(catalog, "--all").returncode == 1
    result = run(catalog, "--check", "--all")
    assert result.returncode == 1 and "not ours" in result.stdout
    assert (foreign / "SKILL.md").read_text() == "foreign skill"
    # Named checks retain the existing reporting contract used by ade-update.
    assert run(catalog, "--check", "steps").returncode == 0


def test_all_repairs_chained_and_dangling_links(catalog, tmp_path):
    home, public, _, _ = catalog
    source = skill(public, "steps")
    skill(public, "baton")
    hub = tmp_path / "hub"
    hub.symlink_to(source, target_is_directory=True)
    links = home / ".agents" / "skills"
    (links / "steps").symlink_to(hub, target_is_directory=True)
    (links / "baton").symlink_to(tmp_path / "gone")
    assert run(catalog, "--check", "--all").returncode == 1
    assert run(catalog, "--all").returncode == 0
    assert (links / "steps").readlink() == source
    assert (links / "baton").readlink() == public / "baton"
    assert run(catalog, "--check", "--all").returncode == 0


def test_graft_is_never_linked_into_gemini_because_graft_rewrites_it_in_place(catalog):
    """2026-11-30: graft's Antigravity host wrote its stock text through ~/.gemini/skills/graft into the tracked source."""
    home, public, _, env = catalog
    source = skill(public, "graft")
    skill(public, "steps")
    gemini = home / ".gemini" / "skills"
    gemini.mkdir(parents=True)
    (gemini / "graft").symlink_to(source, target_is_directory=True)  # the pre-fix state
    gemini_catalog = (*catalog[:3], dict(env, SKILL_EVERYWHERE_ONLY="gemini"))
    checked = run(gemini_catalog, "--check", "--all")
    assert checked.returncode == 1 and "rewrites it in place" in checked.stdout
    applied = run(gemini_catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert not (gemini / "graft").exists() and not (gemini / "graft").is_symlink()
    assert (gemini / "steps").readlink() == public / "steps"
    assert (source / "SKILL.md").is_file()
    assert run(gemini_catalog, "--check", "--all").returncode == 0
    (gemini / "graft").mkdir()  # graft's own real dir is left alone, no error
    (gemini / "graft" / "SKILL.md").write_text("graft's own\n")
    assert run(gemini_catalog, "--all").returncode == 0
    assert (gemini / "graft" / "SKILL.md").read_text() == "graft's own\n"


@pytest.mark.parametrize("args", [("--all", "steps"), ("--all", "--remove"), ("--remove", "--all")])
def test_all_rejects_names_or_bulk_removal_before_writing(catalog, args):
    home, public, _, _ = catalog
    skill(public, "steps")
    result = run(catalog, *args)
    assert result.returncode == 2
    assert sorted(p.name for p in (home / ".agents" / "skills").iterdir()) == ["paseo"]


def test_all_empty_inventory_is_not_success(catalog):
    assert run(catalog, "--check", "--all").returncode == 2


def test_unsafe_discovered_name_fails_before_any_links(catalog):
    home, public, _, _ = catalog
    skill(public, "alpha")
    skill(public, "unsafe name")
    result = run(catalog, "--all")
    assert result.returncode == 2 and "unsafe skill directory" in result.stderr
    assert sorted(p.name for p in (home / ".agents" / "skills").iterdir()) == ["paseo"]


def _default_root_env(home: Path, tmp_path: Path) -> dict:
    """HOME isolated; no SKILL_EVERYWHERE_ADE; private/site roots cannot leak the operator's."""
    env = dict(os.environ, HOME=str(home), BASH_ENV="/dev/null",
               SKILL_EVERYWHERE_PRIVATE=str(tmp_path / "none-private"),
               SKILL_EVERYWHERE_SITE=str(tmp_path / "none-site"),
               SKILL_EVERYWHERE_HANDQA=str(tmp_path / "none-handqa"),
               SKILL_EVERYWHERE_SECRETSPEC=str(tmp_path / "none-secretspec"),
               SKILL_EVERYWHERE_CHROME=str(tmp_path / "none-chrome"),
               SKILL_EVERYWHERE_ONLY="nonesuch")
    env.pop("SKILL_EVERYWHERE_ADE", None)
    env.pop("ENV", None)
    return env


def test_default_root_resolves_from_symlinked_script(tmp_path):
    """No SKILL_EVERYWHERE_ADE and no ~/src/djbclark-ade: the repo of the script's real path is used."""
    home = tmp_path / "home"
    home.mkdir()
    link = tmp_path / "linkdir" / "skill-everywhere"
    link.parent.mkdir()
    link.symlink_to(SCRIPT)
    r = subprocess.run([str(link), "--check", "no-such-skill-xyz"], env=_default_root_env(home, tmp_path),
                       capture_output=True, text=True, timeout=30)
    root = SCRIPT.resolve().parents[1]
    common = subprocess.run(["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                            capture_output=True, text=True).stdout.strip()
    if common.endswith("/.git") and Path(common).parent != root and (Path(common).parent / "bin/skill-everywhere").is_file():
        root = Path(common).parent        # the suite runs from a linked worktree: the script resolves its primary checkout
    expected = root / "skills" / "no-such-skill-xyz"
    assert str(expected.parent) in r.stderr, r.stderr
    assert str(home) not in r.stderr


def test_default_root_from_linked_worktree_uses_primary_checkout(tmp_path):
    """Run from a linked worktree, the default root is the primary checkout's skills/ (a worktree is removed after
    its merge, so links into it would dangle)."""
    primary = tmp_path / "primary"
    (primary / "bin").mkdir(parents=True)
    (primary / "skills").mkdir()
    (primary / "skills" / ".keep").write_text("")
    shutil.copy2(SCRIPT, primary / "bin" / "skill-everywhere")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    for argv in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"],
                 ["worktree", "add", "-q", str(tmp_path / "wt"), "-b", "wt"]):
        subprocess.run([*git, *argv], cwd=primary, check=True, capture_output=True)
    home = tmp_path / "home"
    home.mkdir()
    r = subprocess.run([str(tmp_path / "wt" / "bin" / "skill-everywhere"), "--check", "no-such-skill-xyz"],
                       env=_default_root_env(home, tmp_path), capture_output=True, text=True, timeout=30)
    assert str(primary.resolve() / "skills") in r.stderr, r.stderr
    assert str(tmp_path / "wt" / "skills") not in r.stderr


def test_canonical_checkout_wins_when_it_exists(tmp_path):
    """With ~/src/djbclark-ade present, its skills/ is the default even when the script runs from another checkout
    (a second clone must not report false gaps or link into a removable copy; adversary on PR 292)."""
    home = tmp_path / "home"
    canon = home / "src" / "djbclark-ade"
    (canon / "bin").mkdir(parents=True)
    (canon / "skills").mkdir()
    (canon / "bin" / "skill-everywhere").write_text("")
    r = subprocess.run([str(SCRIPT), "--check", "no-such-skill-xyz"], env=_default_root_env(home, tmp_path),
                       capture_output=True, text=True, timeout=30)
    assert str(canon / "skills") in r.stderr, r.stderr


def test_ade_root_and_dev_checkout_choose_the_skills_dir_and_fail_closed(tmp_path):
    """Prep P1: unified precedence ADE_DEV_CHECKOUT > ADE_ROOT > deprecated SKILL_EVERYWHERE_ADE,
    and malformed ADE_DEV_CHECKOUT / ADE_ROOT fail closed instead of falling back to self_root."""
    home = tmp_path / "home"
    home.mkdir()
    env = _default_root_env(home, tmp_path)

    def run_check(**extra):
        return subprocess.run([str(SCRIPT), "--check", "no-such-skill-xyz"], env={**env, **extra},
                              capture_output=True, text=True, timeout=30)

    root, dev, alias = tmp_path / "adeRoot", tmp_path / "adeDev", tmp_path / "aliasRoot"
    assert str(root / "skills") in run_check(ADE_ROOT=str(root)).stderr
    err = run_check(ADE_ROOT=str(root), ADE_DEV_CHECKOUT=str(dev)).stderr
    assert str(dev / "skills") in err and str(root / "skills") not in err
    # Unified precedence: ADE_DEV_CHECKOUT beats deprecated SKILL_EVERYWHERE_ADE; alias works when newer vars are unset.
    err = run_check(ADE_ROOT=str(root), ADE_DEV_CHECKOUT=str(dev), SKILL_EVERYWHERE_ADE=str(alias / "skills")).stderr
    assert str(dev / "skills") in err and str(alias / "skills") not in err
    err = run_check(SKILL_EVERYWHERE_ADE=str(alias / "skills")).stderr
    assert str(alias / "skills") in err

    # Fail closed on malformed ADE_DEV_CHECKOUT / ADE_ROOT (must NOT fall back to self_root).
    for bad_env in ({"ADE_DEV_CHECKOUT": "~otheruser/bad"}, {"ADE_ROOT": "rel/path"}, {"ADE_ROOT": "   "}):
        r = run_check(**bad_env)
        assert r.returncode != 0
        assert "no-such-skill-xyz" not in r.stderr
        assert str(home / "src" / "djbclark-ade") not in r.stderr


# --- Paseo's skill in Hermes (2026-11-21) and foreign dirs of third-party skills ---------------------------------

def hermes_env(catalog, tmp_path, installed=True):
    """Target only Hermes; SKILL_EVERYWHERE_BIN_DIR isolates client binary lookup without rewriting PATH."""
    env = catalog[3]
    bindir = tmp_path / "bin"
    env["SKILL_EVERYWHERE_ONLY"] = "hermes"
    env["SKILL_EVERYWHERE_BIN_DIR"] = str(bindir)
    if installed:
        fake = bindir / "hermes"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
    return catalog[0] / ".local" / "share" / "skill-everywhere" / "skills"


def snapshot(path):
    return {p.relative_to(path): p.read_bytes() for p in sorted(path.rglob("*")) if p.is_file()}


def test_paseo_skill_is_linked_into_hermes_and_paseo_files_are_untouched(catalog, tmp_path):
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    source = home / ".agents" / "skills" / "paseo"
    before = snapshot(source)
    result = run(catalog, "steps")
    assert result.returncode == 0, result.stderr + result.stdout
    assert (hermes / "paseo").is_symlink() and (hermes / "paseo").readlink() == source
    assert (hermes / "paseo" / "SKILL.md").is_file()
    assert snapshot(source) == before and not source.is_symlink()


def test_paseo_link_is_idempotent(catalog, tmp_path):
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    assert run(catalog, "steps").returncode == 0
    again = run(catalog, "steps")
    assert again.returncode == 0, again.stderr + again.stdout
    assert "== paseo" in again.stdout and again.stdout.split("== paseo", 1)[1].count("already linked") == 1
    assert "linked\n" not in again.stdout.split("== paseo", 1)[1].replace("already linked", "")
    assert (hermes / "paseo").readlink() == home / ".agents" / "skills" / "paseo"


def test_paseo_foreign_real_dir_at_the_hermes_target_is_left_alone(catalog, tmp_path):
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    foreign = hermes / "paseo"
    foreign.mkdir(parents=True)
    (foreign / "SKILL.md").write_text("someone else's paseo")
    result = run(catalog, "steps")
    assert result.returncode == 1
    assert "not ours" in result.stdout and "left alone" in result.stdout
    assert not foreign.is_symlink() and (foreign / "SKILL.md").read_text() == "someone else's paseo"
    assert snapshot(foreign) == {Path("SKILL.md"): b"someone else's paseo"}


def test_paseo_missing_source_makes_no_dangling_link(catalog, tmp_path):
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    shutil.rmtree(home / ".agents" / "skills" / "paseo")
    result = run(catalog, "steps")
    assert result.returncode == 1
    assert "paseo skill source" in result.stderr and "missing" in result.stderr
    assert not os.path.lexists(hermes / "paseo")


def test_check_fails_loudly_when_paseo_is_missing_from_a_live_target(catalog, tmp_path):
    home, public, _, _ = catalog
    hermes_env(catalog, tmp_path)
    skill(public, "steps")
    failed = run(catalog, "--check", "steps")
    assert failed.returncode == 1
    assert "error: paseo skill is missing on hermes" in failed.stderr
    assert failed.stdout.rstrip().endswith("== end")
    assert run(catalog, "steps").returncode == 0
    assert run(catalog, "--check", "steps").returncode == 0
    # a dangling link counts as missing too
    shutil.rmtree(home / ".agents" / "skills" / "paseo")
    dangling = run(catalog, "--check", "steps")
    assert dangling.returncode == 1 and "dangling" in dangling.stderr
    # the Codex/Pi target, which Paseo's own daemon fills, fails the same way
    catalog[3]["SKILL_EVERYWHERE_ONLY"] = "codex"
    codex = run(catalog, "--check", "steps")
    assert codex.returncode == 1 and "error: paseo skill is missing on codex" in codex.stderr


def test_check_ignores_paseo_for_a_client_that_is_not_installed(catalog, tmp_path):
    hermes_env(catalog, tmp_path, installed=False)
    skill(catalog[1], "steps")
    result = run(catalog, "--check", "steps")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "error:" not in result.stderr


def test_foreign_dir_of_a_third_party_skill_is_a_note_not_an_error(catalog):
    home, public, _, env = catalog
    chrome = Path(env["SKILL_EVERYWHERE_CHROME"])
    skill(chrome, "canvas")
    skill(public, "steps")
    foreign = home / ".agents" / "skills" / "canvas"
    foreign.mkdir()
    (foreign / "SKILL.md").write_text("installed by another tool")
    result = run(catalog, "--all")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "third-party skill: a note, not an error" in result.stdout
    assert not foreign.is_symlink() and (foreign / "SKILL.md").read_text() == "installed by another tool"
    assert (home / ".agents" / "skills" / "steps").is_symlink()  # the rest of the run still links
    checked = run(catalog, "--check", "--all")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "not ours; third-party skill, left alone" in checked.stdout


def test_foreign_dir_at_the_name_of_our_own_skill_stays_an_error(catalog):
    home, public, _, env = catalog
    chrome = Path(env["SKILL_EVERYWHERE_CHROME"])
    skill(chrome, "canvas")
    skill(public, "steps")
    foreign = home / ".agents" / "skills" / "steps"
    foreign.mkdir()
    (foreign / "SKILL.md").write_text("foreign")
    foreign_canvas = home / ".agents" / "skills" / "canvas"
    foreign_canvas.mkdir()
    result = run(catalog, "--all")
    assert result.returncode == 1  # steps collides; canvas alone would not
    assert (foreign / "SKILL.md").read_text() == "foreign"


def test_paseo_as_a_name_runs_only_the_paseo_step(catalog, tmp_path):  # ade-update's fix command for a missing hermes link
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    failed = run(catalog, "--check", "paseo")
    assert failed.returncode == 1 and "error: paseo skill is missing on hermes" in failed.stderr
    assert failed.stdout.strip().splitlines() == ["== end"]
    linked = run(catalog, "paseo")
    assert linked.returncode == 0, linked.stdout + linked.stderr
    assert "no SKILL.md" not in linked.stderr and "== steps" not in linked.stdout
    assert (hermes / "paseo").readlink() == home / ".agents" / "skills" / "paseo"
    assert not (hermes / "steps").exists()  # only the paseo step ran
    assert run(catalog, "--check", "paseo").returncode == 0


def test_remove_paseo_removes_only_our_hermes_link_and_other_removes_leave_it(catalog, tmp_path):  # PR 874 adversary low
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    source = home / ".agents" / "skills" / "paseo"
    before = snapshot(source)
    assert run(catalog, "steps").returncode == 0 and (hermes / "paseo").is_symlink()
    other = run(catalog, "--remove", "steps")
    assert other.returncode == 0 and (hermes / "paseo").is_symlink() and "== paseo" not in other.stdout
    dry = run(catalog, "--dry-run", "--remove", "paseo")
    assert dry.returncode == 0 and "would remove" in dry.stdout and (hermes / "paseo").is_symlink()
    removed = run(catalog, "--remove", "paseo")
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert "removed" in removed.stdout and not os.path.lexists(hermes / "paseo")
    assert snapshot(source) == before  # the Paseo-managed copy is never touched
    again = run(catalog, "--remove", "paseo")
    assert again.returncode == 0 and "left alone" in again.stdout
    foreign = hermes / "paseo"
    foreign.mkdir()
    (foreign / "SKILL.md").write_text("foreign")
    kept = run(catalog, "--remove", "paseo")
    assert kept.returncode == 0 and "left alone" in kept.stdout and (foreign / "SKILL.md").read_text() == "foreign"


def test_remove_paseo_removes_our_link_even_when_it_dangles(catalog, tmp_path):  # PR 878 adversary low 1
    home, public, _, _ = catalog
    hermes = hermes_env(catalog, tmp_path)
    skill(public, "steps")
    assert run(catalog, "steps").returncode == 0
    shutil.rmtree(home / ".agents" / "skills" / "paseo")  # Paseo's copy is gone: the link now dangles
    assert (hermes / "paseo").is_symlink() and not (hermes / "paseo").exists()
    removed = run(catalog, "--remove", "paseo")
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert "removed" in removed.stdout and "left alone" not in removed.stdout
    assert not os.path.lexists(hermes / "paseo")
    # a dangling link that is NOT ours (another target) stays
    (hermes / "paseo").symlink_to(tmp_path / "elsewhere")
    kept = run(catalog, "--remove", "paseo")
    assert kept.returncode == 0 and "left alone" in kept.stdout and (hermes / "paseo").is_symlink()


# --- Retired skill cleanup and /self-handoff split (2026-11-24) -------------------------------------------------

def test_retired_handoff_skills_cleaned_across_targets_and_gemini(catalog, tmp_path):
    """Link mode removes stale symlinks (and Grok Bot managed copies) for retired skills while preserving foreign entries."""
    home, public, _, env = catalog
    bindir = tmp_path / "bin"
    for cli in ("claude", "hermes"):
        fake = bindir / cli
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
    env["SKILL_EVERYWHERE_ONLY"] = ""
    env["SKILL_EVERYWHERE_BIN_DIR"] = str(bindir)
    # Paseo skill must exist for claude and hermes too so --check --all can go green after cleanup.
    for pdir in (home / ".claude" / "skills" / "paseo",):
        pdir.mkdir(parents=True)
        (pdir / "SKILL.md").write_text("---\nname: paseo\ndescription: Paseo\n---\n")

    skill(public, "self-handoff")
    skill(public, "handoff")
    skill(public, "hand")

    claude_dir = home / ".claude" / "skills"
    agents_dir = home / ".agents" / "skills"
    hermes_dir = home / ".local" / "share" / "skill-everywhere" / "skills"
    gemini_dir = home / ".gemini" / "skills"
    grok_dir = home / "agent-data" / "workflows"
    for d in (claude_dir, agents_dir, hermes_dir, gemini_dir, grok_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Stale symlinks pointing into our public root (now gone) across all dirs.
    for d in (claude_dir, agents_dir, hermes_dir, gemini_dir):
        (d / "old-handoff-use-paseo-handoff").symlink_to(public / "old-handoff-use-paseo-handoff")
        (d / "old-hand-use-paseo-handoff").symlink_to(public / "old-hand-use-paseo-handoff")
        (d / "paseo-screen").symlink_to(public / "paseo-screen")

    # Managed Grok Bot copy of a retired skill should also be removed.
    grok_copy = grok_dir / "ade-old-handoff-use-paseo-handoff"
    grok_copy.mkdir()
    (grok_copy / ".skill-everywhere").write_text("source=djbclark-ade/skills/old-handoff-use-paseo-handoff\n")
    (grok_copy / "SKILL.md").write_text("---\nname: old-handoff-use-paseo-handoff\n---\n")

    # Foreign Grok Bot dir without .skill-everywhere marker must stay untouched.
    foreign_grok = grok_dir / "ade-old-hand-use-paseo-handoff"
    foreign_grok.mkdir()
    (foreign_grok / "SKILL.md").write_text("foreign copy")

    # paseo-only invocation must NOT touch retired links (F5).
    paseo_only = run(catalog, "paseo")
    assert paseo_only.returncode == 0, paseo_only.stdout + paseo_only.stderr
    assert "== retired skills" not in paseo_only.stdout
    assert (claude_dir / "old-handoff-use-paseo-handoff").is_symlink()
    assert (gemini_dir / "old-handoff-use-paseo-handoff").is_symlink()

    # Named --check (used by bin/ade-update) must NOT emit retired-link warnings or set exit 1 (F5).
    named_chk = run(catalog, "--check", "self-handoff")
    assert named_chk.returncode == 0, named_chk.stdout + named_chk.stderr
    assert "retired skill" not in named_chk.stderr
    assert named_chk.stdout.rstrip().endswith("== end")

    # --dry-run --all previews removal without deleting anything.
    dry = run(catalog, "--dry-run", "--all")
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "would remove retired" in dry.stdout
    assert (gemini_dir / "old-handoff-use-paseo-handoff").is_symlink()
    assert grok_copy.is_dir()

    # --check --all fails with warnings while retired links remain (no duplicate scan of ~/.gemini/skills).
    chk_before = run(catalog, "--check", "--all")
    assert chk_before.returncode == 1
    assert "retired skill link still present" in chk_before.stderr
    assert "retired skill copy still present" in chk_before.stderr
    assert chk_before.stderr.count(str(gemini_dir / "old-handoff-use-paseo-handoff")) == 1
    assert chk_before.stderr.count(str(gemini_dir / "old-hand-use-paseo-handoff")) == 1

    # Link mode installs self-handoff/handoff/hand (including into ~/.gemini/skills) and removes all our retired links + managed copy.
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert "== retired skills" in applied.stdout
    assert applied.stdout.count(str(gemini_dir / "old-handoff-use-paseo-handoff")) == 1
    assert applied.stdout.count(str(gemini_dir / "old-hand-use-paseo-handoff")) == 1
    for d in (claude_dir, agents_dir, hermes_dir, gemini_dir):
        assert (d / "self-handoff").readlink() == public / "self-handoff"
        assert (d / "handoff").readlink() == public / "handoff"
        assert (d / "hand").readlink() == public / "hand"
    for d in (claude_dir, agents_dir, hermes_dir, gemini_dir):
        assert not os.path.lexists(d / "old-handoff-use-paseo-handoff")
        assert not os.path.lexists(d / "old-hand-use-paseo-handoff")
        assert not os.path.lexists(d / "paseo-screen")
    assert not grok_copy.exists()
    assert (foreign_grok / "SKILL.md").read_text() == "foreign copy"

    # Subsequent --check --all passes and rerun --all is quiet/idempotent on retired skills.
    chk_after = run(catalog, "--check", "--all")
    assert chk_after.returncode == 0, chk_after.stdout + chk_after.stderr
    rerun = run(catalog, "--all")
    assert rerun.returncode == 0 and "== retired skills" not in rerun.stdout


def test_retired_grokbot_symlinked_marker_is_never_removed(catalog, tmp_path):
    """F2: a real dir whose .skill-everywhere is a symlink to a regular file is ignored and never rm -rf'd."""
    home, public, _, env = catalog
    env["SKILL_EVERYWHERE_ONLY"] = "grokbot"
    grok_dir = home / "agent-data" / "workflows"
    grok_dir.mkdir(parents=True)
    skill(public, "steps")
    assert run(catalog, "steps").returncode == 0

    real_file = tmp_path / "regular-sentinel.txt"
    real_file.write_text("not a marker\n")
    tricked = grok_dir / "ade-old-handoff-use-paseo-handoff"
    tricked.mkdir()
    (tricked / ".skill-everywhere").symlink_to(real_file)
    (tricked / "keep.txt").write_text("preserve me")

    chk = run(catalog, "--check", "--all")
    assert chk.returncode == 0, chk.stdout + chk.stderr
    assert "retired skill copy" not in chk.stderr

    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert "== retired skills" not in applied.stdout
    assert tricked.is_dir() and (tricked / "keep.txt").read_text() == "preserve me"
    assert real_file.read_text() == "not a marker\n"


def test_retired_cleanup_leaves_foreign_links_real_dirs_and_live_root_skills(catalog, tmp_path):
    """Foreign symlinks, real directories, and names still present in a root are never removed."""
    home, public, _, _ = catalog
    skill(public, "steps")
    agents_dir = home / ".agents" / "skills"
    foreign_link = agents_dir / "old-handoff-use-paseo-handoff"
    foreign_link.symlink_to(tmp_path / "someone-else")
    foreign_dir = agents_dir / "old-hand-use-paseo-handoff"
    foreign_dir.mkdir()
    (foreign_dir / "SKILL.md").write_text("foreign real dir")

    res = run(catalog, "--all")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "== retired skills" not in res.stdout
    assert foreign_link.is_symlink() and foreign_link.readlink() == tmp_path / "someone-else"
    assert foreign_dir.is_dir() and not foreign_dir.is_symlink()

    # If a root still ships a live SKILL.md under a retired name, it is linked, never removed.
    foreign_link.unlink()
    live = skill(public, "old-handoff-use-paseo-handoff")
    res2 = run(catalog, "--all")
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert (agents_dir / "old-handoff-use-paseo-handoff").readlink() == live


def test_repo_self_handoff_split_and_deprecation_aliases(catalog):
    """Real repo layout: self-handoff exists, old-* retired and cleaned, handoff/hand alias paseo-handoff."""
    repo = SCRIPT.resolve().parents[1]
    skills_dir = repo / "skills"
    assert (skills_dir / "self-handoff" / "SKILL.md").is_file()
    assert not (skills_dir / "old-handoff-use-paseo-handoff").exists()
    assert not (skills_dir / "old-hand-use-paseo-handoff").exists()

    for alias in ("handoff", "hand"):
        p = skills_dir / alias / "SKILL.md"
        assert p.is_file() and not p.is_symlink() and not p.parent.is_symlink()
        text = p.read_text(encoding="utf-8")
        assert f"name: {alias}\n" in text
        assert "paseo-handoff" in text
        assert "/self-handoff" in text
        assert "old-handoff-use-paseo-handoff" not in text
        assert "old-hand-use-paseo-handoff" not in text

    loose_text = (skills_dir / "loose" / "SKILL.md").read_text(encoding="utf-8")
    assert "self-handoff" in loose_text
    assert "the `handoff` skill" not in loose_text

    # Run bin/skill-everywhere --all against the real repo skills/ into isolated HOME.
    home, _, _, env = catalog
    env["SKILL_EVERYWHERE_ADE"] = str(skills_dir)
    agents_dir = home / ".agents" / "skills"
    gemini_dir = home / ".gemini" / "skills"
    gemini_dir.mkdir(parents=True)
    for d in (agents_dir, gemini_dir):
        (d / "old-handoff-use-paseo-handoff").symlink_to(skills_dir / "old-handoff-use-paseo-handoff")
        (d / "old-hand-use-paseo-handoff").symlink_to(skills_dir / "old-hand-use-paseo-handoff")
    env["SKILL_EVERYWHERE_ONLY"] = "codex,gemini"
    res = run(catalog, "--all")
    assert res.returncode == 0, res.stdout + res.stderr
    for d in (agents_dir, gemini_dir):
        assert (d / "self-handoff").readlink() == skills_dir / "self-handoff"
        assert (d / "handoff").readlink() == skills_dir / "handoff"
        assert (d / "hand").readlink() == skills_dir / "hand"
        assert not os.path.lexists(d / "old-handoff-use-paseo-handoff")
        assert not os.path.lexists(d / "old-hand-use-paseo-handoff")


# --- First-class gemini (~/.gemini/skills) target (2026-11-24) --------------------------------------------------

def test_gemini_target_detected_via_dot_gemini_dir_without_cli(catalog, tmp_path):
    """Antigravity runs without a gemini/antigravity binary on PATH: ~/.gemini dir enables linking/checking/removal."""
    home, public, _, env = catalog
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    env["SKILL_EVERYWHERE_ONLY"] = "gemini"
    env["SKILL_EVERYWHERE_BIN_DIR"] = str(empty_bin)
    src = skill(public, "self-handoff")

    # Neither ~/.gemini dir nor CLI binary: treated as not installed; link mode creates nothing.
    chk_absent = run(catalog, "--check", "--all")
    assert chk_absent.returncode == 0, chk_absent.stdout + chk_absent.stderr
    assert "gemini" in chk_absent.stdout and "not installed" in chk_absent.stdout
    assert chk_absent.stdout.rstrip().endswith("== end")
    assert run(catalog, "--all").returncode == 0
    assert not (home / ".gemini").exists()

    # A plain file at ~/.gemini is not a directory: still not installed.
    (home / ".gemini").write_text("not a dir\n")
    chk_file = run(catalog, "--check", "--all")
    assert chk_file.returncode == 0 and "not installed" in chk_file.stdout
    (home / ".gemini").unlink()

    # Creating ~/.gemini enables the target even with no binary in SKILL_EVERYWHERE_BIN_DIR.
    (home / ".gemini").mkdir()
    chk_missing = run(catalog, "--check", "--all")
    assert chk_missing.returncode == 1
    assert "gemini" in chk_missing.stdout and "missing" in chk_missing.stdout
    assert "paseo skill is" not in chk_missing.stderr  # Paseo syncs ~/.gemini/config/skills/paseo, not ~/.gemini/skills/paseo

    linked = run(catalog, "--all")
    assert linked.returncode == 0, linked.stdout + linked.stderr
    link = home / ".gemini" / "skills" / "self-handoff"
    assert link.is_symlink() and link.readlink() == src

    chk_ok = run(catalog, "--check", "--all")
    assert chk_ok.returncode == 0, chk_ok.stdout + chk_ok.stderr
    assert "linked" in chk_ok.stdout and chk_ok.stdout.rstrip().endswith("== end")

    again = run(catalog, "--all")
    assert again.returncode == 0 and "already linked" in again.stdout

    removed = run(catalog, "--remove", "self-handoff")
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert "removed" in removed.stdout and not os.path.lexists(link)


@pytest.mark.parametrize("cli_name", ["gemini", "antigravity"])
def test_gemini_target_detected_via_cli_binary_in_bin_dir(catalog, tmp_path, cli_name):
    """A gemini or antigravity binary in SKILL_EVERYWHERE_BIN_DIR enables linking even before ~/.gemini exists."""
    home, public, _, env = catalog
    bindir = tmp_path / f"bin-{cli_name}"
    bindir.mkdir()
    fake = bindir / cli_name
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    env["SKILL_EVERYWHERE_ONLY"] = "gemini"
    env["SKILL_EVERYWHERE_BIN_DIR"] = str(bindir)
    src = skill(public, "steps")
    assert not (home / ".gemini").exists()

    chk = run(catalog, "--check", "--all")
    assert chk.returncode == 1 and "missing" in chk.stdout

    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    link = home / ".gemini" / "skills" / "steps"
    assert link.is_symlink() and link.readlink() == src
    assert run(catalog, "--check", "--all").returncode == 0


def test_gemini_only_retired_cleanup_runs_once_without_duplicates(catalog, tmp_path):
    """SKILL_EVERYWHERE_ONLY=gemini scans ~/.gemini/skills once for retired links and preserves foreign entries."""
    home, public, _, env = catalog
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    env["SKILL_EVERYWHERE_ONLY"] = "gemini"
    env["SKILL_EVERYWHERE_BIN_DIR"] = str(empty_bin)
    src = skill(public, "self-handoff")

    gemini_dir = home / ".gemini" / "skills"
    gemini_dir.mkdir(parents=True)
    retired_link = gemini_dir / "old-handoff-use-paseo-handoff"
    retired_link.symlink_to(public / "old-handoff-use-paseo-handoff")
    foreign_link = gemini_dir / "old-hand-use-paseo-handoff"
    foreign_link.symlink_to(tmp_path / "someone-else")

    chk = run(catalog, "--check", "--all")
    assert chk.returncode == 1
    assert chk.stderr.count(str(retired_link)) == 1
    assert str(foreign_link) not in chk.stderr

    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert applied.stdout.count(str(retired_link)) == 1
    assert not os.path.lexists(retired_link)
    assert foreign_link.is_symlink() and foreign_link.readlink() == tmp_path / "someone-else"
    assert (gemini_dir / "self-handoff").readlink() == src
    assert run(catalog, "--check", "--all").returncode == 0


def test_tendcf_stage0_dual_read_skill_roots_and_fail_closed_fallback(catalog, tmp_path):
    """Queue #123 / Finding 2: dual-read active tendcf site pair, fail-closed fallback, and bidirectional transition reconciliation."""
    home, public, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex,grokbot"
    grok_dir = home / "agent-data" / "workflows"
    grok_dir.mkdir(parents=True)

    troot = home / "tendcf-ops"
    tpriv = troot / "tendcf-private-acme" / "skills"
    tpub = troot / "tendcf-public-acme" / "skills"
    tpriv.mkdir(parents=True)
    tpub.mkdir(parents=True)
    tpriv_skill = skill(tpriv, "priv-tendcf")
    tpub_skill = skill(tpub, "pub-tendcf")
    tshared_skill = skill(tpub, "shared-site")

    lpriv = home / "ops" / "site-private" / "skills"
    lsite = home / "ops" / "site-public-djbclark" / "skills"
    lpriv.mkdir(parents=True)
    lsite.mkdir(parents=True)
    lpriv_skill = skill(lpriv, "legacy-priv")
    lsite_skill = skill(lsite, "legacy-site")
    lshared_skill = skill(lsite, "shared-site")

    # Truly foreign entries must NEVER be touched across transitions.
    links = home / ".agents" / "skills"
    foreign_target = tmp_path / "outside-foreign" / "foreign-skill"
    foreign_target.mkdir(parents=True)
    (links / "foreign-skill").symlink_to(foreign_target)
    foreign_grok = grok_dir / "ade-foreign-only"
    foreign_grok.mkdir()
    (foreign_grok / "SKILL.md").write_text("foreign grok skill\n")

    # 1. Without selector, sole tendcf-ops pair is NOT globbed -> legacy ~/ops roots win.
    r_legacy = run(catalog, "--all")
    assert r_legacy.returncode == 0, r_legacy.stdout + r_legacy.stderr
    assert (links / "legacy-priv").readlink() == lpriv_skill
    assert (links / "legacy-site").readlink() == lsite_skill
    assert (links / "shared-site").readlink() == lshared_skill
    assert not (links / "priv-tendcf").exists()
    assert not (links / "pub-tendcf").exists()
    assert (grok_dir / "ade-legacy-site" / ".skill-everywhere").read_text().startswith("source=site-djbclark/skills/legacy-site\n")
    assert (grok_dir / "ade-shared-site" / ".skill-everywhere").read_text().startswith("source=site-djbclark/skills/shared-site\n")
    assert run(catalog, "--check", "--all").returncode == 0

    # 2. Transition legacy -> tendcf via XDG active-site:
    #    --check --all MUST fail (migrating same-name + stale old-site-only links & Grok Bot copies).
    active_cfg = tmp_path / "xdg" / "tendcf" / "active-site"
    active_cfg.parent.mkdir(parents=True)
    active_cfg.write_text("acme\n", encoding="utf-8")
    chk_to_tendcf = run(catalog, "--check", "--all")
    assert chk_to_tendcf.returncode == 1
    assert "migrating from" in chk_to_tendcf.stdout
    assert "stale site skill link still present" in chk_to_tendcf.stderr
    assert "stale site skill copy still present" in chk_to_tendcf.stderr
    assert "foreign-skill" not in chk_to_tendcf.stderr

    #    --all relinks same-name, installs tendcf-only, removes legacy-only links & copies, preserves foreign.
    r_tendcf = run(catalog, "--all")
    assert r_tendcf.returncode == 0, r_tendcf.stdout + r_tendcf.stderr
    assert (links / "priv-tendcf").readlink() == tpriv_skill.resolve()
    assert (links / "pub-tendcf").readlink() == tpub_skill.resolve()
    assert (links / "shared-site").readlink() == tshared_skill.resolve()
    assert not os.path.lexists(links / "legacy-priv")
    assert not os.path.lexists(links / "legacy-site")
    assert not (grok_dir / "ade-legacy-priv").exists()
    assert not (grok_dir / "ade-legacy-site").exists()
    assert (grok_dir / "ade-pub-tendcf" / ".skill-everywhere").read_text().startswith("source=tendcf-public-acme/skills/pub-tendcf\n")
    assert (grok_dir / "ade-shared-site" / ".skill-everywhere").read_text().startswith("source=tendcf-public-acme/skills/shared-site\n")
    assert (links / "foreign-skill").readlink() == foreign_target
    assert (foreign_grok / "SKILL.md").read_text() == "foreign grok skill\n"
    assert run(catalog, "--check", "--all").returncode == 0

    # 3. Transition tendcf -> legacy (remove active-site):
    #    --check --all MUST fail again on migrating same-name + stale tendcf-only links & copies.
    active_cfg.unlink()
    chk_to_legacy = run(catalog, "--check", "--all")
    assert chk_to_legacy.returncode == 1
    assert "migrating from" in chk_to_legacy.stdout
    assert "stale site skill link still present" in chk_to_legacy.stderr
    assert "stale site skill copy still present" in chk_to_legacy.stderr

    r_back = run(catalog, "--all")
    assert r_back.returncode == 0, r_back.stdout + r_back.stderr
    assert (links / "legacy-priv").readlink() == lpriv_skill
    assert (links / "legacy-site").readlink() == lsite_skill
    assert (links / "shared-site").readlink() == lshared_skill
    assert not os.path.lexists(links / "priv-tendcf")
    assert not os.path.lexists(links / "pub-tendcf")
    assert not (grok_dir / "ade-priv-tendcf").exists()
    assert not (grok_dir / "ade-pub-tendcf").exists()
    assert (grok_dir / "ade-shared-site" / ".skill-everywhere").read_text().startswith("source=site-djbclark/skills/shared-site\n")
    assert (links / "foreign-skill").readlink() == foreign_target
    assert (foreign_grok / "SKILL.md").read_text() == "foreign grok skill\n"
    assert run(catalog, "--check", "--all").returncode == 0


def test_manually_installed_link_to_inactive_valid_site_layout_is_preserved(catalog, tmp_path):
    """Round 3 MEDIUM #2: a manually installed link to another syntactically valid inactive site is never removed or replaced."""
    home, public, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex"

    # Active legacy roots.
    lpriv = home / "ops" / "site-private" / "skills"
    lsite = home / "ops" / "site-public-djbclark" / "skills"
    lpriv.mkdir(parents=True)
    lsite.mkdir(parents=True)
    skill(lpriv, "legacy-priv")
    skill(lsite, "active-site-skill")

    # Another syntactically valid inactive tendcf site that skill-everywhere never managed.
    inactive_pub = home / "tendcf-ops" / "tendcf-public-other" / "skills"
    inactive_pub.mkdir(parents=True)
    manual_only_src = skill(inactive_pub, "manual-inactive-skill")
    manual_collide_src = skill(inactive_pub, "active-site-skill")

    links = home / ".agents" / "skills"
    # 1. Manually installed link to an inactive-site-only skill: routine --all and --check --all MUST preserve it silently.
    (links / "manual-inactive-skill").symlink_to(manual_only_src)
    r_all = run(catalog, "--all")
    assert r_all.returncode == 0, r_all.stdout + r_all.stderr
    assert (links / "manual-inactive-skill").readlink() == manual_only_src
    r_chk = run(catalog, "--check", "--all")
    assert r_chk.returncode == 0, r_chk.stdout + r_chk.stderr
    assert "manual-inactive-skill" not in r_chk.stderr

    # 2. Manually installed link to an inactive site with the SAME name as an active skill:
    #    MUST be treated as a foreign link (`other link -> ...`, left alone, exit 1), NEVER silently replaced!
    (links / "active-site-skill").unlink()
    (links / "active-site-skill").symlink_to(manual_collide_src)
    r_collide = run(catalog, "--all")
    assert r_collide.returncode == 1
    assert "other link ->" in r_collide.stdout
    assert "migrating from" not in r_collide.stdout
    assert (links / "active-site-skill").readlink() == manual_collide_src


def test_named_ade_run_and_manual_links_under_previously_selected_root_are_preserved(catalog, tmp_path):
    """Round 4 MEDIUM #2: per-link provenance prevents ADE-only runs or root selection from claiming manual links."""
    home, public, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex"

    skill(public, "ade-only")
    lpriv = home / "ops" / "site-private" / "skills"
    lpriv.mkdir(parents=True)
    manual_before_src = skill(lpriv, "manual-before-switch")
    manual_collide_src = skill(lpriv, "shared-manual")
    managed_legacy_src = skill(lpriv, "managed-legacy")

    tpriv = home / "tendcf-ops" / "tendcf-private-acme" / "skills"
    tpriv.mkdir(parents=True)
    skill(tpriv, "shared-manual")
    tpriv_only = skill(tpriv, "acme-only")

    links = home / ".agents" / "skills"
    # Pre-existing manual links under legacy site-private root BEFORE any site install.
    (links / "manual-before-switch").symlink_to(manual_before_src)
    (links / "shared-manual").symlink_to(manual_collide_src)

    # 1. Named ADE-only run MUST NOT claim ownership of legacy site roots or manual links under them.
    r_ade = run(catalog, "ade-only")
    assert r_ade.returncode == 0, r_ade.stdout + r_ade.stderr

    # 2. Named install of ONE legacy site skill records ONLY that skill (not manual siblings under the same root).
    r_one = run(catalog, "managed-legacy")
    assert r_one.returncode == 0, r_one.stdout + r_one.stderr
    assert (links / "managed-legacy").readlink() == managed_legacy_src

    # 3. Switch to acme:
    #    - `managed-legacy` (in ledger) IS flagged/removed;
    #    - `manual-before-switch` (under same legacy root, NOT in ledger) IS preserved (plain --all);
    #    - `shared-manual` (same name as acme skill, NOT in ledger) is reported as an unrecorded legacy link and left alone!
    active_cfg = tmp_path / "xdg" / "tendcf" / "active-site"
    active_cfg.parent.mkdir(parents=True)
    active_cfg.write_text("acme\n", encoding="utf-8")

    r_switch = run(catalog, "--all")
    assert r_switch.returncode == 1  # `shared-manual` is unrecorded and left alone without --adopt-legacy-links
    assert "unrecorded legacy link ->" in r_switch.stdout
    assert "--adopt-legacy-links" in r_switch.stdout
    assert "migrating from" not in r_switch.stdout
    assert not os.path.lexists(links / "managed-legacy")
    assert (links / "acme-only").readlink() == tpriv_only.resolve()
    assert (links / "manual-before-switch").readlink() == manual_before_src
    assert (links / "shared-manual").readlink() == manual_collide_src


def test_pre_ledger_installed_base_adoption_and_explicit_migration(catalog, tmp_path):
    """Round 5 MED #1: pre-ledger installations seed on normal runs AND support explicit --adopt-legacy-links migration."""
    home, _, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex,grokbot"

    lpriv = home / "ops" / "site-private" / "skills"
    lsite = home / "ops" / "site-public-djbclark" / "skills"
    lpriv.mkdir(parents=True)
    lsite.mkdir(parents=True)
    lpriv_only = skill(lpriv, "legacy-priv-only")
    lsite_only = skill(lsite, "legacy-site-only")
    lshared = skill(lsite, "shared-site")

    tpriv = home / "tendcf-ops" / "tendcf-private-acme" / "skills"
    tpub = home / "tendcf-ops" / "tendcf-public-acme" / "skills"
    tpriv.mkdir(parents=True)
    tpub.mkdir(parents=True)
    tpriv_only = skill(tpriv, "acme-priv")
    tshared = skill(tpub, "shared-site")

    # Manual links that MUST ALWAYS be preserved (inactive valid tendcf site + unrelated external path).
    inactive_pub = home / "tendcf-ops" / "tendcf-public-other" / "skills"
    inactive_pub.mkdir(parents=True)
    manual_inactive = skill(inactive_pub, "manual-inactive")
    ext_root = tmp_path / "external-skills"
    ext_root.mkdir(parents=True)
    manual_ext = skill(ext_root, "manual-ext")

    links = home / ".agents" / "skills"
    grok_dir = home / "agent-data" / "workflows"
    grok_dir.mkdir(parents=True)
    ledger = tmp_path / "state" / "skill-everywhere" / "managed-links.tsv"
    active_cfg = tmp_path / "xdg" / "tendcf" / "active-site"

    def _seed_pre_ledger_legacy_state() -> None:
        # Install legacy skills authentically, then delete managed-links.tsv to simulate a pre-ledger machine.
        if active_cfg.exists():
            active_cfg.unlink()
        for child in list(links.iterdir()):
            if child.name == "paseo":
                continue
            if child.is_symlink() or child.is_file():
                child.unlink()
        for child in list(grok_dir.iterdir()):
            shutil.rmtree(child)
        if ledger.exists():
            ledger.unlink()
        r_init = run(catalog, "--all")
        assert r_init.returncode == 0, r_init.stdout + r_init.stderr
        assert ledger.exists()
        ledger.unlink()
        (links / "manual-inactive").symlink_to(manual_inactive)
        (links / "manual-ext").symlink_to(manual_ext)

    # --- Path A: Ordinary --all does NOT silently adopt; explicit --adopt-legacy-links adopts -> seamless switch ---
    _seed_pre_ledger_legacy_state()
    assert not ledger.exists()
    r_ordinary = run(catalog, "--all")
    assert r_ordinary.returncode == 0, r_ordinary.stdout + r_ordinary.stderr
    assert "already linked" in r_ordinary.stdout
    assert "already copied" in r_ordinary.stdout
    assert not ledger.exists()  # ordinary sync MUST NOT silently adopt unrecorded pre-existing links/copies

    r_seed = run(catalog, "--adopt-legacy-links", "--all")
    assert r_seed.returncode == 0, r_seed.stdout + r_seed.stderr
    assert "already linked" in r_seed.stdout
    assert "already copied" in r_seed.stdout
    assert ledger.exists()
    seeded_text = ledger.read_text(encoding="utf-8")
    assert f"link\t{links / 'legacy-priv-only'}\t{lpriv_only}" in seeded_text
    assert f"link\t{links / 'legacy-site-only'}\t{lsite_only}" in seeded_text
    assert f"link\t{links / 'shared-site'}\t{lshared}" in seeded_text
    assert f"copy\t{grok_dir / 'ade-legacy-site-only'}\tsite-djbclark/skills/legacy-site-only" in seeded_text
    assert "manual-inactive" not in seeded_text
    assert "manual-ext" not in seeded_text

    active_cfg.parent.mkdir(parents=True, exist_ok=True)
    active_cfg.write_text("acme\n", encoding="utf-8")

    r_after_seed = run(catalog, "--all")
    assert r_after_seed.returncode == 0, r_after_seed.stdout + r_after_seed.stderr
    assert (links / "shared-site").readlink() == tshared.resolve()
    assert (links / "acme-priv").readlink() == tpriv_only.resolve()
    assert not os.path.lexists(links / "legacy-priv-only")
    assert not os.path.lexists(links / "legacy-site-only")
    assert not (grok_dir / "ade-legacy-site-only").exists()
    assert (links / "manual-inactive").readlink() == manual_inactive
    assert (links / "manual-ext").readlink() == manual_ext
    assert run(catalog, "--check", "--all").returncode == 0

    # --- Path B: Direct switch WITHOUT a prior ledger -> --check warns, plain --all preserves, --adopt-legacy-links migrates ---
    _seed_pre_ledger_legacy_state()
    assert not ledger.exists()
    active_cfg.parent.mkdir(parents=True, exist_ok=True)
    active_cfg.write_text("acme\n", encoding="utf-8")

    # 1. --check --all MUST fail and report unrecorded legacy same-name + old-only link & copy warnings.
    r_chk = run(catalog, "--check", "--all")
    assert r_chk.returncode == 1
    assert "unrecorded legacy link ->" in r_chk.stdout
    assert "unrecorded legacy site skill link still present" in r_chk.stderr
    assert "unrecorded legacy site skill copy still present" in r_chk.stderr
    assert "manual-inactive" not in r_chk.stderr
    assert "manual-ext" not in r_chk.stderr

    # 2. Plain --all (without --adopt-legacy-links) preserves unrecorded legacy links & old-only copies.
    r_plain = run(catalog, "--all")
    assert r_plain.returncode == 1
    assert (links / "shared-site").readlink() == lshared
    assert (links / "legacy-priv-only").readlink() == lpriv_only
    assert (links / "legacy-site-only").readlink() == lsite_only
    assert (grok_dir / "ade-legacy-site-only").exists()
    assert (links / "manual-inactive").readlink() == manual_inactive
    assert (links / "manual-ext").readlink() == manual_ext

    # 3. Explicit --adopt-legacy-links --all migrates canonical legacy links & removes old-only links/copies,
    #    while preserving both manual-inactive and manual-ext!
    r_adopt = run(catalog, "--adopt-legacy-links", "--all")
    assert r_adopt.returncode == 0, r_adopt.stdout + r_adopt.stderr
    assert (links / "shared-site").readlink() == tshared.resolve()
    assert (links / "acme-priv").readlink() == tpriv_only.resolve()
    assert not os.path.lexists(links / "legacy-priv-only")
    assert not os.path.lexists(links / "legacy-site-only")
    assert not (grok_dir / "ade-legacy-site-only").exists()
    assert (grok_dir / "ade-shared-site" / ".skill-everywhere").read_text().startswith(
        "source=tendcf-public-acme/skills/shared-site\n"
    )
    assert (links / "manual-inactive").readlink() == manual_inactive
    assert (links / "manual-ext").readlink() == manual_ext
    assert run(catalog, "--check", "--all").returncode == 0


def test_concurrent_skill_installs_preserve_all_ledger_entries(catalog, tmp_path):
    """Round 5 MED #2: concurrent skill-everywhere runs installing distinct skills merge into managed-links.tsv cleanly."""
    home, _, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex"
    env["SKILL_EVERYWHERE_NO_COPY"] = "1"

    lpriv = home / "ops" / "site-private" / "skills"
    lpriv.mkdir(parents=True)
    names = [f"concurrent-{i}" for i in range(4)]
    srcs = {n: skill(lpriv, n) for n in names}

    procs = [
        subprocess.Popen(
            [str(SCRIPT), n],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for n in names
    ]
    for p in procs:
        out, err = p.communicate(timeout=30)
        assert p.returncode == 0, out + err

    links = home / ".agents" / "skills"
    ledger = tmp_path / "state" / "skill-everywhere" / "managed-links.tsv"
    assert ledger.exists()
    lines = set(ledger.read_text(encoding="utf-8").splitlines())
    for n in names:
        assert (links / n).readlink() == srcs[n]
        assert f"link\t{links / n}\t{srcs[n]}" in lines


def test_ordinary_all_sync_does_not_adopt_manual_link_under_active_root(catalog, tmp_path):
    """Round 6 MED #1: ordinary --all MUST NOT silently adopt a manually installed link under the active root."""
    home, _, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex"
    env["SKILL_EVERYWHERE_NO_COPY"] = "1"

    lpriv = home / "ops" / "site-private" / "skills"
    lpriv.mkdir(parents=True)
    manual_old_src = skill(lpriv, "manual-active-old")
    manual_shared_src = skill(lpriv, "manual-active-shared")
    managed_src = skill(lpriv, "auto-installed")

    tpriv = home / "tendcf-ops" / "tendcf-private-acme" / "skills"
    tpriv.mkdir(parents=True)
    skill(tpriv, "manual-active-shared")
    acme_manual_src = skill(tpriv, "manual-acme-only")
    acme_auto_src = skill(tpriv, "acme-auto")

    links = home / ".agents" / "skills"
    ledger = tmp_path / "state" / "skill-everywhere" / "managed-links.tsv"

    # Pre-existing manual symlinks under the active legacy root BEFORE an ordinary `--all`.
    (links / "manual-active-old").symlink_to(manual_old_src)
    (links / "manual-active-shared").symlink_to(manual_shared_src)

    # 1. Ordinary `--all` visits every active skill: installs `auto-installed`, sees manual links as `already linked`,
    #    and MUST record ONLY `auto-installed` in managed-links.tsv.
    r_sync = run(catalog, "--all")
    assert r_sync.returncode == 0, r_sync.stdout + r_sync.stderr
    assert ledger.exists()
    ledger_text = ledger.read_text(encoding="utf-8")
    assert f"link\t{links / 'auto-installed'}\t{managed_src}" in ledger_text
    assert "manual-active-old" not in ledger_text
    assert "manual-active-shared" not in ledger_text

    # 2. Switch to acme and run ordinary `--all`:
    #    - `auto-installed` (installed by skill-everywhere) IS removed;
    #    - `manual-active-old` and `manual-active-shared` (NOT adopted) are BOTH preserved!
    active_cfg = tmp_path / "xdg" / "tendcf" / "active-site"
    active_cfg.parent.mkdir(parents=True, exist_ok=True)
    active_cfg.write_text("acme\n", encoding="utf-8")

    # Also pre-install a manual symlink under the newly active tendcf root before running `--all`.
    (links / "manual-acme-only").symlink_to(acme_manual_src.resolve())

    r_switch = run(catalog, "--all")
    assert r_switch.returncode == 1  # unrecorded legacy collision on `manual-active-shared`
    assert not os.path.lexists(links / "auto-installed")
    assert (links / "manual-active-old").readlink() == manual_old_src
    assert (links / "manual-active-shared").readlink() == manual_shared_src
    assert (links / "acme-auto").readlink() == acme_auto_src.resolve()
    assert "manual-acme-only" not in ledger.read_text(encoding="utf-8")

    # 3. Switch back to legacy: `acme-auto` IS removed, while `manual-acme-only` (never adopted) IS preserved.
    active_cfg.unlink()
    r_back = run(catalog, "--all")
    assert r_back.returncode == 0, r_back.stdout + r_back.stderr
    assert not os.path.lexists(links / "acme-auto")
    assert (links / "manual-acme-only").readlink() == acme_manual_src.resolve()


def test_symlinked_ledger_lock_surfaces_error_and_preserves_existing_ledger(catalog, tmp_path):
    """Round 6 MED #2: refused merge-ledger (symlinked lock) MUST surface error and preserve prior ledger."""
    home, _, _, env = catalog
    env.pop("SKILL_EVERYWHERE_PRIVATE", None)
    env.pop("SKILL_EVERYWHERE_SITE", None)
    env.pop("OPS_ROOT", None)
    env.pop("TENDCF_SITE", None)
    env.pop("TENDCF_OPS_ROOT", None)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env["SKILL_EVERYWHERE_ONLY"] = "codex"
    env["SKILL_EVERYWHERE_NO_COPY"] = "1"

    lpriv = home / "ops" / "site-private" / "skills"
    lpriv.mkdir(parents=True)
    skill(lpriv, "first-skill")
    skill(lpriv, "second-skill")

    ledger_dir = tmp_path / "state" / "skill-everywhere"
    ledger = ledger_dir / "managed-links.tsv"
    lock_file = ledger_dir / "managed-links.lock"

    # 1. Seed a clean ledger via a normal install of `first-skill`.
    r1 = run(catalog, "first-skill")
    assert r1.returncode == 0, r1.stdout + r1.stderr
    prior_ledger = ledger.read_text(encoding="utf-8")
    assert "first-skill" in prior_ledger

    # 2. Replace the lock file with a symlink pointing outside the ledger directory.
    outside_lock = tmp_path / "outside-lock"
    lock_file.unlink()
    lock_file.symlink_to(outside_lock)

    # 3. Run the real `bin/skill-everywhere` entrypoint for `second-skill`:
    #    MUST surface the failure (exit 1 + stderr error) and preserve `managed-links.tsv` verbatim (no unlocked fallback!).
    r2 = run(catalog, "second-skill")
    assert r2.returncode == 1
    assert "failed to update skill ledger" in r2.stderr
    assert "refusing symlinked" in r2.stderr
    assert ledger.read_text(encoding="utf-8") == prior_ledger
    assert not outside_lock.exists()


def test_pi_collision_step_detects_identical_and_divergent_duplicates_and_ignores_same_realpath(catalog):
    """`--check --all` flags skills present in both ~/.pi/agent/skills and ~/.agents/skills."""
    home, public, _private, env = catalog
    bindir = Path(env["SKILL_EVERYWHERE_BIN_DIR"])
    pi_bin = bindir / "pi"
    pi_bin.write_text("#!/bin/sh\nexit 0\n")
    pi_bin.chmod(0o755)
    env["SKILL_EVERYWHERE_ONLY"] = "codex,pi"
    src_alpha = skill(public, "alpha")

    # Link cleanly first so baseline `--check --all` passes with 0 collisions.
    assert run(catalog, "--all").returncode == 0
    r_clean = run(catalog, "--check", "--all")
    assert r_clean.returncode == 0, r_clean.stdout + r_clean.stderr
    assert "pi skill collision" not in r_clean.stderr

    pi_skills = home / ".pi" / "agent" / "skills"
    agents_skills = home / ".agents" / "skills"
    pi_skills.mkdir(parents=True)

    # 1. Symlink to the exact same canonical SKILL.md is NOT a collision.
    (pi_skills / "alpha").symlink_to(src_alpha)
    r_same = run(catalog, "--check", "--all")
    assert r_same.returncode == 0, r_same.stdout + r_same.stderr
    assert "pi skill collision" not in r_same.stderr
    (pi_skills / "alpha").unlink()

    # 2. Identical duplicate copy in both dirs warns and exits 1 without deleting anything.
    (pi_skills / "chrome-use").mkdir()
    (agents_skills / "chrome-use").mkdir()
    (pi_skills / "chrome-use" / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n")
    (agents_skills / "chrome-use" / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n")
    r_ident = run(catalog, "--check", "--all")
    assert r_ident.returncode == 1
    assert "warning: pi skill collision: chrome-use" in r_ident.stderr
    assert "(identical; Pi loads both)" in r_ident.stderr
    assert (pi_skills / "chrome-use" / "SKILL.md").exists()

    # 3. Divergent copy warns with "differs" and exits 1, still leaving both copies intact.
    (pi_skills / "chrome-use" / "SKILL.md").write_text("---\nname: chrome-use\n---\nnewer\n")
    r_diff = run(catalog, "--check", "--all")
    assert r_diff.returncode == 1
    assert "warning: pi skill collision: chrome-use" in r_diff.stderr
    assert "differs" in r_diff.stderr
    assert (pi_skills / "chrome-use" / "SKILL.md").exists()
    assert (agents_skills / "chrome-use" / "SKILL.md").exists()


def test_global_hygiene_flags_and_migrates_collie_materialize_and_dangling_bg(catalog):
    """`--check --all` flags collie-materialize instruction copies and dangling ~/.local/bin/bg;
    `--adopt-legacy-links --all` atomically replaces them without touching user-authored files."""
    home, public, _private, env = catalog
    bindir = Path(env["SKILL_EVERYWHERE_BIN_DIR"])
    gemini_bin = bindir / "gemini"
    gemini_bin.write_text("#!/bin/sh\nexit 0\n")
    gemini_bin.chmod(0o755)
    skill(public, "alpha")
    env["SKILL_EVERYWHERE_ONLY"] = "codex,gemini"

    home_agents = home / "ops" / "site-public-djbclark" / "home-agents.md"
    home_agents.parent.mkdir(parents=True)
    home_agents.write_text("# Home Agents\n")
    bgrun_bin = home / "ops" / "site-public-djbclark" / "bin" / "bgrun"
    bgrun_bin.parent.mkdir(parents=True)
    bgrun_bin.write_text("#!/bin/sh\nexit 0\n")
    bgrun_bin.chmod(0o755)

    codex_file = home / ".codex" / "AGENTS.md"
    codex_file.parent.mkdir(parents=True)
    codex_file.write_text("<!-- collie-materialize: stale -->\nstale ~/ops/site-private-djbclark/bin/bg\n")
    gemini_file = home / ".gemini" / "GEMINI.md"
    gemini_file.parent.mkdir(parents=True)
    gemini_file.write_text("<!-- collie-materialize: stale -->\nstale ~/ops/site-private-djbclark/bin/bg\n")

    # Respect SKILL_EVERYWHERE_ONLY target selection: claude-only leaves codex/gemini instruction files alone.
    env["SKILL_EVERYWHERE_ONLY"] = "claude"
    r_claude_check = run(catalog, "--check", "--all")
    assert r_claude_check.returncode == 0
    assert "stale collie-materialize copy still present" not in r_claude_check.stderr
    assert run(catalog, "--adopt-legacy-links", "--all").returncode == 0
    assert not codex_file.is_symlink() and not gemini_file.is_symlink()
    env["SKILL_EVERYWHERE_ONLY"] = "codex,gemini"

    local_bin = home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    bg_link = local_bin / "bg"
    bg_link.symlink_to(home / "ops" / "site-public-djbclark" / "bin" / "bg")

    assert run(catalog, "--all").returncode == 0
    r_check = run(catalog, "--check", "--all")
    assert r_check.returncode == 1
    assert "stale collie-materialize copy still present" in r_check.stderr
    assert "dangling legacy wrapper symlink" in r_check.stderr

    r_adopt = run(catalog, "--adopt-legacy-links", "--all")
    assert r_adopt.returncode == 0, r_adopt.stdout + r_adopt.stderr
    assert codex_file.is_symlink() and codex_file.resolve() == home_agents.resolve()
    assert gemini_file.is_symlink() and gemini_file.resolve() == home_agents.resolve()
    assert not bg_link.exists() and not bg_link.is_symlink()
    bgrun_link = local_bin / "bgrun"
    assert bgrun_link.is_symlink() and bgrun_link.resolve() == bgrun_bin.resolve()

    # Non-collie-materialize custom files are left untouched.
    gemini_file.unlink()
    gemini_file.write_text("# custom user rules\n")
    r_custom = run(catalog, "--adopt-legacy-links", "--all")
    assert r_custom.returncode == 0
    assert not gemini_file.is_symlink() and gemini_file.read_text() == "# custom user rules\n"
    assert run(catalog, "--check", "--all").returncode == 0



def _gemini_setup(catalog):
    home, public, _, env = catalog
    source = skill(public, "graft")
    skill(public, "steps")
    gemini = home / ".gemini" / "skills"
    gemini.mkdir(parents=True)
    return home, public, source, gemini, (*catalog[:3], dict(env, SKILL_EVERYWHERE_ONLY="gemini"))


def test_graft_dry_run_and_remove_on_our_gemini_link(catalog):
    home, public, source, gemini, gc = _gemini_setup(catalog)
    (gemini / "graft").symlink_to(source, target_is_directory=True)
    dry = run(gc, "--dry-run", "graft")
    assert dry.returncode == 0 and (gemini / "graft").is_symlink()
    removed = run(gc, "--remove", "graft")
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert not (gemini / "graft").is_symlink() and (source / "SKILL.md").is_file()
    (gemini / "graft").mkdir()
    assert run(gc, "--remove", "graft").returncode == 0 and (gemini / "graft").is_dir()


def test_graft_other_symlinks_in_gemini_are_gaps_and_never_removed(catalog, tmp_path):
    home, public, source, gemini, gc = _gemini_setup(catalog)
    other = skill(tmp_path, "otherskill")
    for target in (public / "steps", other, tmp_path / "nowhere" / "graft"):  # another skill, another checkout, dangling
        link = gemini / "graft"
        link.symlink_to(target, target_is_directory=True)
        checked = run(gc, "--check", "--all")
        assert checked.returncode == 1 and "rewrites through it" in checked.stdout, checked.stdout
        applied = run(gc, "--all")
        assert applied.returncode == 0 and link.is_symlink() and link.readlink() == target
        assert "rewrites through" in applied.stderr
        link.unlink()


def test_dangling_own_gemini_graft_link_is_removed_on_remove(catalog):
    import shutil
    home, public, source, gemini, gc = _gemini_setup(catalog)
    link = gemini / "graft"
    link.symlink_to(public / "graft", target_is_directory=True)
    shutil.rmtree(source)  # the skill dir is gone: the link now dangles but still names our root exactly
    assert link.is_symlink() and not link.exists()
    applied = run(gc, "--remove", "graft")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert not link.is_symlink()


def test_dangling_link_into_another_own_root_is_removed_in_link_mode(catalog):
    home, public, source, gemini, gc = _gemini_setup(catalog)
    link = gemini / "graft"
    # the source lives in the public root; the link names the (absent) private root: dangling, exactly one of our roots
    link.symlink_to(catalog[1].parent / "private skills" / "graft", target_is_directory=True)
    assert link.is_symlink() and not link.exists()
    applied = run(gc, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert not link.is_symlink()


def test_graft_is_still_linked_into_other_targets(catalog):
    home, public, source, gemini, gc = _gemini_setup(catalog)
    applied = run(catalog, "--all")  # SKILL_EVERYWHERE_ONLY=codex
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert (home / ".agents" / "skills" / "graft").readlink() == source
    assert not (gemini / "graft").exists()


@pytest.mark.parametrize("name", ["./graft", "graft/", "../graft", ".graft"])
def test_explicit_names_must_be_safe(catalog, name):
    home, public, source, gemini, gc = _gemini_setup(catalog)
    result = run(gc, name)
    assert result.returncode == 2 and not (gemini / "graft").exists() and not (gemini / "graft").is_symlink()


def test_dangling_retired_ade_links_and_grokbot_copies_pruned_safely(catalog, tmp_path):
    """Issue #1454: --all / --check --all prune arbitrary dangling symlinks into present roots, never foreign/absent-root entries."""
    home, public, _, env = catalog
    env["SKILL_EVERYWHERE_ONLY"] = "codex,grokbot"
    skill(public, "steps")
    agents_dir = home / ".agents" / "skills"
    grok_dir = home / "agent-data" / "workflows"
    grok_dir.mkdir(parents=True)

    # 1. Dangling symlinks pointing into the present ADE root (unlisted retired skills)
    (agents_dir / "bigteam").symlink_to(public / "bigteam")
    (agents_dir / "cow-workspaces").symlink_to(public / "cow-workspaces")

    # 2. Managed Grok Bot copy of a retired ADE skill (source=djbclark-ade/skills/bigteam)
    retired_grok = grok_dir / "ade-bigteam"
    retired_grok.mkdir()
    (retired_grok / ".skill-everywhere").write_text("source=djbclark-ade/skills/bigteam\n", encoding="utf-8")
    (retired_grok / "SKILL.md").write_text("---\nname: bigteam\n---\n", encoding="utf-8")

    # An unavailable source symlink still represents a managed skill.
    unavailable_source = public / "linked-skill"
    unavailable_source.symlink_to(tmp_path / "offline-checkout" / "linked-skill")
    unavailable_link = agents_dir / "linked-skill"
    unavailable_link.symlink_to(unavailable_source)
    unavailable_copy = grok_dir / "ade-linked-skill"
    unavailable_copy.mkdir()
    (unavailable_copy / ".skill-everywhere").write_text(
        "source=djbclark-ade/skills/linked-skill\n", encoding="utf-8"
    )
    (unavailable_copy / "SKILL.md").write_text("---\nname: linked-skill\n---\n", encoding="utf-8")

    # 3. Entries that MUST NOT be touched:
    #    - foreign dangling symlink
    #    - dangling symlink into an ABSENT root (chrome-use root removed)
    #    - live symlink into an outside directory
    #    - real directory
    foreign_dangling = agents_dir / "foreign-gone"
    foreign_dangling.symlink_to(tmp_path / "other-place" / "foreign-gone")
    absent_chrome = Path(env["SKILL_EVERYWHERE_CHROME"])
    if absent_chrome.exists():
        shutil.rmtree(absent_chrome)
    absent_root_link = agents_dir / "chrome-skill"
    absent_root_link.symlink_to(absent_chrome / "chrome-skill")
    live_ext_src = tmp_path / "ext" / "live-ext"
    live_ext_src.mkdir(parents=True)
    live_ext_link = agents_dir / "live-ext"
    live_ext_link.symlink_to(live_ext_src)
    real_dir = agents_dir / "unmanaged-pack"
    real_dir.mkdir()
    (real_dir / "SKILL.md").write_text("---\nname: unmanaged-pack\n---\n", encoding="utf-8")

    # Named --check does NOT flag dangling retired links (keeps ade-update row parsing clean)
    assert run(catalog, "steps").returncode == 0
    named_chk = run(catalog, "--check", "steps")
    assert named_chk.returncode == 0, named_chk.stdout + named_chk.stderr
    assert "dangling retired" not in named_chk.stderr

    # --check --all fails with warnings for dangling retired ADE links and retired ADE copy
    chk_before = run(catalog, "--check", "--all")
    assert chk_before.returncode == 1
    assert "dangling retired skill link still present" in chk_before.stderr
    assert "bigteam" in chk_before.stderr and "cow-workspaces" in chk_before.stderr
    assert "retired ADE skill copy still present" in chk_before.stderr
    assert "linked-skill" not in chk_before.stderr
    assert "foreign-gone" not in chk_before.stderr
    assert "chrome-skill" not in chk_before.stderr

    # --dry-run --all previews removal without mutating disk
    dry = run(catalog, "--dry-run", "--all")
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "would remove retired" in dry.stdout
    assert (agents_dir / "bigteam").is_symlink()
    assert retired_grok.is_dir()

    # --all removes the dangling retired ADE links & copy while preserving every protected entry
    applied = run(catalog, "--all")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    assert "== dangling retired skills" in applied.stdout
    assert unavailable_link.readlink() == unavailable_source
    assert (unavailable_copy / "SKILL.md").is_file()
    assert not os.path.lexists(agents_dir / "bigteam")
    assert not os.path.lexists(agents_dir / "cow-workspaces")
    assert not retired_grok.exists()
    assert foreign_dangling.is_symlink()
    assert absent_root_link.is_symlink()
    assert live_ext_link.is_symlink() and live_ext_link.readlink() == live_ext_src
    assert real_dir.is_dir() and not real_dir.is_symlink()

    # Subsequent --check --all passes cleanly
    chk_after = run(catalog, "--check", "--all")
    assert chk_after.returncode == 0, chk_after.stdout + chk_after.stderr
