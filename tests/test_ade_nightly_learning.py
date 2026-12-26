"""Offline admission contracts; never launch a provider or touch live state."""
import importlib.util
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
spec = importlib.util.spec_from_file_location("nightly", BIN / "ade_nightly_learning.py")
nightly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nightly)


def cli(*args):
    return subprocess.run([sys.executable, str(BIN / "ade-nightly-learning"), *map(str, args)],
                          capture_output=True, text=True, timeout=10)


def test_exact_cap_restart_and_duplicate(tmp_path):
    ledger = tmp_path / "night.json"
    assert cli("init", ledger, "--limit", 100).returncode == 0
    assert cli("reserve", ledger, "--call-id", "first", "--tokens", 40).returncode == 0
    assert cli("reserve", ledger, "--call-id", "first", "--tokens", 40).returncode == 3
    assert cli("reserve", ledger, "--call-id", "retry", "--tokens", 60).returncode == 0
    assert cli("reserve", ledger, "--call-id", "last", "--tokens", 1).returncode == 3
    assert cli("init", ledger, "--limit", 1000).returncode == 2
    assert json.loads(ledger.read_text())["reservations"] == {"first": 40, "retry": 60}


@pytest.mark.parametrize("tokens", [True, False, -1, 0, 1.5, "10", None])
def test_invalid_token_counts(tmp_path, tokens):
    ledger = tmp_path / "night.json"
    with pytest.raises(ValueError):
        nightly.init_budget(ledger, tokens)
    nightly.init_budget(ledger, 10)
    with pytest.raises(ValueError):
        nightly.reserve(ledger, "a", tokens)
    assert json.loads(ledger.read_text())["reservations"] == {}


@pytest.mark.parametrize("body", [None, "broken", "[]", '{"limit":100}',
    '{"schema_version":1,"limit":10,"reservations":{"x":-1}}',
    '{"schema_version":true,"limit":10,"reservations":{}}',
    '{"schema_version":1,"limit":10,"reservations":{"x":11}}'])
def test_unavailable_or_corrupt_budget_is_refused(tmp_path, body):
    ledger = tmp_path / "night.json"
    if body is not None:
        ledger.write_text(body)
    result = cli("reserve", ledger, "--call-id", "next", "--tokens", 1)
    assert result.returncode == 2
    assert json.loads(result.stdout)["adoption_authorized"] is False
    if body is not None:
        assert ledger.read_text() == body
    else:
        assert not ledger.exists()


def test_concurrent_processes_cannot_overspend(tmp_path):
    ledger = tmp_path / "night.json"
    nightly.init_budget(ledger, 10)
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda i: cli("reserve", ledger, "--call-id", f"call-{i}", "--tokens", 3), range(6)))
    assert sorted(r.returncode for r in results) == [0, 0, 0, 3, 3, 3]
    assert sum(json.loads(ledger.read_text())["reservations"].values()) == 9


def test_failed_persistence_never_admits(tmp_path, monkeypatch):
    ledger = tmp_path / "night.json"
    nightly.init_budget(ledger, 10)
    def fail(*args):
        raise OSError("disk full")
    monkeypatch.setattr(nightly, "atomic_write", fail)
    with pytest.raises(OSError):
        nightly.reserve(ledger, "next", 1)
    assert json.loads(ledger.read_text())["reservations"] == {}


def manifest(*changes, injection="clear"):
    return {"changes": [{"path": p, "effect": e} for p, e in changes], "injection": injection}


@pytest.mark.parametrize("changes,kind", [
    ([("skills/retro/SKILL.md", "skill-local")], "skill-only"),
    ([("skills/retro/SKILL.md", "standing-order")], "standing-order"),
    ([("skills/retro/AGENTS.md", "skill-local")], "standing-order"),
    ([("AGENTS.md", "unknown")], "standing-order"),
    ([("cursor/home-agents.mdc", "other")], "standing-order"),
    ([("skills/a/SKILL.md", "skill-local"), ("bin/runner", "other")], "other"),
    ([("skills/a/SKILL.md", "unknown")], "other"),
    ([("skills/a/SKILL.md", "skill-local"), ("CLAUDE.md", "unknown")], "standing-order"),
])
def test_effect_classification(changes, kind):
    result = nightly.classify(manifest(*changes))
    assert result["classification"] == kind
    assert result["proposal_allowed"] is True
    assert result["reviewed_adoption_candidate"] == (kind == "skill-only")
    assert result["adoption_authorized"] is False


@pytest.mark.parametrize("injection", ["suspected", "unknown"])
@pytest.mark.parametrize("effect", ["skill-local", "standing-order", "other"])
def test_injection_blocks_every_proposal_kind(injection, effect):
    result = nightly.classify(manifest(("skills/a/SKILL.md", effect), injection=injection))
    assert result["proposal_allowed"] is False
    assert result["reviewed_adoption_candidate"] is False
    assert result["adoption_authorized"] is False


@pytest.mark.parametrize("path", ["/skills/a/SKILL.md", "skills/../AGENTS.md", "./skills/a/SKILL.md",
    "skills//a/SKILL.md", "skills/a/", "skills\\a\\SKILL.md", "skills/a\nSKILL.md", ""])
def test_noncanonical_paths_refused(path):
    with pytest.raises(ValueError):
        nightly.classify(manifest((path, "skill-local")))


@pytest.mark.parametrize("value", [{}, [], {"changes": [], "injection": "clear"},
    {"changes": [{"path": "skills/a/SKILL.md"}], "injection": "clear"},
    manifest(("skills/a/SKILL.md", "skill-local"), injection="benign"),
    manifest(("skills/a/SKILL.md", "skill-local"), ("skills/a/SKILL.md", "other"))])
def test_incomplete_or_conflicting_review_refused(value):
    with pytest.raises(ValueError):
        nightly.classify(value)


def test_cli_injection_hold(tmp_path):
    path = tmp_path / "review.json"
    path.write_text(json.dumps(manifest(("skills/a/SKILL.md", "skill-local"), injection="suspected")))
    result = cli("classify", path)
    assert result.returncode == 3
    assert json.loads(result.stdout)["blocked_reason"] == "injection-suspected"


def test_symlink_ledger_lock_manifest_and_atomic_write_refused(tmp_path):
    import os

    target = tmp_path / "target.json"
    target.write_text(json.dumps({"schema_version": 1, "limit": 10, "reservations": {}}))

    live_ledger = tmp_path / "live-ledger.json"
    live_ledger.symlink_to(target)
    assert cli("reserve", live_ledger, "--call-id", "a", "--tokens", 1).returncode == 2
    assert cli("init", live_ledger, "--limit", 10).returncode == 2
    with pytest.raises(ValueError, match="symlink"):
        nightly.atomic_write(live_ledger, {"schema_version": 1, "limit": 10, "reservations": {}})

    missing_target = tmp_path / "missing.json"
    broken_ledger = tmp_path / "broken-ledger.json"
    broken_ledger.symlink_to(missing_target)
    with pytest.raises(ValueError, match="already exists"):
        nightly.init_budget(broken_ledger, 10)
    assert not missing_target.exists()
    with pytest.raises(ValueError, match="symlink"):
        nightly.atomic_write(broken_ledger, {"schema_version": 1, "limit": 10, "reservations": {}})

    ledger_for_lock = tmp_path / "locked-ledger.json"
    lock_target = tmp_path / "lock-target"
    lock_path = tmp_path / "locked-ledger.json.lock"
    lock_path.symlink_to(lock_target)
    with pytest.raises(OSError):
        nightly.init_budget(ledger_for_lock, 10)
    assert not lock_target.exists()
    assert not ledger_for_lock.exists()

    manifest_target = tmp_path / "real-manifest.json"
    manifest_target.write_text(json.dumps(manifest(("skills/a/SKILL.md", "skill-local"))))
    linked_manifest = tmp_path / "linked-manifest.json"
    linked_manifest.symlink_to(manifest_target)
    result = cli("classify", linked_manifest)
    assert result.returncode == 2
    assert json.loads(result.stdout)["adoption_authorized"] is False
    assert os.path.islink(linked_manifest)


def test_nonregular_and_oversized_files_refused(tmp_path):
    import os

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert cli("classify", fifo).returncode == 2
    assert cli("reserve", fifo, "--call-id", "a", "--tokens", 1).returncode == 2
    with pytest.raises(ValueError, match="non-regular"):
        nightly.atomic_write(fifo, {"ok": True})

    fifo_lock_ledger = tmp_path / "fifo-lock-ledger.json"
    os.mkfifo(tmp_path / "fifo-lock-ledger.json.lock")
    with pytest.raises(ValueError, match="not a regular file"):
        nightly.init_budget(fifo_lock_ledger, 10)
    assert not fifo_lock_ledger.exists()

    oversized = tmp_path / "huge.json"
    oversized.write_text(" " * (nightly._MAX_JSON_BYTES + 1))
    assert cli("classify", oversized).returncode == 2
    assert cli("reserve", oversized, "--call-id", "a", "--tokens", 1).returncode == 2


@pytest.mark.parametrize("bad_json", [
    '{"schema_version":1,"limit":10,"limit":20,"reservations":{}}',
    '{"schema_version":1,"limit":10,"reservations":{"a":1,"a":2}}',
    '{"schema_version":1,"limit":NaN,"reservations":{}}',
    '{"schema_version":1,"limit":Infinity,"reservations":{}}',
    '{"schema_version":1,"limit":-Infinity,"reservations":{}}',
])
def test_strict_json_rejects_duplicates_and_nonfinite_in_ledger(tmp_path, bad_json):
    ledger = tmp_path / "night.json"
    ledger.write_text(bad_json, encoding="utf-8")
    result = cli("reserve", ledger, "--call-id", "b", "--tokens", 1)
    assert result.returncode == 2
    assert json.loads(result.stdout)["adoption_authorized"] is False
    assert ledger.read_text(encoding="utf-8") == bad_json


@pytest.mark.parametrize("bad_manifest", [
    '{"changes":[{"path":"skills/a/SKILL.md","effect":"skill-local"}],"injection":"clear","injection":"suspected"}',
    '{"changes":[{"path":"skills/a/SKILL.md","path":"AGENTS.md","effect":"skill-local"}],"injection":"clear"}',
    '{"changes":[{"path":"skills/a/SKILL.md","effect":"skill-local"}],"injection":"clear","extra":NaN}',
    '{"changes":[{"path":"skills/a/SKILL.md","effect":"skill-local"}],"injection":"clear","extra":Infinity}',
])
def test_strict_json_rejects_duplicates_and_nonfinite_in_manifest(tmp_path, bad_manifest):
    path = tmp_path / "review.json"
    path.write_text(bad_manifest, encoding="utf-8")
    result = cli("classify", path)
    assert result.returncode == 2
    assert json.loads(result.stdout)["adoption_authorized"] is False


def test_atomic_write_rejects_nan_without_clobbering(tmp_path):
    ledger = tmp_path / "night.json"
    nightly.init_budget(ledger, 10)
    before = ledger.read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        nightly.atomic_write(ledger, {"schema_version": 1, "limit": float("nan"), "reservations": {}})
    assert ledger.read_text(encoding="utf-8") == before
    assert [p.name for p in tmp_path.iterdir()] in (
        ["night.json", "night.json.lock"],
        ["night.json.lock", "night.json"],
    )


def test_ledger_and_lockfile_permissions_0600(tmp_path):
    import os
    import stat

    ledger = tmp_path / "night.json"
    lock = tmp_path / "night.json.lock"
    lock.write_text("", encoding="utf-8")
    os.chmod(lock, 0o644)
    old_umask = os.umask(0o000)
    try:
        nightly.init_budget(ledger, 10)
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(ledger.stat().st_mode) == 0o600
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_cli_empty_path_refused_without_touching_cwd(tmp_path):
    for args in [
        ("init", "", "--limit", "10"),
        ("reserve", "", "--call-id", "a", "--tokens", "1"),
        ("classify", ""),
    ]:
        result = subprocess.run(
            [sys.executable, str(BIN / "ade-nightly-learning"), *args],
            cwd=tmp_path, capture_output=True, text=True, timeout=10,
        )
        assert result.returncode == 2
        assert json.loads(result.stdout)["adoption_authorized"] is False
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("bad_path", [
    b"night.json",
    bytearray(b"night.json"),
    True,
    False,
    123,
    None,
    "",
    "   ",
    "night\x00.json",
    "night\x7f.json",
    "night\x85.json",
    " ~/night.json",
    ".",
    "..",
    "/",
    "sub/.",
    "sub/..",
    "sub/./",
    "night.json/",
    "night.json//",
    "~no_such_user_xyz/night.json",
])
def test_coerce_path_rejects_unsafe_inputs(bad_path):
    with pytest.raises(ValueError):
        nightly._coerce_path(bad_path)


def test_coerce_path_rejects_tilde_with_empty_or_unset_home(monkeypatch):
    for blank in ("", "   ", "\t\n"):
        monkeypatch.setenv("HOME", blank)
        with pytest.raises(ValueError):
            nightly._coerce_path("~/night.json")
        with pytest.raises(ValueError):
            nightly._coerce_path("~")
    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(ValueError):
        nightly._coerce_path("~/night.json")


def test_coerce_path_handles_fspath_and_expanduser_errors(monkeypatch):
    class BadFspath:
        def __fspath__(self):
            raise TypeError("nope")

    with pytest.raises(ValueError):
        nightly._coerce_path(BadFspath())

    monkeypatch.setenv("HOME", "synthetic-home")

    def boom(self):
        raise RuntimeError("no home")

    monkeypatch.setattr(Path, "expanduser", boom)
    with pytest.raises(ValueError):
        nightly._coerce_path("~/night.json")


@pytest.mark.parametrize("bad_char", ["\x7f", "\x80", "\x85", "\x9f"])
def test_classify_rejects_del_and_c1_control_chars(bad_char):
    with pytest.raises(ValueError):
        nightly.classify(manifest((f"skills/a/{bad_char}SKILL.md", "skill-local")))


def test_non_utf8_and_deeply_nested_json_exit_2(tmp_path):
    bad_utf8 = tmp_path / "bad.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    result = cli("classify", bad_utf8)
    assert result.returncode == 2
    assert json.loads(result.stdout)["adoption_authorized"] is False

    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    result = cli("classify", deep)
    assert result.returncode == 2
    assert json.loads(result.stdout)["adoption_authorized"] is False


def test_keyboard_interrupt_returns_130(monkeypatch):
    def interrupt(_path):
        raise KeyboardInterrupt()

    monkeypatch.setattr(nightly, "_read_json_file", interrupt)
    assert nightly.main(["classify", "review.json"]) == 130


def test_locked_uses_nonblock_and_refuses_fifo(tmp_path, monkeypatch):
    import os

    real_open = os.open
    seen_flags = []

    def spy_open(path, flags, *args, **kwargs):
        seen_flags.append((Path(path), flags))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)

    ledger = tmp_path / "night.json"
    with nightly.locked(ledger):
        pass
    assert seen_flags
    lock_path, flags = seen_flags[0]
    assert lock_path == tmp_path / "night.json.lock"
    assert flags & nightly._O_NONBLOCK == nightly._O_NONBLOCK
    assert flags & nightly._O_NOFOLLOW == nightly._O_NOFOLLOW
    assert flags & nightly._O_CLOEXEC == nightly._O_CLOEXEC

    fifo_ledger = tmp_path / "fifo-night.json"
    fifo_lock = tmp_path / "fifo-night.json.lock"
    os.mkfifo(fifo_lock)
    with pytest.raises(ValueError, match="not a regular file"):
        with nightly.locked(fifo_ledger):
            pass
    assert seen_flags[-1][0] == fifo_lock
    assert seen_flags[-1][1] & nightly._O_NONBLOCK == nightly._O_NONBLOCK
