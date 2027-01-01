"""W16 (2026-11-12): config/ade.toml generation, equivalence proof and consumer acceptance."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import ade_config as ac  # noqa: E402
import ade_config_edit as edit  # noqa: E402
import ade_config_export as acx  # noqa: E402
import model_tiers as mt  # noqa: E402

LEGACY = ("routing.toml", "gates.toml", "model-tiers.toml", "install.toml", "context-budget.toml",
          "ade.schema.json", "install.schema.json")


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "repo"
    (r / "config").mkdir(parents=True)
    for name in LEGACY:
        shutil.copy2(REPO / "tests/fixtures/config/legacy/config" / name, r / "config" / name)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("ROUTING_POLICY", "GATES_TOML", "MODEL_TIERS_TOML"):
        monkeypatch.delenv(name, raising=False)
    return r


def effective(root: Path, tmp_path: Path):
    home = tmp_path / "empty-home"
    home.mkdir(exist_ok=True)
    return ac.load_effective(root=root, home=home, environ={}, include_local=False)


def test_shipped_legacy_files_round_trip_and_keep_comments(root, tmp_path):
    text = acx.generate_unified(root)
    # Canonicalize regenerated tier formatting/comments on both sides while
    # retaining exact comparison of tier data and every other domain's bytes.
    production = (REPO / "config/ade.toml").read_text()
    assert tomllib.loads(production)["model_tiers"] == tomllib.loads(text)["model_tiers"], (
        "production/frozen-fixture model_tiers data drifted (including writer reason metadata)"
    )
    production_path = tmp_path / "production-ade.toml"
    production_path.write_text(production)
    production_canonical = mt.rewrite_unified(
        production_path, tomllib.loads(production)["model_tiers"]
    )
    expected_path = tmp_path / "expected-ade.toml"
    expected_path.write_text(text)
    expected_canonical = mt.rewrite_unified(
        expected_path, tomllib.loads(text)["model_tiers"]
    )
    assert production_canonical == expected_canonical, (
        "production unified config drifted from the frozen legacy fixture projection; "
        "regenerate with bin/ade-config export-unified and, after an intentional "
        "tier change, update the frozen model-tiers fixture data"
    )
    parsed = tomllib.loads(text)
    assert parsed["schema_version"] == 1
    assert {"routing", "lead", "service", "gates", "model_tiers", "install", "keys", "context_budget"} <= set(parsed)
    routing_comment = next(l for l in (root / "config/routing.toml").read_text().splitlines() if l.startswith("# Machine"))
    assert routing_comment in text
    assert "[keys.ANTHROPIC_API_KEY]" in text and "[[key]]" not in text
    assert "\n[gates.frontier]" in text and "\n[context_budget.budget]" in text
    # installing it makes the unified file the repo base with an identical effective tree
    (root / "config/ade.toml").write_text(text)
    new = effective(root, tmp_path)
    for name in LEGACY[:5]:
        (root / "config" / name).unlink()
    new_only = effective(root, tmp_path)
    assert edit.values_equal(new.data, new_only.data)
    assert new_only.provenance["routing_source"].endswith("ade.toml")


def test_cli_stdout_write_check_cycle(root):
    def cli(*args):
        env = {k: v for k, v in os.environ.items() if k not in {"ROUTING_POLICY", "GATES_TOML", "MODEL_TIERS_TOML"}}
        return subprocess.run([sys.executable, "-I", "-B", str(BIN / "ade-config"), "--root", str(root), *args],
                              capture_output=True, text=True, env=env, check=False)
    out = cli("export-unified")
    assert out.returncode == 0 and out.stdout == acx.generate_unified(root)
    assert not (root / "config/ade.toml").exists()
    assert cli("export-unified", "--check").returncode == 2
    assert cli("export-unified", "--write").returncode == 0
    assert (root / "config/ade.toml").read_text() == out.stdout
    assert cli("export-unified", "--check").returncode == 0
    again = cli("export-unified", "--write")
    assert again.returncode == 1 and "refusing to overwrite" in again.stderr
    (root / "config/gates.toml").write_text((root / "config/gates.toml").read_text() + "\n# drift\n[floors.extra]\n")
    assert cli("export-unified", "--check").returncode in {1, 2}


def test_legacy_drift_in_policy_value_is_detected(root):
    acx.write_unified(root)
    gates = root / "config/gates.toml"
    gates.write_text(gates.read_text().replace("frontier1_agent_calls_per_day = ", "frontier1_agent_calls_per_day = 9", 1))
    code, _ = acx.check_unified(root)
    assert code == 1


def test_root_key_in_a_sectioned_file_is_refused(root):
    path = root / "config/gates.toml"
    path.write_text("stray = 1\n" + path.read_text())
    with pytest.raises(acx.ExportError, match="root keys"):
        acx.generate_unified(root)


def test_key_identity_line_with_comment_is_supported(root):
    path = root / "config/install.toml"
    path.write_text(path.read_text().replace('name = "ANTHROPIC_API_KEY"', 'name="ANTHROPIC_API_KEY"  # id', 1))
    # still a supported form (bare name line with a comment)
    acx.generate_unified(root)


def test_equivalence_proof_catches_a_mapping_slip(root, tmp_path):
    text = acx.generate_unified(root).replace("[gates.frontier]", "[gates.floors.zzz]", 1)
    with pytest.raises(acx.ExportError):
        acx.prove_equivalence(root, text)


def test_write_never_overwrites_a_symlink_or_file(root):
    (root / "config/ade.toml").symlink_to(root / "config/missing")
    with pytest.raises(acx.ExportError, match="refusing"):
        acx.write_unified(root)


def test_read_regular_helpers_reject_nul_invalid_utf8_and_oversized(tmp_path):
    with pytest.raises(acx.ExportError, match="NUL"):
        acx._read_regular_bytes(Path("bad\x00path.toml"))
    bad_utf8 = tmp_path / "bad.toml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(acx.ExportError, match="UTF-8"):
        acx._read_regular_text(bad_utf8)
    big = tmp_path / "big.toml"
    big.write_bytes(b"12345")
    with pytest.raises(acx.ExportError, match="byte limit"):
        acx._read_regular_bytes(big, max_bytes=4)


def test_generate_unified_refuses_symlink_fifo_and_oversized_legacy_files(root, tmp_path):
    gates = root / "config/gates.toml"
    real_gates = tmp_path / "real-gates.toml"
    shutil.copy2(gates, real_gates)

    gates.unlink()
    gates.symlink_to(real_gates)
    with pytest.raises(acx.ExportError, match="symlink"):
        acx.generate_unified(root)

    gates.unlink()
    os.mkfifo(gates)
    with pytest.raises(acx.ExportError, match="not a regular file"):
        acx.generate_unified(root)

    gates.unlink()
    with gates.open("wb") as handle:
        handle.truncate(acx.MAX_CONFIG_BYTES + 1)
    with pytest.raises(acx.ExportError, match="byte limit"):
        acx.generate_unified(root)


def test_check_unified_refuses_symlink_fifo_oversized_and_bad_utf8(root, tmp_path):
    target = root / "config/ade.toml"
    real_target = tmp_path / "real-ade.toml"
    real_target.write_text(acx.generate_unified(root), encoding="utf-8")

    target.symlink_to(real_target)
    with pytest.raises(acx.ExportError, match="symlink"):
        acx.check_unified(root)

    target.unlink()
    target.symlink_to(tmp_path / "does-not-exist")
    with pytest.raises(acx.ExportError, match="symlink"):
        acx.check_unified(root)

    target.unlink()
    os.mkfifo(target)
    with pytest.raises(acx.ExportError, match="not a regular file"):
        acx.check_unified(root)

    target.unlink()
    with target.open("wb") as handle:
        handle.truncate(acx.MAX_CONFIG_BYTES + 1)
    with pytest.raises(acx.ExportError, match="byte limit"):
        acx.check_unified(root)

    target.unlink()
    target.write_bytes(b"\x80\x81")
    with pytest.raises(acx.ExportError, match="UTF-8"):
        acx.check_unified(root)


def test_prove_equivalence_refuses_symlink_schema_file(root, tmp_path):
    generated = acx.generate_unified(root)
    schema = root / "config/ade.schema.json"
    real_schema = tmp_path / "real-ade.schema.json"
    shutil.copy2(schema, real_schema)
    schema.unlink()
    schema.symlink_to(real_schema)
    with pytest.raises(acx.ExportError, match="symlink"):
        acx.prove_equivalence(root, generated)


def test_write_unified_refuses_dangling_symlink_without_temp_files(root):
    (root / "config/ade.toml").symlink_to(root / "config/missing")
    with pytest.raises(acx.ExportError, match="refusing"):
        acx.write_unified(root)
    assert list((root / "config").glob("ade.toml.*")) == []


def test_write_unified_refuses_symlink_parent_dir(tmp_path):
    real_repo = tmp_path / "real"
    (real_repo / "config").mkdir(parents=True)
    for name in LEGACY:
        shutil.copy2(REPO / "tests/fixtures/config/legacy/config" / name, real_repo / "config" / name)
    link_repo = tmp_path / "link"
    link_repo.mkdir()
    (link_repo / "config").symlink_to(real_repo / "config")
    with pytest.raises(acx.ExportError, match="symlink"):
        acx.write_unified(link_repo)
    assert not (real_repo / "config/ade.toml").exists()
    assert list((real_repo / "config").glob("ade.toml.*")) == []


def test_write_unified_sets_mode_0644_and_cleans_temp_on_failure(root, monkeypatch):
    old_umask = os.umask(0o077)
    try:
        written = acx.write_unified(root)
    finally:
        os.umask(old_umask)
    assert (written.stat().st_mode & 0o777) == 0o644
    assert list((root / "config").glob("ade.toml.*")) == []

    written.unlink()

    def fail_link(_src, _dst):
        raise OSError("link failed")

    monkeypatch.setattr(os, "link", fail_link)
    with pytest.raises(acx.ExportError, match="cannot publish"):
        acx.write_unified(root)
    assert not written.exists()
    assert list((root / "config").glob("ade.toml.*")) == []

    def interrupt_link(_src, _dst):
        raise KeyboardInterrupt("stop")

    monkeypatch.setattr(os, "link", interrupt_link)
    with pytest.raises(KeyboardInterrupt, match="stop"):
        acx.write_unified(root)
    assert not written.exists()
    assert list((root / "config").glob("ade.toml.*")) == []

    created_fds = []
    closed_fds = []
    real_mkstemp = acx.tempfile.mkstemp
    real_close = os.close

    def tracking_mkstemp(*args, **kwargs):
        fd, name = real_mkstemp(*args, **kwargs)
        created_fds.append(fd)
        return fd, name

    def tracking_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    real_fdopen = os.fdopen

    def fail_fdopen(fd, *args, **kwargs):
        if fd in created_fds:
            raise OSError("fdopen failed")
        return real_fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(acx.tempfile, "mkstemp", tracking_mkstemp)
    monkeypatch.setattr(os, "close", tracking_close)
    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    with pytest.raises(acx.ExportError, match="cannot write temporary file"):
        acx.write_unified(root)
    assert len(created_fds) == 1
    assert created_fds[0] in closed_fds
    assert not written.exists()
    assert list((root / "config").glob("ade.toml.*")) == []


def test_generate_unified_wraps_malformed_toml_and_recursion_error(root, monkeypatch):
    gates = root / "config/gates.toml"
    gates.write_text("[broken\n", encoding="utf-8")
    with pytest.raises(acx.ExportError, match="invalid TOML"):
        acx.generate_unified(root)

    def raise_recursion(_body):
        raise RecursionError("too deep")

    monkeypatch.setattr(acx.tomllib, "loads", raise_recursion)
    with pytest.raises(acx.ExportError, match="invalid TOML"):
        acx.generate_unified(root)


@pytest.mark.parametrize(
    "header",
    [
        "[]",
        "[   ]",
        "[[]]",
        "[[   ]]",
        "[unclosed",
        "[[unclosed]",
        "[[a] ]",
        "[a]]",
        "[a] trailing",
        "[[[a]]]",
        '["unterminated]',
        "not_a_header",
    ],
)
def test_trailer_rejects_malformed_headers(header):
    with pytest.raises(acx.ExportError):
        acx._trailer(header)


@pytest.mark.parametrize(
    "body",
    [
        "[]\n",
        "[unclosed\n",
        "[[a]\n",
        "[a]]\n",
        "k = [1, 2\n",
        'k = "unterminated\n',
        "k = [1}\n",
    ],
)
def test_sections_rejects_malformed_headers_and_brackets(body):
    with pytest.raises(acx.ExportError):
        acx._sections(body)


def test_render_rejects_invalid_kind_or_empty_parts():
    with pytest.raises(acx.ExportError):
        acx._render([("invalid", ("a",), "", "\n")], lambda _k, p, b: (p, b))
    with pytest.raises(acx.ExportError):
        acx._render([("table", ("a",), "", "\n")], lambda _k, _p, b: ((), b))
