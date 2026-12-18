"""config/ade.toml [model_tiers] + bin/model_tiers.py + bin/ade-model-tiers (2026-11-09).

S2 loader + promote core from docs/history/model-tiers-design.md. No network, no secrets.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
LEGACY_ROOT = REPO / "tests" / "fixtures" / "config" / "legacy"
LEGACY_CONFIG = LEGACY_ROOT / "config"
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import model_tiers as mt  # noqa: E402

CLI = BIN / "ade-model-tiers"


@pytest.fixture(autouse=True)
def _clear_tiers_cache():
    # Promotion tests reload the router. Its runtime tier snapshot now stays
    # fixed until an explicit reload, so restore it as well as the file cache.
    router = sys.modules.get("route_agent")
    previous = None
    if router is not None:
        previous = (router.POLICY, router.POLICY_PATH, router.POLICY_PROVENANCE,
                    router.MODEL_TIERS, router.SUBLIMIT_FAMILIES)
    mt.clear_cache()
    yield
    mt.clear_cache()
    if previous is not None:
        policy, path, provenance, tiers, families = previous
        router.POLICY_PATH = path
        router.apply_policy(policy)
        router.POLICY_PROVENANCE = provenance
        router.MODEL_TIERS, router.SUBLIMIT_FAMILIES = tiers, families


def test_shipped_file_matches_defaults():
    # Production baseline, not the frozen legacy-equivalence fixture (B4).
    drift = mt.defaults_match_file(REPO / "config" / "ade.toml")
    assert drift == [], drift


def test_load_shipped_file_is_source_file():
    tiers = mt.load(REPO / "config" / "ade.toml", use_cache=False)
    assert tiers.source == "file" and tiers.error is None
    assert tiers.role_id("claude", "frontier") == "claude-mythos-5-2"
    assert tiers.role_id("codex", "frontier") == "gpt-6-astra"


def test_retired_fable_5_1_id_classifies_as_former_frontier():
    """Fable 5.1 was replaced by 5.2 (2026-11-13); old transcripts still classify."""
    tiers = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False)
    assert mt.classify("claude-fable-5-1[1m]", tiers) == ("claude", "frontier", "former")
    assert mt.classify("claude-fable-5-2[1m]", tiers) == ("claude", "frontier", "former")
    assert mt.classify("claude-mythos-5-2", tiers) == ("claude", "frontier", "current")


def test_missing_file_falls_back_to_defaults(tmp_path, monkeypatch):
    missing = tmp_path / "nope.toml"
    monkeypatch.setenv("MODEL_TIERS_TOML", str(missing))
    mt.clear_cache()
    tiers = mt.load(missing, use_cache=False)
    assert tiers.source == "code" and tiers.error
    assert tiers.role_id("claude", "judgment") == "claude-opus-5-5"


def test_classify_aliases_prefixes_and_former():
    tiers = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False)
    # The bare alias of a former model is not matched by the former-id loop: it falls to the family regex, which is
    # unknown-in-family = frontier (strictest), so it stays fail-closed.
    assert mt.classify("fable", tiers) == ("claude", "frontier", "unknown")
    assert mt.classify("opus --effort high", tiers) == ("claude", "judgment", "current")
    assert mt.classify("anthropic/claude-opus-5-5", tiers) == ("claude", "judgment", "current")
    assert mt.classify("claude-fable-5-2[1m]", tiers) == ("claude", "frontier", "former")
    assert mt.classify("claude-mythos-5-2", tiers) == ("claude", "frontier", "current")
    assert mt.classify("gpt-6-astra", tiers) == ("codex", "frontier", "current")
    assert mt.classify("minimax-m3", tiers) == (None, None, "untiered")
    # Unknown in-family → frontier (fail closed / strictest).
    assert mt.classify("claude-fable-9-9", tiers) == ("claude", "frontier", "unknown")


def test_resolve_spellings():
    tiers = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False)
    assert mt.resolve("claude", "judgment", "claude", tiers) == "opus"
    assert mt.resolve("claude", "judgment", "omp", tiers) == "anthropic/claude-opus-5-5"
    assert mt.resolve("claude", "everyday", "copilot", tiers) == "claude-sonnet-5.5"
    assert mt.resolve("codex", "frontier", "codex", tiers) == "gpt-6-astra"


def test_id_dotted_preserves_name_prefix():
    """Copilot {id_dotted}: only the numeric version suffix becomes dotted."""
    assert mt._id_dotted("claude-opus-5-5") == "claude-opus-5.5"
    assert mt._id_dotted("claude-fable-5-2") == "claude-fable-5.2"
    assert mt._id_dotted("claude-haiku-5-5") == "claude-haiku-5.5"
    assert mt._id_dotted("claude-fable-6") == "claude-fable-6"
    assert mt._id_dotted("gpt-6-astra") == "gpt-6-astra"
    tiers = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False)
    # No per-model override → generated spelling, not claude.opus.5-5.
    assert mt.resolve("claude", "judgment", "copilot", tiers) == "claude-opus-5.5"
    assert mt.resolve("claude", "frontier", "copilot", tiers) == "claude-mythos-5.2"
    assert mt.resolve("claude", "bulk", "copilot", tiers) == "claude-haiku-5.5"


def test_frontier_tokens_and_sublimit_families():
    tiers = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False)
    toks = {t.lower() for t in mt.frontier_tokens(tiers)}
    assert "claude-mythos-5-2" in toks and "gpt-6-astra" in toks
    assert mt.sublimit_families(tiers) == ("fable",)


def test_promote_cascade_2_claude(tmp_path):
    src = (LEGACY_CONFIG / "model-tiers.toml").read_text()
    path = tmp_path / "model-tiers.toml"
    path.write_text(src)
    result = mt.promote(
        vendor="claude",
        new_id="claude-fable-6",
        reason="test promote",
        alias="fable",
        display_name="Fable 6",
        path=path,
        dry_run=False,
        today="2026-11-09",
    )
    assert result.changed and not result.dry_run
    after = result.after["vendor"]["claude"]["roles"]
    assert after["frontier"] == "claude-fable-6"
    assert after["judgment"] == "claude-mythos-5-2"
    assert after["everyday"] == "claude-sonnet-5-5"
    assert after["bulk"] == "claude-haiku-5-5"
    assert result.after["former"]["claude-opus-5-5"]["last_role"] == "judgment"
    # Reloaded file matches.
    reloaded = mt.load(path, use_cache=False)
    assert reloaded.source == "file"
    assert reloaded.role_id("claude", "frontier") == "claude-fable-6"
    assert mt.classify("claude-opus-5-5", reloaded)[2] == "former"
    # Shared alias "fable": frontier keeps it; displaced judgment uses canonical id
    # so the judgment role does not re-select the new frontier.
    assert mt.resolve("claude", "frontier", "claude", reloaded) == "fable"
    assert mt.resolve("claude", "judgment", "claude", reloaded) == "claude-mythos-5-2"
    assert mt.resolve("claude", "judgment", "claude-code", reloaded) == "claude-mythos-5-2"
    assert mt.resolve("claude", "judgment", "omp", reloaded) == "anthropic/claude-mythos-5-2"


def test_promote_dry_run_does_not_write(tmp_path):
    src = (LEGACY_CONFIG / "model-tiers.toml").read_text()
    path = tmp_path / "model-tiers.toml"
    path.write_text(src)
    before = path.read_text()
    result = mt.promote(
        vendor="codex",
        new_id="gpt-7-nova",
        reason="dry",
        path=path,
        dry_run=True,
        today="2026-11-09",
    )
    assert result.changed and result.dry_run
    assert path.read_text() == before
    assert result.after["vendor"]["codex"]["roles"]["frontier"] == "gpt-7-nova"
    assert result.after["vendor"]["codex"]["roles"]["judgment"] == "gpt-6-astra"


def test_promote_can_create_an_explicit_legacy_file_from_defaults(tmp_path):
    path = tmp_path / "new-model-tiers.toml"
    result = mt.promote(
        vendor="codex", new_id="gpt-7-nova", reason="first write",
        path=path, dry_run=False, today="2026-11-16",
    )
    assert result.changed and path.is_file()
    assert mt.load(path, use_cache=False).role_id("codex", "frontier") == "gpt-7-nova"


def test_promote_rejects_family_mismatch(tmp_path):
    path = tmp_path / "model-tiers.toml"
    path.write_text((LEGACY_CONFIG / "model-tiers.toml").read_text())
    with pytest.raises(mt.TiersError, match="family"):
        mt.promote(
            vendor="claude",
            new_id="gpt-7-nova",
            reason="bad",
            path=path,
            dry_run=True,
        )


def test_cli_show_validate_promote_dry_run(tmp_path):
    path = tmp_path / "model-tiers.toml"
    path.write_text((LEGACY_CONFIG / "model-tiers.toml").read_text())
    env = {**os.environ, "MODEL_TIERS_TOML": str(path)}

    r = subprocess.run(
        [sys.executable, "-I", str(CLI), "--root", str(tmp_path), "validate"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, r.stderr

    r = subprocess.run(
        [sys.executable, "-I", str(CLI), "--root", str(tmp_path), "show", "--json"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["vendor"]["claude"]["roles"]["frontier"] == "claude-mythos-5-2"

    r = subprocess.run(
        [
            sys.executable, "-I", str(CLI), "--root", str(tmp_path),
            "promote", "--vendor", "claude", "--new", "claude-fable-6",
            "--reason", "cli dry", "--dry-run", "--json",
        ],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["dry_run"] is True and out["changed"] is True
    assert out["after_roles"]["frontier"] == "claude-fable-6"
    assert path.read_text().startswith("# Model tiers")


def test_route_agent_reads_tiers():
    sys.path.insert(0, str(BIN))
    import route_agent as ra  # noqa: E402
    assert "fable" in {t.lower() for t in ra.frontier_model_tokens()}
    assert ra.is_frontier_model("claude-fable-5-2 --effort high")
    assert ra.is_frontier_model("claude-mythos-5-2 --effort high")
    assert ra.SUBLIMIT_FAMILIES == ("fable",)
    pub = ra.policy_public()
    assert pub["model_tiers"]["vendor"]["claude"]["roles"]["frontier"] == "claude-mythos-5-2"
    # Fable short: the frontier slice keeps Fable (operator 2026-11-13: wait, not degrade); judgment stays Opus.
    svc = next(s for s in ra.SERVICES if s.name == "claude")
    assert ra.suggest_model(svc, "frontier", {"sublimits": {"fable": 0.0}}).startswith("claude-mythos-5-2")
    assert ra.suggest_model(svc, "judgment", {}).startswith("opus")


def test_suggest_model_after_promote_shared_alias(tmp_path, monkeypatch):
    """After a promote that shares the alias, judgment resolves to the displaced canonical id, never the new frontier."""
    path = tmp_path / "model-tiers.toml"
    path.write_text((LEGACY_CONFIG / "model-tiers.toml").read_text())
    mt.promote(
        vendor="claude",
        new_id="claude-fable-6",
        reason="shared alias fallback",
        alias="fable",
        path=path,
        today="2026-11-09",
    )
    monkeypatch.setenv("MODEL_TIERS_TOML", str(path))
    mt.clear_cache()
    sys.path.insert(0, str(BIN))
    import importlib
    import route_agent as ra  # noqa: E402
    importlib.reload(ra)
    svc = next(s for s in ra.SERVICES if s.name == "claude")
    out = ra._model_tiers.resolve("claude", "judgment", "claude", ra.MODEL_TIERS)
    assert out.startswith("claude-mythos-5-2"), out
    assert not out.startswith("fable"), out
    # Frontier never falls back with the sublimit at zero (operator 2026-11-13); the service profile, not the promoted tmp tiers file, names the model.
    assert ra.suggest_model(svc, "frontier", {"sublimits": {"fable": 0.0}}).startswith("claude-mythos-5-2"), out


def test_load_effective_projects_model_tiers(tmp_path, monkeypatch):
    import ade_config as ac  # noqa: E402
    # Point at this checkout's config via --root semantics.
    effective = ac.load_effective(root=REPO, home=tmp_path, include_local=False)
    mt_pub = effective.data.get("model_tiers") or {}
    assert mt_pub.get("vendor", {}).get("claude", {}).get("roles", {}).get("frontier") == "claude-mythos-5-2"
    assert effective.provenance.get("model_tiers_source")
    assert any(
        m["legacy_file"] == "config/model-tiers.toml"
        for m in effective.provenance.get("mapping") or []
    )


# --- W16 (2026-11-12): pathless readers accept config/ade.toml before any writer does ---------


def _unified_root(tmp_path, monkeypatch):
    import re
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    text = (LEGACY_CONFIG / "model-tiers.toml").read_text()
    text = re.sub(r"^\[(meta|rank|vendor|model|former)", r"[model_tiers.\1", text, flags=re.M)
    (root / "config/ade.toml").write_text(
        "# outside-prefix-sentinel\nschema_version = 1\n" + text
        + "\n# outside-suffix-sentinel\n[gates.frontier]\nfrontier1_judged = 1\n"
    )
    monkeypatch.delenv("MODEL_TIERS_TOML", raising=False)
    monkeypatch.setattr(mt, "repo_root_from_here", lambda: root)
    mt.clear_cache()
    return root


def test_pathless_load_reads_unified_tiers(tmp_path, monkeypatch):
    root = _unified_root(tmp_path, monkeypatch)
    tiers = mt.load(use_cache=False)
    assert tiers.source == "file" and tiers.path == root / "config/ade.toml"
    assert mt.public_dict(tiers)["rank"] == mt.public_dict(mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False))["rank"]


def test_unified_writers_replace_only_the_tier_subtree(tmp_path, monkeypatch):
    root = _unified_root(tmp_path, monkeypatch)
    path = root / "config/ade.toml"
    before = path.read_bytes()
    prefix = before.split(b"[model_tiers.meta]", 1)[0]
    suffix = b"# outside-suffix-sentinel\n[gates.frontier]\nfrontier1_judged = 1\n"

    result = mt.set_role(
        vendor="claude", role="everyday", new_id="claude-sonnet-6-5",
        reason="unified writer", dry_run=False, today="2026-11-16",
    )
    after = path.read_bytes()
    assert result.path == path and result.changed
    assert result.after["meta"]["last_set_reason"] == "unified writer"
    assert mt._read_toml(path)[0]["model_tiers"]["meta"]["last_set_reason"] == "unified writer"
    assert after.startswith(prefix) and after.endswith(suffix)
    assert b'roles = { frontier = "claude-mythos-5-2", judgment = "claude-opus-5-5", everyday = "claude-sonnet-6-5"' in after
    assert mt.load(path, use_cache=False).role_id("claude", "everyday") == "claude-sonnet-6-5"

    promoted = mt.promote(
        vendor="claude", new_id="claude-fable-6", reason="unified promote",
        dry_run=False, today="2026-11-16",
    )
    assert promoted.changed
    assert path.read_bytes().startswith(prefix)
    assert path.read_bytes().endswith(suffix)
    assert mt.load(path, use_cache=False).role_id("claude", "frontier") == "claude-fable-6"


def test_unified_span_ignores_multiline_strings_and_finishes_large_preface_probe(tmp_path, monkeypatch):
    root = _unified_root(tmp_path, monkeypatch)
    path = root / "config/ade.toml"
    original = path.read_text()
    original = original.replace(
        "[model_tiers.rank]",
        '[model_tiers.rank]\nnote = """\n[not_a_table]\n# --- from config/not-a-domain ---\n"""',
        1,
    )
    path.write_text(original)
    data = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False).data
    rewritten = mt.rewrite_unified(path, data)
    assert "[not_a_table]" not in rewritten  # the whole old tier body is replaced
    assert rewritten.endswith("# outside-suffix-sentinel\n[gates.frontier]\nfrontier1_judged = 1\n")

    # The old nested preface regex was pathological on this non-matching tail.
    noisy = "[model_tiers.meta]\nschema = 1\n" + "".join(
        f"value{index} = 1\n" + " " * 40 + "\n" for index in range(2000)
    )
    noisy += "# next-domain-sentinel\n[other]\na = 1\n"
    path.write_text(noisy)
    rewritten = mt.rewrite_unified(path, data)
    assert rewritten.endswith("# next-domain-sentinel\n[other]\na = 1\n")


@pytest.mark.parametrize("foreign_header", ["[gates.frontier]", "  [ gates . frontier ]", "\t[[gates.frontier]]"])
def test_rewrite_stops_at_a_foreign_table_before_a_later_marker(tmp_path, monkeypatch, foreign_header):
    root = _unified_root(tmp_path, monkeypatch)
    path = root / "config/ade.toml"
    text = (
        "schema_version = 1\n[model_tiers.meta]\nschema = 1\nupdated = \"old\"\n\n"
        f"{foreign_header}\nfrontier1_judged = 1\n\n"
        "# --- from config/install.toml ---\n[[install.component]]\nid = \"keep\"\n"
    )
    path.write_text(text)
    data = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False).data
    rewritten = mt.rewrite_unified(path, data)
    assert f"{foreign_header}\nfrontier1_judged = 1" in rewritten
    assert rewritten.endswith("# --- from config/install.toml ---\n[[install.component]]\nid = \"keep\"\n")


@pytest.mark.parametrize("tier_header", ["[ model_tiers . meta ]", "[ \"model_tiers\" . meta ]", "[ 'model_tiers' . meta ]"])
def test_indented_tier_start_is_recognized(tmp_path, tier_header):
    suffix = "\t[ install . component ]\nid = \"keep\"\n"
    path = tmp_path / "ade.toml"
    path.write_text(f"schema_version = 1\n  {tier_header}\nschema = 1\n" + suffix)
    data = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False).data
    assert mt.rewrite_unified(path, data).endswith(suffix)


def test_quoted_final_tier_table_does_not_duplicate_or_invalidate_output(tmp_path, monkeypatch):
    import tomllib
    root = _unified_root(tmp_path, monkeypatch)
    path = root / "config/ade.toml"
    original = path.read_text().replace("[model_tiers.former]", "[\"model_tiers\".former]")
    path.write_text(original)
    before = tomllib.loads(original)
    rewritten = mt._target_text(path, before["model_tiers"], "unused legacy text")
    after = tomllib.loads(rewritten)
    assert rewritten.count("[model_tiers.former]") == 1
    assert "[\"model_tiers\".former]" not in rewritten
    assert after == before


@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("closing_quotes", [4, 5])
def test_toml_multiline_closing_quote_runs_do_not_hide_following_domain(tmp_path, quote, closing_quotes):
    marker = "# --- from config/install.toml ---"
    suffix = marker + "\n[[install.component]]\nid = \"keep\"\n"
    text = (
        "schema_version = 1\n[model_tiers.meta]\nschema = 1\n"
        f"note = {quote * 3}x{quote * closing_quotes}\n\n{suffix}"
    )
    import tomllib
    assert tomllib.loads(text)["model_tiers"]["meta"]["note"] == "x" + quote * (closing_quotes - 3)
    path = tmp_path / "ade.toml"
    path.write_text(text)
    data = mt.load(LEGACY_CONFIG / "model-tiers.toml", use_cache=False).data
    rewritten = mt.rewrite_unified(path, data)
    assert rewritten.endswith(suffix)


def test_atomic_write_does_not_append_a_newline(tmp_path):
    path = tmp_path / "atomic.txt"
    mt.atomic_write(path, "no-terminal-newline")
    assert path.read_bytes() == b"no-terminal-newline"


def test_env_override_and_explicit_path_ignore_unified(tmp_path, monkeypatch):
    _unified_root(tmp_path, monkeypatch)
    monkeypatch.setenv("MODEL_TIERS_TOML", str(tmp_path / "missing.toml"))
    assert mt.unified_source() is None
    assert mt.load(tmp_path / "missing.toml", use_cache=False).source == "code"


def test_cli_writer_edits_root_whose_ade_toml_carries_tiers(tmp_path, monkeypatch):
    root = _unified_root(tmp_path, monkeypatch)
    path = root / "config/ade.toml"
    before = path.read_bytes()
    argv = [sys.executable, "-I", "-B", str(BIN / "ade-model-tiers"), "--root", str(root), "set",
            "--vendor", "claude", "--role", "everyday", "--id", "claude-sonnet-6-5",
            "--reason", "probe", "--json"]
    env = {k: v for k, v in os.environ.items() if k != "MODEL_TIERS_TOML"}
    r = subprocess.run(argv + ["--dry-run"], capture_output=True, text=True, check=False, env=env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["path"] == str(path)
    assert path.read_bytes() == before
    r = subprocess.run(argv, capture_output=True, text=True, check=False, env=env)
    assert r.returncode == 0, r.stderr
    assert mt.load(path, use_cache=False).role_id("claude", "everyday") == "claude-sonnet-6-5"
    assert path.read_bytes().endswith(b"# outside-suffix-sentinel\n[gates.frontier]\nfrontier1_judged = 1\n")


def test_unreadable_unified_file_is_an_error_not_a_legacy_fallback(tmp_path, monkeypatch):
    root = _unified_root(tmp_path, monkeypatch)
    (root / "config/ade.toml").write_text("not = [valid\n")
    with pytest.raises(mt.TiersError):
        mt.unified_source()
