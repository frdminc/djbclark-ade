"""bin/ade_config.py + bin/ade-config: schema_version=1 read-only effective config.

Synthetic fixtures under tests/fixtures/ade_config. Every test isolates HOME/local.toml.
No writes to repo config; no network/auth probes; no secret resolution.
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
FIX = REPO / "tests" / "fixtures" / "ade_config"
sys.path.insert(0, str(BIN))
import ade_config as ac  # noqa: E402
import ade_gates as ag  # noqa: E402


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Temp HOME so ~/.config/djbclark-ade/local.toml never touches the real one."""
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    # Clear isolated overrides unless a test sets them.
    monkeypatch.delenv("ROUTING_POLICY", raising=False)
    monkeypatch.delenv("GATES_TOML", raising=False)
    return h


def _local_write(home: Path, text: str) -> Path:
    path = home / ".config" / "djbclark-ade" / "local.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _run_cli(*args: str, home: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    e = {**os.environ, "HOME": str(home), "PATH": str(BIN) + os.pathsep + os.environ.get("PATH", "")}
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, "-I", "-B", str(BIN / "ade-config"), *args],
        capture_output=True,
        text=True,
        env=e,
        cwd=str(REPO),
        check=False,
    )


def test_legacy_effective_matches_routing_toml_and_clamped_gates(home):
    import tomllib

    eff = ac.load_effective(root=LEGACY_ROOT, home=home)
    shipped = tomllib.loads((LEGACY_CONFIG / "routing.toml").read_text())
    for key in ("routing", "lead", "dispatch", "substrate", "hermes", "calibrate", "service"):
        assert eff.data.get(key) == shipped.get(key)
    assert eff.data["schema_version"] == 1
    frontier, info = ag.load_frontier()
    assert eff.data["gates"]["frontier"] == frontier
    assert eff.provenance["routing_source"].endswith("config/routing.toml")
    assert eff.provenance["gates_source"].endswith("config/gates.toml")
    assert eff.provenance["local_config"] is None
    assert info["source"] == "gates.toml"


def test_local_override_preserves_sibling_lead_leaves(home):
    import tomllib

    shipped_lead = tomllib.loads((LEGACY_CONFIG / "routing.toml").read_text())["lead"]
    _local_write(home, (FIX / "local_sibling.toml").read_text())
    eff = ac.load_effective(root=REPO, home=home)
    assert eff.data["lead"]["fable_lead"] is False
    for key, value in shipped_lead.items():
        if key == "fable_lead":
            continue
        assert eff.data["lead"][key] == value


def test_local_service_array_replaces_whole_not_concat(home):
    _local_write(home, (FIX / "local_services_replace.toml").read_text())
    eff = ac.load_effective(root=REPO, home=home)
    names = [e["name"] for e in eff.data["service"]]
    assert names == ["only-local"]


def test_duplicate_service_identity_rejected(home, monkeypatch):
    monkeypatch.setenv("ROUTING_POLICY", str(FIX / "routing_dup_service.toml"))
    with pytest.raises(ac.ConfigError, match="duplicate service identity"):
        ac.load_effective(root=REPO, home=home, environ=dict(os.environ))


def test_unknown_schema_version_rejected(home):
    with pytest.raises(ac.ConfigError, match="unsupported schema_version"):
        ac.load_effective(
            root=REPO,
            home=home,
            new_config=FIX / "ade_unknown_version.toml",
        )


def test_invalid_new_config_rejected_no_legacy_fallback(home, tmp_path):
    # Write the intentionally malformed TOML in tmp_path so no broken `.toml` stays tracked for `bin/ade-lint`.
    invalid = tmp_path / "ade_invalid.toml"
    invalid.write_text("\nschema_version = 1\n[routing]\nkinds = [\n", encoding="utf-8")
    with pytest.raises(ac.ConfigError, match="not valid TOML"):
        ac.load_effective(
            root=REPO,
            home=home,
            new_config=invalid,
        )


def test_local_type_conflict_rejected(home):
    _local_write(home, (FIX / "local_type_conflict.toml").read_text())
    with pytest.raises(ac.ConfigError, match="type conflict"):
        ac.load_effective(root=REPO, home=home)


def test_routing_policy_isolates_domain_from_local(home, monkeypatch):
    import tomllib

    # Point routing at shipped file via env; local tries to flip fable_lead.
    monkeypatch.setenv("ROUTING_POLICY", str(LEGACY_CONFIG / "routing.toml"))
    _local_write(home, (FIX / "local_sibling.toml").read_text())
    eff = ac.load_effective(root=REPO, home=home, environ=dict(os.environ))
    shipped = tomllib.loads((LEGACY_CONFIG / "routing.toml").read_text())
    assert eff.data["lead"] == shipped["lead"]
    assert eff.data["lead"]["fable_lead"] is True
    assert eff.provenance["routing_env"] == str(LEGACY_CONFIG / "routing.toml")


def test_gates_toml_isolates_and_bad_frontier_is_closed(home, monkeypatch):
    monkeypatch.setenv("GATES_TOML", str(FIX / "gates_bad_frontier.toml"))
    # Also try a local gates widen that must be ignored under isolation.
    _local_write(
        home,
        "[gates.frontier]\nfrontier1_agent_calls_per_day = 2\nfrontier1_judged = 1\n",
    )
    eff = ac.load_effective(root=REPO, home=home, environ=dict(os.environ))
    assert eff.data["gates"]["frontier"] == ac.FRONTIER_DEFAULTS
    assert eff.provenance["gates_info"]["source"] == "code"
    assert eff.provenance["gates_env"] == str(FIX / "gates_bad_frontier.toml")


def test_local_legacy_agent_limits_warn_once_and_are_ignored(home, monkeypatch, capsys):
    monkeypatch.setattr(ac, "_WARNED_DEPRECATED_LIMITS", set())
    _local_write(home, """[routing]
canary_pools = ["codex"]
[dispatch]
inflight_cap = {codex = 1}
[[service]]
name = "codex"
max_parallel = 1
[gates.frontier]
frontier1_per_wave = 2
frontier2_per_wave = 1
[gates.floors.frontier]
frontier1_per_wave = {bound = 2}
frontier2_per_wave = {bound = 1}
""")
    keys = ("canary_pools", "inflight_cap", "max_parallel", "frontier1_per_wave", "frontier2_per_wave")
    for _ in range(2):
        effective = ac.load_effective(root=REPO, home=home, environ={}).data
        assert "canary_pools" not in effective["routing"]
        assert "inflight_cap" not in effective["dispatch"]
        assert "max_parallel" not in effective["service"][0]
        assert "frontier1_per_wave" not in effective["gates"]["frontier"]
    stderr = capsys.readouterr().err
    assert all(stderr.count(f"deprecated agent limit {key} is ignored") == 1 for key in keys)


def test_gate_loosen_clamped_to_code_defaults(home):
    eff = ac.load_effective(
        root=REPO,
        home=home,
        new_config=FIX / "ade_loose_gate.toml",
    )
    # 99 > bound 4 → code default 0; min_left 1.0 < 15 → code default 15
    assert eff.data["gates"]["frontier"]["frontier1_agent_calls_per_day"] == 0.0
    assert eff.data["gates"]["frontier"]["frontier1_min_left"] == 15.0


def test_missing_selected_routing_policy_errors(home, monkeypatch):
    missing = home / "no-such-routing.toml"
    monkeypatch.setenv("ROUTING_POLICY", str(missing))
    with pytest.raises(ac.ConfigError, match="not a regular file"):
        ac.load_effective(root=REPO, home=home, environ=dict(os.environ))


def test_check_ok_and_cli_makes_no_writes(home, tmp_path):
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("x")
    before = {
        "sentinel": sentinel.stat().st_mtime_ns,
        "routing": (LEGACY_CONFIG / "routing.toml").stat().st_mtime_ns,
        "gates": (LEGACY_CONFIG / "gates.toml").stat().st_mtime_ns,
    }
    errors, eff = ac.check(root=REPO, home=home)
    assert errors == []
    assert eff is not None
    proc = _run_cli("check", "--root", str(REPO), "--home", str(home), home=home)
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout
    assert sentinel.stat().st_mtime_ns == before["sentinel"]
    assert (LEGACY_CONFIG / "routing.toml").stat().st_mtime_ns == before["routing"]
    assert (LEGACY_CONFIG / "gates.toml").stat().st_mtime_ns == before["gates"]
    assert not (home / ".config" / "djbclark-ade" / "local.toml").exists()


def test_cli_get_and_diff_json(home):
    _local_write(home, (FIX / "local_sibling.toml").read_text())
    got = _run_cli(
        "get", "lead.fable_lead", "--root", str(REPO), "--home", str(home), "--json",
        home=home,
    )
    assert got.returncode == 0, got.stderr
    payload = json.loads(got.stdout)
    assert payload["value"] is False
    diff = _run_cli(
        "diff", "--root", str(REPO), "--home", str(home), "--json",
        home=home,
    )
    assert diff.returncode == 0, diff.stderr
    changes = json.loads(diff.stdout)["changes"]
    assert any(c["path"] == "lead.fable_lead" and c["after"] is False for c in changes)


def test_schema_file_present_and_check_sees_it(home):
    schema = REPO / "config" / "ade.schema.json"
    assert schema.is_file()
    data = json.loads(schema.read_text())
    assert data["title"] == "djbclark-ade effective config"
    assert data["properties"]["schema_version"]["const"] == 1
    errs = ac.validate_schema_file(schema)
    assert errs == []


def test_new_minimal_ade_toml_loads(home):
    eff = ac.load_effective(
        root=REPO,
        home=home,
        new_config=FIX / "ade_minimal.toml",
    )
    assert eff.data["lead"]["fable_lead"] is True
    assert eff.data["service"][0]["name"] == "claude"
    assert eff.data["gates"]["frontier"]["frontier1_agent_calls_per_day"] == 4.0


def test_mapping_table_covers_routing_and_gates():
    targets = {row[2] for row in ac.LEGACY_PROJECTION}
    assert "[routing]" in targets
    assert "[[service]]" in targets
    assert "[gates.frontier]" in targets
    assert "[gates.floors.frontier]" in targets
    assert "[model_tiers]" in targets


@pytest.fixture
def synthetic_root(tmp_path):
    """Only public tracked schema/legacy policy copied; no machine-local input."""
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    for name in ("ade.schema.json", "routing.toml", "gates.toml", "model-tiers.toml"):
        (root / "config" / name).write_bytes((LEGACY_CONFIG / name).read_bytes())
    return root


@pytest.mark.parametrize("text", [
    'routing = 1', 'lead = "bad"', 'dispatch = []', 'substrate = 1',
    'hermes = false', 'calibrate = 2', 'service = [1]',
    '[[service]]\nname = 1',
    '[gates]\nunknown = 1', '[gates]\nfrontier = 1',
    '[gates.frontier]\nfrontier1_agent_calls_per_day = "oops"',
    '[gates.frontier]\nmisspelled = 1',
    '[gates.frontier]\nfrontier1_agent_calls_per_day = true',
    '[gates.frontier]\nfrontier1_agent_calls_per_day = inf',
    '[gates.floors.frontier]\nfrontier1_agent_calls_per_day = 2',
    '[gates.floors.frontier.frontier1_agent_calls_per_day]\nbound = "oops"',
    '[gates.floors.frontier.frontier1_agent_calls_per_day]\nmisspelled = 1',
])
@pytest.mark.parametrize("location", ["new", "local"])
def test_raw_schema_failures_all_commands(home, synthetic_root, text, location):
    if location == "new":
        (synthetic_root / "config/ade.toml").write_text('schema_version = 1\n' + text)
    else:
        _local_write(home, text)
    errors, effective = ac.check(root=synthetic_root, home=home, environ={})
    assert errors and effective is None
    for command in (("check",), ("get", "schema_version"), ("diff",)):
        result = _run_cli(*command, "--root", str(synthetic_root), "--home", str(home), home=home)
        assert result.returncode == 1, (command, result.stdout, result.stderr)


@pytest.mark.parametrize("domain", ["routing", "gates"])
@pytest.mark.parametrize("location", ["new", "local"])
def test_invalid_raw_input_rejected_even_in_env_isolated_domain(home, synthetic_root, domain, location):
    text = 'routing = 1' if domain == "routing" else '[gates.frontier]\nmisspelled = "oops"'
    if location == "new":
        (synthetic_root / "config/ade.toml").write_text('schema_version = 1\n' + text)
    else:
        _local_write(home, text)
    env = {"ROUTING_POLICY" if domain == "routing" else "GATES_TOML":
           str(synthetic_root / "config" / ("routing.toml" if domain == "routing" else "gates.toml"))}
    with pytest.raises(ac.ConfigError):
        ac.load_effective(root=synthetic_root, home=home, environ=env)


@pytest.mark.parametrize("location", ["new", "local"])
@pytest.mark.parametrize("shape", ["directory", "dangling", "fifo", "unreadable"])
def test_present_unusable_input_never_falls_back(home, synthetic_root, monkeypatch, location, shape):
    path = synthetic_root / "config/ade.toml" if location == "new" else ac.default_local_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    if shape == "directory":
        path.mkdir()
    elif shape == "dangling":
        path.symlink_to(path.parent / "absent.toml")
    elif shape == "fifo":
        os.mkfifo(path)
    else:
        path.write_text('schema_version = 1\n')
        original_open = ac.os.open
        def denied(target, *args, **kwargs):
            if Path(target) == path:
                raise PermissionError(13, "Permission denied", str(path))
            return original_open(target, *args, **kwargs)
        monkeypatch.setattr(ac.os, "open", denied)
    errors, effective = ac.check(root=synthetic_root, home=home, environ={})
    assert errors and effective is None
    with pytest.raises(ac.ConfigError):
        ac.local_diff(root=synthetic_root, home=home, environ={})


def _pure_legacy_reader():
    """Compile only load_policy, its frontier_order check and its literal constants; no routing initialization."""
    import ast
    import tomllib
    tree = ast.parse((BIN / "route_agent.py").read_text())
    service = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Service")
    fields = {n.target.id for n in service.body if isinstance(n, ast.AnnAssign)}
    names = {"_SERVICE_REQUIRED", "LEAD_KEYS", "LEAD_ALL_KEYS", "LEAD_SWITCHES",
             "LEAD_PIPELINE_EFFORT_DEFAULT", "CLAUDE_EFFORT_LEVELS"}
    nodes = [n for n in tree.body if (
        isinstance(n, ast.FunctionDef) and n.name in ("load_policy", "_check_frontier_orders")
    ) or (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets))]
    namespace = {"Path": Path, "tomllib": tomllib, "Any": object, "SERVICE_KEYS": fields}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "pure_load_policy", "exec"), namespace)
    return namespace["load_policy"]


_LEGACY_BASE = '[routing]\n[dispatch]\n[hermes]\n[calibrate]\n'
_LEGACY_SERVICE = '[[service]]\nname="x"\ncli="x"\ngood_at={}\nbilling="free"\n'


@pytest.mark.parametrize("tail", [
    '[[service]]\nname="x"\n',
    _LEGACY_SERVICE + 'unknown = 1\n',
    _LEGACY_SERVICE + 'pool = ["one"]\n',
    _LEGACY_SERVICE + 'pool = ["one", 2]\n',
    _LEGACY_SERVICE + '[substrate]\nlifeline = 1\n',
    _LEGACY_SERVICE + '[lead]\nmodel = "opus"\n',
    _LEGACY_SERVICE + '[lead]\nmodel="opus"\neffort="ultra"\npipeline_model="sonnet"\n',
    _LEGACY_SERVICE + '[lead]\nmodel="opus"\neffort="high"\npipeline_model="sonnet"\nfable_lead=1\n',
    _LEGACY_SERVICE + '[lead]\nmodel="opus"\neffort="high"\npipeline_model="sonnet"\nunknown=1\n',
    'substrate = 1\n' + _LEGACY_SERVICE,
    'lead = 1\n' + _LEGACY_SERVICE,
])
def test_selected_legacy_failure_parity(home, synthetic_root, tmp_path, tail):
    # Root scalars must precede sections, rather than becoming calibrate leaves.
    prefix = ''
    if tail.startswith(('lead =', 'substrate =')):
        prefix, tail = tail.split('\n', 1)
        prefix += '\n'
    path = tmp_path / "routing-bad.toml"
    path.write_text(prefix + _LEGACY_BASE + tail)
    with pytest.raises(ValueError) as old:
        _pure_legacy_reader()(path)
    with pytest.raises(ac.ConfigError) as new:
        ac.load_effective(root=synthetic_root, home=home, environ={"ROUTING_POLICY": str(path)})
    assert str(new.value) == str(old.value)


@pytest.mark.parametrize("tail", [
    _LEGACY_SERVICE + '[dispatch.repo_overrides.x]\nfrontier_order = ["nope"]\n',
    _LEGACY_SERVICE + '[dispatch.repo_overrides.x]\nfrontier_order = ["x", "x"]\n',
    _LEGACY_SERVICE + '[dispatch.repo_overrides.x]\nfrontier_order = []\n',
    _LEGACY_SERVICE + '[dispatch.repo_overrides.x]\nfrontier_order = "x"\n',
    _LEGACY_SERVICE + '[dispatch.repo_overrides.X]\nfrontier_order = ["x"]\n',
])
def test_frontier_order_failure_parity(home, synthetic_root, tmp_path, tail):
    """rt-02: `ade_config.validate_frontier_orders` (router runtime, `ade-config check`) says what route_agent's pure legacy
    reader says, message for message."""
    path = tmp_path / "routing-bad.toml"
    path.write_text(_LEGACY_BASE + tail)
    with pytest.raises(ValueError) as old:
        _pure_legacy_reader()(path)
    eff = ac.load_effective(root=synthetic_root, home=home, environ={"ROUTING_POLICY": str(path)})
    with pytest.raises(ac.ConfigError) as new:
        ac.validate_frontier_orders(eff.data, ac.routing_label(eff.provenance))
    assert str(new.value) == str(old.value)


@pytest.mark.parametrize("lead", ['', '[lead]\nmodel="opus"\neffort="high"\npipeline_model="sonnet"\n'])
def test_selected_legacy_defaults_parity(home, synthetic_root, tmp_path, lead):
    path = tmp_path / "routing-valid.toml"
    path.write_text(_LEGACY_BASE + _LEGACY_SERVICE + lead)
    old = _pure_legacy_reader()(path)
    eff = ac.load_effective(root=synthetic_root, home=home, environ={"ROUTING_POLICY": str(path)})
    for key in ac.ROUTING_DOMAIN_KEYS:
        assert eff.data.get(key) == old.get(key)
    if lead:
        assert eff.data['lead']['pipeline_effort'] == 'high'
        assert 'fable_lead' not in eff.data['lead']


@pytest.mark.parametrize("effort", ["xhigh", "max"])
def test_lead_effort_accepts_xhigh_and_max(home, synthetic_root, tmp_path, effort):
    """Queue item 33 / #391: pin that [lead] effort accepts Paseo CLAUDE_EFFORT_LEVELS xhigh/max."""
    path = tmp_path / f"routing-lead-{effort}.toml"
    path.write_text(
        _LEGACY_BASE + _LEGACY_SERVICE
        + f'[lead]\nmodel="opus"\neffort="{effort}"\npipeline_model="sonnet"\npipeline_effort="{effort}"\n'
    )
    eff = ac.load_effective(root=synthetic_root, home=home, environ={"ROUTING_POLICY": str(path)})
    assert eff.data["lead"]["effort"] == effort
    assert eff.data["lead"]["pipeline_effort"] == effort


@pytest.mark.parametrize("mode", ["new", "legacy", "isolated"])
def test_floor_only_local_merges_raw_request_before_clamp(home, synthetic_root, mode):
    frontier = {'frontier1_agent_calls_per_day': 2}
    gates = {'frontier': frontier, 'floors': {'frontier': {'frontier1_agent_calls_per_day': {'bound': 1}}}}
    overlay = {'floors': {'frontier': {'frontier1_agent_calls_per_day': {'bound': 2}}}}
    local = '[gates.floors.frontier.frontier1_agent_calls_per_day]\nbound = 2\n'
    _local_write(home, local)
    prefix = 'gates.' if mode == "new" else ''
    text = (f'[{prefix}frontier]\nfrontier1_agent_calls_per_day=2\n'
            f'[{prefix}floors.frontier.frontier1_agent_calls_per_day]\nbound=1\n')
    env = {}
    if mode == "new":
        (synthetic_root / 'config/ade.toml').write_text('schema_version=1\n' + text)
    else:
        path = synthetic_root / 'config/gates.toml'
        path.write_text(text)
        if mode == "isolated":
            env['GATES_TOML'] = str(path)
    raw = gates if mode == "isolated" else ac.merge_maps(gates, overlay, path='gates')
    expected, _ = ac.clamp_frontier(raw['frontier'], raw['floors']['frontier'], source_label='test')
    eff = ac.load_effective(root=synthetic_root, home=home, environ=env)
    assert eff.data['gates']['frontier'] == expected
    assert expected['frontier1_agent_calls_per_day'] == (0 if mode == "isolated" else 2)


def test_schema_changes_are_enforced_and_unknown_assertions_fail(home, synthetic_root):
    path = synthetic_root / 'config/ade.schema.json'
    schema = json.loads(path.read_text())
    schema['properties']['routing']['additionalProperties'] = False
    path.write_text(json.dumps(schema))
    errors, _ = ac.check(root=synthetic_root, home=home, environ={})
    assert errors and 'unknown key' in errors[0]
    schema['properties']['routing']['additionalProperties'] = True
    schema['properties']['routing']['minProperties'] = 1
    path.write_text(json.dumps(schema))
    with pytest.raises(ac.ConfigError, match='unsupported schema keywords'):
        ac.load_effective(root=synthetic_root, home=home, environ={})


@pytest.mark.parametrize("text", [
    None, '', '[frontier]\nfrontier1_agent_calls_per_day="oops"',
    '[frontier]\nfrontier1_agent_calls_per_day=inf',
    '[frontier]\nunknown=1',
    '[frontier]\nfrontier1_agent_calls_per_day=2\n[floors.frontier]\nfrontier1_agent_calls_per_day="bad"',
    '[frontier]\nfrontier1_agent_calls_per_day=2\n[floors.frontier.frontier1_agent_calls_per_day]\nbound="bad"',
    '[frontier]\nfrontier1_agent_calls_per_day=2\n[floors.frontier.frontier1_agent_calls_per_day]\nbound=2',
])
def test_selected_legacy_gate_fallback_parity(home, synthetic_root, tmp_path, monkeypatch, text):
    path = tmp_path / 'legacy-gates.toml'
    if text is not None:
        path.write_text(text)
    monkeypatch.setenv('GATES_TOML', str(path))
    old, old_info = ag.load_frontier()
    new = ac.load_effective(root=synthetic_root, home=home, environ={'GATES_TOML': str(path)})
    assert new.data['gates']['frontier'] == old
    assert new.provenance['gates_info']['source'] == old_info['source']
    assert bool(new.provenance['gates_info']['toml_error']) == bool(old_info['toml_error'])


@pytest.mark.parametrize("location", ["new", "local"])
def test_r3_raw_duplicates_reject_before_routing_isolation(home, synthetic_root, location):
    duplicate = '[[service]]\nname="same"\n[[service]]\nname="same"\n'
    if location == "new":
        (synthetic_root / 'config/ade.toml').write_text('schema_version=1\n' + duplicate)
    else:
        _local_write(home, duplicate)
    env = {'ROUTING_POLICY': str(synthetic_root / 'config/routing.toml')}
    with pytest.raises(ac.ConfigError, match='duplicate service identity'):
        ac.load_effective(root=synthetic_root, home=home, environ=env)
    errors, eff = ac.check(root=synthetic_root, home=home, environ=env)
    assert eff is None and 'duplicate service identity' in errors[0]
    with pytest.raises(ac.ConfigError, match='duplicate service identity'):
        ac.local_diff(root=synthetic_root, home=home, environ=env)
    for command in [('check',), ('get', 'schema_version'), ('diff',)]:
        result = _run_cli(*command, '--root', str(synthetic_root), '--home', str(home),
                          home=home, env=env)
        assert result.returncode == 1, (result.stdout, result.stderr)
        assert 'duplicate service identity' in result.stdout + result.stderr


def _r3_cli_targets(command, root, home, placement):
    # All paths are explicit and synthetic, including deliberate decoy targets.
    root_flags = ['--root', str(root)]
    home_flags = ['--home', str(home)]
    tail = ['get', 'lead.model'] if command == 'get' else [command]
    if placement == 'before':
        return root_flags + home_flags + tail
    if placement == 'after':
        return tail + root_flags + home_flags
    if placement == 'mixed_root':
        return root_flags + tail + home_flags
    if placement == 'mixed_home':
        return home_flags + tail + root_flags
    if placement == 'repeated':
        return ['--root', str(root / 'decoy'), '--home', str(home / 'decoy')] + tail + root_flags + home_flags
    raise AssertionError(placement)


@pytest.mark.parametrize('command', ['check', 'get', 'diff'])
@pytest.mark.parametrize('placement', ['before', 'after', 'mixed_root', 'mixed_home', 'repeated'])
def test_r3_main_preserves_explicit_targets(home, synthetic_root, command, placement):
    import argparse
    import ast
    node = next(n for n in ast.parse((BIN / 'ade-config').read_text()).body
                if isinstance(n, ast.FunctionDef) and n.name == 'main')
    seen = {}
    def handler(args):
        seen.update(root=args.root, home=args.home)
        return 0
    namespace = {
        'argparse': argparse,
        'cmd_check': handler,
        'cmd_get': handler,
        'cmd_diff': handler,
        'cmd_set': handler,
        'cmd_export_unified': handler,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), 'actual ade-config.main', 'exec'), namespace)
    assert namespace['main'](_r3_cli_targets(command, synthetic_root, home, placement)) == 0
    assert seen == {'root': str(synthetic_root), 'home': str(home)}
    # Defaults remain compatible; stub handlers guarantee no default-home read.
    assert namespace['main'](['get', 'schema_version'] if command == 'get' else [command]) == 0
    assert seen == {'root': None, 'home': None}


@pytest.mark.parametrize('command', ['check', 'get', 'diff'])
@pytest.mark.parametrize('placement', ['before', 'after', 'mixed_root', 'mixed_home', 'repeated'])
def test_r3_cli_targets_hermetic(home, synthetic_root, command, placement):
    (synthetic_root / 'config/ade.toml').write_text('schema_version=1\n[lead]\nmodel="repo-target"\n')
    local = _local_write(home, '[lead]\nmodel="local-target"\n')
    # A missing --home must hit this synthetic decoy rather than the operator HOME.
    decoy_home = home / 'environment-home'
    decoy_home.mkdir()
    _local_write(decoy_home, 'invalid = [')
    args = _r3_cli_targets(command, synthetic_root, home, placement)
    proc = _run_cli(*args, '--json', home=decoy_home)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    payload = json.loads(proc.stdout)
    if command == 'check':
        assert payload['ok'] is True
        assert payload['provenance']['root'] == str(synthetic_root.resolve())
        assert payload['provenance']['local_config'] == str(local)
    elif command == 'get':
        assert payload['value'] == 'local-target'
    else:
        assert {'path': 'lead.model', 'before': 'repo-target', 'after': 'local-target'} in payload['changes']


@pytest.mark.parametrize('stray', ['[lead]\nfable_lead=false\n', 'not valid TOML ['])
def test_r3_diff_ignores_existing_supposedly_missing_baseline(home, synthetic_root, stray):
    new = synthetic_root / 'config/ade.toml'
    new.write_text('schema_version=1\n[lead]\nfable_lead=true\n')
    local = _local_write(home, '[lead]\nfable_lead=false\n')
    extra = local.with_name('local-missing-for-diff.toml')
    extra.write_text(stray)
    paths = (new, local, extra)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
    baseline = ac.load_without_local(root=synthetic_root, home=home, environ={})
    assert baseline.data['lead']['fable_lead'] is True
    assert baseline.provenance['local_config'] is None
    assert ac.Change('lead.fable_lead', True, False) in ac.local_diff(root=synthetic_root, home=home, environ={})
    result = _run_cli('diff', '--root', str(synthetic_root), '--home', str(home), '--json', home=home)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert {'path': 'lead.fable_lead', 'before': True, 'after': False} in json.loads(result.stdout)['changes']
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}


def test_r3_disabled_local_never_resolves_probes_or_reads_local_paths(home, synthetic_root, monkeypatch):
    (synthetic_root / 'config/ade.toml').write_text('schema_version=1\n')
    # Includes an explicit existing unusable override, which must not be probed.
    explicit_local = home / 'directory-override'
    explicit_local.mkdir()
    original_present, original_read = ac.input_present, ac.read_toml
    def no_resolution(*args, **kwargs):
        raise AssertionError('local path resolution attempted')
    def guarded_present(path):
        assert path != home and home not in path.parents, 'local path probed'
        return original_present(path)
    def guarded_read(path):
        assert path != home and home not in path.parents, 'local path read'
        return original_read(path)
    monkeypatch.setattr(ac, 'default_local_path', no_resolution)
    monkeypatch.setattr(ac, 'input_present', guarded_present)
    monkeypatch.setattr(ac, 'read_toml', guarded_read)
    baseline = ac.load_without_local(root=synthetic_root, home=home, environ={})
    disabled = ac.load_effective(root=synthetic_root, home=home, local_config=explicit_local,
                                 include_local=False, environ={})
    assert baseline.data == disabled.data
    assert disabled.provenance['local_config'] is None


@pytest.mark.parametrize("order, match", [
    ('["codexx", "claude"]', "names no known service: ['codexx']"),
    ('[]', "non-empty array"),
    ('["codex", "codex"]', "repeats a service"),
])
def test_check_refuses_a_bad_frontier_order_in_a_local_overlay_and_names_the_overlay(home, synthetic_root, order, match):
    """rt-02 (lead review B5/B6 of PR 708): `ade-config check` agrees with the router, and the error names the overlay."""
    local = _local_write(home, f"[dispatch.repo_overrides.tendcf]\nfrontier_order = {order}\n")
    errors, effective = ac.check(root=synthetic_root, home=home, environ={})
    assert effective is None and len(errors) == 1
    assert match in errors[0]
    assert str(local) in errors[0] and "local overlay" in errors[0]


def test_check_passes_the_shipped_frontier_order_and_a_good_overlay(home, synthetic_root):
    assert ac.check(root=synthetic_root, home=home, environ={})[0] == []
    _local_write(home, '[dispatch.repo_overrides.nix2cf]\nfrontier_order = ["claude", "codex"]\n')
    errors, effective = ac.check(root=synthetic_root, home=home, environ={})
    assert errors == []
    assert effective.data["dispatch"]["repo_overrides"]["nix2cf"]["frontier_order"] == ["claude", "codex"]
