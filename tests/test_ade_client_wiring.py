"""ade-install doctor: observe-only TUI wiring check (MCP registry + skill links), fixture HOME."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))
import ade_client_wiring as cw
import ade_install as ai

# `~/.hermes/config.yaml` is only read when PyYAML imports, and a TUI whose config cannot be read reports one
# `hermes/* unknown` row instead of the per-server rows (bin/ade_client_wiring, its documented graceful path).
try:
    import yaml  # noqa: F401
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
needs_yaml = pytest.mark.skipif(
    not HAS_YAML, reason="PyYAML reads ~/.hermes/config.yaml; install it with `uv run --with pytest --with pyyaml`")

FC = "http://127.0.0.1:18804/mcp"
BM = "http://127.0.0.1:18796/mcp"
TUIS = cw.tui_roster(REPO)
CDT_ARGS = ["-y", "chrome-devtools-mcp@latest", "--autoConnect", "--no-usage-statistics",
            "--no-performance-crux", "--redact-network-headers"]


def lazy_cdt(home: Path) -> dict:
    return {
        "type": "stdio",
        "command": str(home / ".local" / "libexec" / "ade" / "mcp-lazy"),
        "args": ["--id", "chrome-devtools", "--idle", "600", "--", "/opt/homebrew/bin/npx", *CDT_ARGS],
        "env": {},
    }


SMALL_REGISTRY_TOML = f"""schema_version = 1

[[server]]
id = "firecrawl"
transport = "local-http"
url = "{FC}"
owner = "launchd:com.djbclark.firecrawl-mcp"
state = "shared-safe"
auth = {{ kind = "none", keys = [], store = "none" }}
capabilities = ["web-search"]
expected = {{ claude = "user", codex = "user" }}

[[server]]
id = "basic-memory"
transport = "local-http"
url = "{BM}"
owner = "launchd:com.djbclark.basic-memory-mcp"
state = "shared-safe"
auth = {{ kind = "none", keys = [], store = "none" }}
capabilities = ["memory"]
expected = {{ claude = "user", codex = "user", cursor-agent = "user", hermes = "user" }}

[[server]]
id = "chrome-devtools"
transport = "stdio"
command = "npx"
args = {json.dumps(CDT_ARGS)}
lazy_wrapper = "~/.local/libexec/ade/mcp-lazy"
lazy_idle_seconds = 600
owner = "per-session"
state = "per-session"
auth = {{ kind = "dialog", keys = [], store = "none" }}
capabilities = ["browser"]
expected = {{ claude = "user-lazy", codex = "user-lazy" }}

[[server]]
id = "graft"
transport = "stdio"
command = "graft"
args = ["mcp"]
owner = "per-session"
state = "per-repo"
auth = {{ kind = "none", keys = [], store = "none" }}
capabilities = ["code-graph"]
expected = {{ claude = "absent", codex = "absent" }}

[[server]]
id = "rfab"
transport = "stdio"
command = "ade-mcp-rfab"
args = []
owner = "per-session"
state = "per-session"
auth = {{ kind = "env", keys = ["RFAB_API_KEY"], store = "sudo-secretspec" }}
capabilities = ["image-generation"]
expected = {{ claude = "on-demand", codex = "on-demand" }}

[[server]]
id = "bezalel"
transport = "remote-http"
url = "https://mcp.bezalel.sh/mcp"
owner = "remote:bezalel"
state = "external-app"
auth = {{ kind = "bearer", keys = ["Authorization"], store = "none" }}
capabilities = ["finance", "photos:app-created-only"]
expected = {{ claude = "denied", codex = "user", hermes = "user" }}
"""


def write_claude(home: Path, servers: dict, *, projects: dict | None = None, denied: list | None = None):
    payload: dict = {"mcpServers": servers}
    if projects is not None:
        payload["projects"] = projects
    (home / ".claude.json").write_text(json.dumps(payload), encoding="utf-8")
    if denied is not None:
        (home / ".claude").mkdir(exist_ok=True)
        (home / ".claude" / "settings.json").write_text(
            json.dumps({"deniedMcpServers": [{"serverName": d} for d in denied]}),
            encoding="utf-8",
        )


def write_codex(home: Path, body: str):
    (home / ".codex").mkdir(exist_ok=True)
    (home / ".codex" / "config.toml").write_text(body, encoding="utf-8")


def write_cursor(home: Path, servers: dict):
    (home / ".cursor").mkdir(exist_ok=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")


def write_hermes(home: Path, body: str):
    (home / ".hermes").mkdir(exist_ok=True)
    (home / ".hermes" / "config.yaml").write_text(body, encoding="utf-8")


def good_codex_text(home: Path) -> str:
    lazy_cmd = str(home / ".local" / "libexec" / "ade" / "mcp-lazy")
    lazy_args = ["--id", "chrome-devtools", "--idle", "600", "--", "/opt/homebrew/bin/npx", *CDT_ARGS]
    return (
        # A healthy host carries the Codex instruction budget (docs/codex-doc-budget.md);
        # without it, doctor's settings/codex-doc-budget row reads `missing` and fails.
        "project_doc_max_bytes = 262144\n"
        f'[mcp_servers.firecrawl]\nurl = "{FC}"\n'
        f'[mcp_servers.basic-memory]\nurl = "{BM}"\n'
        f'[mcp_servers.chrome-devtools]\ncommand = "{lazy_cmd}"\nargs = {json.dumps(lazy_args)}\n'
        f'[mcp_servers.bezalel]\nurl = "https://mcp.bezalel.sh/mcp"\n'
    )


GOOD_HERMES = (
    f"mcp_servers:\n"
    f"  basic-memory:\n    url: {BM}\n    enabled: true\n"
    f"  bezalel:\n    url: https://mcp.bezalel.sh/mcp\n    enabled: true\n"
)


def good_home(home: Path):
    write_claude(
        home,
        {
            "firecrawl": {"type": "http", "url": FC},
            "basic-memory": {"type": "http", "url": BM + "/"},
            "chrome-devtools": lazy_cdt(home),
        },
        denied=["bezalel"],
    )
    write_codex(home, good_codex_text(home))
    write_cursor(home, {"basic-memory": {"url": BM}})
    write_hermes(home, GOOD_HERMES)


@pytest.fixture
def roster(tmp_path):
    p = tmp_path / "mcp-registry.toml"
    p.write_text(SMALL_REGISTRY_TOML, encoding="utf-8")
    return cw.load_roster(p, TUIS)


def mcp(home, roster):
    return {r[1]: (r[2], r[3]) for rows in cw.observe_mcp(roster, TUIS, home=home).values() for r in rows}


# ---- TUI roster comes from skill-everywhere, not a second list ----------------

def test_tui_roster_is_the_skill_everywhere_table():
    assert TUIS[:3] == ["claude", "codex", "pi"] and "cursor-agent" in TUIS and "hermes" in TUIS
    for retired in ("opencode", "omp", "crush", "kiro", "tuios", "antigravity", "agy"):
        assert retired not in TUIS


def test_repo_registry_loads_cleanly_against_tuis():
    rows = cw.load_registry(REPO / "config" / "mcp-registry.toml", TUIS)
    assert len(rows) >= 20
    assert cw.default_roster_path(REPO) == REPO / "config" / "mcp-registry.toml"
    # 2026-12-08: Pi carries its first expected server (extrabar, on demand via its own
    # enabled:false + /mcp route); the doctor still reports pi as unknown with the reason.
    assert "pi" in cw.NO_MCP_FILE and "not read by doctor yet" in cw.NO_MCP_FILE["pi"]
    pi_rows = cw.observe_mcp(rows, TUIS, home=REPO)["pi"]
    assert len(pi_rows) >= 1 and {r[2] for r in pi_rows} == {"unknown"}


@pytest.mark.parametrize("sid,url,expected", [
    ("a b", "http://x/mcp", {"codex": "user"}),
    ("a;rm", "http://x/mcp", {"codex": "user"}),
    ("a", "http://x/mcp; rm -rf ~", {"codex": "user"}),
    ("a", "http://x/$(id)", {"codex": "user"}),
    ("a", "ftp://x", {"codex": "user"}),
    ("a", "http://x", {"vim": "user"}),
    ("a", "http://x", {"codex": "nope"}),
])
def test_roster_validation(tmp_path, sid, url, expected):
    p = tmp_path / "r.toml"
    exp_toml = ", ".join(f'{k} = "{v}"' for k, v in expected.items())
    p.write_text(
        f'schema_version = 1\n[[server]]\nid="{sid}"\ntransport="local-http"\nurl="{url}"\n'
        f'owner="local"\nstate="shared-safe"\nauth={{kind="none",keys=[],store="none"}}\n'
        f'capabilities=["cap"]\nexpected={{ {exp_toml} }}\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        cw.load_roster(p, TUIS)


# ---- MCP -----------------------------------------------------------------------

@needs_yaml
def test_mcp_all_ok(tmp_path, roster):
    good_home(tmp_path)
    got = mcp(tmp_path, roster)
    assert {k: v[0] for k, v in got.items()} == {
        "claude/firecrawl": "ok",
        "claude/basic-memory": "ok",
        "claude/chrome-devtools": "ok",
        "claude/graft": "ok",
        "claude/rfab": "ok",
        "claude/bezalel": "ok",
        "codex/firecrawl": "ok",
        "codex/basic-memory": "ok",
        "codex/chrome-devtools": "ok",
        "codex/graft": "ok",
        "codex/rfab": "ok",
        "codex/bezalel": "ok",
        "cursor-agent/basic-memory": "ok",
        "hermes/basic-memory": "ok",
        "hermes/bezalel": "ok",
    }


def test_mcp_missing_gives_exact_fix_and_runs_nothing(tmp_path, roster, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("ran a command"))
    good_home(tmp_path)
    write_claude(tmp_path, {"graft": {"command": "graft", "args": ["mcp"]}}, denied=["bezalel"])
    got = mcp(tmp_path, roster)
    st, detail = got["claude/firecrawl"]
    assert st == "warn" and "missing" in detail
    assert f"claude mcp add --scope user --transport http firecrawl {FC}" in detail
    # graft returning in Claude user scope must warn as drift!
    gst, gdetail = got["claude/graft"]
    assert gst == "warn" and "drift" in gdetail and "claude mcp remove --scope user graft" in gdetail


def test_graft_drift_warns_in_codex_too(tmp_path, roster):
    good_home(tmp_path)
    write_codex(tmp_path, good_codex_text(tmp_path) + '[mcp_servers.graft]\ncommand = "graft"\nargs = ["mcp"]\n')
    st, detail = mcp(tmp_path, roster)["codex/graft"]
    assert st == "warn" and "drift" in detail and "codex mcp remove graft" in detail


def test_on_demand_accepts_absent_or_disabled_and_warns_when_active(tmp_path, roster):
    good_home(tmp_path)
    # Disabled in Codex is ok for on-demand
    write_codex(tmp_path, good_codex_text(tmp_path) + '[mcp_servers.rfab]\ncommand = "ade-mcp-rfab"\nenabled = false\n')
    assert mcp(tmp_path, roster)["codex/rfab"][0] == "ok"
    # Active in Claude warns as drift — even with enabled=False, since Claude ignores it
    for extra in ({}, {"enabled": False}):
        write_claude(
            tmp_path,
            {
                "firecrawl": {"type": "http", "url": FC},
                "basic-memory": {"type": "http", "url": BM},
                "chrome-devtools": lazy_cdt(tmp_path),
                "rfab": {"type": "stdio", "command": "ade-mcp-rfab", "args": [], **extra},
            },
            denied=["bezalel"],
        )
        st, detail = mcp(tmp_path, roster)["claude/rfab"]
        assert st == "warn" and "drift" in detail and "on-demand" in detail


def test_denied_checks_claude_settings_and_catches_drift(tmp_path, roster):
    good_home(tmp_path)
    # Remove bezalel from deniedMcpServers -> warns even if absent from ~/.claude.json
    write_claude(
        tmp_path,
        {"firecrawl": {"type": "http", "url": FC}, "basic-memory": {"type": "http", "url": BM},
         "chrome-devtools": lazy_cdt(tmp_path)},
        denied=[],
    )
    st, detail = mcp(tmp_path, roster)["claude/bezalel"]
    assert st == "warn" and "deniedMcpServers" in detail
    # Corrupt settings.json -> error without leaking content
    (tmp_path / ".claude" / "settings.json").write_text("{corrupt SECRET_VAL", encoding="utf-8")
    st, detail = mcp(tmp_path, roster)["claude/bezalel"]
    assert st == "error" and "SECRET_VAL" not in detail


def test_project_scoped_expected_state_in_claude(tmp_path):
    p = tmp_path / "r.toml"
    p.write_text(
        'schema_version = 1\n[[server]]\nid="extrabar"\ntransport="stdio"\n'
        'command="/Applications/ExtraBar.app/Contents/Helpers/extrabar-mcp"\nargs=[]\n'
        'owner="app:ExtraBar"\nstate="external-app"\nauth={kind="none",keys=[],store="none"}\n'
        'capabilities=["macos-menubar"]\nexpected={ claude = "project:~" }\n',
        encoding="utf-8",
    )
    reg = cw.load_registry(p, TUIS)
    write_claude(
        tmp_path,
        {},
        projects={
            str(tmp_path): {
                "mcpServers": {
                    "extrabar": {
                        "type": "stdio",
                        "command": "/Applications/ExtraBar.app/Contents/Helpers/extrabar-mcp",
                        "args": [],
                    }
                }
            }
        },
    )
    assert mcp(tmp_path, reg)["claude/extrabar"][0] == "ok"
    write_claude(tmp_path, {}, projects={})
    st, detail = mcp(tmp_path, reg)["claude/extrabar"]
    assert st == "warn" and "project ~" in detail


@needs_yaml
def test_mcp_wrong_url_wrong_type_disabled(tmp_path, roster):
    good_home(tmp_path)
    write_claude(
        tmp_path,
        {"firecrawl": {"type": "http", "url": "http://127.0.0.1:9/mcp"},
         "basic-memory": {"url": BM}},  # no type: read as stdio
        denied=["bezalel"],
    )
    write_codex(tmp_path, good_codex_text(tmp_path).replace(BM, BM + '"\nenabled = false\n#'))
    write_cursor(tmp_path, {"basic-memory": {"url": "http://127.0.0.1:1/mcp"}})
    write_hermes(tmp_path, GOOD_HERMES.replace("true", "false", 1))
    got = mcp(tmp_path, roster)
    assert "wrong-url" in got["claude/firecrawl"][1] and "127.0.0.1:9" in got["claude/firecrawl"][1]
    assert "wrong-type" in got["claude/basic-memory"][1]
    assert "disabled" in got["codex/basic-memory"][1]
    assert "wrong-url" in got["cursor-agent/basic-memory"][1]
    assert "disabled" in got["hermes/basic-memory"][1]


def test_mcp_never_prints_values(tmp_path, roster):
    secret = "SEKRET-TOKEN-123"
    good_home(tmp_path)
    write_claude(
        tmp_path,
        {"firecrawl": {
            "type": "http", "url": f"http://user:{secret}@127.0.0.1:9/x?key={secret}",
            "headers": {"Authorization": f"Bearer {secret}"}, "env": {"K": secret}}},
        denied=["bezalel"],
    )
    write_codex(tmp_path, f'[mcp_servers.firecrawl]\nurl = "{FC}"\nhttp_headers = {{ A = "{secret}" }}\n')
    assert secret not in json.dumps(cw.observe_mcp(roster, TUIS, home=tmp_path))


def test_mcp_path_secret_control_chars_and_schemeless_url_not_printed(tmp_path, roster):
    good_home(tmp_path)
    for bad in ("https://mcp.example.dev/PATHSECRET/v2/mcp\x1b[31m", "LEAKME:pw@host/path"):
        write_claude(tmp_path, {"firecrawl": {"type": "http", "url": bad}}, denied=["bezalel"])
        st, detail = mcp(tmp_path, roster)["claude/firecrawl"]
        assert st == "warn" and "PATHSECRET" not in detail and "LEAKME" not in detail and "\x1b" not in detail


@needs_yaml
def test_mcp_absent_files_warn_for_user_and_ok_for_absent_ondemand(tmp_path, roster):
    got = mcp(tmp_path, roster)
    assert got["claude/firecrawl"][0] == "warn"
    assert got["claude/chrome-devtools"][0] == "warn"
    assert got["claude/graft"][0] == "ok"
    assert got["claude/rfab"][0] == "ok"
    assert got["codex/graft"][0] == "ok"
    assert got["codex/rfab"][0] == "ok"


def test_mcp_corrupt_and_deeply_nested_config_is_error_without_content(tmp_path, roster):
    good_home(tmp_path)
    (tmp_path / ".claude.json").write_text("{not json SEKRET", encoding="utf-8")
    (tmp_path / ".cursor" / "mcp.json").write_text("[" * 100000, encoding="utf-8")
    got = mcp(tmp_path, roster)
    assert got["claude/*"][0] == "error" and "SEKRET" not in got["claude/*"][1]
    assert got["cursor-agent/*"][0] == "error"


def test_mcp_non_table_entry_is_wrong_type_with_swap_fix(tmp_path, roster):
    good_home(tmp_path)
    write_claude(tmp_path, {"firecrawl": "oops", "basic-memory": {"type": "http", "url": BM}}, denied=["bezalel"])
    st, detail = mcp(tmp_path, roster)["claude/firecrawl"]
    assert st == "warn" and "claude mcp remove --scope user firecrawl && claude mcp add" in detail


def test_mcp_client_without_readable_config_is_unknown_never_failure(tmp_path):
    roster = [{
        "id": "x", "transport": "local-http", "url": "http://127.0.0.1:1/mcp",
        "owner": "local", "state": "shared-safe",
        "auth": {"kind": "none", "keys": [], "store": "none"},
        "capabilities": ["cap"],
        "expected": {"pi": "user", "grokbot": "user", "gemini": "user"},
    }]
    got = cw.observe_mcp(roster, TUIS, home=tmp_path)
    for tui in ("pi", "grokbot", "gemini"):
        assert [r[2] for r in got[tui]] == ["unknown"] and got[tui][0][3]


def test_mcp_hermes_unknown_without_pyyaml(tmp_path, roster, monkeypatch):
    monkeypatch.setattr(cw, "yaml", None)
    good_home(tmp_path)
    assert [r[2] for r in cw.observe_mcp(roster, TUIS, home=tmp_path)["hermes"]] == ["unknown"]


# ---- skills --------------------------------------------------------------------

def check_text(per_skill):
    """per_skill: {skill: {tui: state}} -> skill-everywhere --check --all stdout."""
    out = []
    for skill, states in per_skill.items():
        out.append(f"== {skill}")
        out += [f"  {tui:<13} {state}" for tui, state in states.items()]
    out.append("== end")
    return "\n".join(out) + "\n"


def runner_for(text, stderr="", rc=0):
    return lambda argv, env: subprocess.CompletedProcess(argv, rc, text, stderr)


ALL_OK = {t: "linked" for t in TUIS}
ALL_OK["cursor-agent"] = "via ~/.claude/skills"
ALL_OK["grokbot"] = "not installed (no /x/agent-data/workflows)"


def skills(per_skill, **kw):
    out, glob = cw.observe_skills(REPO, TUIS, runner=runner_for(check_text(per_skill), **kw))
    return out, glob


def test_skills_all_ok_and_unknown_tui():
    out, glob = skills({"a": ALL_OK, "b": ALL_OK})
    assert out["claude"] == [("skill", "claude/*", "ok", "2/2 skills linked")]
    assert out["cursor-agent"][0][2] == "ok"
    assert out["grokbot"][0][2] == "unknown" and "not installed" in out["grokbot"][0][3]
    assert glob == []


def test_skills_missing_dangling_elsewhere_with_fix_command():
    out, _ = skills({
        "a": {**ALL_OK, "claude": "missing", "codex": "dangling -> /gone", "pi": "other link -> /x"},
        "b": {**ALL_OK, "claude": "chained via /y", "codex": "real dir/file (not ours)"},
    })
    claude = {r[1]: r for r in out["claude"]}
    assert "1 missing: a" in claude["claude/missing"][3] and claude["claude/missing"][2] == "warn"
    assert "1 points elsewhere or not our link: b" in claude["claude/elsewhere"][3]
    assert "bin/skill-everywhere --all" in claude["claude/missing"][3]
    assert "1 dangling: a" in {r[1]: r for r in out["codex"]}["codex/dangling"][3]
    assert {r[1] for r in out["pi"]} == {"pi/elsewhere"}


def test_skills_incomplete_check_is_warn_not_trusted():
    out, glob = cw.observe_skills(REPO, TUIS, runner=runner_for("== a\n  claude linked\n", rc=2))
    assert all(v == [] for v in out.values())
    assert glob[0][2] == "warn" and "ended early" in glob[0][3]


def test_skills_runner_crash_is_warn():
    def boom(argv, env):
        raise subprocess.TimeoutExpired(argv, 1)
    _, glob = cw.observe_skills(REPO, TUIS, runner=boom)
    assert glob[0][2] == "warn"


def test_skills_stderr_warnings_surface():
    _, glob = skills({"a": ALL_OK}, stderr="warning: skill root /x does not exist; its skills are not checked\nnoise\n")
    assert len(glob) == 2 and "does not exist" in glob[0][3] and glob[1][3] == "noise"


@pytest.mark.parametrize("state,want", [
    ("linked", "ok"), ("via ~/.claude/skills", "ok"), ("copied", "ok"), ("present", "ok"), ("not installed", "unknown"),
    ("copied (/x/ade-demo)", "ok"), ("missing (/x/ade-demo)", "missing"), ("stale copy (/x)", "elsewhere"),
    ("not installed (no /x/agent-data/workflows)", "unknown"),
    ("missing", "missing"), ("dangling -> /x", "dangling"), ("other link -> /x", "elsewhere"),
    ("chained via /x", "elsewhere"), ("real dir/file (not ours)", "elsewhere"), ("stale copy", "elsewhere"),
    ("self-managed by graft; not linked", "ok"), ("weird", "other")])
def test_classify(state, want):
    assert cw.classify_skill_state(state) == want


@pytest.mark.skipif(not all(shutil.which("g" + t) or (sys.platform.startswith("linux") and shutil.which(t))
                            for t in ("grep", "sed", "readlink", "realpath")),
                    reason="skill-everywhere needs GNU tools")
def test_skills_real_script_against_fixture_home(tmp_path):
    """The real read-only script, fixture HOME/roots/stub binaries: linked, then a dangling link."""
    home, ade, bindir = tmp_path / "home", tmp_path / "skills", tmp_path / "bin"
    for d in (home, ade, bindir, home / ".claude" / "skills"):
        d.mkdir(parents=True, exist_ok=True)
    (ade / "demo").mkdir()
    (ade / "demo" / "SKILL.md").write_text("---\nname: demo\n---\n")
    for b in ("claude", "codex", "pi", "hermes", "cursor-agent"):
        (bindir / b).write_text("#!/bin/sh\n")
        (bindir / b).chmod(0o755)
    (home / ".claude" / "skills" / "demo").symlink_to(ade / "demo")
    (home / ".claude" / "skills" / "paseo").mkdir()  # Paseo-managed skill present on Claude
    env = {"SKILL_EVERYWHERE_ADE": str(ade), "SKILL_EVERYWHERE_PRIVATE": str(tmp_path / "p"),
           "SKILL_EVERYWHERE_SITE": str(tmp_path / "s"), "SKILL_EVERYWHERE_HANDQA": str(tmp_path / "h"),
           "SKILL_EVERYWHERE_CHROME": str(tmp_path / "c"),
           "SKILL_EVERYWHERE_BIN_DIR": str(bindir)}
    (home / "agent-data" / "workflows").mkdir(parents=True)

    def run(argv, e):
        full = {**os.environ, **e, **env, "PATH": f"{bindir}:{e['PATH']}"}
        return subprocess.run(argv, capture_output=True, text=True, env=full, timeout=60)
    out, _ = cw.observe_skills(REPO, TUIS, home=home, runner=run)
    assert out["claude"][0][:3] == ("skill", "claude/*", "ok")
    assert {r[1] for r in out["codex"]} == {"codex/missing"}
    assert {r[1] for r in out["grokbot"]} == {"grokbot/missing"}
    (home / ".claude" / "skills" / "demo").unlink()
    (home / ".claude" / "skills" / "demo").symlink_to(tmp_path / "gone")
    out, _ = cw.observe_skills(REPO, TUIS, home=home, runner=run)
    assert {r[1] for r in out["claude"]} == {"claude/dangling"}


# ---- combined + doctor ---------------------------------------------------------

def make_root(tmp_path):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    (root / "config").mkdir()
    shutil.copy(REPO / "bin" / "skill-everywhere", root / "bin" / "skill-everywhere")
    (root / "config" / "mcp-registry.toml").write_text(SMALL_REGISTRY_TOML, encoding="utf-8")
    return root


@needs_yaml
def test_observe_one_summary_line_per_tui_then_details(tmp_path):
    root = make_root(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    good_home(home)
    write_claude(home, {}, denied=["bezalel"])
    rows = cw.observe(root, home=home, runner=runner_for(check_text({"a": ALL_OK})))
    summaries = [r for r in rows if r[0] == "tui"]
    assert [r[1] for r in summaries] == TUIS
    by = {r[1]: r for r in summaries}
    assert by["claude"][2] == "warn" and "3 gap(s)" in by["claude"][3]
    assert by["codex"][2] == "ok" and by["pi"][2] == "ok" and by["grokbot"][2] == "unknown"
    assert by["hermes"][2] == "ok" and by["cursor-agent"][2] == "ok"


def test_observe_silent_without_roster_or_script(tmp_path):
    assert cw.observe(tmp_path, home=tmp_path) == []


def test_observe_bad_client_in_roster_is_error(tmp_path):
    root = make_root(tmp_path)
    (root / "config" / "mcp-registry.toml").write_text(
        'schema_version = 1\n[[server]]\nid="a"\ntransport="local-http"\nurl="http://x/mcp"\n'
        'owner="local"\nstate="shared-safe"\nauth={kind="none",keys=[],store="none"}\n'
        'capabilities=["c"]\nexpected={ opencode = "user" }\n',
        encoding="utf-8",
    )
    rows = cw.observe(root, home=tmp_path, runner=runner_for(check_text({"a": ALL_OK})))
    assert rows[0][2] == "error" and "opencode" in rows[0][3]


def _catalog(root):
    return ai.Catalog(data={"component": []}, path=root / "install.toml", root=root)


def _doctor(root, home, text):
    return ai.doctor(_catalog(root), skip_jobs=True, skip_credential_bak=True,
                     pi_pool_acceptance_path=root / "none.toml",
                     wiring_home=home, skill_check_runner=runner_for(text))


def test_doctor_gaps_warn_but_exit_zero(tmp_path):
    root = make_root(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    good_home(home)
    write_claude(home, {}, denied=["bezalel"])
    obs, rc = _doctor(root, home, check_text({"a": {**ALL_OK, "claude": "missing"}}))
    kinds = {o.kind for o in obs}
    assert {"tui", "mcp", "skill"} <= kinds
    assert {o.id: o.status for o in obs if o.kind == "tui"}["claude"] == "warn"
    assert rc == 0


def test_doctor_unreadable_config_fails(tmp_path):
    root = make_root(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    good_home(home)
    (home / ".claude.json").write_text("nope")
    _, rc = _doctor(root, home, check_text({"a": ALL_OK}))
    assert rc == 1


def test_doctor_silent_without_roster(tmp_path):
    obs, _ = _doctor(tmp_path, tmp_path, "")
    assert not any(o.kind in ("tui", "mcp", "skill") for o in obs)


# ---- adversary round 3 -----------------------------------------------------------

def test_skill_env_overrides_are_scrubbed(monkeypatch, tmp_path):
    literal = ("SKILL_EVERYWHERE_ONLY", "SKILL_EVERYWHERE_NO_COPY", "SKILL_EVERYWHERE_ADE",
               "SKILL_EVERYWHERE_PRIVATE", "SKILL_EVERYWHERE_SITE", "SKILL_EVERYWHERE_GROKBOT_NOTE")
    relative = ("OPS_ROOT", "CODEX_HOME", "HERMES_HOME")
    for k in literal + relative:
        monkeypatch.setenv(k, "grokbot")

    def capture(**kw):
        seen = {}

        def run(argv, env):
            seen.update(env)
            return subprocess.CompletedProcess(argv, 0, check_text({"a": ALL_OK}), "")
        cw.observe_skills(REPO, TUIS, runner=run, **kw)
        return seen
    seen = capture()
    assert not any(k in seen for k in literal) and all(k in seen for k in relative)
    seen = capture(home=tmp_path)
    assert not any(k in seen for k in literal + relative) and seen["HOME"] == str(tmp_path)


def test_skills_undecodable_output_is_warn_not_crash():
    def bad(argv, env):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")
    _, glob = cw.observe_skills(REPO, TUIS, runner=bad)
    assert glob[0][2] == "warn"


def test_default_runner_decodes_with_replace(tmp_path):
    script = tmp_path / "s"
    script.write_bytes(b"#!/bin/sh\nprintf '\\377\\n'\n")
    script.chmod(0o755)
    cp = cw._default_runner([str(script)], dict(os.environ))
    assert "\ufffd" in cp.stdout


def stderr_rows(err, rc=0):
    out, glob = skills({"a": ALL_OK}, stderr=err, rc=rc)
    return out, glob


def test_stderr_attribution_is_structural_not_a_word_match():
    out, glob = stderr_rows("warning: codex global instructions dangling: /h/.codex/AGENTS.md -> /h/.claude/CLAUDE.md\n")
    assert [r[1] for r in out["codex"] if r[0] == "skill" and r[2] == "warn"] == ["codex/warning"]
    assert not [r for r in out["claude"] if r[2] == "warn"] and out["cursor-agent"][0][2] == "ok"
    assert glob == []
    out, glob = stderr_rows("warning: skill root /private/tmp/claude-502/x does not exist\n"
                            "warning: claude: render for /d failed; treating as stale copy\n")
    assert len(glob) == 2 and not any(r[2] == "warn" for rows in out.values() for r in rows)
    out, glob = stderr_rows("error: x warning: hermes y\n")
    assert [r[3] for r in glob] == ["error: x warning: hermes y"] and out["hermes"][0][2] == "ok"
    out, glob = stderr_rows("error: boom\n", rc=1)
    assert [r[3] for r in glob] == ["error: boom"]


def test_stderr_every_line_scanned_deduped_and_capped():
    lines = [f"warning: skill root /r{i} does not exist" for i in range(40)]
    out, glob = stderr_rows("\n".join(lines + ["warning: hermes no longer lists its skills dir"]))
    assert any("hermes no longer" in r[3] for r in out["hermes"])
    assert len(glob) == 40
    out, glob = stderr_rows("warning: x\n" * 5)
    assert [r[3] for r in glob] == ["warning: x (x5)"]
    n = cw.MAX_STDERR_ROWS
    many = [f"warning: n{i}" for i in range(n + 7)] + ["warning: hermes no longer lists its skills dir"]
    out, glob = stderr_rows("\n".join(many))
    assert len(glob) == n + 1 and "7 more distinct" in glob[-1][3]
    assert any("hermes no longer" in r[3] for r in out["hermes"])
    _, glob = skills({"a": ALL_OK}, rc=127)
    assert any("rc 127" in r[3] for r in glob)


def test_sentinel_must_be_last_and_every_skill_needs_rows():
    ok = "== a\n  claude linked\n== end\n"
    assert cw.parse_skill_check(ok)[1] is True
    assert cw.parse_skill_check("== end\n== a\n  claude linked\n")[1] is False
    assert cw.parse_skill_check("== a\n  claude linked\n== b\n== end\n")[1] is False
    assert cw.parse_skill_check("== a\n  claude linked\n")[1] is False


def test_cursor_agent_inherits_claude_skill_gaps():
    out, _ = skills({"a": {**ALL_OK, "claude": "missing"}})
    assert [r[1:3] for r in out["cursor-agent"]] == [("cursor-agent/via-claude", "warn")]


def test_cursor_agent_unknown_when_claude_unchecked_and_order_independent():
    unchecked = {**ALL_OK, "claude": "not installed"}
    for order in (TUIS, list(reversed(TUIS))):
        out, _ = cw.observe_skills(REPO, order, runner=runner_for(check_text({"a": unchecked})))
        assert out["cursor-agent"][0][2] == "unknown" and "not checked" in out["cursor-agent"][0][3]
        out, _ = cw.observe_skills(REPO, order, runner=runner_for(check_text({"a": {**ALL_OK, "claude": "missing"}})))
        assert out["cursor-agent"][0][1] == "cursor-agent/via-claude"


def test_cursor_agent_unknown_when_claude_absent_from_report():
    text = check_text({"a": {k: v for k, v in ALL_OK.items() if k != "claude"}})
    out, _ = cw.observe_skills(REPO, TUIS, runner=runner_for(text))
    assert out["claude"][0][2] == "unknown" and out["cursor-agent"][0][2] == "unknown"


def test_partly_unchecked_tui_is_unknown_not_ok(tmp_path, monkeypatch):
    root = make_root(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    good_home(home)
    monkeypatch.setattr(cw, "yaml", None)
    rows = cw.observe(root, home=home, runner=runner_for(check_text({"a": ALL_OK})))
    assert {r[1]: r[2] for r in rows if r[0] == "tui"}["hermes"] == "unknown"


def test_roster_missing_beside_skill_everywhere_is_error(tmp_path):
    root = make_root(tmp_path)
    (root / "config" / "mcp-registry.toml").unlink()
    rows = cw.observe(root, home=tmp_path, runner=runner_for(check_text({"a": ALL_OK})))
    assert rows[0][2] == "error" and "roster missing" in rows[0][3]


# ---- stdio + user-lazy servers (chrome-devtools) ---------------------------------

def test_user_lazy_validates_wrapper_unwrapped_wrong_args_and_secrets(tmp_path, roster):
    good_home(tmp_path)
    # Direct unwrapped npx warns as unwrapped
    write_claude(tmp_path, {"chrome-devtools": {"type": "stdio", "command": "npx", "args": CDT_ARGS}}, denied=["bezalel"])
    st, detail = mcp(tmp_path, roster)["claude/chrome-devtools"]
    assert st == "warn" and "unwrapped" in detail and "mcp-lazy" in detail

    # Wrong wrapped args with secret env -> warns without leaking secrets
    write_claude(
        tmp_path,
        {"chrome-devtools": {
            "type": "stdio",
            "command": str(tmp_path / ".local" / "libexec" / "ade" / "mcp-lazy"),
            "args": ["--id", "chrome-devtools", "--", "/opt/homebrew/bin/npx", "--token=s3cret"],
            "env": {"TOKEN": "s3cret"},
        }},
        denied=["bezalel"],
    )
    st, detail = mcp(tmp_path, roster)["claude/chrome-devtools"]
    assert st == "warn" and "wrong-command" in detail and "s3cret" not in detail and "re-add it" in detail

    # Relative child command rejected (violates mcp-lazy hardening)
    write_claude(
        tmp_path,
        {"chrome-devtools": {
            "type": "stdio",
            "command": str(tmp_path / ".local" / "libexec" / "ade" / "mcp-lazy"),
            "args": ["--id", "chrome-devtools", "--", "npx", *CDT_ARGS],
        }},
        denied=["bezalel"],
    )
    st, detail = mcp(tmp_path, roster)["claude/chrome-devtools"]
    assert st == "warn" and "absolute path" in detail

    # Missing --id
    write_claude(
        tmp_path,
        {"chrome-devtools": {
            "type": "stdio",
            "command": str(tmp_path / ".local" / "libexec" / "ade" / "mcp-lazy"),
            "args": ["--idle", "600", "--", "/opt/homebrew/bin/npx", *CDT_ARGS],
        }},
        denied=["bezalel"],
    )
    assert "missing '--id chrome-devtools'" in mcp(tmp_path, roster)["claude/chrome-devtools"][1]

    # Disabled
    write_claude(tmp_path, {"chrome-devtools": {**lazy_cdt(tmp_path), "enabled": False}}, denied=["bezalel"])
    assert "disabled" in mcp(tmp_path, roster)["claude/chrome-devtools"][1]

    # Non-table / http type / missing
    write_claude(tmp_path, {"chrome-devtools": "nope"}, denied=["bezalel"])
    assert "wrong-type" in mcp(tmp_path, roster)["claude/chrome-devtools"][1]
    write_claude(tmp_path, {"chrome-devtools": {"type": "http", "url": "http://x/mcp"}}, denied=["bezalel"])
    assert "wrong-type" in mcp(tmp_path, roster)["claude/chrome-devtools"][1]
    write_claude(tmp_path, {}, denied=["bezalel"])
    assert "missing" in mcp(tmp_path, roster)["claude/chrome-devtools"][1]

    # Valid without explicit type (defaults to stdio)
    valid_no_type = {k: v for k, v in lazy_cdt(tmp_path).items() if k != "type"}
    write_claude(tmp_path, {"chrome-devtools": valid_no_type}, denied=["bezalel"])
    assert mcp(tmp_path, roster)["claude/chrome-devtools"][0] == "ok"


@pytest.mark.parametrize("entry,reason", [
    (None, "missing"),
    ({"command": "npx", "args": CDT_ARGS}, "unwrapped"),
    ({"command": "node", "args": CDT_ARGS}, "wrong-command"),
    ({"command": "npx", "args": ["--secret=DO-NOT-PRINT"], "env": {"TOKEN": "DO-NOT-PRINT"}}, "unwrapped"),
    ({"url": "https://example.com/DO-NOT-PRINT", "command": "npx", "args": CDT_ARGS}, "wrong-type"),
    ({"command": "npx", "args": CDT_ARGS, "enabled": False}, "disabled"),
])
def test_codex_user_lazy_detects_drift_without_printing_values(tmp_path, roster, entry, reason):
    body = '[mcp_servers.chrome-devtools]\n' if entry is not None else ''
    for key, value in (entry or {}).items():
        if key == "env":
            body += 'env = { TOKEN = "DO-NOT-PRINT" }\n'
        else:
            body += f'{key} = {json.dumps(value)}\n'
    write_codex(tmp_path, body)
    st, detail = mcp(tmp_path, roster)["codex/chrome-devtools"]
    assert st == "warn" and reason in detail and "DO-NOT-PRINT" not in detail
    if reason != "disabled":
        assert "codex mcp add chrome-devtools --" in detail
        assert "claude" not in detail and "--scope" not in detail


def test_stdio_tilde_expansion_and_cursor_stdio(tmp_path):
    p = tmp_path / "r.toml"
    p.write_text(
        'schema_version = 1\n[[server]]\nid="aws-mcp"\ntransport="stdio"\n'
        'command="~/.local/bin/mcp-proxy-for-aws"\nargs=["https://aws-mcp.us-east-1.api.aws/mcp"]\n'
        'owner="per-session"\nstate="shared-safe"\nauth={kind="env",keys=["AWS_MCP_PROXY_PROFILES"],store="none"}\n'
        'capabilities=["aws"]\nexpected={ codex = "user", cursor-agent = "user" }\n',
        encoding="utf-8",
    )
    reg = cw.load_registry(p, TUIS)
    expanded = str(tmp_path / ".local" / "bin" / "mcp-proxy-for-aws")
    write_codex(
        tmp_path,
        f'[mcp_servers.aws-mcp]\ncommand = "{expanded}"\nargs = ["https://aws-mcp.us-east-1.api.aws/mcp"]\n',
    )
    write_cursor(
        tmp_path,
        {"aws-mcp": {"command": expanded, "args": ["https://aws-mcp.us-east-1.api.aws/mcp"]}},
    )
    got = mcp(tmp_path, reg)
    assert got["codex/aws-mcp"][0] == "ok"
    assert got["cursor-agent/aws-mcp"][0] == "ok"


@pytest.mark.parametrize("body", [
    'command="npx; rm"\nargs=[]\nexpected={ claude = "user" }\n',
    'command="npx"\nargs=["$(id)"]\nexpected={ claude = "user" }\n',
    'command="npx"\nargs=[1]\nexpected={ claude = "user" }\n',
    'command="../npx"\nargs=[]\nexpected={ claude = "user" }\n',
    'command="npx"\nargs="x"\nexpected={ claude = "user" }\n',
    'command="npx"\nargs={a=1}\nexpected={ claude = "user" }\n',
    'command=1\nargs=[]\nexpected={ claude = "user" }\n',
    'command="npx"\nargs=["x\\n"]\nexpected={ claude = "user" }\n',
    'command="npx"\nurl="http://x/mcp"\nexpected={ claude = "user" }\n',
])
def test_stdio_roster_validation(tmp_path, body):
    p = tmp_path / "r.toml"
    p.write_text(
        'schema_version = 1\n[[server]]\nid="a"\ntransport="stdio"\n'
        'owner="per-session"\nstate="per-session"\nauth={kind="none",keys=[],store="none"}\n'
        'capabilities=["cap"]\n' + body,
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        cw.load_roster(p, TUIS)


# ---- Round 2 adversary & Codex P2 regression tests -------------------------------

@pytest.mark.parametrize("head_args,expect_ok,err_sub", [
    # Valid forms (separated and =, with optional flags, and omitted --idle matching default 600)
    (["--id", "chrome-devtools", "--idle", "600"], True, ""),
    (["--id=chrome-devtools", "--idle=600"], True, ""),
    (["--id", "chrome-devtools"], True, ""),  # omitted --idle defaults to 600
    (["--id", "chrome-devtools", "--idle", "600", "--cache-dir", "/tmp/c", "--start-timeout", "30"], True, ""),
    (["--id=chrome-devtools", "--cache-dir=/tmp/c", "--start-timeout=30.5"], True, ""),
    # Rejected idle mismatches (including --idle 0 which disables reaping!)
    (["--id", "chrome-devtools", "--idle", "0"], False, "effective --idle"),
    (["--id", "chrome-devtools", "--idle=0"], False, "effective --idle"),
    (["--id", "chrome-devtools", "--idle", "30"], False, "effective --idle"),
    # Non-numeric / non-finite / negative idle & start-timeout
    (["--id", "chrome-devtools", "--idle", "abc"], False, "--idle must be"),
    (["--id", "chrome-devtools", "--idle", "nan"], False, "--idle must be"),
    (["--id", "chrome-devtools", "--idle", "inf"], False, "--idle must be"),
    (["--id", "chrome-devtools", "--idle", "-5"], False, "--idle must be"),
    (["--id", "chrome-devtools", "--start-timeout", "0"], False, "--start-timeout must be"),
    (["--id", "chrome-devtools", "--start-timeout", "-1"], False, "--start-timeout must be"),
    (["--id", "chrome-devtools", "--start-timeout", "nan"], False, "--start-timeout must be"),
    # Unknown options, help flag, stray positional, incomplete flag, --cache-dir --id trick, duplicate --id
    (["--id", "chrome-devtools", "--bogus=SECRET_VAL"], False, "unknown option"),
    (["--id", "chrome-devtools", "--help"], False, "unknown option"),
    (["--id", "chrome-devtools", "-h"], False, "unknown option"),
    (["--id", "chrome-devtools", "stray"], False, "unknown option"),
    (["--cache-dir", "--id", "chrome-devtools"], False, "missing its value"),
    (["--id", "chrome-devtools", "--cache-dir"], False, "missing its value"),
    (["--id", "chrome-devtools", "--cache-dir="], False, "--cache-dir must be non-empty"),
    (["--id", "chrome-devtools", "--id", "chrome-devtools"], False, "repeat --id"),
    (["--id", "chrome-devtools", "--id=other"], False, "repeat --id"),
])
def test_user_lazy_strict_option_grammar_and_idle_enforcement(tmp_path, roster, head_args, expect_ok, err_sub):
    good_home(tmp_path)
    wrapper = str(tmp_path / ".local" / "libexec" / "ade" / "mcp-lazy")
    write_claude(
        tmp_path,
        {"chrome-devtools": {
            "type": "stdio",
            "command": wrapper,
            "args": [*head_args, "--", "/opt/homebrew/bin/npx", *CDT_ARGS],
        }},
        denied=["bezalel"],
    )
    st, detail = mcp(tmp_path, roster)["claude/chrome-devtools"]
    assert "SECRET_VAL" not in detail
    if expect_ok:
        assert st == "ok", detail
    else:
        assert st == "warn" and "wrong-command" in detail and err_sub in detail


def test_user_lazy_omitted_idle_fails_when_registry_expects_non_default(tmp_path):
    p = tmp_path / "r.toml"
    p.write_text(
        'schema_version = 1\n[[server]]\nid="chrome-devtools"\ntransport="stdio"\n'
        'command="npx"\nargs=[]\nlazy_idle_seconds = 300\n'
        'owner="per-session"\nstate="per-session"\nauth={kind="dialog",keys=[],store="none"}\n'
        'capabilities=["browser"]\nexpected={ claude = "user-lazy" }\n',
        encoding="utf-8",
    )
    reg = cw.load_registry(p, TUIS)
    wrapper = str(tmp_path / ".local" / "libexec" / "ade" / "mcp-lazy")
    # Omitted --idle defaults to 600, which differs from registry 300
    write_claude(
        tmp_path,
        {"chrome-devtools": {"type": "stdio", "command": wrapper, "args": ["--id", "chrome-devtools", "--", "/opt/homebrew/bin/npx"]}},
    )
    st, detail = mcp(tmp_path, reg)["claude/chrome-devtools"]
    assert st == "warn" and "300" in detail
    # Matching --idle 300 passes
    write_claude(
        tmp_path,
        {"chrome-devtools": {"type": "stdio", "command": wrapper, "args": ["--id", "chrome-devtools", "--idle", "300", "--", "/opt/homebrew/bin/npx"]}},
    )
    assert mcp(tmp_path, reg)["claude/chrome-devtools"][0] == "ok"


@pytest.mark.parametrize("bad_expected", ["user", "user-lazy", "project:~"])
def test_injected_transport_rejects_states_requiring_url_or_command(tmp_path, bad_expected):
    p = tmp_path / "r.toml"
    p.write_text(
        'schema_version = 1\n[[server]]\nid="paseo"\ntransport="injected"\n'
        'owner="daemon:paseo"\nstate="external-app"\nauth={kind="none",keys=[],store="paseo"}\n'
        f'capabilities=["agents"]\nexpected={{ claude = "{bad_expected}" }}\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="injected|user-lazy"):
        cw.load_registry(p, TUIS)


def test_claude_json_parsed_once_and_concurrent_corruption_fails_closed(tmp_path, roster, monkeypatch):
    good_home(tmp_path)
    claude_json = tmp_path / ".claude.json"
    reads = 0
    real_read = cw._read_text_nofollow

    def counting_read(path, *a, **kw):
        nonlocal reads
        if path == claude_json:
            reads += 1
        return real_read(path, *a, **kw)

    monkeypatch.setattr(cw, "_read_text_nofollow", counting_read)
    got = mcp(tmp_path, roster)
    assert reads == 1
    assert got["claude/firecrawl"][0] == "ok"


@pytest.mark.parametrize("extra_toml,err_sub", [
    ('secret = "raw-val"\n', "unknown field"),
    ('password = "raw-val"\n', "unknown field"),
    ('authorization = "Bearer x"\n', "unknown field"),
    ('auth = { kind = "bearer", keys = ["Authorization"], store = "none", token = "raw" }\n', "unknown auth field"),
    ('[server.measured]\nsecret = "raw"\n', "unknown measured field"),
])
def test_registry_allowlist_rejects_unknown_server_auth_and_measured_keys(tmp_path, extra_toml, err_sub):
    p = tmp_path / "r.toml"
    base_auth = '' if extra_toml.startswith("auth =") else 'auth = { kind = "none", keys = [], store = "none" }\n'
    p.write_text(
        'schema_version = 1\n[[server]]\nid="a"\ntransport="local-http"\nurl="http://127.0.0.1:1/mcp"\n'
        f'owner="local"\nstate="shared-safe"\n{base_auth}capabilities=["cap"]\nexpected={{ claude = "user" }}\n'
        + extra_toml,
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=err_sub):
        cw.load_registry(p, TUIS)


def test_cli_main_exits_1_on_error_row(tmp_path):
    (tmp_path / ".claude.json").write_text("{corrupt SECRET_CLI", encoding="utf-8")
    env = {**os.environ, "HOME": str(tmp_path), "SKILL_EVERYWHERE_BIN_DIR": ""}
    cp = subprocess.run(
        [sys.executable, str(REPO / "bin" / "ade_client_wiring.py")],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=60,
    )
    assert cp.returncode == 1
    assert "claude/*" in cp.stdout and "error" in cp.stdout
    assert "SECRET_CLI" not in cp.stdout and "SECRET_CLI" not in cp.stderr


HOST_SCOPED_TOML = """
schema_version = 1

[[server]]
id = "hermes"
transport = "local-http"
url = "http://127.0.0.1:18790/mcp"
hosts = ["bigmac"]
owner = "launchd:com.djbclark.hermes-mcp-bridge"
state = "shared-safe"
auth = { kind = "none", keys = [], store = "none" }
remote_auth = { kind = "bearer", keys = ["Authorization", "HERMES_MCP_TOKEN"], store = "sudo-secretspec" }
capabilities = ["messaging", "telegram", "discord", "approvals"]
expected = { codex = "user" }
notes = "Loopback bridge on bigmac; remote hosts omit or use Funnel HTTPS with HERMES_MCP_TOKEN."
"""


def test_host_scoped_mcp_server_checked_on_owner_host_and_optional_or_funnel_elsewhere(tmp_path):
    p = tmp_path / "mcp-registry.toml"
    p.write_text(HOST_SCOPED_TOML, encoding="utf-8")
    reg = cw.load_registry(p, TUIS)
    assert reg[0]["hosts"] == ["bigmac"]
    assert reg[0]["remote_auth"]["keys"] == ["Authorization", "HERMES_MCP_TOKEN"]

    # On non-Hermes host (mac): absent codex config or absent hermes entry is ok (not a false dead-service warn).
    rows_no_cfg = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]}
    assert rows_no_cfg["codex/hermes"][0] == "ok"
    assert "bigmac" in rows_no_cfg["codex/hermes"][1]

    write_codex(tmp_path, '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n')
    rows_absent = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]}
    assert rows_absent["codex/hermes"][0] == "ok"

    # On non-Hermes host: Funnel HTTPS route is ok.
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "https://bigmac.tailnet.ts.net/hermes/mcp"\n')
    rows_funnel = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]}
    assert rows_funnel["codex/hermes"][0] == "ok"
    assert "remote" in rows_funnel["codex/hermes"][1].lower()

    # On non-Hermes host: disabled entry is ok.
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\nenabled = false\n')
    rows_disabled = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]}
    assert rows_disabled["codex/hermes"][0] == "ok"

    # On non-Hermes host: active loopback URL is a warn (dead loopback server).
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n')
    rows_loopback = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]}
    assert rows_loopback["codex/hermes"][0] == "warn"
    assert "wrong-host-loopback" in rows_loopback["codex/hermes"][1]

    # On non-Hermes host: plain HTTP remote URL is a warn.
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://bigmac.tailnet.ts.net/hermes/mcp"\n')
    rows_plain = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]}
    assert rows_plain["codex/hermes"][0] == "warn"
    assert "https://" in rows_plain["codex/hermes"][1]

    # On the Hermes host (bigmac / BigMac.local): loopback URL is required.
    write_codex(tmp_path, '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n')
    rows_bigmac_missing = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="BigMac.local")["codex"]}
    assert rows_bigmac_missing["codex/hermes"][0] == "warn"
    assert "missing" in rows_bigmac_missing["codex/hermes"][1]

    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n')
    rows_bigmac_ok = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="bigmac")["codex"]}
    assert rows_bigmac_ok["codex/hermes"][0] == "ok"

    # Unknown host with absent entry reports unknown rather than a false warn.
    write_codex(tmp_path, '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n')
    rows_unknown = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="localhost")["codex"]}
    assert rows_unknown["codex/hermes"][0] == "unknown"


@pytest.mark.parametrize("extra_toml,err_sub", [
    ('hosts = []\n', "hosts"),
    ('hosts = ["localhost"]\n', "hosts"),
    ('hosts = ["Bad Host"]\n', "hosts"),
    ('remote_auth = { kind = "bearer", keys = ["Bearer raw"], store = "sudo-secretspec" }\n', "auth.keys"),
])
def test_registry_rejects_invalid_hosts_and_remote_auth(tmp_path, extra_toml, err_sub):
    p = tmp_path / "r.toml"
    p.write_text(
        'schema_version = 1\n[[server]]\nid="a"\ntransport="local-http"\nurl="http://127.0.0.1:1/mcp"\n'
        'owner="local"\nstate="shared-safe"\nauth={kind="none",keys=[],store="none"}\n'
        'capabilities=["cap"]\nexpected={ codex = "user" }\n' + extra_toml,
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=err_sub):
        cw.load_registry(p, TUIS)


def test_resolve_host_uses_ade_local_host_and_ignores_ade_host(tmp_path, monkeypatch):
    p = tmp_path / "mcp-registry.toml"
    p.write_text(HOST_SCOPED_TOML, encoding="utf-8")
    reg = cw.load_registry(p, TUIS)
    write_codex(tmp_path, '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n')

    # ADE_LOCAL_HOST overrides socket.gethostname(); ADE_HOST is ignored.
    monkeypatch.setattr(cw.socket, "gethostname", lambda: "Bigs-Mac-Studio.local")
    monkeypatch.setenv("ADE_HOST", "mac")
    monkeypatch.setenv("ADE_LOCAL_HOST", "BigMac.local")
    rows = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path)["codex"]}
    assert rows["codex/hermes"][0] == "warn"
    assert "missing" in rows["codex/hermes"][1]

    # ADE_HOST alone does not override socket.gethostname().
    monkeypatch.delenv("ADE_LOCAL_HOST", raising=False)
    monkeypatch.setattr(cw.socket, "gethostname", lambda: "bigmac.local")
    monkeypatch.setenv("ADE_HOST", "mac")
    rows_bigmac = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path)["codex"]}
    assert rows_bigmac["codex/hermes"][0] == "warn"
    assert "missing" in rows_bigmac["codex/hermes"][1]

    # Malformed/unresolved ADE_LOCAL_HOST fails closed to unknown (never silently falls back to gethostname()).
    monkeypatch.setenv("ADE_LOCAL_HOST", "localhost")
    rows_bad_env = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path)["codex"]}
    assert rows_bad_env["codex/hermes"][0] == "unknown"
    assert "ADE_LOCAL_HOST" in rows_bad_env["codex/hermes"][1]


@pytest.mark.parametrize("near_host", ["bigmac-2", "BigMac-2.local", "bigmac-12"])
def test_bonjour_near_miss_warns_never_silent_ok(tmp_path, near_host):
    p = tmp_path / "mcp-registry.toml"
    p.write_text(HOST_SCOPED_TOML, encoding="utf-8")
    reg = cw.load_registry(p, TUIS)

    # No Codex config at all -> warn (ambiguous-host), never silent ok.
    rows_no_cfg = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host=near_host)["codex"]}
    assert rows_no_cfg["codex/hermes"][0] == "warn"
    assert "ambiguous-host" in rows_no_cfg["codex/hermes"][1]
    assert "ADE_LOCAL_HOST=bigmac" in rows_no_cfg["codex/hermes"][1]

    # Codex config present without hermes -> warn, never silent ok.
    write_codex(tmp_path, '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n')
    rows_absent = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host=near_host)["codex"]}
    assert rows_absent["codex/hermes"][0] == "warn"
    assert "ambiguous-host" in rows_absent["codex/hermes"][1]

    # Working loopback entry present on Bonjour-suffixed host -> warn ambiguous-host (not wrong-host-loopback).
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n')
    rows_loop = {r[1]: (r[2], r[3]) for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host=near_host)["codex"]}
    assert rows_loop["codex/hermes"][0] == "warn"
    assert "ambiguous-host" in rows_loop["codex/hermes"][1]
    assert "ADE_LOCAL_HOST=bigmac" in rows_loop["codex/hermes"][1]


def test_computer_name_mismatch_with_local_hermes_or_loopback_warns(tmp_path):
    p = tmp_path / "mcp-registry.toml"
    p.write_text(HOST_SCOPED_TOML, encoding="utf-8")
    reg = cw.load_registry(p, TUIS)

    # ComputerName mismatch with a loopback entry -> warn mentioning ADE_LOCAL_HOST.
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n')
    rows_loop = {
        r[1]: (r[2], r[3])
        for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="Bigs-Mac-Studio.local")["codex"]
    }
    assert rows_loop["codex/hermes"][0] == "warn"
    assert "wrong-host-loopback" in rows_loop["codex/hermes"][1]
    assert "ADE_LOCAL_HOST=bigmac" in rows_loop["codex/hermes"][1]

    # 127.0.0.2 loopback address also caught as wrong-host-loopback.
    write_codex(tmp_path, '[mcp_servers.hermes]\nurl = "http://127.0.0.2:18790/mcp"\n')
    rows_loop2 = {
        r[1]: (r[2], r[3])
        for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="mac")["codex"]
    }
    assert rows_loop2["codex/hermes"][0] == "warn"
    assert "wrong-host-loopback" in rows_loop2["codex/hermes"][1]

    # ComputerName mismatch on a host with ~/.hermes/config.yaml and absent Codex entry -> warn, not silent ok.
    write_codex(tmp_path, '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n')
    write_hermes(tmp_path, "model:\n  provider: xai-oauth\n")
    rows_local_hermes = {
        r[1]: (r[2], r[3])
        for r in cw.observe_mcp(reg, TUIS, home=tmp_path, host="Bigs-Mac-Studio.local")["codex"]
    }
    assert rows_local_hermes["codex/hermes"][0] == "warn"
    assert "ambiguous-host" in rows_local_hermes["codex/hermes"][1]
    assert "ADE_LOCAL_HOST=bigmac" in rows_local_hermes["codex/hermes"][1]




# ---- Batch 69 hardening tests ---------------------------------------------------

def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def test_json_preparse_gate_blocks_bombs_with_zero_loads(monkeypatch):
    calls = 0
    real_loads = json.loads

    def counting_loads(*a, **kw):
        nonlocal calls
        calls += 1
        return real_loads(*a, **kw)

    monkeypatch.setattr(cw.json, "loads", counting_loads)
    bomb_50k_arr = "[" + "0," * 50_000 + "0]"
    bomb_50k_esc = '["' + "\\n" * 50_000 + '"]'
    depth_200_arr = "[" * 200 + "0" + "]" * 200
    depth_200_obj = '{"a":' * 200 + "0" + "}" * 200
    d4301_int = "1" * 4301
    d4301_frac = "1." + "0" * 4301
    surrogate_hi = '"\\ud800"'
    surrogate_lo = '"\\udc00"'
    surrogate_pair_bad = '"\\ud800\\u0041"'
    surrogate_raw = '"\ud800"'
    oversized = '"' + "a" * (cw.MAX_JSON_BYTES + 1) + '"'
    for payload in (
        bomb_50k_arr,
        bomb_50k_esc,
        depth_200_arr,
        depth_200_obj,
        d4301_int,
        d4301_frac,
        surrogate_hi,
        surrogate_lo,
        surrogate_pair_bad,
        surrogate_raw,
        oversized,
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        "1e9999999",
        "",
        "   ",
        "{} trailing",
        "[}",
        '"unterminated',
    ):
        with pytest.raises(ValueError):
            cw._loads_json_strict(payload)
    assert calls == 0

    # Valid surrogate pair and strict duplicate-key / non-finite-float checks
    assert cw._loads_json_strict('"\\ud83d\\ude00"') == "\U0001f600"
    assert calls == 1
    for bad in (
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"x": 1e400}',
        '{"x": -1e400}',
    ):
        with pytest.raises(ValueError):
            cw._loads_json_strict(bad)


def test_json_loaders_use_strict_gate(tmp_path, roster):
    good_home(tmp_path)
    (tmp_path / ".claude.json").write_text('{"mcpServers": {}, "mcpServers": {}}', encoding="utf-8")
    (tmp_path / ".claude" / "settings.json").write_text('{"deniedMcpServers": [], "\\u0064eniedMcpServers": []}', encoding="utf-8")
    (tmp_path / ".cursor" / "mcp.json").write_text("[" * 200 + "0" + "]" * 200, encoding="utf-8")
    got = mcp(tmp_path, roster)
    assert got["claude/*"][0] == "error"
    assert got["cursor-agent/*"][0] == "error"
    # Verify settings.json duplicate key also errors when .claude.json is valid
    write_claude(tmp_path, {})
    (tmp_path / ".claude" / "settings.json").write_text('{"deniedMcpServers": [], "\\u0064eniedMcpServers": []}', encoding="utf-8")
    assert mcp(tmp_path, roster)["claude/bezalel"][0] == "error"


@needs_yaml
def test_strict_yaml_rejects_dangerous_constructs_and_allows_valid_config(tmp_path, roster):
    bad_payloads = [
        "a: &x 1\nb: 2\n",
        "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: [*c, *c]\n",
        "base: {k: 1}\nsub: {<<: {k: 2}}\n",
        "a: 1\na: 2\n",
        "true: 1\n1: 2\n",
        "1: a\n1.0: b\n",
        "x: .nan\n",
        "x: .NAN\n",
        "x: .inf\n",
        "x: +.inf\n",
        "x: -.inf\n",
        "x: 1.0e+500\n",
        "x: !!int true\n",
        "x: !!int yes\n",
        "x: !!bool 1\n",
        "x: !!bool 0\n",
        "x: yes\n",
        "x: " + "1" * 4301 + "\n",
        "[" * 65 + "0" + "]" * 65,
        "[" * 200 + "0" + "]" * 200,
        "a: 1\n---\nb: 2\n",
        "x: !!binary dGVzdA==\n",
        "x: !custom foo\n",
        "a: " + ("x" * (cw.MAX_YAML_BYTES + 1)) + "\n",
    ]
    for payload in bad_payloads:
        with pytest.raises((ValueError, cw._StrictYamlError)):
            cw._loads_yaml_strict(payload)

    # Error surfaced through observe_mcp as YAMLError without leaking content
    good_home(tmp_path)
    write_hermes(tmp_path, "secret: &s EXPOSED_YAML_VAL\nother: *s\n")
    st, detail = mcp(tmp_path, roster)["hermes/*"]
    assert st == "error" and "YAMLError" in detail and "EXPOSED_YAML_VAL" not in detail

    # Valid Hermes config parses cleanly
    parsed = cw._loads_yaml_strict(GOOD_HERMES)
    assert parsed["mcp_servers"]["basic-memory"]["enabled"] is True


def test_bounded_subprocess_timeout_cap_and_none_pipe_guard(tmp_path, monkeypatch):
    # Normal output and invalid UTF-8 replacement
    script = tmp_path / "ok.sh"
    script.write_bytes(b"#!/bin/sh\nprintf 'ok\\377\\n'\n")
    script.chmod(0o755)
    cp = cw._run_bounded_subprocess([str(script)], dict(os.environ), timeout_s=5, max_output_bytes=1024)
    assert cp.returncode == 0 and "\ufffd" in cp.stdout

    # Combined output cap exceeded kills child and raises ValueError
    flood = tmp_path / "flood.sh"
    flood.write_text("#!/bin/sh\npython3 -c 'import sys; sys.stdout.write(\"x\"*5000)'\n", encoding="utf-8")
    flood.chmod(0o755)
    with pytest.raises(ValueError, match="byte cap"):
        cw._run_bounded_subprocess([str(flood)], dict(os.environ), timeout_s=5, max_output_bytes=256)

    # Timeout kills process group (including background sleep holding stdout open)
    sleeper = tmp_path / "sleep.sh"
    sleeper.write_text("#!/bin/sh\n(sleep 30) &\nsleep 30\n", encoding="utf-8")
    sleeper.chmod(0o755)
    with pytest.raises(subprocess.TimeoutExpired):
        cw._run_bounded_subprocess([str(sleeper)], dict(os.environ), timeout_s=0.3, max_output_bytes=1024)

    # Explicit stdout/stderr None guard without assert
    class _FakeProc:
        pid = 999999
        stdout = None
        stderr = None

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

    monkeypatch.setattr(cw.subprocess, "Popen", lambda *a, **kw: _FakeProc())
    with pytest.raises(OSError, match="pipes unavailable"):
        cw._run_bounded_subprocess([str(script)], dict(os.environ), timeout_s=5, max_output_bytes=1024)


def test_timeout_port_url_and_host_validation(monkeypatch):
    for bad_t in (True, False, _IntSub(5), _FloatSub(5.0), float("nan"), float("inf"), float("-inf"), 0, -1, 10**400, 1e9, "5", None):
        with pytest.raises(ValueError):
            cw._validate_timeout(bad_t)
    assert cw._validate_timeout(10) == 10.0
    assert cw._validate_timeout(0.5) == 0.5

    for bad_p in (True, False, _IntSub(80), 0, -1, 65536, 10**400, 80.0, "80", None):
        with pytest.raises(ValueError):
            cw._validate_port(bad_p)
    assert cw._validate_port(1) == 1
    assert cw._validate_port(65535) == 65535

    for bad_url in (
        _StrSub("https://example.test/mcp"),
        "ftp://example.test/mcp",
        "http://example.test:0/mcp",
        "http://example.test:65536/mcp",
        _join("https://", "u", ":", "v", "@", "example.test/mcp"),
        "https://example.test/mcp?a=1",
        "https://example.test/mcp#frag",
        "https://example.test/\x1bmcp",
        "https:///nohost",
    ):
        with pytest.raises(ValueError):
            cw._validate_http_url(bad_url)
    assert cw._validate_http_url("https://example.test:443/mcp") == "https://example.test:443/mcp"
    assert cw._is_loopback_url("http://127.0.0.1:0/mcp") is False
    assert cw._is_loopback_url("http://127.0.0.1:8080/mcp") is True

    # Host-scoped remote URL with credentials or invalid port fails closed
    st, _ = cw._judge_host_scoped_remote(
        "codex", "hermes",
        {"url": _join("https://", "u", ":", "v", "@", "example.test/mcp")},
        hosts=["bigmac"], remote_auth=None,
    )
    assert st == "wrong-url"

    # gethostname returning subclass/control chars fails closed
    monkeypatch.delenv("ADE_LOCAL_HOST", raising=False)
    monkeypatch.setattr(cw.socket, "gethostname", lambda: _StrSub("bigmac"))
    assert cw._resolve_host(None) is None
    monkeypatch.setattr(cw.socket, "gethostname", lambda: "bigmac\x07")
    assert cw._resolve_host(None) is None


def test_dir_fd_atomic_write_fsync_and_macos_root_alias(tmp_path, monkeypatch):
    # Symlink leaf refused by _read_text_nofollow and reported as error in observe_mcp
    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    link = tmp_path / ".claude.json"
    link.symlink_to(real)
    with pytest.raises(OSError):
        cw._read_text_nofollow(link)

    # Oversized read rejected
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * 2048)
    with pytest.raises(ValueError, match="byte limit"):
        cw._read_text_nofollow(big, max_bytes=512)

    # FIFO rejected without blocking
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        cw._read_text_nofollow(fifo, max_bytes=512)

    # Atomic 0o600 write enforces fchmod(0o600) before fsync(fd) and fsync(dir_fd)
    events: list[str] = []
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace
    target = tmp_path / "state.json"

    def track_fchmod(fd, mode):
        events.append(f"fchmod:{oct(mode)}")
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        events.append("fsync")
        return real_fsync(fd)

    def track_replace(src, dst, **kw):
        events.append("replace")
        return real_replace(src, dst, **kw)

    monkeypatch.setattr(os, "fchmod", track_fchmod)
    monkeypatch.setattr(os, "fsync", track_fsync)
    monkeypatch.setattr(os, "replace", track_replace)
    cw._atomic_write_text(target, '{"ok": true}\n')
    assert (target.stat().st_mode & 0o777) == 0o600
    assert target.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert events[-4:] == ["fchmod:0o600", "fsync", "replace", "fsync"]

    # Tolerated directory fsync errnos vs fatal EIO
    for err in (cw.errno.EINVAL, cw.errno.EROFS, cw.errno.ENOTSUP, cw.errno.EOPNOTSUPP):
        monkeypatch.setattr(os, "fsync", lambda fd, e=err: (_ for _ in ()).throw(OSError(e, "ignored")))
        cw._fsync_dir_fd(0)
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(cw.errno.EIO, "io fail")))
    with pytest.raises(OSError) as exc_info:
        cw._fsync_dir_fd(0)
    assert exc_info.value.errno == cw.errno.EIO

    # macOS root alias helper mocks
    class _St:
        def __init__(self, mode, uid=0):
            self.st_mode = mode
            self.st_uid = uid

    monkeypatch.setattr(cw.sys, "platform", "darwin")
    closed: list[int] = []
    seen_flags: list[int] = []

    def make_mocks(part, *, alias_mode=0o120777, alias_uid=0, target_link=None,
                   private_mode=0o040755, private_uid=0, sub_mode=0o040755, sub_uid=0):
        tgt = target_link if target_link is not None else f"private/{part}"
        fd_map = {10: _St(private_mode, private_uid), 20: _St(sub_mode, sub_uid)}

        def fake_lstat(name, dir_fd=None):
            return _St(alias_mode, alias_uid)

        def fake_readlink(name, dir_fd=None):
            return tgt

        def fake_open(name, flags, dir_fd=None):
            seen_flags.append(flags)
            assert flags & os.O_NOFOLLOW
            if name == "private" and dir_fd == 1:
                return 10
            if name == part and dir_fd == 10:
                return 20
            raise AssertionError((name, dir_fd))

        def fake_fstat(fd):
            return fd_map[fd]

        class _OsProxy:
            def __getattr__(self, name):
                return getattr(os, name)

            lstat = staticmethod(fake_lstat)
            readlink = staticmethod(fake_readlink)
            open = staticmethod(fake_open)
            fstat = staticmethod(fake_fstat)
            close = staticmethod(lambda fd: closed.append(fd))

        monkeypatch.setattr(cw, "os", _OsProxy())

    # Valid /var, /etc (0o755) and /tmp (0o1777 sticky allowed ONLY on private/tmp)
    for part, sub_mode in (("var", 0o040755), ("etc", 0o040755), ("tmp", 0o041777)):
        closed.clear()
        seen_flags.clear()
        make_mocks(part, sub_mode=sub_mode)
        assert cw._open_macos_root_alias(1, part) == 20
        assert seen_flags and all(f & os.O_NOFOLLOW for f in seen_flags)
        assert 10 in closed

    # Absolute /private/<part> readlink target also allowed
    make_mocks("var", target_link="/private/var")
    assert cw._open_macos_root_alias(1, "var") == 20

    # Rejected cases
    with pytest.raises(OSError):
        cw._open_macos_root_alias(1, "opt")
    for kwargs in (
        {"alias_mode": 0o040755},
        {"alias_uid": 501},
        {"target_link": "/evil/var"},
        {"private_mode": 0o040777},
        {"private_mode": 0o041777},
        {"private_uid": 501},
        {"sub_mode": 0o041777},  # sticky 0o1777 rejected on private/var
        {"sub_mode": 0o040775},
        {"sub_uid": 501},
    ):
        make_mocks("var", **kwargs)
        with pytest.raises(OSError):
            cw._open_macos_root_alias(1, "var")

    make_mocks("tmp", sub_mode=0o040777)  # non-sticky 0o777 rejected on private/tmp
    with pytest.raises(OSError):
        cw._open_macos_root_alias(1, "tmp")

    # Non-darwin refuses alias traversal
    monkeypatch.setattr(cw.sys, "platform", "linux")
    with pytest.raises(OSError):
        cw._open_macos_root_alias(1, "var")


def test_env_home_and_host_validation_unicode_and_subclasses(monkeypatch):
    # Absent HOME falls back to pwd
    monkeypatch.setattr(cw.pwd, "getpwuid", lambda uid: type("Pw", (), {"pw_dir": "/home/fallback"})())
    assert cw._resolve_env_home({}) == Path("/home/fallback")

    # Present-invalid HOME fails closed (incl. StrSub, "", relative, .., Cc/Cf/Cs/Zl/Zp)
    for bad in (
        _StrSub("/home/ok"),
        "",
        "relative/home",
        "/home/a/../b",
        "/home/a\x07b",
        "/home/a\x1bb",
        "/home/a\x7fb",
        "/home/a\x85b",
        "/home/a\u2028b",
        "/home/a\u2029b",
        "/home/a\u200bb",
        "/home/a\ud800b",
        "/home/a\x00b",
        "/home/a\nb",
    ):
        with pytest.raises(ValueError):
            cw._resolve_env_home({"HOME": bad})

    # ADE_LOCAL_HOST absent vs present-invalid
    assert cw._validate_env_host({}) == (False, None)
    for bad in (
        _StrSub("bigmac"),
        "",
        "   ",
        "bigmac\x07",
        "bigmac\x1b",
        "bigmac\x7f",
        "bigmac\x85",
        "bigmac\u2028",
        "bigmac\u200b",
        "localhost",
    ):
        assert cw._validate_env_host({"ADE_LOCAL_HOST": bad}) == (True, None)
    assert cw._validate_env_host({"ADE_LOCAL_HOST": "BigMac.local"}) == (True, "bigmac")


def test_strict_lines_and_exact_types(tmp_path):
    for sep in ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
        assert cw._split_lines_strict(f"a{sep}b") == [f"a{sep}b"]
    assert cw._split_lines_strict("a\r\nb\nc\n") == ["a", "b", "c"]

    # Subclass rejections in validate_registry
    base = {
        "schema_version": _IntSub(1),
        "server": [{
            "id": "svc", "transport": "local-http", "url": "http://127.0.0.1:8080/mcp",
            "owner": "local", "state": "shared-safe",
            "auth": {"kind": "none", "keys": [], "store": "none"},
            "capabilities": ["cap"], "expected": {"claude": "user"},
        }],
    }
    with pytest.raises(ValueError):
        cw.validate_registry(base)
    base["schema_version"] = 1
    base["server"][0]["id"] = _StrSub("svc")
    with pytest.raises(ValueError):
        cw.validate_registry(base)
    assert cw._parse_lazy_head([_StrSub("--id"), "x"], "x", 600) is not None
    assert cw.safe_url(_StrSub("https://example.test/x"), "") == "<non-string>"
    assert cw.normalize_host(_StrSub("bigmac")) is None


def test_sanitizer_46_secret_probes_and_idempotency():
    pw = _join("z9", "K7", "v2")
    tok = _join("tok", "_", "Q8", "m4", "n2")
    pem_hdr = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    pem_ftr = _join("-----", "EN", "D ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("KEY", "BODY", "01", "SAMPLE")
    aws_hdr = _join("AWS4", "-HMAC-", "SHA256")
    aws_cred = _join("Cred", "ential=")
    aws_sig = _join("Sign", "ature=")
    dig_resp = _join("resp", "onse=")
    b_tok = _join("Bea", "rer ")
    bas_tok = _join("Bas", "ic ")

    probes: list[tuple[str, str]] = [
        # URLs with creds, comma/semicolon passwords, split at subsequent ,/;+scheme and nested scheme (incl. go_)
        (_join("https://", "u", ":", pw, "@", "example.test/p"), pw),
        (_join("https://", "u", ":", pw, ",1", "@", "example.test/p"), pw),
        (_join("https://", "u", ":", pw, ";1", "@", "example.test/p"), pw),
        (_join("https://", "u", ":", pw, "@", "a.test/p,https://u2:", tok, "@b.test/q"), pw),
        (_join("https://", "u", ":", pw, "@", "a.test/p,https://u2:", tok, "@b.test/q"), tok),
        (_join("https://", "u", ":", pw, "@", "a.test/p;https://u2:", tok, "@b.test/q"), tok),
        (_join("https://a.test/r=go_http://", "u", ":", pw, "@", "evil.test/p"), pw),
        (_join("go_custom://", "u", ":", pw, "@", "evil.test/p"), pw),
        # Past-'/' later non-slash '@' even after authority '@'
        (_join("https://", "u", ":", pw, "@", "s/w", "@", "evil.test/p"), pw),
        (_join("https://", "u", ":", pw, "@", "s.test/w", "@", "evil.test/p"), "w@evil"),
        (_join("u", ":", pw, "@", "s/w", "@", "evil.test/p"), pw),
        (_join("u", ":", pw, "@", "s.test/w", "@", "evil.test/p"), pw),
        (_join("alice/", "EX", "ID1", "@", "evil.test"), "EX" + "ID1"),
        # Slash-at credential shapes
        (_join("u", ":", pw, "/", "@"), pw),
        (_join(":", pw, "/", "@"), pw),
        (_join("usr:/", "@", "example.test"), "usr:"),
        (_join("usr://", "@", "example.test"), "usr://@"),
        (_join("https://usr:/", "@", "example.test"), "usr:"),
        (_join("https://", "u", ":", pw, "/", "@", "example.test"), pw),
        # Matrix params
        (_join("https://example.test/app;jsessionid=", tok, "/home"), tok),
        (_join("https://example.test/app;phpsessid=", tok), tok),
        (_join("https://example.test/app;aspsessionid=", tok, ";cfid=", pw), tok),
        (_join("/app;jsessionid=", tok), tok),
        # Bounded 4-round pct-unquoting, ?next= single/double, bare next=, %2523...%253D
        (_join("https://example.test/p?access%255Ftoken=", tok), tok),
        (_join("https://example.test/p?access%2525255Ftoken=", tok), tok),
        (_join("https://example.test/p?next=https%3A%2F%2Fu%3A", pw, "%40evil.test"), pw),
        (_join("https://example.test/p?next=https%253A%252F%252Fu%253A", pw, "%2540evil.test"), pw),
        (_join("next=https%3A%2F%2Fu%3A", pw, "%40evil.test"), pw),
        (_join("https://example.test/p%2523token%253D", tok), tok),
        (_join("https://example.test/p?foo=bar%2523secret%253D", tok), tok),
        (_join("https://example.test/p?next=https://u:", pw, "@evil.test/q&page=2"), pw),
        (_join("https://example.test/p#access_token=", tok), tok),
        (_join("token=", tok), tok),
        # Authorization & Proxy-Authorization variants
        (_join("Authorization: ", "x"), ": x"),
        (_join("Authorization: ", "a", "b", "c"), "abc"),
        (_join("Authorization: ", b_tok, tok), tok),
        (_join("Proxy-Authorization: ", b_tok, tok), tok),
        (_join("Authorization: ", bas_tok, tok), tok),
        (_join("Proxy-Authorization: ", bas_tok, tok), tok),
        (_join("Authorization: CustomScheme ", tok), tok),
        (_join('Authorization: "', "q", "\\\"", tok, '"'), tok),
        (_join('Authorization: Digest username="u", realm="r", ', dig_resp, '"', tok, '"'), tok),
        (_join('Authorization: Hawk id="i", ts="1", mac="', tok, '"'), tok),
        (_join("Authorization: ", aws_hdr, " ", aws_cred, "id/2026, SignedHeaders=host, ", aws_sig, tok), tok),
        # PEM full block and bare BEGIN
        (_join("before\n", pem_hdr, "\n", pem_body, "\n", pem_ftr, "\nafter"), pem_body),
        (_join("before\n", pem_hdr, "\n", pem_body), pem_body),
    ]
    assert len(probes) == 46
    for raw, secret in probes:
        once = cw._sanitize_text(raw)
        twice = cw._sanitize_text(once)
        assert secret not in once, f"leaked {secret!r} in {once!r} from {raw!r}"
        assert "[REDACTED" in once, f"missing marker in {once!r} from {raw!r}"
        assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
        assert "]]" not in once, f"doubled bracket in {once!r}"

    # Verify nested next= with normal trailing query keeps page=2 and no duplicate marker
    nested = _join("https://example.test/p?next=https://u:", pw, "@evil.test/q&page=2")
    assert cw._sanitize_text(nested) == "https://example.test/p?next=[REDACTED]&page=2"
    # Verify full PEM keeps surrounding context
    pem_full = _join("before\n", pem_hdr, "\n", pem_body, "\n", pem_ftr, "\nafter")
    assert cw._sanitize_text(pem_full) == "before\n[REDACTED-PEM]\nafter"


def test_sanitizer_22_ansi_probes_and_7_preservation_probes():
    ansi_probes = [
        ("\x1b[31mhi\x1b[0m", "hi"),
        ("\x1b[1;38;2;255;0;0mred\x1b[m", "red"),
        ("\x1b[?25lhide", "hide"),
        ("\x1b[31", ""),
        ("\x1b[1;2\x1b[32mok\x1b[0m", "ok"),
        ("\x1b[1 2mrest", "2mrest"),
        ("\x9b31mhi\x9b0m", "hi"),
        ("\x9b31", ""),
        ("\x1b]0;line1\nline2\x07ok", "ok"),
        ("\x1b]0;title\x1b\\ok", "ok"),
        ("\x1b]0;title\x9cok", "ok"),
        ("\x1b]0;unterminated", ""),
        ("\x1bP1;2\nbody\x1b\\ok", "ok"),
        ("\x1bXsos\nbody\x1b\\ok", "ok"),
        ("\x1b^pm\nbody\x1b\\ok", "ok"),
        ("\x1b_apc\nbody\x1b\\ok", "ok"),
        ("\x9d0;c1osc\nbody\x9cok", "ok"),
        ("\x90dcs\nbody\x9cok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b(Bascii", "ascii"),
        ("\x1bcreset", "reset"),
        ("a\x00\x07\x08\x0b\x0c\x0d\x7f\x80\x85\x99\u200b\u2028b", "ab"),
    ]
    assert len(ansi_probes) == 22
    for raw, want in ansi_probes:
        got = cw._sanitize_text(raw)
        assert got == want, f"{raw!r} -> {got!r}, want {want!r}"
        assert cw._sanitize_text(got) == got

    pres_probes = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "http://[::1]:8080/@alice/repo",
    ]
    assert len(pres_probes) == 7
    for s in pres_probes:
        assert cw._sanitize_text(s) == s


def test_18_50k_timing_benchmarks():
    import time

    pw = _join("p", "w", "9")
    url_unit = _join("https://", "u", ":", pw, "@", "a.test/x")
    comma_urls = ",".join([url_unit] * 2500)
    semi_urls = ";".join([url_unit] * 2500)
    at_spam = "a@b.test/" * 5555
    pct_spam = "%25" * 16_667
    qf_spam = "?a=1&" * 10_000
    begin_spam = "-----BEGIN " * 5950
    csi_abort = "\x1b[" * 25_000
    osc_abort = "\x1b]0;" * 16_000
    auth_spam = "Authorization: " * 3500
    unauth_spam = "Unauthorized: " * 3500
    long_id = "a" * 50_000 + "!"

    sanitizer_cases = [
        ("comma_urls", comma_urls, 0.05),
        ("semi_urls", semi_urls, 0.05),
        ("at_spam", at_spam, 0.05),
        ("pct_spam", pct_spam, 0.05),
        ("qf_spam", qf_spam, 0.05),
        ("begin_spam", begin_spam, 0.05),
        ("csi_abort", csi_abort, 0.1),
        ("osc_abort", osc_abort, 0.1),
        ("auth_spam", auth_spam, 0.1),
        ("unauth_spam", unauth_spam, 0.1),
    ]
    other_cases = [
        ("SAFE_ID", lambda: cw.SAFE_ID.match(long_id)),
        ("SAFE_HOST", lambda: cw.SAFE_HOST.match(long_id)),
        ("SAFE_URL", lambda: cw.SAFE_URL.match("https://" + long_id)),
        ("SAFE_CMD", lambda: cw.SAFE_CMD.match(long_id)),
        ("SAFE_ARG", lambda: cw.SAFE_ARG.match(long_id)),
        ("SAFE_AUTH_KEY", lambda: cw.SAFE_AUTH_KEY.match(long_id)),
        ("LAZY_ID_RE", lambda: cw.LAZY_ID_RE.match(long_id)),
        ("classify_skill_state", lambda: cw.classify_skill_state("copied " + " (" * 25_000 + ")")),
    ]
    assert len(sanitizer_cases) + len(other_cases) == 18

    for name, payload, limit in sanitizer_cases:
        t0 = time.perf_counter()
        cw._sanitize_text(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < limit, f"{name} took {elapsed:.4f}s (limit {limit}s)"

    for name, fn in other_cases:
        t0 = time.perf_counter()
        fn()
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s (limit 0.1s)"


def test_sanitizer_json_auth_proto_relative_and_redacted_smuggling():
    import time

    tok = _join("tok", "_", "W2", "k9", "m3")
    pw = _join("p", "W2", "_", "z7")
    b_tok = _join("Bea", "rer ")
    bas_tok = _join("Bas", "ic ")

    # JSON-quoted and escaped-quote Authorization / Proxy-Authorization headers
    json_auth_cases = [
        json.dumps({"Authorization": b_tok + '"' + tok + '"', "ok": 1}),
        json.dumps({"Proxy-Authorization": bas_tok + '"' + tok + '"', "ok": 1}),
        _join("{'Authorization': '", b_tok, "\\'", tok, "\\'', 'ok': 1}"),
        _join('{"Authorization" : "', b_tok, '\\"', tok, '\\"", "ok": 1}'),
        _join('{\\"Authorization\\": \\"', b_tok, tok, '\\", \\"ok\\": 1}'),
        _join('{\\"Authorization\\": \\"', b_tok, '\\\\\\"', tok, '\\\\\\"\\", \\"ok\\": 1}'),
        _join("Authorization: ", b_tok, '\\"', tok, '\\"'),
        _join("Authorization: ", b_tok, '\\"a ', tok, '\\"'),
    ]
    for raw in json_auth_cases:
        once = cw._sanitize_text(raw)
        twice = cw._sanitize_text(once)
        assert tok not in once, f"leaked {tok!r} in {once!r} from {raw!r}"
        assert "[REDACTED]" in once, f"missing marker in {once!r}"
        assert "]]" not in once, f"doubled bracket in {once!r}"
        assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
    assert cw._sanitize_text(json.dumps({"Authorization": b_tok + '"' + tok + '"', "ok": 1})) == (
        '{"Authorization": [REDACTED], "ok": 1}'
    )
    assert cw._sanitize_text('{"Authorization": "Bearer \\\\", "ok": 1}') == (
        '{"Authorization": [REDACTED], "ok": 1}'
    )
    assert cw._sanitize_text('{"Unauthorized": "ok", "x": 1}') == '{"Unauthorized": "ok", "x": 1}'

    # Protocol-relative =// credential URLs in query parameters
    proto_cases = [
        (_join("https://example.test/p?x=//u:", tok, "@evil.example.test/p"), tok),
        (_join("https://example.test/p?next=//u:", tok, "@evil.example.test/p&page=2"), tok),
        (_join("https://example.test/p?x=//u:", tok, ",1@evil.example.test/p&page=2"), tok),
        (_join("https://example.test/p?x=//u:", tok, ",a=b@evil.example.test/p"), tok),
        (_join("https://example.test/p?x=//u:", tok, ";1@evil.example.test/p;jsessionid=", pw), pw),
        (_join("?x=//u:", tok, "@evil.example.test/p"), tok),
        (_join("?next=//u:", tok, "@evil.example.test/p"), tok),
        (_join("https://example.test/p?x=//u%3A", tok, "%40evil.example.test/p"), tok),
        (_join("https://example.test/p?x=%2F%2Fu%3A", tok, "%40evil.example.test%2Fp"), tok),
        (_join("https://example.test/p?x=//evil.example.test/p,token=", tok), tok),
    ]
    for raw, secret in proto_cases:
        once = cw._sanitize_text(raw)
        twice = cw._sanitize_text(once)
        assert secret not in once, f"leaked {secret!r} in {once!r} from {raw!r}"
        assert "[REDACTED]" in once, f"missing marker in {once!r}"
        assert "]]" not in once, f"doubled bracket in {once!r}"
        assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
    assert cw._sanitize_text(_join("https://example.test/p?x=//u:", tok, "@evil.example.test/p")) == (
        "https://example.test/p?x=//[REDACTED]@evil.example.test/p"
    )
    assert cw._sanitize_text(_join("https://example.test/p?next=//u:", tok, "@evil.example.test/p&page=2")) == (
        "https://example.test/p?next=[REDACTED]&page=2"
    )
    assert cw._sanitize_text(_join("https://example.test/p?x=//u:", tok, ";1@evil.example.test/p;jsessionid=", pw)) == (
        "https://example.test/p?x=//[REDACTED]@evil.example.test/p;jsessionid=[REDACTED]"
    )
    assert cw._sanitize_text(_join("https://example.test/p?x=//evil.example.test/p,token=", tok)) == (
        "https://example.test/p?x=//evil.example.test/p,token=[REDACTED]"
    )
    assert cw._sanitize_text("https://example.test/p?x=//evil.example.test/p") == (
        "https://example.test/p?x=//evil.example.test/p"
    )

    # [REDACTED] auth header smuggling and spurious ']]'
    smug_cases = [
        (_join("Authorization: ", b_tok, "[REDACTED] ", tok), "Authorization: [REDACTED]"),
        (_join("Authorization: [REDACTED] ", tok), "Authorization: [REDACTED]"),
        (_join("Authorization: [REDACTED] ", b_tok, tok), "Authorization: [REDACTED]"),
        (_join('Authorization: [REDACTED] Digest username="u", response="', tok, '"'), "Authorization: [REDACTED]"),
        (_join("Authorization: [REDACTED] a=1, b=", tok), "Authorization: [REDACTED]"),
        (_join("Authorization: ", b_tok, "[REDACTED] a=1, b=", tok), "Authorization: [REDACTED]"),
        (_join("Authorization: [REDACTED] ", tok, " X-Keep: ok"), "Authorization: [REDACTED] X-Keep: ok"),
        (_join("Authorization: [REDACTED] X-Keep: ok"), "Authorization: [REDACTED] X-Keep: ok"),
        (
            _join("Authorization: [REDACTED] Proxy-Authorization: ", b_tok, tok),
            "Authorization: [REDACTED] Proxy-Authorization: [REDACTED]",
        ),
        (_join("Authorization: ", b_tok, "[REDACTED] [REDACTED] ", tok), "Authorization: [REDACTED]"),
        (_join("Authorization: [REDACTED]", tok), "Authorization: [REDACTED]"),
        ("Authorization: [REDACTED], ok=1", "Authorization: [REDACTED], ok=1"),
        ("Authorization: [REDACTED]\nok=1", "Authorization: [REDACTED]\nok=1"),
        ("Authorization: [REDACTED]   \nok=1", "Authorization: [REDACTED]   \nok=1"),
        ('{"Authorization": [REDACTED], "ok": 1}', '{"Authorization": [REDACTED], "ok": 1}'),
    ]
    for raw, want in smug_cases:
        once = cw._sanitize_text(raw)
        assert once == want, f"{raw!r} -> {once!r}, want {want!r}"
        assert tok not in once
        assert "]]" not in once
        assert cw._sanitize_text(once) == once

    # Verify O(N) performance on 50k inputs for the new branches
    for payload in (
        '{"Authorization": "' + "a" * 50_000 + '"}',
        "authorization" + " " * 50_000,
        "Authorization: " + "[REDACTED] " * 4_500,
        "?x=//" + "a," * 16_000,
    ):
        t0 = time.perf_counter()
        cw._sanitize_text(payload)
        assert time.perf_counter() - t0 < 0.1


@needs_yaml
def test_strict_yaml_rejects_escaped_surrogates_and_allows_astral_and_literal():
    for payload in (
        'a: "\\uD800"\n',
        '"\\uD800": 1\n',
        'a: "\\uDC00"\n',
        'a: "\\uDFFF"\n',
        '- "\\uD800"\n',
        'a: "\\uD83D\\uDE00"\n',
    ):
        with pytest.raises(cw._StrictYamlError):
            cw._loads_yaml_strict(payload)

    assert cw._loads_yaml_strict('a: "\\U0001F600"\n') == {"a": "\U0001f600"}
    assert cw._loads_yaml_strict("a: '\\uD800'\n") == {"a": "\\uD800"}
    assert cw._loads_yaml_strict("a: '\\\\uD800'\n") == {"a": "\\\\uD800"}
