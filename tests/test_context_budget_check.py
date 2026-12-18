"""bin/context-budget-check on a saved `claude -p "/context"` output (tests/fixtures/context-now.txt)."""
import copy
import importlib.machinery
import importlib.util
import json
import pathlib
import stat

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "bin" / "context-budget-check"
FIXTURE = ROOT / "tests" / "fixtures" / "context-now.txt"
DIR = "~/src/djbclark-ade"


def load():
    loader = importlib.machinery.SourceFileLoader("context_budget_check", str(BIN))
    spec = importlib.util.spec_from_loader("context_budget_check", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


cbc = load()


@pytest.fixture(autouse=True)
def fixture_home(monkeypatch):
    """The fixture was saved under /Users/djbclark; paths shorten to ~ against this HOME."""
    monkeypatch.setenv("HOME", "/Users/djbclark")


def fixture_entry():
    return cbc.parse_context(FIXTURE.read_text())


def config(tmp_path, **budget):
    lines = ['dirs = ["%s"]' % DIR, "[budget]"] + [f"{k} = {v}" for k, v in budget.items()]
    p = tmp_path / "budget.toml"
    p.write_text("\n".join(lines) + "\n")
    return p


def fake_ping(tmp_path):
    """A hermes-ping stand-in that appends its argument to ping.log."""
    log = tmp_path / "ping.log"
    script = tmp_path / "ping"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$1" >> {log}\n')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, log


# ---------------------------------------------------------------- parsing

def test_tokens_cells():
    assert cbc.tokens("2.5k") == 2500
    assert cbc.tokens("875") == 875
    assert cbc.tokens("~170") == 170
    assert cbc.tokens("< 20") == 0
    assert cbc.tokens("115.6k") == 115600
    assert cbc.tokens("1.2M") == 1_200_000


def test_parse_fixture_categories():
    e = fixture_entry()
    assert e["model"] == "claude-opus-5-5[1m]"
    assert (e["total"], e["window"]) == (46300, 400000)
    c = e["categories"]
    assert c["system_prompt"] == 2500
    assert c["mcp_tools"] == 11000
    assert c["mcp_instructions"] == 4800
    assert c["mcp_tools_deferred"] == 115600
    assert c["system_tools_deferred"] == 15000
    assert c["custom_agents"] == 875
    assert c["memory"] == 14500
    assert c["skills"] == 10000
    assert c["messages"] == 2700
    assert c["autocompact_buffer"] == 33000


def test_parse_fixture_subtables():
    e = fixture_entry()
    mem = {m["path"]: m["tokens"] for m in e["memory_files"]}
    assert mem["~/.claude/CLAUDE.md"] == 8300
    assert mem["~/src/djbclark-ade/CLAUDE.md"] == 5800
    assert len(mem) == 3
    skills = {s["skill"]: s["tokens"] for s in e["skills"]}
    assert skills["firecrawl"] == 310
    assert skills["reorg-orca"] == 0
    assert skills["dataviz"] == 480
    assert len(e["agents"]) == 8
    servers = {t["server"] for t in e["mcp_tools"]}
    assert {"firecrawl", "claude_ai_Firecrawl", "bezalel", "arxiv"} <= servers
    assert len(e["mcp_tools"]) == 250


def test_rows_are_the_counted_ones():
    r = cbc.rows(fixture_entry())
    assert set(r) == {"system_prompt", "mcp_tools", "mcp_instructions", "custom_agents", "memory",
                      "skills", "total"}
    # The counted rows plus Messages add up to the "Tokens:" figure, give or take rounding.
    assert abs(sum(v for k, v in r.items() if k != "total") + 2700 - r["total"]) < 300


def test_missing_zero_row_reads_as_zero_and_garbage_is_refused():
    text = "\n".join(ln for ln in FIXTURE.read_text().splitlines() if not ln.startswith("| MCP tools |"))
    e = cbc.parse_context(text)
    assert "mcp_tools" not in e["categories"]
    assert cbc.rows(e).get("mcp_tools", 0) == 0
    for bad in ("", "hello", "**Tokens:** 1k / 2k\n"):
        try:
            cbc.parse_context(bad)
        except cbc.ParseError:
            continue
        raise AssertionError(f"parsed {bad!r}")


# ---------------------------------------------------------------- budget

def test_budget_breaches_on_defaults():
    e = fixture_entry()
    alerts = cbc.compare(DIR, e, None, None, cbc.budget_for({"budget": {}}, DIR))
    assert {a["row"] for a in alerts} == {"total", "memory", "skills", "mcp_tools"}
    assert all(a["kind"] == "breach" for a in alerts)
    mem = next(a for a in alerts if a["row"] == "memory")
    assert (mem["value"], mem["budget"], mem["over"]) == (14500, 9000, 5500)


def test_budget_directory_override():
    cfg = {"budget": {"total": 32000, "memory": 9000, "~": {"memory": 20000}}}
    assert cbc.budget_for(cfg, "~")["memory"] == 20000
    assert cbc.budget_for(cfg, "~")["total"] == 32000
    assert cbc.budget_for(cfg, DIR)["memory"] == 9000
    assert cbc.budget_for(cfg, DIR)["grow_alert"] == 2000


def test_no_breach_inside_budget():
    e = fixture_entry()
    b = {"total": 50000, "memory": 20000, "skills": 20000, "mcp_tools": 20000,
         "mcp_instructions": 20000, "grow_alert": 2000}
    assert cbc.compare(DIR, e, None, None, b) == []


def test_real_config_parses_and_overrides_home(tmp_path):
    # Production unified source; explicit load_config remains legacy-only.
    cfg = cbc.load_effective_config(home=tmp_path, environ={})
    assert cfg["dirs"] == [DIR, "~"]
    base = cbc.budget_for(cfg, DIR)
    assert (base["total"], base["memory"], base["skills"], base["mcp_tools"],
            base["mcp_instructions"], base["grow_alert"]) == (30000, 10000, 7500, 6500, 5000, 2000)
    home = cbc.budget_for(cfg, "~")
    assert home["memory"] > base["memory"]
    assert home["total"] == base["total"]


# ---------------------------------------------------------------- growth

BIG = {"total": 99000, "memory": 99000, "skills": 99000, "mcp_tools": 99000,
       "mcp_instructions": 99000, "grow_alert": 2000}


def grown(entry, row, by, path="~/.claude/CLAUDE.md"):
    """A copy of the previous day: `entry` with `row` smaller by `by` (so today is `by` higher)."""
    prev = copy.deepcopy(entry)
    prev["categories"][row] -= by
    prev["total"] -= by
    for m in prev["memory_files"]:
        if m["path"] == path:
            m["tokens"] -= by
    return prev


def test_growth_at_threshold_alerts_and_below_does_not():
    e = fixture_entry()
    alerts = cbc.compare(DIR, e, grown(e, "memory", 2000), "2026-10-17", BIG)
    assert {(a["row"], a["kind"], a["delta"]) for a in alerts} == {("memory", "growth", 2000),
                                                                  ("total", "growth", 2000)}
    assert cbc.compare(DIR, e, grown(e, "memory", 1999), "2026-10-17", BIG) == []


def test_growth_needs_a_previous_entry_and_ignores_shrinking():
    e = fixture_entry()
    assert cbc.compare(DIR, e, None, None, BIG) == []
    assert cbc.compare(DIR, grown(e, "memory", 5000), e, "2026-10-17", BIG) == []


def test_deferred_and_messages_rows_do_not_alert():
    e = fixture_entry()
    prev = copy.deepcopy(e)
    prev["categories"]["mcp_tools_deferred"] -= 50000
    prev["categories"]["messages"] -= 50000
    assert cbc.compare(DIR, e, prev, "2026-10-17", BIG) == []


def test_top_item_is_the_biggest_riser_else_the_biggest():
    e = fixture_entry()
    assert cbc.top_item(e, grown(e, "memory", 2500, "~/src/djbclark-ade/CLAUDE.md"), "memory") \
        == "~/src/djbclark-ade/CLAUDE.md +2.5k"
    assert cbc.top_item(e, None, "memory") == "~/.claude/CLAUDE.md 8.3k"
    assert cbc.top_item(e, None, "skills") == "dataviz 480"  # largest skill, tokens only


# ---------------------------------------------------------------- ping text and the CLI

def run(capsys, *argv):
    rc = cbc.main(list(argv))
    return rc, capsys.readouterr().out


def test_dry_run_ping_for_a_breach(tmp_path, capsys):
    cfg = config(tmp_path)  # defaults: 32k total, 9k memory, ...
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg), "--dry-run",
                  "--state-dir", str(tmp_path / "state"), "--date", "2026-10-18")
    assert rc == 1
    assert ("would ping: djbclark-ade: fresh-session context 46.3k (budget 32k) in ~/src/djbclark-ade: "
            "memory 14.5k > 9k, top: ~/.claude/CLAUDE.md 8.3k (+3 more)") in out
    assert not (tmp_path / "state").exists()  # --dry-run writes nothing


def test_ping_text_for_a_rise_names_the_file_and_the_day(tmp_path, capsys):
    cfg = config(tmp_path, total=99000, memory=99000, skills=99000, mcp_tools=99000, mcp_instructions=99000)
    state = tmp_path / "state"
    state.mkdir()
    prev = grown(fixture_entry(), "memory", 3000, "~/src/djbclark-ade/CLAUDE.md")
    (state / "2026-10-17.json").write_text(json.dumps({"date": "2026-10-17", "dirs": {DIR: prev}}))
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg), "--dry-run",
                  "--state-dir", str(state), "--date", "2026-10-18")
    assert rc == 1
    assert ("would ping: djbclark-ade: fresh-session context 46.3k (budget 99k) in ~/src/djbclark-ade: "
            "memory +3k since 2026-10-17, top: ~/src/djbclark-ade/CLAUDE.md +3k (+1 more)") in out


def test_compares_with_the_latest_earlier_file_not_today_or_later(tmp_path):
    for d in ("2026-10-10", "2026-10-16", "2026-10-18", "2026-10-19"):
        (tmp_path / f"{d}.json").write_text(json.dumps({"date": d, "dirs": {}}))
    assert cbc.previous(tmp_path, "2026-10-18")[0] == "2026-10-16"
    assert cbc.previous(tmp_path / "none", "2026-10-18") == (None, {})


def test_real_run_pings_once_and_writes_state(tmp_path, capsys, monkeypatch):
    ping, log = fake_ping(tmp_path)
    monkeypatch.setenv("CONTEXT_BUDGET_PING", str(ping))
    cfg = config(tmp_path)
    state = tmp_path / "state"
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg), "--state-dir", str(state),
                  "--date", "2026-10-18")
    assert rc == 1
    assert len(log.read_text().splitlines()) == 1  # one line per run, however many breaches
    saved = json.loads((state / "2026-10-18.json").read_text())
    assert saved["date"] == "2026-10-18"
    assert saved["dirs"][DIR]["categories"]["memory"] == 14500
    assert saved["dirs"][DIR]["total"] == 46300


def test_within_budget_is_quiet_and_exits_zero(tmp_path, capsys, monkeypatch):
    ping, log = fake_ping(tmp_path)
    monkeypatch.setenv("CONTEXT_BUDGET_PING", str(ping))
    cfg = config(tmp_path, total=99000, memory=99000, skills=99000, mcp_tools=99000, mcp_instructions=99000)
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg),
                  "--state-dir", str(tmp_path / "state"), "--date", "2026-10-18")
    assert rc == 0
    assert not log.exists()


def test_unmeasurable_exits_three_and_pings(tmp_path, capsys, monkeypatch):
    ping, log = fake_ping(tmp_path)
    monkeypatch.setenv("CONTEXT_BUDGET_PING", str(ping))
    junk = tmp_path / "junk.txt"
    junk.write_text("not context output\n")
    rc, out = run(capsys, "--from-file", str(junk), "--config", str(config(tmp_path)),
                  "--state-dir", str(tmp_path / "state"), "--date", "2026-10-18")
    assert rc == 3
    assert "could not measure" in log.read_text()
    assert not (tmp_path / "state").exists()


def test_a_missing_claude_is_unmeasurable_not_a_crash(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CONTEXT_BUDGET_CLAUDE", str(tmp_path / "no-such-claude"))
    cfg = tmp_path / "c.toml"
    cfg.write_text(f'dirs = ["{tmp_path}"]\n')
    rc, _ = run(capsys, "--config", str(cfg), "--dry-run", "--state-dir", str(tmp_path / "s"))
    assert rc == 3


def test_install_and_uninstall_are_gone_and_point_at_the_paseo_schedule(monkeypatch, capsys, tmp_path):
    """J3 (2026-11-06): a Paseo schedule runs the check nightly; the launchd job and its subcommands were removed."""
    calls = []
    monkeypatch.setattr(cbc.subprocess, "run", lambda *a, **k: calls.append(a) or None)
    for cmd in ("install", "uninstall"):
        assert cbc.main([cmd]) == 2
        err = capsys.readouterr().err
        assert f"`{cmd}` was removed" in err and "Paseo schedule" in err
    assert calls == []                                   # no launchctl, nothing copied
    assert not (ROOT / "launchd" / "com.djbclark.context-budget.plist").exists()
    assert "paseo schedule create --cron \"50 3 * * *\"" in cbc.__doc__ and "--instruction-lint" in cbc.__doc__
    assert not hasattr(cbc, "cmd_install") and not hasattr(cbc, "PLIST_SRC")


# ---------------------------------------------------------------- --instruction-lint (report-only)

def lint_stub(tmp_path, errors, warnings, rc=1):
    stub = tmp_path / "lint_stub.py"
    stub.write_text("import json, sys\n"
                    "print(json.dumps({'summary': {'error': %d, 'warn': %d}, 'argv': sys.argv[1:]}))\n"
                    "sys.exit(%d)\n" % (errors, warnings, rc))
    return stub


def test_instruction_lint_flag_reports_and_leaves_the_exit_code(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CONTEXT_BUDGET_LINT", str(lint_stub(tmp_path, 2, 7)))
    cfg = config(tmp_path, total=99000, memory=99000, skills=99000, mcp_tools=99000, mcp_instructions=99000)
    args = ("--from-file", str(FIXTURE), "--config", str(cfg), "--dry-run", "--date", "2026-10-18")
    rc, out = run(capsys, *args, "--instruction-lint")
    assert rc == 0  # lint errors do not change the exit code
    assert f"LINT {DIR}: 2 errors, 7 warnings" in out
    assert "would ping" not in out  # and never ping on their own
    rc, out = run(capsys, *args)
    assert rc == 0 and "LINT" not in out  # opt-in


def test_instruction_lint_clause_joins_an_existing_ping(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CONTEXT_BUDGET_LINT", str(lint_stub(tmp_path, 0, 3, rc=0)))
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(config(tmp_path)),
                  "--dry-run", "--date", "2026-10-18", "--instruction-lint")
    assert rc == 1  # the breach, as without the flag
    ping = [ln for ln in out.splitlines() if ln.startswith("would ping:")][0]
    assert ping.endswith("; instruction-lint 0 errors, 3 warnings")


def test_instruction_lint_passes_json_and_the_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CONTEXT_BUDGET_LINT", str(lint_stub(tmp_path, 0, 0, rc=0)))
    seen = {}
    real = cbc.subprocess.run

    def spy(argv, **kw):
        seen["argv"], seen["timeout"] = argv, kw.get("timeout")
        return real(argv, **kw)
    monkeypatch.setattr(cbc.subprocess, "run", spy)
    assert cbc.lint_dir(str(tmp_path)) == {"errors": 0, "warnings": 0}
    assert seen["argv"][1:] == [str(tmp_path / "lint_stub.py"), "--json", "--root", str(tmp_path)]
    assert seen["timeout"] == 30


def test_instruction_lint_failure_is_unavailable_not_a_crash(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CONTEXT_BUDGET_LINT", str(tmp_path / "no-such-lint"))
    assert "error" in cbc.lint_dir(str(tmp_path))
    assert cbc.lint_clause({"x": {"error": "exit 2"}}) == ""
    cfg = config(tmp_path, total=99000, memory=99000, skills=99000, mcp_tools=99000, mcp_instructions=99000)
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg), "--dry-run",
                  "--date", "2026-10-18", "--instruction-lint")
    assert rc == 0 and f"LINT {DIR}: unavailable" in out


# ---------------------------------------------------------------- --skill-dirs / --skill-dirs-only (issue #1454)

def _mk_skill(parent: pathlib.Path, name: str, desc: str = "Short desc") -> pathlib.Path:
    d = parent / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: {desc}\n---\nbody\n", encoding="utf-8")
    return d


def test_skill_dirs_only_counts_valid_dirs_dangling_and_frontmatter(tmp_path, capsys, monkeypatch):
    fake_home = tmp_path / "home"
    monkeypatch.setenv("CONTEXT_BUDGET_HOME", str(fake_home))
    agents = fake_home / ".agents" / "skills"
    agents.mkdir(parents=True)
    src = _mk_skill(tmp_path / "repo" / "skills", "steps", "Step prompt")
    (agents / "steps").symlink_to(src)
    _mk_skill(agents, "unmanaged-pack", "Third party pack")
    (agents / "retired-gone").symlink_to(tmp_path / "repo" / "skills" / "retired-gone")
    (agents / ".hidden").mkdir()  # hidden entries ignored

    rc, out = run(capsys, "--skill-dirs-only", "--json")
    assert rc == 1  # dangling symlink triggers non-zero in --skill-dirs-only
    assert "SKILLS ~/.agents/skills: 3 entries (2 valid, 1 dirs, 1 dangling" in out
    assert "DANGLING ~/.agents/skills: retired-gone" in out
    payload = json.loads(out[out.index("{"):])
    info = payload["skill_dirs"]["~/.agents/skills"]
    assert info["entries"] == 3
    assert info["valid_skills"] == 2
    assert info["symlinks"] == 1
    assert info["regular_dirs"] == 1
    assert info["dangling_count"] == 1
    assert info["dangling"][0]["name"] == "retired-gone"
    assert info["frontmatter_bytes"] > 0
    assert info["over_warn_count"] is False

    # Removing the dangling symlink makes --skill-dirs-only exit 0
    (agents / "retired-gone").unlink()
    rc2, out2 = run(capsys, "--skill-dirs-only")
    assert rc2 == 0 and "0 dangling" in out2


def test_skill_dirs_flag_is_report_only_and_joins_existing_ping(tmp_path, capsys, monkeypatch):
    fake_home = tmp_path / "home"
    monkeypatch.setenv("CONTEXT_BUDGET_HOME", str(fake_home))
    agents = fake_home / ".agents" / "skills"
    agents.mkdir(parents=True)
    (agents / "retired-gone").symlink_to(tmp_path / "gone")

    # Within Claude budget: --skill-dirs reports but never changes exit code or pings alone
    cfg_ok = config(tmp_path, total=99000, memory=99000, skills=99000, mcp_tools=99000, mcp_instructions=99000)
    state_dir = str(tmp_path / "state")
    rc, out = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg_ok), "--dry-run",
                  "--state-dir", state_dir, "--date", "2026-10-18", "--skill-dirs")
    assert rc == 0
    assert "SKILLS ~/.agents/skills: 1 entries (0 valid, 0 dirs, 1 dangling" in out
    assert "would ping" not in out

    # When a Claude budget breach already pings, --skill-dirs appends its clause
    cfg_breach = config(tmp_path)
    rc2, out2 = run(capsys, "--from-file", str(FIXTURE), "--config", str(cfg_breach), "--dry-run",
                    "--state-dir", state_dir, "--date", "2026-10-18", "--skill-dirs")
    assert rc2 == 1
    ping = [ln for ln in out2.splitlines() if ln.startswith("would ping:")][0]
    assert ping.endswith("; skill-dirs ~/.agents/skills 1 (1 dangling)")


def test_skill_frontmatter_bounds_reads_skips_fifos_and_flags_over_warn_count(tmp_path, capsys, monkeypatch):
    import os

    fake_home = tmp_path / "home"
    monkeypatch.setenv("CONTEXT_BUDGET_HOME", str(fake_home))
    agents = fake_home / ".agents" / "skills"
    agents.mkdir(parents=True)

    # FIFO at SKILL.md must not hang and must count 0 frontmatter bytes
    fifo_dir = agents / "fifo-skill"
    fifo_dir.mkdir()
    fifo = fifo_dir / "SKILL.md"
    os.mkfifo(fifo)
    assert cbc._skill_frontmatter_bytes(fifo) == 0

    # Oversized SKILL.md (> 16 KiB) must be bounded at SKILL_FRONTMATTER_MAX_BYTES
    big_dir = agents / "big-skill"
    big_dir.mkdir()
    big = big_dir / "SKILL.md"
    big.write_bytes(b"---\nname: big\ndescription: " + (b"x" * (cbc.SKILL_FRONTMATTER_MAX_BYTES * 3)) + b"\n---\n")
    assert cbc._skill_frontmatter_bytes(big) == cbc.SKILL_FRONTMATTER_MAX_BYTES

    # >100 valid skills triggers over_warn_count and exit 1 in --skill-dirs-only
    for i in range(cbc.SKILL_DIR_WARN_COUNT + 1):
        _mk_skill(agents, f"sk-{i:03d}")
    rc, out = run(capsys, "--skill-dirs-only", "--json")
    assert rc == 1
    payload = json.loads(out[out.index("{"):])
    info = payload["skill_dirs"]["~/.agents/skills"]
    assert info["valid_skills"] == cbc.SKILL_DIR_WARN_COUNT + 2  # +big-skill (fifo is not is_file())
    assert info["over_warn_count"] is True
