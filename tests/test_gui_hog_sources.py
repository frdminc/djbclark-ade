"""Load sources: what actually uses the cores (docs/gui-hog-dialog.md Q2, operator ruling 2026-11-21). Pure data and a fake process table: nothing here
signals, stops or quits anything, and no live state file is touched."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import gui_hog as gh  # noqa: E402
import gui_hog_sources as gs  # noqa: E402

ME = os.getuid()
T0 = 1_800_000_000.0
NOLOCAL = Path("/nonexistent")
SLACK, GHOSTTY = "/Applications/Slack.app/Contents/MacOS/Slack", "/Applications/Ghostty.app/Contents/MacOS/ghostty"


def cfg():
    return gh.load_config(path=NOLOCAL, local=NOLOCAL)


def app(pid, name, members, **kw):
    a = {"id": str(pid), "name": name, "bundle_id": f"com.example.{name.lower()}", "member_pids": list(members), "kept_pids": [], "build_pids": [],
         "protected": None, "excluded": None, "hosts_build": False}
    a.update(kw)
    return a


def table():
    """launchd; Slack (10, 11); Ghostty (50) with a login shell tree inside (51 login, 52 zsh, 53 cargo); claude (20) with a bgrun build (21 -> 22 pytest -> 23 rustc)
    and an MCP server (24); kernel_task (30) and a mdworker child pair (31, 32); a held `admit` (40)."""
    rows = {1: (0, 0, 0.0, "/sbin/launchd"), 10: (1, ME, 0.5, SLACK), 11: (10, ME, 0.5, SLACK + " Helper"),
            50: (1, ME, 0.1, GHOSTTY), 51: (50, ME, 0.01, "login -fp djbclark"), 52: (51, ME, 0.01, "-zsh"), 53: (52, ME, 2.0, "cargo build --token SECRET-ARG"),
            20: (1, ME, 0.3, "node /opt/bin/claude --resume"), 21: (20, ME, 0.1, "/bin/bash /Users/x/ops/bin/bgrun bin/pytest tests/secretdir"),
            22: (21, ME, 1.5, "python3 -m pytest tests/secretdir"), 23: (22, ME, 3.0, "/Users/x/.cargo/bin/rustc --crate-name y"),
            24: (20, ME, 0.2, "node /opt/mcp/server.js"), 30: (1, 0, 0.8, "/usr/libexec/kernel_task"), 31: (1, ME, 0.1, "/usr/sbin/mdworker"),
            32: (31, ME, 0.1, "/usr/sbin/mdworker --child"), 40: (1, ME, 0.0, "/usr/bin/python3 /x/bin/load-watch admit --wait")}
    return {str(p): v for p, v in rows.items()}


def apps():
    return [app(10, "Slack", [10, 11]),
            app(50, "Ghostty", [50], protected="cfg:bundle-id", hosts_build=True, build_pids=[51, 52, 53])]


def sources(held=("40",)):
    t = table()
    return {s["key"]: s for s in gs.group_sources(t, {p: 1024 for p in t}, apps(), held_pids=held, agent_clis={"claude", "bg"})}


def test_every_process_lands_in_one_source_and_cores_add_up():
    t = table()
    src = sources()
    assert round(sum(s["cores"] for s in src.values()), 6) == round(sum(v[2] for v in t.values()), 6)
    assert sum(s["procs"] for s in src.values()) == len(t)


def test_a_build_tree_is_grouped_under_its_root_with_its_owning_agent():
    b = sources()["build:21"]
    assert (b["kind"], b["name"], b["procs"], b["owner"], b["owner_pid"]) == ("build", "bgrun", 3, "claude", 20)
    assert round(b["cores"], 2) == 4.6 and b["heaviest"] == "rustc" and round(b["heaviest_cores"], 2) == 3.0   # pytest and rustc joined the bgrun root
    ag = sources()["agent:20"]
    assert (ag["kind"], ag["name"], ag["procs"]) == ("agent", "claude", 2) and round(ag["cores"], 2) == 0.5   # the MCP server stays with the agent


def test_a_terminal_inside_a_protected_app_is_its_own_build_source_not_the_apps():
    s = sources()
    term = s["build:51"]
    assert term["kind"] == "build" and term["name"] == "terminal session (login)" and term["procs"] == 3 and round(term["cores"], 2) == 2.02
    g = s["app:50"]
    assert g["kind"] == "app" and round(g["cores"], 2) == 0.1 and g["protected"] and g["hosts_build"]   # its cores do not include the shell tree


def test_a_held_admit_is_a_waiting_build_and_unclaimed_processes_group_by_name():
    s = sources()
    assert s["build:40"]["waiting"] and s["build:40"]["name"] == "admit" and s["build:40"]["cores"] == 0.0
    assert not s["build:21"]["waiting"]
    assert s["system:mdworker"]["procs"] == 2 and round(s["system:mdworker"]["cores"], 2) == 0.2 and s["system:kernel_task"]["kind"] == "system"
    assert "build:40" not in sources(held=())   # without the hold registry it is just another python process


def test_no_command_line_argument_leaves_the_module():
    blob = json.dumps(list(sources().values()), default=str)
    for secret in ("SECRET-ARG", "secretdir", "--resume", "--wait", "crate-name"):
        assert secret not in blob


def test_only_an_unprotected_app_that_hosts_nothing_can_be_frozen():
    s, c = sources(), cfg()
    assert gs.can_freeze(s["app:10"], c) == (True, "")
    for key, why in (("build:21", "a build or test job"), ("agent:20", "an agent session"), ("system:kernel_task", "a system process"),
                     ("app:50", "protected app: never frozen"), ("build:51", "a build or test job")):
        ok, text = gs.can_freeze(s[key], c)
        assert not ok and text == why, key
    assert gs.can_freeze(dict(s["app:10"], hosts_build=True), c)[1] == "has a terminal or build inside: never frozen"
    assert gs.can_freeze(dict(s["app:10"], excluded="agent-ancestor"), c)[1] == "part of a build: never frozen"
    c["freeze"]["enabled"] = False
    assert gs.can_freeze(s["app:10"], c) == (False, "freeze is turned off")


def feed(gs_state, n, per_tick=None, t0=T0):
    """n samples 20 s apart of the whole table."""
    c = cfg()
    for i in range(n):
        srcs = gs.group_sources(table(), {p: 1024 for p in table()}, apps(), held_pids=("40",), agent_clis={"claude"})
        if per_tick:
            per_tick(i, srcs)
        gs.window_update(gs_state, t0 + i * 20, srcs, sum(v[2] for v in table().values()), c)
    return c


def test_the_window_mean_share_and_presence():
    st = {}
    c = feed(st, 3)
    means = {m["key"]: m for m in gs.window_means(st, T0 + 40, c)}
    b = means["build:21"]
    assert round(b["cores_5m"], 2) == 4.6 and b["present"] and b["owner"] == "claude" and b["kind"] == "build"
    assert round(b["share"], 3) == round(4.6 / sum(v[2] for v in table().values()), 3)
    # the build ends: a later sample without it keeps its mean over the window but marks it gone
    st2 = {}
    c = feed(st2, 2)
    gs.window_update(st2, T0 + 40, [s for s in gs.group_sources(table(), {}, apps(), agent_clis={"claude"}) if s["key"] != "build:21"], 8.0, c)
    m = {x["key"]: x for x in gs.window_means(st2, T0 + 40, c)}["build:21"]
    assert not m["present"] and m["rss_mb"] == 0 and m["cpu_now"] == 0.0 and round(m["cores_5m"], 2) == round(4.6 * 2 / 3, 2)


def test_a_corrupt_window_is_ignored_not_fatal():
    c = cfg()
    assert gs.window_means({"srcwin": "x", "srcmeta": [1]}, T0, c) == []
    st = {"srcwin": [{"t": T0, "cpu": 1, "s": {"build:1": [float("nan"), 5]}}, {"t": "bad"}, 7], "srcmeta": {"build:1": "junk"}}
    assert gs.window_means(st, T0, c) == []
    gs.window_update(st, T0 + 20, [], 0.0, c)   # heals


def test_snapshot_rows_carry_the_verdict_keep_waiting_builds_and_add_the_folder_only_for_builds_and_agents():
    st = {}
    c = feed(st, 2)
    rows, more = gs.snapshot_rows(gs.window_means(st, T0 + 20, c), c, limit=3, where={"21": "src/x-wt", "10": "never"})
    assert more > 0 and [r["name"] for r in rows][0] == "bgrun" and rows[0]["where"] == "src/x-wt" and not rows[0]["can_freeze"]
    allrows, _ = gs.snapshot_rows(gs.window_means(st, T0 + 20, c), c, limit=20, where={"21": "src/x-wt", "10": "never"})
    byname = {r["name"]: r for r in allrows}
    assert byname["Slack"]["can_freeze"] and "where" not in byname["Slack"]   # an app row never takes a folder
    assert byname["admit"]["waiting"] and byname["admit"]["cores_5m"] == 0.0   # a waiting build is listed at 0 cores
    assert not byname["Ghostty"]["can_freeze"] and byname["Ghostty"]["why"] == "protected app: never frozen"
    assert all(set(r) <= {"key", "kind", "name", "owner", "cores_5m", "cpu_now", "rss_mb", "share", "procs", "heaviest", "waiting", "can_freeze", "why",
                          "app_id", "where"} for r in allrows)


def test_proc_cwds_reads_lsof_output_and_survives_its_absence(monkeypatch):
    class R:
        stdout = "p21\nn/Users/x/src/djbclark-ade-wt\np22\nn/tmp\n"
    monkeypatch.setattr(gs.subprocess, "run", lambda *a, **k: R())
    assert gs.proc_cwds(["21", "22", "x"]) == {"21": "src/djbclark-ade-wt", "22": "/tmp"}
    monkeypatch.setattr(gs.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    assert gs.proc_cwds(["21"]) == {} and gs.proc_cwds([]) == {}


# ---- the tick: sources reach the snapshot, the history ring reaches disk ----------------------------------------------------------------------
def test_a_live_tick_puts_sources_in_the_snapshot_and_the_history_ring_on_disk(tmp_path, monkeypatch):
    import gui_hog_sources
    monkeypatch.setattr(gui_hog_sources, "proc_cwds", lambda pids: {"21": "src/x-wt"})
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    gh.hold_write(state, os.getpid(), "S", "bg", T0 - 400, ["pageins"], T0)
    t = table()
    ls = [{"name": "Slack", "bundle_id": "com.example.slack", "bundle_path": "/Applications/Slack.app", "exe": SLACK, "pid": 10, "type": "Foreground"}]
    st = {}
    for i in range(2):
        gh.tick(st, T0 + i * 20, t, {p: 1024 for p in t}, set(), state_dir=state, my_uid=ME, agent_clis={"claude"}, cfg=cfg(), lsapps=ls, dry=False,
                exe_of=lambda p: SLACK if str(p) in ("10", "11") else None, start_of=lambda p: "S", launch=False, gui_ok=False, load_avg=(1.0, 2.0, 3.0), ncpu=10,
                sysread={"load1": 3.0 + i, "compress": 1000 + 500 * i, "pageins": 10 * i, "swapins": 0})
    snap = json.loads((state / "gui-hog" / "snapshot.json").read_text())
    names = {r["name"]: r for r in snap["sources"]}
    assert names["bgrun"]["owner"] == "claude" and names["bgrun"]["where"] == "src/x-wt" and not names["bgrun"]["can_freeze"]
    assert all(not r["can_freeze"] for r in snap["sources"] if r["kind"] != "app")
    ring = json.loads((state / "gui-hog" / "sys-hist.json").read_text())["rows"]
    assert [r[1] for r in ring] == [3.0, 4.0] and ring[1][2] == 1500   # the ring is written while a build is held
    assert "SECRET" not in json.dumps(snap) and "secretdir" not in json.dumps(snap)


def test_a_tick_without_a_hold_or_a_frozen_app_writes_no_history_file(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    t = table()
    st = {}
    gh.tick(st, T0, t, {}, set(), state_dir=state, my_uid=ME, agent_clis={"claude"}, cfg=cfg(), lsapps=[], dry=False, exe_of=lambda p: None, start_of=lambda p: "S",
            launch=False, gui_ok=False, sysread={"load1": 1.0})
    assert not (state / "gui-hog" / "sys-hist.json").exists() and len(st["gui_hog"]["hist"]) == 1   # in memory (state.json) always, on disk only when needed


def test_a_fault_in_the_sources_never_stops_the_tick(tmp_path, monkeypatch):
    import gui_hog_sources
    monkeypatch.setattr(gui_hog_sources, "group_sources", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    out = []
    d = gh.tick({}, T0, table(), {}, set(), state_dir=state, my_uid=ME, cfg=cfg(), lsapps=[], dry=True, exe_of=lambda p: None, out=out.append)
    assert d is not None and any("load sources" in x and "boom" in x for x in out)


def test_status_lines_name_the_load_sources(tmp_path):
    st = {"gui_hog": {}}
    c = feed(st["gui_hog"], 2)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    text = "\n".join(gh.status_lines(st, state, T0 + 20, c))
    assert "load sources" in text and "bgrun (owner: claude), heaviest rustc" in text and "a build or test job" in text and "can freeze" in text   # Slack


MARK = "/Contents/MacOS/"
REAL = "/Applications/Real.app" + MARK + "real-exe"   # what the kernel reports: differs from every word of the command lines below
GONE = (lambda pid: None, lambda pid: (_ for _ in ()).throw(OSError("gone")), lambda pid: "/")   # a lookup that gives no path: nothing, raises, root
LEAKY = ("/Applications/Xcode.app/Contents/Developer/usr/bin/clang -c a.c -DPASS=hunter2", "/Applications/Foo.app" + MARK + "Foo -apiToken hunter2",
         "/usr/bin/tool --path=/x" + MARK + "hunter2 -k", "/usr/bin/tool SECRET" + MARK + "hunter2", "/bin/cp Foo.app" + MARK + "hunter2 dest",
         "API_TOKEN=hunter2",   # an empty argv[0]: `ps` prints the first environment string
         "7 API_TOKEN=hunter2",   # an empty or blank argv[0]: `ps` prints argv[1] and the environment
         "  7", "/Users/me/Acme Merger 2027/bin/tool 7",   # an argv[0] with a space: cut inside its path
         "/Applications/Google Chrome.app" + MARK + "Google Chrome --type=renderer --token=hunter2", "/bin/sh -c cd /A.app" + MARK + " && ./Foo")


def test_with_a_lookup_a_label_is_the_kernel_name_or_a_question_mark_never_command_line_text():   # adversary M1 and L1 of #875
    for cmd in LEAKY:
        for gone in GONE:
            assert gs._label(cmd, 7, gone) == "?", (cmd, gone)   # unreadable: not one word of the command
        assert gs._label(cmd, None, lambda pid: REAL) == "?"   # no pid to ask about
        assert gs._label(cmd, 7, lambda pid: REAL) == "real-exe", cmd   # readable: the kernel name, whatever the command says
        assert gs._label(cmd, "7", lambda pid: REAL + "/") == "real-exe"


def test_the_kernel_is_asked_about_every_command_not_only_one_with_a_bundle_mark():   # kills `_label` asking only for `/Contents/MacOS/` (M1)
    asked = []
    assert gs._label("API_TOKEN=hunter2", 7, lambda pid: asked.append(pid) or REAL) == "real-exe" and asked == [7]
    assert gs._label("/usr/bin/plain --x", 8, lambda pid: asked.append(pid) or "/usr/bin/plain-real") == "plain-real" and asked == [7, 8]


def test_without_a_lookup_only_a_fixture_label_is_the_first_word_and_the_sampler_always_supplies_one():
    assert gs._label("/usr/bin/plain --x") == "plain" and gs._label("") == "?"


def test_group_sources_labels_system_heaviest_and_build_names_from_the_kernel_path():   # kills R3: every `_label` call site passes exe_of
    seen = []

    def exe_of(pid):
        seen.append(pid)
        return REAL
    rows = {"10": (1, ME, 2.0, "/usr/bin/tool SECRET" + MARK + "hunter2"),
            "20": (1, ME, 1.0, "/usr/bin/other SECRET" + MARK + "hunter2"), "21": (20, ME, 3.0, "/usr/bin/third SECRET" + MARK + "hunter2")}
    out = {s["key"]: s for s in gs.group_sources(rows, {p: 1024 for p in rows}, [], exe_of=exe_of)}
    assert out["system:real-exe"]["name"] == "real-exe" and out["system:real-exe"]["heaviest"] == "real-exe"   # the system key, its name and its heaviest
    assert "hunter2" not in json.dumps(list(out.values())) and seen
    held = {s["key"]: s for s in gs.group_sources(rows, {p: 1024 for p in rows}, [], held_pids=("10",), exe_of=exe_of)}
    assert held["build:10"]["name"] == "admit" and "hunter2" not in json.dumps(list(held.values()))
    plain = {s["key"]: s for s in gs.group_sources(rows, {p: 1024 for p in rows}, [])}
    assert "hunter2" not in json.dumps(list(plain.values())) and "system:tool" in plain   # no lookup: argv[0], never an argument
    leaky = {"10": (1, ME, 2.0, "API_TOKEN=hunter2"), "20": (1, ME, 1.0, "7 API_TOKEN=hunter2"), "21": (20, ME, 3.0, "/Users/me/Acme Merger 2027/bin/tool 7")}
    lost = {s["key"]: s for s in gs.group_sources(leaky, {p: 1024 for p in leaky}, [], exe_of=lambda pid: None)}   # every process exited before the lookup
    assert set(lost) == {"system:?"} and lost["system:?"]["heaviest"] == "?" and "hunter2" not in json.dumps(list(lost.values())) and "Acme" not in json.dumps(list(lost.values()))
    calls = []
    gs.group_sources(rows, {p: 1024 for p in rows}, [], exe_of=lambda pid: calls.append(pid) or REAL)
    assert sorted(calls) == sorted(set(calls))   # one lookup per process however many labels ask


def test_a_terminal_subtree_inside_an_app_is_named_from_the_kernel_path_too():   # kills R3c: the third `_label` call site
    t = table()
    t["51"] = (50, ME, 0.01, "/usr/bin/login SECRET" + MARK + "hunter2")   # the top of the shell subtree inside Ghostty
    seen = {s["key"]: s for s in gs.group_sources(t, {p: 1024 for p in t}, apps(), exe_of=lambda pid: REAL if str(pid) == "51" else None, agent_clis={"claude"})}
    assert seen["build:51"]["name"] == "terminal session (real-exe)" and "hunter2" not in json.dumps(list(seen.values()))
    plain = {s["key"]: s for s in gs.group_sources(t, {p: 1024 for p in t}, apps(), agent_clis={"claude"})}
    assert plain["build:51"]["name"] == "terminal session (login)"


def test_the_tick_gives_the_sampler_s_exe_of_to_the_labels(tmp_path):   # kills R4: tick stops passing exe_of to group_sources
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    gh.hold_write(state, os.getpid(), "S", "bg", T0 - 400, ["pageins"], T0)
    t = table()
    t["60"] = (1, ME, 1.4, "/usr/bin/tool SECRET" + MARK + "hunter2")
    ls = [{"name": "Slack", "bundle_id": "com.example.slack", "bundle_path": "/Applications/Slack.app", "exe": SLACK, "pid": 10, "type": "Foreground"}]
    gh.tick({}, T0, t, {p: 1024 for p in t}, set(), state_dir=state, my_uid=ME, agent_clis={"claude"}, cfg=cfg(), lsapps=ls, dry=False,
            exe_of=lambda p: REAL if str(p) == "60" else (SLACK if str(p) in ("10", "11") else None), start_of=lambda p: "S", launch=False, gui_ok=False,
            load_avg=(1.0, 2.0, 3.0), ncpu=10)
    snap = json.loads((state / "gui-hog" / "snapshot.json").read_text())
    names = [r["name"] for r in snap["sources"]]
    assert "real-exe" in names and "tool" not in names and "hunter2" not in json.dumps(snap)


def test_an_unreadable_path_falls_back_to_the_kernel_short_name_never_argv_or_env():   # r2 Low of #875
    for cmd in LEAKY:
        for gone in GONE:
            assert gs._label(cmd, 7, gone, lambda pid: "Paseo Helper") == "Paseo Helper", (cmd, gone)   # replaced binary: no path, the kernel still has its name
            for none in (lambda pid: None, lambda pid: "", lambda pid: (_ for _ in ()).throw(OSError("gone"))):
                assert gs._label(cmd, 7, gone, none) == "?", cmd   # no name either: a question mark, still not a word of the command
        assert gs._label(cmd, None, lambda pid: None, lambda pid: "Paseo Helper") == "?"   # no pid to ask about
        assert gs._label(cmd, 7, lambda pid: REAL, lambda pid: "Paseo Helper") == "real-exe", cmd   # a readable path wins over the short name
    asked = []
    assert gs._label("x", 7, lambda pid: REAL, lambda pid: asked.append(pid)) == "real-exe" and asked == []   # the short name is not even asked for
    assert gs._label("x", "7", lambda pid: None, lambda pid: "a\x1b[31mb\nc") == gh.clean("a\x1b[31mb\nc", 40) and "\x1b" not in gs._label("x", 7, lambda pid: None, lambda pid: "a\x1b[31mb")
    assert gs._label("/usr/bin/plain --x", 7, None, lambda pid: "Paseo Helper") == "plain"   # without an exe lookup the short name is not used either


def test_unreadable_processes_group_by_their_kernel_short_name_not_into_one_question_mark():   # kills R3/R3b/R3c-style drops of name_of at each call site
    rows = {"10": (1, ME, 2.0, "API_TOKEN=hunter2"), "11": (1, ME, 1.0, "7 API_TOKEN=hunter2"), "20": (1, ME, 0.5, "/x/y z hunter2"), "21": (20, ME, 3.0, "tool hunter2")}
    names = {"10": "chrome-use", "11": "uv", "20": "node", "21": "node"}
    calls = []

    def name_of(pid):
        calls.append(pid)
        return names.get(str(pid))
    out = {s["key"]: s for s in gs.group_sources(rows, {p: 1024 for p in rows}, [], exe_of=lambda pid: None, name_of=name_of)}
    assert set(out) == {"system:chrome-use", "system:uv", "system:node"} and out["system:node"]["procs"] == 2
    assert out["system:node"]["heaviest"] == "node" and out["system:uv"]["heaviest"] == "uv" and "hunter2" not in json.dumps(list(out.values()))
    assert sorted(calls) == sorted(set(calls))   # one lookup per process however many labels ask
    held = {s["key"]: s for s in gs.group_sources(rows, {p: 1024 for p in rows}, [], held_pids=("10",), exe_of=lambda pid: None, name_of=name_of)}
    assert held["build:10"]["name"] == "admit"
    t = table()
    t["51"] = (50, ME, 0.01, "API_TOKEN=hunter2")   # the third call site: the top of a shell subtree inside an app
    seen = {s["key"]: s for s in gs.group_sources(t, {p: 1024 for p in t}, apps(), exe_of=lambda pid: None, name_of=lambda pid: "login" if str(pid) == "51" else None,
                                                 agent_clis={"claude"})}
    assert seen["build:51"]["name"] == "terminal session (login)" and "hunter2" not in json.dumps(list(seen.values()))


def test_the_tick_hands_the_short_name_lookup_to_the_labels(tmp_path):   # kills tick dropping name_of; a fake exe_of is never paired with the real kernel
    t = table()
    t["60"] = (1, ME, 1.4, "API_TOKEN=hunter2")

    def run(**kw):
        state = tmp_path / f"state{len(list(tmp_path.iterdir()))}"
        state.mkdir(mode=0o700)
        gh.hold_write(state, os.getpid(), "S", "bg", T0 - 400, ["pageins"], T0)
        gh.tick({}, T0, t, {p: 1024 for p in t}, set(), state_dir=state, my_uid=ME, agent_clis={"claude"}, cfg=cfg(), lsapps=[], dry=False,
                exe_of=lambda p: None, start_of=lambda p: "S", launch=False, gui_ok=False, load_avg=(1.0, 2.0, 3.0), ncpu=10, **kw)
        snap = json.loads((state / "gui-hog" / "snapshot.json").read_text())
        assert "hunter2" not in json.dumps(snap)
        return [r["name"] for r in snap["sources"]]
    assert "replaced-bin" in run(name_of=lambda p: "replaced-bin" if str(p) == "60" else None)
    assert "?" in run()   # a fake exe_of with no name_of: nothing is asked of the real kernel about fake pids


def test_default_name_of_pairs_the_kernel_name_only_with_the_kernel_exe():
    assert gh.default_name_of(gh.kernel_exe) is gh.kernel_name
    assert gh.default_name_of(lambda p: None) is None
    own = lambda p: "x"  # noqa: E731
    assert gh.default_name_of(gh.kernel_exe, own) is own and gh.default_name_of(lambda p: None, own) is own


class FakeLibproc:
    def __init__(self, names):
        self.names, self.calls = names, []

    def proc_name(self, pid, buf, size):
        self.calls.append((pid, size))
        n = self.names.get(pid)
        if n is None:
            return 0
        buf.value = n.encode()
        return len(n)


def test_kernel_name_reads_libproc_proc_name_on_macos_only(monkeypatch):
    fake = FakeLibproc({7: "Paseo Helper"})
    monkeypatch.setattr(gh, "_libproc", fake)
    monkeypatch.setattr(gh.sys, "platform", "darwin")
    assert gh.kernel_name(7) == "Paseo Helper" and gh.kernel_name("7") == "Paseo Helper" and fake.calls[0] == (7, 256)
    assert gh.kernel_name(8) is None and gh.kernel_name("junk") is None   # gone, a zombie, or not a pid
    monkeypatch.setattr(gh.sys, "platform", "linux")
    fake.calls.clear()
    assert gh.kernel_name(7) is None and fake.calls == []   # /proc/PID/comm can be set by the process itself: no Linux fallback


def test_kernel_name_survives_a_missing_libproc(monkeypatch):
    class Boom:
        def proc_name(self, *a):
            raise OSError("no libproc")
    monkeypatch.setattr(gh, "_libproc", Boom())
    monkeypatch.setattr(gh.sys, "platform", "darwin")
    assert gh.kernel_name(7) is None


def test_a_name_that_cleans_to_nothing_is_a_question_mark_never_an_empty_label():   # adversary LOW-2 of #880
    junk = "\x1b\x07"   # a file name of only control characters: gh.clean drops all of it
    assert gh.clean(junk, 40) == ""
    assert gs._label("x", 7, lambda pid: "/bin/" + junk) == "?"   # through the kernel path
    assert gs._label("x", 7, lambda pid: None, lambda pid: junk) == "?"   # through the short name
    assert gs._label(junk + " arg") == "?"   # a fixture's first word
    rows = {"10": (1, ME, 2.0, "x")}
    out = gs.group_sources(rows, {"10": 1024}, [], exe_of=lambda pid: None, name_of=lambda pid: junk)
    assert [s["key"] for s in out] == ["system:?"] and out[0]["name"] == "?" and out[0]["heaviest"] == "?"


# ---- hardening & diagnostic sanitizer tests ----------------------------------------------------------------------------------------------------
def _join(*parts):
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


class _ListSub(list):
    pass


def _assert_sanitized(raw, forbidden, *, must_keep=()):
    out1 = gs._sanitize_diag(raw)
    out2 = gs._sanitize_diag(out1)
    assert out1 == out2, (raw, out1, out2)
    assert "]]" not in out1 or "]]" in raw, (raw, out1)
    for secret in forbidden:
        assert secret not in out1, (secret, raw, out1)
    for keep in must_keep:
        assert keep in out1, (keep, raw, out1)
    return out1


def test_sanitizer_core_secrets_and_idempotence():
    sec = "Z9xQ7mK4vP2nL8r"
    cases = [
        ("at_slash_bare_proto", _join("//", sec, "@/p"), (sec,), ("@/",)),
        ("at_slash_bare_tok", _join(sec, "@/p"), (sec,), ("@/",)),
        ("at_slash_bare_scheme", _join("ht", "tps://", sec, "@/p"), (sec,), ("@/",)),
        ("at_slash_bare_pair", _join("u_a:", sec, "@/p"), (sec,), ("@/",)),
        ("at_slash_bare_path", _join("dir/", sec, "@/p"), (sec,), ("dir/", "@/")),
        ("q_pct5f_acc", _join("?access%5ftoken=", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("q_pct5f_key", _join("&api%5Fkey=", sec), (sec,), ()),
        ("q_pct5f_client", _join("?client%5fsecret=", sec), (sec,), ()),
        ("q_pct5f_id", _join("?id%5ftoken=", sec), (sec,), ()),
        ("q_pct255f_acc", _join("?access%255ftoken=", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("q_pct255f_key", _join("&api%255Fkey=", sec), (sec,), ()),
        ("matrix_jsess", _join("/app/login;jsessionid=", sec, "?ok=1"), (sec,), ("/app/login", "ok=1")),
        ("matrix_jsess_upper", _join("/app;JSESSIONID=", sec, ";v=2"), (sec,), ("v=2",)),
        ("matrix_jsess_pct1", _join("/app%3Bjsessionid%3D", sec, "%26ok=1"), (sec,), ("ok=1",)),
        ("matrix_jsess_pct2", _join("/app%253Bjsessionid%253D", sec), (sec,), ()),
        ("bare_pct23_id", _join("cb%23id_token=", sec), (sec,), ()),
        ("bare_pct23_id_eq", _join("cb%23id_token%3D", sec), (sec,), ()),
        ("bare_pct23_acc_pct", _join("cb%23access%5ftoken%3D", sec), (sec,), ()),
        ("bare_pct2523_id", _join("cb%2523id_token=", sec), (sec,), ()),
        ("bare_pct2523_id_eq", _join("cb%2523id_token%253D", sec), (sec,), ()),
        ("bare_pct2523_acc_pct", _join("cb%2523id%255ftoken%253D", sec), (sec,), ()),
        ("bare_q_acc_pct_eq", _join("access_token%3D", sec), (sec,), ()),
        ("bare_q_acc_pct_5f_eq", _join("access%5ftoken%3D", sec), (sec,), ()),
        ("bare_q_acc_pct_255f", _join("access%255ftoken%253D", sec), (sec,), ()),
        ("bare_q_acc_pct_5f", _join("access%5ftoken=", sec), (sec,), ()),
        ("semi_clean_cred", _join("ok=1;pass", "word=", sec, ";v=2"), (sec,), ("ok=1", "v=2")),
        ("semi_clean_secret", _join("a=b;client_secret=", sec, ";c=d"), (sec,), ("a=b", "c=d")),
        ("nested_path_url", _join("https://outer.test/r/ht", "tps://usr:", sec, "@inner.test/x"), (sec,), ("outer.test/r/", "@inner.test/x")),
        ("nested_query_url", _join("https://outer.test/p?url=ht", "tp://usr:", sec, "@inner.test"), (sec,), ("outer.test/p", "@inner.test")),
        ("auth_quoted_dbl", _join("Authori", 'zation: "Bearer ', sec, '"'), (sec,), ()),
        ("auth_quoted_sgl", _join("Authori", "zation: 'Basic ", sec, "'"), (sec,), ()),
        ("auth_quoted_json", _join('{"Authori', 'zation": "Bearer ', sec, '", "ok": 1}'), (sec,), ('"ok": 1',)),
        ("auth_json_esc", _join('{\\"Authori', 'zation\\":\\"Bearer ', sec, '\\",\\"ok\\":1}'), (sec,), ('\\"ok\\":1',)),
        ("auth_json_esc_hawk", _join('{\\"Authori', 'zation\\":\\"Hawk id=\\\\\\"a\\\\\\", mac=\\\\\\"', sec, '\\\\\\"\\"}'), (sec,), ()),
        ("auth_hawk", _join("Authori", 'zation: Hawk id="a", ts="1", nonce="n", mac="', sec, '"'), (sec,), ()),
        ("auth_custom", _join("Authori", "zation: CustomScheme ", sec), (sec,), ()),
        ("pauth_hawk", _join("Proxy-Authori", 'zation: Hawk id="a", ts="1", nonce="n", mac="', sec, '"'), (sec,), ()),
        ("pauth_custom", _join("Proxy-Authori", "zation: CustomScheme ", sec), (sec,), ()),
        ("slash_only_pw_1", _join("ht", "tps://myuser:/@host.test"), ("myuser",), ("@host.test",)),
        ("slash_only_pw_3", _join("ht", "tps://myuser:///@host.test"), ("myuser",), ("@host.test",)),
        ("slash_only_pw_empty", _join("ht", "tps://:/@host.test"), (":/@",), ("@host.test",)),
        ("slash_only_pw_rel", _join("//myuser:///@host.test"), ("myuser",), ("@host.test",)),
        ("q_next_pct1", _join("?next=ht", "tps%3A%2F%2Fcb.test%2Fdone%3Ftoken%3D", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("q_next_pct2", _join("?next=ht", "tps%253A%252F%252Fcb.test%252Fdone%253Faccess%255ftoken%253D", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("q_next_pct1_at", _join("?redirect_uri=ht", "tps%3A%2F%2Fusr%3A", sec, "%40evil.test"), (sec,), ()),
        ("q_next_pct2_at", _join("?return_to=%252F%252Fusr%253A", sec, "%2540evil.test"), (sec,), ()),
        ("tok_aws_ak", _join("AK", "IA", "IOSFODNN7EXAMPLE"), (_join("AK", "IA", "IOSFODNN7EXAMPLE"),), ()),
        ("tok_aws_as", _join("AS", "IA", "IOSFODNN7EXAMPLE"), (_join("AS", "IA", "IOSFODNN7EXAMPLE"),), ()),
        ("tok_gh_classic", _join("gh", "p_", "1234567890abcdef1234567890abcdef1234"), ("1234567890abcdef",), ()),
        ("tok_gh_pat", _join("github_", "pat_", "11ABCDEFG0123456789_abcdefghijklmnop"), ("11ABCDEFG0123456789",), ()),
        ("tok_openai", _join("sk-", "proj-", "abcdefghijklmnopqrstuvwx"), ("abcdefghijklmnopqrstuvwx",), ()),
        ("tok_stripe", _join("sk_", "live_", "1234567890abcdefghijklmn"), ("1234567890abcdefghijklmn",), ()),
        ("tok_slack", _join("xo", "xb-", "1234567890-abcdef1234"), ("1234567890-abcdef1234",), ()),
        ("tok_slack_hook", _join("ht", "tps://hooks.slack", ".com/ser", "vices/T00/B00/", sec), (sec,), ()),
        ("tok_discord_hook", _join("ht", "tps://discord.com/api/webhooks/123456789/", sec), (sec,), ()),
        ("tok_google_api", _join("AI", "zaSyAbCdEfGhIjKlMnOpQrStUvWxYz1234"), ("SyAbCdEfGhIjKlMnOpQrStUvWxYz1234",), ()),
        ("tok_gitlab", _join("gl", "pat-", "abcdefghijklmnopqrst"), ("abcdefghijklmnopqrst",), ()),
        ("tok_jwt", _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTYifQ.", sec), (sec,), ()),
        ("tok_pem", _join("-----BEGIN RSA PRI", "VATE KEY-----\n", sec, "\n-----END RSA PRI", "VATE KEY-----"), (sec,), ()),
        ("tok_pem_trunc", _join("-----BEGIN EC PRI", "VATE KEY-----\n", sec), (sec,), ()),
        ("tok_der", _join("MI", "IE", "owIBAAKCAQEA0123456789abcdef0123456789abcdef"), ("0123456789abcdef",), ()),
        ("sigv4_hdr", _join("AWS4-HMAC-SHA256 ", "Cred", "ential=", "TESTKEY/20261221/us-east-1/s3/", "aws4_", "request, ", "Sign", "ature=", sec), (sec, "TESTKEY"), ()),
        ("sigv4_standalone", _join("Cred", "ential=", "TESTKEY/20261221/us-east-1/s3/", "aws4_", "request"), ("TESTKEY",), ()),
        ("cookie_hdr", _join("Cookie: sid=", sec, "; theme=dark"), (sec, "theme=dark"), ()),
        ("set_cookie_hdr", _join("Set-Cookie: sid=", sec, "; HttpOnly"), (sec, "HttpOnly"), ()),
        ("dsn_postgres", _join("post", "gres://admin:", sec, "@db.internal:5432/app"), (sec,), ("@db.internal:5432/app",)),
        ("cli_flag", _join("tool --pass", "word ", sec, " --ok"), (sec,), ("--ok",)),
        ("standalone_bearer", _join("Bearer ", sec), (sec,), ()),
        ("query_key", _join("https://api.test/v1?key=", sec, "&page=2"), (sec,), ("page=2",)),
        ("kv_passwd", _join("pass", "wd: ", sec), (sec,), ()),
        ("kv_refresh", _join("refresh_token=", sec), (sec,), ()),
        ("kv_csrf", _join("csrf_token=", sec), (sec,), ()),
    ]
    assert len(cases) >= 46
    for name, raw, forbidden, keep in cases:
        _assert_sanitized(raw, forbidden, must_keep=keep)
        assert name  # keep label in traceback if modified


def test_sanitizer_extra_url_smuggling_and_no_bracket_doubling():
    sec = "SmugSecret42"
    cases = [
        ("eq_dbl_slash_bare", "token=//", ("//",), ("token=[REDACTED]",)),
        ("eq_dbl_slash_tok", _join("token=//", sec, "&ok=1"), (sec, "//"), ("ok=1",)),
        ("eq_dbl_slash_api_key", _join("api_key=//", sec), (sec, "//"), ()),
        ("eq_dbl_slash_password", _join("pass", "word=//", sec), (sec, "//"), ()),
        ("eq_dbl_slash_url_creds", _join("token=//usr:", sec, "@host.test"), (sec, "//"), ()),
        ("eq_dbl_slash_prefixed", _join("token=//[REDACTED]", sec), (sec, "//"), ()),
        ("red_smug_auth", _join("Authori", "zation: [REDACTED] Bearer ", sec), (sec,), ()),
        ("red_smug_bare", _join("token=[REDACTED]", sec), (sec,), ()),
        ("red_smug_scheme", _join("ht", "tps://[REDACTED]:", sec, "@host.test/p"), (sec,), ("@host.test/p",)),
        ("red_smug_pauth", _join("Proxy-Authori", "zation: [REDACTED] ", sec), (sec,), ()),
        ("red_smug_json_auth", _join('{\\"Authori', 'zation\\":\\"[REDACTED] ', sec, '\\"}'), (sec,), ()),
        ("red_smug_dbl_slash", _join("//[REDACTED]:", sec, "@host.test/p"), (sec,), ("@host.test/p",)),
        ("red_smug_next_at", _join("next=[REDACTED]:", sec, "@host.test"), (sec,), ()),
        ("red_smug_auth_quote", _join("Authori", 'zation: "[REDACTED] ', sec, '"'), (sec,), ()),
        ("red_smug_auth_post_quote", _join("Authori", 'zation: "[REDACTED]" ', sec), (sec,), ()),
    ]
    assert len(cases) >= 15
    for _name, raw, forbidden, keep in cases:
        out = _assert_sanitized(raw, forbidden, must_keep=keep)
        assert "]]" not in out, (raw, out)
    # Explicit bracketed idempotence: outer bracket preserved, zero extra `]` doubling.
    for bracketed, expected in (
        (_join("[token=", sec, "]"), "[token=[REDACTED]]"),
        (_join("[Authori", "zation: Bearer ", sec, "]"), "Authorization: [REDACTED]]"),
        ("token=[REDACTED]", "token=[REDACTED]"),
        ("token=[REDACTED]]", "token=[REDACTED]]"),
        (_join("Authori", "zation: [REDACTED]]"), "Authorization: [REDACTED]]"),
        (_join("ht", "tps://[REDACTED]@host.test"), "https://[REDACTED]@host.test"),
    ):
        once = gs._sanitize_diag(bracketed)
        twice = gs._sanitize_diag(once)
        assert once == twice, (bracketed, once, twice)
        if expected.startswith("Authorization:"):
            assert once.endswith(expected), (bracketed, once, expected)
        else:
            assert once == expected, (bracketed, once, expected)


def test_sanitizer_wave2_smuggling_and_hawk():
    sec = "SmugSecret42"
    b64 = _join("YWJj", "ZGVm==")
    cases = [
        ("red_smug_bare_bearer", _join("Bea", "rer [REDACTED] ", sec), (sec,), ("Bea" + "rer [REDACTED]",)),
        ("red_smug_bare_basic", _join("Bas", "ic [REDACTED] ", sec), (sec,), ("Bas" + "ic [REDACTED]",)),
        ("red_smug_bare_bearer_short", _join("Bea", "rer [REDACTED] ab1"), ("ab1",), ()),
        ("red_smug_bare_bearer_dbl_scheme", _join("Bea", "rer [REDACTED] Bea", "rer ", sec), (sec,), ()),
        ("red_smug_bare_basic_b64", _join("Bas", "ic [REDACTED] ", b64), (b64,), ()),
        ("red_smug_bare_bearer_dbl_red", _join("Bea", "rer [REDACTED] [REDACTED] ", sec), (sec,), ()),
        ("red_smug_bare_bearer_brack", _join("Bea", "rer [REDACTED]] ", sec), (sec,), ()),
        ("red_smug_bare_bearer_dbl_brack", _join("Bea", "rer [[REDACTED]] ", sec), (sec,), ()),
        ("red_smug_bare_bearer_dbl_brack_nosp", _join("Bea", "rer [[REDACTED]]", sec), (sec,), ()),
        ("red_smug_bare_bearer_two_brack_sp", _join("Bea", "rer [REDACTED]] ] ", sec), (sec,), ()),
        ("red_smug_bare_bearer_raw_word", _join("Bea", "rer ", sec, " rejected"), (sec, "rejected"), ()),
        ("red_smug_dbl_brack_auth1", _join("Authori", "zation: [REDACTED]] ", sec), (sec,), ()),
        ("red_smug_dbl_brack_auth2", _join("Authori", "zation: [[REDACTED]] ", sec), (sec,), ()),
        ("red_smug_dbl_brack_auth3", _join("Authori", "zation: [REDACTED]]] ", sec), (sec,), ()),
        ("red_smug_dbl_brack_auth4", _join("Authori", "zation: [REDACTED]]", sec), (sec,), ()),
        ("red_smug_dbl_brack_auth_plain", _join("Authori", "zation: [[REDACTED]]"), (), ("Authori" + "zation: [REDACTED]",)),
        ("red_smug_dbl_brack_cookie", _join("Coo", "kie: sid=[REDACTED]] ", sec), (sec,), ()),
        ("red_smug_dbl_brack_setcookie", _join("Set-Coo", "kie: sid=[REDACTED]] ", sec, "; HttpOnly"), (sec, "HttpOnly"), ()),
        ("red_smug_auth_after_unclosed_kv", _join("to", "ken=[a;Authori", "zation: [REDACTED]] ", sec), (sec,), ()),
        ("dbl_brack_tok", _join("to", "ken=[[REDACTED]]", sec), (sec,), ("to" + "ken=[REDACTED]",)),
        ("dbl_brack_tok_amp", _join("to", "ken=[[REDACTED]]", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("dbl_brack_tok3", _join("to", "ken=[[REDACTED]]]", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("single_brack_tok", _join("to", "ken=[REDACTED]]", sec, "&ok=1"), (sec,), ("ok=1",)),
        ("dbl_brack_tok_plain", _join("to", "ken=[[REDACTED]]"), (), ("to" + "ken=[REDACTED]",)),
        ("dbl_brack_tok_pct_delim", _join("to", "ken=[[REDACTED]]", sec, "%26ok=1"), (sec,), ("ok=1",)),
        ("dbl_brack_tok_backslash", _join("to", "ken=[[REDACTED]]\\abc"), ("abc",), ()),
        ("st_hawk", _join("Ha", 'wk id="a", ts="1", nonce="n", ma', 'c="', sec, '"'), (sec,), ("Ha" + "wk [REDACTED]",)),
        ("st_hawk_esc", _join("Ha", 'wk id=\\"a\\", ts=\\"1\\", nonce=\\"n\\", ma', 'c=\\"', sec, '\\"'), (sec,), ()),
        ("st_hawk_unq", _join("Ha", "wk ma", "c=", sec), (sec,), ()),
        ("st_hawk_red", _join("Ha", 'wk [REDACTED] ma', 'c="', sec, '"'), (sec,), ()),
        ("st_hawk_tail", _join("Ha", 'wk id="a", ma', 'c="', sec, '", ok=1'), (sec,), ("ok=1",)),
    ]
    for name, raw, forbidden, keep in cases:
        out = _assert_sanitized(raw, forbidden, must_keep=keep)
        assert "]]" not in out, (name, raw, out)
    # Preservation and boundary checks (idempotent, balanced brackets, headers, kv pairs, flags, benign words).
    for sample, expected in (
        (_join("Bea", "rer [REDACTED]"), _join("Bea", "rer [REDACTED]")),
        (_join("Bea", "rer [REDACTED]]"), _join("Bea", "rer [REDACTED]]")),
        (_join("[Bea", "rer [REDACTED]] ok"), _join("[Bea", "rer [REDACTED]] ok")),
        (_join("Bea", "rer [REDACTED] Host: example.com"), _join("Bea", "rer [REDACTED] Host: example.com")),
        (_join("Bea", "rer [REDACTED] ok=1"), _join("Bea", "rer [REDACTED] ok=1")),
        (_join("Bea", "rer [REDACTED] --ok"), _join("Bea", "rer [REDACTED] --ok")),
        (_join("[Authori", "zation: Bea", "rer ", sec, "] ok"), _join("[Authori", "zation: [REDACTED]] ok")),
        (_join("[Authori", "zation: [[REDACTED]] ", sec, "]"), _join("[Authori", "zation: [REDACTED]]")),
        (_join("Authori", "zation: [REDACTED]] Host: a.test"), _join("Authori", "zation: [REDACTED]] Host: a.test")),
        (_join("Authori", "zation: [REDACTED]], ok=1"), _join("Authori", "zation: [REDACTED]], ok=1")),
        (_join("[to", "ken=[[REDACTED]]", sec, "]"), _join("[to", "ken=[REDACTED]]")),
        (_join("[to", "ken=", sec, "]foo"), _join("[to", "ken=[REDACTED]]foo")),
        (_join("to", "ken=[REDACTED]]Host: a"), _join("to", "ken=[REDACTED]]Host: a")),
        ("Hawk id=42", "Hawk id=42"),
        (_join("toma", "hawk id=\"a\", ma", "c=\"123456\""), _join("toma", "hawk id=\"a\", ma", "c=\"123456\"")),
    ):
        once = gs._sanitize_diag(sample)
        assert once == expected, (sample, once, expected)
        assert gs._sanitize_diag(once) == once, (sample, once)


def test_sanitizer_ansi_control_bidi_and_line_separators():
    seqs = [
        ("csi_sgr", "a\x1b[31mb", "ab"),
        ("csi_256", "a\x1b[38;5;196mb", "ab"),
        ("csi_cursor", "a\x1b[2J\x1b[Hb", "ab"),
        ("csi_private", "a\x1b[?2004hb", "ab"),
        ("csi_8bit", "a\x9b31mb", "ab"),
        ("osc_bel", "a\x1b]0;title\x07b", "ab"),
        ("osc_st", "a\x1b]52;c;secret\x1b\\b", "ab"),
        ("osc_8bit", "a\x9d0;title\x9cb", "ab"),
        ("osc_link", "a\x1b]8;;https://evil.test\x07click\x1b]8;;\x07b", "aclickb"),
        ("osc_unclosed", "a\x1b]52;c;secret", "a"),
        ("dcs", "a\x1bP1$r\x1b\\b", "ab"),
        ("sos", "a\x1bXhidden\x1b\\b", "ab"),
        ("pm", "a\x1b^hidden\x1b\\b", "ab"),
        ("apc", "a\x1b_hidden\x1b\\b", "ab"),
        ("esc_charset", "a\x1b(Bb", "ab"),
        ("esc_ris", "a\x1bcb", "ab"),
        ("c0_nul_bel_bs", "a\x00\x07\x08b", "ab"),
        ("c0_cr", "a\rb", "ab"),
        ("c0_vt_ff", "a\x0b\x0cb", "ab"),
        ("c1_nel", "a\x85b", "ab"),
        ("zl_zp", "a\u2028\u2029b", "ab"),
        ("bidi_zwsp_bom_tag_surr", "a\u202e\u2066\u200b\ufeff\U000e0041\ud800b", "ab"),
    ]
    assert len(seqs) == 22
    for name, raw, want in seqs:
        got = gs._sanitize_diag(raw)
        assert got == want, (name, raw, got)
        assert gs._sanitize_diag(got) == got
    # Invisible smuggling inside a secret key name must still redact.
    assert "MySec" not in gs._sanitize_diag(_join("pass\u200b", "wo\x1b[0mr\x85d=MySec"))


def test_sanitizer_benign_preservation_probes():
    benign = [
        ("pres_ipv6_at", "ops@[::1]"),
        ("pres_ipv6_full", "ops@[2001:db8::1]:8080"),
        ("pres_intranet_at", "deploy@intranet"),
        ("pres_intranet_port", "deploy@internal-node.local:8080"),
        ("pres_email", "alice.smith+tag@example.org"),
        ("pres_scoped_pkg", "org/pkg@1.2.3"),
        ("pres_npm_scope", "@scope/pkg@2.0.0"),
        ("pres_medium_url", "https://example.com:8443/@alice/post"),
        ("pres_git_ssh", "git@github.com:org/repo.git"),
        ("pres_mailto", "mailto:alice@example.com"),
        ("pres_benign_next", "https://example.com/login?next=https%3A%2F%2Fexample.com%2Fdocs%3Fpage%3D2"),
        ("pres_cwd", "src/djbclark-ade-wt"),
        ("pres_tmp", "/tmp"),
    ]
    assert len(benign) >= 9
    for name, sample in benign:
        assert gs._sanitize_diag(sample) == sample, (name, sample)


def test_sanitizer_adversarial_linear_time():
    import time
    payloads = [
        "a" * 66_000,
        "a%5f" * 16_000,
        "%5f" * 20_000,
        "%25" * 20_000,
        "token=" * 10_000,
        "token=" + "a" * 60_000,
        "a=1&" * 15_000,
        ";jsessionid=" * 5_000,
        "https://a:" * 5_500,
        "https://a/" * 5_500,
        "https://" + "a" * 60_000 + "@h",
        "//" * 30_000,
        "a@/" * 20_000,
        "@/" * 30_000,
        _join("Authori", "zation: ") + "tok " * 14_000,
        _join("Authori", "zation: Bea", "rer ") * 3_000,
        _join("Authori", "zation: a\n") * 3_000,
        _join("Authori", "zation: [REDACTED]] ") * 3_000,
        _join("Authori", "zation: [[REDACTED]] ") * 3_000,
        _join("Coo", "kie: a=1; ") * 4_000,
        _join("Bea", "rer [REDACTED] ") * 3_500,
        _join("to", "ken=[[REDACTED]]") * 4_000,
        _join("to", "ken=") + "[" * 25_000 + "]" * 25_000,
        _join("Ha", "wk id=a,") * 6_000,
        "next=a=" * 8_000,
        "\x1b[" * 30_000,
        "x" * 60_000 + "aws4",
    ]
    assert len(payloads) == 27
    for idx, p in enumerate(payloads):
        t0 = time.monotonic()
        out = gs._sanitize_diag(p)
        dt = time.monotonic() - t0
        assert dt < 0.1, (idx, len(p), dt)
        assert gs._sanitize_diag(out) == out, idx


def test_env_path_validation_and_subprocess_env():
    bad_vals = [
        "",
        "relative/path",
        _StrSub("/tmp/ok"),
        "/tmp/a\x85b",
        "/tmp/a\ud800b",
        "/tmp/a\u202eb",
        "/tmp/a\ufeffb",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\u200bb",
        "/tmp/a\x00b",
        123,
    ]
    for bad in bad_vals:
        assert gs._validate_env_path(bad) is None, repr(bad)
    assert gs._validate_env_path("/tmp/clean") == "/tmp/clean"
    env = gs._sanitized_subprocess_env({"HOME": "/tmp/\u202ebad", "PATH": "/usr/bin:rel:/tmp/\x85bad:/bin", "SECRET_VAR": "x"})
    assert env == {"LC_ALL": "C", "LANG": "C", "PATH": gs._SAFE_DEFAULT_PATH}
    env_rel = gs._sanitized_subprocess_env({"HOME": "/tmp/ok", "PATH": "/usr/bin:rel:/bin"})
    assert env_rel == {"LC_ALL": "C", "LANG": "C", "HOME": "/tmp/ok", "PATH": "/usr/bin:/bin"}
    env2 = gs._sanitized_subprocess_env({"HOME": "/tmp/ok", "PATH": ""})
    assert env2 == {"LC_ALL": "C", "LANG": "C", "HOME": "/tmp/ok", "PATH": gs._SAFE_DEFAULT_PATH}


def test_strict_type_validation_and_proc_cwds_hardening(monkeypatch):
    assert gs._parse_pid(True) is None
    assert gs._parse_pid(_IntSub(7)) is None
    assert gs._parse_pid(_StrSub("7")) is None
    assert gs._parse_pid("٢١") is None
    assert gs._parse_pid(0) is None
    assert gs._parse_pid(-5) is None
    assert gs._parse_pid(7) == 7
    assert gs._is_exact_fin(True) is False
    assert gs._is_exact_fin(_FloatSub(1.0)) is False
    assert gs._is_exact_fin(float("1e309")) is False
    assert gs._is_exact_fin(10**5000) is False
    assert gs._is_exact_fin(_IntSub(1)) is False
    assert gs._is_exact_fin(1.5) is True

    # group_sources rejects non-dict table, bool/subclass fields, cycles.
    assert gs.group_sources(_DictSub(), {}, []) == []
    cyc = {"10": ("20", ME, 1.0, "tool-a"), "20": ("10", ME, 1.0, "tool-b")}
    res = gs.group_sources(cyc, {"10": 1024, "20": True}, [])
    assert res and sum(r["cores"] for r in res) == 2.0 and sum(r["procs"] for r in res) == 2

    # can_freeze fails closed on malformed cfg/freeze/enabled.
    rec = {"kind": "app", "protected": None, "excluded": None, "hosts_build": False}
    assert not gs.can_freeze(rec, _DictSub())[0]
    assert not gs.can_freeze(rec, {"freeze": "bad"})[0]
    assert not gs.can_freeze(rec, {"freeze": {"enabled": 1}})[0]
    assert gs.can_freeze(rec, {"freeze": {"enabled": True}}) == (True, "")

    # window_means rejects bool procs/owner_pid and non-finite timestamps.
    c = cfg()
    st = {
        "srcwin": [{"t": T0, "cpu": 2.0, "s": {"build:1": [1.0, 100]}}, {"t": float("1e309"), "cpu": 1.0, "s": {}}],
        "srcmeta": {"build:1": {"k": "build", "id": "1", "n": "b", "op": True, "np": True, "hc": 10**5000}},
    }
    [m] = gs.window_means(st, T0, c)
    assert m["owner_pid"] is None and m["procs"] == 0 and m["heaviest_cores"] == 0.0

    # proc_cwds rejects spoofed pids, embedded CR/NEL/ZL line splits, invalid timeouts, and sanitizes cwd tails.
    seen_env = {}

    class R:
        def __init__(self, stdout):
            self.stdout = stdout

    def fake_run(argv, **kw):
        seen_env.update(kw.get("env") or {})
        assert argv == ["lsof", "-a", "-d", "cwd", "-Fpn", "-p", "21,22"]
        assert kw.get("errors") == "replace" and kw.get("shell") is False and kw.get("check") is False
        return R(_join(
            "p21\nn/tmp/a\x1b[31m\rp99\nn/evil\n",
            "p999\nn/unrequested\n",
            "p22\nn/tmp/token=TopSecret99\n",
            "p٢١\nn/arabic\n",
        ))

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    monkeypatch.setenv("HOME", "/tmp/\u202ebad")
    out = gs.proc_cwds([True, 0, -1, _StrSub("21"), "٢١", "21", 21, "22"], timeout=3)
    assert "HOME" not in seen_env and seen_env["LC_ALL"] == "C"
    assert set(out) == {"21", "22"}
    assert "evil" not in out["21"] and "\x1b" not in out["21"] and "\r" not in out["21"]
    assert "TopSecret99" not in out["22"] and "[REDACTED]" in out["22"]
    assert gs.proc_cwds(["21"], timeout=True) == {}
    assert gs.proc_cwds(["21"], timeout=-1) == {}

    # snapshot_rows sanitizes where field.
    srows, _ = gs.snapshot_rows(
        [{"key": "build:21", "kind": "build", "id": "21", "name": "cargo", "owner": None, "cores_5m": 1.0,
          "cpu_now": 1.0, "rss_mb": 100, "share": 0.5, "procs": 1, "heaviest": "rustc", "waiting": False, "present": True}],
        c,
        where={"21": _join("src/token=TopSec99\x1b[31m")},
    )
    assert "TopSec99" not in srows[0]["where"] and "\x1b" not in srows[0]["where"] and "[REDACTED]" in srows[0]["where"]


def test_run_lsof_bounded_behavior():
    env = gs._sanitized_subprocess_env()
    out = gs._run_lsof_bounded([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'p1\\nn/tmp/\\xff\\n')"], env, 2.0)
    assert out is not None and "p1\nn/tmp/\ufffd\n" == out
    timed_out = gs._run_lsof_bounded([sys.executable, "-c", "import time; time.sleep(5)"], env, 0.15)
    assert timed_out is None
    overflow = gs._run_lsof_bounded([sys.executable, "-c", f"print('x' * {gs._MAX_LSOF_OUTPUT_BYTES + 1024})"], env, 2.0)
    assert overflow is None


def test_kill_proc_group_guards_non_positive_and_init_pids(monkeypatch):
    calls = []
    kills = []

    class FakeProc:
        def __init__(self, pid):
            self.pid = pid

        def kill(self):
            kills.append(self.pid)

    monkeypatch.setattr(gs.os, "killpg", lambda pid, sig: calls.append((pid, sig)))
    for bad_pid in (-10, -1, 0, 1, True, False, None, "123", _IntSub(123)):
        gs._kill_proc_group(FakeProc(bad_pid))
    assert calls == [] and kills == []

    gs._kill_proc_group(FakeProc(4321))
    assert calls == [(4321, 9)] and kills == []

    def fail_killpg(_pid, _sig):
        raise OSError("gone")

    monkeypatch.setattr(gs.os, "killpg", fail_killpg)
    gs._kill_proc_group(FakeProc(4322))
    assert kills == [4322]


def test_gui_hog_sources_has_no_prod_assert():
    import ast
    src = Path(gs.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
