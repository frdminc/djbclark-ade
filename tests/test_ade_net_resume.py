"""Offline policy and subprocess integration tests; fake Paseo never contacts a harness."""
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import runpy

import pytest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "bin/ade-net-resume"))
Scanner = M["Scanner"]
LEAD = "00000000-0000-0000-0000-000000000001"
CHILD = "00000000-0000-0000-0000-000000000002"
MIDDLE = "00000000-0000-0000-0000-000000000003"
NOW = datetime(2026, 11, 12, 20, 0, tzinfo=timezone.utc).timestamp()
ERROR = "[System Error] There was a network issue connecting to the server, please try again."


@pytest.fixture
def fake(tmp_path, monkeypatch):
    data = {"agents": {
        LEAD: {"Id": LEAD, "ParentAgentId": None, "Archived": False, "PendingPermissions": [], "Status": "running", "Provider": "codex"},
        CHILD: {"Id": CHILD, "ParentAgentId": LEAD, "Archived": False, "PendingPermissions": [], "Status": "error", "Provider": "antigravity", "UpdatedAt": "2026-11-12T20:00:00Z"},
    }, "logs": ERROR, "send_rc": 5, "activity": []}
    fixture = tmp_path / "fixture.json"
    sent = tmp_path / "sent.jsonl"
    executable = tmp_path / "paseo"
    executable.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
d = json.loads(Path(os.environ['FAKE_DATA']).read_text())
a = sys.argv[1:]
open(os.environ['FAKE_CALLS'], 'a').write(json.dumps(a) + '\\n')
if a[:1] == ['ls']:
    if a == ['ls', '-a', '-g', '--json']:  # only the lead-retired probe asks for archived agents too
        if d.get('ls_all_fail'): sys.exit(1)
    else:
        assert a == ['ls', '-g', '--background', '--json']
    print(json.dumps([{('agentId' if d.get('ls_no_id') else 'id'): k, 'status': v['Status']} for k,v in d['agents'].items()]))
elif a[:2] == ['agent', 'inspect']:
    if a[2] in d.get('inspect_fail', []): sys.exit(1)
    print(json.dumps(d['agents'][a[2]]))
elif a[:1] == ['logs']:
    if '--json' in a:
        print(json.dumps({'agentId': a[1], 'items': d['activity']}))
    else:
        print(d['logs'])
elif a[:1] == ['send']:
    with open(os.environ['FAKE_SENT'], 'a') as f: f.write(json.dumps(a)+'\\n')
    print(json.dumps({'status': d.get('send_status', 'queued')}))
    sys.exit(d['send_rc'])
else: sys.exit(9)
''')
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    monkeypatch.setenv("FAKE_DATA", str(fixture))
    monkeypatch.setenv("FAKE_SENT", str(sent))
    monkeypatch.setenv("FAKE_CALLS", str(tmp_path / "calls.jsonl"))
    monkeypatch.setattr(Scanner, "healthy", lambda self, url: True)
    monkeypatch.setattr(M["time"], "time", lambda: NOW)

    def scan(apply=True, **options):
        fixture.write_text(json.dumps(data))
        return Scanner(LEAD, tmp_path / "state", apply, **options).scan()

    return data, scan, sent, tmp_path / "state"


@pytest.mark.parametrize("provider,line", [
    ("antigravity", ERROR),
    ("codex", "[System Error] stream disconnected before completion"),
    ("claude", "[System Error] Connection error."),
    ("pi", "[System Error] fetch failed"),
])
def test_provider_patterns(provider, line):
    assert M["transient"](provider, line)


CF403 = "[System Error] Failed to authenticate. API Error: 403 Attention Required! | Cloudflare"
MCP_WARNING = "Warning: claude.ai MCP servers blocked by enterprise policy: claude.ai Gmail, claude.ai Context7"


@pytest.mark.parametrize("logs", [CF403, "turn 1\n" + CF403, CF403 + "\n" + MCP_WARNING, CF403 + "\n\n" + MCP_WARNING + "\n"])
def test_claude_cloudflare_403_is_resumed(logs):
    assert M["transient"]("claude", logs)


@pytest.mark.parametrize("provider,logs", [
    ("claude", "[System Error] Failed to authenticate. API Error: 401 Invalid authentication credentials"),
    ("claude", "[System Error] Failed to authenticate. API Error: 403 Forbidden"),
    ("claude", "[System Error] Failed to authenticate."),
    ("claude", CF403 + " quota"),
    ("claude", CF403 + "\nA subsequent user turn"),
    ("claude", CF403 + "\nWarning: something else"),
    ("claude", MCP_WARNING),
    ("claude", "Failed to authenticate. API Error: 403 Attention Required! | Cloudflare"),
    ("codex", CF403),
    ("antigravity", CF403),
    ("codex", "[System Error] stream disconnected before completion\n" + MCP_WARNING),
])
def test_plain_auth_failure_never_resumed(provider, logs):
    assert not M["transient"](provider, logs)


def test_cloudflare_403_with_warning_scan_resumes_once_and_caps(fake):
    data, scan, sent, _ = fake
    data["agents"][CHILD]["Provider"] = "claude"
    data["logs"] = "turn\n" + CF403 + "\n" + MCP_WARNING
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 1
    data["agents"][CHILD]["UpdatedAt"] = "2026-11-12T19:59:59Z"  # a persistent 403: a new error event each time
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 2
    data["agents"][CHILD]["UpdatedAt"] = "2026-11-12T19:59:58Z"
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 2  # the two-per-hour cap stops it


def test_plain_auth_failure_scan_sends_nothing(fake):
    data, scan, sent, _ = fake
    data["agents"][CHILD]["Provider"] = "claude"
    data["logs"] = "[System Error] Failed to authenticate. API Error: 401 Invalid authentication credentials\n" + MCP_WARNING
    assert scan() == 0
    assert not sent.exists()


@pytest.mark.parametrize("line", [
    ERROR + " quota 1302", ERROR + " 1308", ERROR + " 429", ERROR + " auth failed",
    ERROR + " model refusal", "[System Error] quota exceeded", "[System Error] HTTP 401",
    "[System Error] refused due to policy", "[System Error] insufficient credits",
    ERROR + "\nA subsequent user turn", "User quoted: " + ERROR, "", "unknown error",
])
def test_non_network_never_matches(line):
    assert not M["transient"]("antigravity", line)


def test_dry_run_then_apply_and_stale_error_dedup(fake):
    data, scan, sent, state = fake
    assert scan(False) == 0
    assert not sent.exists()
    assert scan() == 0
    args = json.loads(sent.read_text())
    assert args == ["send", "--json", "--no-wait", "--behavior", "queue", "--", CHILD, M["PROMPT"]]
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 1
    assert '"action": "submitted"' in (state / "events.jsonl").read_text()


def test_two_per_hour_across_invocations_and_expiry(fake):
    data, scan, sent, state = fake
    for i in range(3):
        data["logs"] = f"turn {i}\n{ERROR}"
        data["agents"][CHILD]["UpdatedAt"] = datetime.fromtimestamp(NOW - i, timezone.utc).isoformat()
        assert scan() == 0
    assert len(sent.read_text().splitlines()) == 2
    path = state / "events.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    for row in rows:
        row["time"] -= 3601
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 3


@pytest.mark.parametrize("change", ["foreign", "cycle", "missing", "archived", "idle", "provider", "quota"])
def test_ineligible_agents(fake, change):
    data, scan, sent, _ = fake
    child = data["agents"][CHILD]
    if change == "foreign": child["ParentAgentId"] = None
    if change == "cycle": child["ParentAgentId"] = CHILD
    if change == "missing": del child["ParentAgentId"]
    if change == "archived": child["Archived"] = True
    if change == "idle": child["Status"] = "idle"
    if change == "provider": child["Provider"] = "unknown"
    if change == "quota": data["logs"] = "[System Error] quota 1308"
    assert scan() == 0
    assert not sent.exists()


def test_the_lead_is_eligible_like_any_agent(fake):
    """No agent is special: a lead stopped by a provider window resumes the same way."""
    data, scan, sent, _ = fake
    data["agents"][LEAD]["Status"] = "error"
    data["logs"] = ERROR
    assert scan() == 0
    assert sent.exists()


def test_transition_ahead_warns_every_agent_uniformly(quota):
    """Preventive, and the lead is not special: low headroom asks the lead and a worker alike."""
    q = quota
    q["data"]["agents"][LEAD].update(Provider="pi", Model="zai/glm-5.3-flash", Status="idle")
    q["data"]["agents"][CHILD]["Status"] = "idle"
    q["data"]["logs"] = ""
    q["put"](exhausted_account())
    assert q["scan"](transition_below=90.0) == 0
    body = q["sent"].read_text()
    assert LEAD in body and CHILD in body


def test_transition_ahead_is_quiet_above_the_threshold(quota):
    q = quota
    q["data"]["agents"][LEAD].update(Provider="pi", Model="zai/glm-5.3-flash", Status="idle")
    q["data"]["agents"][CHILD]["Status"] = "idle"
    q["data"]["logs"] = ""
    q["put"](reset_account())
    assert q["scan"](transition_below=50.0) == 0
    assert not q["sent"].exists()


def test_transition_ahead_is_off_by_default(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "idle"
    q["data"]["logs"] = ""
    q["put"](exhausted_account())
    assert q["scan"]() == 0
    assert not q["sent"].exists()


def test_grandchild(fake):
    data, scan, sent, _ = fake
    data["agents"][MIDDLE] = {"Id": MIDDLE, "ParentAgentId": LEAD, "Archived": False, "Status": "idle"}
    data["agents"][CHILD]["ParentAgentId"] = MIDDLE
    assert scan() == 0
    assert sent.exists()


def test_both_endpoints_required(fake, monkeypatch):
    _, scan, sent, state = fake
    hosts = []
    def healthy(self, url):
        hosts.append(url)
        return "github" in url
    monkeypatch.setattr(Scanner, "healthy", healthy)
    assert scan() == 0
    assert len(hosts) == 2
    assert not sent.exists()
    assert '"action": "offline"' in (state / "events.jsonl").read_text()


def test_uncertain_send_reservation_survives(fake):
    data, scan, sent, _ = fake
    data["send_rc"] = 1
    assert scan() == 0
    data["send_rc"] = 0
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 1


def test_corrupt_state_and_overlapping_scanners_fail_closed(fake):
    _, scan, sent, state = fake
    state.mkdir()
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert scan() == 3
    (state / "events.jsonl").write_text('{"time":')
    with pytest.raises(ValueError): scan()
    assert not sent.exists()


@pytest.mark.parametrize("change", [{"Status": "running"}, {"PendingPermissions": [{"id": "card"}]}, {"PendingPermissions": None}])
def test_status_changes_after_probe(fake, monkeypatch, change):
    _, scan, sent, _ = fake
    original = Scanner.inspect
    calls = 0
    def inspect(self, aid):
        nonlocal calls
        result = original(self, aid)
        if aid == CHILD:
            calls += 1
            if calls >= 3:
                result.update(change)
        return result
    monkeypatch.setattr(Scanner, "inspect", inspect)
    assert scan() == 0
    assert not sent.exists()


@pytest.mark.parametrize("args", [["--watch", "nan"], ["--watch", "3601"], ["--interval", "0"]])
def test_watch_bounds(args):
    with pytest.raises(SystemExit) as exc:
        M["main"](["--lead", LEAD, *args])
    assert exc.value.code == 2


def test_invalid_lead_is_clean_error(tmp_path):
    assert M["main"](["--lead", "bad", "--state-dir", str(tmp_path)]) == 2


def test_empty_fresh_logs_fail_closed(tmp_path):
    with pytest.raises(M["ScanError"]):
        Scanner(LEAD, tmp_path).signature({"UpdatedAt": "event-1"}, "  \n")


@pytest.mark.parametrize("suffix", [" Too Many Requests", " 402 payment required", " forbidden", " permission denied", " context length exceeded", " overloaded"])
def test_codex_suffix_fails_closed(suffix):
    assert not M["transient"]("codex", "[System Error] error sending request for url" + suffix)


def test_unresolvable_foreign_agent_does_not_block_descendant(fake):
    data, scan, sent, _ = fake
    orphan = "00000000-0000-0000-0000-000000000004"
    agents = data["agents"]
    data["agents"] = {orphan: {"Id": orphan, "Status": "error", "ParentAgentId": "missing"}, **agents}
    assert scan() == 0
    assert sent.exists()


def test_health_curl_policy(monkeypatch, tmp_path):
    import subprocess
    original = Scanner.healthy
    # The fake fixture is intentionally not used: exercise the real probe method offline.
    calls = []
    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, "403", "")
    monkeypatch.setattr(subprocess, "run", run)
    scanner = Scanner(LEAD, tmp_path)
    assert original(scanner, "https://api.github.com/")
    argv, kwargs = calls[0]
    assert argv[:2] == ["curl", "-q"]
    assert "--location" not in argv
    assert "--insecure" not in argv
    assert kwargs["timeout"] <= 5
    for code in ("429", "500", "000", "invalid"):
        monkeypatch.setattr(subprocess, "run", lambda *a, code=code, **kw: subprocess.CompletedProcess(a, 0, code, ""))
        assert not original(scanner, "https://api.github.com/")


def test_stable_error_event_ignores_timeline_rendering(fake):
    data, scan, sent, _ = fake
    assert scan() == 0
    data["logs"] = "different historical rendering\n" + ERROR
    assert scan() == 0
    assert len(sent.read_text().splitlines()) == 1


@pytest.mark.parametrize("remaining", [1, 5, 14.9, 15, 15.99])
def test_short_deadline_does_not_reserve_or_send(fake, monkeypatch, remaining):
    _, scan, sent, state = fake
    monkeypatch.setattr(Scanner, "remaining", lambda self: remaining)
    assert scan() == 0
    assert not sent.exists()
    events = [json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()]
    assert [event["action"] for event in events] == ["deadline-before-reserve"]


def test_full_send_budget_can_reserve(fake, monkeypatch):
    _, scan, sent, state = fake
    monkeypatch.setattr(Scanner, "remaining", lambda self: M["CLI_TIMEOUT"] + M["RESERVE_MARGIN"])
    assert scan() == 0
    assert sent.exists()
    assert '"action": "reserved"' in (state / "events.jsonl").read_text()


@pytest.mark.parametrize("stamp", [
    "2026-11-12T17:00:00Z",  # The outage's old completed reviewers.
    "2026-11-12T19:29:59Z",  # Just outside the default window.
    "2026-11-12T20:00:01Z",  # Future timestamps fail closed.
    "2026-11-12T20:00:00", "garbled", "", None,
])
def test_stale_or_unknown_error_never_probes_or_reserves(fake, monkeypatch, stamp):
    data, scan, sent, state = fake
    data["agents"][CHILD]["UpdatedAt"] = stamp
    def forbidden(*args):
        pytest.fail("ineligible error must be rejected before probes")
    monkeypatch.setattr(Scanner, "healthy", forbidden)
    assert scan() == 0
    assert not sent.exists()
    rows = [json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()]
    assert [row["action"] for row in rows] == ["stale"]


@pytest.mark.parametrize("stamp", ["2026-11-12T19:30:00Z", "2026-11-12T15:00:00-05:00"])
def test_fresh_window_boundary_and_timezone_offsets(fake, stamp):
    data, scan, sent, _ = fake
    data["agents"][CHILD]["UpdatedAt"] = stamp
    assert scan() == 0
    assert sent.exists()


def test_configurable_error_age_window(fake):
    data, scan, sent, _ = fake
    data["agents"][CHILD]["UpdatedAt"] = "2026-11-12T19:15:00Z"
    assert scan(False) == 0
    assert not sent.exists()
    assert scan(max_error_age_minutes=60) == 0
    assert sent.exists()


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "1e308"])
def test_invalid_error_age_window(value):
    with pytest.raises(SystemExit) as exc:
        M["main"](["--lead", LEAD, "--max-error-age-minutes", value])
    assert exc.value.code == 2


def test_delivered_assistant_output_skips_fresh_error(fake):
    data, scan, sent, state = fake
    data["activity"] = [
        {"type": "user_message", "text": "please review"},
        {"type": "assistant_message", "text": "done: W1 review https://example.test/pr/1"},
        {"type": "tool_call", "detail": "delivery"},
        {"type": "assistant_message", "text": ERROR},
    ]
    assert scan() == 0
    assert not sent.exists()
    assert '"action": "delivered"' in (state / "events.jsonl").read_text()
    assert '"action": "reserved"' not in (state / "events.jsonl").read_text()


@pytest.mark.parametrize("activity", [
    [{"type": "user_message", "text": "done: quoted by user"}],
    [{"type": "tool_call", "text": "done: tool output"}],
    [{"type": "assistant_message", "text": "> done: quoted"}],
    [{"type": "assistant_message", "text": "```text\ndone: example\n```"}],
    [{"type": "assistant_message", "text": "done: old task"}, {"type": "user_message", "text": "new task"}],
    [{"type": "assistant_message", "text": "done: old output"}, {"type": "assistant_message", "text": "still working"}],
])
def test_only_latest_unquoted_assistant_delivery_counts(fake, activity):
    data, scan, sent, _ = fake
    data["activity"] = activity + [{"type": "assistant_message", "text": ERROR}]
    assert scan() == 0
    assert sent.exists()


def test_error_ages_out_during_probe_without_reservation(fake, monkeypatch):
    data, scan, sent, state = fake
    def healthy(self, url):
        monkeypatch.setattr(M["time"], "time", lambda: NOW + 1801)
        return True
    monkeypatch.setattr(Scanner, "healthy", healthy)
    assert scan() == 0
    assert not sent.exists()
    assert '"action": "reserved"' not in (state / "events.jsonl").read_text()


def test_delivery_appears_before_send_without_reservation(fake, monkeypatch):
    _, scan, sent, state = fake
    calls = 0
    def delivered(self, aid, provider):
        nonlocal calls
        calls += 1
        return calls > 1
    monkeypatch.setattr(Scanner, "delivered", delivered)
    assert scan() == 0
    assert not sent.exists()
    assert '"action": "reserved"' not in (state / "events.jsonl").read_text()



def test_delivery_combined_with_terminal_error_is_still_detected(fake):
    data, scan, sent, state = fake
    data["activity"] = [{"type": "assistant_message", "text": "done: review delivered\n" + ERROR}]
    assert scan() == 0
    assert not sent.exists()
    assert '"action": "delivered"' in (state / "events.jsonl").read_text()


# --- --quota pass (docs/net-resume.md, "Quota resume") ---------------------------------------------
# The real rendered last line of a z.ai 5-hour stop (agent f2802e7c, 2026-11-12T20:20:03Z).
QLINE = ('[System Error] 429: {"code":"1308","message":"Usage limit reached for 5 hour. '
         'Your limit will reset at 2026-11-13 06:14:11"} (stopReason=error, model=zai/glm-5.3-flash)')
CHILD2 = "00000000-0000-0000-0000-000000000005"
RESET = "2026-11-12T20:30:00+00:00"


def at(hour, minute):
    return datetime(2026, 11, 12, hour, minute, tzinfo=timezone.utc).timestamp()


def window(state="exhausted", used=100.0, resets=RESET, minutes=300, window_id="primary"):
    return {"window_id": window_id, "label": "z.ai 5-hour", "state": state, "used_percent": used,
            "window_minutes": minutes, "resets_at": resets, "remaining_percent": 100 - used,
            "headroom_percent": 100 - used}


def account(windows, collected="2026-11-12T19:59:30+00:00", fresh=True, usable=False, stale=False, provider="zai"):
    return {"provider": provider, "windows": windows, "collected_at": collected, "fresh": fresh,
            "stale": stale, "usable_now": usable}


def exhausted_account(**kw):
    return account([window()], **kw)


def reset_account(**kw):
    options = {"collected": "2026-11-12T20:34:00+00:00", "usable": True}
    options.update(kw)
    return account([window("ok", 0.0, None)], **options)


@pytest.fixture
def quota(fake, tmp_path, monkeypatch):
    data, base_scan, sent, state = fake
    aiuse_file = tmp_path / "aiuse.json"
    executable = tmp_path / "aiuse"
    executable.write_text('#!/usr/bin/env python3\nimport os, sys\nfrom pathlib import Path\n'
                          'Path(os.environ["FAKE_AIUSE"] + ".called").touch()\n'
                          'p = Path(os.environ["FAKE_AIUSE"])\nif not p.exists(): sys.exit(3)\n'
                          'sys.stdout.write(p.read_text())\n')
    executable.chmod(0o755)
    monkeypatch.setenv("FAKE_AIUSE", str(aiuse_file))
    data["agents"][CHILD].update(Provider="pi", Model="zai/glm-5.3-flash", UpdatedAt="2026-11-12T19:59:00Z")
    data["logs"] = QLINE
    data["activity"] = [{"type": "user_message", "text": "review"}, {"type": "assistant_message", "text": QLINE}]
    guard = tmp_path / "guard.json"

    def put(*accounts, raw=None):
        aiuse_file.write_text(raw if raw is not None else json.dumps({"snapshot": {"accounts": list(accounts), "collected_at": datetime.fromtimestamp(M["time"].time(), timezone.utc).isoformat()}}))

    def scan(apply=True, **options):
        return base_scan(apply, quota=True, guard_state=guard, **options)

    def clock(when):
        monkeypatch.setattr(M["time"], "time", lambda: when)

    def rows():
        path = state / "events.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def actions(agent=CHILD):
        return [r["action"] for r in rows() if r["agent"] == agent]

    def waiting():
        """Record the quota-wait at 20:00 while aiuse shows the window exhausted."""
        put(exhausted_account())
        assert scan() == 0
        assert actions() == ["quota-wait"]

    return {"data": data, "scan": scan, "put": put, "clock": clock, "rows": rows, "actions": actions,
            "wait": waiting, "sent": sent, "state": state, "guard": guard, "aiuse_file": aiuse_file,
            "plain": base_scan}


def test_quota_line_policy():
    assert M["quota_line"]("zai", QLINE)
    assert not M["transient"]("pi", QLINE)  # The network path still rejects 1308.
    for line in [QLINE + " billing", QLINE.replace("1308", "1113"), "[System Error] 401: unauthorized",
                 "[System Error] 403 forbidden", QLINE.replace("5 hour", "1 week"),
                 QLINE + "\nfollow-up", "User quoted: " + QLINE, "", "[System Error] insufficient credit balance"]:
        assert not M["quota_line"]("zai", line)
    assert not M["quota_line"]("other", QLINE)


def test_pool_mapping():
    assert M["pool_of"]({"Provider": "pi", "Model": "zai/glm-5.3-flash"}) == "zai"
    for record in [{"Provider": "claude", "Model": "zai/x"}, {"Provider": "pi", "Model": "opencode-go/x"},
                   {"Provider": "pi"}, {"Provider": "pi", "Model": 3}]:
        assert M["pool_of"](record) is None


def test_d1_quota_error_records_wait_without_send(quota):
    quota["wait"]()
    assert not quota["sent"].exists()
    row = next(r for r in quota["rows"]() if r["action"] == "quota-wait")
    assert (row["pool"], row["window_id"], row["window_minutes"], row["resets_at"], row["updated_at"]) == (
        "zai", "primary", 300, RESET, "2026-11-12T19:59:00Z")
    assert quota["scan"]() == 0  # A repeat scan neither re-records nor sends.
    assert quota["actions"]() == ["quota-wait"]
    assert not quota["sent"].exists()


def test_d2_resume_after_reset_dry_run_then_apply(quota):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    assert quota["scan"](False) == 0
    assert quota["actions"]() == ["quota-wait", "would-resume-quota"]
    assert not quota["sent"].exists()
    assert quota["scan"]() == 0
    assert json.loads(quota["sent"].read_text()) == ["send", "--json", "--no-wait", "--behavior", "queue", "--", CHILD, M["QUOTA_PROMPT"]]
    assert quota["actions"]() == ["quota-wait", "would-resume-quota", "reserved", "submitted"]
    assert quota["scan"]() == 0  # One reserved row per error event: never a second send.
    assert len(quota["sent"].read_text().splitlines()) == 1


def test_quota_is_off_by_default(quota):
    quota["put"](exhausted_account())
    assert quota["plain"]() == 0
    assert not quota["sent"].exists()
    assert quota["rows"]() == []
    assert not (quota["aiuse_file"].parent / "aiuse.json.called").exists()  # aiuse was never even called


@pytest.mark.parametrize("sample", [
    {"account": lambda: reset_account(fresh=False)},
    {"account": lambda: reset_account(stale=True)},
    {"account": lambda: reset_account(usable=False)},
    {"account": lambda: reset_account(collected="2026-11-12T20:30:59+00:00")},  # before reset + 60 s grace
    {"account": lambda: reset_account(collected="2026-11-12T20:36:00+00:00")},  # in the future
    {"account": lambda: reset_account(collected="2026-11-12T20:34:00")},  # no timezone
    {"account": lambda: account([window()], collected="2026-11-12T20:34:00+00:00", usable=True)},  # still exhausted
    {"account": lambda: account([window("ok", 0.0, None, window_id="other")], collected="2026-11-12T20:34:00+00:00", usable=True)},
    {"account": lambda: account([window("ok", 96.0, None)], collected="2026-11-12T20:34:00+00:00", usable=True)},
    {"account": lambda: account([window("ok", 0.0, None), window("exhausted", 100.0, "2026-11-18T14:56:01+00:00", 10080, "secondary")],
                                collected="2026-11-12T20:34:00+00:00", usable=True)},  # weekly binds despite usable_now
    {"account": lambda: account([window("ok", 0.0, None), {**window("exhausted", 100.0, None, 10080, "x"), "window_minutes": None}],
                                collected="2026-11-12T20:34:00+00:00", usable=True)},  # unknown-length window
    {"account": lambda: reset_account(provider="claude")},  # missing account
    {"raw": "not json"}, {"raw": "[]"}, {"raw": '{"snapshot": {"accounts": "x"}}'}, {"none": True},
])
def test_d3_unconfirmed_reset_never_resumes(quota, sample):
    quota["wait"]()
    quota["clock"](at(20, 35))
    if sample.get("none"):
        quota["aiuse_file"].unlink()  # aiuse exits non-zero: no reading at all
    if "account" in sample:
        quota["put"](sample["account"]())
    elif "raw" in sample:
        quota["put"](raw=sample["raw"])
    for apply in (False, True):
        assert quota["scan"](apply) == 0
    assert not quota["sent"].exists()
    assert not {"would-resume-quota", "reserved", "submitted"} & set(quota["actions"]())


def test_d3_collected_exactly_at_grace_is_enough(quota):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account(collected="2026-11-12T20:31:00+00:00"))
    assert quota["scan"]() == 0
    assert quota["sent"].exists()


def test_d3_missing_aiuse_binary_fails_closed(quota, monkeypatch):
    quota["wait"]()
    quota["clock"](at(20, 35))
    import subprocess
    original = subprocess.run
    def run(argv, *args, **kwargs):
        if argv[0] == "aiuse":
            raise FileNotFoundError("aiuse")
        return original(argv, *args, **kwargs)
    monkeypatch.setattr(subprocess, "run", run)
    assert quota["scan"]() == 0
    assert not quota["sent"].exists()


@pytest.mark.parametrize("change", ["toplevel", "archived", "user-message", "guard", "delivered", "output-after"])
def test_d4_ineligible_agents_are_skipped(quota, change):
    data = quota["data"]
    child = data["agents"][CHILD]
    if change == "toplevel": child["ParentAgentId"] = None
    if change == "archived": child["Archived"] = True
    if change == "guard":
        quota["guard"].write_text(json.dumps({"pauses": [{"agentId": CHILD, "phase": "waiting-reset"}]}))
    if change in ("toplevel", "archived", "guard"):
        quota["put"](exhausted_account())
        assert quota["scan"]() == 0
        assert "quota-wait" not in quota["actions"]()
        assert not quota["sent"].exists()
        return
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    activity = data["activity"]
    if change == "user-message": activity.append({"type": "user_message", "text": "new task"})
    if change == "output-after": activity.append({"type": "assistant_message", "text": "I kept working"})
    if change == "delivered": activity.insert(1, {"type": "assistant_message", "text": "done: W1 https://example.test/1"})
    for apply in (False, True):
        assert quota["scan"](apply) == 0
    assert not quota["sent"].exists()
    assert "reserved" not in quota["actions"]()


def test_d4_guard_pause_in_terminal_phase_does_not_block(quota):
    quota["guard"].write_text(json.dumps({"pauses": [{"agentId": CHILD, "phase": "resumed"},
                                                     {"agentId": CHILD2, "phase": "waiting"}]}))
    quota["wait"]()


def test_d4_guard_pause_appearing_before_send_blocks(quota, monkeypatch):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    calls = 0
    def pending(self, aid):
        nonlocal calls
        calls += 1
        return calls > 1
    monkeypatch.setattr(Scanner, "guard_pending", pending)
    assert quota["scan"]() == 0
    assert not quota["sent"].exists()
    assert "reserved" not in quota["actions"]()


@pytest.mark.parametrize("line", [
    '[System Error] 401: {"code":"1113","message":"Insufficient balance or no resource package."}',
    "[System Error] 403 Forbidden", QLINE + " credit", QLINE.replace("1308", "1113"),
])
def test_d5_auth_billing_and_balance_errors_never_qualify(quota, line):
    quota["data"]["logs"] = line
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert quota["actions"]() == []
    assert not quota["sent"].exists()


def test_d6_reset_older_than_staleness_window_is_stale(quota):
    quota["wait"]()
    quota["clock"](at(21, 5))  # 35 minutes after the reset; default window 30
    quota["put"](reset_account(collected="2026-11-12T21:04:00+00:00"))
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["quota-wait", "stale"]
    assert not quota["sent"].exists()
    assert quota["scan"](max_error_age_minutes=60) == 0  # `stale` is a note, not a terminal state: a wider window resumes.
    assert quota["sent"].exists()


def test_d6_reset_farther_from_error_than_the_window_is_stale(quota):
    quota["put"](account([window(resets="2026-11-13T01:30:00+00:00")]))  # 5.5 h after the 19:59 error
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["stale"]


def test_d6_reset_before_the_error_is_stale(quota):
    quota["put"](account([window(resets="2026-11-12T19:00:00+00:00")]))
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["stale"]


def test_weekly_or_unconfirmed_windows_never_wait(quota):
    quota["put"](account([window(), window("exhausted", 100.0, "2026-11-18T14:56:01+00:00", 10080, "secondary")]))
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["quota-excluded"]
    quota["put"](account([window("ok", 12.0, None)]))
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["quota-excluded", "quota-unconfirmed"]
    assert not quota["sent"].exists()


def test_d7_one_resume_per_pool_per_scan_and_a_gap_between_scans(quota):
    data = quota["data"]
    data["agents"][CHILD2] = {**data["agents"][CHILD], "Id": CHILD2}
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert quota["actions"](CHILD) == quota["actions"](CHILD2) == ["quota-wait"]
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    sent_to = lambda: [json.loads(line)[-2] for line in quota["sent"].read_text().splitlines()]
    assert quota["scan"]() == 0
    assert sent_to() == [CHILD]
    assert quota["scan"](quota_per_pool=5) == 0  # Even a larger per-scan cap cannot beat the ledger gap.
    assert sent_to() == [CHILD]
    assert quota["actions"](CHILD2)[-1] == "pool-gap"
    quota["clock"](at(20, 36))
    assert quota["scan"]() == 0
    assert sent_to() == [CHILD]
    quota["clock"](at(20, 46))  # Ten minutes after the first reservation (still inside the 30-minute stale window).
    quota["put"](reset_account(collected="2026-11-12T20:45:00+00:00"))
    assert quota["scan"]() == 0
    assert sent_to() == [CHILD, CHILD2]


def test_d8_closed_agent_with_unchanged_ledger_entry_is_resumed(quota):
    quota["wait"]()
    quota["data"]["agents"][CHILD]["Status"] = "closed"
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    assert quota["scan"]() == 0
    assert quota["sent"].exists()
    assert quota["actions"]()[-2:] == ["reserved", "submitted"]


def test_d8_closed_agent_with_changed_updated_at_is_changed(quota):
    quota["wait"]()
    quota["data"]["agents"][CHILD].update(Status="closed", UpdatedAt="2026-11-12T20:10:00Z")
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    assert quota["scan"]() == 0
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["quota-wait", "changed"]  # Recorded once, not once per scan.
    assert not quota["sent"].exists()


def test_closed_agent_without_a_ledger_entry_is_never_touched(quota):
    quota["data"]["agents"][CHILD]["Status"] = "closed"
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert quota["actions"]() == []


def test_d9_crash_between_reserve_and_send_is_not_retried(quota):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    quota["data"]["send_rc"] = 1
    assert quota["scan"]() == 0
    quota["data"]["send_rc"] = 0
    assert quota["scan"]() == 0
    assert len(quota["sent"].read_text().splitlines()) == 1
    assert quota["actions"]().count("reserved") == 1


def test_short_deadline_does_not_reserve_quota_resume(quota, monkeypatch):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    monkeypatch.setattr(Scanner, "remaining", lambda self: 5)
    assert quota["scan"]() == 0
    assert not quota["sent"].exists()
    assert quota["actions"]()[-1] == "deadline-before-reserve"


def test_d10_only_agent_excludes_every_other_agent(quota):
    data = quota["data"]
    data["agents"][CHILD2] = {**data["agents"][CHILD], "Id": CHILD2}
    quota["put"](exhausted_account())
    assert quota["scan"](only_agents=[CHILD2]) == 0
    assert quota["actions"](CHILD) == []
    assert quota["actions"](CHILD2) == ["quota-wait"]


def test_d10_only_agent_restricts_the_network_pass_too(fake):
    _, scan, sent, _ = fake
    assert scan(only_agents=[MIDDLE]) == 0
    assert not sent.exists()
    assert scan(only_agents=[CHILD]) == 0
    assert sent.exists()


@pytest.mark.parametrize("args", [["--quota-per-pool", "0"], ["--quota-grace-seconds", "-1"],
                                  ["--quota-grace-seconds", "nan"], ["--only-agent", "bad"]])
def test_quota_flag_bounds(args, tmp_path):
    try:
        rc = M["main"](["--lead", LEAD, "--state-dir", str(tmp_path), *args])
    except SystemExit as exc:
        rc = exc.code
    assert rc == 2


def test_delivered_before_the_stop_never_arms_a_wait(quota):
    quota["data"]["activity"] = [{"type": "user_message", "text": "review"},
                                 {"type": "assistant_message", "text": "done: W1 https://example.test/pr/1"},
                                 {"type": "assistant_message", "text": QLINE}]
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["delivered"]
    quota["data"]["agents"][CHILD]["Status"] = "closed"  # Idle collection afterwards changes nothing.
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    assert quota["scan"]() == 0
    assert not quota["sent"].exists()


def test_user_message_after_the_stop_never_arms_a_wait(quota):
    quota["data"]["activity"].append({"type": "user_message", "text": "stop, do something else"})
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["changed"]


@pytest.mark.parametrize("change", ["archived", "guard", "old-reset", "pool", "reserved"])
def test_closed_path_negative_cases(quota, change):
    quota["wait"]()
    child = quota["data"]["agents"][CHILD]
    child["Status"] = "closed"
    if change == "archived": child["Archived"] = True
    if change == "guard": quota["guard"].write_text(json.dumps({"pauses": [{"agentId": CHILD, "phase": "waiting"}]}))
    if change == "pool": child["Model"] = "opencode-go/glm"
    quota["clock"](at(21, 5) if change == "old-reset" else at(20, 35))
    quota["put"](reset_account(collected="2026-11-12T21:04:00+00:00") if change == "old-reset" else reset_account())
    if change == "reserved":
        assert quota["scan"]() == 0
        assert quota["scan"]() == 0
        assert len(quota["sent"].read_text().splitlines()) == 1
        return
    assert quota["scan"]() == 0
    assert not quota["sent"].exists()


def logs_calls():
    path = Path(os.environ["FAKE_CALLS"])
    calls = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    return [c for c in calls if c[0] == "logs"]


def test_closed_agent_timeline_is_never_read(quota):
    quota["wait"]()
    quota["data"]["agents"][CHILD]["Status"] = "closed"
    before = len(logs_calls())
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    assert quota["scan"]() == 0
    assert quota["sent"].exists()
    assert len(logs_calls()) == before  # Paseo's timeline fetch would reload a non-live agent.


@pytest.mark.parametrize("stamp_", ["2026-11-09T19:59:00Z", "2026-11-12T20:00:01Z", "2026-11-12T13:00:00Z"])
def test_old_or_future_error_agent_is_never_read(quota, stamp_):
    quota["data"]["agents"][CHILD]["UpdatedAt"] = stamp_  # 3 days old, in the future, 7 h old (> 360 min + 30)
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert logs_calls() == []
    assert quota["actions"]() == []


def test_waiting_agent_is_not_re_read_until_the_reset(quota):
    quota["wait"]()
    first = len(logs_calls())
    assert first >= 1
    for _ in range(3):
        assert quota["scan"]() == 0
    assert len(logs_calls()) == first


def test_would_resume_is_written_once_per_error_event(quota):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    for _ in range(3):
        assert quota["scan"](False) == 0
    assert quota["actions"]().count("would-resume-quota") == 1


@pytest.mark.parametrize("status", ["error", "closed"])
@pytest.mark.parametrize("mutation", ["archived", "updated-at", "not-descendant", "status", "pool"])
def test_pre_send_reinspection_blocks_each_change(quota, monkeypatch, status, mutation):
    quota["wait"]()
    quota["data"]["agents"][CHILD]["Status"] = status
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    armed = {"on": False, "used": False}
    original_guard = Scanner.guard_pending
    original_inspect = Scanner.inspect
    def guard(self, aid):
        armed["on"] = True  # The first call precedes the pre-send re-read.
        return original_guard(self, aid)
    def inspect(self, aid):
        record = original_inspect(self, aid)
        if aid == CHILD and armed["on"]:
            armed["used"] = True
            if mutation == "archived": record["Archived"] = True
            if mutation == "updated-at": record["UpdatedAt"] = "2026-11-12T20:10:00Z"
            if mutation == "not-descendant": record["ParentAgentId"] = None
            if mutation == "status": record["Status"] = "idle"
            if mutation == "pool": record["Model"] = "opencode-go/glm"
        return record
    monkeypatch.setattr(Scanner, "guard_pending", guard)
    monkeypatch.setattr(Scanner, "inspect", inspect)
    assert quota["scan"]() == 0
    assert armed["used"]
    assert not quota["sent"].exists()
    assert quota["actions"]()[-1] == "changed"
    assert "reserved" not in quota["actions"]()
    for _ in range(2):  # The same mismatch on later scans (re-armed just before each pre-send re-read).
        armed["on"] = False
        assert quota["scan"]() == 0
    assert quota["actions"]().count("changed") == 1  # One ledger row, not one per scan.
    assert not quota["sent"].exists()


@pytest.mark.parametrize("damage", [
    ("resets_at", None), ("resets_at", "garbage"), ("resets_at", "2026-11-12T20:30:00"),
    ("updated_at", None), ("updated_at", "garbage"), ("updated_at", "2026-11-12T19:59:00"),
    ("signature", 7), ("window_minutes", "300"), ("window_id", None),
])
def test_malformed_quota_wait_is_skipped_with_one_warning(quota, damage):
    quota["wait"]()
    field, value = damage
    path = quota["state"] / "events.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    if value is None:
        del rows[0][field]
    else:
        rows[0][field] = value
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    for _ in range(3):
        assert quota["scan"]() == 0  # Skipped, not fatal.
    assert quota["actions"]().count("quota-ledger-invalid") == 1  # One keyed warning, not one per scan.
    assert not quota["sent"].exists()  # The agent has no valid wait, so nothing is resumed.


def test_malformed_quota_wait_does_not_stop_the_network_pass(fake, quota):
    quota["wait"]()
    path = quota["state"] / "events.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    del rows[0]["resets_at"]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    quota["data"]["agents"][MIDDLE] = {"Id": MIDDLE, "ParentAgentId": LEAD, "Archived": False, "PendingPermissions": [], "Status": "error",
                                       "Provider": "antigravity", "UpdatedAt": "2026-11-12T20:00:00Z"}
    quota["data"]["logs"] = ERROR  # The network error is the last line for the antigravity agent
    assert quota["scan"](only_agents=[MIDDLE]) == 0
    assert quota["sent"].exists()  # The network pass ran and resumed MIDDLE.


def test_future_updated_at_first_sight_note_is_never_known(quota, tmp_path):
    scanner = Scanner(LEAD, tmp_path / "state", True)
    (tmp_path / "state").mkdir()
    events = []
    with (tmp_path / "state" / "events.jsonl").open("a+") as history:
        scanner.quota_first_sight(history, events, {}, CHILD, "zai", "2026-11-12T20:00:01Z", "sig")  # 1 s after NOW
    assert [e["action"] for e in events] == ["stale"]
    assert "stage" not in events[0]
    assert M["Scanner"].quota_first_rows(events) == {}


def test_persistent_failure_is_one_unavailable_row_per_ten_minutes(quota, monkeypatch):
    quota["wait"]()
    quota["data"]["agents"][CHILD]["Status"] = "closed"
    original = Scanner.inspect
    def inspect(self, aid):
        if aid == CHILD:
            raise M["ScanError"]("persistent")
        return original(self, aid)
    monkeypatch.setattr(Scanner, "inspect", inspect)
    quota["clock"](at(20, 35))
    for _ in range(3):
        assert quota["scan"]() == 0
    assert quota["actions"]().count("unavailable") == 1
    quota["clock"](at(20, 47))  # The next ten-minute bucket, still inside the staleness window.
    for _ in range(2):
        assert quota["scan"]() == 0
    assert quota["actions"]().count("unavailable") == 2
    assert not quota["sent"].exists()


@pytest.mark.parametrize("change", ["second-activity", "different-quota-line", "not-a-quota-line"])
def test_error_path_pre_send_log_checks(quota, monkeypatch, change):
    quota["wait"]()
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    armed = {"on": False, "used": False}
    original_guard = Scanner.guard_pending
    original_cli = Scanner.cli
    original_activity = Scanner.quota_activity
    def guard(self, aid):
        armed["on"] = True
        return original_guard(self, aid)
    def cli(self, *args, **kwargs):
        out = original_cli(self, *args, **kwargs)
        if armed["on"] and args[:2] == ("logs", CHILD) and "--json" not in args:
            armed["used"] = True
            if change == "different-quota-line": return QLINE.replace("glm-5.3-flash", "glm-5.3-air")
            if change == "not-a-quota-line": return "[System Error] something else"
        return out
    calls = 0
    def activity(self, aid, pool):
        nonlocal calls
        calls += 1  # 1: reset check, 2: pre-send re-read
        return "user" if (change == "second-activity" and calls == 2) else original_activity(self, aid, pool)
    monkeypatch.setattr(Scanner, "guard_pending", guard)
    monkeypatch.setattr(Scanner, "cli", cli)
    monkeypatch.setattr(Scanner, "quota_activity", activity)
    assert quota["scan"]() == 0
    assert not quota["sent"].exists()
    assert quota["actions"]()[-1] == "changed"
    assert armed["used"] or change == "second-activity"


def test_unconfirmed_agent_is_not_re_read_but_is_re_evaluated(quota):
    quota["put"](account([window("ok", 12.0, None)]))  # aiuse has not (yet) seen the exhaustion
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["quota-unconfirmed"]
    first = len(logs_calls())
    assert first >= 2  # plain logs + structured logs at first sight
    for _ in range(3):
        assert quota["scan"]() == 0
    assert len(logs_calls()) == first
    assert quota["actions"]() == ["quota-unconfirmed"]
    quota["put"](exhausted_account())  # aiuse catches up: the wait is armed without reading the logs again
    assert quota["scan"]() == 0
    assert quota["actions"]() == ["quota-unconfirmed", "quota-wait"]
    assert len(logs_calls()) == first
    quota["clock"](at(20, 35))
    quota["put"](reset_account())
    assert quota["scan"]() == 0
    assert quota["sent"].exists()


@pytest.mark.parametrize("activity,action", [
    ([{"type": "user_message", "text": "r"}, {"type": "assistant_message", "text": "done: W1 https://example.test/1"},
      {"type": "assistant_message", "text": QLINE}], "delivered"),
    ([{"type": "user_message", "text": "r"}, {"type": "assistant_message", "text": QLINE},
      {"type": "user_message", "text": "new task"}], "changed"),
])
def test_blocked_first_sight_is_not_re_read(quota, activity, action):
    quota["data"]["activity"] = activity
    quota["put"](exhausted_account())
    assert quota["scan"]() == 0
    assert quota["actions"]() == [action]
    first = len(logs_calls())
    for _ in range(3):
        assert quota["scan"]() == 0
    assert len(logs_calls()) == first
    assert quota["actions"]() == [action]


# --- lead succession (2026-11-14): a self-handoff must not strand the job that was installed with the old lead id ---

NEW_LEAD = "00000000-0000-0000-0000-000000000009"
STRANGER = "00000000-0000-0000-0000-00000000000a"


def link(state_dir, home, pred, nxt, status="archived"):
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / f"handoff-{pred}.json").write_text(json.dumps(
        {"kind": "handoff", "predecessor": pred, "successor": nxt, "home": str(home.resolve()), "status": status,
         "ack": {"agent_id": nxt}}))


@pytest.fixture
def handed_off(fake, tmp_path, monkeypatch):
    """The installed `--lead LEAD` is archived; the ledger is in tmp, the daemon home is tmp."""
    data, scan, sent, state = fake
    ledger, home = tmp_path / "self-session", tmp_path / "paseo-home"
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(ledger))
    monkeypatch.setenv("PASEO_HOME", str(home))
    data["agents"][LEAD]["Archived"] = True
    data["agents"][NEW_LEAD] = {"Id": NEW_LEAD, "ParentAgentId": None, "Archived": False, "PendingPermissions": [], "Status": "running", "Provider": "codex"}
    return data, scan, sent, state, ledger, home


def test_pinned_archived_lead_follows_its_successor(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    link(ledger, home, LEAD, NEW_LEAD)
    assert scan() == 0  # the child still has ParentAgentId LEAD (the archived predecessor)
    assert json.loads(sent.read_text()) == ["send", "--json", "--no-wait", "--behavior", "queue", "--", CHILD, M["PROMPT"]]
    assert json.loads((state / "events.jsonl").read_text().splitlines()[-1])["lead"] == NEW_LEAD


def test_three_step_chain_covers_a_child_of_the_middle_lead(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    data["agents"][MIDDLE] = {"Id": MIDDLE, "ParentAgentId": None, "Archived": True, "Status": "idle", "Provider": "codex"}
    data["agents"][CHILD]["ParentAgentId"] = MIDDLE
    link(ledger, home, LEAD, MIDDLE)
    link(ledger, home, MIDDLE, NEW_LEAD)
    assert scan() == 0 and sent.exists()


def test_a_stranger_leads_child_is_still_not_resumed(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    data["agents"][STRANGER] = {"Id": STRANGER, "ParentAgentId": None, "Archived": False, "PendingPermissions": [], "Status": "running", "Provider": "codex"}
    data["agents"][CHILD]["ParentAgentId"] = STRANGER
    link(ledger, home, LEAD, NEW_LEAD)
    assert scan() == 0 and not sent.exists()


@pytest.mark.parametrize("setup", ["no-record", "unconfirmed-handoff", "successor-archived", "successor-unknown"])
def test_retired_lead_without_a_live_successor_skips_with_exit_zero(handed_off, capsys, setup):
    data, scan, sent, state, ledger, home = handed_off
    if setup == "unconfirmed-handoff":
        link(ledger, home, LEAD, NEW_LEAD, status="acknowledged")  # the chain stops: LEAD is archived
    if setup == "successor-archived":
        link(ledger, home, LEAD, NEW_LEAD)
        data["agents"][NEW_LEAD]["Archived"] = True
    if setup == "successor-unknown":
        link(ledger, home, LEAD, NEW_LEAD)
        del data["agents"][NEW_LEAD]
    assert scan() == 0  # was: ScanError "lead is archived or unknown", exit 2 every minute under launchd
    assert not sent.exists()
    rows = [json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()]
    assert [r["action"] for r in rows] == ["skip-lead-retired"] and rows[0]["pinned"] == LEAD
    assert "nothing to resume" in capsys.readouterr().err
    assert scan() == 0  # a new process (launchd every minute): the ledger already says so, no second row
    assert scan() == 0
    assert len((state / "events.jsonl").read_text().splitlines()) == 1
    assert "nothing to resume" not in capsys.readouterr().err


def test_a_paseo_outage_is_still_an_error_not_a_skip(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    del data["agents"][LEAD]  # unknown to inspect ...
    data["ls_all_fail"] = True  # ... and the daemon cannot list either: an outage, not a retired lead
    with pytest.raises(M["ScanError"]):
        scan()
    assert not sent.exists()


def test_a_new_pinned_or_current_lead_logs_a_new_skip_row(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    assert scan() == 0
    link(ledger, home, LEAD, NEW_LEAD)
    data["agents"][NEW_LEAD]["Archived"] = True  # now the chain ends elsewhere: a different (pinned, lead) pair
    assert scan() == 0
    rows = [json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()]
    assert [(r["pinned"], r["lead"]) for r in rows] == [(LEAD, LEAD), (LEAD, NEW_LEAD)]


def test_two_pinned_ids_sharing_one_state_dir_each_log_once(handed_off, tmp_path):
    data, scan, sent, state, ledger, home = handed_off
    other_pinned = "00000000-0000-0000-0000-00000000000b"
    data["agents"][other_pinned] = {"Id": other_pinned, "ParentAgentId": None, "Archived": True, "Status": "idle", "Provider": "codex"}
    for _ in range(3):  # a hand-run `--lead other_pinned` alternating with the installed job
        assert scan() == 0
        assert Scanner(other_pinned, state, True).scan() == 0
    rows = [json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()]
    assert sorted(r["pinned"] for r in rows) == sorted([LEAD, other_pinned])


def test_cyclic_ledger_is_an_error_never_a_quiet_retired_skip(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    link(ledger, home, LEAD, NEW_LEAD)
    link(ledger, home, NEW_LEAD, LEAD)
    with pytest.raises(M["ScanError"], match="inconsistent"):
        scan()
    assert not sent.exists() and not (state / "events.jsonl").read_text()


def test_unreadable_but_listed_lead_is_an_error_not_a_skip(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    data["inspect_fail"] = [LEAD]  # `ls -a` still lists LEAD: a transient inspect failure, not a retired lead
    with pytest.raises(M["ScanError"], match="unreadable"):
        scan()
    assert not sent.exists() and not (state / "events.jsonl").read_text()


def test_a_listing_without_string_ids_is_no_evidence_of_retirement(handed_off):
    data, scan, sent, state, ledger, home = handed_off
    del data["agents"][LEAD]  # unknown to inspect, and the listing (a schema change: rows lack `id`) cannot say it is absent
    data["ls_no_id"] = True
    with pytest.raises(M["ScanError"], match="unreadable"):
        scan()
    assert not (state / "events.jsonl").read_text()


@pytest.mark.parametrize("threshold", ["nan", "inf", "-inf", "-1", "0", "100.01"])
def test_preventive_threshold_invalid_before_scan(monkeypatch, threshold):
    def forbidden(self):
        pytest.fail("invalid threshold reached scan")
    monkeypatch.setattr(Scanner, "scan", forbidden)
    with pytest.raises(SystemExit) as exc:
        M["main"](["--lead", LEAD, "--transition-below=" + threshold])
    assert exc.value.code == 2


@pytest.mark.parametrize("threshold", ["0.01", "100"])
def test_preventive_threshold_valid_boundaries(monkeypatch, threshold):
    monkeypatch.setattr(Scanner, "scan", lambda self: 0)
    assert M["main"](["--lead", LEAD, "--transition-below", threshold]) == 0


def test_transition_only_tick_recollects_failure_and_reset(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["plain"](apply=False)  # materialize fake CLI records, no prevention yet
    scanner = Scanner(LEAD, q["state"], False, quota=False, transition_below=40)
    for reading, expected in [(None, False), (20, False), (80, True), (0, False)]:
        if reading is None:
            q["aiuse_file"].unlink(missing_ok=True)
        else:
            q["put"](account([window("ok", reading)]))
        before = len(q["rows"]())
        assert scanner.scan() == 0
        rows = q["rows"]()[before:]
        assert any(r["action"] == "would-transition" for r in rows) is expected


def test_preventive_billing_aliases_and_duplicate_rejection(tmp_path):
    scanner = Scanner(LEAD, tmp_path)
    for transport, model, pool in [("pi", "openai/gpt-6", "pi"),
                                   ("pi", "anthropic/claude-sonnet", "omp"),
                                   ("claude", "sonnet", "claude"), ("codex", "gpt-6", "codex")]:
        row = account([window()], provider=pool)
        scanner._aiuse = [row]
        record = {"Provider": transport, "Model": model}
        assert scanner.account_for(record) is row
        scanner._aiuse = [row, dict(row)]
        assert scanner.account_for(record) is None
    rows = [dict(account([window()], provider="opencode-go"), account=name)
            for name in ("djbclark", "dclark", "t-e")]
    for order in [rows, list(reversed(rows))]:
        scanner._aiuse = order
        assert scanner.account_for({"Provider": "pi", "Model": "opencode-go-dclark/model"})["account"] == "dclark"
        assert scanner.account_for({"Provider": "pi", "Model": "opencode-go-stranger/model"}) is None
        assert scanner.account_for({"Provider": "pi", "Model": "opencode-go/model"}) is None
    # Single-row fail-closed guard (PR #1104 B1): unnamed or unmapped multi-account Pi transports
    # must never attribute another account's single aiuse row.
    scanner._aiuse = [dict(account([window()], provider="opencode-go"), account="djbclark")]
    assert scanner.account_for({"Provider": "pi", "Model": "opencode-go-djbclark/deepseek-v4.1-flash"})["account"] == "djbclark"
    assert scanner.account_for({"Provider": "pi", "Model": "opencode-go-stranger/deepseek-v4.1-flash"}) is None
    assert scanner.account_for({"Provider": "pi", "Model": "opencode-go/deepseek-v4.1-flash"}) is None
    scanner._aiuse = [dict(account([window()], provider="clinepass"), account="primary")]
    assert scanner.account_for({"Provider": "pi", "Model": "clinepass-t-e/cline-pass/deepseek-v4.1-flash-1017"}) is None
    assert scanner.account_for({"Provider": "pi", "Model": "clinepass/cline-pass/deepseek-v4.1-flash"}) is None


@pytest.mark.parametrize("bad", [{"fresh": False}, {"stale": True}, {"error": "collector error"},
    {"age_seconds": float("nan")}, {"age_seconds": -1}, {"age_seconds": 601},
    {"collected_at": "2026-11-13T20:00:00Z"}, {"collected_at": "2026-11-01T20:00:00Z"}])
def test_preventive_invalid_measurement_unknown(fake, bad):
    _, _, _, state = fake
    scanner = Scanner(LEAD, state)
    row = account([window()]); row.update(bad)
    scanner._aiuse = [row]
    assert scanner.measurement({"Provider": "pi", "Model": "zai/model"}) is None


def test_preventive_family_and_shared_ceiling(fake):
    _, _, _, state = fake
    scanner = Scanner(LEAD, state)
    gemini = dict(window("ok", 5), pool_family="gemini")
    claude = dict(window("exhausted", 100), pool_family="claude_gpt")
    scanner._aiuse = [account([gemini, claude], provider="antigravity")]
    record = {"Provider": "antigravity", "Model": "gemini-flash"}
    assert scanner.measurement(record)[0] == 95
    shared = dict(window("ok", 80), pool_family="default")
    cap = dict(window("ok", 5), pool_family="fable", quota_scope="model_sublimit",
               shared_pool_family="default", headroom_percent=7)
    scanner._aiuse = [account([shared, cap], provider="claude")]
    assert scanner.measurement({"Provider": "claude", "Model": "sonnet"})[0] == 20
    assert scanner.measurement({"Provider": "claude", "Model": "fable"})[0] == 7


def test_preventive_pending_no_time_retry(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    assert q["scan"](transition_below=40) == 0
    assert len(q["sent"].read_text().splitlines()) == 1
    q["clock"](NOW + 601)
    q["put"](exhausted_account(collected="2026-11-12T20:10:00+00:00"))
    assert q["scan"](transition_below=40) == 0
    assert len(q["sent"].read_text().splitlines()) == 1


@pytest.mark.parametrize("change", ["model", "closed", "lineage"])
def test_preventive_reinspect_suppresses_stale_send(quota, monkeypatch, change):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    original = Scanner.measurement
    switched = False
    def measurement(self, record):
        nonlocal switched
        result = original(self, record)
        if record.get("Id") == CHILD and not switched:
            switched = True
            changed = dict(q["data"]["agents"][CHILD])
            changed.update({"model": {"Model": "openai/gpt-6"}, "closed": {"Status": "closed"},
                            "lineage": {"ParentAgentId": MIDDLE}}[change])
            q["data"]["agents"][CHILD] = changed
            Path(os.environ["FAKE_DATA"]).write_text(json.dumps(q["data"]))
        return result
    monkeypatch.setattr(Scanner, "measurement", measurement)
    assert q["scan"](transition_below=40) == 0
    assert not q["sent"].exists()


@pytest.mark.parametrize("remaining,expected", [(40, True), (39.9, True), (40.1, False)])
def test_preventive_inclusive_remaining(quota, remaining, expected):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](account([window("ok", 100 - remaining)]))
    assert q["scan"](transition_below=40) == 0
    assert q["sent"].exists() is expected


@pytest.mark.parametrize("field,value", [("headroom_percent", float("nan")),
    ("used_percent", 101), ("used_percent", -1), ("remaining_percent", None), ("state", "unknown")])
def test_preventive_bad_window_unknown(fake, field, value):
    _, _, _, state = fake
    scanner = Scanner(LEAD, state)
    w = window(); w[field] = value
    if field == "remaining_percent":
        w.pop("headroom_percent")
    scanner._aiuse = [account([w])]
    assert scanner.measurement({"Provider": "pi", "Model": "zai/model"}) is None


def test_preventive_named_ack_is_not_completion(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    assert q["scan"](transition_below=40) == 0
    episode = next(r["episode"] for r in q["rows"]() if r["action"] == "transition-requested")
    prompt = json.loads(q["sent"].read_text().splitlines()[-1])[-1]
    q["data"]["activity"] = [{"type": "user_message", "text": prompt},
                              {"type": "assistant_message", "text": "ack quota-transition " + episode}]
    assert q["scan"](transition_below=40) == 0
    assert "transition-acknowledged" in q["actions"]()
    assert len(q["sent"].read_text().splitlines()) == 1
    assert not any("observed" in r["action"] for r in q["rows"]())


def test_preventive_delivered_idle_not_woken(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "idle"
    q["data"]["activity"] = [{"type": "assistant_message", "text": "done: delivered"}]
    q["put"](exhausted_account())
    assert q["scan"](transition_below=40) == 0
    assert not q["sent"].exists()


def test_preventive_uncertain_submission_never_retries(quota, monkeypatch):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    original = Scanner.cli
    def cli(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        if args[0] == "send":
            raise M["ScanError"]("send timed out after acceptance")
        return result
    monkeypatch.setattr(Scanner, "cli", cli)
    assert q["scan"](transition_below=40) == 0
    assert "transition-uncertain" in q["actions"]()
    assert q["scan"](transition_below=40) == 0
    assert len(q["sent"].read_text().splitlines()) == 1


def test_preventive_full_send_budget_required(quota, monkeypatch):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    monkeypatch.setattr(Scanner, "remaining", lambda self: 15.9)
    assert q["scan"](transition_below=40) == 0
    assert "transition-requested" not in q["actions"]()
    assert not q["sent"].exists()


def test_preventive_outsider_never_requested(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "closed"
    q["data"]["agents"][MIDDLE] = dict(q["data"]["agents"][CHILD], Id=MIDDLE, ParentAgentId=None, Status="running")
    q["put"](exhausted_account())
    assert q["scan"](transition_below=40) == 0
    assert not q["sent"].exists()


def test_preventive_later_reset_episode_rearms(quota):
    q = quota
    q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    assert q["scan"](transition_below=40) == 0
    q["put"](account([window(resets="2026-11-12T23:30:00Z")]))
    assert q["scan"](transition_below=40) == 0
    assert len(q["sent"].read_text().splitlines()) == 1  # metadata alone cannot rearm
    q["clock"](NOW + 60)
    q["put"](account([window("ok", 0)], collected="2026-11-12T20:01:00Z"))
    assert q["scan"](transition_below=40) == 0
    q["clock"](NOW + 120)
    q["put"](account([window(resets="2026-11-12T23:30:00Z")], collected="2026-11-12T20:02:00Z"))
    assert q["scan"](transition_below=40) == 0
    assert len(q["sent"].read_text().splitlines()) == 2


# Round-two regressions: canonical ceilings, raw validity and semantic episodes.
@pytest.mark.parametrize("ceiling,expected", [(5, 5), (100, 95), (None, None)])
def test_r2_cursor_ceiling(fake, ceiling, expected):
    _, _, _, state = fake
    scanner = Scanner(LEAD, state)
    own = dict(window("ok", 5), window_id="third", pool_family="third_party", role="breakdown",
               effective_left_percent=min(95, ceiling or 95), ceiling_headroom_percent=ceiling,
               ceiling_window_id="total")
    windows = [own, dict(window(), pool_family="grok_bot")]
    if ceiling is not None:
        windows.append(dict(window("ok", 100-ceiling), window_id="total", pool_family="total", role="ceiling"))
    scanner._aiuse = [account(windows, provider="cursor")]
    result = scanner.measurement({"Provider": "pi", "Model": "cursor/gpt-model"})
    assert (result[0] if result else None) == expected


@pytest.mark.parametrize("bad", [None, 1, {"headroom_percent": 90}, dict(window(), state="bogus")])
def test_r2_malformed_raw_windows_unknown(fake, bad):
    _, _, _, state = fake
    scanner = Scanner(LEAD, state)
    scanner._aiuse = [account([window("ok", 0), bad])]
    assert scanner.measurement({"Provider": "pi", "Model": "zai/model"}) is None


def test_r2_usage_drift_still_requests(quota, monkeypatch):
    q = quota; q["data"]["agents"][CHILD]["Status"] = "running"
    q["put"](exhausted_account())
    original = Scanner.measurement
    def measured(self, record):
        result = original(self, record)
        if record.get("Id") == CHILD:
            q["data"]["agents"][CHILD].update(LastUsage={"InputTokens": 999}, UpdatedAt="2026-11-12T20:00:00Z")
            Path(os.environ["FAKE_DATA"]).write_text(json.dumps(q["data"]))
        return result
    monkeypatch.setattr(Scanner, "measurement", measured)
    assert q["scan"](transition_below=40) == 0
    assert q["sent"].exists()


@pytest.mark.parametrize("send_rc,acknowledged", [(1,False),(5,True)])
def test_r2_account_churn_and_estimate_not_rearm(quota,send_rc,acknowledged):
    q=quota; q["data"]["agents"][CHILD].update(Status="running", Model="opencode-go-djbclark/model")
    q["data"]["send_rc"]=send_rc
    rows=[dict(exhausted_account(provider="opencode-go"), account=n) for n in ("djbclark", "dclark")]
    for name in ["djbclark", "dclark", "djbclark"]:
        q["data"]["agents"][CHILD]["Model"]="opencode-go-"+name+"/model"
        q["put"](*rows); assert q["scan"](transition_below=40)==0
        if acknowledged and len(q["sent"].read_text().splitlines()) == 1:
            req=next(r for r in q["rows"]() if r["action"]=="transition-requested")
            prompt=json.loads(q["sent"].read_text().splitlines()[-1])[-1]
            q["data"]["activity"]=[{"type":"user_message","text":prompt},
                                    {"type":"assistant_message","text":"ack quota-transition "+req["episode"]}]
    assert len(q["sent"].read_text().splitlines())==2
    rows[0]["windows"][0].update(resets_at="2026-11-12T23:30:00Z", resets_at_carried_from={"source":"cached"})
    q["put"](*rows); assert q["scan"](transition_below=40)==0
    assert len(q["sent"].read_text().splitlines())==2


@pytest.mark.parametrize("pred", [LEAD, CHILD])
@pytest.mark.parametrize("destination,observed", [(0, True), (100, False), (None, False)])
def test_r2_completed_successor_outcomes(quota, monkeypatch, tmp_path, pred, destination, observed):
    q=quota; q["data"]["agents"][pred].update(Status="running", Provider="pi", Model="zai/model")
    q["data"]["agents"][CHILD]["Status"]="running"
    ledger,home=tmp_path/"links",tmp_path/"daemon"
    monkeypatch.setenv("ADE_SELF_SESSION_STATE",str(ledger));monkeypatch.setenv("PASEO_HOME",str(home))
    q["put"](exhausted_account());assert q["scan"](transition_below=40)==0
    link(ledger,home,pred,NEW_LEAD)
    q["data"]["agents"][pred]["Archived"]=True
    q["data"]["agents"][NEW_LEAD]={"Id":NEW_LEAD,"ParentAgentId":None,"Archived":False,"PendingPermissions":[],"Status":"running","Provider":"pi","Model":"opencode-go-dclark/model"}
    dest=dict(account([window("ok", destination or 0)], provider="opencode-go"), account="dclark")
    if destination is None:dest["windows"].append(None)
    q["put"](exhausted_account(),dest);assert q["scan"](transition_below=40)==0
    assert any(r["action"]=="transition-observed-successor" and r["agent"]==pred for r in q["rows"]()) is observed
    scanner=Scanner(LEAD,q["state"]);scanner.resolve_lead()
    assert scanner.in_chain(NEW_LEAD)
    assert scanner.in_chain(CHILD)
    q["data"]["agents"][CHILD2] = dict(q["data"]["agents"][NEW_LEAD], Id=CHILD2, ParentAgentId=CHILD)
    q["data"]["agents"][MIDDLE] = dict(q["data"]["agents"][NEW_LEAD], Id=MIDDLE, ParentAgentId=NEW_LEAD)
    Path(os.environ["FAKE_DATA"]).write_text(json.dumps(q["data"]))
    assert scanner.in_chain(CHILD2) and scanner.in_chain(MIDDLE)
    if destination == 100:
        assert any(NEW_LEAD in json.loads(line) for line in q["sent"].read_text().splitlines())
    q["data"]["agents"][STRANGER]=dict(q["data"]["agents"][NEW_LEAD],Id=STRANGER)
    Path(os.environ["FAKE_DATA"]).write_text(json.dumps(q["data"]))
    assert not scanner.in_chain(STRANGER)


@pytest.mark.parametrize("mode,ack", [("real",True),("fenced",False),("quoted",False),
                                     ("wrong-agent",False),("before",False),("new-user",False),("done",False)])
def test_r2_ack_provenance(quota, monkeypatch, mode, ack):
    q=quota;q["data"]["agents"][CHILD]["Status"]="running"
    q["put"](exhausted_account());assert q["scan"](transition_below=40)==0
    req=next(r for r in q["rows"]() if r["action"]=="transition-requested")
    prompt=json.loads(q["sent"].read_text().splitlines()[-1])[-1]
    text="ack quota-transition "+req["episode"]
    if mode=="fenced":text="```\n"+text+"\n```"
    if mode=="quoted":text="> "+text
    if mode=="done":text="done: receipt example"
    items=[{"type":"user_message","text":prompt},{"type":"assistant_message","text":text}]
    if mode=="before":items.reverse()
    if mode=="new-user":items.append({"type":"user_message","text":"another task"})
    scanner=Scanner(LEAD,q["state"])
    monkeypatch.setattr(scanner,"cli",lambda *a,**k:json.dumps({"agentId": STRANGER if mode=="wrong-agent" else CHILD,"items":items}))
    if mode=="wrong-agent":
        with pytest.raises(M["ScanError"]):scanner.transition_acknowledged(CHILD,req["episode"])
    else:assert scanner.transition_acknowledged(CHILD,req["episode"]) is ack


@pytest.mark.parametrize("destination,observed", [("healthy",True),("depleted",False),("unknown",False),("ambiguous",False),("ceiling",False)])
def test_r2_account_change_outcome(quota,destination,observed):
    q=quota;q["data"]["agents"][CHILD]["Status"]="running"
    q["put"](exhausted_account());assert q["scan"](transition_below=40)==0
    q["data"]["agents"][CHILD]["Model"]="cursor/gpt-model"
    own=dict(window("ok",100 if destination=="depleted" else 0),pool_family="third_party")
    dest=account([own],provider="cursor")
    rows=[exhausted_account(),dest]
    if destination=="unknown":dest["windows"].append(None)
    if destination=="ambiguous":rows.append(dict(dest))
    if destination=="ceiling":
        own.update(role="breakdown",ceiling_window_id="total",effective_left_percent=5,ceiling_headroom_percent=5)
        dest["windows"].append(dict(window("tight",95),window_id="total",pool_family="total",role="ceiling"))
    q["put"](*rows);assert q["scan"](transition_below=40)==0
    assert ("transition-observed-account-change" in q["actions"]()) is observed


@pytest.mark.parametrize("acknowledged", [False, True])
def test_r2_no_rearm_from_old_healthy_sample(quota, acknowledged):
    q=quota;q["data"]["agents"][CHILD]["Status"]="running"
    q["put"](exhausted_account());assert q["scan"](transition_below=40)==0
    if acknowledged:
        req=next(r for r in q["rows"]() if r["action"]=="transition-requested")
        prompt=json.loads(q["sent"].read_text().splitlines()[-1])[-1]
        q["data"]["activity"]=[{"type":"user_message","text":prompt},
                                {"type":"assistant_message","text":"ack quota-transition "+req["episode"]}]
    q["put"](account([window("ok",0)]))  # collected before reservation, cannot close it
    assert q["scan"](transition_below=40)==0
    q["put"](exhausted_account());assert q["scan"](transition_below=40)==0
    assert len(q["sent"].read_text().splitlines())==1


# Round four: note-exhausted overlays intentionally leave quota numbers unchanged.
def overlay_window(**fields):
    return dict(window("exhausted", 10), state_source="agent-reported", **fields)


def test_r4_overlay_requests_and_new_healthy_rearms(quota):
    q=quota;q["data"]["agents"][CHILD]["Status"]="running"
    q["data"]["send_rc"]=1  # uncertain request remains unresolved during overlay
    q["put"](account([overlay_window()]));assert q["scan"](transition_below=40)==0
    assert len(q["sent"].read_text().splitlines())==1
    q["clock"](NOW+60)
    q["put"](account([overlay_window()],collected="2026-11-12T20:01:00Z"))
    assert q["scan"](transition_below=40)==0
    assert "transition-recovered" not in q["actions"]()
    assert len(q["sent"].read_text().splitlines())==1
    # Override expires and a genuinely new healthy source sample wins.
    q["clock"](NOW+31*60)
    q["put"](account([window("ok",10,resets="2026-11-12T23:30:00Z")],collected="2026-11-12T20:31:00Z"))
    assert q["scan"](transition_below=40)==0
    assert "transition-recovered" in q["actions"]()
    q["clock"](NOW+32*60)
    q["put"](account([window(resets="2026-11-12T23:30:00Z")],collected="2026-11-12T20:32:00Z"))
    assert q["scan"](transition_below=40)==0
    assert q["scan"](transition_below=40)==0
    assert len(q["sent"].read_text().splitlines())==2


@pytest.mark.parametrize("binding", ["own","shared","ceiling","foreign"])
def test_r4_selected_exhausted_precedence(fake,binding):
    _,_,_,state=fake;scanner=Scanner(LEAD,state)
    record={"Provider":"pi","Model":"zai/model"}
    rows=[overlay_window()]
    provider="zai"
    if binding=="shared":
        record={"Provider":"claude","Model":"fable"};provider="claude"
        rows=[dict(window("ok",10),pool_family="fable",quota_scope="model_sublimit",shared_pool_family="default"),overlay_window(pool_family="default")]
    if binding=="ceiling":
        record={"Provider":"pi","Model":"cursor/gpt-model"};provider="cursor"
        rows=[dict(window("ok",10),role="breakdown",pool_family="third_party",ceiling_window_id="total"),overlay_window(window_id="total",role="ceiling",pool_family="total")]
    if binding=="foreign":
        record={"Provider":"antigravity","Model":"gemini-flash"};provider="antigravity"
        rows=[dict(window("ok",10),pool_family="gemini"),overlay_window(pool_family="claude_gpt")]
    scanner._aiuse=[account(rows,provider=provider)]
    assert scanner.measurement(record)[0]==(90 if binding=="foreign" else 0)


@pytest.mark.parametrize("successor", [False,True])
@pytest.mark.parametrize("ceiling", [False,True])
def test_r4_overlay_not_healthy_destination(quota,monkeypatch,tmp_path,successor,ceiling):
    q=quota;q["data"]["agents"][CHILD]["Status"]="running"
    q["put"](exhausted_account());assert q["scan"](transition_below=40)==0
    target=CHILD
    if successor:
        ledger,home=tmp_path/"links",tmp_path/"daemon"
        monkeypatch.setenv("ADE_SELF_SESSION_STATE",str(ledger));monkeypatch.setenv("PASEO_HOME",str(home))
        link(ledger,home,CHILD,NEW_LEAD);q["data"]["agents"][CHILD]["Archived"]=True
        q["data"]["agents"][NEW_LEAD]=dict(q["data"]["agents"][CHILD],Id=NEW_LEAD,ParentAgentId=None,Archived=False)
        target=NEW_LEAD
    q["data"]["agents"][target]["Model"]="opencode-go-dclark/model"
    dest=dict(account([overlay_window()],provider="opencode-go"),account="dclark")
    if ceiling:
        q["data"]["agents"][target]["Model"]="cursor/gpt-model"
        dest=account([dict(window("ok",10),role="breakdown",pool_family="third_party",ceiling_window_id="total"),
                      overlay_window(window_id="total",role="ceiling",pool_family="total")],provider="cursor")
    q["put"](exhausted_account(),dest)
    assert q["scan"](transition_below=40)==0
    assert not any(r["action"] in ("transition-observed-account-change","transition-observed-successor") for r in q["rows"]())


@pytest.mark.parametrize("healthy,successor", [(False,False),(True,False),(True,True)])
def test_r4_earliest_unbound_request_held(quota,monkeypatch,tmp_path,healthy,successor):
    q=quota;q["data"]["agents"][CHILD]["Status"]="running"
    q["state"].mkdir(parents=True,exist_ok=True)
    old={"agent":CHILD,"time":NOW-30,"lead":LEAD,"action":"transition-requested","headroom":10.0}
    (q["state"]/"events.jsonl").write_text(json.dumps(old)+"\n")
    if successor:
        ledger,home=tmp_path/"links",tmp_path/"daemon"
        monkeypatch.setenv("ADE_SELF_SESSION_STATE",str(ledger));monkeypatch.setenv("PASEO_HOME",str(home))
        link(ledger,home,CHILD,NEW_LEAD);q["data"]["agents"][CHILD]["Archived"]=True
        q["data"]["agents"][NEW_LEAD]=dict(q["data"]["agents"][CHILD],Id=NEW_LEAD,ParentAgentId=None,Archived=False)
    q["put"](account([window("ok",0 if healthy else 100)]))
    assert q["scan"](transition_below=40)==0
    assert "transition-unbound" in q["actions"]()
    assert not any(r["action"] in ("transition-recovered","transition-observed-account-change","transition-observed-successor") for r in q["rows"]())
    assert sum(r["action"]=="transition-requested" and r["agent"]==CHILD for r in q["rows"]())==1
    assert not q["sent"].exists()


def test_billing_identity_follows_the_gemini_version(fake):
    """Retired gemini-*-argon fails closed (None); active Neon/Carbon map to gemini and Claude/GPT to claude_gpt."""
    _, _, _, state = fake
    scanner = Scanner(LEAD, state)
    for model, want in (("gemini-4-argon-high", None), ("gemini-5-argon-high", None),
                        ("gemini-4.1-neon-high", ("antigravity", "gemini", None)),
                        ("gemini-5-neon-high", ("antigravity", "gemini", None)),
                        ("gemini-4-carbon-high", ("antigravity", "gemini", None)),
                        ("claude-sonnet-5-5", ("antigravity", "claude_gpt", None))):
        got = scanner.billing_identity({"Provider": "antigravity", "Model": model})
        assert got == want, model


# --- 2026-11-23: --lead-file per-tick lead tracking ------------------------------------------------------------------

def test_lead_file_reads_first_nonempty_line_and_tracks_updates_each_tick(fake, tmp_path):
    data, _, sent, state = fake
    lead_file = tmp_path / "lead"
    lead_file.write_text(f"\n  \n{LEAD}\nignored trailing line\n")
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(data))

    scanner = Scanner(state=state, apply=True, lead_file=lead_file)
    assert scanner.scan() == 0
    assert len(sent.read_text().splitlines()) == 1

    # Manual / cross-provider takeover (no self-handoff link): rewrite lead file to NEW_LEAD with a new child.
    new_child = "00000000-0000-0000-0000-000000000099"
    data["agents"][LEAD]["Archived"] = True
    data["agents"][NEW_LEAD] = {"Id": NEW_LEAD, "ParentAgentId": None, "Archived": False, "Status": "running", "Provider": "antigravity"}
    data["agents"][new_child] = {"Id": new_child, "ParentAgentId": NEW_LEAD, "Archived": False, "PendingPermissions": [], "Status": "error",
                                 "Provider": "antigravity", "UpdatedAt": "2026-11-12T20:00:00Z"}
    fixture.write_text(json.dumps(data))
    lead_file.write_text(NEW_LEAD + "\n")

    assert scanner.scan() == 0
    sends = [json.loads(line) for line in sent.read_text().splitlines()]
    assert len(sends) == 2 and sends[1][-2] == new_child
    assert json.loads((state / "events.jsonl").read_text().splitlines()[-1])["lead"] == NEW_LEAD


def test_lead_file_combines_with_completed_succession_chain(handed_off, tmp_path):
    data, _, sent, state, ledger, home = handed_off
    fixture = tmp_path / "fixture.json"
    lead_file = tmp_path / "lead"
    link(ledger, home, LEAD, NEW_LEAD)

    # Case 1: lead file still names archived LEAD -> effective_lead follows to NEW_LEAD and covers CHILD of LEAD.
    lead_file.write_text(LEAD + "\n")
    fixture.write_text(json.dumps(data))
    assert Scanner(state=state, apply=True, lead_file=lead_file).scan() == 0
    assert json.loads(sent.read_text()) == ["send", "--json", "--no-wait", "--behavior", "queue", "--", CHILD, M["PROMPT"]]

    # Case 2: lead file already updated to NEW_LEAD -> lineage() still covers CHILD whose ParentAgentId is LEAD.
    sent.unlink()
    data["agents"][CHILD]["UpdatedAt"] = "2026-11-12T19:59:59Z"
    lead_file.write_text(NEW_LEAD + "\n")
    fixture.write_text(json.dumps(data))
    assert Scanner(state=state, apply=True, lead_file=lead_file).scan() == 0
    assert json.loads(sent.read_text()) == ["send", "--json", "--no-wait", "--behavior", "queue", "--", CHILD, M["PROMPT"]]


@pytest.mark.parametrize("case", ["missing", "symlink", "directory", "oversized", "empty", "malformed", "bad-utf8"])
def test_lead_file_fails_closed_on_invalid_inputs(fake, tmp_path, case):
    _, _, _, state = fake
    target = tmp_path / f"lead-{case}"
    if case == "symlink":
        real = tmp_path / "real-lead"
        real.write_text(LEAD + "\n")
        target.symlink_to(real)
    elif case == "directory":
        target.mkdir()
    elif case == "oversized":
        target.write_text(LEAD + "\n" + ("x" * 5000))
    elif case == "empty":
        target.write_text("   \n\n")
    elif case == "malformed":
        target.write_text("not-a-uuid\n")
    elif case == "bad-utf8":
        target.write_bytes(b"\xff\xfe" + LEAD.encode())

    scanner = Scanner(state=state, apply=False, lead_file=target)
    with pytest.raises(M["ScanError"]):
        scanner.scan()
    assert M["main"](["--lead-file", str(target), "--state-dir", str(state)]) == 2


def test_cli_lead_and_lead_file_mutually_exclusive_and_one_required(fake, tmp_path):
    data, _, _, state = fake
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(data))
    lead_file = tmp_path / "lead"
    lead_file.write_text(LEAD + "\n")

    with pytest.raises(SystemExit) as e1:
        M["main"](["--state-dir", str(state)])
    assert e1.value.code == 2
    with pytest.raises(SystemExit) as e2:
        M["main"](["--lead", LEAD, "--lead-file", str(lead_file), "--state-dir", str(state)])
    assert e2.value.code == 2
    assert M["main"](["--lead-file", str(lead_file), "--state-dir", str(state)]) == 0


def test_lead_file_retired_lead_skips_with_lead_file_hint(handed_off, tmp_path, capsys):
    data, _, sent, state, _, _ = handed_off
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(data))
    lead_file = tmp_path / "lead"
    lead_file.write_text(LEAD + "\n")

    assert Scanner(state=state, apply=True, lead_file=lead_file).scan() == 0
    assert not sent.exists()
    err = capsys.readouterr().err
    assert "update lead file" in err and str(lead_file) in err
