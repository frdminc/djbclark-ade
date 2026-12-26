"""Offline coverage of bin/ade-rollout-check, the read-only validator for `.ade/rollout.toml` (docs/rollout.md)."""
from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_rollout_check as rc  # noqa: E402

EXAMPLE = ROOT / "skills/rollout/examples/paseo.rollout.toml"

# Restart evidence: a capture just before the activation, and a wait that reads that file (docs/rollout.md).
CAPTURE = {"capture": 'demo-wait --capture > "$RUN/before.json"',
           "rollback_capture": 'demo-wait --capture > "$RUN/rollback-before.json"',
           "rollback_run": 'demo-wait --before "$RUN/rollback-before.json"'}


def capture_fields(omit: tuple[str, ...] = ()) -> str:
    return ", ".join(f"{key} = '{value}'" for key, value in CAPTURE.items() if key not in omit)


CAPTURE_FIELDS = capture_fields()
VPS_READY = ("readiness = { kind = \"command\", run = 'demo-wait --unit vps --before \"$RUN/before.json\"', "
             f"timeout_s = 120, fail_on_restart = true, {CAPTURE_FIELDS} }}")
BIGMAC_READY = ("readiness = { kind = \"command\", run = 'demo status --ready --before \"$RUN/before.json\"', "
                f"timeout_s = 120, fail_on_restart = true, {CAPTURE_FIELDS} }}")

MINIMAL = """
schema = 1
project = "demo"
repo = "frdminc/demo"
runbook = "docs/RUNBOOK.md"

[hold]
auto_lift = true
[[hold.conditions]]
id = "ci"
describe = "CI green on the exact SHA"

[run]
base = "~/.local/state/demo-rollout"

[quiet]
max_age_minutes = 15
listing = ["paseo", "ls", "-g", "--background", "--json"]
pass_line = "QUIET PASS"
override_line = "QUIET OVERRIDE"
override = "dialog"

[approvals]
apply = "fresh-dialog"
console_confirmation = "offline-hosts"
secrets = ["DEMO_DEPLOY_TOKEN"]

[[hosts]]
name = "vps"
platform = "linux"
role = "remote"
order = 1
data_root = "/var/lib/demo"
rollback_copy = "previous deploy ref"
@@VPS_READY@@

[[hosts]]
name = "bigmac"
platform = "macos"
role = "operator-mac"
order = 2
data_root = "~/.demo"
rollback_copy = "~/.local/state/demo-rollback/app"
@@BIGMAC_READY@@
offline_window = true
offline_recovery = "keep the app open and ask the lead"

[[checks]]
id = "base"
phase = "baseline"
platforms = ["linux", "macos"]
run = "demo baseline"
on_fail = "hold"

[[checks]]
id = "drain"
phase = "drain"
platforms = ["linux", "macos"]
run = "demo drain"
on_fail = "hold"

[[checks]]
id = "verify"
phase = "verify"
platforms = ["linux", "macos"]
run = "demo verify"
on_fail = "rollback"

[[checks]]
id = "rollback"
phase = "rollback"
platforms = ["linux", "macos"]
mutates = true
approval = "fresh-dialog"
describe = "restore the snapshot"
on_fail = "stop"
""".replace("@@VPS_READY@@", VPS_READY).replace("@@BIGMAC_READY@@", BIGMAC_READY)


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".ade" / "rollout.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def run_json(*argv: str) -> tuple[int, dict]:
    proc = subprocess.run([sys.executable, str(ROOT / "bin/ade-rollout-check"), *argv, "--json"],
                          capture_output=True, text=True, check=False)
    return proc.returncode, json.loads(proc.stdout)


def errors_for(tmp_path: Path, text: str) -> list[str]:
    code, result = run_json("--repo", str(write(tmp_path, text).parent.parent))
    assert code == (0 if not result["errors"] else 1), result
    return result["errors"]


def test_minimal_hook_is_valid_and_orders_remote_first(tmp_path):
    code, result = run_json("--repo", str(write(tmp_path, MINIMAL).parent.parent))
    assert code == 0, result
    assert result["ok"] is True
    assert result["order"] == ["vps", "bigmac"]


def test_paseo_example_is_valid_with_the_operator_mac_last():
    code, result = run_json("--file", str(EXAMPLE))
    assert code == 0, result
    assert result["order"][-1] == "bigmac"
    assert result["order"][:2] == ["vps-hub", "dann"]
    assert "vps-primary" not in result["order"]
    assert "defeat" not in result["order"]


def test_missing_hook_file_refuses_to_guess(tmp_path):
    code, result = run_json("--repo", str(tmp_path))
    assert code == 2
    assert "refuses to guess" in result["errors"][0]


def test_unparsable_toml_is_exit_2(tmp_path):
    code, result = run_json("--repo", str(write(tmp_path, "schema = [").parent.parent))
    assert code == 2
    assert "TOML" in result["errors"][0]


def test_usage_error_is_exit_2():
    proc = subprocess.run([sys.executable, str(ROOT / "bin/ade-rollout-check"), "--bogus"],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 2


def test_operator_mac_before_a_remote_host_is_refused(tmp_path):
    text = MINIMAL.replace('order = 2\ndata_root = "~/.demo"', 'order = 0\ndata_root = "~/.demo"')
    errors = errors_for(tmp_path, text)
    assert any("operator's own Mac last" in e for e in errors)


def test_order_exception_with_a_ruling_downgrades_to_a_warning(tmp_path):
    text = MINIMAL.replace('order = 2\ndata_root = "~/.demo"', 'order = 0\ndata_root = "~/.demo"')
    text += '\n[order]\nexception = "the remote host depends on the Mac build"\n'
    errors = errors_for(tmp_path, text)
    assert any("missing `ruling`" in e for e in errors) and any("Mac last" in e for e in errors)
    text += 'ruling = "operator 2026-12-05T22:00:00Z, question card"\n'
    code, result = run_json("--repo", str(write(tmp_path, text).parent.parent))
    assert code == 0, result
    assert any("exception" in w for w in result["warnings"])


def test_a_host_without_a_rollback_check_is_refused(tmp_path):
    text = MINIMAL.replace('platforms = ["linux", "macos"]\nmutates = true', 'platforms = ["macos"]\nmutates = true')
    errors = errors_for(tmp_path, text)
    assert any("'vps'" in e and "rollback" in e and "refuses to guess" in e for e in errors)


def test_listing_without_background_is_refused(tmp_path):
    errors = errors_for(tmp_path, MINIMAL.replace('"-g", "--background", "--json"', '"-g", "--json"'))
    assert any("--background" in e for e in errors)


def test_override_line_containing_the_pass_line_is_refused(tmp_path):
    text = MINIMAL.replace('override_line = "QUIET OVERRIDE"', 'override_line = "QUIET OVERRIDE. QUIET PASS."')
    errors = errors_for(tmp_path, text)
    assert any("never a pass" in e for e in errors)


def test_offline_window_requires_a_recovery_path(tmp_path):
    errors = errors_for(tmp_path, MINIMAL.replace('offline_recovery = "keep the app open and ask the lead"\n', ""))
    assert any("offline_recovery" in e for e in errors)


def test_offline_window_requires_console_confirmation(tmp_path):
    errors = errors_for(tmp_path, MINIMAL.replace('console_confirmation = "offline-hosts"',
                                                  'console_confirmation = "none"'))
    assert any("console confirmation" in e for e in errors)


def test_offline_only_step_on_an_online_host_is_refused(tmp_path):
    text = MINIMAL + '\n[[checks]]\nid = "quit"\nphase = "apply"\nhosts = ["vps"]\nmutates = true\n' \
        'offline_only = true\napproval = "fresh-dialog"\ndescribe = "quit offline"\non_fail = "hold"\n'
    errors = errors_for(tmp_path, text)
    assert any("offline_only" in e and "'vps'" in e for e in errors)


def test_mutating_step_needs_an_approval_and_read_phases_stay_read_only(tmp_path):
    no_approval = MINIMAL.replace('mutates = true\napproval = "fresh-dialog"\n', "mutates = true\n")
    assert any("`approval`" in e for e in errors_for(tmp_path, no_approval))
    mutating_baseline = MINIMAL.replace('run = "demo baseline"', 'run = "demo baseline"\nmutates = true\n'
                                        'approval = "fresh-dialog"')
    assert any("must be read-only" in e for e in errors_for(tmp_path, mutating_baseline))


def test_unknown_host_or_platform_in_a_check_is_refused(tmp_path):
    errors = errors_for(tmp_path, MINIMAL.replace('run = "demo drain"', 'run = "demo drain"\nhosts = ["vps"]'))
    assert any("not both" in e for e in errors)
    errors = errors_for(tmp_path, MINIMAL.replace('platforms = ["linux", "macos"]\nrun = "demo verify"',
                                                  'platforms = ["windows"]\nrun = "demo verify"'))
    assert any("no host has platform 'windows'" in e for e in errors)


@pytest.mark.parametrize("value", [
    "ghp_" + "A" * 36,
    "sk-" + "b" * 40,
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "AKIA" + "ABCDEFGHIJKLMNOP",
])
def test_credential_shaped_values_are_refused_and_never_echoed(tmp_path, value):
    text = MINIMAL.replace('run = "demo verify"', f'run = "demo verify --token {value}"')
    code, result = run_json("--repo", str(write(tmp_path, text).parent.parent))
    assert code == 1
    assert any("looks like a credential" in e for e in result["errors"])
    assert value not in json.dumps(result)


def test_secret_names_must_be_key_names(tmp_path):
    errors = errors_for(tmp_path, MINIMAL.replace('secrets = ["DEMO_DEPLOY_TOKEN"]', 'secrets = ["my token"]'))
    assert any("key names only" in e for e in errors)


def test_quiet_budget_and_schema_and_duplicates(tmp_path):
    assert any("max_age_minutes" in e for e in errors_for(tmp_path, MINIMAL.replace("max_age_minutes = 15",
                                                                                    "max_age_minutes = 0")))
    assert any("`schema`" in e for e in errors_for(tmp_path, MINIMAL.replace("schema = 1", "schema = 2")))
    dup = MINIMAL.replace('name = "bigmac"', 'name = "vps"')
    assert any("duplicate host name" in e for e in errors_for(tmp_path, dup))
    two_macs = MINIMAL.replace('role = "remote"', 'role = "operator-mac"')
    assert any("at most one" in e for e in errors_for(tmp_path, two_macs))


def test_skipped_host_needs_no_checks_and_is_left_out_of_the_order(tmp_path):
    text = MINIMAL + '\n[[hosts]]\nname = "old"\nplatform = "solaris"\nrole = "local"\norder = 9\n' \
        'skip = "no supported runtime"\n'
    code, result = run_json("--repo", str(write(tmp_path, text).parent.parent))
    assert code == 0, result
    assert result["order"] == ["vps", "bigmac"]


SERVICE = 'rollback_copy = "previous deploy ref"\n'
LOG_READY = 'readiness = { kind = "log", log = "journalctl -u demo.service", log_pattern = "ready", timeout_s = 120 }'
WITH_SERVICE = MINIMAL.replace(SERVICE, SERVICE + 'service = "demo.service"\nkill_mode = "control-group"\n', 1)
ALLOW = """
[[quiet.allow]]
id = "plugin-helper"
hosts = ["vps"]
process = "codex app-server"
parent = "plugin-process.js"
unit = "demo.service"
conditions = ["idle", "no agent id"]
terminated_by_restart = true
ruling = "operator 2026-12-05T22:21:26Z, question card"
"""


def with_allow(text: str, allow: str = ALLOW) -> str:
    return text.replace("\n[approvals]", allow + "\n[approvals]", 1)


def test_exact_quiet_allow_is_valid(tmp_path):
    assert errors_for(tmp_path, with_allow(WITH_SERVICE)) == []


@pytest.mark.parametrize("change, expected", [
    (('hosts = ["vps"]', 'hosts = ["*"]'), "wildcards"),
    (('process = "codex app-server"', 'process = "codex*"'), "wildcards"),
    (('hosts = ["vps"]', 'platforms = ["linux"]\nhosts = ["vps"]'), "blanket exemption"),
    (('hosts = ["vps"]', 'hosts = ["nowhere"]'), "no host named"),
    (('hosts = ["vps"]', 'hosts = ["bigmac"]'), "has no service"),
    (('terminated_by_restart = true\n', ''), "terminated_by_restart"),
    (('ruling = "operator 2026-12-05T22:21:26Z, question card"\n', ''), "`ruling`"),
    (('conditions = ["idle", "no agent id"]', 'conditions = []'), "`conditions`"),
])
def test_quiet_allow_must_be_narrow(tmp_path, change, expected):
    errors = errors_for(tmp_path, with_allow(WITH_SERVICE, ALLOW.replace(*change)))
    assert any(expected in e for e in errors), errors


def with_bigmac_ready(command: str, *, evidence: bool = True) -> str:
    """The operator Mac's readiness with `command` as the wait, reading the capture file unless `evidence` is off."""
    run = f'{command} --before "$RUN/before.json"' if evidence else command
    return MINIMAL.replace(BIGMAC_READY, f"readiness = {{ kind = \"command\", run = {json.dumps(run)}, "
                                         f"timeout_s = 120, fail_on_restart = true, {CAPTURE_FIELDS} }}")


@pytest.mark.parametrize("replacement, expected", [
    ("", "`readiness` is required"),
    ('readiness = { kind = "command", run = "demo status --ready" }', "timeout_s"),
    ('readiness = { kind = "command", run = "demo status", timeout_s = 60, capture = "demo --capture > x" }',
     "belong with fail_on_restart"),
    ('readiness = { kind = "command", run = "demo status --ready", timeout_s = 0 }', "timeout_s"),
    ('readiness = { run = "demo status --ready", timeout_s = 60 }', "`kind`"),
    ('readiness = { kind = "port", run = "demo status --ready", timeout_s = 60 }', "`kind`"),
    ('readiness = { kind = "command", timeout_s = 60 }', "missing `run`"),
    ('readiness = { kind = "log", log = "demo.log", timeout_s = 60 }', "missing `log_pattern`"),
    ('readiness = { kind = "command", run = "demo status", log = "x", timeout_s = 60 }', "belongs to kind"),
    ('readiness = { kind = "command", run = "demo status", timeout_s = 60, poll_s = 60 }', "`poll_s`"),
    ('readiness = { kind = "command", run = "demo status", timeout_s = 60, warn_s = 90 }', "`warn_s`"),
    ('readiness = { kind = "command", run = "demo status", timeout_s = 60, fail_on_restart = "yes" }',
     "fail_on_restart"),
])
def test_readiness_is_structured_with_a_bound(tmp_path, replacement, expected):
    errors = errors_for(tmp_path, MINIMAL.replace(BIGMAC_READY, replacement))
    assert any(expected in e for e in errors), errors


@pytest.mark.parametrize("command", [
    "sleep 60",
    "/bin/sleep 60",
    "env FOO=1 timeout 5 sleep 1",
    "sh -c 'sleep 5 && demo status'",
    "python3 -c 'import time; time.sleep(60)'",
    "python3 -c 'from time import sleep; sleep(60)'",
    "nc -z localhost 6767",
    "/usr/bin/ncat -z localhost 6767",
    "lsof -i :6767",
    "lsof -nP -iTCP:7263 -sTCP:LISTEN",
    "ss -ltn",
    "netstat -an | grep 7263",
    "curl -s http://127.0.0.1:7263/",
    "wget -qO- http://127.0.0.1:7263/",
    "bash -c '</dev/tcp/127.0.0.1/7263'",
    "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", 7263))'",
    "demo status && socat - TCP:127.0.0.1:7263",
])
def test_readiness_refuses_port_probes_and_sleeps(tmp_path, command):
    errors = errors_for(tmp_path, with_bigmac_ready(command))
    assert any("not a port probe, HTTP poke or sleep" in e for e in errors), errors


def test_readiness_refuses_a_log_command_that_sleeps_and_an_unparsable_command(tmp_path):
    log = 'readiness = { kind = "log", log = "sleep 60; journalctl -u demo", log_pattern = "ready", timeout_s = 120 }'
    log_sleep = MINIMAL.replace(VPS_READY, log)
    assert any("not a port probe" in e for e in errors_for(tmp_path, log_sleep))
    assert any("does not parse" in e for e in errors_for(tmp_path, with_bigmac_ready("demo 'unterminated")))


@pytest.mark.parametrize("command", ["demo status --ready", "paseo ls -g --background --json --home ~/.paseo",
                                     "python3 -I -B kit/wait_ready.py --paseo-home \"$DATA_ROOT\""])
def test_readiness_accepts_the_service_own_signal(tmp_path, command):
    assert errors_for(tmp_path, with_bigmac_ready(command)) == []


def test_a_service_host_needs_a_command_wait_that_fails_on_restart(tmp_path):
    assert errors_for(tmp_path, WITH_SERVICE) == []
    log_wait = WITH_SERVICE.replace(VPS_READY, LOG_READY)
    assert any("fail_on_restart = true" in e for e in errors_for(tmp_path, log_wait))
    no_restart = WITH_SERVICE.replace(", fail_on_restart = true", "", 1)
    assert any("fail_on_restart = true" in e for e in errors_for(tmp_path, no_restart))


def test_paseo_example_waits_for_a_new_supervisor_against_a_pre_activation_capture():
    """FLEET rev 38: `--capture` as the service user just before activation, `--before FILE` for the wait."""
    text = EXAMPLE.read_text()
    assert "6d324abab0aaeb3da090b6c8da43d12ee8541519841d9adc6441e6e5edfce617" in text and "rev 38" in text
    hosts = {h["name"]: h for h in rc.load(EXAMPLE)["hosts"]}
    for name in ("vps-hub", "dann"):
        ready = hosts[name]["readiness"]
        assert ready["kind"] == "command" and "fork10_wait_ready.py" in ready["run"], name
        assert (ready["timeout_s"], ready["poll_s"], ready["warn_s"]) == (300, 5, 120), name
        assert ready["fail_on_restart"] is True, name
        for capture, wait in (("capture", "run"), ("rollback_capture", "rollback_run")):
            words = rc.command_words(ready[capture])
            record = rc.redirect_target(words)
            assert "--capture" in words and "--before" not in words and record, (name, capture)
            assert ["--before", record] == words_after(rc.command_words(ready[wait]), "--before", 2), (name, wait)
        records = {rc.redirect_target(rc.command_words(ready[key])) for key in ("capture", "rollback_capture")}
        assert len(records) == 2, name  # separate files for the rollout and the rollback
    for name in ("mac", "bigmac"):
        ready = hosts[name]["readiness"]
        assert ready["timeout_s"] == 300 and ready["fail_on_restart"] is True, name
        assert (ready["poll_s"], ready["warn_s"]) == (5, 120), name
        assert "--capture" in ready["capture"] and "--before" in ready["run"], name


def words_after(words: list[str], marker: str, count: int) -> list[str]:
    start = words.index(marker)
    return words[start:start + count]


def test_a_service_host_without_the_pre_activation_capture_is_refused(tmp_path):
    assert errors_for(tmp_path, WITH_SERVICE) == []
    for key in CAPTURE:
        errors = errors_for(tmp_path, WITH_SERVICE.replace(CAPTURE_FIELDS, capture_fields((key,))))
        assert any(f"missing `{key}`" in e for e in errors), (key, errors)


@pytest.mark.parametrize("old, new, expected", [
    # the wait does not read the capture, or only writes to it
    ("""run = 'demo-wait --unit vps --before "$RUN/before.json"'""", """run = 'demo-wait --unit vps'""",
     "`run` must read the file"),
    ("""run = 'demo-wait --unit vps --before "$RUN/before.json"'""",
     """run = 'demo-wait --unit vps > "$RUN/before.json"'""", "`run` must read the file"),
    # the capture writes no file, or the rollback reuses the rollout's file
    ("""capture = 'demo-wait --capture > "$RUN/before.json"'""", """capture = 'demo-wait --capture'""",
     "`capture` must write the pre-activation record to a file"),
    ("""rollback_capture = 'demo-wait --capture > "$RUN/rollback-before.json"', """
     """rollback_run = 'demo-wait --before "$RUN/rollback-before.json"'""",
     """rollback_capture = 'demo-wait --capture > "$RUN/before.json"', """
     """rollback_run = 'demo-wait --before "$RUN/before.json"'""", "need separate files"),
    ("""rollback_capture = 'demo-wait --capture > "$RUN/rollback-before.json"', """
     """rollback_run = 'demo-wait --before "$RUN/rollback-before.json"'""",
     """rollback_capture = 'demo-wait --capture > "$RUN/./before.json"', """
     """rollback_run = 'demo-wait --before "$RUN/./before.json"'""", "need separate files"),
    ("""rollback_capture = 'demo-wait --capture > "$RUN/rollback-before.json"', """
     """rollback_run = 'demo-wait --before "$RUN/rollback-before.json"'""",
     """rollback_capture = 'demo-wait --capture > "${RUN}/sub/../before.json"', """
     """rollback_run = 'demo-wait --before "${RUN}/sub/../before.json"'""", "need separate files"),
    # the rollback wait does not read its own capture
    ("""rollback_run = 'demo-wait --before "$RUN/rollback-before.json"'""", """rollback_run = 'demo-wait --before x'""",
     "`rollback_run` must read the file"),
])
def test_the_wait_must_read_the_file_its_capture_wrote(tmp_path, old, new, expected):
    errors = errors_for(tmp_path, WITH_SERVICE.replace(old, new, 1))
    assert any(expected in e for e in errors), (new, errors)


def test_norm_target_keeps_braced_and_bare_variable_prefixes_distinct(tmp_path):
    assert rc._norm_target("${NAME}x/before.json") != rc._norm_target("$NAMEx/before.json")
    assert rc._norm_target("$RUN/./before.json") == rc._norm_target("${RUN}/sub/../before.json")
    text = WITH_SERVICE.replace(
        """capture = 'demo-wait --capture > "$RUN/before.json"', """
        """rollback_capture = 'demo-wait --capture > "$RUN/rollback-before.json"', """
        """rollback_run = 'demo-wait --before "$RUN/rollback-before.json"'""",
        """capture = 'demo-wait --capture > "${NAME}x/before.json"', """
        """rollback_capture = 'demo-wait --capture > "$NAMEx/before.json"', """
        """rollback_run = 'demo-wait --before "$NAMEx/before.json"'""",
        1,
    ).replace(
        """run = 'demo-wait --unit vps --before "$RUN/before.json"'""",
        """run = 'demo-wait --unit vps --before "${NAME}x/before.json"'""",
        1,
    )
    assert errors_for(tmp_path, text) == []


def test_every_activated_host_needs_restart_evidence_not_only_service_hosts(tmp_path):
    plain = MINIMAL.replace(BIGMAC_READY, 'readiness = { kind = "command", run = "demo status --ready", '
                                          'timeout_s = 120 }')
    assert any("activates it" in e and "'bigmac'" in e for e in errors_for(tmp_path, plain))
    log = MINIMAL.replace(VPS_READY, LOG_READY)
    assert any("activates it" in e and "'vps'" in e for e in errors_for(tmp_path, log))
    skipped = MINIMAL + '\n[[hosts]]\nname = "old"\nplatform = "solaris"\nrole = "local"\norder = 9\nskip = "none"\n'
    assert errors_for(tmp_path, skipped) == []


def test_capture_fields_need_fail_on_restart_and_a_command_wait(tmp_path):
    text = MINIMAL.replace("timeout_s = 120, fail_on_restart = true, capture", "timeout_s = 120, capture", 1)
    assert any("belong with fail_on_restart = true" in e for e in errors_for(tmp_path, text))
    text = MINIMAL.replace(VPS_READY, 'readiness = { kind = "log", log = "journalctl -u demo", log_pattern = "ready", '
                                      f'timeout_s = 120, fail_on_restart = true, {CAPTURE_FIELDS} }}')
    assert any("fail_on_restart = true needs kind" in e for e in errors_for(tmp_path, text))


@pytest.mark.parametrize("key", ["capture", "rollback_capture", "rollback_run"])
def test_the_capture_commands_are_held_to_the_readiness_denylist(tmp_path, key):
    text = WITH_SERVICE.replace(f"{key} = 'demo-wait", f"{key} = 'sleep 5 && demo-wait", 1)
    assert any(f"`{key}`" in e and "not a port probe" in e for e in errors_for(tmp_path, text))
    text = WITH_SERVICE.replace(f"{key} = 'demo-wait", f"{key} = '<kit>/demo-wait", 1)
    assert any(f"`{key}`" in e and "<placeholder>" in e for e in errors_for(tmp_path, text))


def test_paseo_example_verify_never_quits_or_stops_anything():
    checks = rc.load(EXAMPLE)["checks"]
    for check in checks:
        if check["phase"] in rc.READ_ONLY_PHASES:
            text = f"{check.get('run', '')} {check.get('describe', '')}".lower()
            assert "quit the" not in text and "restart" not in text, check["id"]
    quit_check = next(c for c in checks if c["id"] == "mac-updater-online-quit")
    assert quit_check["mutates"] is True and quit_check["approval"] == "fresh-dialog"
    assert quit_check["phase"] not in rc.READ_ONLY_PHASES


@pytest.mark.parametrize("phase", ["baseline", "drain", "verify"])
def test_every_read_only_phase_refuses_a_mutating_check(tmp_path, phase):
    text = MINIMAL + f'\n[[checks]]\nid = "x"\nphase = "{phase}"\nhosts = ["vps"]\nmutates = true\n' \
        'approval = "fresh-dialog"\ndescribe = "change something"\non_fail = "hold"\n'
    assert any(f"a {phase} check must be read-only" in e for e in errors_for(tmp_path, text))


@pytest.mark.parametrize("command", ["systemctl restart demo.service", "/bin/launchctl kickstart -k gui/1/demo",
                                     "osascript -e 'quit app \"Paseo\"'", "pkill -f demo", "kill 1234",
                                     "sudo systemctl stop demo.service"])
def test_a_verify_run_that_stops_or_quits_is_refused(tmp_path, command):
    text = MINIMAL.replace('run = "demo verify"', f"run = {json.dumps(command)}")
    assert any("stops, starts, kills or quits" in e for e in errors_for(tmp_path, text))


@pytest.mark.parametrize("run, expected", [
    ('CS stop|snapshot --run-dir \\"$RUN\\" --apply', "pipes an --apply"),
    ('CS rollback --run-dir \\"$RUN\\" --apply |& tee \\"$RUN/log\\"', "pipes an --apply"),
    ('CS rollback --run-dir \\"$RUN\\" [--apply]', "pseudo-syntax"),
])
def test_run_is_one_exact_command(tmp_path, run, expected):
    text = MINIMAL.replace('describe = "restore the snapshot"', f'run = "{run}"')
    assert any(expected in e for e in errors_for(tmp_path, text))


def test_apply_without_mutates_and_approval_without_mutates_are_refused(tmp_path):
    text = MINIMAL.replace('run = "demo verify"', 'run = "demo swap --apply"')
    assert any("passes --apply" in e for e in errors_for(tmp_path, text))
    text = MINIMAL.replace('run = "demo verify"', 'run = "demo verify"\napproval = "fresh-dialog"')
    assert any("`approval` without mutates" in e for e in errors_for(tmp_path, text))


@pytest.mark.parametrize("old, new, key", [
    ('mutates = true\napproval = "fresh-dialog"', 'mutate = true\napproval = "fresh-dialog"', "mutate"),
    ("offline_window = true", "offline_window = true\noffline-window = true", "offline-window"),
    ('run = "demo verify"', 'run = "demo verify"\noffline_ony = true', "offline_ony"),
    ("schema = 1", "schema = 1\nhook = 1", "hook"),
    ("auto_lift = true", "auto_lift = true\nautolift = false", "autolift"),
    ('base = "~/.local/state/demo-rollout"', 'base = "~/x"\nbsae = "~/y"', "bsae"),
    ("max_age_minutes = 15", "max_age_minutes = 15\nmax_age = 99", "max_age"),
    ('apply = "fresh-dialog"', 'apply = "fresh-dialog"\nconsole = "none"', "console"),
    ("fail_on_restart = true, capture = 'demo-wait --capture > \"$RUN/before.json\"'",
     "fail_on_restart = true, failonrestart = true, capture = 'demo-wait --capture > \"$RUN/before.json\"'",
     "failonrestart"),
    ('describe = "CI green on the exact SHA"', 'describe = "CI"\nstatus = "done"', "status"),
])
def test_unknown_keys_are_refused(tmp_path, old, new, key):
    errors = errors_for(tmp_path, MINIMAL.replace(old, new, 1))
    assert any(f"unknown key `{key}`" in e for e in errors), errors


def test_typo_mutate_in_verify_no_longer_passes(tmp_path):
    text = MINIMAL.replace('run = "demo verify"', 'run = "demo verify"\nmutate = true')
    errors = errors_for(tmp_path, text)
    assert any("unknown key `mutate` (did you mean `mutates`?)" in e for e in errors), errors


def test_unknown_key_in_allow_and_order_is_refused(tmp_path):
    allow = ALLOW.replace("terminated_by_restart = true", "terminated_by_restart = true\nscope = \"forever\"")
    assert any("unknown key `scope`" in e for e in errors_for(tmp_path, with_allow(WITH_SERVICE, allow)))
    text = MINIMAL + '\n[order]\nexception = "x"\nruling = "y"\nreason = "z"\n'
    assert any("unknown key `reason`" in e for e in errors_for(tmp_path, text))


NO_OFFLINE = MINIMAL.replace('offline_window = true\noffline_recovery = "keep the app open and ask the lead"\n', "")


@pytest.mark.parametrize("console, ok", [("none", False), ("offline-hosts", False), ("all", True)])
def test_the_operator_mac_always_needs_console_confirmation(tmp_path, console, ok):
    text = NO_OFFLINE.replace('console_confirmation = "offline-hosts"', f'console_confirmation = "{console}"')
    errors = errors_for(tmp_path, text)
    assert ok == (not any("operator-mac host needs operator console confirmation" in e for e in errors)), errors
    assert ok == (errors == [])


def test_a_local_host_needs_console_confirmation_and_ranks_after_remote(tmp_path):
    local = '\n[[hosts]]\nname = "mac"\nplatform = "macos"\nrole = "local"\norder = {order}\n' \
        'data_root = "~/.demo"\nrollback_copy = "copy"\n' + BIGMAC_READY + '\n'
    base = MINIMAL.replace('order = 2\ndata_root = "~/.demo"', 'order = 5\ndata_root = "~/.demo"')
    errors = errors_for(tmp_path, base + local.replace("{order}", "3"))
    assert any("local host needs operator console confirmation" in e for e in errors), errors
    offline = local + 'offline_window = true\noffline_recovery = "ask the lead"\n'
    assert errors_for(tmp_path, base + offline.replace("{order}", "3")) == []
    errors = errors_for(tmp_path, base + offline.replace("{order}", "0"))
    assert any("mac (local) runs before vps (remote)" in e for e in errors), errors


def test_operator_message_needs_operator_channels(tmp_path):
    text = MINIMAL.replace('override = "dialog"', 'override = "operator-message"')
    assert any("`operator_channels` must name" in e for e in errors_for(tmp_path, text))
    peer = text.replace('secrets = ["DEMO_DEPLOY_TOKEN"]',
                        'secrets = ["DEMO_DEPLOY_TOKEN"]\noperator_channels = ["agent-message"]')
    assert any("peer agent's message never authenticates" in e for e in errors_for(tmp_path, peer))
    card = text.replace('secrets = ["DEMO_DEPLOY_TOKEN"]',
                        'secrets = ["DEMO_DEPLOY_TOKEN"]\noperator_channels = ["question-card"]')
    assert errors_for(tmp_path, card) == []
    approval = MINIMAL.replace('approval = "fresh-dialog"', 'approval = "operator-message"')
    assert any("`operator_channels` must name" in e for e in errors_for(tmp_path, approval))


def test_a_host_quiet_override_alone_needs_operator_channels(tmp_path):
    """Only a host's `quiet_override = "operator-message"` uses the channel here: it must still need one."""
    only_host = MINIMAL.replace('role = "remote"', 'role = "remote"\nquiet_override = "operator-message"', 1)
    assert 'override = "operator-message"' not in only_host.replace("quiet_override", "")
    assert 'apply = "operator-message"' not in only_host
    assert any("`operator_channels` must name" in e for e in errors_for(tmp_path, only_host))
    declared = only_host.replace('secrets = ["DEMO_DEPLOY_TOKEN"]',
                                 'secrets = ["DEMO_DEPLOY_TOKEN"]\noperator_channels = ["question-card"]')
    assert errors_for(tmp_path, declared) == []


def test_the_hermes_telegram_channel_is_not_an_operator_channel(tmp_path):
    """The lead reads a Hermes message only through the Hermes peer, so nothing independent confirms it."""
    text = MINIMAL.replace('override = "dialog"', 'override = "operator-message"').replace(
        'secrets = ["DEMO_DEPLOY_TOKEN"]', 'secrets = ["DEMO_DEPLOY_TOKEN"]\noperator_channels = ["operator-hermes"]')
    errors = errors_for(tmp_path, text)
    assert any("notification only" in e and "Hermes peer" in e for e in errors), errors
    assert "operator-hermes" not in rc.OPERATOR_CHANNELS


def test_paseo_example_operator_channels_are_operator_only():
    approvals = rc.load(EXAMPLE)["approvals"]
    assert approvals["operator_channels"] == ["question-card"]
    assert set(approvals["operator_channels"]) <= set(rc.OPERATOR_CHANNELS)


@pytest.mark.parametrize("change", [
    ('hosts = ["vps"]', 'hosts = ["any"]'),
    ('hosts = ["vps"]', 'hosts = ["ALL"]'),
    ('process = "codex app-server"', 'process = "codex.+"'),
    ('process = "codex app-server"', 'process = "^codex"'),
    ('process = "codex app-server"', 'process = "codex app-server\\\\b"'),
    ('parent = "plugin-process.js"', 'parent = "plugin-process.js|node"'),
    ('unit = "demo.service"', 'unit = "demo.(service)"'),
    ('conditions = ["idle", "no agent id"]', 'conditions = ["*", "no agent id"]'),
    ('conditions = ["idle", "no agent id"]', 'conditions = ["idle", "any"]'),
])
def test_quiet_allow_refuses_wildcards_and_patterns(tmp_path, change):
    errors = errors_for(tmp_path, with_allow(WITH_SERVICE, ALLOW.replace(*change)))
    assert any("wildcards and patterns are not allowed" in e for e in errors), errors


def test_quiet_allow_ids_are_unique_and_expires_is_a_date(tmp_path):
    errors = errors_for(tmp_path, with_allow(WITH_SERVICE, ALLOW + ALLOW))
    assert any("quiet.allow[1]: duplicate id" in e for e in errors), errors
    dated = ALLOW.replace("terminated_by_restart = true", "terminated_by_restart = true\nexpires = 2027-01-31")
    assert errors_for(tmp_path, with_allow(WITH_SERVICE, dated)) == []
    vague = ALLOW.replace("terminated_by_restart = true", 'terminated_by_restart = true\nexpires = "soon"')
    assert any("`expires`" in e for e in errors_for(tmp_path, with_allow(WITH_SERVICE, vague)))


def test_quiet_allow_hosts_that_are_not_strings_do_not_crash(tmp_path):
    errors = errors_for(tmp_path, with_allow(WITH_SERVICE, ALLOW.replace('hosts = ["vps"]', "hosts = [{a = 1}]")))
    assert any("`hosts` must be a list of non-empty strings" in e for e in errors), errors


@pytest.mark.parametrize("listing", ['["env", "paseo", "ls", "-g", "--json"]',
                                     '["sh", "-c", "paseo ls -g --json"]',
                                     '["/usr/local/bin/paseo", "ls", "-g", "--json"]'])
def test_a_wrapped_paseo_listing_still_needs_background(tmp_path, listing):
    text = MINIMAL.replace('listing = ["paseo", "ls", "-g", "--background", "--json"]', f"listing = {listing}")
    assert any("--background" in e for e in errors_for(tmp_path, text))


TOKEN = "ghp_" + "A" * 36


@pytest.mark.parametrize("old, new", [
    ('name = "vps"', f'name = "{TOKEN}"'),
    ('id = "verify"', f'id = "{TOKEN}"'),
    ('base = "~/.local/state/demo-rollout"', f'base = "~/x"\n{TOKEN} = "y"'),
    ("schema = 1", f'schema = 1\n{TOKEN} = "y"'),
])
def test_a_credential_in_a_name_or_key_is_never_echoed(tmp_path, old, new):
    code, result = run_json("--repo", str(write(tmp_path, MINIMAL.replace(old, new, 1)).parent.parent))
    assert code == 1
    assert result["order"] == []
    assert any("looks like a credential" in e for e in result["errors"])
    assert TOKEN not in json.dumps(result)


def test_invalid_utf8_and_deep_nesting_are_exit_2_with_json(tmp_path):
    path = write(tmp_path, "")
    path.write_bytes(b'schema = 1\nproject = "\xff\xfe"\n')
    code, result = run_json("--repo", str(tmp_path))
    assert code == 2 and result["ok"] is False
    path.write_text("x = " + "[" * 5000 + "]" * 5000 + "\n")
    code, result = run_json("--repo", str(tmp_path))
    assert code == 2 and result["ok"] is False


def test_main_survives_without_a_docstring(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "__doc__", None)
    assert rc.main(["--repo", str(write(tmp_path, MINIMAL).parent.parent)]) == 0


def test_service_without_kill_mode_is_refused(tmp_path):
    errors = errors_for(tmp_path, WITH_SERVICE.replace('kill_mode = "control-group"\n', ""))
    assert any("kill_mode" in e for e in errors)


def test_paseo_example_allow_is_exactly_the_ruling():
    data = rc.load(EXAMPLE)
    (allow,) = data["quiet"]["allow"]
    assert set(allow) == {"id", "hosts", "process", "parent", "unit", "conditions", "terminated_by_restart",
                          "ruling"}
    assert allow["hosts"] == ["vps-hub", "dann"]
    assert allow["process"] == "codex app-server"
    assert allow["unit"] == "paseo.service" and allow["parent"] == "plugin-process.js"
    assert allow["conditions"] == ["idle", "no open rollout JSONL",
                                   "no Paseo agent or session id in its environment", "socket stdio, no tty"]
    assert allow["terminated_by_restart"] is True
    assert "2026-12-05T22:21:26Z" in allow["ruling"] and "9989e1d7-833d-47d1-91c9-154ea4c9060b" in allow["ruling"]


def test_docs_full_example_is_valid(tmp_path):
    doc = (ROOT / "docs/rollout.md").read_text()
    blocks = doc.split("```toml\n")
    assert len(blocks) == 2, "docs/rollout.md has exactly one toml example"
    code, result = run_json("--repo", str(write(tmp_path, blocks[1].split("```", 1)[0]).parent.parent))
    assert code == 0, result
    assert result["order"] == ["vps", "bigmac"]


def test_validate_never_runs_a_check_command(tmp_path, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("the validator must not run commands")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    report, order = rc.validate(rc.load(EXAMPLE))
    assert not report.errors and order[-1] == "bigmac"


def test_text_output_names_the_order(tmp_path, capsys):
    assert rc.main(["--repo", str(write(tmp_path, MINIMAL).parent.parent)]) == 0
    assert "vps -> bigmac" in capsys.readouterr().out


@pytest.mark.parametrize("command", [
    "paseo daemon stop", "paseo daemon restart --home ~/.paseo", "/opt/homebrew/bin/paseo daemon start",
    "brew services restart paseo", "brew services stop paseo",
    "docker restart paseo", "podman stop paseo", "docker compose down", "kubectl delete pod paseo",
    "launchctl stop gui/501/demo", "launchctl kill 9 gui/501/demo", "launchctl bootout gui/501/demo",
    "systemctl stop demo.service", "systemctl restart demo.service", "sudo systemctl mask demo.service",
    "networksetup -setairportpower en0 off", "tailscale down", "ifconfig en0 down", "nmcli radio wifi off",
    "ip link set eth0 down", "rm -rf ~/.paseo", "rm -fr ~/.paseo", "rm -r ~/.paseo", "rm --recursive ~/.paseo",
    "sh -c 'paseo daemon stop'",
])
def test_a_read_only_check_refuses_daemon_container_network_and_removal_commands(tmp_path, command):
    for phase_run in ('run = "demo verify"', 'run = "demo baseline"', 'run = "demo drain"'):
        text = MINIMAL.replace(phase_run, f"run = {json.dumps(command)}")
        assert any("stops, starts, kills or quits" in e for e in errors_for(tmp_path, text)), (phase_run, command)


@pytest.mark.parametrize("command", [
    "paseo ls -g --background --json", "paseo daemon status", "brew services list", "docker ps", "docker inspect paseo",
    "launchctl list", "systemctl show demo.service -p KillMode", "networksetup -getairportpower en0",
    "tailscale status", "ifconfig en0", "rm demo.tmp", "kubectl get pods",
])
def test_a_read_only_check_still_allows_read_only_commands(tmp_path, command):
    text = MINIMAL.replace('run = "demo verify"', f"run = {json.dumps(command)}")
    assert errors_for(tmp_path, text) == []


@pytest.mark.parametrize("command", [
    "ping -c 60 127.0.0.1", "ping6 ::1", "http :7263", "https example.test/ready", "xh :7263",
    "python3 -c \"import requests; requests.get('http://127.0.0.1:7263')\"",
    "python3 -c \"requests.get('http://127.0.0.1:7263')\"",
    "python3 -c \"from requests import get; get('http://127.0.0.1:7263')\"",
    "python3 -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:7263')\"",
    "python3 -c \"__import__('time').sleep(60)\"",
    "nc.openbsd -z 127.0.0.1 7263", "/usr/bin/ncat 127.0.0.1 7263", "netcat.traditional 127.0.0.1 7263",
    "node -e \"require('net').connect(7263)\"", "node -e \"net.connect(7263)\"",
    "ruby -rsocket -e 'TCPSocket.new(\"127.0.0.1\", 7263)'", "perl -MIO::Socket::INET -e 1",
    "timeout 60 tail -f /dev/null", "bash -c 'read -t 60 < /dev/zero'",
])
def test_readiness_denylist_covers_more_pings_http_clients_and_socket_one_liners(tmp_path, command):
    errors = errors_for(tmp_path, with_bigmac_ready(command))
    assert any("not a port probe, HTTP poke or sleep" in e for e in errors), (command, errors)


@pytest.mark.parametrize("command", [
    "demo-wait --control ~/.paseo/socket.json",
    "demo-wait --sock /run/paseo/socket.sock",
    "demo-wait --socket-path /run/demo/control.socket",
    "demo-wait --home ~/.paseo --server-id-file ~/.paseo/server-id",
])
def test_readiness_does_not_refuse_a_plain_socket_path_argument(tmp_path, command):
    assert errors_for(tmp_path, with_bigmac_ready(command)) == []


@pytest.mark.parametrize("run", [
    'python3 -I -B <kit>/fork10_wait_ready.py --paseo-home "$DATA_ROOT"',
    "python3 -I -B x.py --worktree <tested-source>",
    'demo <input >output',
    'demo --root <data-root>/x',
])
def test_a_run_with_a_placeholder_is_refused_and_a_variable_is_accepted(tmp_path, run):
    text = MINIMAL.replace('run = "demo verify"', f"run = {json.dumps(run)}")
    if "<input" in run:  # a real redirection has no `<name>` placeholder shape: `<input >` is not one
        assert not any("<placeholder>" in e for e in errors_for(tmp_path, text))
        return
    assert any("<placeholder>" in e and "$KIT" in e for e in errors_for(tmp_path, text)), run
    ready = with_bigmac_ready(run)
    assert any("<placeholder>" in e for e in errors_for(tmp_path, ready))


def test_a_run_with_an_environment_variable_is_accepted(tmp_path):
    text = MINIMAL.replace('run = "demo verify"', 'run = "python3 -I -B \\"$KIT\\"/check.py --out \\"$RUN/x.json\\" 2>&1"')
    assert errors_for(tmp_path, text) == []


def _join(*parts: str) -> str:
    return "".join(parts)


_FAKE_SEC = _join("Zr9x", "Qp2L", "m7Vb", "4Nk")
_FAKE_PW = _join("HuNt", "3r2!", "sEcR", "3t")


def test_load_rejects_symlink_hook_file(tmp_path):
    target = tmp_path / "real.toml"
    target.write_text(MINIMAL)
    link = tmp_path / ".ade" / "rollout.toml"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target)
    code_repo, result_repo = run_json("--repo", str(tmp_path))
    assert code_repo == 2 and result_repo["ok"] is False
    code_file, result_file = run_json("--file", str(link))
    assert code_file == 2 and result_file["ok"] is False


def test_repo_mode_rejects_symlinked_ade_dir(tmp_path):
    real_dir = tmp_path / "real_ade"
    real_dir.mkdir()
    (real_dir / "rollout.toml").write_text(MINIMAL)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".ade").symlink_to(real_dir)
    code, result = run_json("--repo", str(repo))
    assert code == 2 and result["ok"] is False


def test_load_rejects_directory_and_fifo(tmp_path):
    ade_dir = tmp_path / ".ade"
    ade_dir.mkdir()
    code_dir, result_dir = run_json("--file", str(ade_dir))
    assert code_dir == 2 and result_dir["ok"] is False
    fifo = ade_dir / "rollout.toml"
    os.mkfifo(fifo)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin/ade-rollout-check"), "--repo", str(tmp_path), "--json"],
        capture_output=True, text=True, check=False, timeout=5,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["ok"] is False


def test_load_rejects_oversized_hook_file(tmp_path):
    path = write(tmp_path, MINIMAL + "\n# " + "a" * (rc.MAX_TOML_BYTES + 16) + "\n")
    code, result = run_json("--file", str(path))
    assert code == 2 and result["ok"] is False


def test_load_closes_fd_cleanly_on_error(tmp_path, monkeypatch):
    bad = write(tmp_path, "schema = [\n")
    opened: list[int] = []
    closed: list[int] = []
    real_open = os.open
    real_close = os.close

    def track_open(*args, **kwargs):
        fd = real_open(*args, **kwargs)
        opened.append(fd)
        return fd

    def track_close(fd):
        closed.append(fd)
        return real_close(fd)

    monkeypatch.setattr(os, "open", track_open)
    monkeypatch.setattr(os, "close", track_close)
    with pytest.raises(rc.tomllib.TOMLDecodeError):
        rc.load(bad)
    assert opened and opened == closed


@pytest.mark.parametrize("raw_val", ["nan", "+nan", "-nan", "inf", "+inf", "-inf"])
def test_non_finite_toml_floats_rejected(tmp_path, raw_val):
    text = MINIMAL.replace("timeout_s = 120", f"timeout_s = {raw_val}", 1)
    code, result = run_json("--repo", str(write(tmp_path, text).parent.parent))
    assert code == 2 and result["ok"] is False


def test_validate_rejects_non_finite_and_bad_roots():
    for bad in ("not-a-dict", {"x": float("nan")}, {"x": float("inf")}, {1: "a"}, {"k\x00": "v"}):
        report, order = rc.validate(bad)
        assert report.errors and order == []


def test_validate_rejects_bool_and_float_schema(tmp_path):
    assert any("`schema`" in e for e in errors_for(tmp_path, MINIMAL.replace("schema = 1", "schema = true")))
    assert any("`schema`" in e for e in errors_for(tmp_path, MINIMAL.replace("schema = 1", "schema = 1.0")))


def test_deep_nesting_in_validate_and_strings_does_not_recurse():
    nested: dict = {"leaf": "ok"}
    for _ in range(rc.MAX_TOML_DEPTH + 10):
        nested = {"child": nested}
    report, order = rc.validate(nested)
    assert any("nesting exceeds" in e for e in report.errors)
    assert order == []
    assert isinstance(rc._strings(nested), list)


def test_command_words_bounds_size_tokens_and_nul():
    assert rc.command_words("echo a\x00b") is None
    assert rc.command_words("echo " + "a" * rc.MAX_COMMAND_CHARS) is None
    assert rc.command_words(" ".join(["a"] * (rc.MAX_COMMAND_TOKENS + 5))) is None


def test_key_name_rejects_trailing_newline(tmp_path):
    text = MINIMAL.replace('secrets = ["DEMO_DEPLOY_TOKEN"]', 'secrets = ["DEMO_DEPLOY_TOKEN\\n"]')
    assert any("key names only" in e for e in errors_for(tmp_path, text))


def test_null_bytes_rejected_in_text_fields():
    base = rc.load(EXAMPLE)
    base["project"] = "demo\x00name"
    report, _ = rc.validate(base)
    assert any("`project` must be a non-empty string" in e for e in report.errors)
    base = rc.load(EXAMPLE)
    base["hosts"][0]["skip"] = "reason\x00bad"
    report, _ = rc.validate(base)
    assert any("`skip` must be a non-empty reason" in e for e in report.errors)
    base = rc.load(EXAMPLE)
    base["quiet"]["listing"] = ["paseo", "ls\x00bad", "--background"]
    report, _ = rc.validate(base)
    assert any("`listing` must be a list of non-empty strings" in e for e in report.errors)


def test_not_ready_tail_regex_is_linear():
    payload = "tail -" + "f" * 50000
    t0 = time.perf_counter()
    assert rc.NOT_READY_TEXT.search(payload) is None
    assert time.perf_counter() - t0 < 0.05


def test_duplicate_none_ids_do_not_emit_spurious_duplicate_errors():
    data = rc.load(EXAMPLE)
    data["hold"]["conditions"] = [{"describe": "one"}, {"describe": "two"}]
    data["hosts"] = [{"platform": "linux", "role": "remote"}, {"platform": "linux", "role": "remote"}]
    data["checks"] = [
        {"phase": "baseline", "on_fail": "hold", "describe": "a", "platforms": ["linux"]},
        {"phase": "baseline", "on_fail": "hold", "describe": "b", "platforms": ["linux"]},
    ]
    report, _ = rc.validate(data)
    assert not any("duplicate" in e for e in report.errors), report.errors


@pytest.mark.parametrize("secret", [
    _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz12"),
    _join("gl", "pat-", "AbCdEf1234567890xyZ_"),
    _join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
    _join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"),
    _join("AGE-SECRET-", "KEY-1", "q" * 25),
    _join("-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"),
    _join("Private-", "MAC: ", "ef" * 32),
    _join("MI", "IE", "A" * 76),
    _join("htt", "ps://discord.com/api/webhooks/123456/", _FAKE_SEC),
    _join("htt", "ps://hooks.slack-gov.com/services/T1/B2/", _FAKE_SEC),
    _join("PuTTY-User-Key-File-3: ssh-ed25519\\nPublic-Lines: 1\\nAAAA\\nPrivate-Lines: 1\\n", _FAKE_SEC, "\\nPrivate-", "MAC: ", "ab" * 32),
    _join("foo\\nPrivate-", "MAC: ", "ab" * 32),
    _join("MC4", "CAQAw", "B" * 56),
    _join("MHc", "CAQEE", "I", "F" * 64),
    _join("htt", "ps://contoso.webhook.office.com/webhookb2/11111111-2222-3333-4444-555555555555@66666666-7777-8888-9999-000000000000/IncomingWebhook/", _FAKE_SEC, "/aaaaaaaa"),
    _join("htt", "ps://api.telegram.org/bot123456789:AA", _FAKE_SEC, "/sendMessage"),
    _join("bot123456789:AA", _FAKE_SEC),
])
def test_expanded_secret_shapes_refused_and_never_echoed(tmp_path, secret):
    text = MINIMAL.replace('run = "demo verify"', f'run = "demo verify --arg {secret}"')
    code, result = run_json("--repo", str(write(tmp_path, text).parent.parent))
    assert code == 1
    assert any("looks like a credential" in e for e in result["errors"])
    assert secret not in json.dumps(result)


@pytest.mark.parametrize("flag, bad_path", [
    ("--file", ""),
    ("--repo", "   "),
    ("--file", "a\x07b"),
    ("--file", "~otheruser/rollout.toml"),
    ("--repo", "~otheruser"),
])
def test_cli_rejects_empty_control_and_named_tilde_paths(flag, bad_path):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin/ade-rollout-check"), flag, bad_path],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 2


def test_cli_tilde_validates_home(tmp_path):
    hook = write(tmp_path, MINIMAL)
    assert hook.exists()
    for bad_home in ("", "relative/dir", "/"):
        env = dict(os.environ)
        env["HOME"] = bad_home
        proc = subprocess.run(
            [sys.executable, str(ROOT / "bin/ade-rollout-check"), "--file", "~/.ade/rollout.toml", "--json"],
            capture_output=True, text=True, check=False, env=env,
        )
        assert proc.returncode == 2, bad_home
    good_env = dict(os.environ)
    good_env["HOME"] = str(tmp_path)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin/ade-rollout-check"), "--file", "~/.ade/rollout.toml", "--json"],
        capture_output=True, text=True, check=False, env=good_env,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["ok"] is True


def test_cli_parser_error_is_sanitized(capsys):
    tok = _join("gh", "p_", "Z" * 36)
    code = rc.main([_join("--bogus-", tok)])
    assert code == 2
    err = capsys.readouterr().err
    assert tok not in err
    assert rc.REDACTED in err


def test_keyboard_interrupt_returns_130(tmp_path, monkeypatch):
    def interrupt(_path):
        raise KeyboardInterrupt

    monkeypatch.setattr(rc, "_load_repo_hook", interrupt)
    assert rc.main(["--repo", str(tmp_path)]) == 130


def test_unknown_key_display_is_truncated_and_sanitized(tmp_path):
    data = rc.load(EXAMPLE)
    data["a" * 300] = "v"
    data["bad\x1b[31mkey"] = "v"
    report, _ = rc.validate(data)
    assert any("..." in e and "a" * 200 not in e for e in report.errors)
    assert all("\x1b" not in e for e in report.errors)
    assert tmp_path.exists()


def test_json_output_sanitizes_malicious_file_path(tmp_path, capsys):
    tok = _join("gh", "p_", "Q" * 36)
    bad_file = tmp_path / _join("roll-", tok, ".toml")
    code = rc.main(["--file", str(bad_file), "--json"])
    assert code == 2
    out = capsys.readouterr().out
    assert tok not in out
    assert json.loads(out)["ok"] is False


def test_sanitize_diagnostic_core_webhook_ovh_extra_and_cli_probes():
    s = rc.sanitize_diagnostic
    core = [
        (_join("sk", "-", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6g7H8i9J0k1L2"),
        (_join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz12"), "SyAbCdEfGhIjKlMnOpQrStUvWxYz12"),
        (_join("gl", "pat-", "AbCdEf1234567890xyZ_"), "AbCdEf1234567890xyZ_"),
        (_join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"), "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
        (_join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"), "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"),
        (_join("Coo", "kie: sid=", _FAKE_SEC, "; theme=dark"), _FAKE_SEC),
        (_join("Authori", "zation: Dig", 'est username="alice", response="deadbeef123456"'), "deadbeef123456"),
        (_join("-----BEGIN PGP ", "PRIVATE KEY BLOCK-----\n", _FAKE_SEC, "\n-----END PGP ", "PRIVATE KEY BLOCK-----"), _FAKE_SEC),
        (_join("Private-", "Hash: ", "cd" * 20), "cd" * 20),
        (_join("AGE-SECRET-", "KEY-1", "q" * 25), "q" * 20),
        (_join("age-secret-", "key-1", "z" * 20), "z" * 20),
        (_join("Private-", "Lines: 2\\nAAAA", _FAKE_SEC, "BBBB\\nPrivate-", "MAC: ", "01" * 32), _FAKE_SEC),
        (_join("Private-", "Lines: 2\\nAAAA", _FAKE_SEC, "BBBB\\nPrivate-", "MAC: ", "01" * 32), "01" * 32),
        (_join("MI", "IE", "A" * 76), "A" * 20),
        (_join("htt", "ps://alice%3A", "p%40ss%3A123", "@example.com/api"), "p%40ss"),
        (_join("tok%2F", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("htt", "ps%3A%2F%2Falice%3A", _FAKE_SEC, "%40example.com%2Fapi"), _FAKE_SEC),
        (_join("htt", "ps%253A%252F%252Falice%253A", _FAKE_SEC, "%2540example.com"), _FAKE_SEC),
        (_join("htt", "ps://alice:", _FAKE_SEC, "%2540example.com"), _FAKE_SEC),
        (_join("htt", "ps://alice%253A", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("htt", "ps://alice%3A", _FAKE_SEC, "%2540example.com"), _FAKE_SEC),
    ]
    webhook = [
        (_join("htt", "ps://discord.com/api/webhooks/1/", _FAKE_SEC), _FAKE_SEC),
        (_join("htt", "ps://discord.com/api/webhooks/", "9" * 22, "/", _FAKE_SEC), _FAKE_SEC),
        (_join("htt", "ps://canary.discordapp.com/api/v10/webhooks/123/", _FAKE_SEC), _FAKE_SEC),
        (_join("htt", "ps://hooks.slack.com/services/T1/B2/", _FAKE_SEC), _FAKE_SEC),
        (_join("htt", "ps://hooks.slack-gov.com/services/T0/B0/", _FAKE_SEC), _FAKE_SEC),
    ]
    ovh = [
        (_join("OVH_CONSUMER_", "KEY=", _FAKE_SEC), _FAKE_SEC),
        (_join("htt", "ps://api.example.com/v1?ovh_cons_", "key=", _FAKE_SEC, "&x=1"), _FAKE_SEC),
        (_join("OVH_APP_", "KEY=", _FAKE_SEC), _FAKE_SEC),
        (_join("X-Ovh-", "Consumer: ", _FAKE_SEC), _FAKE_SEC),
        (_join("X-Ovh-", "Application: ", _FAKE_SEC), _FAKE_SEC),
    ]
    extra = [
        (_join("htt", "ps://[redacted]:", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("htt", "ps://[redacted]@", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("htt", "ps://", _FAKE_SEC, ":[redacted]@example.com"), _FAKE_SEC),
        (_join("url=//[redacted]:[redacted] ", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("url=//[redacted]:[redacted] ", _FAKE_SEC), _FAKE_SEC),
        (_join("//=[redacted] ", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("//=[redacted] ", _FAKE_SEC), _FAKE_SEC),
        (_join("///", _FAKE_SEC, "@example.com"), _FAKE_SEC),
        (_join("[redacted]@", _FAKE_SEC), _FAKE_SEC),
        (_join(r'{\"tok', r'en\": \"', _FAKE_SEC, r'\"}'), _FAKE_SEC),
        (_join(r'{\"Authori', r'zation\": \"Bea', r'rer ', _FAKE_SEC, r'\"}'), _FAKE_SEC),
        (_join(r'\"htt', r'ps:\/\/alice\u003a', _FAKE_SEC, r'\u0040example.com\"'), _FAKE_SEC),
        (_join("htt", "ps://example.com/dl?sig=", _FAKE_SEC, "&expires=999"), _FAKE_SEC),
        (_join("authenticated with pass", "word ", _FAKE_SEC), _FAKE_SEC),
        (_join("pass", "word was '", _FAKE_PW, "'"), _FAKE_PW),
    ]
    trail_cli = [
        (_join("cmd --tok", "en ", _FAKE_SEC), _FAKE_SEC),
        (_join("cmd --tok", "en=", _FAKE_SEC), _FAKE_SEC),
        (_join("cmd --pass", "word '", _FAKE_PW, "'"), _FAKE_PW),
        (_join("cmd --api-", "key ", _FAKE_SEC), _FAKE_SEC),
        (_join("cmd --sec", "ret=", _FAKE_SEC), _FAKE_SEC),
        (_join("curl -u alice:", _FAKE_SEC), _FAKE_SEC),
        (_join("curl -s -u ", _FAKE_SEC, " https://example.com"), _FAKE_SEC),
    ]
    for sample, secret in (*core, *webhook, *ovh, *extra, *trail_cli):
        out = s(sample)
        assert secret not in out, (sample, out)
        assert s(out) == out, (sample, out, s(out))


def test_sanitize_diagnostic_ansi_and_preservation_probes():
    s = rc.sanitize_diagnostic
    ansi_cases = [
        ("a\x1b[31mred\x1b[0mb", ("\x1b", "[31m")),
        ("a\x9b31mb", ("\x9b",)),
        ("a\x1b]0;title\x07b", ("\x1b", "\x07", "title")),
        ("a\x1b]8;;https://evil.test\x1b\\link", ("\x1b", "evil.test")),
        ("a\x1bPfoo\x1b\\b", ("\x1b", "foo")),
        ("a\x1b_bar\x1b\\b", ("\x1b", "bar")),
        ("a\x1b^baz\x1b\\b", ("\x1b", "baz")),
        ("a\x1bXqux\x1b\\b", ("\x1b", "qux")),
        ("a\x1b$Bfoo\x1b(Bb", ("\x1b", "$B", "(B")),
        ("a\x1b$(Dfoo\x1b(B", ("\x1b", "$(D")),
        ("a\x0eb\x0fc", ("\x0e", "\x0f")),
        ("a\x8eb\x8fc", ("\x8e", "\x8f")),
        ("a\x1bcb", ("\x1b",)),
        ("a\u200bb", ("\u200b",)),
        ("a\u200cb", ("\u200c",)),
        ("a\u200db", ("\u200d",)),
        ("a\u061cb", ("\u061c",)),
        ("a\u202eb\u202cc", ("\u202e", "\u202c")),
        ("a\u2066b\u2069c", ("\u2066", "\u2069")),
        ("\ufeffabc", ("\ufeff",)),
        ("a\u00adb", ("\u00ad",)),
        ("a\U000e0041b", ("\U000e0041",)),
        ("a\ud800b\udfffc", ("\ud800", "\udfff")),
        ("a\x00b\x07c\x08d", ("\x00", "\x07", "\x08")),
        ("a\r\nb\rc\td", ("\r", "\n", "\t")),
        ("a\x7fb\x85c", ("\x7f", "\x85")),
    ]
    for sample, forbidden in ansi_cases:
        out = s(sample)
        assert not any(tok in out for tok in forbidden), (sample, out)
        assert s(out) == out

    pres_cases = [
        "use hf_helper to download public models",
        "missing bearer token in request header",
        "expected Bearer authentication header",
        "token expired before refresh completed",
        "config token_ttl=3600 seconds",
        "git push -u origin main",
        "https://api.example.com/v1/health?page=2&limit=10",
        "6d324abab0aaeb3da090b6c8da43d12ee8541519841d9adc6441e6e5edfce617",
        "9989e1d7-833d-47d1-91c9-154ea4c9060b",
    ]
    for text in pres_cases:
        assert s(text) == text
        assert s(s(text)) == text


def test_sanitize_diagnostic_linear_timing_and_scaling():
    s = rc.sanitize_diagnostic
    s("warmup")
    for payload in (
        "https://" + "/" * 50000,
        "/" * 50000 + "@example.com",
        "a@" * 25000,
        "a@ " * 16666,
        "https://example.com/" + "a" * 100000,
    ):
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            s(payload)
            samples.append(time.perf_counter() - t0)
        assert statistics.median(samples) < 0.30

    def med(text: str) -> float:
        vals = []
        for _ in range(3):
            t0 = time.perf_counter()
            s(text)
            vals.append(time.perf_counter() - t0)
        return statistics.median(vals)

    for maker in (
        lambda n: "https://" + "/" * n,
        lambda n: "/" * n + "@example.com",
    ):
        t_small = max(med(maker(25000)), 1e-4)
        t_large = med(maker(100000))
        assert t_large / t_small < 10.0, (t_small, t_large)


def test_sanitize_diagnostic_wave2_vectors_and_idempotency():
    s = rc.sanitize_diagnostic
    sec = _FAKE_SEC
    sec2 = _join("Xy8z", "Wr3M", "k6Vc", "9Pj")
    cases = [
        # Core: escaped PPK boundary, Ed25519 DER, SEC1 DER
        (_join("PuTTY-User-Key-File-3: ssh-ed25519\\nPublic-Lines: 1\\nAAAA\\nPrivate-Lines: 1\\n", sec, "\\nPrivate-", "MAC: ", "ab" * 32), (sec, "ab" * 32)),
        (_join("PuTTY-User-Key-File-2: ssh-rsa\\nEncryption: none\\nComment: x\\nPublic-Lines: 2\\nAAAAB3", sec2, "\\nBBBB\\nPrivate-Lines: 2\\nCCCC", sec, "\\nDDDD\\nPrivate-", "MAC: ", "cd" * 32), (sec, "cd" * 32)),
        (_join("PuTTY-User-Key-File-3: ssh-ed25519\\r\\nEncryption: none\\r\\nPublic-Lines: 1\\r\\nAAAA\\r\\nPrivate-Lines: 1\\r\\n", sec, "\\r\\nPrivate-", "MAC: ", "ef" * 32), (sec, "ef" * 32)),
        (_join("foo\\nPrivate-", "MAC: ", "ab" * 32), ("ab" * 32,)),
        (_join("foo\\nPrivate-", "Hash: ", "cd" * 20), ("cd" * 20,)),
        (_join("MC4", "CAQAw", "B" * 56), ("B" * 20,)),
        (_join("MC4", "CAQAw", "BQADBQAD", "D" * 48), ("D" * 20,)),
        (_join("MHc", "CAQEE", "I", "F" * 80), ("F" * 20,)),
        (_join("MHc", "CAQEE", "I", "G" * 48), ("G" * 20,)),
        # Encoded headers, Bearer, Cookie, and side-catch
        (_join("Authori", "zation%3A%20Bea", "rer%20", sec), (sec,)),
        (_join("Authori", "zation%3A+Bea", "rer+", sec), (sec,)),
        (_join("Bea", "rer%20", sec), (sec,)),
        (_join("Authori", "zation%253A%2520Bea", "rer%2520", sec), (sec,)),
        (_join("Bea", "rer%2520", sec), (sec,)),
        (_join("Coo", "kie%3A%20sid%3D", sec), (sec,)),
        (_join("Coo", "kie%3A%20sid=", sec, "%3B%20a=1"), (sec,)),
        (_join("Coo", "kie%253A%2520sid%253D", sec), (sec,)),
        (_join("Authori", "zation%3A%20Bea", "rer%20[REDACTED] ", sec), (sec,)),
        (_join("Authori", "zation%3A%20Bea", "rer%20[redacted]%20", sec), (sec,)),
        (_join("Authori", "zation%253A%2520Bea", "rer%2520[REDACTED] ", sec), (sec,)),
        (_join("Authori", "zation\\u003a\\u0020Bea", "rer\\u0020", sec), (sec,)),
        # Redaction smuggling (lower and upper [REDACTED])
        (_join("tok", "en=[redacted] ", sec), (sec,)),
        (_join("tok", "en=[REDACTED] ", sec), (sec,)),
        (_join("tok", "en=[REDACTED] [REDACTED] ", sec), (sec,)),
        (_join("htt", "ps://example.com?tok", "en=[redacted] ", sec), (sec,)),
        (_join("htt", "ps://example.com?tok", "en=[REDACTED] ", sec), (sec,)),
        (_join("tok", "en=[redacted] ", sec, "@example.com"), (sec,)),
        (_join("tok", "en=[redacted] htt", "ps://example.com/", sec), (sec,)),
        (_join("tok", "en=http://[redacted] ", sec), (sec,)),
        (_join("htt", "ps://[redacted]/", sec, "@example.com"), (sec,)),
        (_join("htt", "ps://[REDACTED]/", sec, "@example.com"), (sec,)),
        (_join("htt", "ps://[redacted] /", sec), (sec,)),
        (_join("htt", "ps://[redacted]@", sec, "/path"), (sec,)),
        (_join("htt", "ps://[REDACTED]@", sec, "/path"), (sec,)),
        (_join("htt", "ps://[REDACTED]@", sec, "%2Fpath"), (sec,)),
        (_join("url=//[redacted]:[redacted] ", sec, "@example.com"), (sec,)),
        (_join("url=//[REDACTED]:[REDACTED] ", sec), (sec,)),
        (_join("url=//[redacted]/[redacted] ", sec), (sec,)),
        (_join("x=https://[redacted]:", sec), (sec,)),
        (_join("//=[redacted] ", sec), (sec,)),
        (_join("//=[REDACTED] ", sec), (sec,)),
        (_join("//=[redacted] ", sec, "@example.com"), (sec,)),
        (_join("foo//=", sec, " bar"), (sec,)),
        (_join("foo//=[redacted]:", sec), (sec,)),
        (_join("/", sec, "@example.com"), (sec,)),
        (_join("prefix /", sec, "@example.com"), (sec,)),
        (_join("/", sec, "@"), (sec,)),
        (_join("foo/", sec, "@example.com"), (sec,)),
        (_join("[redacted]@", sec), (sec,)),
        (_join("[REDACTED]@", sec), (sec,)),
        (_join("cmd --bea", "rer //[REDACTED]/[REDACTED] ", sec), (sec,)),
        (_join("cmd --tok", "en [REDACTED] ", sec), (sec,)),
        (_join("cmd --tok", "en=[REDACTED] ", sec), (sec,)),
        (_join("Bea", "rer [REDACTED] ", sec), (sec,)),
        (_join("Bea", "rer%20[REDACTED]%20", sec), (sec,)),
        (_join("Bas", "ic [REDACTED] ", sec), (sec,)),
        (_join("tok", "en=[redacted] foo=[redacted] ", sec), (sec,)),
        # Attached -u
        (_join("curl -u", "alice:", sec, " https://example.com"), (sec,)),
        (_join("curl -u", sec), (sec,)),
        (_join("curl -u\"", "alice:", sec, "\""), (sec,)),
        (_join("curl -u'", "alice:", sec, "'"), (sec,)),
        (_join("curl -u", "alice:", sec, ", ok"), (sec,)),
        (_join("cmd -u", "alice:", sec), (sec,)),
        # Bare @<S>/ and %40<S>%2F
        (_join("@", sec, "/example.com/p"), (sec,)),
        (_join("%40", sec, "%2Fexample.com/p"), (sec,)),
        (_join("u@", sec, "/example.com/p"), (sec,)),
        (_join("u%40", sec, "%2Fexample.com/p"), (sec,)),
        (_join("u%40", sec, "%2F"), (sec,)),
        (_join("x@", sec, "/y"), (sec,)),
        (_join("u\\u0040", sec, "\\u002fexample.com/p"), (sec,)),
        (_join("htt", "ps://", sec, "%40example.invalid"), (sec,)),
        # Teams webhooks and Telegram bot tokens
        (_join("htt", "ps://contoso.webhook.office.com/webhookb2/11111111-2222-3333-4444-555555555555@66666666-7777-8888-9999-000000000000/IncomingWebhook/", sec, "/aaaaaaaa"), (sec,)),
        (_join("htt", "ps://contoso.webhook.office.us/webhookb2/11111111-2222-3333-4444-555555555555@66666666-7777-8888-9999-000000000000/IncomingWebhook/", sec, "/aaaaaaaa"), (sec,)),
        (_join("htt", "ps://outlook.office.com/webhook/11111111-2222-3333-4444-555555555555/IncomingWebhook/", sec, "/aaaaaaaa"), (sec,)),
        (_join("htt", "ps://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=", sec), (sec,)),
        (_join("htt", "ps://api.telegram.org/bot123456789:AA", sec, "/sendMessage"), (sec,)),
        (_join("htt", "ps://api.telegram.org/file/bot123456789:AA", sec, "/photos/x.jpg"), (sec,)),
        (_join("htt", "ps://api.telegram.org/bot123456789%3AAA", sec, "/getMe"), (sec,)),
        (_join("bot123456789:AA", sec), (sec,)),
        (_join("123456789:AA", "Z" * 20), ("Z" * 16,)),
    ]
    for sample, secrets in cases:
        out = s(sample)
        for secret in secrets:
            assert secret not in out, (sample, out)
        assert s(out) == out, (sample, out, s(out))

    # CRLF header idempotency: preserve next header line across passes.
    auth_crlf = _join("Authori", "zation: Bea", "rer ", sec, "\r\nX-Ok: 1")
    cookie_crlf = _join("Coo", "kie: sid=", sec, "\r\nX-Ok: 1")
    multi_crlf = _join("Authori", "zation: Bea", "rer ", sec, "\r\nX-Ok: 1\r\nX-API-Key: ", sec2)
    assert s(auth_crlf) == "Authorization: [redacted] X-Ok: 1"
    assert s(s(auth_crlf)) == "Authorization: [redacted] X-Ok: 1"
    assert s(cookie_crlf) == "Cookie: [redacted] X-Ok: 1"
    assert s(s(cookie_crlf)) == "Cookie: [redacted] X-Ok: 1"
    assert s(multi_crlf) == "Authorization: [redacted] X-Ok: 1 X-API-Key: [redacted]"
    assert s(s(multi_crlf)) == "Authorization: [redacted] X-Ok: 1 X-API-Key: [redacted]"

    # Benign preservations alongside new rules.
    for text in (
        "https://[redacted]:443/api",
        "https://[redacted]@example.com",
        "alice@example.com/path",
        "@alice",
        "cli --token=[redacted] ok",
        "cli --token [redacted] ok",
        "token=[redacted] ok",
        _join("Authori", "zation%3A%20[redacted]%20X-Ok%3A%201"),
        "pytest -ufoo",
    ):
        assert s(text) == text
        assert s(s(text)) == text


def test_sanitize_diagnostic_cli_trailing_punctuation_tc7():
    s = rc.sanitize_diagnostic
    sec = _FAKE_SEC
    for delim in (",", ";", ".", ")", ""):
        inp = _join("cu", "rl", " -u ", "ali", "ce:", sec, delim, " ok")
        out = s(inp)
        assert out == f"curl -u [redacted]{delim} ok", (delim, out)
        assert s(out) == out
        flag_inp = _join("cmd --tok", "en=", sec, delim, " ok")
        flag_out = s(flag_inp)
        assert flag_out == f"cmd --token=[redacted]{delim} ok", (delim, flag_out)
        assert s(flag_out) == flag_out
    for quote in ('"', "'"):
        inp = _join("cu", "rl", " -u ", quote, "ali", "ce:", sec, quote, " ok")
        out = s(inp)
        assert out == f"curl -u {quote}[redacted]{quote} ok", (quote, out)
        assert s(out) == out


def test_sanitize_diagnostic_wave2_linear_scaling():
    s = rc.sanitize_diagnostic
    s("warmup")

    def med(text: str) -> float:
        vals = []
        for _ in range(3):
            t0 = time.perf_counter()
            s(text)
            vals.append(time.perf_counter() - t0)
        return statistics.median(vals)

    for maker in (
        lambda n: "token=" + "[redacted] " * (n // 11),
        lambda n: "x=" + "=[redacted] " * (n // 12),
        lambda n: "Authorization: " + "a" + " " * n + "b: ",
        lambda n: "Authorization%3A%20Bearer%20" + "[redacted]%20" * (n // 13),
        lambda n: "PuTTY-User-Key-File-3: ssh-ed25519\\nPublic-Lines: 1\\n" + "AAAA\\n" * (n // 6),
        lambda n: "a@b/" * (n // 4),
        lambda n: "Bearer " + "[redacted] " * (n // 11),
        lambda n: "token=" + "[" * n,
    ):
        t_small = max(med(maker(12500)), 1e-4)
        t_large = med(maker(50000))
        assert t_large / t_small < 10.0, (t_small, t_large)
