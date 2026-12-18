"""Shared pytest setup for the djbclark-ade tests."""
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Never make fixtures inside the real dispatch state root. A slice that ran these tests with
# TMPDIR under its task dir (2026-10-14, gnu-normalize) left 80 acpd-* fixture trees there, whose
# fake jobs/*.json records reap, the in-flight cap and dispatch history then scanned as real.
_STATE = (Path.home() / ".local/state/bigteam").resolve()
for _var in ("TMPDIR", "TEMP", "TMP"):
    if os.environ.get(_var) and Path(os.environ[_var]).resolve().is_relative_to(_STATE):
        del os.environ[_var]
tempfile.tempdir = None

# bin/ade_sched.py (bin/ade-sched, 2026-11-04) installs jobs on launchd, systemd or cron. No test may touch the real ones:
# every scheduler binary is a no-op and the agent/unit dirs and the crontab lock live in a throwaway directory.
# Unconditional: an outer value must not point the suite at a real scheduler or ~/.config/systemd/user.
# tests/test_ade_sched.py passes fake binaries and dirs per test.
for _var in ("ADE_SCHED_LAUNCHCTL", "ADE_SCHED_SYSTEMCTL", "ADE_SCHED_LOGINCTL", "ADE_SCHED_CRONTAB"):
    os.environ[_var] = "/usr/bin/true"
_SCHED_ROOT = Path(tempfile.mkdtemp(prefix="ade-sched-suite-"))
atexit.register(shutil.rmtree, _SCHED_ROOT, ignore_errors=True)
os.environ["ADE_SCHED_LAUNCH_AGENTS"] = str(_SCHED_ROOT / "LaunchAgents")
os.environ["ADE_SCHED_UNIT_DIR"] = str(_SCHED_ROOT / "systemd-user")
os.environ["ADE_SCHED_LOCK"] = str(_SCHED_ROOT / "ade-sched.lock")
# bin/ade_lead_succession.py reads ade-self-session's handoff records (2026-11-14). The suite never reads the real ledger:
# an empty throwaway directory, unconditional; tests that need a chain write records into their own tmp dir.
os.environ["ADE_SELF_SESSION_STATE"] = str(_SCHED_ROOT / "self-session")
# ade-worker-run writes a NO-REPORT launch receipt (bin/ade_no_report.py, 2026-12-04): never into the real ~/.local/state.
os.environ["ADE_NO_REPORT_DIR"] = str(_SCHED_ROOT / "no-report")
# Keep fleet routing off by default across the unit-test suite so tests never read ~/.config/djbclark-ade/fleet.toml
# or call `paseo host ls` on a fleet-enabled developer machine; fleet router tests opt in explicitly.
os.environ["ADE_FLEET_ENABLED"] = "0"
# bin/ade_send_origin.py (2026-12-18) asks the live daemon whether it takes a system send origin (Fork 15+) before an ADE sender
# adds one. Off in tests so no suite spawns `paseo daemon status` or reads the host's capability cache; the origin tests
# (tests/test_ade_send_origin.py, tests/test_ade_uparrow_smoke.py) delete the variable per test and inject a fake probe.
os.environ["ADE_SEND_ORIGIN_OFF"] = "1"
# route_agent.load_snapshot() runs `aiuse --available --json` unless a snapshot is pinned (2026-10-20).
# Off in tests so the suite never depends on, or spawns, the host's real aiuse;
# test_route_agent.py's TestQuotaFromAiuseAvailable turns it on per test.
os.environ.setdefault("ROUTE_AGENT_AIUSE", "off")
# route_agent.active_claude_account() reads the host's live Claude login (~/.claude.json) unless this is SET; an empty
# value means "unknown", so no fixture depends on which account the host is logged in as. Unconditional on purpose: a
# developer shell that exports it must not change the fold tests (2026-12-05).
os.environ["ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT"] = ""
# route_agent.pool_fits reads the machine's measured astra slices (kind_rows) for every service and kind's estimate, as acp-dispatch's
# estimate_pct does (2026-11-01). Off in tests so no result depends on the host's dispatch history;
# test_route_agent.py turns it on per test against a temp state root.
os.environ.setdefault("ROUTE_AGENT_CALIBRATED_FLOOR", "off")
# route_agent.omp_anthropic_ready() reads the host's omp login (~/.omp/agent/agent.db) unless forced (2026-10-20,
# docs/queue.md item 6). With a working login omp joins every roster as an unmeasured code/bulk pool and changed
# the answer of three tests that pass on CI, which has no login. Off in tests; TestOmpCreditsTier and
# TestOmpReadyRoster turn it on per test with mock.patch.dict.
# An outer "0" or "1" wins on purpose (a full-suite run with ROUTE_AGENT_OMP_READY=1 is the omp-ready
# check; adversary 2026-10-20). Any other value, "" included, would send the probe to the real login.
if os.environ.get("ROUTE_AGENT_OMP_READY", "").strip().lower() not in ("0", "1"):
    os.environ["ROUTE_AGENT_OMP_READY"] = "0"
# route_agent reads Paseo (`paseo provider ls --json`, the registry; `paseo usage ls --json`, the second quota source;
# `paseo ls -g --json`, the live frontier census; 2026-11-07 slim-down E7, 2026-12-06 Issue #1348). Off in tests so the
# suite never depends on, or spawns, the host's real Paseo daemon; default ROUTE_AGENT_PASEO_LS_JSON to an empty array
# file so offline frontier plan/reserve/ls tests do not fail closed on ROUTE_AGENT_PASEO=off, while tests of fail-closed
# census explicitly clear or override ROUTE_AGENT_PASEO_LS_JSON.
os.environ.setdefault("ROUTE_AGENT_PASEO", "off")
_EMPTY_PASEO_LS = _SCHED_ROOT / "empty-paseo-ls.json"
_EMPTY_PASEO_LS.write_text("[]\n")
os.environ.setdefault("ROUTE_AGENT_PASEO_LS_JSON", str(_EMPTY_PASEO_LS))
# route_agent resolves a model FAMILY in config/ade.toml (`gpt-*-astra`) to the newest id its Paseo provider lists
# (bin/model_family.py, 2026-11-21). The suite reads a canned catalog of the ids the old pinned config named, never the host's
# Paseo, and records resolutions into a throwaway state file. tests/test_model_family.py sets its own per test.
os.environ["ROUTE_AGENT_MODEL_CATALOG_JSON"] = str(Path(__file__).parent / "fixtures" / "model_catalog.json")
os.environ["ROUTE_AGENT_MODEL_STATE"] = str(_SCHED_ROOT / "route-model-resolved.json")
# fleet.LINKS_FILE (who has messaged whom, and who ever acked; the old relay.py wrote it, fleet.py list reads it, 2026-10-25): never the
# operator's real ledger. Unconditional. (The old relay.py's RELAY_DEFER_DIR queue went with it, 2026-11-06, docs/slim E3; this goes with
# fleet.py in E3b.)
_DEFER_ROOT = Path(tempfile.mkdtemp(prefix="relay-suite-links-"))
atexit.register(shutil.rmtree, _DEFER_ROOT, ignore_errors=True)
os.environ["RELAY_LINKS_FILE"] = str(_DEFER_ROOT / "relay" / "links.json")
# `load-watch admit --wait` registers its own deadline unless DEADLINE_NAME is set (2026-11-02, bin/deadline_wait.py).
# An existing test that runs one of them must neither write the real ~/.local/state/deadlines nor see an extra supervising process: a SET (empty)
# DEADLINE_NAME is the documented "already under a deadline" signal. test_deadline_wrappers.py unsets it per test, with its own state dir.
os.environ["DEADLINE_NAME"] = ""
# Every `load-watch admit` appends a line to the admit tuning log (2026-11-14, default: the state dir). A test must not write the real log:
# off unless a test sets LW_ADMIT_LOG itself (tests/test_load_watch_pr2.py does, into its tmp_path).
os.environ["LW_ADMIT_LOG"] = "off"


# Pi/OMP/OpenCode identity markers steer bin/self-slash and autorename.py (2026-11-03). A suite run from inside such a
# session must behave as on CI: scrub them, and give every test its own autorename state root, never ~/.local/state.
_IDENTITY_VARS = ("PI_SESSION_ID", "PI_SESSION_FILE", "PI_PROVIDER", "PI_MODEL", "PI_REASONING_LEVEL", "PI_CODING_AGENT",
                  "AI_AGENT", "OMPCODE", "ADE_OPENCODE_SESSION_ID", "ADE_OPENCODE_DIRECTORY", "OPENCODE_SESSION_ID")


@pytest.fixture(autouse=True, scope="session")
def _umask_022():
    """The handoff-record reader rejects group/world-writable files; test writers use plain write_text, so pin the umask."""
    old = os.umask(0o022)
    yield
    os.umask(old)


@pytest.fixture(autouse=True)
def _scrub_agent_identity(monkeypatch, tmp_path_factory):
    for var in _IDENTITY_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AUTORENAME_STATE_DIR", str(tmp_path_factory.mktemp("autorename-state")))


@pytest.fixture(autouse=True)
def _no_real_enrollment(monkeypatch, tmp_path_factory):
    """No test reads the operator's real NATS enrollment (`~/.local/state/ade-coord/enrollment.json`): `ade_coord.config()` then
    reads none, `message_owner` answers None, and a test that needs an enrolled role patches `message_owner` or sets its own config."""
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(tmp_path_factory.mktemp("no-enrollment") / "enrollment.json"))


@pytest.fixture(autouse=True)
def _fresh_relay_links():
    """No test inherits another's first-contact state: relay.py's footer and the link ledger depend on it (2026-10-25)."""
    Path(os.environ["RELAY_LINKS_FILE"]).unlink(missing_ok=True)
    yield


@pytest.fixture(autouse=True)
def _no_real_admission_dir(monkeypatch, tmp_path_factory):
    """ade_sched locks launchd jobs in ONE canonical per-user directory taken from the password database (W21c, review F4 of #622),
    no env knob. No in-process test may lock or write the operator's real one (a live wrapped job would skip a run): every test gets
    its own, and a test that needs a known directory patches `canonical_admission_dir` itself. A CHILD process is not reached by
    this: it must patch the function before it runs (see the CLI test in test_ade_sched_launchd_admission.py)."""
    mod = sys.modules.get("ade_sched")
    if mod is not None:
        d = tmp_path_factory.mktemp("admission")
        real = mod.canonical_admission_dir
        patched = lambda: d   # noqa: E731
        patched.real = real   # the one test of the real derivation reaches it here
        monkeypatch.setattr(mod, "canonical_admission_dir", patched)


@pytest.fixture(autouse=True)
def _no_real_paseo_daemon_server_id(monkeypatch):
    """The send guard asks the live local Paseo daemon for its serverId only when no local id is known (`_daemon_server_id`).
    No test may open that connection (AGENTS.md order 12): an unpatched call fails closed, and a test that needs the answer
    patches `ade_send_guard._daemon_server_id` itself."""
    mod = sys.modules.get("ade_send_guard")
    if mod is not None and hasattr(mod, "_daemon_server_id"):
        def _refuse(env=None):
            raise OSError("no live Paseo daemon in tests: patch ade_send_guard._daemon_server_id")
        monkeypatch.setattr(mod, "_daemon_server_id", _refuse)


@pytest.fixture(autouse=True)
def _no_real_frontier_ledger(monkeypatch, tmp_path_factory):
    """`route_agent.py plan` reads the machine-wide frontier reservation ledger (2026-12-05): no test may read or write the real one.
    A child process inherits this env var; a test of the ledger itself points it at its own file."""
    monkeypatch.setenv("ADE_FRONTIER_RESERVATIONS", str(tmp_path_factory.mktemp("frontier-ledger") / "frontier-reservations.json"))
