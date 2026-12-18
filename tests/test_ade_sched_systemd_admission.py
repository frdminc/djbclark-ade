"""Native systemd admission for `ade-sched reconcile` (2026-12-17; offline, a fake systemctl records argv).

The systemd analogue of the launchd adapter's absent-job case (`tests/test_ade_sched_launchd_admission.py`): only the
creation of a job with no unit file and no unit systemd knows is admitted. The fake never touches the host: its "systemd" is
a directory of marker files, and the tests assert that nothing is ever disabled, stopped, masked, killed or overwritten.
"""
from __future__ import annotations

import contextlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ade_install as ai  # noqa: E402
import ade_sched as S  # noqa: E402
from test_ade_jobs_reconcile import _mini_catalog  # noqa: E402

LABEL = "com.djbclark.deadline-sweep"
SERVICE, TIMER = f"{LABEL}.service", f"{LABEL}.timer"
# Nothing may ever stop, disable, mask or kill a unit; an admitted install may daemon-reload, enable and restart.
KILLERS = {"disable", "stop", "kill", "mask", "unmask", "reset-failed", "revert", "edit", "set-property"}

FAKE_SYSTEMCTL = r"""#!/usr/bin/env python3
import json, os, sys
root = os.environ["FAKE_SD"]
argv = [a for a in sys.argv[1:] if a != "--user"]
with open(os.path.join(root, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "xdg": os.environ.get("XDG_RUNTIME_DIR"),
                         "dbus": os.environ.get("DBUS_SESSION_BUS_ADDRESS")}) + "\n")
def flag(*p): return os.path.exists(os.path.join(root, *p))
def touch(*p):
    os.makedirs(os.path.join(root, p[0]), exist_ok=True)
    open(os.path.join(root, *p), "w").close()
if argv[:1] == ["--version"]:
    print("systemd 255 (255.4)"); print("+PAM"); sys.exit(0)
verb = argv[0] if argv else ""
if flag("fail", verb):
    sys.stderr.write("fake failure\n"); sys.exit(1)
if verb == "show":
    if flag("unreachable"):
        sys.stderr.write("Failed to connect to bus: No medium found\n"); sys.exit(1)
    if flag("garbage"):
        print("something unexpected"); sys.exit(0)
    if "--value" in argv:   # status(): the timer's next elapse
        print("Thu 2026-12-17 03:50:00 UTC"); sys.exit(0)
    unit = next(a for a in argv[1:] if not a.startswith("-") and a not in ("LoadState", "ActiveState"))
    if flag("loaded", unit):
        print("LoadState=loaded"); print("ActiveState=active")
    elif flag("masked", unit):
        print("LoadState=masked"); print("ActiveState=inactive")
    else:
        print("LoadState=not-found"); print("ActiveState=inactive")
elif verb == "is-active":
    up = flag("loaded", argv[1])
    print("active" if up else "inactive"); sys.exit(0 if up else 3)
elif verb == "enable":
    touch("loaded", argv[1])
sys.exit(0)
"""


# A writable fake crontab (store file); every call is logged. FAKE_CRON_FAIL makes `-l` fail with a non-"no crontab" error.
FAKE_CRONTAB = r"""#!/usr/bin/env python3
import json, os, sys
root = os.environ["FAKE_SD"]
store = os.path.join(root, "crontab.txt")
with open(os.path.join(root, "cron-calls.jsonl"), "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\n")
if sys.argv[1:] == ["-l"]:
    if os.path.exists(os.path.join(root, "cron-fail")):
        sys.stderr.write("crontab: cannot read the spool\n"); sys.exit(2)
    if not os.path.exists(store) or not open(store).read():
        sys.stderr.write("no crontab for tester\n"); sys.exit(1)
    sys.stdout.write(open(store).read()); sys.exit(0)
if sys.argv[1:] == ["-"]:
    open(store, "w").write(sys.stdin.read()); sys.exit(0)
sys.stderr.write("unexpected crontab args\n"); sys.exit(2)
"""


@pytest.fixture
def sd(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "canonical_admission_dir", lambda: tmp_path / "jobs-state" / "admission")
    root = tmp_path / "sd"
    root.mkdir()
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    systemctl = bin_dir / "systemctl"
    systemctl.write_text(FAKE_SYSTEMCTL.replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1))
    systemctl.chmod(0o755)
    loginctl = bin_dir / "loginctl"
    loginctl.write_text('#!/bin/sh\necho "${FAKE_LINGER:-yes}"\n')
    loginctl.chmod(0o755)
    crontab = bin_dir / "crontab"
    crontab.write_text(FAKE_CRONTAB.replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1))
    crontab.chmod(0o755)
    (tmp_path / "units").mkdir()
    (tmp_path / "home").mkdir()
    env = {
        **os.environ,
        "HOME": str(tmp_path / "home"),
        "USER": "tester",
        "FAKE_SD": str(root),
        "ADE_TIMEZONE": "America/New_York",
        "ADE_SCHED_SYSTEMCTL": str(systemctl),
        "ADE_SCHED_LOGINCTL": str(loginctl),
        "ADE_SCHED_CRONTAB": str(crontab),   # never the real user's crontab, whatever the caller's environment says
        "ADE_SCHED_UNIT_DIR": str(tmp_path / "units"),
        "ADE_SCHED_LOCK": str(tmp_path / "lock" / "ade-sched.lock"),
        "ADE_JOBS_STATE_DIR": str(tmp_path / "jobs-state"),
    }
    env.pop("ADE_SCHED_BACKEND", None)
    env["PATH"] = f"{bin_dir}:/usr/bin:/bin"   # no real paseo; crontab resolves to the fake via ADE_SCHED_CRONTAB

    class F:
        pass

    f = F()
    f.root, f.env, f.tmp = root, env, tmp_path
    f.systemctl = str(systemctl)
    f.crontab = str(crontab)
    f.cron_store = root / "crontab.txt"
    f.cron_calls = lambda: [json.loads(x) for x in (root / "cron-calls.jsonl").read_text().splitlines()] \
        if (root / "cron-calls.jsonl").exists() else []
    f.set_cron = lambda text: f.cron_store.write_text(text)
    f.units = tmp_path / "units"
    f.state = tmp_path / "jobs-state"
    f.calls = lambda: [json.loads(x) for x in (root / "calls.jsonl").read_text().splitlines()] \
        if (root / "calls.jsonl").exists() else []
    f.verbs = lambda: [next((a for a in c["argv"] if a not in ("--user", "--no-pager")), "") for c in f.calls()]
    f.reset = lambda: (root / "calls.jsonl").unlink(missing_ok=True)

    def mark(kind, unit, text=""):
        (root / kind).mkdir(exist_ok=True)
        (root / kind / unit).write_text(text)

    f.mark = mark
    f.flag = lambda name, text="1": (root / name).write_text(text)
    f.fail = lambda verb: mark("fail", verb)
    f.loaded = lambda unit: (root / "loaded" / unit).exists()
    return f


def _adapter(sd, **kw):
    kw.setdefault("crontab", sd.crontab)
    return S.systemd_admission(systemctl=sd.systemctl, units_dir=sd.units, env=sd.env, **kw)


def _step(action="install", label=LABEL):
    return S.ReconcileStep("deadline-sweep", action, S.OWNER_ADE, "d", label, touch=True)


# ---------------------------------------------------------------- the adapter on its own

def test_absent_job_is_admitted_with_read_only_queries(sd):
    with _adapter(sd)(_step()) as ev:
        assert ev.refusal() is None
    calls = sd.calls()
    assert [c["argv"][:3] for c in calls] == [["--user", "show", "--no-pager"]] * 2
    assert {c["argv"][3] for c in calls} == {SERVICE, TIMER}
    assert sd.verbs() == ["show", "show"]


@pytest.mark.parametrize("suffix", [".service", ".timer"])
def test_any_existing_unit_file_defers_before_any_systemctl_call(sd, suffix):
    (sd.units / f"{LABEL}{suffix}").write_text("[Unit]\n")
    with _adapter(sd)(_step()) as ev:
        assert "exists" in ev.refusal()
    assert sd.calls() == []


def test_dangling_symlink_at_a_unit_path_is_not_absent(sd):
    (sd.units / SERVICE).symlink_to(sd.tmp / "nowhere")
    with _adapter(sd)(_step()) as ev:
        assert ev.refusal() is not None
    assert sd.calls() == []


@pytest.mark.parametrize("kind,unit", [("loaded", SERVICE), ("loaded", TIMER), ("masked", SERVICE), ("masked", TIMER)])
def test_a_unit_systemd_knows_without_a_file_in_the_unit_dir_defers(sd, kind, unit):
    sd.mark(kind, unit)
    with _adapter(sd)(_step()) as ev:
        assert "known to systemd" in ev.refusal()
    assert not KILLERS & set(sd.verbs())


@pytest.mark.parametrize("action", ["remove", "reload", "replace", "adopt-ledger"])
def test_only_install_is_admitted_other_actions_defer_without_a_call(sd, action):
    with _adapter(sd)(_step(action)) as ev:
        assert "defers" in ev.refusal()
    assert sd.calls() == []


@pytest.mark.parametrize("how", ["unreachable", "garbage"])
def test_an_unreadable_user_manager_fails_closed(sd, how):
    sd.flag(how)
    with _adapter(sd)(_step()) as ev:
        assert ev.refusal() is not None
    assert not KILLERS & set(sd.verbs())


def test_a_missing_systemctl_fails_closed(sd):
    adapter = S.systemd_admission(systemctl=str(sd.tmp / "no-such-systemctl"), units_dir=sd.units, env=sd.env)
    with adapter(_step()) as ev:
        assert "unreadable" in ev.refusal()


def test_show_for_the_timer_failing_after_the_service_answered_still_defers(sd):
    answers = iter([(0, "LoadState=not-found\nActiveState=inactive\n", ""), (1, "", "bus gone")])
    with _adapter(sd, run=lambda argv, env: next(answers))(_step()) as ev:
        assert "unreadable" in ev.refusal()


CRON_BLOCK = (f"# BEGIN ade-sched:{LABEL}\n0 4 * * * /bin/true\n# END ade-sched:{LABEL}\n")
OTHER_CRON = "MAILTO=x\n30 1 * * * /usr/bin/true\n"


def test_an_empty_crontab_is_no_cron_trigger_and_is_read_only(sd):
    with _adapter(sd)(_step()) as ev:
        assert ev.refusal() is None
    assert sd.cron_calls() == [["-l"]]


def test_no_crontab_binary_means_no_cron_trigger(sd):
    with _adapter(sd, crontab=None)(_step()) as ev:
        assert ev.refusal() is None
    assert sd.cron_calls() == []


def test_a_cron_block_of_the_label_defers_and_the_crontab_is_untouched(sd):
    sd.set_cron(OTHER_CRON + CRON_BLOCK)
    with _adapter(sd)(_step()) as ev:
        why = ev.refusal()
    assert why and "cron trigger" in why and "needs a drain" in why
    assert sd.cron_store.read_text() == OTHER_CRON + CRON_BLOCK
    assert sd.cron_calls() == [["-l"]]


def test_another_labels_cron_block_does_not_defer(sd):
    sd.set_cron(OTHER_CRON + CRON_BLOCK.replace("deadline-sweep", "something-else"))
    with _adapter(sd)(_step()) as ev:
        assert ev.refusal() is None


def test_an_unterminated_cron_block_defers(sd):
    sd.set_cron(f"# BEGIN ade-sched:{LABEL}\n0 4 * * * /bin/true\n")
    with _adapter(sd)(_step()) as ev:
        assert "cron trigger" in ev.refusal()


def test_an_unreadable_crontab_fails_closed(sd):
    sd.flag("cron-fail")
    with _adapter(sd)(_step()) as ev:
        why = ev.refusal()
    assert why and "crontab" in why and "unreadable" in why
    assert sd.cron_calls() == [["-l"]]


def test_invalid_label_gets_the_conservative_default(sd):
    with _adapter(sd)(S.ReconcileStep("x", "install", S.OWNER_ADE, "d", None, touch=True)) as ev:
        assert ev.refusal() == S.JobAdmission().refusal()
    assert sd.calls() == []


def test_the_probe_runs_in_the_environment_it_is_given(sd):
    env = {**sd.env, "XDG_RUNTIME_DIR": "/run/user/4242", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/4242/bus"}
    with S.systemd_admission(systemctl=sd.systemctl, units_dir=sd.units, env=env)(_step()) as ev:
        assert ev.refusal() is None
    assert {(c["xdg"], c["dbus"]) for c in sd.calls()} == {("/run/user/4242", "unix:path=/run/user/4242/bus")}


def test_systemd_env_replaces_a_foreign_session_bus_when_it_fixes_the_runtime_dir():
    base = {"HOME": "/h", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/some-agent-tool-bus"}
    env = S.systemd_env(base, uid=1000, exists=lambda p: p == "/run/user/1000/bus")
    assert env["XDG_RUNTIME_DIR"] == "/run/user/1000"
    assert env["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1000/bus"
    # no bus socket, or a runtime dir already set: the environment is left alone
    assert S.systemd_env(base, uid=1000, exists=lambda p: False) == base
    kept = {**base, "XDG_RUNTIME_DIR": "/x"}
    assert S.systemd_env(kept, uid=1000, exists=lambda p: True) == kept


# ---------------------------------------------------------------- through reconcile

def _reconcile(sd, root, catalog, scan=False, **kw):
    live = S.scan_live("systemd", env=sd.env, skip_paseo=True) if scan else S.LiveScan("systemd", ())   # scan: what is on disk
    return S.reconcile(
        catalog.jobs, catalog.retired_jobs, dry_run=False, backend="systemd", root=root, ade=root,
        env=sd.env, state_dir=sd.state, names={"deadline-sweep"}, live=live,
        platform_name="linux", native_admission=True, **kw,
    )


def _installed(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 0, rows
    return root, catalog


def _entries(sd):
    return S.load_jobs_ledger(sd.state, env=sd.env)["entries"]


def _deferral_reasons(sd):
    deferred = json.loads((sd.state / "jobs-deferred.json").read_text())
    return [v["reason"] for v in deferred["jobs"].values()]


def test_fresh_install_is_admitted_written_enabled_and_ledgered(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 0, rows
    assert any(r["action"] == "installed" for r in rows)
    entry = _entries(sd)["deadline-sweep"]
    assert entry["status"] == "committed" and entry["backend"] == "systemd"
    svc, tim = sd.units / SERVICE, sd.units / TIMER
    assert svc.is_file() and tim.is_file()
    assert stat.S_IMODE(svc.stat().st_mode) == 0o600 and stat.S_IMODE(tim.stat().st_mode) == 0o600
    assert sorted(f.name for f in sd.units.iterdir()) == [SERVICE, TIMER]   # no exclusive-create temp name is left
    verbs = sd.verbs()
    assert "daemon-reload" in verbs and "enable" in verbs and "restart" in verbs
    assert not KILLERS & set(verbs)
    assert sd.loaded(TIMER)


def test_second_reconcile_is_a_no_op(sd):
    root, catalog = _installed(sd)
    sd.reset()
    rows, rc = _reconcile(sd, root, catalog, scan=True)
    assert rc == 0, [(r['action'], r['detail']) for r in rows]
    assert not any(r["action"] in ("installed", "deferred", "failed") for r in rows), rows
    assert not {"daemon-reload", "enable", "restart"} & set(sd.verbs())


def test_installed_job_that_drifted_defers_and_is_never_rewritten_or_stopped(sd):
    root, catalog = _installed(sd)
    svc = sd.units / SERVICE
    svc.write_text(svc.read_text() + "# drift\n")
    drifted = svc.read_text()
    sd.reset()
    rows, rc = _reconcile(sd, root, catalog, scan=True)
    assert rc == 6 and any(r["action"] == "deferred" for r in rows), rows
    assert svc.read_text() == drifted
    assert not KILLERS & set(sd.verbs()) and not {"daemon-reload", "enable", "restart"} & set(sd.verbs())


def test_unit_known_to_systemd_without_a_file_defers_the_whole_install(sd):
    sd.mark("loaded", TIMER)
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert list(sd.units.iterdir()) == []
    assert "known to systemd" in _deferral_reasons(sd)[0]
    assert not {"daemon-reload", "enable", "restart"} & set(sd.verbs())


def test_unreachable_user_bus_defers_and_writes_nothing(sd):
    sd.flag("unreachable")
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert list(sd.units.iterdir()) == [] and "deadline-sweep" not in _entries(sd)


def test_cron_block_defers_the_install_and_nothing_is_written_or_changed(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    sd.set_cron(OTHER_CRON + CRON_BLOCK)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert any("cron trigger" in r for r in _deferral_reasons(sd))
    assert sd.cron_store.read_text() == OTHER_CRON + CRON_BLOCK
    assert ["-"] not in sd.cron_calls()
    assert list(sd.units.iterdir()) == [] and "deadline-sweep" not in _entries(sd)
    assert not {"daemon-reload", "enable", "restart"} & set(sd.verbs())


def test_unreadable_crontab_defers_the_install_and_nothing_is_written(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    sd.flag("cron-fail")
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert ["-"] not in sd.cron_calls()
    assert list(sd.units.iterdir()) == [] and "deadline-sweep" not in _entries(sd)


def test_install_systemd_native_rechecks_cron_under_the_lock_and_never_writes_it(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    job_row = next(j for j in catalog.jobs if j["name"] == "deadline-sweep")
    subst = S.job_subst_from_row(job_row, root=root, env=sd.env, extra=None)
    job = S.Job.from_plist(root / job_row["plist"], subst, ade=root)
    sd.set_cron(CRON_BLOCK)
    with pytest.raises(S.NativeDefer, match="cron trigger"):
        S.install_systemd_native(job, env=sd.env, state_dir=sd.state)
    assert list(sd.units.iterdir()) == [] and sd.cron_store.read_text() == CRON_BLOCK
    assert ["-"] not in sd.cron_calls()
    sd.set_cron(OTHER_CRON)
    assert S.install_systemd_native(job, env=sd.env, state_dir=sd.state) == "created"
    assert sd.cron_store.read_text() == OTHER_CRON and ["-"] not in sd.cron_calls()


def test_an_unusable_crontab_lock_defers_instead_of_failing(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    job_row = next(j for j in catalog.jobs if j["name"] == "deadline-sweep")
    subst = S.job_subst_from_row(job_row, root=root, env=sd.env, extra=None)
    job = S.Job.from_plist(root / job_row["plist"], subst, ade=root)
    (sd.tmp / "lock").write_text("a file where the lock directory should be\n")   # mkdir of the lock's parent fails
    with pytest.raises(S.NativeDefer, match="crontab lock .* unavailable"):
        S.install_systemd_native(job, env=sd.env, state_dir=sd.state)
    assert list(sd.units.iterdir()) == [] and not {"daemon-reload", "enable", "restart"} & set(sd.verbs())


def test_back_out_leaves_a_unit_another_writer_replaced_meanwhile(sd, monkeypatch):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    real = S.create_exclusive_fd
    foreign = "[Unit]\nDescription=foreign\n"
    seen = {}

    def racing(path, text, mode=0o600):
        # Depends on the pinned inode: install_systemd_native holds our service's fd open, so unlinking the service and
        # creating a replacement straight away (which ext4 and xfs would otherwise give the freed inode number) yields a
        # DIFFERENT inode, on every filesystem. No luck of inode reuse is involved either way.
        if path.name == TIMER:   # another writer replaces OUR service and takes the timer
            svc = path.parent / SERVICE
            seen["ours"] = os.stat(svc).st_ino
            svc.unlink()
            svc.write_text(foreign)
            seen["theirs"] = os.stat(svc).st_ino
            path.write_text(foreign)
        return real(path, text, mode)

    monkeypatch.setattr(S, "create_exclusive_fd", racing)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert (sd.units / TIMER).read_text() == foreign
    assert (sd.units / SERVICE).read_text() == foreign, "the other writer's service is not ours to delete"
    assert seen["ours"] != seen["theirs"], "the held descriptor must keep our inode number from being reused"
    assert not {"daemon-reload", "enable", "restart"} & set(sd.verbs())


def test_target_that_appears_between_admission_and_write_is_not_overwritten(sd, monkeypatch):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    real = S.create_exclusive_fd
    foreign = "[Unit]\nDescription=foreign\n"

    def racing(path, text, mode=0o600):
        if path.name == TIMER:   # the service was just created by this call; another writer wins the timer
            path.write_text(foreign)
        return real(path, text, mode)

    monkeypatch.setattr(S, "create_exclusive_fd", racing)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert (sd.units / TIMER).read_text() == foreign
    assert not (sd.units / SERVICE).exists(), "the service this call created is rolled back"
    assert not {"daemon-reload", "enable", "restart"} & set(sd.verbs())
    assert "deadline-sweep" not in _entries(sd)


def test_activation_failure_keeps_the_files_names_them_and_fails_the_row(sd):
    sd.fail("enable")
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 1 and rows[0]["action"] == "failed", rows
    assert "left in place" in rows[0]["detail"] and SERVICE in rows[0]["detail"]
    assert (sd.units / SERVICE).exists() and (sd.units / TIMER).exists()
    assert not KILLERS & set(sd.verbs())


def test_linger_off_refuses_before_any_unit_is_written(sd):
    sd.env["FAKE_LINGER"] = "no"
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 1 and rows[0]["action"] == "failed" and "linger" in rows[0]["detail"].lower(), rows
    assert list(sd.units.iterdir()) == []
    rows, rc = _reconcile(sd, root, catalog, allow_no_linger=True)
    assert rc == 0, rows
    assert (sd.units / TIMER).exists()


def test_install_systemd_native_takes_the_writer_lock_and_defers_when_it_is_held(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    job_row = next(j for j in catalog.jobs if j["name"] == "deadline-sweep")
    subst = S.job_subst_from_row(job_row, root=root, env=sd.env, extra=None)
    job = S.Job.from_plist(root / job_row["plist"], subst, ade=root)
    fd = S.acquire_admission_lock(job.label, exclusive=True, state_dir=sd.state, env=sd.env)
    assert fd is not None
    try:
        with pytest.raises(S.NativeDefer):
            S.install_systemd_native(job, env=sd.env, state_dir=sd.state)
    finally:
        S.release_admission_lock(fd)
    assert list(sd.units.iterdir()) == []
    assert S.install_systemd_native(job, env=sd.env, state_dir=sd.state) == "created"


@pytest.mark.parametrize("backend", ["cron"])
def test_cron_keeps_the_conservative_default(sd, backend):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = S.reconcile(
        catalog.jobs, catalog.retired_jobs, dry_run=False, backend=backend, root=root, ade=root, env=sd.env,
        state_dir=sd.state, names={"deadline-sweep"}, live=S.LiveScan(backend, ()), platform_name="linux",
        native_admission=True,
    )
    assert rc == 6 and not any(r["action"] == "installed" for r in rows), rows


def test_explicit_admission_wins_over_the_native_adapter(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog, admission=lambda step: contextlib.nullcontext(S.JobAdmission()))
    assert rc == 6 and list(sd.units.iterdir()) == []
    assert not {"show", "daemon-reload", "enable", "restart"} & set(sd.verbs())   # the adapter never ran


def test_no_activate_keeps_the_conservative_default(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = _reconcile(sd, root, catalog, activate=False)
    assert rc == 6 and list(sd.units.iterdir()) == []


def test_without_native_admission_systemd_still_defers_an_install(sd):
    root = _mini_catalog(sd.tmp)
    catalog = ai.load_catalog(root=root)
    rows, rc = S.reconcile(
        catalog.jobs, catalog.retired_jobs, dry_run=False, backend="systemd", root=root, ade=root, env=sd.env,
        state_dir=sd.state, names={"deadline-sweep"}, live=S.LiveScan("systemd", ()), platform_name="linux",
    )
    assert rc == 6 and list(sd.units.iterdir()) == []


def test_removal_on_systemd_still_defers(sd, monkeypatch):
    root, catalog = _installed(sd)
    entry = _entries(sd)["deadline-sweep"]
    step = S.ReconcileStep("deadline-sweep", "remove", S.OWNER_ADE, "retired", LABEL, touch=True, ledger_snapshot=entry)
    monkeypatch.setattr(S, "plan_reconcile", lambda *a, **kw: [step])
    monkeypatch.setattr(S, "uninstall", lambda *a, **kw: pytest.fail("deferred work must never stop a unit"))
    sd.reset()
    rows, rc = _reconcile(sd, root, catalog)
    assert rc == 6 and rows[0]["action"] == "deferred", rows
    assert (sd.units / SERVICE).exists() and (sd.units / TIMER).exists() and not KILLERS & set(sd.verbs())


# ---------------------------------------------------------------- the production callers pass native_admission

def test_ade_sched_cli_reconcile_yes_installs_an_absent_systemd_job(sd):
    root = _mini_catalog(sd.tmp)
    # a child process is not reached by the fixture's monkeypatch: point the canonical lock directory at the test's tmp dir
    child = (
        "import runpy, sys, pathlib; sys.path[:0] = [sys.argv[1]]\n"
        "import ade_sched as S\n"
        "S.canonical_admission_dir = lambda: pathlib.Path(sys.argv[2])\n"
        "script = sys.argv[3]; sys.argv = ['ade-sched'] + sys.argv[4:]\n"
        "runpy.run_path(script, run_name='__main__')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", child, str(BIN), str(sd.tmp / "jobs-state" / "admission"), str(BIN / "ade-sched"),
         "--root", str(root), "--ade", str(root), "--backend", "systemd",
         "reconcile", "--yes", "--json", "--name", "deadline-sweep"],
        env=sd.env, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = json.loads(proc.stdout)
    assert any(r["action"] == "installed" for r in out["results"]), out
    assert (sd.units / TIMER).exists() and "show" in sd.verbs()
