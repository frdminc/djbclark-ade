"""Transfer blockers: durable unknown launch, actual group, identity and races."""
import json
import multiprocessing
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_coord_resources as acr
from ade_coord_resources import (
    ResourceError,
    Resources,
    admission,
    admission_marker_path,
    group_members,
    mark_admission,
    run_job,
    same_process,
)

AUTH = {"owner": {"host": "host-a", "server": "server-a", "agent": "a"},
        "ownership_epoch": 1, "generation": 1, "revision": 2}


def competing_launch(directory, output):
    state = Resources(Path(directory))
    try:
        run_job(state, job="one", claim="claim", authority=AUTH,
                argv=[sys.executable, "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).open('a').write('effect\\n')", output],
                authorize=lambda *_: None)
    except ResourceError:
        pass
    finally:
        state.close()


class ResourceTests(unittest.TestCase):
    def test_unknown_launch_survives_reopen_and_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            state.intent("j", "claim", AUTH)
            state.close()
            state = Resources(Path(tmp))
            self.assertFalse(state.quiescence("claim", AUTH)["jobs_stopped"])
            self.assertEqual(state.get("j")["state"], "START_UNKNOWN")
            with self.assertRaises(ResourceError):
                state.complete("j", {"exit_code": 0})
            state.close()

    def test_actual_process_group_must_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
            try:
                state.intent("j", "claim", AUTH)
                state.spawned("j", child.pid)
                with self.assertRaises(ResourceError):
                    state.complete("j", {"exit_code": 0})
                self.assertFalse(state.quiescence("claim", AUTH)["jobs_stopped"])
            finally:
                child.terminate()
                child.wait(timeout=10)
            state.complete("j", {"exit_code": child.returncode})
            self.assertTrue(state.quiescence("claim", AUTH)["jobs_stopped"])
            state.close()

    def test_reused_pid_does_not_hide_remaining_group(self):
        old = {"pid": 100, "birth": "old", "boot": "boot", "pgid": 100, "state": "S"}
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp), inspect=lambda _: old, members=lambda _: [101])
            state.intent("j", "claim", AUTH)
            state.spawned("j", 100)
            state.inspect = lambda _: {**old, "birth": "new"}
            with self.assertRaises(ResourceError):
                state.complete("j", {"exit_code": 0})
            state.members = lambda _: []
            state.complete("j", {"exit_code": 0})
            self.assertTrue(state.quiescence("claim", AUTH)["jobs_stopped"])
            state.close()

    def test_two_launchers_cannot_duplicate_same_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory, output = str(Path(tmp) / "state"), str(Path(tmp) / "effects")
            state = Resources(Path(directory))
            state.close()
            children = [multiprocessing.Process(target=competing_launch, args=(directory, output)) for _ in range(2)]
            for child in children:
                child.start()
            for child in children:
                child.join(timeout=20)
                self.assertEqual(child.exitcode, 0)
            self.assertEqual(Path(output).read_text().splitlines(), ["effect"])
            state = Resources(Path(directory))
            self.assertEqual(state.get("one")["state"], "QUIESCENT")
            state.close()

    def test_authority_failure_prevents_intent_and_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            def deny(*_):
                raise ResourceError("authority unavailable")
            with self.assertRaises(ResourceError):
                run_job(state, job="j", claim="claim", authority=AUTH,
                        argv=[sys.executable, "-c", "raise SystemExit(99)"], authorize=deny)
            with self.assertRaises(ResourceError):
                state.get("j")
            state.close()

    def test_reconciliation_cannot_overwrite_concurrent_consumed_spawn(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, other = Resources(Path(tmp)), Resources(Path(tmp))
            state.intent("j", "claim", AUTH)
            get = state.get
            def interleave(job):
                row = get(job)
                with other.db:
                    other.db.execute("UPDATE jobs SET state='SPAWN_UNKNOWN' WHERE id=?", (job,))
                return row
            state.get = interleave
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("j", {"source": "before launch"})
            self.assertEqual(other.get("j")["state"], "SPAWN_UNKNOWN")
            state.close(); other.close()

    def test_identity_binding_cannot_overwrite_reconciliation(self):
        identity = {"pid": 100, "pgid": 100, "birth": "x", "boot": "b"}
        with tempfile.TemporaryDirectory() as tmp:
            state, other = Resources(Path(tmp), inspect=lambda _: identity), Resources(Path(tmp))
            state.intent("j", "claim", AUTH)
            get = state.get
            def interleave(job):
                row = get(job)
                other.reconcile_not_started(job, {"source": "verified"})
                return row
            state.get = interleave
            with self.assertRaises(ResourceError):
                state.spawned("j", 100)
            self.assertEqual(other.get("j")["state"], "NOT_STARTED")
            state.close(); other.close()

    def test_failed_actual_popen_can_be_reconciled_but_never_respawned(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            with self.assertRaises(FileNotFoundError):
                run_job(state, job="j", claim="claim", authority=AUTH,
                        argv=[str(Path(tmp) / "missing-executable")], authorize=lambda *_: None)
            self.assertEqual(state.get("j")["state"], "SPAWN_UNKNOWN")
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("j", {"source": "insufficient"})
            state.reconcile_not_started("j", {"source": "Popen reaped failed exec", "no_child_proven": True})
            self.assertTrue(state.quiescence("claim", AUTH)["jobs_stopped"])
            with self.assertRaises(ResourceError):
                run_job(state, job="j", claim="claim", authority=AUTH,
                        argv=[sys.executable, "-c", "pass"], authorize=lambda *_: None)
            state.close()

    def test_spawn_unknown_requires_stopped_launcher_or_identity_binding(self):
        launcher = {"pid": 55, "pgid": 55, "birth": "old", "boot": "b", "state": "S"}
        child = {"pid": 100, "pgid": 100, "birth": "child", "boot": "b"}
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp), inspect=lambda pid: {**launcher, "state": "R"} if pid == 55 else child)
            state.intent("j", "claim", AUTH)
            with state.db:
                state.db.execute("UPDATE jobs SET state='SPAWN_UNKNOWN',result=? WHERE id='j'", (state.encode({"launcher": launcher}),))
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("j", {"source": "census", "no_child_proven": True, "launcher": launcher})
            state.spawned("j", 100)
            self.assertEqual(state.get("j")["process"], child)
            state.close()

    def test_admission_barrier_closes_post_authorize_pre_intent_launch_gap(self):
        from ade_coord_resources import admission
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);authorized=threading.Event();resume=threading.Event();drained=threading.Event();outcomes=[];errors=[]
            finish=root/"finish"
            def launcher():
                state=Resources(root/"jobs",admission_directory=root)
                def authorize(*_):
                    authorized.set()
                    if not resume.wait(5):raise AssertionError("fixture deadline")
                try:
                    run_job(state,job="late",claim="c",authority=AUTH,authorize=authorize,
                            argv=[sys.executable,"-c","import pathlib,sys,time;p=pathlib.Path(sys.argv[1]);\nwhile not p.exists():time.sleep(.02)",str(finish)])
                except Exception as error:errors.append(error)  # noqa: BLE001 - test thread: collect any failure for the main thread to assert on
                finally:state.close()
            def drainer():
                with admission(root):
                    state=Resources(root/"jobs",admission_directory=root)
                    outcomes.append(state.quiescence("c",AUTH));state.close();drained.set()
            first=threading.Thread(target=launcher);first.start();self.assertTrue(authorized.wait(5))
            second=threading.Thread(target=drainer);second.start()
            self.assertFalse(drained.wait(.1),"drain cannot pass a reserved in-flight authorization")
            resume.set();self.assertTrue(drained.wait(5));self.assertFalse(outcomes[0]["jobs_stopped"])
            finish.write_text("finish");first.join(10);second.join(10)
            self.assertFalse(first.is_alive());self.assertEqual(errors,[])


class HardeningTests(unittest.TestCase):
    def test_loads_strict_rejects_duplicates_nonfinite_overflow_and_recursion(self):
        for payload in (
            '{"a":1,"a":2}',
            '{"a":NaN}',
            '{"a":Infinity}',
            '{"a":-Infinity}',
            '{"a":1e999}',
            123,
        ):
            with self.subTest(payload=str(payload)[:32]):
                with self.assertRaises(ResourceError):
                    acr._loads_strict(payload)

        with mock.patch.object(acr.json, "loads", side_effect=RecursionError("too deep")):
            with self.assertRaises(ResourceError):
                acr._loads_strict("{}")

        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            state.intent("j", "claim", AUTH)
            for col, bad in (
                ("authority", '{"a":1,"a":2}'),
                ("process", '{"pid":NaN}'),
                ("result", '{"x":1e999}'),
            ):
                with self.subTest(col=col):
                    with state.db:
                        state.db.execute(f"UPDATE jobs SET {col}=? WHERE id='j'", (bad,))
                    with self.assertRaises(ResourceError):
                        state.get("j")
                    with state.db:
                        state.db.execute(
                            "UPDATE jobs SET authority=?, process=NULL, result=NULL WHERE id='j'",
                            (state.encode(AUTH),),
                        )
            with state.db:
                state.db.execute("UPDATE jobs SET process='' WHERE id='j'")
            with self.assertRaises(ResourceError):
                state.get("j")
            state.close()

    def test_group_members_validates_pgid_and_subprocess_options(self):
        for bad in (0, -1, True, False, "10", 1.5):
            with self.subTest(bad=bad), self.assertRaises(ResourceError):
                group_members(bad)

        fake = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="10 10 S\n20 10 Z\n30 99 S\n", stderr=""
        )
        with mock.patch.object(acr.subprocess, "run", return_value=fake) as run_mock:
            self.assertEqual(group_members(10), [10, 20])
        kwargs = run_mock.call_args.kwargs
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")

        for stdout in ("10 10\n", "10 10 S extra\n", "bad row data\n"):
            bad_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")
            with self.subTest(stdout=stdout), mock.patch.object(acr.subprocess, "run", return_value=bad_proc):
                with self.assertRaises(ResourceError):
                    group_members(10)

        non_int = subprocess.CompletedProcess(args=[], returncode="0", stdout="10 10 S\n", stderr="")
        with mock.patch.object(acr.subprocess, "run", return_value=non_int):
            with self.assertRaises(ResourceError):
                group_members(10)

    def test_process_identity_non_linux_subprocess_options_and_returncode_check(self):
        fake_ps = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="Mon Jan  1 00:00:00 2026 42 S\n", stderr=""
        )
        fake_boot = subprocess.CompletedProcess(args=[], returncode=0, stdout="{ sec = 1 }\n", stderr="")
        with mock.patch.object(acr.sys, "platform", "darwin"), mock.patch.object(
            acr.subprocess, "run", side_effect=[fake_ps, fake_boot]
        ) as run_mock:
            ident = acr.process_identity(42)
        self.assertEqual(ident["pgid"], 42)
        for call in run_mock.call_args_list:
            self.assertIs(call.kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(call.kwargs["encoding"], "utf-8")
            self.assertEqual(call.kwargs["errors"], "replace")

        bad_rc = subprocess.CompletedProcess(args=[], returncode=None, stdout="", stderr="")
        with mock.patch.object(acr.sys, "platform", "darwin"), mock.patch.object(
            acr.subprocess, "run", return_value=bad_rc
        ):
            with self.assertRaises(ResourceError):
                acr.process_identity(42)

        bad_boot = subprocess.CompletedProcess(args=[], returncode=None, stdout="boot", stderr="")
        with mock.patch.object(acr.sys, "platform", "darwin"), mock.patch.object(
            acr.subprocess, "run", side_effect=[fake_ps, bad_boot]
        ):
            with self.assertRaises(ResourceError):
                acr.process_identity(42)

    def test_same_process_rejects_none_non_dict_and_missing_keys(self):
        base = {"pid": 10, "birth": "t1", "boot": "b1", "pgid": 10, "state": "S"}
        self.assertTrue(same_process(base, {**base, "state": "R"}))
        self.assertFalse(same_process(None, base))
        self.assertFalse(same_process(base, None))
        self.assertFalse(same_process("not-a-dict", base))
        self.assertFalse(same_process({}, {}))
        for key in ("pid", "birth", "boot", "pgid"):
            missing = {k: v for k, v in base.items() if k != key}
            self.assertFalse(same_process(missing, missing))
            self.assertFalse(same_process({**base, key: None}, {**base, key: None}))
        self.assertFalse(same_process({**base, "pid": True}, {**base, "pid": 1}))
        self.assertFalse(same_process({**base, "pid": 0}, {**base, "pid": 0}))
        self.assertFalse(same_process({**base, "birth": True}, {**base, "birth": 1}))

    def test_admission_refuses_symlink_dir_symlink_lock_fifo_lock_and_uses_nonblock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real)
            with self.assertRaises(ResourceError):
                with admission(sym_dir):
                    pass

            lock_sym_dir = root / "lock_sym"
            lock_sym_dir.mkdir()
            outside = root / "outside"
            outside.write_text("keep", encoding="utf-8")
            (lock_sym_dir / "admission.lock").symlink_to(outside)
            with self.assertRaises(ResourceError):
                with admission(lock_sym_dir):
                    pass

            fifo_dir = root / "fifo_dir"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "admission.lock")
            with self.assertRaises(ResourceError):
                with admission(fifo_dir):
                    pass

            if os.O_NONBLOCK:
                seen_flags = []
                real_open = os.open

                def capture_open(path, flags, *args):
                    if Path(path).name == "admission.lock":
                        seen_flags.append(flags)
                    return real_open(path, flags, *args)

                ok_dir = root / "ok_dir"
                with mock.patch.object(acr.os, "open", side_effect=capture_open):
                    with admission(ok_dir):
                        pass
                self.assertTrue(seen_flags)
                self.assertTrue(all(f & acr._O_NONBLOCK for f in seen_flags))

    def test_mark_admission_validation_symlink_nan_and_mode(self):
        record = {"generation": 1, "owner": {"agent": "a"}, "ownership_epoch": 2}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_role in ("", "bad\nrole", "bad\x00role", 123, None):
                with self.subTest(bad_role=bad_role), self.assertRaises(ResourceError):
                    mark_admission(root, bad_role, record, "draining", "att-1")

            for bad_record in ("nope", {}, {"generation": 1, "owner": "a"}):
                with self.subTest(bad_record=bad_record), self.assertRaises(ResourceError):
                    mark_admission(root, "pilot", bad_record, "draining", "att-1")

            outside = root / "outside.json"
            outside.write_text("keep", encoding="utf-8")
            target = admission_marker_path(root, "symrole")
            target.symlink_to(outside)
            with self.assertRaises(ResourceError):
                mark_admission(root, "symrole", record, "draining", "att-1")
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")

            ok_target = admission_marker_path(root, "pilot")
            mark_admission(root, "pilot", record, "draining", "att-1")
            before_bytes = ok_target.read_bytes()
            self.assertEqual(stat.S_IMODE(ok_target.lstat().st_mode), 0o600)
            self.assertEqual(json.loads(before_bytes)["state"], "draining")

            before_entries = set(p.name for p in root.iterdir())
            with self.assertRaises(ResourceError):
                mark_admission(root, "pilot", {**record, "generation": float("nan")}, "retired", "att-2")
            self.assertEqual(ok_target.read_bytes(), before_bytes)
            self.assertEqual(set(p.name for p in root.iterdir()), before_entries)

    def test_resources_init_refuses_relative_symlinks_sidecars_and_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ResourceError):
                Resources(Path("relative/path"))
            with self.assertRaises(ResourceError):
                Resources(root / "valid", admission_directory=Path("relative/adm"))
            with self.assertRaises(ResourceError):
                Resources(os.fsencode(root / "bytes"))
            with self.assertRaises(ResourceError):
                Resources(root / "valid", admission_directory="")

            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(ResourceError):
                Resources(sym_dir)
            with self.assertRaises(ResourceError):
                Resources(root / "ok", admission_directory=sym_dir)

            db_sym_dir = root / "db_sym"
            db_sym_dir.mkdir()
            outside = root / "outside"
            outside.write_text("x", encoding="utf-8")
            (db_sym_dir / "resources.sqlite3").symlink_to(outside)
            with self.assertRaises(ResourceError):
                Resources(db_sym_dir)

            for suffix in ("-wal", "-shm", "-journal"):
                side_dir = root / f"side_{suffix}"
                side_dir.mkdir()
                (side_dir / f"resources.sqlite3{suffix}").symlink_to(outside)
                with self.subTest(suffix=suffix), self.assertRaises(ResourceError):
                    Resources(side_dir)

            fifo_dir = root / "fifo_db"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "resources.sqlite3")
            with self.assertRaises(ResourceError):
                Resources(fifo_dir)

    def test_intent_complete_and_reconcile_validate_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            for bad_job in ("", "j\n1", "j\x001", 42):
                with self.subTest(bad_job=bad_job), self.assertRaises(ResourceError):
                    state.intent(bad_job, "claim", AUTH)
                with self.subTest(bad_job=bad_job), self.assertRaises(ResourceError):
                    state.get(bad_job)
            for bad_claim in ("", "c\t1", None):
                with self.subTest(bad_claim=bad_claim), self.assertRaises(ResourceError):
                    state.intent("j1", bad_claim, AUTH)
            with self.assertRaises(ResourceError):
                state.intent("j1", "claim", ["not-a-dict"])
            with self.assertRaises(ResourceError):
                state.intent("j1", "claim", {"bad": float("nan")})
            self.assertEqual(state.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)

            ident = {"pid": 100, "pgid": 100, "birth": "b", "boot": "bt", "state": "S"}
            state.inspect = lambda _: None
            state.members = lambda _: []
            state.intent("run", "claim", AUTH)
            with state.db:
                state.db.execute(
                    "UPDATE jobs SET state='RUNNING', process=? WHERE id='run'",
                    (state.encode(ident),),
                )
            with self.assertRaises(ResourceError):
                state.complete("run", ["not-a-dict"])
            with self.assertRaises(ResourceError):
                state.complete("run", {"bad": float("inf")})
            self.assertEqual(state.get("run")["state"], "RUNNING")

            state.intent("sp", "claim", AUTH)
            with state.db:
                state.db.execute(
                    "UPDATE jobs SET state='SPAWN_UNKNOWN', result=? WHERE id='sp'",
                    (state.encode({"launcher": {"birth": "missing-pid"}}),),
                )
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("sp", ["not-a-dict"])
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("sp", {"source": "x", "bad": float("nan")})
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("sp", {"source": "x", "no_child_proven": True, "launcher": {"birth": "missing-pid"}})
            self.assertEqual(state.get("sp")["state"], "SPAWN_UNKNOWN")

            with state.db:
                state.db.execute("UPDATE jobs SET result='[]' WHERE id='sp'")
            with self.assertRaises(ResourceError):
                state.reconcile_not_started("sp", {"source": "x", "no_child_proven": True})
            self.assertEqual(state.get("sp")["state"], "SPAWN_UNKNOWN")
            state.close()

    def test_run_job_validates_argv_and_authorize(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Resources(Path(tmp))
            for bad_argv in ([], (), "echo hi", [""], ["ok", ""], ["a\x00b"], [123]):
                with self.subTest(bad_argv=bad_argv), self.assertRaises(ResourceError):
                    run_job(state, job="j", claim="claim", authority=AUTH, argv=bad_argv, authorize=lambda *_: None)
            with self.assertRaises(ResourceError):
                run_job(state, job="j", claim="claim", authority=AUTH, argv=[sys.executable, "-c", "pass"], authorize="not-callable")
            self.assertEqual(state.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            state.close()


if __name__ == "__main__":
    unittest.main()
