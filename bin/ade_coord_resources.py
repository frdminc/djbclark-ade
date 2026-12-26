"""Claim-attached process evidence. Unknown launches block transfer; idle is not evidence.

This ledger covers explicitly managed jobs. A caller must also retire the writer,
inspect workspace users, and reconcile external operations before issuing a
quiescence certificate. Neither a PID nor this ledger fences arbitrary writes.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from typing import Callable

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


class ResourceError(RuntimeError):
    pass


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value)


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(raw: str) -> float:
    try:
        value = float(raw)
    except (OverflowError, ValueError) as exc:
        raise ValueError("invalid JSON float") from exc
    if not math.isfinite(value):
        raise ValueError("non-finite JSON float")
    return value


def _loads_strict(text: str):
    if not isinstance(text, str):
        raise ResourceError("corrupt resource ledger JSON")
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise ResourceError("corrupt resource ledger JSON") from exc


def _coerce_dir_path(raw: object, *, require_absolute: bool = False) -> Path:
    if isinstance(raw, (bytes, bytearray, bool)) or not isinstance(raw, (str, os.PathLike)):
        raise ResourceError("state directory must be a valid path")
    try:
        fspath = os.fspath(raw)
    except (TypeError, ValueError) as exc:
        raise ResourceError("state directory must be a valid path") from exc
    if not isinstance(fspath, str) or not fspath.strip() or _has_ctrl(fspath):
        raise ResourceError("state directory must be a valid path")
    path = Path(fspath)
    if require_absolute and not path.is_absolute():
        raise ResourceError("state directory must be an absolute real directory")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return path
    except OSError as exc:
        raise ResourceError("state directory unavailable") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ResourceError("state directory must be an absolute real directory" if require_absolute
                            else "state directory must be a real directory")
    return path


def _reject_non_regular_if_exists(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ResourceError(f"cannot inspect {label}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ResourceError(f"{label} must be a regular file")


def _safe_open_regular_rw(path: Path) -> int:
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, 0o600)
    except OSError as exc:
        raise ResourceError(f"cannot safely open {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ResourceError(f"{path.name} must be a regular file")
        os.fchmod(fd, 0o600)
    except ResourceError:
        os.close(fd)
        raise
    except OSError as exc:
        os.close(fd)
        raise ResourceError(f"cannot safely open {path.name}") from exc
    except BaseException:
        os.close(fd)
        raise
    return fd


def process_identity(pid: int) -> dict | None:
    """Return birth identity, not a command line. Inspection failure is unknown."""
    if type(pid) is not int or pid <= 0:
        raise ResourceError("invalid process id")
    if sys.platform.startswith("linux"):
        root = Path("/proc")
        try:
            stat_text = (root / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
            fields = stat_text.rsplit(") ", 1)[1].split()
            boot = (root / "sys/kernel/random/boot_id").read_text(encoding="utf-8", errors="replace").strip()
            return {"pid": pid, "birth": fields[19], "boot": boot,
                    "pgid": int(fields[2]), "state": fields[0]}
        except FileNotFoundError:
            return None
        except (OSError, IndexError, ValueError) as exc:
            raise ResourceError("process inspection unavailable") from exc
    # ps is a read-only census. Full argv/env are deliberately never collected.
    try:
        p = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart=,pgid=,stat="],
                           stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                           errors="replace", timeout=10, check=False)
        if type(p.returncode) is not int:
            raise ResourceError("process inspection unavailable")
        if p.returncode == 1 and not p.stdout.strip():
            return None
        if p.returncode:
            raise ResourceError("process inspection unavailable")
        fields = p.stdout.split()
        if len(fields) != 7:
            raise ResourceError("process identity unreadable")
        boot_proc = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"],
                                   stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                                   errors="replace", timeout=10, check=True)
        if type(boot_proc.returncode) is not int:
            raise ResourceError("process inspection unavailable")
        boot = boot_proc.stdout.strip()
        return {"pid": pid, "birth": " ".join(fields[:5]), "boot": boot,
                "pgid": int(fields[5]), "state": fields[6]}
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise ResourceError("process inspection unavailable") from exc


def group_members(pgid: int) -> list[int]:
    if type(pgid) is not int or pgid <= 0:
        raise ResourceError("invalid process group id")
    try:
        p = subprocess.run(["/bin/ps", "-axo", "pid=,pgid=,stat="],
                           stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                           errors="replace", timeout=10, check=True)
        if type(p.returncode) is not int:
            raise ResourceError("process group inspection unavailable")
        members = []
        for line in p.stdout.splitlines():
            parts = line.split()
            if len(parts) != 3:
                raise ResourceError("process group inspection unavailable")
            pid, group, _state = parts
            if int(group) == pgid:
                # Zombies cannot write, but retain them as blockers until reaped.
                members.append(int(pid))
        return sorted(members)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise ResourceError("process group inspection unavailable") from exc


def same_process(left, right):
    """Scheduling state is mutable; PID, birth, boot and group bind identity."""
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    for key in ("pid", "pgid"):
        lv, rv = left.get(key), right.get(key)
        if type(lv) is not int or type(rv) is not int or lv <= 0 or lv != rv:
            return False
    for key in ("birth", "boot"):
        lv, rv = left.get(key), right.get(key)
        if lv is None or rv is None or type(lv) is not type(rv) or lv != rv:
            return False
    return True


@contextmanager
def admission(directory):
    """One barrier for fresh online admission/birth bind and every drain phase."""
    directory = _coerce_dir_path(directory)
    try:
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ResourceError("cannot create admission directory") from exc
    fd = _safe_open_regular_rw(directory / "admission.lock")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def admission_marker_path(directory, role):
    directory = _coerce_dir_path(directory)
    if not isinstance(role, str) or not role or _has_ctrl(role):
        raise ResourceError("invalid role id")
    return directory / ("admission-" + hashlib.sha256(role.encode("utf-8")).hexdigest() + ".json")


def mark_admission(directory, role, record, state, attempt):
    """Durable deny marker for the waiting provider-open hook, never a grant."""
    directory = _coerce_dir_path(directory)
    target = admission_marker_path(directory, role)
    if not isinstance(record, dict) or any(k not in record for k in ("generation", "owner", "ownership_epoch")):
        raise ResourceError("invalid admission record")
    _reject_non_regular_if_exists(target, "admission marker")
    value = {
        "role_id": role,
        "generation": record["generation"],
        "owner": record["owner"],
        "ownership_epoch": record["ownership_epoch"],
        "state": state,
        "attempt_id": attempt,
    }
    try:
        payload = json.dumps(value, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ResourceError("invalid admission marker JSON") from exc
    fd, temp = tempfile.mkstemp(dir=directory)
    try:
        try:
            os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        _reject_non_regular_if_exists(target, "admission marker")
        os.replace(temp, target)
        parent = os.open(directory, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    except BaseException:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
        raise


class Resources:
    def __init__(self, directory: Path, *, inspect: Callable = process_identity,
                 members: Callable = group_members, admission_directory: Path | None = None):
        directory = _coerce_dir_path(directory, require_absolute=True)
        self.admission_directory = (
            _coerce_dir_path(admission_directory, require_absolute=True)
            if admission_directory is not None
            else directory
        )
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            dir_fd = os.open(directory, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            try:
                os.fchmod(dir_fd, 0o700)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise ResourceError("cannot initialize state directory") from exc
        path = directory / "resources.sqlite3"
        _reject_non_regular_if_exists(path, "state database")
        for suffix in ("-wal", "-shm", "-journal"):
            _reject_non_regular_if_exists(
                directory / ("resources.sqlite3" + suffix),
                f"state database {suffix} sidecar",
            )
        fd = _safe_open_regular_rw(path)
        os.close(fd)
        try:
            self.db = sqlite3.connect(path, timeout=10)
        except (sqlite3.Error, OSError) as exc:
            raise ResourceError("cannot open state database") from exc
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=10000")
            self.db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, claim TEXT NOT NULL, authority TEXT NOT NULL,
                state TEXT NOT NULL, process TEXT, result TEXT, created REAL NOT NULL)""")
            self.db.commit()
        except (sqlite3.Error, OSError) as exc:
            self.db.close()
            raise ResourceError("cannot initialize state database") from exc
        self.inspect, self.members = inspect, members

    def close(self):
        self.db.close()

    @staticmethod
    def encode(value):
        try:
            return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ResourceError("value is not valid finite JSON") from exc

    def intent(self, job: str, claim: str, authority: dict):
        if (
            not isinstance(job, str) or not job or _has_ctrl(job)
            or not isinstance(claim, str) or not claim or _has_ctrl(claim)
            or not isinstance(authority, dict)
        ):
            raise ResourceError("job, claim and authority required")
        packed = self.encode(authority)
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO jobs VALUES (?,?,?,'START_UNKNOWN',NULL,NULL,?)",
                            (job, claim, packed, time.time()))
            row = self.get(job)
            if row["claim"] != claim or row["authority"] != authority:
                raise ResourceError("immutable job identity conflict")
        return row

    def get(self, job: str):
        if not isinstance(job, str) or not job or _has_ctrl(job):
            raise ResourceError("invalid job id")
        row = self.db.execute("SELECT id,claim,authority,state,process,result FROM jobs WHERE id=?",
                              (job,)).fetchone()
        if row is None:
            raise ResourceError("unknown job")
        return {"id": row[0], "claim": row[1], "authority": _loads_strict(row[2]), "state": row[3],
                "process": _loads_strict(row[4]) if row[4] is not None else None,
                "result": _loads_strict(row[5]) if row[5] is not None else None}

    def _cas(self, row, *, state, process=None, result=None):
        changed = self.db.execute(
            "UPDATE jobs SET state=?,process=?,result=? WHERE id=? AND state=? AND process IS ? AND result IS ?",
            (state, self.encode(process) if process is not None else None,
             self.encode(result) if result is not None else None, row["id"], row["state"],
             self.encode(row["process"]) if row["process"] is not None else None,
             self.encode(row["result"]) if row["result"] is not None else None)).rowcount
        if changed != 1:
            raise ResourceError("job changed concurrently; reconcile current state")

    def spawned(self, job: str, pid: int):
        identity = self.inspect(pid)
        if identity is None or identity["pgid"] != pid:
            raise ResourceError("managed job must have its own observed process group")
        with self.db:
            row = self.get(job)
            if row["state"] not in ("START_UNKNOWN", "SPAWN_UNKNOWN") or row["process"] is not None:
                raise ResourceError("job already bound; never retry an uncertain launch")
            self._cas(row, state="RUNNING", process=identity)
        return self.get(job)

    def complete(self, job: str, result: dict):
        if not isinstance(result, dict):
            raise ResourceError("job result must be a dict")
        self.encode(result)
        row = self.get(job)
        identity = row["process"]
        if not identity or row["state"] not in ("RUNNING", "QUIESCENT"):
            raise ResourceError("unknown launch requires independent reconciliation")
        if same_process(self.inspect(identity["pid"]), identity) or self.members(identity["pgid"]):
            raise ResourceError("job process or group still exists")
        with self.db:
            if row["state"] == "QUIESCENT" and row["result"] != result:
                raise ResourceError("immutable job result conflict")
            self._cas(row, state="QUIESCENT", process=identity, result=result)
        return self.get(job)

    def reconcile_not_started(self, job: str, evidence: dict):
        """Independent evidence is required; absent PID alone is insufficient.

        Consumed spawn permission additionally requires verified no-child evidence
        and a stopped bound launcher, or a recorded Popen OSError. Never re-spawn.
        """
        if not isinstance(evidence, dict) or not evidence:
            raise ResourceError("independent launch reconciliation evidence required")
        self.encode(evidence)
        with self.db:
            row = self.get(job)
            if row["state"] not in ("START_UNKNOWN", "SPAWN_UNKNOWN") or row["process"] is not None:
                raise ResourceError("only unknown unbound launch may be reconciled")
            if row["state"] == "SPAWN_UNKNOWN":
                launch = row["result"]
                if launch is None:
                    launch = {}
                elif not isinstance(launch, dict):
                    raise ResourceError("corrupt launch record")
                launcher = launch.get("launcher")
                if evidence.get("no_child_proven") is not True or not evidence.get("source"):
                    raise ResourceError("consumed launch requires independent no-child proof")
                if not launch.get("popen_failed"):
                    if (
                        not isinstance(launcher, dict)
                        or type(launcher.get("pid")) is not int
                        or launcher["pid"] <= 0
                        or evidence.get("launcher") != launcher
                        or same_process(self.inspect(launcher["pid"]), launcher)
                    ):
                        raise ResourceError("launcher must be proven stopped before reconciliation")
            self._cas(row, state="NOT_STARTED", result={"evidence": evidence, "launch": row["result"]})
        return self.get(job)

    def quiescence(self, claim: str, authority: dict):
        rows = [self.get(r[0]) for r in self.db.execute("SELECT id FROM jobs WHERE claim=?", (claim,))]
        blockers = []
        for row in rows:
            if row["state"] not in ("QUIESCENT", "NOT_STARTED"):
                blockers.append(row["id"])
                continue
            identity = row["process"]
            if identity and (same_process(self.inspect(identity["pid"]), identity) or self.members(identity["pgid"])):
                blockers.append(row["id"])
        return {"claim": claim, "authority": authority, "jobs_stopped": not blockers,
                "blockers": blockers, "jobs": rows, "scope": "explicitly tracked jobs only"}


def run_job(resources: Resources, *, job: str, claim: str, authority: dict, argv: list[str],
            authorize: Callable, output=None, env=None):
    """Caller supplies an ONLINE authority check. A launch is never auto-retried."""
    if (
        not isinstance(argv, (list, tuple))
        or len(argv) == 0
        or not all(isinstance(x, str) and x and "\x00" not in x for x in argv)
    ):
        raise ResourceError("command argv required")
    if not callable(authorize):
        raise ResourceError("authorize callback required")
    with admission(resources.admission_directory):
        authorize(claim, authority)
        prior = resources.intent(job, claim, authority)
        # A repeated intent is ambiguous even when its PID has not been recorded.
        if prior["state"] != "START_UNKNOWN":
            raise ResourceError("job identity already used")
        # Atomically consume launch permission BEFORE spawning. A death in this gap
        # remains unknown and blocks handoff; it must never cause a duplicate spawn.
        with resources.db:
            changed = resources.db.execute("UPDATE jobs SET state='SPAWN_UNKNOWN',result=? WHERE id=? AND state='START_UNKNOWN' AND process IS NULL",
                                           (resources.encode({"launcher": resources.inspect(os.getpid())}), job)).rowcount
        if changed != 1:
            raise ResourceError("job launch already attempted")
        try:
            process = subprocess.Popen(
                argv, start_new_session=True, stdin=subprocess.DEVNULL,
                stdout=output, stderr=output, env=env,
            )
        except OSError:
            # Popen waits/reaps a failed exec before raising. Preserve consumed intent
            # and its no-child evidence for explicit reconciliation; never retry it.
            with resources.db:
                row = resources.get(job)
                if row["state"] == "SPAWN_UNKNOWN" and row["process"] is None:
                    resources._cas(row, state="SPAWN_UNKNOWN", result={**(row["result"] or {}), "popen_failed": True})
            raise
        resources.spawned(job, process.pid)
    code = process.wait()
    resources.complete(job, {"exit_code": code})
    return code
