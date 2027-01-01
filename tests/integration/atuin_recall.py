"""Linux-only synthetic Atuin check. Supply absolute executable and recall paths."""

import hashlib
import json
import os
from pathlib import Path
import pty
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing

ATUIN, RECALL = [Path(p).resolve(strict=True) for p in sys.argv[1:]]
COMMAND = 'printf "%s\\n" "$PAYLOAD"'
AGENT = "fc2444fa-b100-42c0-9214-2f57c7a69fba"


def terminal(env, payload):
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(env["HOME"])
            os.execve(
                "/bin/bash", ["bash", "--noprofile", "-i"], dict(env, PAYLOAD=payload)
            )
        finally:
            os._exit(127)
    transcript = bytearray()

    def expect(marker):
        deadline = time.monotonic() + 15
        while marker not in transcript:
            if time.monotonic() >= deadline:
                raise TimeoutError(bytes(transcript[-800:]))
            if select.select([fd], [], [], 0.2)[0]:
                data = os.read(fd, 4096)
                if not data:
                    raise EOFError(bytes(transcript[-800:]))
                transcript.extend(data)
        del transcript[: transcript.index(marker) + len(marker)]

    try:
        expect(b"ready-ade>")
        os.write(fd, (COMMAND + "\n").encode())
        expect(payload.encode())
        expect(b"ready-ade>")
        time.sleep(
            0.35
        )  # Allow asynchronous PTY output delivery before shell teardown.
        os.write(fd, b"exit\n")
    finally:
        try:
            deadline = time.monotonic() + 8
            while True:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child:
                    assert os.waitstatus_to_exitcode(status) == 0, status
                    break
                if time.monotonic() > deadline:
                    os.kill(pid, 9)
                    os.waitpid(pid, 0)
                    raise TimeoutError("disposable bash exit")
                time.sleep(0.05)
        finally:
            os.close(fd)


def snapshot(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        return hashlib.sha256(db.serialize()).digest()


def run(home):
    env = dict(
        HOME=str(home),
        ATUIN_HOME=str(home / ".atuin"),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_DATA_HOME=str(home / "data"),
        XDG_CACHE_HOME=str(home / "cache"),
        XDG_RUNTIME_DIR=str(home),
        TMPDIR=str(home),
        USER="tester",
        LOGNAME="tester",
        PATH=f"{ATUIN.parent}:/usr/bin:/bin",
        TERM="xterm-256color",
        SHELL="/bin/bash",
        ATUIN_AUTO_SYNC="false",
        ATUIN_UPDATE_CHECK="false",
        ATUIN_DAEMON__SOCKET_PATH=str(home / "d.sock"),
    )
    cfg = home / ".atuin/config.toml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("""auto_sync = false
update_check = false
[daemon]
enabled = true
autostart = false
[pty_proxy]
enabled = true
[output]
enabled = true
""")
    (home / ".bashrc").write_text(
        'eval "$(atuin init bash)"\n[[ -n "$ATUIN_PTY_PROXY_ACTIVE" && -n "$ATUIN_SESSION" ]] || exit 71\nPS1="ready-ade> "\n'
    )
    ade = home / "ade.db"
    history = home / ".atuin/data/history.db"
    with closing(sqlite3.connect(ade)) as db:
        db.executescript("""
        CREATE TABLE files(key TEXT PRIMARY KEY,agent,sid,cwd,mtime);
        CREATE TABLE session_sources(key TEXT PRIMARY KEY,paseo_id);
        CREATE VIRTUAL TABLE msgs USING fts5(key UNINDEXED,role UNINDEXED,text,tokenize='porter unicode61');
        INSERT INTO files VALUES('old','claude','s','/',1);
        INSERT INTO msgs VALUES('old','assistant','adeproof archived');
        """)
        db.execute("INSERT INTO session_sources VALUES('old',?)", (AGENT,))
        db.commit()

    def atuin(*args):
        return subprocess.check_output(
            [ATUIN, *args], env=env, cwd=home, timeout=10, text=True
        )

    def recall(q, data="", path=ade, code=0):
        proc = subprocess.run(
            [
                sys.executable,
                RECALL,
                "--ade",
                path,
                "--atuin",
                history,
                "--output-stdin",
                q,
            ],
            cwd=home,
            env=env,
            input=data,
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert proc.returncode == code, (proc.stdout, proc.stderr)
        return json.loads(proc.stdout)

    atuin("store", "status")
    daemon = subprocess.Popen(
        [ATUIN, "daemon", "start", "--show-logs"], env=env, cwd=home
    )
    try:
        for _ in range(100):
            if (home / "d.sock").exists():
                break
            assert daemon.poll() is None
            time.sleep(0.1)
        else:
            raise TimeoutError("daemon socket")
        for marker in ("adeproof first", "adeproof second"):
            terminal(env, marker)
        cold = time.monotonic()
        for _ in range(20):
            data = atuin("output", "search", "--style", "ndjson", "--", "adeproof")
            if len(data.splitlines()) >= 2:
                break
            time.sleep(0.3)
        cold_ms = 1000 * (time.monotonic() - cold)
        records = [json.loads(line) for line in data.splitlines()]
        assert len(records) == 2, records
        assert len({r["session"] for r in records}) == 2
        before = [snapshot(p) for p in (history, ade)]
        for label in ("first", "repeat"):
            start = time.monotonic()
            if label == "repeat":
                data = atuin("output", "search", "--style", "ndjson", "--", "adeproof")
            result = recall("adeproof", data)
            print(
                label,
                "recall_ms",
                round(
                    1000 * (time.monotonic() - start)
                    + (cold_ms if label == "first" else 0),
                    2,
                ),
                flush=True,
            )
            assert result["ade"][0]["paseo_id"] == AGENT
            hits = result["atuin"]
            assert len(hits) == 2 and all(
                r["command"] == COMMAND and r["exit"] == 0 and r["paseo_id"] is None
                for r in hits
            ), hits
            assert [r["output"].strip() for r in hits] == [
                "adeproof second",
                "adeproof first",
            ], hits
        assert len(recall("PAYLOAD")["atuin"]) == 2
        assert "ade" in recall("adeproof", data, home / "absent", 2)["errors"]
        assert before == [snapshot(p) for p in (history, ade)]
    finally:
        try:
            atuin("daemon", "stop")
            daemon.wait(timeout=10)
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait()
    assert daemon.returncode == 0
    # Change only a throwaway copy to simulate a deletion after output export.
    copied = home / "copy.db"
    with (
        closing(sqlite3.connect(history)) as src,
        closing(sqlite3.connect(copied)) as dest,
    ):
        src.backup(dest)
        dest.execute("UPDATE history SET deleted_at=1 WHERE id=?", (records[0]["id"],))
        dest.commit()
    history = copied
    hits = recall("adeproof", data)["atuin"]
    assert [r["id"] for r in hits] == [records[1]["id"]]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp))
    assert not Path(tmp).exists()
    print("PASS: synthetic PTY capture, recall, integrity and cleanup")
