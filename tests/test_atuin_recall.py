import json
from pathlib import Path
import sqlite3
import subprocess
import sys

SCRIPT = Path(__file__).resolve().parents[1] / "skills/session-finder/recall.py"


def test_recall(tmp_path):
    a = tmp_path / "ade ?"
    b = tmp_path / "atuin"
    db = sqlite3.connect(a)
    db.executescript("""
    CREATE VIRTUAL TABLE msgs USING fts5(key UNINDEXED, role UNINDEXED, text, tokenize='porter unicode61');
    CREATE TABLE files(key TEXT PRIMARY KEY,agent,sid,cwd,mtime);
    INSERT INTO files VALUES('k','claude','s','/',1);
    INSERT INTO msgs VALUES('k','assistant','fix succeeded');
    CREATE TABLE session_sources(key TEXT PRIMARY KEY,paseo_id);
    INSERT INTO session_sources VALUES('k','known');
    """)
    db.close()
    db = sqlite3.connect(b)
    db.executescript("""
    CREATE TABLE history(id TEXT PRIMARY KEY,timestamp,hostname,session,cwd,command,exit,deleted_at);
    INSERT INTO history VALUES('1',2,'h','s','/','fix',0,NULL),
    ('2',3,'h','s','/','fix again',1,4),('3',4,'h','s','/','run',0,NULL);
    """)
    db.close()
    before = [p.read_bytes() for p in (a, b)]

    def run(data, code=0):
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--ade",
                str(a),
                "--atuin",
                str(b),
                "--output-stdin",
                "fix",
            ],
            text=True,
            input=data,
            capture_output=True,
            timeout=10,
        )
        assert proc.returncode == code, proc.stdout + proc.stderr
        return json.loads(proc.stdout)

    hit = dict(
        id="3",
        timestamp_unix_ns=4,
        session="s",
        cwd="/",
        command="run",
        exit=0,
        output="fix complete",
    )
    result = run(json.dumps(hit))
    assert result["ade"][0]["paseo_id"] == "known"
    assert [(r["id"], r["output"], r["paseo_id"]) for r in result["atuin"]] == [
        ("3", "fix complete", None),
        ("1", None, None),
    ]
    assert run(json.dumps(dict(hit, session="different")))["atuin"][0]["output"] is None
    assert run("bad", 2)["ade"]
    assert before == [p.read_bytes() for p in (a, b)]
    b.unlink()
    assert run("", 2)["ade"] and not b.exists()


def test_recorded_author_is_separate_from_paseo(tmp_path):
    db = sqlite3.connect(tmp_path / "history")
    db.executescript("""
    CREATE TABLE history(id TEXT PRIMARY KEY,timestamp,hostname,session,cwd,command,exit,deleted_at,author);
    INSERT INTO history VALUES('1',2,'h','s','/','fix',0,NULL,'codex');
    """)
    db.close()
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--ade",
            str(tmp_path / "missing"),
            "--atuin",
            str(tmp_path / "history"),
            "fix",
        ],
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert proc.returncode == 2
    hit = json.loads(proc.stdout)["atuin"][0]
    assert hit["recorded_author"] == "codex" and hit["paseo_id"] is None


def test_deletion_before_pipe_eof(tmp_path, monkeypatch, capsys):
    import io
    import runpy
    from contextlib import closing

    history = tmp_path / "history"
    with closing(sqlite3.connect(history)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.executescript("""
        CREATE TABLE history(id TEXT PRIMARY KEY,timestamp,hostname,session,cwd,command,exit,deleted_at);
        INSERT INTO history VALUES('1',2,'h','s','/','run',0,NULL);
        """)

        class SlowPipe(io.StringIO):
            def readline(self, size=-1):
                line = super().readline(size)
                if not line:
                    writer.execute("UPDATE history SET deleted_at=3")
                    writer.commit()
                return line

        hit = dict(
            id="1",
            timestamp_unix_ns=2,
            session="s",
            cwd="/",
            command="run",
            exit=0,
            output="fix",
        )
        monkeypatch.setattr(sys, "stdin", SlowPipe(json.dumps(hit) + "\n"))
        monkeypatch.setattr(
            sys,
            "argv",
            [
                str(SCRIPT),
                "--ade",
                str(tmp_path / "absent"),
                "--atuin",
                str(history),
                "--output-stdin",
                "fix",
            ],
        )
        assert runpy.run_path(str(SCRIPT))["main"]() == 2
        assert json.loads(capsys.readouterr().out)["atuin"] == []
