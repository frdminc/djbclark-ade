"""Read-only local search across retained ADE messages and Atuin history."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import time


def connect(path, deadline):
    db = sqlite3.connect(
        path.resolve(strict=True).as_uri() + "?mode=ro", uri=True, timeout=1
    )
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
    return db


def messages(db, query, limit):
    mapped = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_sources'"
    ).fetchone()
    identity = (
        "(SELECT paseo_id FROM session_sources WHERE key=f.key)" if mapped else "NULL"
    )
    sql = f"""SELECT 'ade' source, f.agent harness, f.sid session, f.cwd,
              {identity} paseo_id, m.role, snippet(msgs,2,'[',']',' … ',32) excerpt
              FROM msgs m JOIN files f ON f.key=m.key WHERE msgs MATCH ?
              ORDER BY f.mtime DESC LIMIT ?"""
    phrase = '"' + query.replace('"', '""') + '"'
    return [dict(row) for row in db.execute(sql, (phrase, limit))]


def read_output(output):
    records = []
    total = 0
    for index, line in enumerate(iter(lambda: output.readline(2_000_001), "")):
        total += len(line)
        if total > 8_000_000 or index >= 100 or len(line) > 2_000_000:
            raise ValueError("output exceeds prototype limits")
        record = json.loads(line)
        if not isinstance(record, dict) or not isinstance(record.get("output"), str):
            raise ValueError("expected Atuin output search NDJSON")
        records.append(record)
    return records


def history(db, query, limit, output):
    columns = {r["name"] for r in db.execute("PRAGMA table_info(history)")}
    author = "author" if "author" in columns else "NULL"
    fields = f"""SELECT 'atuin' source, id, timestamp timestamp_unix_ns, hostname,
                session, cwd, command, exit, {author} AS recorded_author, NULL paseo_id FROM history WHERE deleted_at IS NULL"""
    hits = {}
    for record in output:
        row = db.execute(fields + " AND id=?", (record["id"],)).fetchone()
        if not row or any(
            row[k] != record[k]
            for k in ("command", "session", "timestamp_unix_ns", "cwd", "exit")
        ):
            continue
        if (
            query.casefold() in record["output"].casefold()
            or query.casefold() in row["command"].casefold()
        ):
            hits[row["id"]] = dict(row, output=record["output"])
    for row in db.execute(
        fields
        + " AND instr(lower(command),lower(?))>0 ORDER BY timestamp DESC LIMIT ?",
        (query, limit),
    ):
        hits.setdefault(row["id"], dict(row, output=None))
    return sorted(hits.values(), key=lambda r: r["timestamp_unix_ns"], reverse=True)[
        :limit
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ade", type=Path, required=True)
    parser.add_argument("--atuin", type=Path, required=True)
    parser.add_argument(
        "--output-stdin",
        action="store_true",
        help="read atuin output search --style ndjson",
    )
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("query")
    args = parser.parse_args()
    if not args.query.strip() or not 1 <= args.limit <= 100:
        parser.error("provide a nonempty phrase and a limit of 1–100 per source")
    result = {"errors": {}, "output_supplied": args.output_stdin}
    for name, path, search in [
        ("ade", args.ade, messages),
        ("atuin", args.atuin, history),
    ]:
        try:
            extra = ()
            if name == "atuin":
                extra = (read_output(sys.stdin) if args.output_stdin else [],)
            with closing(connect(path, time.monotonic() + 3)) as db:
                db.execute("BEGIN")
                result[name] = search(db, args.query, args.limit, *extra)
        except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as err:
            result["errors"][name] = str(err)
    print(json.dumps(result))
    return 2 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
