"""Pi pool acceptance for automatic routing (ade/auto / bin/pi-default).

Reads config/pi-pool-acceptance.toml. A Pi [[service]] in config/routing.toml
(`agent = "pi"`) with no row, or with accepted = false, cannot win automatic
routing. Manual model pins are unchanged. The operator flips accepted = true
per pool after continuation/quota/identity acceptance (docs/pi-defaults.md).

  ade-pi-pools ls [--json]       list every acceptance row and routing Pi services
  ade-pi-pools check [--json]    exit 0 when every routing Pi service is accepted;
                                 exit 2 when any is missing or accepted=false;
                                 exit 1 on usage or an unreadable config

PI_POOL_ACCEPTANCE redirects the file (tests).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tomllib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import route_agent as router

REPO = Path(__file__).resolve().parent.parent


def acceptance_path() -> Path:
    raw = os.environ.get("PI_POOL_ACCEPTANCE")
    if raw is None or not raw.strip():
        return REPO / "config" / "pi-pool-acceptance.toml"
    if "\x00" in raw:
        raise ValueError("PI_POOL_ACCEPTANCE contains a NUL byte")
    try:
        return Path(raw.strip()).expanduser()
    except RuntimeError as exc:
        raise ValueError(f"cannot expand PI_POOL_ACCEPTANCE: {exc}") from exc


def _coerce_roles(raw: object) -> list[str]:
    if raw is None or isinstance(raw, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(raw, Iterable):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            stripped = item.strip()
            if stripped:
                out.append(stripped)
    return out


def _clean_text(value: object) -> str:
    s = value if isinstance(value, str) else str(value)
    cleaned = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in s)
    return " ".join(cleaned.split())


def load_acceptance(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Return `{pool: {accepted: bool, note: str, ...}}`. Missing file → {}. Unreadable → raise.
    The reader is `route_agent.load_pi_acceptance`, the one `route`/`plan` apply too."""
    return router.load_pi_acceptance(path or acceptance_path())


def routing_pi_services() -> list[str]:
    return sorted({router.pi_acceptance_pool(s) for s in router.SERVICES
                   if (s.acp_agent == "pi" or s.fallback_agent == "pi")
                   and not s.retired and not router.is_never_routed(s.name)})


def unaccepted_auto_services(path: Path | None = None, *, role: str | None = None) -> set[str]:
    """Pi routing services that must not win ade/auto (missing row or accepted=false, unless granted via accepted_for_roles)."""
    return router.pi_unaccepted_services(path or acceptance_path(), role=role)


def status_rows(path: Path | None = None) -> list[dict[str, Any]]:
    """One row per acceptance-file pool and every routing Pi service not listed there."""
    rows = load_acceptance(path)
    if not isinstance(rows, Mapping):
        raise ValueError("acceptance data must be a mapping")
    if any(not isinstance(k, str) for k in rows):
        raise ValueError("acceptance pool keys must be strings")
    pi = set(routing_pi_services())
    names = sorted(set(rows) | pi)
    out = []
    for name in names:
        raw_row = rows.get(name)
        row = raw_row if isinstance(raw_row, Mapping) else {}
        in_routing = name in pi
        accepted = bool(row.get("accepted") is True)
        roles = _coerce_roles(row.get("accepted_for_roles"))
        raw_note = row.get("note")
        note = raw_note if isinstance(raw_note, str) else ""
        out.append({
            "pool": name,
            "accepted": accepted,
            "accepted_for_roles": roles,
            "in_routing_pi": in_routing,
            "note": note,
            "blocks_auto": in_routing and not accepted,
        })
    return out


def check_auto(path: Path | None = None) -> tuple[int, list[dict[str, Any]], list[str]]:
    """Return (exit_code, rows, blocking_pool_names). 0 ready, 2 blocked."""
    rows = status_rows(path)
    blocking = [r["pool"] for r in rows if r["blocks_auto"]]
    # A routing Pi service with no acceptance row appears in status_rows via | pi.
    return (0 if not blocking else 2, rows, blocking)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="ade-pi-pools",
        description="Pi pool acceptance gate for automatic routing (docs/pi-defaults.md).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, help_text in (
        ("ls", "list acceptance rows and routing Pi services"),
        ("check", "exit 2 until every routing Pi service is accepted"),
    ):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("--json", action="store_true", help="print machine-readable JSON")
    a = p.parse_args(argv)
    try:
        if a.cmd == "ls":
            rows = status_rows()
            if a.json:
                print(json.dumps({"schema_version": 1, "path": str(acceptance_path()),
                                  "pools": rows}, allow_nan=False))
            else:
                print(f"# {_clean_text(str(acceptance_path()))}")
                for r in rows:
                    flag = "accepted" if r["accepted"] else "UNACCEPTED"
                    cleaned_roles = [c for role in (r.get("accepted_for_roles") or ()) if (c := _clean_text(role))]
                    roles_txt = f" (roles: {', '.join(cleaned_roles)})" if cleaned_roles else ""
                    route = "routing-pi" if r["in_routing_pi"] else "checklist"
                    cleaned_note = _clean_text(r["note"]) if r["note"] else ""
                    note = f" — {cleaned_note}" if cleaned_note else ""
                    print(f"{_clean_text(r['pool'])}: {flag}{roles_txt} [{route}]{note}")
            return 0
        code, rows, blocking = check_auto()
        if a.json:
            print(json.dumps({"schema_version": 1, "path": str(acceptance_path()),
                              "ready": code == 0, "blocking": blocking, "pools": rows},
                             allow_nan=False))
        else:
            if code == 0:
                print("ade-pi-pools: every routing Pi service is accepted for automatic routing")
            else:
                print("ade-pi-pools: automatic routing blocked until the operator flips "
                      f"accepted=true for: {', '.join(_clean_text(b) for b in blocking)} "
                      f"(edit {_clean_text(str(acceptance_path()))}; docs/pi-defaults.md)", file=sys.stderr)
                for r in rows:
                    if r["blocks_auto"]:
                        print(f"  {_clean_text(r['pool'])}: accepted=false or missing", file=sys.stderr)
        return code
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, RecursionError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        print(f"ade-pi-pools: {_clean_text(e)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
