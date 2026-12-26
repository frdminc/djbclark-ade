"""Read-only title search over Paseo snapshots and optional local projections."""
from __future__ import annotations

import argparse
import json
import math
import os
import stat
import subprocess
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path
from uuid import UUID

import ade_paseo_client as paseo

MIRROR_LIMIT = 2 * 1024 * 1024
REGISTRY_LIMIT = 8 * 1024 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MAX_CLI_JSON_BYTES = 16 * 1024 * 1024


def clean(value: str) -> str:
    return "".join(c for c in value if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))


def _has_ctrl(value: str) -> bool:
    return any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in value)


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_nonfinite(token: str):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number: {token!r}")
    return value


def _loads_strict(text: str):
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError(str(exc)) from exc


def field(record: dict, *keys: str) -> str | None:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def read_bounded(path: Path, limit: int) -> bytes:
    if type(limit) is not int or limit < 0:
        return b""
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(os.fspath(path), flags)
    except (OSError, ValueError, TypeError):
        return b""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return b""
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = limit + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return b""
        return b"".join(chunks)
    except OSError:
        return b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def parse(raw: bytes) -> dict:
    if not isinstance(raw, (bytes, bytearray)):
        return {}
    try:
        value = _loads_strict(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _safe_home() -> Path | None:
    raw = os.environ.get("HOME", "")
    if not raw or raw != raw.strip() or _has_ctrl(raw) or not os.path.isabs(raw):
        return None
    return Path(raw)


def _safe_path(raw: str | None) -> Path | None:
    if not isinstance(raw, str):
        return None
    if not raw.strip() or _has_ctrl(raw):
        return None
    return Path(raw)


def _default_state_path(relative: str) -> Path | None:
    home = _safe_home()
    return home / relative if home is not None else None


def read_mirror() -> dict[tuple[str, str], list[str]]:
    env_path = os.environ.get("ADE_NAME_HISTORY_FILE")
    if env_path:
        path = _safe_path(env_path)
    else:
        path = _default_state_path(".local/state/djbclark-ade/name-history.jsonl")
    if path is None:
        return {}
    names = defaultdict(list)
    for line in read_bounded(path, MIRROR_LIMIT).splitlines():
        row = parse(line)
        server_id = field(row, "serverId")
        agent_id = field(row, "agentId")
        name = field(row, "name", "title")
        if server_id and agent_id and name:
            names[server_id, agent_id].append(name)
    return names


def read_aliases() -> dict:
    """Read the local JetStream enrollment projection without contacting NATS."""
    config_env = os.environ.get("ADE_COORD_CONFIG")
    if config_env:
        if not config_env.strip() or _has_ctrl(config_env):
            return {}
        config_path = config_env
    else:
        marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER")
        if marker_env:
            marker = _safe_path(marker_env)
        else:
            marker = _default_state_path(".local/state/ade-coord/enrollment.json")
        if marker is None:
            return {}
        config_path = field(parse(read_bounded(marker, 65536)), "config")
    if not config_path or not config_path.strip() or _has_ctrl(config_path):
        return {}
    config = parse(read_bounded(Path(config_path), REGISTRY_LIMIT))
    generation = field(config, "generation")
    state_dir = field(config, "state_dir")
    manifest_path = field(config, "generation_manifest")
    if not (generation and state_dir and manifest_path and
            not _has_ctrl(state_dir) and not _has_ctrl(manifest_path) and
            Path(state_dir).is_absolute() and Path(manifest_path).is_absolute()):
        return {}
    manifest = parse(read_bounded(Path(manifest_path), 65536))
    if manifest.get("generation") != generation or manifest.get("reconciled") is not True:
        return {}
    registry = parse(read_bounded(Path(state_dir) / "enrolled_registry.json", REGISTRY_LIMIT))
    aliases = config.get("aliases")
    aliases = dict(aliases) if isinstance(aliases, dict) else {}
    if registry.get("version") == 1 and registry.get("generation") == generation:
        dynamic = registry.get("aliases")
        if isinstance(dynamic, dict):
            aliases = {**dynamic, **aliases}
    return aliases


def coordination_identity(agent_id: str, aliases: dict) -> tuple[str | None, str | None]:
    if not isinstance(agent_id, str) or not isinstance(aliases, dict):
        return None, None
    try:
        canonical_id = str(UUID(agent_id))
    except (TypeError, ValueError):
        return None, None
    subject = f"ade.v1.alias.{canonical_id}"
    role = field(aliases, canonical_id, subject)
    return (role, subject) if role else (None, None)


def history(row: dict):
    names = row.get("nameHistory")
    if isinstance(names, list):
        for entry in names:
            name = field(entry, "name", "title") if isinstance(entry, dict) else entry
            if isinstance(name, str):
                yield name


def archived(row: dict) -> bool:
    return row.get("archived") is True or bool(row.get("archivedAt")) or row.get("status") == "archived"


def matches(query: str, *, exact: bool, include_archived: bool, selected_server: str | None,
            server: str, agents: list[dict], workspaces: list[dict], mirror: dict, aliases: dict) -> list[dict]:
    windows = {
        (field(w, "serverId") or server, field(w, "id", "workspaceId")): w for w in workspaces
        if field(w, "id", "workspaceId")
    }
    results = []
    for agent in agents:
        server_id = field(agent, "serverId") or server
        agent_id = field(agent, "id", "agentId")
        is_archived = archived(agent)
        if not agent_id or (selected_server and selected_server != server_id) or (is_archived and not include_archived):
            continue
        workspace_id = field(agent, "workspaceId")
        window = windows.get((server_id, workspace_id), {})
        current = field(agent, "title", "name")
        groups = (
            ("current", (current, field(window, "title", "name"))),
            ("nameHistory", (*history(agent), *history(window))),
            ("mirror", mirror.get((server_id, agent_id), ())),
        )
        match = next(
            ((source, name) for source, names in groups for raw in names
             if raw and (name := clean(raw))
             and (name.casefold() == query if exact else query in name.casefold())),
            None,
        )
        if match is None:
            continue
        source, name = match
        role, alias = coordination_identity(agent_id, aliases)
        row = {
            "agentId": agent_id, "workspaceId": workspace_id, "serverId": server_id,
            "currentTitle": current, "matchedName": name, "matchedIn": source,
            "archived": is_archived, "cwd": field(agent, "cwd"), "roleId": role, "alias": alias,
        }
        results.append({key: clean(value) if isinstance(value, str) else value for key, value in row.items()})
    return results


def cli_json(host: str, *args: str):
    if (
        not isinstance(host, str)
        or not host
        or host.startswith("-")
        or _has_ctrl(host)
        or any(ch.isspace() for ch in host)
    ):
        raise paseo.DaemonError("invalid Paseo host")
    if not all(isinstance(arg, str) and "\x00" not in arg for arg in args):
        raise paseo.DaemonError("invalid Paseo argument")
    cmd_label = clean(" ".join(args[:2]))
    try:
        result = subprocess.run(
            ["paseo", f"--host={host}", "--json", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15,
        )
    except subprocess.TimeoutExpired as exc:
        raise paseo.DaemonError(f"paseo {cmd_label} timed out") from exc
    except (OSError, OverflowError, ValueError) as exc:
        raise paseo.DaemonError(f"paseo {cmd_label} failed: {clean(str(exc))}") from exc
    if type(result.returncode) is not int or result.returncode != 0:
        raise paseo.DaemonError(f"paseo {cmd_label} exited {clean(str(result.returncode))}")
    stdout = result.stdout
    if not isinstance(stdout, str):
        raise paseo.DaemonError(f"paseo {cmd_label} returned invalid output")
    if len(stdout) > _MAX_CLI_JSON_BYTES:
        raise paseo.DaemonError(f"paseo {cmd_label} output exceeded size limit")
    try:
        encoded_len = len(stdout.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise paseo.DaemonError(f"paseo {cmd_label} returned invalid UTF-8") from exc
    if encoded_len > _MAX_CLI_JSON_BYTES:
        raise paseo.DaemonError(f"paseo {cmd_label} output exceeded size limit")
    try:
        return _loads_strict(stdout)
    except ValueError as exc:
        raise paseo.DaemonError(f"paseo {cmd_label} returned invalid JSON") from exc


def remote_snapshots(host: str, include_archived: bool) -> tuple[str, list[dict], list[dict]]:
    status = cli_json(host, "status")
    server = field(status, "serverId") if isinstance(status, dict) else None
    agents = cli_json(host, "ls", "-g", "--background", *(("-a",) if include_archived else ()))
    workspaces = cli_json(host, "workspace", "ls", "--background")
    if not server or not isinstance(agents, list) or not isinstance(workspaces, list):
        raise paseo.DaemonError("unexpected Paseo inventory")
    # The CLI inventory omits agent history. Inspect full IDs on this same host.
    agents = [agent for agent in agents if isinstance(agent, dict)]
    workspaces = [workspace for workspace in workspaces if isinstance(workspace, dict)]
    for agent in agents:
        agent_id = field(agent, "id", "agentId")
        if agent_id:
            row = cli_json(host, "agent", "inspect", "--", agent_id)
            if isinstance(row, dict) and row.get("Id") == agent_id:
                agent.update(nameHistory=row.get("NameHistory"), archived=row.get("Archived"))
    return server, agents, workspaces


def snapshots(host: str | None, include_archived: bool) -> tuple[str, list[dict], list[dict]]:
    if host:
        url = host if "://" in host else f"http://{host}"
        if host.startswith("/"):
            url = f"unix://{host}"
        try:
            paseo.parse_daemon_url(url)
        except (paseo.DaemonError, ValueError):
            return remote_snapshots(host, include_archived)
        client = paseo.PaseoClient(url=url)
    else:
        client = paseo.PaseoClient()
    with client._ws() as ws:
        server = field(ws.server_info, "serverId")
        if not server:
            raise paseo.DaemonError("Paseo daemon did not identify its serverId")
        return server, ws.fetch_agents(include_background=True, include_archived=include_archived), ws.fetch_workspaces(
            include_background=True,
        )


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("query")
        parser.add_argument("--json", action="store_true")
        parser.add_argument("--exact", action="store_true")
        parser.add_argument("--archived", action="store_true", help="include archived tabs")
        parser.add_argument("--server", metavar="SERVER_ID", help="filter results by daemon server ID")
        parser.add_argument("--host", help="select a Paseo daemon endpoint")
        args = parser.parse_args(argv)
        query = clean(args.query).strip().casefold()
        if not query:
            parser.error("query must contain visible text")
        if args.host is not None and (not args.host or _has_ctrl(args.host) or any(ch.isspace() for ch in args.host)):
            parser.error("--host must not be blank or contain whitespace or control characters")
        if args.server is not None and (
            not args.server or _has_ctrl(args.server) or any(ch.isspace() for ch in args.server)
        ):
            parser.error("--server must not be blank or contain whitespace or control characters")
        try:
            host = args.host
            if host is None and not os.environ.get("ADE_PASEO_URL"):
                host = os.environ.get("PASEO_HOST")
                if host and os.environ.get("PASEO_HOME"):
                    raise paseo.DaemonError("PASEO_HOME and PASEO_HOST both set; select a daemon with --host")
            server, agents, workspaces = snapshots(host, args.archived)
            found = matches(
                query, exact=args.exact, include_archived=args.archived, selected_server=args.server,
                server=server, agents=agents, workspaces=workspaces, mirror=read_mirror(), aliases=read_aliases(),
            )
            if args.json:
                print(json.dumps(found, allow_nan=False))
            else:
                for row in found:
                    print("\t".join(clean(str(value)) if value is not None else "-" for value in row.values()))
        except (paseo.DaemonError, OSError, ValueError, RecursionError) as exc:
            print(f"ade-find-tab: {clean(str(exc))}", file=sys.stderr)
            return 1
        return 0 if found else 1
    except KeyboardInterrupt:
        return 130
