"""Registered-host views over one authenticated local Paseo connection."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextlib import contextmanager
import re

from ade_paseo_client import AgentNotFoundError, DaemonError, PaseoClient, snapshot_to_inspect_dict

AGENT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
HOST_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_UNRESOLVED_HOSTS = frozenset({"local", "localhost"})


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _valid_server_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip()
        and not _has_control_chars(value)
    )


def _is_row_iterable(value: object) -> bool:
    return isinstance(value, Iterable) and not isinstance(
        value, (str, bytes, bytearray, memoryview, Mapping)
    )


class AmbiguousAgentError(DaemonError):
    pass


class Fleet:
    def __init__(self, client=None):
        self.client = client if client is not None else PaseoClient(timeout=5)
        self.root = self.client.websocket()
        self.local_server = None
        self.self_host = {}
        self.hosts = {}
        self.unavailable = set()

    def __enter__(self):
        self.root.connect()
        try:
            server_info = self.root.server_info
            local_server = server_info.get("serverId") if isinstance(server_info, Mapping) else None
            if not _valid_server_id(local_server):
                raise DaemonError("Paseo host-directory identity mismatch")
            directory = self.root.host_directory()
            if not isinstance(directory, Mapping):
                raise DaemonError("Paseo host-directory identity mismatch")
            self_entry = directory.get("self")
            if not isinstance(self_entry, Mapping) or self_entry.get("serverId") != local_server:
                raise DaemonError("Paseo host-directory identity mismatch")
            raw_hosts = directory.get("hosts")
            if not _is_row_iterable(raw_hosts):
                raise DaemonError("Paseo host-directory hosts payload is invalid")
            self_host = dict(self_entry)
            hosts = {
                row["serverId"]: dict(row) for row in raw_hosts
                if isinstance(row, Mapping) and row.get("enabled") is True
                and _valid_server_id(row.get("serverId")) and row["serverId"] != local_server
            }
            self.local_server = local_server
            self.self_host = self_host
            self.hosts = hosts
            return self
        except BaseException:
            try:
                self.root.close()
            except OSError:
                pass
            raise

    def __exit__(self, *_):
        self.root.close()

    def host_name(self, server_id):
        if not isinstance(server_id, str) or not server_id or _has_control_chars(server_id):
            return None
        row = self.self_host if server_id == self.local_server else self.hosts.get(server_id)
        candidates = []
        if isinstance(row, Mapping):
            candidates.extend(row.get(key) for key in ("name", "label", "hostname", "displayName"))
        server_info = self.root.server_info
        if server_id == self.local_server and isinstance(server_info, Mapping):
            candidates.extend(server_info.get(key) for key in ("name", "hostname"))
        for value in candidates:
            if isinstance(value, str):
                cleaned = value.strip()
                if not cleaned or cleaned == server_id or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in cleaned):
                    continue
                short = cleaned.split(".", 1)[0].lower()
                if short not in _UNRESOLVED_HOSTS and HOST_NAME.fullmatch(short):
                    return short
        return None

    @contextmanager
    def connect(self, server):
        if not _valid_server_id(server):
            raise DaemonError("Paseo server is not an enabled registered host")
        if self.local_server is not None and server == self.local_server:
            yield self.root
            return
        if server not in self.hosts:
            raise DaemonError("Paseo server is not an enabled registered host")
        with self.root.routed(server) as ws:
            server_info = ws.server_info
            if not isinstance(server_info, Mapping) or server_info.get("serverId") != server:
                raise DaemonError("registered host returned a different server identity")
            yield ws

    def get(self, agent_id, server=None):
        if not isinstance(agent_id, str) or not AGENT_ID.fullmatch(agent_id):
            raise LookupError("registered-host lookup requires a full lowercase agent UUID")
        if server is not None and server != "":
            if not _valid_server_id(server):
                raise DaemonError("Paseo server is not an enabled registered host")
            servers = [server]
        elif not _valid_server_id(self.local_server):
            raise DaemonError("Paseo fleet connection is not initialized")
        else:
            servers = [self.local_server, *self.hosts]
        found = []
        unavailable = []
        for candidate in servers:
            if self.hosts.get(candidate, {}).get("status") in {"offline", "error", "connecting"}:
                unavailable.append(candidate)
                continue
            try:
                with self.connect(candidate) as ws:
                    row = ws.fetch_agent(agent_id)
                    if not isinstance(row, Mapping):
                        raise DaemonError("Paseo returned an invalid agent payload")
                    if row.get("id") != agent_id:
                        raise DaemonError("Paseo returned a different agent identity")
                    found.append({**row, "serverId": candidate})
            except AgentNotFoundError:
                continue
            except (DaemonError, OSError):
                unavailable.append(candidate)
        self.unavailable.update(unavailable)
        if len(found) > 1:
            raise AmbiguousAgentError(f"agent {agent_id} exists on multiple registered hosts")
        if found:
            return found[0]
        if unavailable:
            raise DaemonError("agent lookup incomplete: a registered host is unreachable")
        raise LookupError(agent_id)

    def inspect(self, agent_id, server=None):
        row = self.get(agent_id, server)
        labels = row.get("labels")
        return {
            **snapshot_to_inspect_dict(row), "ServerId": row["serverId"],
            "WorkspaceId": row.get("workspaceId"),
            "Labels": dict(labels) if isinstance(labels, Mapping) else {},
        }

    def _collect(self, read):
        if not _valid_server_id(self.local_server):
            raise DaemonError("Paseo fleet connection is not initialized")
        rows = []
        for server in [self.local_server, *self.hosts]:
            if self.hosts.get(server, {}).get("status") in {"offline", "error", "connecting"}:
                self.unavailable.add(server)
                continue
            try:
                with self.connect(server) as ws:
                    batch = read(ws)
                    if not _is_row_iterable(batch):
                        self.unavailable.add(server)
                        continue
                    rows.extend({**row, "serverId": server} for row in batch if isinstance(row, Mapping))
            except (DaemonError, OSError):
                self.unavailable.add(server)
        return rows

    def agents(self, *, include_archived=False):
        return self._collect(lambda ws: ws.fetch_agents(
            include_background=True, include_archived=include_archived,
        ))

    def workspaces(self):
        return [
            {**row, "workspaceId": row.get("workspaceId") or row.get("id")}
            for row in self._collect(lambda ws: ws.fetch_workspaces(include_background=True))
        ]

    def received_ack(self, *, sender, peer, peer_server, message_id):
        if self.inspect(sender, self.local_server).get("Archived") is not False:
            raise DaemonError("current Paseo agent is not available for acknowledgement readback")
        if any(
            not isinstance(value, str) or not value or _has_control_chars(value)
            for value in (peer, peer_server, message_id)
        ):
            return False
        page = self.root.fetch_agent_timeline(sender, limit=200)
        if not isinstance(page, Mapping):
            return False
        entries = page.get("entries")
        if not _is_row_iterable(entries):
            return False
        expected = f"ack {sender} {message_id}"
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            item = entry.get("item")
            if not isinstance(item, Mapping):
                continue
            message = item.get("agentMessage")
            if not isinstance(message, Mapping):
                continue
            source = message.get("sender")
            if not isinstance(source, Mapping):
                continue
            text = message.get("text")
            if not isinstance(text, str):
                continue
            if (
                message.get("event") == "message" and source.get("id") == peer
                and (source.get("serverId") or self.local_server) == peer_server
                and expected in text.splitlines()
            ):
                return True
        return False
