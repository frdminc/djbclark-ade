"""Registered-host views over one authenticated local Paseo connection."""

from contextlib import contextmanager
import re

from ade_paseo_client import AgentNotFoundError, DaemonError, PaseoClient, snapshot_to_inspect_dict

AGENT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
HOST_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_UNRESOLVED_HOSTS = frozenset({"local", "localhost"})


class AmbiguousAgentError(DaemonError):
    pass


class IdentityMismatchError(DaemonError):
    """A routed daemon or fetched agent record failed exact identity verification."""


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
            self.local_server = self.root.server_info.get("serverId")
            directory = self.root.host_directory()
            if not self.local_server or directory.get("self", {}).get("serverId") != self.local_server:
                raise IdentityMismatchError("Paseo host-directory identity mismatch")
            self.self_host = dict(directory["self"]) if isinstance(directory.get("self"), dict) else {}
            self.hosts = {
                row["serverId"]: row for row in directory["hosts"]
                if isinstance(row, dict) and row.get("enabled") is True
                and isinstance(row.get("serverId"), str) and row["serverId"] != self.local_server
            }
            return self
        except BaseException:
            self.root.close()
            raise

    def __exit__(self, *_):
        self.root.close()

    def host_name(self, server_id):
        if not isinstance(server_id, str) or not server_id:
            return None
        row = self.self_host if server_id == self.local_server else self.hosts.get(server_id)
        candidates = []
        if isinstance(row, dict):
            candidates.extend(row.get(key) for key in ("name", "label", "hostname", "displayName"))
        if server_id == self.local_server and isinstance(self.root.server_info, dict):
            candidates.extend(self.root.server_info.get(key) for key in ("name", "hostname"))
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
        if server == self.local_server:
            yield self.root
            return
        if server not in self.hosts:
            raise DaemonError("Paseo server is not an enabled registered host")
        with self.root.routed(server) as ws:
            if ws.server_info.get("serverId") != server:
                raise IdentityMismatchError("registered host returned a different server identity")
            yield ws

    def get(self, agent_id, server=None):
        if not AGENT_ID.fullmatch(agent_id):
            raise LookupError("registered-host lookup requires a full lowercase agent UUID")
        servers = [server] if server else [self.local_server, *self.hosts]
        found = []
        unavailable = []
        for candidate in servers:
            if self.hosts.get(candidate, {}).get("status") in {"offline", "error", "connecting"}:
                unavailable.append(candidate)
                continue
            try:
                with self.connect(candidate) as ws:
                    row = ws.fetch_agent(agent_id)
                    if not isinstance(row, dict) or row.get("id") != agent_id:
                        raise IdentityMismatchError("Paseo returned a different agent identity")
                    found.append({**row, "serverId": candidate})
            except AgentNotFoundError:
                continue
            except IdentityMismatchError:
                if server is not None:
                    raise
                unavailable.append(candidate)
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
        return {
            **snapshot_to_inspect_dict(row), "ServerId": row["serverId"],
            "WorkspaceId": row.get("workspaceId"), "Labels": row.get("labels") or {},
        }

    def _collect(self, read):
        rows = []
        for server in [self.local_server, *self.hosts]:
            if self.hosts.get(server, {}).get("status") in {"offline", "error", "connecting"}:
                self.unavailable.add(server)
                continue
            try:
                with self.connect(server) as ws:
                    rows.extend({**row, "serverId": server} for row in read(ws))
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
        page = self.root.fetch_agent_timeline(sender, limit=200)
        expected = f"ack {sender} {message_id}"
        for entry in page.get("entries", []):
            item = entry.get("item") or {}
            message = item.get("agentMessage") or {}
            source = message.get("sender") or {}
            text = message.get("text") or ""
            if (
                message.get("event") == "message" and source.get("id") == peer
                and (source.get("serverId") or self.local_server) == peer_server
                and expected in text.splitlines()
            ):
                return True
        return False
