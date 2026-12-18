"""Registered-host views over one authenticated local Paseo connection."""

from contextlib import contextmanager
import re

from ade_paseo_client import AgentNotFoundError, DaemonError, PaseoClient, snapshot_to_inspect_dict

AGENT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")


class AmbiguousAgentError(DaemonError):
    pass


class Fleet:
    def __init__(self, client=None):
        self.client = client if client is not None else PaseoClient(timeout=5)
        self.root = self.client.websocket()
        self.local_server = None
        self.hosts = {}
        self.unavailable = set()

    def __enter__(self):
        self.root.connect()
        try:
            self.local_server = self.root.server_info.get("serverId")
            directory = self.root.host_directory()
            if not self.local_server or directory.get("self", {}).get("serverId") != self.local_server:
                raise DaemonError("Paseo host-directory identity mismatch")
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

    @contextmanager
    def connect(self, server):
        if server == self.local_server:
            yield self.root
            return
        if server not in self.hosts:
            raise DaemonError("Paseo server is not an enabled registered host")
        with self.root.routed(server) as ws:
            if ws.server_info.get("serverId") != server:
                raise DaemonError("registered host returned a different server identity")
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
