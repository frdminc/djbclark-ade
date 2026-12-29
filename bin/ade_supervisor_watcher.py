"""Resolve a local supervisor fallback or queue a guarded notice to it."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from ade_paseo_client import DaemonError, PaseoClient
from ade_paseo_fleet import AGENT_ID
from ade_queue_age import real_run
from ade_send_origin import ADE_SEND_ORIGIN_OFF, clients_compatible

BIN = Path(__file__).resolve().parent


def read_config(command):
    rc, output, _ = real_run(command, 5)
    if rc == 0:
        value = json.loads(output)
        if isinstance(value, dict):
            return value
    return {}


def watcher(ws):
    config = read_config([str(BIN / "load-watch"), "watcher", "show", "--json"])
    target = config.get("target")
    if config.get("channel") != "paseo" or not isinstance(target, str) or not AGENT_ID.fullmatch(target):
        return None
    local_server = ws.server_info.get("serverId")
    if not local_server:
        return None
    if config.get("server_id"):
        if config["server_id"] != local_server:
            return None
    elif config.get("paseo_home"):
        status = read_config(["paseo", "daemon", "status", "--json"])
        home = status.get("home")
        if (status.get("serverId") != local_server or not isinstance(home, str)
                or not isinstance(config["paseo_home"], str)
                or Path(config["paseo_home"]).resolve() != Path(home).resolve()):
            return None
    features = ws.server_info.get("features")
    if (not isinstance(features, dict) or features.get("nonAgentMessageQueueArchiveGuard") is not True
            or features.get("systemMessageOrigin") is not True
            or os.environ.get(ADE_SEND_ORIGIN_OFF) or not clients_compatible((), os.environ)):
        return None
    snapshot = ws.fetch_agent(target)
    if (snapshot.get("id") != target or snapshot.get("archivedAt") is not None
            or snapshot.get("status") not in ("idle", "running")):
        return None
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--send", metavar="EXPECTED_WATCHER")
    args = parser.parse_args()
    try:
        with PaseoClient(timeout=5).websocket() as ws:
            target = watcher(ws)
            if not target:
                return 1
            if args.send is None:
                print(target)
            else:
                if args.send != target:
                    return 1
                prompt = sys.stdin.read(65537)
                if not prompt or len(prompt.encode("utf-8")) > 65536:
                    return 1
                receipt = ws.send_unarchived_notice(target, prompt, origin="ade:supervisor-scan")
                print(json.dumps({"status": receipt.get("deliveryStatus") or "queued"}))
    except (DaemonError, OSError, ValueError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
