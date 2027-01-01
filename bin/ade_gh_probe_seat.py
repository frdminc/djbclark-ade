"""Local, single-operation adapter for the isolated GitHub canary.

The supervisor owns the per-launch socket and the durable grant store. No
registry, signer or socket is discovered through the caller's environment.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import os
import re
import socket
import struct
from typing import Any

from ade_gh_pr_probe import GitHub, OWNER_ID, PR_NUMBER, ProbeError, REPO, REPO_ID, probe_paseo_pr50

OPERATION = "inspect-ci"
REQUEST = f"{OPERATION} {REPO} {PR_NUMBER}\n".encode("ascii")
_CRED = struct.Struct("iII")


@dataclass(frozen=True)
class Assignment:
    uid: int
    generation: str
    revision: int
    owner_id: int
    repo_id: int
    repo: str
    operation: str
    pull: int
    head: str
    starts: int
    ends: int


def _peer(connection: socket.socket) -> tuple[int, int]:
    """Compare connection and sending credentials. Accept one bounded frame."""
    if connection.family != socket.AF_UNIX or connection.type != socket.SOCK_STREAM:
        raise ProbeError("wrong_transport")
    connection.settimeout(2)
    if not connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED):
        raise ProbeError("missing_sender_check")
    peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size)
    pid, uid, gid = _CRED.unpack(peer)
    if pid <= 0 or uid in (0, 1000, 65534, os.geteuid()) or gid == 0:
        raise ProbeError("ineligible_principal")
    frame = bytearray()
    while True:
        # CMSG_LEN leaves no room for extra descriptors alongside ucred.
        data, control, flags, _ = connection.recvmsg(
            len(REQUEST) + 1 - len(frame), socket.CMSG_LEN(_CRED.size), socket.MSG_CMSG_CLOEXEC
        )
        for level, kind, value in control:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                for (fd,) in struct.iter_unpack("i", value):
                    os.close(fd)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise ProbeError("invalid_frame")
        if not data:
            break
        if control != [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, peer)]:
            raise ProbeError("sender_changed")
        frame.extend(data)
        if len(frame) > len(REQUEST):
            raise ProbeError("request_out_of_scope")
    if frame != REQUEST:
        raise ProbeError("request_out_of_scope")
    return pid, uid


def inspect(
    connection: socket.socket, *, generation: str,
    lookup: Callable[[int, int], Assignment | None],
    reserve: Callable[[Assignment], bool],
    authorize_app: Callable[[], tuple[str, str]], api: GitHub, clock: Callable[[], float],
) -> dict[str, Any]:
    """Run inside a supervisor-owned worker. The peer sends no identity fields.

    lookup must attest a live PID and UID against trusted launch records.
    reserve must atomically consume this grant once and persist an audit intent.
    authorize_app must verify app and installation before returning JWT and ID.
    The supervisor quarantines unfinished reservations after crashes or
    IssuanceUncertain. Only the projected probe receipt may leave this process.
    """
    try:
        pid, uid = _peer(connection)
    except OSError:
        raise ProbeError("peer_unavailable") from None
    grant = lookup(pid, uid)
    if not isinstance(grant, Assignment):
        raise ProbeError("unassigned_workload")
    if (not isinstance(generation, str) or not re.fullmatch(r"[a-f0-9]{32}", generation)
            or grant.generation != generation or grant.uid != uid
            or any(type(n) is not int for n in (grant.uid, grant.revision, grant.starts,
                                                grant.ends, grant.owner_id, grant.repo_id, grant.pull))
            or grant.revision < 1 or grant.owner_id != OWNER_ID or grant.repo_id != REPO_ID
            or grant.repo != REPO or grant.operation != OPERATION or grant.pull != PR_NUMBER
            or not isinstance(grant.head, str) or not re.fullmatch(r"[a-f0-9]{40}", grant.head)):
        raise ProbeError("assignment_out_of_scope")

    def check() -> None:
        if not grant.starts <= clock() < grant.ends or lookup(pid, uid) != grant:
            raise ProbeError("assignment_inactive")

    def scoped(method: str, path: str, credential: str, body: dict[str, Any] | None):
        # Revocation must still run after expiry or cancellation.
        if (method, path) != ("DELETE", "/installation/token"):
            check()
        return api(method, path, credential, body)

    check()
    if reserve(grant) is not True:
        raise ProbeError("reservation_denied")
    check()
    jwt, installation = authorize_app()
    check()
    result = probe_paseo_pr50(scoped, app_jwt=jwt, installation_id=installation,
                              expected_head=grant.head, clock=clock)
    check()
    return result
