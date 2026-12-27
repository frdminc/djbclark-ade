"""Observe local Paseo directory plugins and their checkout deploy inputs."""

import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

SCHEME = "ade-plugin-deploy-v1"
DIGEST = re.compile(r"[0-9a-f]{64}")
# The claim and coordination plugins expose the same checkout shims on PATH.
# Include the entrypoints and the in-repo helpers and hooks they dispatch to.
AGENT_BIN_INPUTS = (
    "libexec/agent-bin", "libexec/git-hooks",
    "bin/ade-git-guard", "bin/ade-paseo-guard", "bin/ade-gh-guard",
    "bin/ade_claims.py", "bin/ade_send_guard.py", "bin/ade_lead_succession.py",
    "bin/ade_gh_cache.py", "bin/ade_lead_of.py", "bin/ade_paseo_client.py", "bin/ade_ws_names.py",
    "bin/ade_permit_guard.py", "bin/ade_temp_steer.py", "bin/ade_venice_guard.py",
    "bin/adversary_marker.py", "bin/claude_identity.py", "bin/paseo_identity.py",
    "lib/ade_diag_redact.py",
    "claude/hooks/archived_send_gate.py", "claude/hooks/adversary_marker_gate.py",
)
COORD_INPUTS = (
    "bin/ade_coord.py", "bin/ade_coord_consumer.py", "bin/ade_coord_resources.py",
    "bin/ade_coord_wake.py", "lib/ade-coord", "lib/ade-sign",
)
INPUTS = {
    "ade-window-name": ("bin/ade_ws_autoname.py", "bin/ade_ws_names.py"),
    "ade-claim": (*AGENT_BIN_INPUTS, *COORD_INPUTS),
    "ade-codex-plan": (),
    "ade-coord": (*AGENT_BIN_INPUTS, *COORD_INPUTS, "bin/ade-coord", "bin/ade_coord_handoff.py",
                  "bin/ade_coord_controller.py", "bin/ade_coord_flock_exec.py",
                  "bin/ade_coord_wake_once.py", "docs/nats-coordination.md"),
    "ade-retired-guard": (),
    "ade-yolo": (),
}
EXCLUDED_DIRS = {".cache", "__pycache__", "test", "tests", "docs"}
KNOWN_LINKS = {"libexec/agent-bin/git": "../../bin/ade-git-guard"}


class Unverified(Exception):
    """Evidence needed for an observation is missing."""


def is_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def excluded(relative):
    # All other plugin directory files are candidates, including bundles and ignored files.
    path = Path(relative)
    return (any(part in EXCLUDED_DIRS for part in path.parts)
            or path.name in {".DS_Store", ".gitignore", "README.md", "DELIVERY.md"}
            or path.name.endswith((".test.mjs", ".test.js", ".test.ts")))


def git_bytes(repo, env, *args):
    proc = subprocess.run(["git", "-C", str(repo), *args], env=env, stdin=subprocess.DEVNULL,
                          timeout=15, capture_output=True, check=False)
    if proc.returncode:
        raise Unverified("Git snapshot unavailable")
    return proc.stdout


def walk_inputs(path, relative=""):
    entry = path.lstat()
    if not stat.S_ISDIR(entry.st_mode):
        yield path
        return
    for child in sorted(path.iterdir()):
        name = f"{relative}/{child.name}" if relative else child.name
        if not excluded(name):
            yield from walk_inputs(child, name)


def read_input(path, entry):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        actual = os.fstat(file.fileno())
        if (not stat.S_ISREG(actual.st_mode)
                or (actual.st_dev, actual.st_ino, actual.st_mode) != (entry.st_dev, entry.st_ino, entry.st_mode)):
            raise Unverified("deploy input changed during the scan")
        return file.read()


def fingerprint(repo, env, plugin_id, revision):
    source = f"plugins/{plugin_id}"
    manifest = f"{source}/paseo-plugin.json"
    scopes = (source, *INPUTS[plugin_id])
    # ls-tree records committed modes and blobs. Walking separately includes untracked
    # and ignored files even when git status or index stat caching would hide them.
    tree = git_bytes(repo, env, "ls-tree", "-rz", revision, "--", *scopes)
    committed = {}
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        rel = os.fsdecode(name)
        scope = next(scope for scope in scopes if rel == scope or rel.startswith(f"{scope}/"))
        if scope != rel and excluded(rel.removeprefix(f"{scope}/")):
            continue
        if kind != "blob":
            raise Unverified("an input is a nested Git checkout")
        committed[rel] = mode, oid
    if manifest not in committed:
        raise Unverified("plugin manifest is absent from the committed input set")

    found = {}
    for scope in scopes:
        root = repo / scope
        if root.parent.resolve() != root.parent or (scope not in KNOWN_LINKS and root.resolve() != root):
            raise Unverified("input scope is symlinked")
        for path in walk_inputs(root):
            rel = str(path.relative_to(repo))
            mode, oid = committed.get(rel, ("", ""))
            if not oid:
                raise Unverified("untracked or ignored input in an owned deploy scope")
            entry = path.lstat()
            if stat.S_ISLNK(entry.st_mode) and mode == "120000" and os.readlink(path) == KNOWN_LINKS.get(rel):
                if path.parent.resolve() != path.parent:
                    raise Unverified("input parent is symlinked")
                data = os.fsencode(os.readlink(path))
                if not path.resolve().is_relative_to(repo):
                    raise Unverified("symlink escapes the checkout")
            elif stat.S_ISREG(entry.st_mode) and mode == ("100755" if entry.st_mode & stat.S_IXUSR else "100644"):
                data = read_input(path, entry)
            else:
                raise Unverified("unexpected input type, mode or symlink")
            git_hash = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
            if git_hash(f"blob {len(data)}\0".encode() + data).hexdigest() != oid:
                raise Unverified("disk input differs from the committed bytes")
            if rel == manifest:
                try:
                    metadata = json.loads(data)
                except ValueError:
                    raise Unverified("plugin manifest is malformed") from None
                if not isinstance(metadata, dict) or metadata.get("id") != plugin_id:
                    raise Unverified("plugin manifest identity does not match the deploy scope")
            found[rel] = (mode, hashlib.sha256(data).hexdigest())
    if found.keys() != committed.keys():
        raise Unverified("committed deploy input is missing")
    return hashlib.sha256(json.dumps([SCHEME, sorted(found.items())],
                                     ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def directory_source(row):
    installation = row.get("installation")
    identity = installation.get("identity") if isinstance(installation, dict) else None
    path = row.get("path")
    if not isinstance(path, str) or not Path(path).is_absolute():
        return None
    # Older Paseo rows may have an explicit source but no installation identity.
    if row.get("npm") is not None or row.get("remote") or row.get("source") == "git":
        return None
    if isinstance(identity, dict):
        return path if identity.get("kind") == "directory" and identity.get("path") == path else None
    return path if row.get("source") == "directory" else None


def paseo_json(profile, *argv, timeout=8):
    try:
        proc = subprocess.run(["paseo", "--home", str(profile), *argv, "--json"],
                              stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise Unverified("Paseo request timed out") from None
    except OSError:
        raise Unverified("Paseo CLI is unavailable") from None
    if proc.returncode:
        raise Unverified("Paseo request failed")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise Unverified("Paseo response is not JSON") from None


def daemon_epoch(profile, call):
    status = call(profile, "daemon", "status")
    if not isinstance(status, dict) or (status.get("home"), status.get("localDaemon"),
                                      status.get("connectedDaemon")) != (str(profile), "running", "reachable"):
        raise Unverified("local daemon identity is unavailable")
    keys = ("serverId", "startedAt", "pid", "workerPid")
    server, started, supervisor, worker = (status.get(key) for key in keys)
    if not (isinstance(server, str) and re.fullmatch(r"srv_[A-Za-z0-9_-]+", server)
            and isinstance(started, (str, int)) and not isinstance(started, bool) and started
            and all(type(pid) is int and pid > 1 for pid in (supervisor, worker))):
        raise Unverified("local daemon epoch is incomplete")
    return {key: status[key] for key in keys} | {"profile": str(profile)}


def coord_artifact(source, profile):
    # This identifies the configured artifact on disk, independent of any running code.
    root = profile.parent / ".local/share/djbclark-ade/coord"
    plugin = Path(source)
    current = root / "current"
    target = None
    try:
        if plugin == current / "plugins/ade-coord":
            target = current.readlink()
            if target.parts != ("releases", target.name):
                return None
            plugin = root / target / "plugins/ade-coord"
        release = plugin.parent.parent
        if (plugin.parts[-2:] != ("plugins", "ade-coord") or release.parent != root / "releases"
                or not re.fullmatch(r"[0-9a-f]{12}-[0-9a-f]{12}", release.name)
                or plugin.resolve(strict=True) != plugin):
            return None
        fd = os.open(release / ".archive-sha256", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="ascii") as file:
            st = os.fstat(file.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022
                    or st.st_size > 65):
                return None
            digest = file.read().strip()
        if target is not None and current.readlink() != target:
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    return digest if is_digest(digest) and digest.startswith(release.name.split("-")[1]) else None


def snapshot(repo, profile, env, call):
    """Read-only inventory, bracketed by local daemon epoch observations."""
    try:
        before = daemon_epoch(profile, call)
    except Unverified:
        before = None
    rows = call(profile, "plugin", "ls")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise Unverified("Paseo plugin list is malformed")
    try:
        epoch = before if before == daemon_epoch(profile, call) else None
    except Unverified:
        epoch = None

    try:
        revision = git_bytes(repo, env, "rev-parse", "HEAD").decode("ascii").strip()
    except Unverified:
        revision = None
    result = []
    seen = set()
    for row in rows:
        pid, source = row.get("id"), directory_source(row)
        if not isinstance(pid, str) or not source:
            continue
        if pid in seen:
            raise Unverified("duplicate directory plugin identity")
        seen.add(pid)
        checkout, detail = None, None
        artifact = coord_artifact(source, profile) if pid == "ade-coord" else None
        if pid not in INPUTS:
            detail = "no ADE deploy scope for this plugin"
        elif not revision:
            detail = "checkout revision is unknown"
        else:
            try:
                checkout = fingerprint(repo, env, pid, revision)
            except (OSError, RuntimeError, subprocess.TimeoutExpired, Unverified) as exc:
                detail = str(exc) if isinstance(exc, Unverified) else "deploy inputs could not be read"
        result.append({"id": pid, "configured_source": source, "enabled": row.get("enabled") is True,
                       "status": row.get("status"), "checkout_revision": revision,
                       "source_matches_checkout": pid in INPUTS and source == str(repo / "plugins" / pid),
                       "checkout_fingerprint": checkout, "fingerprint_issue": detail,
                       "dependency_artifact": artifact, "loaded_digest": None})
    return sorted(result, key=lambda row: row["id"]), epoch


def run_local_plugins(rep, repo, *, git_env, call=paseo_json):
    profile = Path.home() / ".paseo"
    rep.update(plugin_schema=1, plugin_fingerprint_scheme=SCHEME, plugin_daemon_epoch=None,
               plugins=[], plugin_observation_error=None)
    try:
        if os.environ.get("PASEO_HOST") or (os.environ.get("PASEO_HOME")
                                            and Path(os.environ["PASEO_HOME"]).expanduser() != profile):
            raise Unverified("remote or alternate Paseo profile is selected")
        if profile.resolve() != profile:
            raise Unverified("default Paseo profile is symlinked")
        rep["plugins"], rep["plugin_daemon_epoch"] = snapshot(repo, profile, git_env, call)
        return True
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, Unverified) as exc:
        rep["plugin_observation_error"] = str(exc) if isinstance(exc, Unverified) else "local plugin evidence unavailable"
        return False
