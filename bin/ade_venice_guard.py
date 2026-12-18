"""ade_venice_guard: enforce specific operator approval for Venice.ai launches, with Dann-agent exemption.

Solves: block unauthorized Venice.ai prepaid API launches (pi/venice/*) unless explicitly approved by the operator
(ADE_ALLOW_VENICE=1) or invoked by an exempt Dann agent (host/user dann, techno-euphora repo, or Dann role).

Operator ruling (2026-12-07, 342df0b0 incident):
- Never use Venice.ai (`pi/venice/*` or `venice/*`) without **specific** operator approval for Venice.
  A generic "override gates" reply never authorizes Venice.
- Exception: Dann agents may call Venice without operator approval.

Shared by `bin/ade-worker-run`, `bin/ade-paseo-guard` (`libexec/agent-bin/paseo`), `bin/ade_self_session.py`,
and `bin/paseo-set-model`.
Stdlib-only; macOS and Linux compatible; fail closed on unreadable state, symlink traversal, or non-git dirs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
from typing import Any, Mapping, NamedTuple, Sequence

try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX fallback
    pwd = None

ALLOW_VENICE_ENV = "ADE_ALLOW_VENICE"
FORBIDDEN_CHILD_ENV_KEYS = frozenset({ALLOW_VENICE_ENV, "VENICE_API_KEY"})
DANN_REPOS = frozenset({"techno-euphora"})
DANN_EXACT_ROLES = frozenset({"techno-euphora-lead", "lead_techno-euphora", "dann"})
DANN_ROLE_PREFIXES = ("dann-", "dann_", "techno-euphora-", "lead_dann", "lead_techno-euphora")
DANN_HOSTS = frozenset({"dann"})
DANN_USERS = frozenset({"dann"})
MAX_STATE_FILE_BYTES = 256 * 1024
PASEO_SHIM_MARKER = b"# ade-paseo-shim:"

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
UUID_PREFIX_RE = re.compile(r"[0-9a-f][0-9a-f-]{5,35}")

# Paseo CLI global options that take a separate value argument before the subcommand.
_PASEO_GLOBAL_VALUE_FLAGS = frozenset({
    "--host", "--home", "--config", "--server", "--url", "--token", "-H", "-o", "--format",
})
_PASEO_GLOBAL_VALUE_SHORTS = frozenset({"H", "o"})

# Paseo CLI subcommand options (run / agent run|create|update / schedule create|update) that take a value.
_PASEO_SUBCMD_VALUE_FLAGS = frozenset({
    "--provider", "--model", "-m", "--mode", "--title", "--name", "--thinking", "--effort",
    "--label", "--image", "--wait-timeout", "--base", "--branch", "--new-branch",
    "--worktree", "--worktree-mode", "--worktree-slug", "--pr-number", "--forge",
    "--env", "-e", "--system-prompt", "--timeout", "--output-schema",
    "--workspace", "--new-workspace", "--cwd", "--dir", "-C", "--host", "--home", "-H",
    "--config", "--server", "--url", "--token",
    "--goal", "--format", "-o", "--cron", "--schedule", "--timezone", "--tz",
    "--prompt", "--prompt-file", "--description", "--max-runs", "--expires-in",
})
_PASEO_SUBCMD_VALUE_SHORTS = frozenset({"m", "e", "C", "H", "o"})


class PaseoVeniceRequest(NamedTuple):
    verb: str | None
    provider_spec: str
    model_spec: str
    cwd: str | None
    target_agent_id: str | None
    paseo_home: str | None
    has_remote_host: bool
    forbidden_env_keys: tuple[str, ...]
    parse_error: str | None


def _is_venice_ns(token: str) -> bool:
    low = token.strip().lower()
    if not low:
        return False
    return low == "venice" or low.startswith(("venice/", "venice:", "venice-"))


def is_venice_target(provider_spec: Any, model_spec: Any = None) -> bool:
    """True when `provider_spec` / `model_spec` targets Venice.ai (`venice`, `venice/*`, `venice:*`, `pi/venice*/*`)."""
    raw_prov = provider_spec.strip() if isinstance(provider_spec, str) else ""
    raw_model = model_spec.strip() if isinstance(model_spec, str) else ""
    if "/" in raw_prov:
        head, tail = raw_prov.split("/", 1)
    else:
        head, tail = raw_prov, ""
    if _is_venice_ns(head):
        return True
    for cand in (tail, raw_model):
        if _is_venice_ns(cand):
            return True
    return False


def format_target(provider_spec: Any, model_spec: Any = None) -> str:
    raw_prov = provider_spec.strip() if isinstance(provider_spec, str) else ""
    raw_model = model_spec.strip() if isinstance(model_spec, str) else ""
    if raw_prov and raw_model and "/" not in raw_prov:
        return f"{raw_prov}/{raw_model}"
    return raw_prov or raw_model or "venice"


def is_paseo_shim(binary: str | Path | None, *, env: Mapping[str, str] | None = None) -> bool:
    """True when `binary` resolves to a copy of `libexec/agent-bin/paseo` (checked by its header marker)."""
    if binary is None:
        return False
    raw = str(binary).strip()
    if not raw:
        return False
    if os.sep not in raw and (os.altsep is None or os.altsep not in raw):
        path_str = (os.environ if env is None else env).get("PATH")
        found = shutil.which(raw, path=path_str)
        if not found:
            return False
        raw = found
    try:
        with open(raw, "rb") as fh:
            head = fh.read(1024).split(b"\n")[:6]
    except OSError:
        return False
    return any(line.startswith(PASEO_SHIM_MARKER) for line in head)


def safe_getcwd() -> str | None:
    try:
        return os.getcwd()
    except OSError:
        return None


def is_dann_role(role: Any) -> bool:
    """True when a structured role string names a Dann agent role."""
    if not isinstance(role, str):
        return False
    low = role.strip().lower()
    if not low:
        return False
    return low in DANN_EXACT_ROLES or low.startswith(DANN_ROLE_PREFIXES)


def labels_dann_role(labels: Mapping[str, Any] | None) -> str | None:
    """Return the matched Dann role label string from `labels`, or None."""
    if not isinstance(labels, Mapping):
        return None
    for key in ("ade.role", "ade.coord.role"):
        val = labels.get(key)
        if is_dann_role(val):
            return f"{key}={str(val).strip()}"
    return None


def _short_hostname(host: str | None = None) -> str:
    try:
        raw = host if host is not None else socket.gethostname()
    except OSError:
        return ""
    return str(raw or "").strip().split(".", 1)[0].lower()


def _current_username(user: str | None = None) -> str:
    """Read the real OS username from the uid passwd entry (never trusts USER/LOGNAME env vars)."""
    if user is not None:
        return str(user).strip().lower()
    if pwd is None:
        return ""
    try:
        return str(pwd.getpwuid(os.getuid()).pw_name or "").strip().lower()
    except (KeyError, OSError, AttributeError):
        return ""


def _repo_name_from_remote(url: str) -> str | None:
    s = url.strip().rstrip("/")
    if not s:
        return None
    tail = s.rsplit("/", 1)[-1]
    if ":" in tail:
        tail = tail.rsplit(":", 1)[-1]
    name = re.sub(r"\.git$", "", tail.strip().lower())
    return name or None


def git_repo_of(cwd: str | None) -> str | None:
    """Return the lowercase git repository name for `cwd`, or None when `cwd` is not a readable git checkout.

    Fail closed: never falls back to a non-git directory's basename.
    """
    if not isinstance(cwd, str) or not cwd.strip() or "\x00" in cwd:
        return None
    try:
        path = os.path.realpath(os.path.expanduser(cwd.strip()))
        if not os.path.isdir(path):
            return None
    except (OSError, ValueError):
        return None
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        common_proc = subprocess.run(
            ["git", "-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir"],
            capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=env, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if common_proc.returncode != 0 or not common_proc.stdout.strip():
        return None
    try:
        remote_proc = subprocess.run(
            ["git", "-C", path, "config", "--get", "remote.origin.url"],
            capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=env, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        remote_proc = None
    if remote_proc is not None and remote_proc.returncode == 0 and remote_proc.stdout.strip():
        remote_name = _repo_name_from_remote(remote_proc.stdout)
        if remote_name:
            return remote_name
    common = Path(common_proc.stdout.strip())
    raw_name = common.parent.name if common.name == ".git" else common.name
    low = re.sub(r"\.git$", "", raw_name.strip().lower())
    return low or None


def read_agent_state(agent_id: str | None, *, paseo_home: str | Path | None = None,
                     env: Mapping[str, str] | None = None,
                     allow_prefix: bool = False) -> tuple[dict[str, Any], str | None]:
    """Read `(labels, cwd)` from a local Paseo agent state file, failing closed to `({}, None)`.

    Rejects symlinked `agents/` or workspace directories, opens the state file with `O_NOFOLLOW`,
    verifies regular file type via `fstat`, and enforces a 256 KiB read cap. When `allow_prefix=True`,
    a unique lowercase UUID prefix (>= 6 hex/dash chars) matching exactly one state file is resolved.
    """
    if not isinstance(agent_id, str):
        return {}, None
    aid = agent_id.strip().lower()
    exact = bool(UUID_RE.fullmatch(aid))
    if not exact and not (allow_prefix and UUID_PREFIX_RE.fullmatch(aid)):
        return {}, None
    env_map = os.environ if env is None else env
    raw_home = paseo_home if paseo_home is not None else (env_map.get("PASEO_HOME") or "")
    try:
        if str(raw_home).strip():
            home = Path(os.path.expanduser(str(raw_home).strip())).resolve()
        else:
            home = Path.home() / ".paseo"
        agents_dir = home / "agents"
        st_agents = os.lstat(agents_dir)
        if not stat.S_ISDIR(st_agents.st_mode):
            return {}, None
        matches: list[Path] = []
        with os.scandir(agents_dir) as entries:
            for entry in entries:
                try:
                    st_sub = os.lstat(entry.path)
                except OSError:
                    continue
                if not stat.S_ISDIR(st_sub.st_mode):
                    continue
                if exact:
                    cand = Path(entry.path) / f"{aid}.json"
                    try:
                        os.lstat(cand)
                    except OSError:
                        continue
                    matches.append(cand)
                else:
                    try:
                        with os.scandir(entry.path) as sub_entries:
                            for sub in sub_entries:
                                fname = sub.name.lower()
                                if fname.endswith(".json") and fname[:-5].startswith(aid) and UUID_RE.fullmatch(fname[:-5]):
                                    matches.append(Path(sub.path))
                    except OSError:
                        continue
        if len(matches) != 1:
            return {}, None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(matches[0]), flags)
        try:
            st_file = os.fstat(fd)
            if not stat.S_ISREG(st_file.st_mode) or st_file.st_size > MAX_STATE_FILE_BYTES:
                return {}, None
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw_bytes = fh.read(MAX_STATE_FILE_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw_bytes) > MAX_STATE_FILE_BYTES:
            return {}, None
        data = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, RuntimeError, ValueError):
        return {}, None
    if not isinstance(data, dict):
        return {}, None
    labels = data.get("labels") if isinstance(data.get("labels"), dict) else {}
    cwd = data.get("cwd") if isinstance(data.get("cwd"), str) and data.get("cwd").strip() else None
    return labels, cwd


def is_dann_agent(
    *,
    env: Mapping[str, str] | None = None,
    labels: Mapping[str, Any] | None = None,
    caller_labels: Mapping[str, Any] | None = None,
    roles: Sequence[str | None] = (),
    cwds: Sequence[str | None] = (),
    agent_ids: Sequence[str | None] = (),
    paseo_home: str | Path | None = None,
    host: str | None = None,
    user: str | None = None,
    allow_agent_prefix: bool = False,
) -> tuple[bool, str | None]:
    """Return `(True, reason)` when the caller/launch is a Dann agent (exempt from Venice approval).

    Only verified identity signals grant exemption: host/user `dann` (real uid passwd lookup),
    persisted Paseo state files of caller/lead/target agents (their stored `ade.role`/`ade.coord.role`
    or git repo), verified `caller_labels`/`roles` from predecessor/enrolled state, or a real git
    checkout of `techno-euphora`. Untrusted launch-time CLI `--label` arguments are never trusted.
    """
    _ = labels  # untrusted launch labels never self-grant Dann exemption
    env_map = os.environ if env is None else env
    short_host = _short_hostname(host)
    if short_host in DANN_HOSTS:
        return True, f"host={short_host}"
    uname = _current_username(user)
    if uname in DANN_USERS:
        return True, f"user={uname}"
    for r in roles:
        if is_dann_role(r):
            return True, f"role={str(r).strip()}"
    matched_caller = labels_dann_role(caller_labels)
    if matched_caller:
        return True, matched_caller
    all_cwds: list[str] = [c for c in cwds if isinstance(c, str) and c.strip()]
    seen_ids: set[str] = set()
    for aid in agent_ids:
        if not isinstance(aid, str):
            continue
        norm_id = aid.strip().lower()
        if not norm_id or norm_id in seen_ids:
            continue
        seen_ids.add(norm_id)
        st_labels, st_cwd = read_agent_state(
            norm_id, paseo_home=paseo_home, env=env_map, allow_prefix=allow_agent_prefix,
        )
        matched = labels_dann_role(st_labels)
        if matched:
            return True, matched
        if st_cwd:
            all_cwds.append(st_cwd)
    seen_cwds: set[str] = set()
    for c in all_cwds:
        if c in seen_cwds:
            continue
        seen_cwds.add(c)
        repo = git_repo_of(c)
        if repo in DANN_REPOS:
            return True, f"repo={repo}"
    return False, None


def is_venice_operator_approved(env: Mapping[str, str] | None = None) -> bool:
    """True ONLY when `ADE_ALLOW_VENICE=1` is explicitly set in `env`."""
    env_map = os.environ if env is None else env
    return str(env_map.get(ALLOW_VENICE_ENV) or "").strip() == "1"


def check_venice_launch(
    provider_spec: Any,
    model_spec: Any = None,
    *,
    env: Mapping[str, str] | None = None,
    labels: Mapping[str, Any] | None = None,
    caller_labels: Mapping[str, Any] | None = None,
    roles: Sequence[str | None] = (),
    cwds: Sequence[str | None] = (),
    agent_ids: Sequence[str | None] = (),
    paseo_home: str | Path | None = None,
    host: str | None = None,
    user: str | None = None,
    allow_agent_prefix: bool = False,
) -> tuple[bool, str]:
    """Judge whether launching/switching to `(provider_spec, model_spec)` is allowed.

    Returns `(allowed, detail)`:
    - `(True, "not-venice")` for non-Venice targets
    - `(True, "dann-exempt:<reason>")` for Dann agents (exempt without operator approval)
    - `(True, "operator-approved:ADE_ALLOW_VENICE=1")` when explicitly approved for this single launch
    - `(False, refusal_message)` otherwise (fail closed)
    """
    if not is_venice_target(provider_spec, model_spec):
        return True, "not-venice"
    dann_ok, dann_why = is_dann_agent(
        env=env,
        labels=labels,
        caller_labels=caller_labels,
        roles=roles,
        cwds=cwds,
        agent_ids=agent_ids,
        paseo_home=paseo_home,
        host=host,
        user=user,
        allow_agent_prefix=allow_agent_prefix,
    )
    if dann_ok:
        return True, f"dann-exempt:{dann_why}"
    if is_venice_operator_approved(env):
        return True, f"operator-approved:{ALLOW_VENICE_ENV}=1"
    target = format_target(provider_spec, model_spec)
    return False, (
        f"refusing Venice.ai target {target!r}: Venice requires specific operator approval for Venice "
        f"(a generic gate override never authorizes Venice; Dann agents are exempt). "
        f"Ask the operator explicitly to approve Venice for this task, then set {ALLOW_VENICE_ENV}=1 "
        f"for that single launch"
    )


def _check_env_value(raw_val: str, forbidden: list[str]) -> None:
    s = raw_val.strip()
    key = s.split("=", 1)[0].strip().upper()
    if key in FORBIDDEN_CHILD_ENV_KEYS:
        if key not in forbidden:
            forbidden.append(key)
        return
    up = s.upper()
    for bad in FORBIDDEN_CHILD_ENV_KEYS:
        if bad in up and bad not in forbidden:
            forbidden.append(bad)


def _skip_global_opts(
    args: Sequence[str], i: int, *, paseo_home: str | None, has_remote_host: bool,
) -> tuple[int, str | None, bool, bool]:
    """Advance `i` past Paseo global options. Returns `(new_i, paseo_home, has_remote_host, hit_double_dash)`."""
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            return i, paseo_home, has_remote_host, True
        if not tok.startswith("-") or tok == "-":
            return i, paseo_home, has_remote_host, False
        if tok.startswith("--"):
            flag, sep, val = tok.partition("=")
            if flag == "--home":
                if sep:
                    paseo_home = val.strip() or paseo_home
                    i += 1
                else:
                    if i + 1 < n:
                        paseo_home = args[i + 1].strip() or paseo_home
                    i += 2
                continue
            if flag == "--host":
                has_remote_host = True
                i += 1 if sep else 2
                continue
            if not sep and flag in _PASEO_GLOBAL_VALUE_FLAGS:
                i += 2
            else:
                i += 1
            continue
        # Short flag or short cluster (e.g. `-H bigmac`, `-qo json`, `-qojson`)
        cluster = tok[1:]
        consumed_next = False
        for pos, ch in enumerate(cluster):
            if ch in _PASEO_GLOBAL_VALUE_SHORTS:
                if ch == "H":
                    has_remote_host = True
                if pos == len(cluster) - 1:
                    consumed_next = True
                break
        i += 2 if consumed_next else 1
    return i, paseo_home, has_remote_host, False


def inspect_paseo_argv(args: Sequence[str]) -> PaseoVeniceRequest:
    """Inspect a `paseo` CLI argv for `run`, `agent run|create|update`, or `schedule create|update`.

    Handles global options (`-o`, `--format`, `-H`, `--host`, `--home`, short clusters like `-qo`),
    subcommand options including short clusters (`-qm venice/...`, `-qmvenice/...`, `-qeADE_ALLOW_VENICE=1`),
    and `--env`/`-e` smuggling checks. Option parsing stops at `--`, so brief text is never parsed as flags.
    """
    n = len(args)
    i, paseo_home, has_remote_host, hit_dd = _skip_global_opts(
        args, 0, paseo_home=None, has_remote_host=False,
    )
    if hit_dd or i >= n:
        return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)

    first = args[i]
    verb: str | None = None
    if first == "run":
        verb = "run"
        i += 1
    elif first in ("agent", "schedule"):
        i += 1
        i, paseo_home, has_remote_host, hit_dd = _skip_global_opts(
            args, i, paseo_home=paseo_home, has_remote_host=has_remote_host,
        )
        if hit_dd or i >= n:
            return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)
        allowed_subs = ("run", "create", "update") if first == "agent" else ("create", "update")
        if args[i] in allowed_subs:
            verb = f"{first} {args[i]}"
            i += 1
        else:
            return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)
    else:
        return PaseoVeniceRequest(None, "", "", None, None, paseo_home, has_remote_host, (), None)

    provider_spec = ""
    model_spec = ""
    cwd: str | None = None
    target_agent_id: str | None = None
    forbidden_env: list[str] = []
    parse_error: str | None = None

    while i < n:
        tok = args[i]
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            if verb == "agent update" and target_agent_id is None:
                target_agent_id = tok.strip()
            i += 1
            continue
        if tok.startswith("--"):
            flag, sep, val = tok.partition("=")
            if flag in _PASEO_SUBCMD_VALUE_FLAGS:
                if sep:
                    value = val
                    i += 1
                else:
                    if i + 1 >= n:
                        parse_error = f"missing value for {flag}"
                        break
                    value = args[i + 1]
                    i += 2
                if flag == "--provider":
                    provider_spec = value.strip()
                elif flag == "--model":
                    model_spec = value.strip()
                elif flag in ("--cwd", "--dir"):
                    cwd = value.strip() or cwd
                elif flag == "--home":
                    paseo_home = value.strip() or paseo_home
                elif flag == "--host":
                    has_remote_host = True
                elif flag == "--env":
                    _check_env_value(value, forbidden_env)
            else:
                i += 1
            continue
        # Short flag or short cluster (e.g. `-m venice/x`, `-mvenice/x`, `-qm venice/x`, `-qeADE_ALLOW_VENICE=1`)
        flag_part, sep, eq_val = tok.partition("=")
        cluster = flag_part[1:]
        consumed_next = False
        for pos, ch in enumerate(cluster):
            if ch in _PASEO_SUBCMD_VALUE_SHORTS:
                rem = cluster[pos + 1:]
                if rem:
                    value = f"{rem}={eq_val}" if sep else rem
                elif sep:
                    value = eq_val
                else:
                    if i + 1 >= n:
                        parse_error = f"missing value for -{ch}"
                        consumed_next = False
                        break
                    value = args[i + 1]
                    consumed_next = True
                if ch == "m":
                    model_spec = value.strip()
                elif ch == "e":
                    _check_env_value(value, forbidden_env)
                elif ch == "C":
                    cwd = value.strip() or cwd
                elif ch == "H":
                    has_remote_host = True
                break
        if parse_error:
            break
        i += 2 if consumed_next else 1

    return PaseoVeniceRequest(
        verb=verb,
        provider_spec=provider_spec,
        model_spec=model_spec,
        cwd=cwd,
        target_agent_id=target_agent_id,
        paseo_home=paseo_home,
        has_remote_host=has_remote_host,
        forbidden_env_keys=tuple(forbidden_env),
        parse_error=parse_error,
    )
