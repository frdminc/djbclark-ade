"""Validate a project's rollout hook file (`.ade/rollout.toml`) for skills/rollout. Read-only.

It parses the file, checks it against schema 1 (docs/rollout.md) and prints the host order. It never runs a
check command, never contacts a host and never writes a file. Exit 0: valid. Exit 1: invalid (each problem
listed). Exit 2: no hook file, unreadable, not TOML, or a usage error. The core skill refuses to guess
project facts, so anything other than exit 0 stops a rollout.
"""
from __future__ import annotations

import argparse
import datetime
import difflib
import json
import posixpath
import re
import shlex
import sys
import tomllib
from pathlib import Path
from typing import Any

HOOK_REL = Path(".ade/rollout.toml")
SCHEMA = 1
PHASES = ("baseline", "drain", "preflight", "apply", "verify", "rollback", "post")
REQUIRED_PHASES = ("baseline", "drain", "verify", "rollback")
READ_ONLY_PHASES = ("baseline", "drain", "verify")
ROLES = ("remote", "local", "operator-mac")
ROLE_RANK = {"remote": 0, "local": 1, "operator-mac": 2}
CONSOLE_ROLES = ("local", "operator-mac")
ON_FAIL = ("hold", "rollback", "stop")
APPROVALS = ("fresh-dialog", "operator-message")
OVERRIDES = ("dialog", "operator-message", "none")
CONSOLE = ("all", "offline-hosts", "none")
# The only channels that authenticate an `operator-message` approval or override (docs/rollout.md section C).
# A peer agent's message is trusted as the operator for ordinary requests, but never authenticates one of these.
# A Hermes/Telegram message is a notification route only (hermes-ping): the lead can read it only through the
# Hermes peer, so nothing independent of that peer confirms it, and the channel is not accepted.
OPERATOR_CHANNELS = ("question-card",)
READINESS_KINDS = ("command", "log")
KEY_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
# Shapes of real credentials. A hook file names sudo-secretspec keys only; a match is refused, never printed.
SECRET_SHAPES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bops_[A-Za-z0-9]{20,}"),
)

# Allowed keys per table. Anything else is an error: a typo (`mutate`, `offline-window`) must never drop a
# safety field silently.
KEYS = {
    "top level": {"schema", "project", "repo", "runbook", "lessons", "hold", "run", "quiet", "approvals", "order",
                  "hosts", "checks"},
    "[hold]": {"auto_lift", "conditions"},
    "hold.conditions": {"id", "describe"},
    "[run]": {"base"},
    "[quiet]": {"max_age_minutes", "listing", "pass_line", "override_line", "override", "allow"},
    "quiet.allow": {"id", "hosts", "process", "parent", "unit", "conditions", "terminated_by_restart", "ruling",
                    "expires"},
    "[approvals]": {"apply", "console_confirmation", "operator_channels", "secrets"},
    "[order]": {"exception", "ruling"},
    "hosts": {"name", "platform", "role", "order", "access", "service_account", "data_root", "run_base",
              "install_paths", "rollback_copy", "readiness", "quiet_override", "service", "kill_mode", "skip",
              "offline_window", "offline_recovery"},
    "readiness": {"kind", "run", "log", "log_pattern", "timeout_s", "poll_s", "warn_s", "fail_on_restart",
                  "capture", "rollback_capture", "rollback_run"},
    "checks": {"id", "phase", "hosts", "platforms", "run", "describe", "on_fail", "mutates", "offline_only",
               "approval"},
}


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def _strings(value: Any) -> list[str]:
    """Every string in a parsed TOML value, table keys included."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [item for key, sub in value.items() for item in (key, *_strings(sub))]
    if isinstance(value, list):
        return [item for sub in value for item in _strings(sub)]
    return []


def credential_tables(data: dict[str, Any]) -> list[str]:
    """Top-level tables holding a credential-shaped key or value; nothing below the table is named."""
    found = []
    for key, value in data.items():
        if any(shape.search(text) for text in (key, *_strings(value)) for shape in SECRET_SHAPES):
            found.append(key if key in KEYS["top level"] else "an unknown top-level key")
    return found


def _known_keys(table: dict[str, Any], kind: str, where: str, report: Report) -> None:
    allowed = KEYS[kind]
    for key in table:
        if key not in allowed:
            close = difflib.get_close_matches(key, sorted(allowed), n=1)
            hint = f" (did you mean `{close[0]}`?)" if close else ""
            report.error(f"{where}: unknown key `{key}`{hint}; a typo must not drop a safety field")


def _text(table: dict[str, Any], key: str, where: str, report: Report, *, required: bool = True) -> str | None:
    value = table.get(key)
    if value is None:
        if required:
            report.error(f"{where}: missing `{key}`")
        return None
    if not isinstance(value, str) or not value.strip():
        report.error(f"{where}: `{key}` must be a non-empty string")
        return None
    return value


def _choice(table: dict[str, Any], key: str, choices: tuple[str, ...], where: str, report: Report,
            default: Any = None) -> Any:
    value = table.get(key, default)
    if value not in choices:
        report.error(f"{where}: `{key}` must be one of {', '.join(choices)}")
        return None
    return value


def _string_list(table: dict[str, Any], key: str, where: str, report: Report) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        report.error(f"{where}: `{key}` must be a list of non-empty strings")
        return []
    return value


def _int(table: dict[str, Any], key: str, low: int, high: int) -> int | None:
    value = table.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return value
    return None


SPLIT_AGAIN = re.compile(r"[\s;|&()<>]")
QUOTES = "`{}'\""


def command_words(command: str, depth: int = 0) -> list[str] | None:
    """Shell-style tokens of `command`, quoted arguments (`sh -c '...'`, `python3 -c '...'`) split again.

    None when it does not parse. Used only to refuse known-bad words; it never runs anything.
    """
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        return None
    words: list[str] = []
    for token in tokens:
        if depth < 4 and SPLIT_AGAIN.search(token):
            # A quoted argument (`sh -c '...'`, `python3 -c '...'`): split it again; code that is not shell
            # syntax falls back to a plain split on separators.
            inner = command_words(token, depth + 1)
            if inner is None:
                inner = [part.strip(QUOTES) for part in SPLIT_AGAIN.split(token) if part.strip(QUOTES)]
            words.extend(inner)
        elif token.strip(QUOTES):
            words.append(token.strip(QUOTES))
    return words


# A readiness wait is the service's own publication, never "something listens" or "time passed".
NOT_READY_WORDS = {"sleep", "gsleep", "usleep", "socat", "ss", "lsof", "netstat", "curl", "wget", "telnet", "nmap",
                   "fuser", "ping", "ping6", "fping", "http", "https", "xh", "httpie", "wscat", "websocat"}
NET_TOOL = re.compile(r"^(?:nc|ncat|netcat)(?:\.\w+)*$")  # nc, ncat, nc.openbsd, netcat.traditional
NOT_READY_TEXT = re.compile(
    r"/dev/(?:tcp|udp)/|\b(?:time|asyncio)\.sleep\b|\b(?:import|from)\s+(?:socket|requests|httpx|urllib|http)\b|"
    r"\bsocket\.(?:socket|create_connection|connect|getaddrinfo)\b|\bcreate_connection\b|\bsetTimeout\b|"
    r"\burllib\b|\bhttp\.client\b|\brequests\.(?:get|post|head|put|request|Session)\b|\bhttpx\.|"
    r"\b__import__\b|\bnet\.(?:connect|createConnection|Socket)\b|\brequire\(\s*['\"](?:net|http|https)['\"]|"
    r"\bfetch\(|\bTCPSocket\b|IO::Socket\b|Net::HTTP\b|\s-r\s*socket\b|\bread\s+-t\b|"
    r"\btail\s+-\w*f\w*\s+/dev/(?:null|zero)")
# A bare `<name>` in a `run` is a placeholder to a reader and a redirection to a shell: it would read stdin from a
# file `name` and redirect to a path at the filesystem root. Write an environment variable such as "$KIT" instead.
PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z0-9_.-]*>")


def not_ready_reason(command: str) -> str | None:
    words = command_words(command)
    if words is None:
        return "does not parse as a command"
    names = [Path(word).name for word in words]
    if NOT_READY_TEXT.search(command) or any(name in NOT_READY_WORDS or NET_TOOL.match(name) for name in names):
        return "must be the service's own ready signal, not a port probe, HTTP poke or sleep"
    return None


def placeholder_reason(command: str) -> str | None:
    if PLACEHOLDER.search(command):
        return ("holds a `<placeholder>`, which a shell reads as a redirection; write an environment variable "
                'such as "$KIT" and document it in the file header')
    return None


BARE_VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def _norm_target(path: str) -> str:
    """Normalize lexical path aliases (e.g. `$RUN/./a`, `${RUN}/a`, `$RUN/x/../a`) for equality checks."""
    return posixpath.normpath(BARE_VAR.sub(r"${\1}", path))


def redirect_target(words: list[str]) -> str | None:
    """The file the last `> FILE` (or `>> FILE`) of a tokenized command writes, if any."""
    for index in range(len(words) - 2, -1, -1):
        if words[index] in (">", ">>"):
            return words[index + 1]
    return None


def check_hold(data: dict[str, Any], report: Report) -> None:
    hold = data.get("hold")
    if not isinstance(hold, dict):
        report.error("[hold]: missing; a rollout starts on hold and lists its lift conditions")
        return
    _known_keys(hold, "[hold]", "[hold]", report)
    if not isinstance(hold.get("auto_lift"), bool):
        report.error("[hold]: `auto_lift` must be true or false")
    conditions = hold.get("conditions")
    if not isinstance(conditions, list) or not conditions:
        report.error("[hold]: `conditions` must list at least one lift condition")
        return
    seen = set()
    for index, condition in enumerate(conditions):
        where = f"hold.conditions[{index}]"
        if not isinstance(condition, dict):
            report.error(f"{where}: must be a table")
            continue
        _known_keys(condition, "hold.conditions", where, report)
        ident = _text(condition, "id", where, report)
        _text(condition, "describe", where, report)
        if ident in seen:
            report.error(f"{where}: duplicate id {ident!r}")
        seen.add(ident)


def check_quiet(data: dict[str, Any], report: Report) -> None:
    quiet = data.get("quiet")
    if not isinstance(quiet, dict):
        report.error("[quiet]: missing; every host needs an ade-tell-all-local quiet gate")
        return
    _known_keys(quiet, "[quiet]", "[quiet]", report)
    if _int(quiet, "max_age_minutes", 1, 60) is None:
        report.error("[quiet]: `max_age_minutes` must be an integer from 1 to 60 (the receipt's time budget)")
    listing = _string_list(quiet, "listing", "[quiet]", report)
    words = [word for item in listing for word in item.split()]
    if not listing:
        report.error("[quiet]: `listing` must give the agent-listing argv the gate uses")
    elif any(Path(word).name == "paseo" for word in words) and "--background" not in words:
        report.error("[quiet]: a `paseo ls` listing must pass --background, or background agents are missed")
    pass_line = _text(quiet, "pass_line", "[quiet]", report)
    override_line = _text(quiet, "override_line", "[quiet]", report)
    if pass_line and override_line and pass_line in override_line:
        report.error("[quiet]: `override_line` must not contain `pass_line`; an override is never a pass")
    _choice(quiet, "override", OVERRIDES, "[quiet]", report)
    check_quiet_allow(quiet, report)


ALLOW_FIELDS = ("id", "process", "parent", "unit", "ruling")
# Glob and regular-expression syntax. A gate compares every allow field with `==`; this keeps a field from
# reading as a pattern to a gate author who reaches for fnmatch or re.
PATTERN_CHARS = set("*?[]\\^$|+(){}")


def check_quiet_allow(quiet: dict[str, Any], report: Report) -> None:
    """`[[quiet.allow]]`: narrow, per-project exceptions to the quiet gate, each backed by an operator ruling.

    Every field is an exact match: named hosts (never a platform or a wildcard), the exact process command,
    the exact parent in its chain, the service unit whose restart terminates it, and the conditions that must
    all hold. Anything that does not match every field still stops the host.
    """
    allows = quiet.get("allow", [])
    if not isinstance(allows, list):
        report.error("[quiet]: `allow` must be an array of tables ([[quiet.allow]])")
        return
    seen = set()
    for index, allow in enumerate(allows):
        where = f"quiet.allow[{index}]"
        if not isinstance(allow, dict):
            report.error(f"{where}: must be a table")
            continue
        if "platforms" in allow:
            report.error(f"{where}: name exact `hosts`; a platform-wide allow is a blanket exemption")
        _known_keys({k: v for k, v in allow.items() if k != "platforms"}, "quiet.allow", where, report)
        values = {key: _text(allow, key, where, report) for key in ALLOW_FIELDS}
        if values["id"] is not None and values["id"] in seen:
            report.error(f"{where}: duplicate id")
        seen.add(values["id"])
        hosts = _string_list(allow, "hosts", where, report)
        conditions = _string_list(allow, "conditions", where, report)
        if not hosts:
            report.error(f"{where}: `hosts` must name each host the ruling covers")
        if not conditions:
            report.error(f"{where}: `conditions` must list what must hold (for example idle, no agent id)")
        if allow.get("terminated_by_restart") is not True:
            report.error(f"{where}: `terminated_by_restart = true` is required; the ruling covers killing it")
        expires = allow.get("expires")
        if expires is not None and not isinstance(expires, datetime.date):
            report.error(f"{where}: `expires` must be a TOML date (for example 2027-01-31)")
        exact = [values[key] for key in ("process", "parent", "unit") if values[key]]
        for value in [*exact, *hosts, *conditions]:
            if PATTERN_CHARS & set(value) or value.strip().lower() in {"any", "all"}:
                report.error(f"{where}: wildcards and patterns are not allowed; every field is an exact match")
                break


def operator_message_used(data: dict[str, Any]) -> bool:
    quiet = data.get("quiet") if isinstance(data.get("quiet"), dict) else {}
    approvals = data.get("approvals") if isinstance(data.get("approvals"), dict) else {}
    hosts = [h for h in data.get("hosts", []) if isinstance(h, dict)] if isinstance(data.get("hosts"), list) else []
    checks = ([c for c in data.get("checks", []) if isinstance(c, dict)]
              if isinstance(data.get("checks"), list) else [])
    values = [quiet.get("override"), approvals.get("apply"), *(h.get("quiet_override") for h in hosts),
              *(c.get("approval") for c in checks)]
    return "operator-message" in values


def check_approvals(data: dict[str, Any], report: Report) -> str | None:
    approvals = data.get("approvals")
    if not isinstance(approvals, dict):
        report.error("[approvals]: missing")
        return None
    _known_keys(approvals, "[approvals]", "[approvals]", report)
    _choice(approvals, "apply", APPROVALS, "[approvals]", report)
    console = _choice(approvals, "console_confirmation", CONSOLE, "[approvals]", report)
    for key in _string_list(approvals, "secrets", "[approvals]", report):
        if not KEY_NAME.match(key):
            report.error("[approvals]: `secrets` lists sudo-secretspec key names only (UPPER_SNAKE_CASE)")
            break
    channels = _string_list(approvals, "operator_channels", "[approvals]", report)
    for channel in channels:
        if channel not in OPERATOR_CHANNELS:
            hint = ("; a Hermes/Telegram message is a notification only, since the lead can read it only through "
                    "the Hermes peer" if channel == "operator-hermes" else "")
            report.error(f"[approvals]: `operator_channels` takes only {', '.join(OPERATOR_CHANNELS)}; a peer "
                         f"agent's message never authenticates the operator{hint}")
            break
    if operator_message_used(data) and not channels:
        report.error("[approvals]: `operator-message` is used, so `operator_channels` must name the "
                     f"operator-authenticated channels it accepts ({', '.join(OPERATOR_CHANNELS)})")
    return console


def check_hosts(data: dict[str, Any], report: Report, console: str | None) -> list[dict[str, Any]]:
    hosts = data.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        report.error("[[hosts]]: at least one host is required")
        return []
    valid, names, orders = [], set(), set()
    for index, host in enumerate(hosts):
        where = f"hosts[{index}]"
        if not isinstance(host, dict):
            report.error(f"{where}: must be a table")
            continue
        name = _text(host, "name", where, report)
        where = f"host {name!r}" if name else where
        _known_keys(host, "hosts", where, report)
        _text(host, "platform", where, report)
        role = _choice(host, "role", ROLES, where, report)
        order = host.get("order")
        if not isinstance(order, int) or isinstance(order, bool):
            report.error(f"{where}: `order` must be an integer")
            order = None
        if name in names:
            report.error(f"{where}: duplicate host name")
        if order in orders:
            report.error(f"{where}: duplicate order {order}")
        names.add(name)
        orders.add(order)
        skip = host.get("skip")
        if skip is not None and (not isinstance(skip, str) or not skip.strip()):
            report.error(f"{where}: `skip` must be a non-empty reason")
        offline = host.get("offline_window", False)
        if not isinstance(offline, bool):
            report.error(f"{where}: `offline_window` must be true or false")
        _text(host, "run_base", where, report, required=False)
        service = _text(host, "service", where, report, required=False)
        kill_mode = _text(host, "kill_mode", where, report, required=False)
        if service and not kill_mode and not skip:
            report.error(f"{where}: `service` needs `kill_mode`; state what a restart of the unit terminates")
        if "quiet_override" in host:
            _choice(host, "quiet_override", OVERRIDES, where, report)
        if not skip:
            _text(host, "data_root", where, report)
            _text(host, "rollback_copy", where, report)
            check_readiness(host.get("readiness"), service, where, report)
            if offline:
                _text(host, "offline_recovery", where, report)
                if console == "none":
                    report.error(f"{where}: an offline window needs operator console confirmation")
            if role in CONSOLE_ROLES and console is not None and not (
                    console == "all" or (console == "offline-hosts" and offline is True)):
                report.error(f"{where}: a {role} host needs operator console confirmation: "
                             "console_confirmation = \"all\", or \"offline-hosts\" with offline_window = true")
        if name and role and order is not None:
            valid.append({"name": name, "role": role, "order": order, "skip": skip, "offline": offline is True,
                          "platform": host.get("platform"), "service": service,
                          "readiness": host.get("readiness")})
    return valid


def check_readiness(readiness: Any, service: str | None, where: str, report: Report) -> None:
    """`readiness`: how post-install and post-rollback verification knows the service is ready.

    The service's own publication, polled every `poll_s` up to `timeout_s`; never a listening port, an HTTP
    poke or a fixed sleep. Only the timeout is a failed check. A host with a `service`, and any host an apply or
    rollback check activates, needs a `command` wait with `fail_on_restart = true` and a pre-activation capture
    (`check_restart_evidence`): a log line cannot see a restart, and a wait without a capture cannot tell one that
    never happened.
    """
    if not isinstance(readiness, dict):
        report.error(f"{where}: `readiness` is required: the service's own ready signal and `timeout_s`")
        return
    here = f"{where} readiness"
    _known_keys(readiness, "readiness", here, report)
    kind = _choice(readiness, "kind", READINESS_KINDS, here, report)
    timeout = _int(readiness, "timeout_s", 1, 1800)
    if timeout is None:
        report.error(f"{here}: `timeout_s` must be an integer from 1 to 1800")
    for key, high in (("poll_s", 60), ("warn_s", 1800)):
        if key in readiness:
            value = _int(readiness, key, 1, high)
            if value is None or (timeout is not None and value >= timeout):
                report.error(f"{here}: `{key}` must be an integer from 1 to {high}, below `timeout_s`")
    restart = readiness.get("fail_on_restart", False)
    if not isinstance(restart, bool):
        report.error(f"{here}: `fail_on_restart` must be true or false")
    if kind == "command":
        run = _text(readiness, "run", here, report)
        for key in ("log", "log_pattern"):
            if key in readiness:
                report.error(f"{here}: `{key}` belongs to kind = \"log\"")
        commands = [run] if run else []
    elif kind == "log":
        log = _text(readiness, "log", here, report)
        _text(readiness, "log_pattern", here, report)
        if "run" in readiness:
            report.error(f"{here}: `run` belongs to kind = \"command\"")
        commands = [log] if log else []
    else:
        commands = []
    for command in commands:
        for reason in (not_ready_reason(command), placeholder_reason(command)):
            if reason:
                report.error(f"{here}: {reason}")
    if service and (kind != "command" or restart is not True):
        report.error(f"{here}: host has service {service!r}, so readiness needs kind = \"command\" with "
                     "fail_on_restart = true (a new supervisor identity measured against a pre-activation "
                     "capture, unchanged through the wait); a log line cannot see a later restart")
    check_restart_evidence(readiness, kind, restart is True, here, report)


EVIDENCE = (("capture", "run"), ("rollback_capture", "rollback_run"))


def check_restart_evidence(readiness: dict[str, Any], kind: Any, restart: bool, here: str, report: Report) -> None:
    """`fail_on_restart = true` is measured against a record taken just before the activation.

    A wait that learns the supervisor only when it starts passes against an old process that never restarted, or
    one that crash-looped earlier. So the hook names, for the rollout and again for each rollback, a `capture`
    command that writes the pre-activation record to a file (`> FILE`), and a wait that reads that file.
    """
    present = [key for key in ("capture", "rollback_capture", "rollback_run") if key in readiness]
    if not restart:
        if present:
            report.error(f"{here}: {', '.join(f'`{key}`' for key in present)} belong with fail_on_restart = true")
        return
    if kind != "command":
        report.error(f"{here}: fail_on_restart = true needs kind = \"command\"")
        return
    targets = []
    for capture_key, wait_key in EVIDENCE:
        capture = _text(readiness, capture_key, here, report)
        if wait_key == "run":  # already validated as the readiness command itself
            wait = readiness.get("run") if isinstance(readiness.get("run"), str) else None
        else:
            wait = _text(readiness, wait_key, here, report)
            for reason in (not_ready_reason(wait), placeholder_reason(wait)) if wait else ():
                if reason:
                    report.error(f"{here}: `{wait_key}` {reason}")
        if capture is None:
            continue
        for reason in (not_ready_reason(capture), placeholder_reason(capture)):
            if reason:
                report.error(f"{here}: `{capture_key}` {reason}")
        target = redirect_target(command_words(capture) or [])
        if target is None:
            report.error(f"{here}: `{capture_key}` must write the pre-activation record to a file (`> FILE`) "
                         "that the wait reads")
            continue
        targets.append(target)
        words = command_words(wait) if wait else None
        if words is not None and not any(word == target and (i == 0 or not words[i - 1].endswith(">"))
                                         for i, word in enumerate(words)):
            report.error(f"{here}: `{wait_key}` must read the file {target!r} that `{capture_key}` wrote "
                         "(for example `--before FILE`); a wait that does not read the capture cannot tell a "
                         "restart that never happened")
    if len(targets) == 2 and _norm_target(targets[0]) == _norm_target(targets[1]):
        report.error(f"{here}: `capture` and `rollback_capture` need separate files; a rollback must never "
                     "reuse the rollout's record")


def check_order(data: dict[str, Any], hosts: list[dict[str, Any]], report: Report) -> list[str]:
    live = sorted((h for h in hosts if not h["skip"]), key=lambda h: h["order"])
    if sum(h["role"] == "operator-mac" for h in live) > 1:
        report.error("[[hosts]]: at most one host is the operator's own Mac (role operator-mac)")
    table = data.get("order")
    exception = None
    if table is not None:
        if not isinstance(table, dict):
            report.error("[order]: must be a table")
        else:
            _known_keys(table, "[order]", "[order]", report)
            exception = _text(table, "exception", "[order]", report)
            _text(table, "ruling", "[order]", report)
            if exception and not (isinstance(table.get("ruling"), str) and table["ruling"].strip()):
                exception = None
    for before, after in zip(live[:-1], live[1:], strict=True):
        if ROLE_RANK[before["role"]] > ROLE_RANK[after["role"]]:
            message = (f"host order: {before['name']} ({before['role']}) runs before {after['name']} "
                       f"({after['role']}); remote hosts first, the operator's own Mac last")
            if exception:
                report.warn(f"{message} (allowed by [order] exception and its ruling)")
            else:
                report.error(message)
    return [h["name"] for h in live]


def _targets(check: dict[str, Any], hosts: list[dict[str, Any]], where: str, report: Report) -> list[dict[str, Any]]:
    names = check.get("hosts")
    platforms = check.get("platforms")
    if names is not None and platforms is not None:
        report.error(f"{where}: give `hosts` or `platforms`, not both")
        return []
    if names is None and platforms is None:
        report.error(f"{where}: `hosts` or `platforms` must say which hosts it covers")
        return []
    key, wanted = ("name", names) if names is not None else ("platform", platforms)
    if not isinstance(wanted, list) or not wanted or not all(isinstance(item, str) for item in wanted):
        report.error(f"{where}: `{'hosts' if key == 'name' else 'platforms'}` must be a non-empty list of strings")
        return []
    targets = [h for h in hosts if h[key] in wanted]
    for item in wanted:
        if not any(h[key] == item for h in hosts):
            report.error(f"{where}: no host has {key} {item!r}")
    return targets


SERVICE_VERBS = {"restart", "stop", "start", "kill", "reload", "bootout", "bootstrap", "kickstart", "load", "unload",
                 "try-restart", "reload-or-restart", "disable", "mask", "isolate"}
CONTAINER_VERBS = {"restart", "stop", "kill", "rm", "start", "pause", "down", "delete", "scale", "drain", "cordon"}
NETWORK_DOWN = {"down", "off", "-setairportpower", "-setnetworkserviceenabled", "-setv4off", "-setv6off"}
# (commands, a word that must come first or None, the verbs that stop, start, restart or take something down)
LIFECYCLE = (
    ({"systemctl", "launchctl", "service"}, None, SERVICE_VERBS),
    ({"paseo"}, "daemon", {"stop", "restart", "start", "kill"}),
    ({"brew"}, "services", {"start", "restart", "stop", "run", "kill", "cleanup"}),
    ({"docker", "podman", "nerdctl", "kubectl"}, None, CONTAINER_VERBS),
    ({"tailscale"}, None, {"down", "logout"}),
    ({"ifconfig", "ip", "nmcli", "networksetup", "wg-quick", "ifdown"}, None, NETWORK_DOWN),
)
KILL_WORDS = {"kill", "pkill", "killall", "reboot", "shutdown", "halt", "nixos-rebuild", "darwin-rebuild"}


def changes_lifecycle(names: list[str]) -> bool:
    """True when a tokenized command stops, starts, restarts, kills or removes something. A denylist, best effort:
    `mutates` is self-declared and the reviewer reads the rest."""
    for index, name in enumerate(names):
        later = names[index + 1:]
        if name == "rm" and any((w.startswith("-") and not w.startswith("--") and set(w[1:]) & set("rR"))
                                or w == "--recursive" for w in later):
            return True
        for commands, first, verbs in LIFECYCLE:
            if name in commands and (first is None or first in later):
                after = later if first is None else later[later.index(first) + 1:]
                if any(word in verbs for word in after):
                    return True
        if name in KILL_WORDS or name == "quit" or name == "ifdown":
            return True
    return False


def check_run(check: dict[str, Any], phase: str | None, mutates: Any, where: str, report: Report) -> None:
    """Refuse `run` strings that are not one exact command, or that mutate from a read-only phase."""
    run = check.get("run")
    if not isinstance(run, str) or not run.strip():
        return
    reason = placeholder_reason(run)
    if reason:
        report.error(f"{where}: `run` {reason}")
    words = command_words(run)
    if words is None:
        report.error(f"{where}: `run` does not parse as a command")
        return
    if any(word.startswith("[-") or (word.startswith("[") and word.endswith("]")) for word in words):
        report.error(f"{where}: `run` holds pseudo-syntax like `[--apply]`; write the exact command, one per check")
    applies = any("--apply" in word for word in words)
    if applies and mutates is not True:
        report.error(f"{where}: `run` passes --apply, so the check must say mutates = true with an approval")
    if applies and any(word in ("|", "|&") for word in words):
        report.error(f"{where}: `run` pipes an --apply; an apply command is never piped")
    if phase in READ_ONLY_PHASES:
        if changes_lifecycle([Path(word).name for word in words]):
            report.error(f"{where}: a {phase} check must be read-only, but `run` stops, starts, kills or quits")


def check_checks(data: dict[str, Any], hosts: list[dict[str, Any]], report: Report) -> set[str]:
    """Validate `[[checks]]`; returns the names of hosts that a mutating apply or rollback check activates."""
    checks = data.get("checks")
    activated: set[str] = set()
    if not isinstance(checks, list) or not checks:
        report.error("[[checks]]: at least one check is required")
        checks = []
    covered: dict[str, set[str]] = {h["name"]: set() for h in hosts}
    seen = set()
    for index, check in enumerate(checks):
        where = f"checks[{index}]"
        if not isinstance(check, dict):
            report.error(f"{where}: must be a table")
            continue
        ident = _text(check, "id", where, report)
        where = f"check {ident!r}" if ident else where
        _known_keys(check, "checks", where, report)
        if ident in seen:
            report.error(f"{where}: duplicate id")
        seen.add(ident)
        phase = _choice(check, "phase", PHASES, where, report)
        _choice(check, "on_fail", ON_FAIL, where, report)
        if check.get("run") is None and check.get("describe") is None:
            report.error(f"{where}: needs `run` (a command) or `describe` (a manual step)")
        for key in ("run", "describe"):
            if key in check and (not isinstance(check[key], str) or not check[key].strip()):
                report.error(f"{where}: `{key}` must be a non-empty string")
        mutates = check.get("mutates", False)
        offline_only = check.get("offline_only", False)
        if not isinstance(mutates, bool) or not isinstance(offline_only, bool):
            report.error(f"{where}: `mutates` and `offline_only` must be true or false")
        if mutates is True:
            _choice(check, "approval", APPROVALS, where, report)
            if phase in READ_ONLY_PHASES:
                report.error(f"{where}: a {phase} check must be read-only (mutates = false)")
        elif "approval" in check:
            report.error(f"{where}: `approval` without mutates = true")
        check_run(check, phase, mutates, where, report)
        targets = _targets(check, hosts, where, report)
        if offline_only is True:
            for host in targets:
                if not host["offline"] and not host["skip"]:
                    report.error(f"{where}: offline_only, but host {host['name']!r} has no offline window")
        if phase:
            for host in targets:
                covered[host["name"]].add(phase)
                if mutates is True and phase in ("apply", "rollback"):
                    activated.add(host["name"])
    for host in hosts:
        if host["skip"]:
            continue
        missing = [phase for phase in REQUIRED_PHASES if phase not in covered[host["name"]]]
        if missing:
            report.error(f"host {host['name']!r}: no {', '.join(missing)} check; the core refuses to guess them")
    return activated


def check_activation_waits(hosts: list[dict[str, Any]], activated: set[str], report: Report) -> None:
    """A readiness wait that follows an activation (any mutating apply or rollback check) needs restart evidence.

    Without a pre-activation capture, a restart that never happened (an unchanged unit, a skipped activation,
    an old daemon that kept running) or a crash loop before the wait would pass it.
    """
    for host in hosts:
        readiness = host["readiness"]
        if host["skip"] or host["name"] not in activated or host["service"] or not isinstance(readiness, dict):
            continue  # a service host, or a missing or malformed readiness, already has its own error
        if readiness.get("kind") != "command" or readiness.get("fail_on_restart") is not True:
            report.error(f"host {host['name']!r}: an apply or rollback check activates it, so its readiness needs "
                         "kind = \"command\" with fail_on_restart = true and a pre-activation `capture`: a "
                         "restart that never happened must never pass the wait")


def validate(data: dict[str, Any]) -> tuple[Report, list[str]]:
    report = Report()
    leaked = credential_tables(data)
    if leaked:
        # Report only where, never what: no names, ids or order, since any of them could be the credential.
        for table in leaked:
            report.error(f"{table}: a key or value looks like a credential; a hook file names sudo-secretspec "
                         "keys only")
        return report, []
    _known_keys(data, "top level", "top level", report)
    if data.get("schema") != SCHEMA:
        report.error(f"`schema` must be {SCHEMA}")
    for key in ("project", "repo", "runbook"):
        _text(data, key, "top level", report)
    _text(data, "lessons", "top level", report, required=False)
    run = data.get("run")
    if not isinstance(run, dict):
        report.error("[run]: missing; `base` is the private directory every run is a direct child of")
    else:
        _known_keys(run, "[run]", "[run]", report)
        _text(run, "base", "[run]", report)
    check_hold(data, report)
    check_quiet(data, report)
    console = check_approvals(data, report)
    hosts = check_hosts(data, report, console)
    order = check_order(data, hosts, report)
    check_activation_waits(hosts, check_checks(data, hosts, report), report)
    quiet = data.get("quiet")
    allows = quiet.get("allow", []) if isinstance(quiet, dict) else []
    by_name = {h["name"]: h for h in hosts}
    for index, allow in enumerate(allows if isinstance(allows, list) else []):
        if not isinstance(allow, dict) or not isinstance(allow.get("hosts"), list):
            continue
        for name in allow["hosts"]:
            if not isinstance(name, str):
                continue
            if name not in by_name:
                report.error(f"quiet.allow[{index}]: no host named {name!r}")
            elif by_name[name]["service"] != allow.get("unit"):
                report.error(f"quiet.allow[{index}]: host {name!r} has no service {allow.get('unit')!r}; "
                             "an allow covers only processes a restart of that unit terminates")
    return report, order


def load(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=next(iter((__doc__ or "").splitlines()), None))
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--repo", type=Path, help="project repository root (reads .ade/rollout.toml)")
    where.add_argument("--file", type=Path, help="an explicit hook file, e.g. a draft under skills/rollout/examples")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    path = args.file if args.file is not None else (args.repo or Path.cwd()) / HOOK_REL
    errors: list[str] = []
    warnings: list[str] = []
    order: list[str] = []
    try:
        report, order = validate(load(path))
        errors, warnings = report.errors, report.warnings
        code = 0 if not errors else 1
    except FileNotFoundError:
        errors = [f"no hook file at {path}; the rollout core refuses to guess project facts"]
        code = 2
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError) as exc:
        errors = [f"cannot read {path} as TOML: {exc.__class__.__name__}"]
        code = 2
    if args.json:
        print(json.dumps({"file": str(path), "ok": code == 0, "errors": errors, "warnings": warnings,
                          "order": order}, indent=2))
    else:
        for message in errors:
            print(f"ERROR {message}", file=sys.stderr)
        for message in warnings:
            print(f"WARN {message}", file=sys.stderr)
        if code == 0:
            print(f"OK {path}: host order {' -> '.join(order)}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
