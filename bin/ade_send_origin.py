#!/usr/bin/env python3
"""ade_send_origin: one shared helper that gives every ADE sender with no sending agent a Paseo system origin.

Why (operator ruling 2026-12-18, "never press up-arrow"): a `paseo send` with no `PASEO_AGENT_ID` and no origin looks like
human composer input to the daemon, so after a Stop it is held until someone presses up-arrow in the GUI. Paseo Fork 15+
(frdminc/paseo#35) takes `paseo send --origin LABEL` / `PASEO_SEND_ORIGIN=LABEL` and marks such a send as a `system` message
that queues, never Stop-holds and drains on idle. Precedence in the fork: explicit `--origin` > `PASEO_AGENT_ID` > `PASEO_SEND_ORIGIN` > human.
So the environment variable is safe for any ADE tool: a tool run by an agent keeps sending as that agent.

Feature detection (never `paseo send --help`, home rule 6): the daemon's own capability, `features.systemMessageOrigin` in
`paseo daemon status --json`. The probe is slow (about 4 s), so the verdict is cached on disk per daemon
(`~/.local/state/djbclark-ade/send-origin/capability.json`, 0600, atomic) with a TTL of 60 s for either verdict (short, so a rollback to a daemon
without the feature fails no send for long: the fork CLI errors when a marked send reaches such a daemon; the `paseo` PATH shim then clears
the cache and sends again unmarked, other senders rely on the TTL, and a rollback procedure runs `ade_send_origin.py clear`). Any failure answers False, so an old daemon, an unreadable daemon or a missing CLI leaves a send exactly
as it is today. This module never sends anything and never raises to its callers.

Library: `origin_supported(...)`, `origin_env(label, env=None, ...)`, `origin_env_for_argv(label, argv, env=None)`, `origin_args(label, ...)`, `valid_label(label)`.
CLI (for shell scripts): `ade_send_origin.py value LABEL [--host H]` prints LABEL when it is usable, else nothing (exit 0 both ways);
`ade_send_origin.py status` prints the cached verdict as JSON; `ade_send_origin.py clear` forgets every cached verdict; exit 2 is a usage error.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence

FEATURE = "systemMessageOrigin"
ENV_VAR = "PASEO_SEND_ORIGIN"
POSITIVE_TTL_S = 60.0  # short on purpose: a rollback to a daemon without the feature must not fail sends for long
NEGATIVE_TTL_S = 60.0
PROBE_TIMEOUT_S = 8.0  # `daemon status --json` takes about 4 s on the fleet
# The fork rejects blank or control-character labels and caps the length; stay well inside a short, printable, lowercase form.
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,47}$")
ADE_SEND_ORIGIN_OFF = "ADE_SEND_ORIGIN_OFF"  # operator or test switch: never add an origin

_MEMO: dict[str, tuple[bool, float]] = {}  # key -> (verdict, when): one probe per process per daemon key per TTL


def valid_label(label: object) -> bool:
    return isinstance(label, str) and LABEL_RE.fullmatch(label) is not None


def _state_dir(env: Mapping[str, str]) -> Path:
    base = env.get("ADE_STATE_DIR") or str(Path(env.get("HOME") or str(Path.home())) / ".local" / "state" / "djbclark-ade")
    return Path(base) / "send-origin"


def _daemon_key(paseo: str, host_args: Sequence[str], env: Mapping[str, str]) -> str:
    home = env.get("PASEO_HOME", "")
    host = env.get("PASEO_HOST", "")
    return json.dumps([paseo, list(host_args), home, host], separators=(",", ":"))


def _read_cache(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_cache(path: Path, data: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".cap-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, sort_keys=True)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except OSError:
        pass  # a cache that cannot be written only costs the next probe


def _probe(paseo: str, host_args: Sequence[str], env: Mapping[str, str]) -> bool:
    """True only when `paseo daemon status --json` is readable JSON with features.systemMessageOrigin true."""
    argv = [paseo, *host_args, "daemon", "status", "--json"]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=PROBE_TIMEOUT_S, env=dict(env), check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    if r.returncode != 0:
        return False
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return False
    feats = data.get("features") if isinstance(data, dict) else None
    return isinstance(feats, dict) and feats.get(FEATURE) is True


def origin_supported(
    paseo: str = "paseo",
    host_args: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    *,
    probe: Callable[[str, Sequence[str], Mapping[str, str]], bool] | None = None,
    now: Callable[[], float] = time.time,
    cache: bool = True,
) -> bool:
    """Whether this daemon takes a system send origin (Fork 15+). Probed once per process, cached on disk; False on any doubt."""
    e = dict(os.environ if env is None else env)
    if e.get(ADE_SEND_ORIGIN_OFF):
        return False
    key = _daemon_key(paseo, host_args, e)
    stamp = now()
    if cache and key in _MEMO:
        ok_m, at_m = _MEMO[key]
        if 0 <= stamp - at_m < (POSITIVE_TTL_S if ok_m else NEGATIVE_TTL_S):
            return ok_m
    path = _state_dir(e) / "capability.json"
    if cache:
        entry = _read_cache(path).get(key)
        if isinstance(entry, dict) and isinstance(entry.get("at"), (int, float)) and isinstance(entry.get("ok"), bool):
            ttl = POSITIVE_TTL_S if entry["ok"] else NEGATIVE_TTL_S
            if 0 <= stamp - float(entry["at"]) < ttl:
                _MEMO[key] = (entry["ok"], float(entry["at"]))
                return entry["ok"]
    try:
        ok = bool((probe or _probe)(paseo, host_args, e))
    except Exception:  # noqa: BLE001 - detection must never break a send
        ok = False
    if cache:
        data = _read_cache(path)
        # keep the file small: drop entries older than a day, then record this one
        data = {k: v for k, v in data.items() if isinstance(v, dict) and isinstance(v.get("at"), (int, float)) and stamp - v["at"] < 86400}
        data[key] = {"ok": ok, "at": stamp}
        _write_cache(path, data)
        _MEMO[key] = (ok, stamp)
    return ok


def clear_cache(env: Mapping[str, str] | None = None) -> None:
    """Forget every cached verdict (memory and disk): after a daemon rollback, or when a marked send was refused. Never raises."""
    _MEMO.clear()
    try:
        (_state_dir(dict(os.environ if env is None else env)) / "capability.json").unlink()
    except OSError:
        pass


def origin_env(
    label: str,
    env: Mapping[str, str] | None = None,
    *,
    paseo: str = "paseo",
    host_args: Sequence[str] = (),
    probe: Callable[[str, Sequence[str], Mapping[str, str]], bool] | None = None,
    cache: bool = True,
) -> dict[str, str]:
    """A copy of `env` (default: os.environ) that carries PASEO_SEND_ORIGIN=label when the daemon supports it.

    Unchanged when the label is invalid, `PASEO_AGENT_ID` is set (a peer send; no probe), the daemon is old or unreadable, `ADE_SEND_ORIGIN_OFF` is set, or the caller already
    chose an origin (a pre-set PASEO_SEND_ORIGIN wins). Never raises."""
    out = dict(os.environ if env is None else env)
    try:
        if not valid_label(label) or out.get(ENV_VAR) or out.get("PASEO_AGENT_ID"):
            return out  # an agent id makes the send a peer message already (the fork CLI ignores the variable then): no probe
        if origin_supported(paseo, host_args, out, probe=probe, cache=cache):
            out[ENV_VAR] = label
    except Exception:  # noqa: BLE001
        pass
    return out


def send_argv_parts(argv: Sequence[str]) -> tuple[str, list[str]] | None:
    """For a `paseo [--host H] [--server S] send ... [--host H]` argv (the first 40 words, up to `--`), `(paseo, host_args)`; None when
    it is not a send. `--host` counts before or after the word `send`, as `--host H` or `--host=H`; the last one wins, as in the CLI."""
    words = list(argv)[:40]
    if "--" in words:
        words = words[: words.index("--")]
    if "send" not in words[1:9]:
        return None
    host: str | None = None
    for j, tok in enumerate(words[1:], start=1):
        if tok == "--host" and j + 1 < len(words):
            host = words[j + 1]
        elif tok.startswith("--host="):
            host = tok[len("--host="):]
    return words[0], (["--host", host] if host else [])


def origin_env_for_argv(
    label: str,
    argv: Sequence[str],
    env: Mapping[str, str] | None = None,
    **kw: Any,
) -> dict[str, str] | None:
    """`origin_env` for a ready-made argv: when it is a `paseo ... send`, the env (default os.environ) with the origin added where
    the daemon supports it. Not a send, or any doubt: `env` exactly as given (None stays None, so a caller's inherit-env default holds).
    Never raises."""
    try:
        parts = send_argv_parts(argv)
        if parts is None:
            return None if env is None else dict(env)
        paseo, host_args = parts
        paseo = kw.pop("paseo", None) or paseo  # a guard shim is argv[0] for the send, but the probe wants the real paseo
        base = dict(os.environ if env is None else env)
        out = origin_env(label, base, paseo=paseo, host_args=host_args, **kw)
        if env is None and out == base:
            return None
        return out
    except Exception:  # noqa: BLE001
        return None if env is None else dict(env)


def origin_args(label: str, **kw: Any) -> list[str]:
    """`["--origin", label]` when supported, else []. Prefer `origin_env`: the variable is ignored by an old CLI."""
    e = origin_env(label, **kw)
    return ["--origin", label] if e.get(ENV_VAR) == label else []


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["clear"]:
        clear_cache()
        return 0
    if not args or args[0] not in ("value", "status"):
        print("usage: ade_send_origin.py value LABEL [--host H] | status [--host H] | clear", file=sys.stderr)
        return 2
    host_args: list[str] = []
    rest = args[1:]
    if "--host" in rest:
        i = rest.index("--host")
        if i + 1 >= len(rest):
            print("ade_send_origin.py: --host needs a value", file=sys.stderr)
            return 2
        host_args = ["--host", rest[i + 1]]
        rest = rest[:i] + rest[i + 2:]
    if args[0] == "status":
        print(json.dumps({"supported": origin_supported(host_args=host_args), "feature": FEATURE}))
        return 0
    if len(rest) != 1 or not valid_label(rest[0]):
        print("ade_send_origin.py: value needs one label like ade:tool-name", file=sys.stderr)
        return 2
    if origin_supported(host_args=host_args):
        print(rest[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
