"""ade_temp_steer: reversible provider-gated temporary queue->steer workaround (2026-12-10).

Temporary operator workaround until Paseo Fork 13 (PRs #18/#19: Stop-held peer auto-drain
and native max_queue_wait cooperative soft-steer) is rolled out.

When explicitly enabled via `~/.local/state/djbclark-ade/temp-steer-workaround.json`
(managed by `bin/ade-temp-steer on|off|status`), allows `bin/ade-paseo-guard` to promote
local `paseo send --behavior queue` (or omitted `--behavior`) to `--behavior steer` ONLY
when the live recipient and sender are verified safe for non-aborting native steering:
  - Provider base is in `STEERABLE_PROVIDERS` (`claude`, `codex`, `pi`) — NEVER
    `antigravity`, `hermes`, or unknown (Fork 12 falls back to `replaceAdmittedForegroundTurn`
    and aborts active turns, subagents, and background tasks).
  - `Archived` is `False` and `Status` is `"running"`.
  - `PendingPermissions` is explicitly `[]` (never steer while an operator card is open).
  - Neither recipient nor sender (`PASEO_AGENT_ID`) carries `ade.kind=external-review`,
    and recipient carries no present-empty/invalid/unexpired `ade.nosteer_until` lease
    (label lookup always fails closed when unavailable).
  - Not redirected by succession, not `ADE_ALLOW_REPLACED_SEND` / archived-resume, and
    not targeting a remote `--host` / `PASEO_HOST`.

Fails closed to `queue` on any error, missing field, or ambiguity. Zero overhead when off.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, Iterable, Mapping

STEERABLE_PROVIDERS: frozenset[str] = frozenset({"claude", "codex", "pi"})
DEFAULT_STATE_REL = Path(".local/state/djbclark-ade/temp-steer-workaround.json")
ENV_STATE_FILE = "ADE_TEMP_STEER_STATE_FILE"
ENV_DISABLE = "ADE_NO_TEMP_STEER"
MAX_STATE_BYTES = 16 * 1024


def state_file_path(env: Mapping[str, str] | None = None) -> Path:
    src = os.environ if env is None else env
    explicit = (src.get(ENV_STATE_FILE) or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    home = Path(src.get("HOME") or str(Path.home())).expanduser()
    return home / DEFAULT_STATE_REL


def is_enabled(env: Mapping[str, str] | None = None) -> tuple[bool, frozenset[str], Path]:
    """Return `(enabled, allowed_providers, state_path)`. Fails closed to disabled."""
    src = os.environ if env is None else env
    path = state_file_path(src)
    if (src.get(ENV_DISABLE) or "").strip() == "1":
        return False, frozenset(), path
    try:
        if "\x00" in str(path) or path.parent.is_symlink() or path.is_symlink():
            return False, frozenset(), path
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(str(path), flags)
    except (OSError, ValueError):
        return False, frozenset(), path
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or (st.st_mode & 0o022) != 0
            or st.st_size > MAX_STATE_BYTES
        ):
            return False, frozenset(), path
        raw = os.read(fd, MAX_STATE_BYTES + 1)
        if len(raw) > MAX_STATE_BYTES:
            return False, frozenset(), path
    except OSError:
        return False, frozenset(), path
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False, frozenset(), path
    if not isinstance(doc, dict) or doc.get("enabled") is not True:
        return False, frozenset(), path
    raw_provs = doc.get("providers")
    if raw_provs is None:
        allowed = STEERABLE_PROVIDERS
    elif isinstance(raw_provs, list) and all(isinstance(p, str) for p in raw_provs):
        allowed = frozenset(p.strip().lower() for p in raw_provs) & STEERABLE_PROVIDERS
    else:
        return False, frozenset(), path
    return bool(allowed), allowed, path


def write_state(
    enabled: bool,
    *,
    reason: str = "",
    providers: Iterable[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Enable or disable the temporary workaround atomically. Never widens `STEERABLE_PROVIDERS`."""
    path = state_file_path(env)
    if "\x00" in str(path) or path.parent.is_symlink() or path.is_symlink():
        raise ValueError(f"refused symlink or invalid temp-steer state path: {path}")
    if not enabled:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return path
    chosen = (
        sorted(STEERABLE_PROVIDERS)
        if providers is None
        else sorted({str(p).strip().lower() for p in providers} & STEERABLE_PROVIDERS)
    )
    if not chosen:
        raise ValueError(f"providers must intersect {sorted(STEERABLE_PROVIDERS)}")
    existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not existed:
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    payload = json.dumps(
        {
            "enabled": True,
            "providers": chosen,
            "reason": reason or "operator temporary workaround 2026-12-10 until Paseo Fork 13 PRs #18/#19",
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8") + b"\n"
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-steer-", suffix=".json", dir=str(path.parent))
        with os.fdopen(fd, "wb") as f:
            os.chmod(f.fileno(), 0o600)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return path


def _parse_iso_utc(value: str) -> float | None:
    cleaned = (value or "").strip()
    if not cleaned:
        return None
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    ts = dt.timestamp()
    return ts if math.isfinite(ts) else None


def _extract_labels(rec: Mapping[str, Any]) -> dict[str, str] | None:
    raw = rec.get("Labels") if "Labels" in rec else rec.get("labels")
    if not isinstance(raw, dict):
        return None
    return {str(k): str(v) for k, v in raw.items()}


def should_promote_to_steer(
    target: str,
    *,
    inspect_fn: Callable[[str], dict[str, Any] | None],
    labels_fn: Callable[[str], dict[str, str] | None] | None = None,
    sender_id: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> tuple[bool, str]:
    """Fail-closed eligibility check for temporary `queue` -> `steer` promotion."""
    proc_env = os.environ if env is None else env
    enabled, allowed_providers, _ = is_enabled(env=proc_env)
    if not enabled:
        return False, "disabled"
    cleaned_target = (target or "").strip()
    if not cleaned_target or cleaned_target.startswith("-"):
        return False, "invalid_target"
    ts = float(time.time() if now is None else now)
    if not math.isfinite(ts):
        return False, "invalid_clock"

    try:
        rec = inspect_fn(cleaned_target)
    except Exception:  # noqa: BLE001
        return False, "inspect_error"
    if not isinstance(rec, dict):
        return False, "inspect_missing"

    target_id = str(rec.get("Id") or rec.get("id") or "").strip()
    if not target_id:
        return False, "missing_target_id"

    archived = rec.get("Archived") if "Archived" in rec else rec.get("archived")
    if archived is not False:
        return False, "archived_or_unknown"

    status = str(rec.get("Status") or rec.get("status") or "").strip().lower()
    if status != "running":
        return False, f"status:{status or 'unknown'}"

    prov_raw = str(rec.get("Provider") or rec.get("provider") or "").strip().lower()
    base_prov = prov_raw.split("/", 1)[0] if prov_raw else ""
    if base_prov not in allowed_providers:
        return False, f"provider_not_steerable:{base_prov or 'unknown'}"

    pending = rec.get("PendingPermissions") if "PendingPermissions" in rec else rec.get("pendingPermissions")
    if not isinstance(pending, list) or len(pending) != 0:
        return False, "pending_permissions"

    # Recipient labels MUST be verified (fail closed when omitted by inspect and labels_fn is absent/failed).
    labels = _extract_labels(rec)
    if labels is None:
        if labels_fn is None:
            return False, "labels_unavailable"
        try:
            labels = labels_fn(target_id)
        except Exception:  # noqa: BLE001
            return False, "label_check_error"
        if labels is None:
            return False, "label_check_unavailable"

    if labels.get("ade.kind", "").strip().lower() == "external-review":
        return False, "external_review"
    if "ade.nosteer_until" in labels:
        until = _parse_iso_utc(labels.get("ade.nosteer_until", ""))
        if until is None or until > ts:
            return False, "nosteer_until"

    # Require an authenticated sender (`PASEO_AGENT_ID`) and reject external reviewers
    # (docs/messaging-architecture.md & Rule 13): sourceless wakes (e.g. NATS/cloud inbox wakes
    # with `PASEO_AGENT_ID` stripped) and external reviewers must remain queued.
    eff_sender = (sender_id if sender_id is not None else (proc_env.get("PASEO_AGENT_ID") or "")).strip()
    if not eff_sender:
        return False, "unauthenticated_sender"
    if labels_fn is None:
        return False, "sender_labels_unavailable"
    try:
        sender_labels = labels_fn(eff_sender)
    except Exception:  # noqa: BLE001
        return False, "sender_label_check_error"
    if sender_labels is None:
        return False, "sender_label_check_unavailable"
    if sender_labels.get("ade.kind", "").strip().lower() == "external-review":
        return False, "sender_external_review"

    return True, f"temp_steer:{base_prov}"


def default_inspect_and_labels(
    *,
    paseo_bin: str,
    env: Mapping[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[Callable[[str], dict[str, Any] | None], Callable[[str], dict[str, str] | None]]:
    proc_env = dict(os.environ if env is None else env)
    proc_env.pop("ADE_REAL_PASEO", None)
    labels_cache: dict[str, dict[str, str]] | None = None
    labels_failed = False

    def _inspect(target: str) -> dict[str, Any] | None:
        if not target or target.startswith("-"):
            return None
        p = subprocess.run(
            [paseo_bin, "agent", "inspect", "--json", "--", target],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=proc_env,
            timeout=timeout,
            check=False,
        )
        if p.returncode != 0 or not p.stdout.strip():
            return None
        doc = json.loads(p.stdout)
        return doc if isinstance(doc, dict) else None

    def _labels(agent_id: str) -> dict[str, str] | None:
        nonlocal labels_cache, labels_failed
        if labels_failed:
            return None
        if labels_cache is None:
            p = subprocess.run(
                [paseo_bin, "ls", "-g", "--background", "--json"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=proc_env,
                timeout=timeout,
                check=False,
            )
            if p.returncode != 0 or not p.stdout.strip():
                labels_failed = True
                return None
            doc = json.loads(p.stdout)
            items = doc if isinstance(doc, list) else (doc.get("agents") if isinstance(doc, dict) else None)
            if not isinstance(items, list):
                labels_failed = True
                return None
            parsed: dict[str, dict[str, str]] = {}
            for a in items:
                if not isinstance(a, dict):
                    continue
                aid = str(a.get("id") or a.get("Id") or "").strip()
                if not aid:
                    continue
                raw = a.get("labels") if "labels" in a else a.get("Labels")
                if raw is None:
                    parsed[aid] = {}
                elif isinstance(raw, dict):
                    parsed[aid] = {str(k): str(v) for k, v in raw.items()}
            labels_cache = parsed
        return labels_cache.get(agent_id)

    return _inspect, _labels


def rewrite_send_behavior_to_steer(args: list[str]) -> tuple[list[str], bool]:
    """Option-value-aware rewrite of `paseo [agent] send` `--behavior queue` (or omitted) -> `--behavior steer`.

    Refuses non-`send` invocations and leaves explicit effective `steer` or `interrupt` untouched
    (honoring last-flag-wins semantics). Never mutates prompt text, operands of value flags, or
    tokens after `--`.
    """
    import archived_send_gate as gate  # noqa: PLC0415

    parsed = gate.parse_paseo_command(args, shell=False)
    if parsed.kind != "send" or parsed.behavior not in (None, "queue"):
        return list(args), False

    value_opts = set(gate.VALUE_FLAGS) | {
        "--behavior",
        "--format",
        "--home",
        "--host",
        "-H",
        "--server",
        "--config",
    }
    out: list[str] = []
    i = 0
    send_idx: int | None = None
    saw_behavior = False
    changed = False

    while i < len(args):
        tok = args[i]
        if tok == "--":
            out.extend(args[i:])
            break
        if tok == "--behavior":
            saw_behavior = True
            if i + 1 < len(args):
                val = args[i + 1]
                if val.strip().lower() == "queue":
                    out.extend(["--behavior", "steer"])
                    changed = True
                else:
                    out.extend([tok, val])
                i += 2
            else:
                out.append(tok)
                i += 1
            continue
        if tok.startswith("--behavior="):
            saw_behavior = True
            val = tok.split("=", 1)[1]
            if val.strip().lower() == "queue":
                out.append("--behavior=steer")
                changed = True
            else:
                out.append(tok)
            i += 1
            continue
        if tok in value_opts or gate._takes_value(tok):
            out.append(tok)
            if i + 1 < len(args):
                out.append(args[i + 1])
                i += 2
            else:
                i += 1
            continue
        if send_idx is None and tok == "send":
            send_idx = len(out)
        out.append(tok)
        i += 1

    if not saw_behavior and send_idx is not None:
        out = [*out[: send_idx + 1], "--behavior", "steer", *out[send_idx + 1 :]]
        changed = True
    return out, changed
