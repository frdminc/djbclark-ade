#!/usr/bin/env python3
"""Merge owned Codex config.toml keys into a live document (chezmoi modify_ helper).

    agents/codex/modify_merge.py --desired RENDERED.toml [--live LIVE.toml] [--write OUT.toml]

Reads the live TOML table from --live or stdin, merges owned keys from the rendered
template (--desired), keeps unowned live keys (including [hooks.trust.*], /private/tmp
[projects.*], and marketplace last_revision lines absent from the template), and writes
the result to --write or stdout. Refuses the operator's live ~/.codex/config.toml
(order 11).

Exit: 0 ok, 1 refused/failed, 2 usage.
"""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_LIB = Path(__file__).resolve().parent.parent / "modify_merge_lib.py"
_spec = importlib.util.spec_from_file_location("agents_modify_merge_lib", _LIB)
if _spec is None or _spec.loader is None:
    raise SystemExit("modify_merge: cannot load agents/modify_merge_lib.py")
lib = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lib)

HERMES_LOCAL_URL = "http://127.0.0.1:18790/mcp"
HERMES_MCP_HEADERS_HELPER = (
    "sudo-secretspec run --reason 'hermes mcp auth header' -- "
    "/bin/sh -c 'printf \"{\\\"Authorization\\\":\\\"Bearer %s\\\"}\" \"$HERMES_MCP_TOKEN\"'"
)
# Keys of a Codex [mcp_servers.<name>] entry that are the operator's tool policy, not how or with what
# credentials the client reaches the server. When ADE rewires the Hermes entry (loopback on the Hermes host,
# Funnel HTTPS elsewhere) only these live keys survive; everything else (url, command/args/env, static or env
# headers, bearer tokens, auth/oauth/oauth_resource/scopes, http_headers_helper_env_vars, environment_id and
# any key Codex adds later) is dropped. Default-deny: an unknown key costs one re-set setting, never a stale
# credential sent to a different server.
_HERMES_POLICY_KEYS = frozenset({
    "default_tools_approval_mode",
    "enabled",
    "enabled_tools",
    "disabled_tools",
    "required",
    "startup_timeout_sec",
    "startup_timeout_ms",
    "tool_timeout_sec",
    "supports_parallel_tool_calls",
    "tool_input_schema_max_bytes",
    "omit_tools_from",
    "startup_readiness",
    "tools",
})


def _keep_policy_only(live_mcp: dict[str, Any]) -> None:
    """Reduce live_mcp["hermes"] to its policy keys in place; drop the entry if none remain."""
    live_hermes = live_mcp.get("hermes")
    if not isinstance(live_hermes, dict):
        live_mcp.pop("hermes", None)
        return
    kept = {k: v for k, v in live_hermes.items() if k in _HERMES_POLICY_KEYS}
    if kept:
        live_mcp["hermes"] = kept
    else:
        live_mcp.pop("hermes", None)
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _normalize_host(raw: str) -> str | None:
    short = raw.strip().split(".", 1)[0].lower()
    if not short or short in ("local", "localhost") or not _HOST_RE.fullmatch(short):
        return None
    return short


def _is_loopback_host(host: str) -> bool:
    h = host.lower()
    if h in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _is_loopback_url(url: Any) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    h = parsed.hostname or ""
    return bool(h) and _is_loopback_host(h)


def _validate_funnel_url(raw: str) -> str:
    url = raw.strip()
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("hermes MCP URL must not contain whitespace or control characters")
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError("remote Hermes MCP URL must use https:// (Tailscale Funnel)")
    host = (parsed.hostname or "").lower()
    if not host or _is_loopback_host(host):
        raise ValueError("remote Hermes MCP URL must not point to a loopback address")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("remote Hermes MCP URL must not embed credentials, query parameters, or fragments")
    return url


def _is_bonjour_near_miss(host: str, hermes_host: str) -> bool:
    return bool(re.fullmatch(rf"{re.escape(hermes_host)}-\d+", host))


def _apply_hermes_mcp(
    desired: dict[str, Any],
    live: dict[str, Any],
    *,
    host: str,
    hermes_host: str,
    hermes_mcp_url: str | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return copies of (desired, live) with host-conditional [mcp_servers.hermes] applied."""
    desired = dict(desired)
    live = dict(live)
    desired_mcp = dict(desired.get("mcp_servers") or {}) if isinstance(desired.get("mcp_servers"), dict) else {}
    live_mcp = dict(live.get("mcp_servers") or {}) if isinstance(live.get("mcp_servers"), dict) else {}

    if host == hermes_host:
        desired_mcp["hermes"] = {"url": HERMES_LOCAL_URL}
        desired["mcp_servers"] = desired_mcp
        # Drop any stale remote transport or auth (helper, headers, bearer, oauth) when switching back to the
        # Hermes host loopback bridge; keep only the operator's tool-policy keys.
        if "hermes" in live_mcp:
            _keep_policy_only(live_mcp)
            live["mcp_servers"] = live_mcp
        return desired, live

    if hermes_mcp_url is not None:
        desired_mcp["hermes"] = {
            "url": hermes_mcp_url,
            "http_headers_helper": HERMES_MCP_HEADERS_HELPER,
        }
        desired["mcp_servers"] = desired_mcp
        # Replace the prior live transport and auth (loopback URL, stdio command, static or env headers, oauth)
        # cleanly so no stale field is merged into the Funnel route, but keep the operator's tool-policy keys such
        # as default_tools_approval_mode, enabled/enabled_tools/disabled_tools and tool timeouts.
        if "hermes" in live_mcp:
            _keep_policy_only(live_mcp)
            live["mcp_servers"] = live_mcp
        return desired, live

    # Non-Hermes host with no Funnel URL: omit from desired and drop dead loopback from live loudly.
    desired_mcp.pop("hermes", None)
    if "mcp_servers" in desired:
        desired["mcp_servers"] = desired_mcp
    live_hermes = live_mcp.get("hermes")
    if isinstance(live_hermes, dict) and _is_loopback_url(live_hermes.get("url")):
        live_mcp.pop("hermes", None)
        live["mcp_servers"] = live_mcp
        bonjour_note = (
            f" (warning: --host {host!r} looks like a Bonjour-suffixed --hermes-host {hermes_host!r})"
            if _is_bonjour_near_miss(host, hermes_host)
            else ""
        )
        print(
            f"modify_merge: notice: removed live loopback [mcp_servers.hermes] "
            f"(--host {host!r} != --hermes-host {hermes_host!r}; pass --hermes-mcp-url for a remote Funnel route)"
            f"{bonjour_note}",
            file=sys.stderr,
        )
    return desired, live


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="agents/codex/modify_merge.py",
        description="Owned-key merge for Codex ~/.codex/config.toml (no live home apply).",
    )
    ap.add_argument(
        "--desired",
        required=True,
        type=Path,
        help="rendered template TOML (owned keys)",
    )
    ap.add_argument(
        "--live",
        type=Path,
        help="live config.toml (default: stdin)",
    )
    ap.add_argument(
        "--write",
        type=Path,
        help="write merged TOML here (default: stdout); refuses ~/.codex/config.toml",
    )
    ap.add_argument(
        "--host",
        default=None,
        help="target hostname for host-conditional [mcp_servers.hermes] wiring (requires --hermes-host)",
    )
    ap.add_argument(
        "--hermes-host",
        default=None,
        help="Hermes host short name (required with --host; matches config/ade.toml [lead_launch].hosts)",
    )
    ap.add_argument(
        "--hermes-mcp-url",
        default=None,
        help="remote Tailscale Funnel HTTPS URL for [mcp_servers.hermes] on non-Hermes hosts",
    )
    args = ap.parse_args(argv)

    norm_host: str | None = None
    norm_hermes_host: str | None = None
    funnel_url: str | None = None
    if args.hermes_mcp_url is not None and args.host is None:
        print("modify_merge: --hermes-mcp-url requires --host and --hermes-host", file=sys.stderr)
        return 2
    if args.hermes_host is not None and args.host is None:
        print("modify_merge: --hermes-host requires --host", file=sys.stderr)
        return 2
    if args.host is not None and args.hermes_host is None:
        print(
            "modify_merge: --host requires --hermes-host "
            "(no hidden default; pass the Hermes host from config/ade.toml [lead_launch].hosts)",
            file=sys.stderr,
        )
        return 2
    if args.host is not None and args.hermes_host is not None:
        norm_host = _normalize_host(args.host)
        norm_hermes_host = _normalize_host(args.hermes_host)
        if norm_host is None:
            print(f"modify_merge: invalid --host {args.host!r}", file=sys.stderr)
            return 2
        if norm_hermes_host is None:
            print(f"modify_merge: invalid --hermes-host {args.hermes_host!r}", file=sys.stderr)
            return 2
        if args.hermes_mcp_url is not None and norm_host != norm_hermes_host:
            try:
                funnel_url = _validate_funnel_url(args.hermes_mcp_url)
            except ValueError as e:
                print(f"modify_merge: {e}", file=sys.stderr)
                return 2

    try:
        desired = lib.load_toml(lib.read_text(args.desired, "desired"))
        live_text = lib.read_text(args.live, "live") if args.live else sys.stdin.read()
        live = lib.load_toml(live_text) if live_text.strip() else {}
    except (ValueError, SystemExit) as e:
        if isinstance(e, SystemExit):
            raise
        print(f"modify_merge: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001 - tomllib.TOMLDecodeError and friends: print only the exception name so a traceback never echoes the config text
        print(f"modify_merge: {type(e).__name__}: parse failed (text withheld)", file=sys.stderr)
        return 1

    if norm_host is not None and norm_hermes_host is not None:
        desired, live = _apply_hermes_mcp(
            desired,
            live,
            host=norm_host,
            hermes_host=norm_hermes_host,
            hermes_mcp_url=funnel_url,
        )

    # notify is executable + positional arguments, not hook registrations.
    # Exclude it from collection normalization, including duplicate argv tokens.
    merged = lib.merge_owned(
        {k: v for k, v in live.items() if k != "notify"},
        {k: v for k, v in desired.items() if k != "notify"},
    )
    if "notify" in desired or "notify" in live:
        merged["notify"] = desired["notify"] if "notify" in desired else live["notify"]
    try:
        out = lib.dump_toml(merged)
    except TypeError as e:
        print(f"modify_merge: cannot encode TOML: {e}", file=sys.stderr)
        return 1

    if args.write is None:
        sys.stdout.write(out)
        return 0

    reason = lib.refuse_live_home(args.write)
    if reason:
        print(f"modify_merge: {reason}", file=sys.stderr)
        return 1
    try:
        lib.atomic_write(args.write, out)
    except OSError as e:
        print(f"modify_merge: cannot write {args.write}: {e.strerror}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
