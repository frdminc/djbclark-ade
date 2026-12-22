"""ade_install: install catalog, plan, observe-only doctor/keys, bounded apply.

Transitional source: ``config/install.toml`` when ``config/ade.toml`` is absent.
Key entries are names and metadata only. Doctor runs ``paseo_plugin`` probes
(``paseo plugin ls --json`` → ok/disabled/missing; never install/enable), else
``probe_argv`` when recorded (else PATH presence), checks live Claude
``context_size_nudge`` hook registration against ``agents/claude/settings.json.tmpl``
when that template is present under ``--root``, probes the Carried #14 credential
vault delete-after (WARN approaching / FAIL past; never deletes), and never
repairs or mutates ``~/.claude/settings.json`` (order 11). ``keys`` runs
``sudo-secretspec check`` for bulk presence, then per-key ``verify_argv`` probes
under ``sudo-secretspec run`` when recorded (no get/export/set; never prints
values). Apply defaults to dry-run; ``--yes`` executes user ``install_argv``
(argv lists, never shell=True); ``paseo_plugin`` rows are always skipped/blocked.
``--system --dry-run`` / ``--print-system-argv`` preview ``system_argv``. Live
``system_argv`` needs ``--yes --system --apply-system`` (opt-in; default refuse).
Secrets are never read. A full apply (no ``--id``) also runs ``ade-sched reconcile`` for ADE-owned labeled jobs unless ``--no-reconcile-sched``.
Fork enrollment beside this module holds generic component install/update/repair
and retry execution; missing/invalid policy holds all component commands. This
does not govern scheduler/credential operations or external updaters.
"""
from __future__ import annotations

import calendar
import copy
import contextlib
import datetime
import fcntl
import json
import os
import platform
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

BIN = Path(__file__).resolve().parent
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_config as ac  # noqa: E402
import ade_install_catalog as catalog_policy  # noqa: E402
import ade_forks  # noqa: E402

SCHEMA_VERSION = 1
LEDGER_SCHEMA_VERSION = 1
KEYS_STATE_SCHEMA_VERSION = 1
UNKNOWN = "UNKNOWN"
COMPONENT_CLASSES = catalog_policy.COMPONENT_CLASSES
JOB_CLASSES = catalog_policy.JOB_CLASSES
JOB_KINDS = catalog_policy.JOB_KINDS
PASEO_MODES = catalog_policy.PASEO_MODES
# Classes that require an explicit chosen bool in the catalog.
CHOICE_CLASSES = catalog_policy.CHOICE_CLASSES
# ADE may reconcile these later; every other owner is report-only (never unload).
OWNER_ADE = "djbclark-ade"

# Placeholders expanded in install_argv / update_argv / probe_argv / verify_argv.
ARGV_TOKENS = ("{bin}", "{root}", "{home}", "{prefix}")

# Live Claude settings vs agents/claude/settings.json.tmpl (queue Carried #11).
CONTEXT_SIZE_NUDGE = "context_size_nudge.py"
CLAUDE_SETTINGS_TMPL = Path("agents") / "claude" / "settings.json.tmpl"
_TMPL_TAG = re.compile(r"\{\{.*?\}\}", re.DOTALL)

# Exit contract for recorded key verify_argv probes (under sudo-secretspec run).
# Probes must not print secret values; ade-install never echoes probe stdout/stderr
# except a narrow ADE_KEY_VERIFY marker for expiring dates.
VERIFY_EXIT_OK = 0
VERIFY_EXIT_INVALID = 10
VERIFY_EXIT_NO_QUOTA = 11
VERIFY_EXIT_UNREACHABLE = 12
VERIFY_EXIT_EXPIRING = 13
VERIFY_EXIT_MISSING = 14
VERIFY_STATUS_BY_EXIT: dict[int, str] = {
    VERIFY_EXIT_OK: "ok",
    VERIFY_EXIT_INVALID: "invalid",
    VERIFY_EXIT_NO_QUOTA: "no-quota",
    VERIFY_EXIT_UNREACHABLE: "unreachable",
    VERIFY_EXIT_EXPIRING: "expiring",
    VERIFY_EXIT_MISSING: "missing",
}
VERIFY_FAIL_STATUSES = frozenset(
    {"invalid", "no-quota", "unreachable", "missing", "error"}
)
VERIFY_MARKER_PREFIX = "ADE_KEY_VERIFY:"
VERIFY_ALLOWED_MARKERS = frozenset(
    {"ok", "invalid", "no-quota", "unreachable", "missing", "expiring"}
)

# Carried queue #14: credential vault moved 2026-10-20; delete-after 2026-11-19
# (docs/queue.md, docs/history/ade-everywhere-inventory-2026-10-20-stores.md).
# Doctor WARNs inside the lead window and FAILs on/after the date while the
# vault directory still exists. Doctor never deletes and never reads contents.
CREDENTIAL_BAK_DELETE_AFTER = datetime.date(2026, 11, 19)
CREDENTIAL_BAK_WARN_LEAD_DAYS = 14

Runner = Callable[[list[str], Path], "subprocess.CompletedProcess[str]"]


class InstallError(ac.ConfigError):
    """Invalid install catalog or refused operation."""


@dataclass
class Catalog:
    data: dict[str, Any]
    path: Path
    provenance: dict[str, Any] = field(default_factory=dict)
    root: Path = field(default_factory=Path)

    @property
    def components(self) -> list[dict[str, Any]]:
        return list(self.data.get("component") or [])

    @property
    def keys(self) -> list[dict[str, Any]]:
        return list(self.data.get("key") or [])

    @property
    def logins(self) -> list[dict[str, Any]]:
        return list(self.data.get("login") or [])

    @property
    def jobs(self) -> list[dict[str, Any]]:
        install = self.data.get("install") or {}
        if not isinstance(install, dict):
            return []
        return list(install.get("jobs") or [])

    @property
    def retired_jobs(self) -> list[dict[str, Any]]:
        install = self.data.get("install") or {}
        if not isinstance(install, dict):
            return []
        return list(install.get("retired_jobs") or [])


@dataclass(frozen=True)
class Observation:
    kind: str  # component | key | login | catalog | settings | job | retired-job | vault | pools | tui | mcp | skill
    id: str
    status: str  # ok | missing | disabled | unknown | error | unchosen | never | planned | present | foreign | warn
    detail: str


@dataclass(frozen=True)
class ApplyStep:
    id: str
    action: str  # would-install | install | skip | blocked | refuse-system
    argv: list[str] | None
    reason: str
    detail: str = ""


def repo_root_from_here() -> Path:
    return Path(__file__).resolve().parent.parent


def default_install_path(root: Path) -> Path:
    return root / "config" / "install.toml"


def default_install_schema_path(root: Path) -> Path:
    return root / "config" / "install.schema.json"


def default_new_config_path(root: Path) -> Path:
    return ac.default_new_config_path(root)


def default_state_dir() -> Path:
    env = os.environ.get("ADE_INSTALL_STATE_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".local" / "state" / "djbclark-ade" / "install"


# S3a Hermes install choice (2026-11-12). Recorded beside the ledger, never in
# tracked config: `ade-config set` still refuses component-choice writes.
HERMES_CHOICES = ("skip", "self", "ai")
HERMES_CHOICE_FILE = "hermes-choice.json"
HERMES_CHOICE_SCHEMA = 1

# Checklist probes for `doctor --id hermes` once a setup path was chosen.
# Each is observe-only: a missing file or command is a finding, never a repair.
# Paths are the ones docs/hermes-setup.md and vendor/README.md already name.
HERMES_CHECKLIST: tuple[dict[str, Any], ...] = (
    {
        "id": "hermes-config",
        "summary": "model/provider config (~/.hermes/config.yaml)",
        "kind": "file",
        "path": "~/.hermes/config.yaml",
    },
    {
        "id": "hermes-skills-root",
        "summary": "djbclark-ade skills root (skill-everywhere hermes target)",
        "kind": "dir",
        "path": "~/.local/share/skill-everywhere/skills",
    },
    {
        "id": "hermes-claude-collaboration",
        "summary": "vendored claude-collaboration skill",
        "kind": "file",
        "path": "~/.hermes/skills/autonomous-ai-agents/claude-collaboration/SKILL.md",
    },
    {
        "id": "hermes-mcp-bridge",
        "summary": "Claude MCP bridge registration (claude mcp list)",
        "kind": "argv",
        "argv": ["claude", "mcp", "list"],
        "expect": "hermes",
    },
    {
        "id": "hermes-tell-chief",
        "summary": "tell_chief_of_staff skill pointer (optional; never configured here)",
        "kind": "dir",
        "path": "~/.hermes/skills/agent-tooling/tell-chief-of-staff",
        "optional": True,
    },
)


def default_keys_state_path() -> Path:
    """Atomic outcomes file for ``ade-install keys`` (no values, no hashes)."""
    env = os.environ.get("ADE_KEYS_STATE_PATH")
    if env:
        return Path(env).expanduser()
    install = default_state_dir()
    if install.name == "install":
        return install.parent / "keys.json"
    return install / "keys.json"


def default_prefix() -> Path:
    env = os.environ.get("ADE_INSTALL_PREFIX")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".local" / "bin"


def read_install_schema(root: Path) -> dict[str, Any]:
    try:
        return ac.read_catalog_schema(root)
    except ac.ConfigError as error:
        raise InstallError(str(error)) from error


def validate_catalog_semantics(data: dict[str, Any], *, path: Path) -> None:
    """Validate through the pure shared contract, retaining InstallError."""
    try:
        catalog_policy.validate_catalog_semantics(data, path=path)
    except catalog_policy.CatalogValidationError as error:
        raise InstallError(str(error)) from error


def _load_legacy_catalog(
    *,
    root: Path | None = None,
    install_path: Path | None = None,
) -> Catalog:
    """Load and validate the transitional install catalog. Never writes."""
    root = (root or repo_root_from_here()).resolve()
    new_path = default_new_config_path(root)
    path = install_path if install_path is not None else default_install_path(root)
    provenance: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "root": str(root),
        "install_config": str(path),
        "ade_toml_present": ac.input_present(new_path),
        "source": "install.toml",
        "note": (
            "transitional catalog while config/ade.toml is absent; "
            "a present ade.toml must eventually carry install/keys after a reviewed fold"
        ),
    }
    if ac.input_present(new_path):
        # Do not silently invent a second editable authority beside a unified file.
        raise InstallError(
            f"{new_path}: present; refuse transitional config/install.toml until install/keys "
            "are folded into the unified file (no permanent duplicate editable authorities)"
        )
    if not ac.input_present(path):
        raise InstallError(f"{path}: missing install catalog")
    raw = ac.read_toml(path)
    ver = raw.get("schema_version")
    if ver != SCHEMA_VERSION:
        raise InstallError(f"{path}: unsupported schema_version {ver!r} (need {SCHEMA_VERSION})")
    schema = read_install_schema(root)
    ac.validate_tree(raw, schema, label=str(path))
    validate_catalog_semantics(raw, path=path)
    return Catalog(data=copy.deepcopy(raw), path=path, provenance=provenance, root=root)


def load_catalog(
    *, root: Path | None = None, install_path: Path | None = None,
    home: Path | None = None, environ: dict[str, str] | None = None,
) -> Catalog:
    """Read joint effective install/keys metadata; explicit paths stay legacy.

    This is reader adoption only. The Catalog adapter preserves existing
    component/key/login/job consumers, choices and execution boundaries.
    """
    if install_path is not None:
        return _load_legacy_catalog(root=root, install_path=install_path)
    root = (root or repo_root_from_here()).resolve()
    try:
        effective = ac.load_effective(root=root, home=home, environ=environ,
                                      domains=ac.CATALOG_DOMAINS)
        missing = {"install"} - set(effective.data)
        if missing:
            if not effective.provenance["new_config"]:
                raise InstallError(f"{default_install_path(root)}: missing install catalog")
            raise InstallError(
                f"{effective.provenance['new_config']}: missing effective catalog domain(s) "
                f"{sorted(missing)}; refuse transitional legacy fallback"
            )
        raw = catalog_policy.catalog_from_effective(effective.data)
        path = Path(effective.provenance["install_source"] or default_install_path(root))
        ac.validate_tree(raw, read_install_schema(root), label=str(path))
        validate_catalog_semantics(raw, path=path)
    except (ac.ConfigError, catalog_policy.CatalogValidationError) as error:
        raise InstallError(str(error)) from error
    provenance = {
        "schema_version": SCHEMA_VERSION, "root": str(root),
        "install_config": str(path), "keys_config": effective.provenance["keys_source"],
        "local_config": effective.provenance["local_config"],
        "ade_toml_present": effective.provenance["new_config"] is not None,
        "source": "effective" if effective.provenance["new_config"] or effective.provenance["local_config"] else "install.toml",
        "note": "joint install/keys metadata; existing consumers retain their operation boundaries",
    }
    return Catalog(data=copy.deepcopy(raw), path=path, provenance=provenance, root=root)


def hermes_choice_path(state_dir: Path | None = None) -> Path:
    return (state_dir or default_state_dir()) / HERMES_CHOICE_FILE


def load_hermes_choice(state_dir: Path | None = None) -> dict[str, Any] | None:
    """Read the recorded Hermes choice, or None when the operator has not picked.

    A corrupt or unknown record raises: doctor must not treat it as "skipped".
    """
    path = hermes_choice_path(state_dir)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise InstallError(f"{path}: unreadable Hermes choice ({e})") from e
    if (not isinstance(raw, dict) or raw.get("choice") not in HERMES_CHOICES
            or raw.get("schema_version") != HERMES_CHOICE_SCHEMA
            or raw.get("component") != "hermes"):
        raise InstallError(f"{path}: Hermes choice must be one of {', '.join(HERMES_CHOICES)}")
    return raw


def save_hermes_choice(choice: str, *, state_dir: Path | None = None) -> Path:
    """Record skip / self / ai. Does not install, probe, or edit tracked config."""
    if choice not in HERMES_CHOICES:
        raise InstallError(f"unknown Hermes choice {choice!r}; expected {', '.join(HERMES_CHOICES)}")
    path = hermes_choice_path(state_dir)
    _atomic_write_json(path, {
        "schema_version": HERMES_CHOICE_SCHEMA,
        "component": "hermes",
        "choice": choice,
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    return path


def hermes_choice_effective(row: dict[str, Any], record: dict[str, Any] | None) -> bool:
    """Whether doctor should expect Hermes: the recorded choice wins over the catalog.

    ``skip`` is not expected (doctor stays quiet). ``self`` and ``ai`` are
    expected. With no record, the catalog's own ``chosen`` stands, so this
    operator's tracked ``chosen = true`` is unchanged until a choice is made.
    """
    if row.get("class") == "never":
        return False
    if record is not None:
        return record.get("choice") != "skip"
    return expected_installed(row)


def catalog_with_hermes_choice(catalog: Catalog, record: dict[str, Any] | None) -> Catalog:
    """Overlay the local choice on a copy, retaining the original catalog."""
    if record is None:
        return catalog
    result = copy.copy(catalog)
    result.data = copy.deepcopy(catalog.data)
    for row in result.components:
        if row["id"] == "hermes" and row["class"] != "never":
            row["chosen"] = record["choice"] != "skip"
    return result


def hermes_setup_hint(choice: str) -> str:
    """The one next command for a recorded choice. Prints nothing secret."""
    if choice == "skip":
        return "Hermes recorded as not chosen; doctor stays quiet about it."
    if choice == "self":
        return "Next: just hermes-setup --self  (DIY checklist; no agent)."
    return "Next: just hermes-setup  (Claude Code walks prompts/setup/hermes.md)."


def observe_hermes_checklist(
    *,
    runner: Runner | None = None,
    probe_timeout_s: float = 15.0,
    home: Path | None = None,
) -> list[Observation]:
    """Observe-only probes for the S3a checklist. Never installs or edits.

    A missing file or a command that is not on PATH is ``missing``. An argv
    probe whose output lacks the expected token is ``error``. Items marked
    optional (the tell_chief_of_staff pointer) report ``ok`` when absent so a
    skip there cannot fail doctor.
    """
    base = (home or Path.home()).expanduser()
    out: list[Observation] = []
    for item in HERMES_CHECKLIST:
        iid = str(item["id"])
        optional = bool(item.get("optional"))
        kind = item["kind"]
        if kind in ("file", "dir"):
            raw = str(item["path"])
            path = Path(raw.replace("~/", str(base) + "/", 1)) if raw.startswith("~/") else Path(raw)
            present = path.is_file() if kind == "file" else path.is_dir()
            if present:
                out.append(Observation("hermes-item", iid, "ok", f"{item['summary']}: {path}"))
            elif optional:
                out.append(Observation(
                    "hermes-item", iid, "ok",
                    f"{item['summary']}: absent (optional; doctor does not configure it)",
                ))
            else:
                out.append(Observation("hermes-item", iid, "missing", f"{item['summary']}: not found at {path}"))
            continue
        argv = list(item["argv"])
        if _probe_executable_missing(argv[0]):
            status = "ok" if optional else "missing"
            detail = f"{item['summary']}: {argv[0]} not on PATH"
            if optional:
                detail += " (optional)"
            out.append(Observation("hermes-item", iid, status, detail))
            continue
        run = runner or (lambda a, cwd: _default_runner(a, cwd, timeout_s=probe_timeout_s))
        try:
            proc = run(argv, base)
        except subprocess.TimeoutExpired:
            out.append(Observation("hermes-item", iid, "error", f"{item['summary']}: timed out"))
            continue
        except OSError as e:
            out.append(Observation("hermes-item", iid, "error", f"{item['summary']}: exec error: {e}"))
            continue
        text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
        token = str(item.get("expect") or "").lower()
        if proc.returncode == 0 and (not token or token in text):
            out.append(Observation("hermes-item", iid, "ok", f"{item['summary']}: present"))
        else:
            out.append(Observation(
                "hermes-item", iid, "error",
                f"{item['summary']}: not confirmed (exit {proc.returncode})",
            ))
    return out


KNOWN_PLATFORMS = ("mac", "linux")


def host_platform_name() -> str:
    """This machine's catalog platform name: ``mac``, ``linux``, else the lowercase system name."""
    sysname = platform.system().lower()
    return {"darwin": "mac"}.get(sysname, sysname)


def platform_supported(row: dict[str, Any]) -> bool:
    """False when the row declares ``platforms`` and this machine's platform is not listed.

    A row with no (or an empty) ``platforms`` list is not restricted.
    """
    platforms = row.get("platforms")
    if not isinstance(platforms, list) or not platforms:
        return True
    host = host_platform_name()
    if host not in KNOWN_PLATFORMS:
        return True  # unrecognised OS: do not silently skip every component
    return host in platforms


def not_expected_reason(row: dict[str, Any]) -> str:
    """Why ``expected_on_host`` is false, for skip lines (platform first, then class/chosen)."""
    if not platform_supported(row):
        return f"platforms={list(row['platforms'])} excludes this machine ({host_platform_name()})"
    return f"class={row['class']} chosen={row.get('chosen')}"


def expected_installed(row: dict[str, Any]) -> bool:
    """Whether catalog policy selects this component (class and ``chosen``; host-independent).

    Host-independent on purpose: ``update_plan`` is pure catalog policy and makes no claim
    about host compatibility. Doctor, plan and apply use ``expected_on_host``.
    """
    cls = row["class"]
    if cls == "hard":
        return True
    if cls in ("offered", "optional"):
        return bool(row.get("chosen"))
    return False  # suggested / never


def expected_on_host(row: dict[str, Any]) -> bool:
    """Whether this machine should have the component: selected by policy and listed in ``platforms``.

    A component whose ``platforms`` excludes this OS is not probed, planned or applied here, so
    a missing binary there is not a doctor gap.
    """
    return platform_supported(row) and expected_installed(row)


def _probe_executable_missing(argv0: str) -> bool:
    """True when argv0 is neither an existing path nor findable on PATH."""
    p = Path(argv0)
    if p.is_file():
        return False
    return shutil.which(argv0) is None


def _paseo_plugin_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``paseo plugin ls --json`` into a list of plugin objects."""
    if isinstance(payload, list):
        return [p for p in payload if isinstance(p, dict)]
    if isinstance(payload, dict):
        for key in ("plugins", "items", "data"):
            inner = payload.get(key)
            if isinstance(inner, list):
                return [p for p in inner if isinstance(p, dict)]
        # Single plugin object.
        if any(k in payload for k in ("id", "name", "pluginId", "plugin_id")):
            return [payload]
    return []


def _paseo_plugin_id(row: dict[str, Any]) -> str:
    for key in ("id", "pluginId", "plugin_id", "name"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _paseo_plugin_enabled(row: dict[str, Any]) -> bool | None:
    """True/False when the row states enablement; None when unknown."""
    if "enabled" in row:
        en = row.get("enabled")
        if isinstance(en, bool):
            return en
        if isinstance(en, str):
            low = en.strip().lower()
            if low in ("enabled", "true", "yes", "on", "1"):
                return True
            if low in ("disabled", "false", "no", "off", "0"):
                return False
    status = row.get("status")
    if isinstance(status, str):
        low = status.strip().lower()
        if low in ("running", "enabled", "active", "ok"):
            return True
        if low in ("disabled", "stopped", "inactive", "off"):
            return False
    return None


def observe_progress_integration(
    root: Path, *, runner: Runner | None, probe_timeout_s: float,
) -> list[Observation]:
    """Compare with the plugin Paseo lists and check for the launcher on PATH."""
    name = "ade-paseo-progress"
    command = "paseo-progress"
    canonical = root / "skills" / name / "SKILL.md"
    if not canonical.is_file() or _probe_executable_missing("paseo"):
        return []
    argv = ["paseo", "plugin", "ls", "progress", "--json"]
    run = runner or (
        lambda args, cwd: _default_runner(args, cwd, timeout_s=probe_timeout_s)
    )
    try:
        proc = run(argv, root)
        if proc.returncode:
            raise ValueError(f"Paseo plugin listing exited {proc.returncode}")
        plugins = _paseo_plugin_rows(json.loads(proc.stdout))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return [Observation("skill", name, "warn", f"could not check bundled skill: {exc}")]

    plugin = next((row for row in plugins if _paseo_plugin_id(row) == "progress"), None)
    if plugin is None:
        return []
    try:
        directory = plugin.get("path")
        if not isinstance(directory, str) or not Path(directory).is_absolute():
            raise ValueError("Paseo did not report an absolute plugin path")
        bundled = Path(directory) / "skills" / command / "SKILL.md"
        if not bundled.is_file():
            raise ValueError(f"bundled skill missing at {bundled}")
        # Normalize the ADE name and the local policy block before comparing.
        upstream = bundled.read_bytes().replace(
            b"---\nname: paseo-progress\n", b"---\nname: ade-paseo-progress\n", 1,
        )
        local = re.sub(
            rb"(?ms)^<!-- ade-progress-policy:start -->\n.*?^<!-- ade-progress-policy:end -->\n\n",
            b"", canonical.read_bytes(), count=1,
        )
        same = local == upstream
        skill = Observation(
            "skill", name, "ok" if same else "warn",
            "matches the installed plugin's bundled skill" if same else
            f"drift from {bundled}; review upstream before refreshing the ADE copy",
        )
    except (OSError, ValueError) as exc:
        skill = Observation("skill", name, "warn", f"could not check bundled skill: {exc}")

    launcher = shutil.which(command)
    return [
        skill,
        Observation(
            "command", command, "ok" if launcher else "warn",
            f"found on PATH at {launcher}" if launcher else
            "missing from PATH; use Install command in the Progress panel",
        ),
    ]


_PLUGIN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_GIT_LOCATION_VARS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_NAMESPACE",
)


def _parse_paseo_json(text: str) -> Any:
    stripped = (text or "").strip()
    if not stripped:
        raise ValueError("empty JSON output")
    starts = [idx for idx in (stripped.find("{"), stripped.find("[")) if idx >= 0]
    if not starts:
        raise ValueError("no JSON object or array")
    return json.loads(stripped[min(starts):])


def _parse_daemon_started_at(value: Any) -> datetime.datetime | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if value <= 0:
            return None
        ts = value / 1000.0 if value > 1e12 else float(value)
        try:
            return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.datetime.fromisoformat(raw)
        except ValueError:
            return None
        if dt.tzinfo is None:
            return None
        return dt.astimezone(datetime.timezone.utc)
    return None


def _parse_ps_lstart_utc(text: str) -> datetime.datetime | None:
    cleaned = " ".join((text or "").strip().split())
    if not cleaned:
        return None
    try:
        return datetime.datetime.strptime(cleaned, "%a %b %d %H:%M:%S %Y").replace(
            tzinfo=datetime.timezone.utc,
        )
    except ValueError:
        return None


_DEFAULT_PLUGIN_RELOAD_STATE = "~/.local/state/djbclark-ade/plugin-reloads.json"
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")


def _read_repo_plugin_reload_state(
    repo_root: Path, *, state_path: Path | None = None,
) -> dict[str, Any]:
    if state_path is None:
        env_path = (os.environ.get("ADE_PLUGIN_RELOAD_STATE") or "").strip()
        state_path = Path(os.path.expanduser(env_path or _DEFAULT_PLUGIN_RELOAD_STATE))
    try:
        data = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    repos = data.get("repos")
    if not isinstance(repos, dict):
        return {}
    entry = repos.get(str(repo_root))
    return dict(entry) if isinstance(entry, dict) else {}


def _checkout_directory_plugin_entry(
    row: dict[str, Any], repo_resolved: Path,
) -> tuple[str, str, bool | None] | None:
    pid = _paseo_plugin_id(row)
    if not pid or not _PLUGIN_ID_RE.fullmatch(pid):
        return None
    if row.get("source") == "git" or row.get("remote") or row.get("npm") is not None:
        return None
    installation = row.get("installation")
    identity = installation.get("identity") if isinstance(installation, dict) else None
    raw_path: str | None = None
    if isinstance(identity, dict):
        if identity.get("kind") != "directory":
            return None
        id_path = identity.get("path")
        if not isinstance(id_path, str) or not Path(id_path).is_absolute():
            return None
        row_path = row.get("path")
        if isinstance(row_path, str) and Path(row_path).is_absolute():
            try:
                if Path(id_path).resolve() != Path(row_path).resolve():
                    return None
            except OSError:
                return None
        raw_path = id_path
    elif row.get("source") == "directory":
        row_path = row.get("path")
        if isinstance(row_path, str) and Path(row_path).is_absolute():
            raw_path = row_path
    if not raw_path:
        return None
    try:
        resolved = Path(raw_path).resolve()
    except OSError:
        return None
    if resolved == repo_resolved or not resolved.is_relative_to(repo_resolved):
        return None
    return pid, resolved.relative_to(repo_resolved).as_posix(), _paseo_plugin_enabled(row)


def observe_stale_checkout_plugins(
    root: Path,
    *,
    runner: Runner | None = None,
    probe_timeout_s: float = 15.0,
    reload_state_path: Path | None = None,
) -> list[Observation]:
    """Read-only check for directory-installed Paseo plugins under ``root``.

    - Flags disabled in-checkout directory plugins (``error`` when recorded as left
      disabled by ``ade-update`` in ``plugin-reloads.json``, ``warn`` otherwise) with
      the exact ``paseo plugin enable <id>`` command.
    - Flags enabled in-checkout directory plugins that are stale relative to the
      running Paseo daemon: honors post-daemon-start ``ade-update`` reload markers
      (``reloaded_at``), checks git reflog ``HEAD@{<daemon_iso>}`` for late pulls,
      and falls back to comparing the newest commit touching ``<rel_dir>`` against
      ``paseo daemon status --json`` ``startedAt`` (or ``ps -o lstart= -p <workerPid|pid>``
      in UTC). Never mutates or reloads plugins.
    """
    try:
        repo_root = root.resolve()
    except OSError:
        return []
    if not (repo_root / ".git").exists():
        return []
    if runner is None and _probe_executable_missing("paseo"):
        return []

    def _run_with_env(argv: list[str], env: dict[str, str] | None) -> subprocess.CompletedProcess[str]:
        if runner is not None:
            return runner(argv, repo_root)
        return subprocess.run(  # noqa: S603 — argv list only, never shell
            argv,
            cwd=str(repo_root),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            timeout=probe_timeout_s,
        )

    paseo_env = {
        k: v for k, v in os.environ.items()
        if k not in ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_HOST")
    }
    git_env = {
        k: v for k, v in os.environ.items()
        if k not in _GIT_LOCATION_VARS
    }
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["LC_ALL"] = "C"
    ps_env = dict(os.environ, LC_ALL="C", TZ="UTC")

    try:
        ls_proc = _run_with_env(["paseo", "plugin", "ls", "--json"], paseo_env)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if ls_proc.returncode != 0:
        return []
    try:
        rows = _paseo_plugin_rows(_parse_paseo_json(ls_proc.stdout))
    except ValueError:
        return []

    enabled_candidates: dict[str, str] = {}
    disabled_candidates: dict[str, str] = {}
    for row in rows:
        parsed = _checkout_directory_plugin_entry(row, repo_root)
        if parsed is None:
            continue
        pid, rel_dir, is_en = parsed
        if is_en is True:
            enabled_candidates[pid] = rel_dir
        elif is_en is False:
            disabled_candidates[pid] = rel_dir

    repo_state = _read_repo_plugin_reload_state(repo_root, state_path=reload_state_path)
    disabled_markers = repo_state.get("disabled_plugins")
    if not isinstance(disabled_markers, dict):
        disabled_markers = {}
    reloaded_markers = repo_state.get("reloaded_at")
    if not isinstance(reloaded_markers, dict):
        reloaded_markers = {}
    pending_from = repo_state.get("pending_from_rev")
    if not isinstance(pending_from, str) or not _HEX40_RE.fullmatch(pending_from.lower()):
        pending_from = None

    if not enabled_candidates and not disabled_candidates:
        return []

    out: list[Observation] = []
    for pid in sorted(disabled_candidates):
        rel_dir = disabled_candidates[pid]
        re_enable = shlex.join(["paseo", "plugin", "enable", pid])
        marker = disabled_markers.get(pid)
        if isinstance(marker, dict):
            when = str(marker.get("at") or "unknown time")
            err_note = str(marker.get("error") or marker.get("stage") or "reload failed")
            out.append(Observation(
                "paseo-plugin",
                pid,
                "error",
                f"disabled checkout plugin ({rel_dir}): left disabled by ade-update at {when} "
                f"({err_note}); fix: {re_enable}",
            ))
        else:
            out.append(Observation(
                "paseo-plugin",
                pid,
                "warn",
                f"disabled checkout plugin ({rel_dir}): plugin is disabled in Paseo; "
                f"if unintended, re-enable: {re_enable}",
            ))

    if pending_from:
        out.append(Observation(
            "paseo-plugin",
            "pending-reload",
            "warn",
            f"pending checkout plugin reload from {pending_from[:9]} (a prior ade-update reload was skipped or failed); "
            f"fix: {shlex.join([str(repo_root / 'bin' / 'ade-update')])}",
        ))

    if not enabled_candidates:
        return out

    daemon_dt: datetime.datetime | None = None
    start_source = ""
    start_err: str | None = None
    try:
        st_proc = _run_with_env(["paseo", "daemon", "status", "--json"], paseo_env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        start_err = f"paseo daemon status failed ({exc.__class__.__name__})"
        st_proc = None
    if st_proc is not None:
        if st_proc.returncode != 0:
            err_line = ((st_proc.stderr or st_proc.stdout or "").strip().splitlines() or [f"exit {st_proc.returncode}"])[0][:160]
            start_err = f"paseo daemon status exited {st_proc.returncode}: {err_line}"
        else:
            try:
                status = _parse_paseo_json(st_proc.stdout)
            except ValueError as exc:
                start_err = f"paseo daemon status returned invalid JSON ({exc})"
                status = None
            if isinstance(status, dict):
                daemon_dt = _parse_daemon_started_at(status.get("startedAt"))
                if daemon_dt is not None:
                    start_source = "paseo daemon status (startedAt)"
                else:
                    daemon_pid: int | None = None
                    for key in ("workerPid", "pid"):
                        val = status.get(key)
                        if type(val) is int and val > 1:
                            daemon_pid = val
                            break
                    if daemon_pid is None:
                        start_err = "paseo daemon status lacked startedAt and a valid workerPid/pid"
                    else:
                        try:
                            ps_proc = _run_with_env(["ps", "-o", "lstart=", "-p", str(daemon_pid)], ps_env)
                        except (OSError, subprocess.TimeoutExpired) as exc:
                            start_err = f"ps start-time fallback failed ({exc.__class__.__name__})"
                        else:
                            if ps_proc.returncode != 0:
                                start_err = f"ps -o lstart= -p {daemon_pid} exited {ps_proc.returncode}"
                            else:
                                daemon_dt = _parse_ps_lstart_utc(ps_proc.stdout)
                                if daemon_dt is not None:
                                    start_source = f"process start time (ps pid {daemon_pid})"
                                else:
                                    start_err = f"ps -o lstart= -p {daemon_pid} returned unparseable start time"
            elif status is not None:
                start_err = "paseo daemon status JSON was not an object"

    if daemon_dt is None:
        out.append(Observation(
            "paseo-plugin",
            "checkout-plugins",
            "warn",
            f"cannot determine Paseo daemon start time ({start_err or 'unknown error'}); "
            f"unable to check checkout directory plugins ({', '.join(sorted(enabled_candidates))})",
        ))
        return out

    daemon_iso = daemon_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    head_rev: str | None = None
    reflog_rev: str | None = None
    try:
        head_proc = _run_with_env(
            ["git", "--no-optional-locks", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", "HEAD"],
            git_env,
        )
        if head_proc.returncode == 0:
            cand_head = (head_proc.stdout or "").strip().lower()
            if _HEX40_RE.fullmatch(cand_head):
                head_rev = cand_head
        if head_rev:
            ref_proc = _run_with_env(
                ["git", "--no-optional-locks", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"HEAD@{{{daemon_iso}}}"],
                git_env,
            )
            if ref_proc.returncode == 0:
                cand_ref = (ref_proc.stdout or "").strip().lower()
                if _HEX40_RE.fullmatch(cand_ref):
                    reflog_rev = cand_ref
    except (OSError, subprocess.TimeoutExpired):
        pass

    for pid in sorted(enabled_candidates):
        rel_dir = enabled_candidates[pid]
        lit_pathspec = f":(literal){rel_dir}"
        fix = (
            shlex.join(["paseo", "plugin", "disable", pid])
            + " && "
            + shlex.join(["paseo", "plugin", "enable", pid])
        )

        # 1. If ade-update recorded a successful reload AFTER daemon start, diff from that revision.
        reloaded = reloaded_markers.get(pid)
        if isinstance(reloaded, dict):
            rel_rev = str(reloaded.get("rev") or "").strip().lower()
            rel_dt = _parse_daemon_started_at(reloaded.get("at"))
            if rel_dt is not None and rel_dt >= daemon_dt and _HEX40_RE.fullmatch(rel_rev):
                try:
                    diff_proc = _run_with_env(
                        ["git", "--no-optional-locks", "-C", str(repo_root),
                         "diff", "--quiet", "--no-renames", rel_rev, "HEAD", "--", lit_pathspec],
                        git_env,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    diff_proc = None
                if diff_proc is not None and diff_proc.returncode == 0:
                    rel_iso = rel_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                    out.append(Observation(
                        "paseo-plugin",
                        pid,
                        "ok",
                        f"checkout plugin ({rel_dir}) reloaded by ade-update at {rel_rev[:9]} ({rel_iso}); "
                        f"no changes under {rel_dir} since (daemon start {daemon_iso}, via {start_source})",
                    ))
                    continue
                if diff_proc is not None and diff_proc.returncode == 1:
                    rel_iso = rel_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                    out.append(Observation(
                        "paseo-plugin",
                        pid,
                        "warn",
                        f"stale checkout plugin ({rel_dir}): files changed since ade-update reload at "
                        f"{rel_rev[:9]} ({rel_iso}); fix: {fix}",
                    ))
                    continue

        # 2. Check git reflog at daemon start time to catch late pulls of older-dated commits.
        if reflog_rev and head_rev and reflog_rev != head_rev:
            try:
                ref_diff = _run_with_env(
                    ["git", "--no-optional-locks", "-C", str(repo_root),
                     "diff", "--quiet", "--no-renames", reflog_rev, head_rev, "--", lit_pathspec],
                    git_env,
                )
            except (OSError, subprocess.TimeoutExpired):
                ref_diff = None
            if ref_diff is not None and ref_diff.returncode == 1:
                out.append(Observation(
                    "paseo-plugin",
                    pid,
                    "warn",
                    f"stale checkout plugin ({rel_dir}): checkout changed since Paseo daemon start "
                    f"(reflog {reflog_rev[:9]} -> {head_rev[:9]}, daemon start {daemon_iso}, via {start_source}); "
                    f"fix: {fix}",
                ))
                continue

        # 3. Fallback: compare newest commit touching <rel_dir> against daemon start time.
        try:
            git_proc = _run_with_env(
                ["git", "--no-optional-locks", "-C", str(repo_root), "log", "-1", "--format=%ct %H", "--", lit_pathspec],
                git_env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            out.append(Observation(
                "paseo-plugin",
                pid,
                "warn",
                f"could not read git history for {rel_dir} ({exc.__class__.__name__}); "
                f"daemon start {daemon_iso} (via {start_source})",
            ))
            continue
        parts = (git_proc.stdout or "").strip().split()
        if git_proc.returncode != 0 or len(parts) < 2 or not parts[0].isdigit():
            out.append(Observation(
                "paseo-plugin",
                pid,
                "warn",
                f"could not determine newest commit for {rel_dir}; "
                f"daemon start {daemon_iso} (via {start_source})",
            ))
            continue
        commit_ts = int(parts[0])
        short_sha = parts[1][:9]
        commit_dt = datetime.datetime.fromtimestamp(commit_ts, tz=datetime.timezone.utc)
        commit_iso = commit_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        if commit_dt > daemon_dt:
            out.append(Observation(
                "paseo-plugin",
                pid,
                "warn",
                f"stale checkout plugin ({rel_dir}): newest commit {short_sha} ({commit_iso}) "
                f"is newer than Paseo daemon start ({daemon_iso}, via {start_source}); "
                f"fix: {fix}",
            ))
        else:
            out.append(Observation(
                "paseo-plugin",
                pid,
                "ok",
                f"checkout plugin ({rel_dir}) newest commit {short_sha} ({commit_iso}) "
                f"is not newer than Paseo daemon start ({daemon_iso}, via {start_source})",
            ))
    return out


def observe_paseo_plugin(
    component_id: str,
    plugin_id: str,
    *,
    root: Path | None = None,
    runner: Runner | None = None,
    probe_timeout_s: float = 15.0,
) -> Observation:
    """Observe a Paseo plugin via ``paseo plugin ls --json``. Never installs or enables.

    Statuses: ``ok`` (installed and enabled/running), ``disabled`` (installed but not
    enabled), ``missing`` (not installed / paseo absent), ``error`` (ls failed).
    """
    root = (root or repo_root_from_here()).resolve()
    argv = ["paseo", "plugin", "ls", "--json"]
    if _probe_executable_missing(argv[0]):
        return Observation(
            "component", component_id, "missing",
            f"paseo plugin {plugin_id!r}: paseo not on PATH (observe-only; never install/enable)",
        )
    run = runner or (
        lambda a, cwd: _default_runner(a, cwd, timeout_s=probe_timeout_s)
    )
    try:
        proc = run(argv, root)
    except subprocess.TimeoutExpired:
        return Observation(
            "component", component_id, "error",
            f"paseo plugin {plugin_id!r}: ls timed out after {probe_timeout_s}s",
        )
    except OSError as e:
        return Observation(
            "component", component_id, "error",
            f"paseo plugin {plugin_id!r}: ls exec error: {e}",
        )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = err[0][:200] if err else f"exit {proc.returncode}"
        # Treat a missing daemon / empty install the same as missing plugin when
        # the CLI cannot list plugins at all (common on CI / Cloud without Paseo).
        low = detail.lower()
        if "not found" in low or "no such" in low or "daemon" in low:
            return Observation(
                "component", component_id, "missing",
                f"paseo plugin {plugin_id!r}: not listable ({detail}); "
                "observe-only; never install/enable",
            )
        return Observation(
            "component", component_id, "error",
            f"paseo plugin {plugin_id!r}: ls failed: {detail}",
        )
    text = (proc.stdout or "").strip()
    if not text:
        return Observation(
            "component", component_id, "missing",
            f"paseo plugin {plugin_id!r}: empty ls --json; observe-only; never install/enable",
        )
    # Tolerate preamble before the JSON payload (same pattern as route_agent).
    start = text.find("{")
    start_arr = text.find("[")
    if start_arr >= 0 and (start < 0 or start_arr < start):
        start = start_arr
    if start < 0:
        return Observation(
            "component", component_id, "error",
            f"paseo plugin {plugin_id!r}: ls --json had no JSON object/array",
        )
    try:
        payload = json.loads(text[start:])
    except ValueError as e:
        return Observation(
            "component", component_id, "error",
            f"paseo plugin {plugin_id!r}: ls --json unreadable ({e})",
        )
    want = plugin_id.strip()
    match: dict[str, Any] | None = None
    for prow in _paseo_plugin_rows(payload):
        if _paseo_plugin_id(prow) == want:
            match = prow
            break
    if match is None:
        return Observation(
            "component", component_id, "missing",
            f"paseo plugin {plugin_id!r}: not installed "
            "(observe-only; operator may `paseo plugin install`; never auto-enable)",
        )
    enabled = _paseo_plugin_enabled(match)
    status_raw = match.get("status")
    if enabled is False or (
        enabled is None
        and isinstance(status_raw, str)
        and status_raw.strip().lower() in ("disabled", "stopped", "inactive", "off")
    ):
        return Observation(
            "component", component_id, "disabled",
            f"paseo plugin {plugin_id!r}: installed but disabled "
            "(observe-only; never enable via ade-install)",
        )
    if enabled is True:
        snippet = (
            status_raw if isinstance(status_raw, str) and status_raw.strip() else "enabled"
        )
        return Observation(
            "component", component_id, "ok",
            f"paseo plugin {plugin_id!r}: {snippet}",
        )
    # Installed but enablement unknown: surface as disabled so doctor never
    # treats an ambiguous install as healthy, and never enables it.
    return Observation(
        "component", component_id, "disabled",
        f"paseo plugin {plugin_id!r}: installed but enablement unknown "
        "(observe-only; never enable via ade-install)",
    )


def observe_paseo_plugin_inventory(
    root: Path,
    *,
    manifest_path: Path | None = None,
    host: str | None = None,
    runner: Runner | None = None,
    probe_timeout_s: float = 15.0,
) -> list[Observation]:
    """Check enabled plugins in ``config/paseo-plugins.toml`` against ``paseo plugin ls --json``.

    Observe-only: reports each in-scope enabled plugin that is missing or disabled on
    this host; never installs or enables plugins. Skips cleanly when no default
    ``config/paseo-plugins.toml`` exists under ``root``.
    """
    resolved_root = root.resolve()
    path = manifest_path if manifest_path is not None else (resolved_root / "config" / "paseo-plugins.toml")
    if manifest_path is None and not path.is_file():
        return []
    import ade_paseo_plugins  # noqa: WPS433

    try:
        rows = ade_paseo_plugins.load_manifest(path.read_bytes())
    except (OSError, ValueError) as exc:
        return [Observation(
            "paseo-plugin-inventory", str(path), "error",
            f"unreadable or invalid paseo-plugins manifest: {exc}",
        )]

    resolved_host = (host or socket.gethostname().split(".", 1)[0]).strip().lower()
    expected = [
        row for row in rows
        if row.get("enabled") is True
        and ("host_scope" not in row or resolved_host in row["host_scope"])
    ]
    if not expected:
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "ok",
            f"no enabled Paseo plugins in inventory for host {resolved_host!r}",
        )]

    argv = ["paseo", "plugin", "ls", "--json"]
    if runner is None and _probe_executable_missing(argv[0]):
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "missing",
            f"paseo not on PATH; cannot verify {len(expected)} enabled inventory plugin(s) "
            f"on {resolved_host!r} (observe-only; never install/enable)",
        )]
    run = runner or (
        lambda a, cwd: _default_runner(a, cwd, timeout_s=probe_timeout_s)
    )
    try:
        proc = run(argv, resolved_root)
    except subprocess.TimeoutExpired:
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "error",
            f"paseo plugin ls timed out after {probe_timeout_s}s",
        )]
    except OSError as exc:
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "error",
            f"paseo plugin ls exec error: {exc}",
        )]
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = err[0][:200] if err else f"exit {proc.returncode}"
        low = detail.lower()
        if "not found" in low or "no such" in low or "daemon" in low:
            return [Observation(
                "paseo-plugin-inventory", resolved_host, "missing",
                f"paseo plugin inventory not listable ({detail}); "
                "observe-only; never install/enable",
            )]
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "error",
            f"paseo plugin ls failed: {detail}",
        )]

    text = (proc.stdout or "").strip()
    if not text:
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "missing",
            "paseo plugin ls --json returned empty output; observe-only; never install/enable",
        )]
    start = text.find("{")
    start_arr = text.find("[")
    if start_arr >= 0 and (start < 0 or start_arr < start):
        start = start_arr
    if start < 0:
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "error",
            "paseo plugin ls --json had no JSON object/array",
        )]
    try:
        payload = json.loads(text[start:])
    except ValueError as exc:
        return [Observation(
            "paseo-plugin-inventory", resolved_host, "error",
            f"paseo plugin ls --json unreadable ({exc})",
        )]

    live_by_id: dict[str, dict[str, Any]] = {}
    for prow in _paseo_plugin_rows(payload):
        pid = _paseo_plugin_id(prow)
        if pid and pid not in live_by_id:
            live_by_id[pid] = prow

    drifted: list[Observation] = []
    for entry in expected:
        pid = str(entry["id"])
        match = live_by_id.get(pid)
        if match is None:
            drifted.append(Observation(
                "paseo-plugin", pid, "missing",
                f"paseo plugin {pid!r}: enabled in inventory (config/paseo-plugins.toml) "
                f"but not installed on this host ({resolved_host}); observe-only, run "
                "`bin/ade-paseo-plugins reconcile --manifest config/paseo-plugins.toml --json`",
            ))
            continue
        enabled = _paseo_plugin_enabled(match)
        status_raw = match.get("status")
        if enabled is False or (
            enabled is None
            and isinstance(status_raw, str)
            and status_raw.strip().lower() in ("disabled", "stopped", "inactive", "off")
        ):
            drifted.append(Observation(
                "paseo-plugin", pid, "disabled",
                f"paseo plugin {pid!r}: enabled in inventory (config/paseo-plugins.toml) "
                f"but disabled on this host ({resolved_host}); observe-only, never enable via ade-install",
            ))
        elif enabled is not True:
            drifted.append(Observation(
                "paseo-plugin", pid, "disabled",
                f"paseo plugin {pid!r}: enabled in inventory (config/paseo-plugins.toml) "
                f"but enablement unknown on this host ({resolved_host}); observe-only, never enable via ade-install",
            ))
    if drifted:
        return drifted
    return [Observation(
        "paseo-plugin-inventory", resolved_host, "ok",
        f"all {len(expected)} enabled Paseo plugin(s) in inventory installed and enabled on {resolved_host}",
    )]


_BOX_CHARS = "".join(chr(c) for c in range(0x2500, 0x2580))
_PROBE_LINE_CAP = 500  # bound what a catalog regex ever sees per line


def _probe_lines(raw: str) -> list[str]:
    """Display lines of probe output: borders trimmed, lines without a letter or digit dropped."""
    cleaned = [x[:_PROBE_LINE_CAP].strip(" \t\r" + _BOX_CHARS) for x in raw.splitlines()]
    return [x for x in cleaned if any(ch.isalnum() for ch in x)]


def _probe_summary_line(raw: str, pattern: object) -> str | None:
    """First line of ``raw`` matching the catalog ``probe_summary_re``, else None.

    A pattern that does not compile (a caller that skipped catalog validation)
    matches nothing rather than crashing the whole doctor run.
    """
    if not isinstance(pattern, str) or not pattern:
        return None
    try:
        rx = re.compile(pattern)
    except re.error:
        return None
    return next((x for x in _probe_lines(raw) if rx.search(x)), None)


def _probe_detail(
    text: str, *, extra: str = "", pattern: object = None, cap: int,
) -> str:
    """One display line from a probe's output (third-party text; never env).

    With ``pattern`` (a catalog ``probe_summary_re``), the first line of
    ``text`` then ``extra`` that matches wins. Otherwise (or when nothing
    matches) the first line holding a letter or digit, ``text`` before
    ``extra``: pure box-drawing / rule lines are skipped and borders trimmed.
    Capped at ``cap``.
    """
    hit = _probe_summary_line(text, pattern) or _probe_summary_line(extra, pattern)
    if hit:
        return hit[:cap]
    for group in (_probe_lines(text), _probe_lines(extra)):
        if group:
            return group[0][:cap]
    return ""


def observe_component(
    row: dict[str, Any],
    *,
    root: Path | None = None,
    runner: Runner | None = None,
    probe_timeout_s: float = 15.0,
) -> Observation:
    """Observe one component. Never repairs.

    ``paseo_plugin`` rows always probe ``paseo plugin ls`` (missing/disabled/ok)
    and never install or enable. Otherwise prefer ``probe_argv``; else PATH
    ``presence``.
    """
    cid = str(row["id"])
    cls = str(row["class"])
    if cls == "never":
        return Observation("component", cid, "never", "recorded as never-installed")
    # A row's own ``probe_timeout_s`` (validated by the catalog loader) replaces
    # the caller's default for this row only.
    row_timeout = row.get("probe_timeout_s")
    if isinstance(row_timeout, (int, float)) and not isinstance(row_timeout, bool):
        probe_timeout_s = float(row_timeout)

    paseo_plugin = row.get("paseo_plugin")
    if isinstance(paseo_plugin, str) and paseo_plugin.strip():
        # Always observe, even when unchosen: doctor must distinguish missing
        # from disabled from not-chosen catalog rows without installing.
        return observe_paseo_plugin(
            cid,
            paseo_plugin.strip(),
            root=root,
            runner=runner,
            probe_timeout_s=probe_timeout_s,
        )

    if cls == "suggested" and not row.get("chosen"):
        return Observation("component", cid, "unchosen", "suggested only; not chosen")
    if cls in CHOICE_CLASSES and not row.get("chosen"):
        return Observation("component", cid, "unchosen", f"{cls} component not chosen")
    if not expected_on_host(row):
        return Observation("component", cid, "unchosen", f"not expected on this machine ({not_expected_reason(row)})")

    probe_argv = row.get("probe_argv")
    if isinstance(probe_argv, list) and probe_argv:
        root = (root or repo_root_from_here()).resolve()
        try:
            argv = expand_argv(list(probe_argv), root=root)
        except InstallError as e:
            return Observation("component", cid, "error", str(e))
        if _probe_executable_missing(argv[0]):
            return Observation(
                "component", cid, "missing",
                f"probe binary not found: {argv[0]}",
            )
        run = runner or (
            lambda a, cwd: _default_runner(a, cwd, timeout_s=probe_timeout_s)
        )
        try:
            proc = run(argv, root)
        except subprocess.TimeoutExpired:
            return Observation(
                "component", cid, "error",
                f"probe timed out after {probe_timeout_s}s: {shlex.join(argv)}",
            )
        except OSError as e:
            return Observation("component", cid, "error", f"probe exec error: {e}")
        pattern = row.get("probe_summary_re")
        if proc.returncode == 0:
            snippet = _probe_detail(
                proc.stdout or "", extra=proc.stderr or "",
                pattern=pattern, cap=120,
            ) or "exit 0"
            return Observation(
                "component", cid, "ok",
                f"probe ok ({shlex.join(argv)}): {snippet}",
            )
        detail = _probe_detail(
            proc.stderr or "", extra=proc.stdout or "",
            pattern=pattern, cap=200,
        ) or f"exit {proc.returncode}"
        warn_exits = row.get("probe_warn_exit")
        if isinstance(warn_exits, list) and proc.returncode in warn_exits:
            # Advisory exit of a sub-doctor: positive evidence only. The tool's
            # own summary line must appear on stdout; a crash (traceback or
            # message on stderr, exit 1) has none and stays an error.
            summary = _probe_summary_line(proc.stdout or "", pattern)
            if summary is not None:
                return Observation(
                    "component", cid, "warn",
                    f"probe advisory exit {proc.returncode} ({shlex.join(argv)}): {summary[:200]}",
                )
        return Observation(
            "component", cid, "error",
            f"probe failed ({shlex.join(argv)}): {detail}",
        )

    presence = row.get("presence")
    if not presence or presence == UNKNOWN:
        return Observation(
            "component", cid, "unknown",
            "no probe_argv or presence basename recorded; not treated as healthy or absent",
        )
    found = shutil.which(str(presence))
    if found:
        return Observation("component", cid, "ok", f"found on PATH: {found}")
    return Observation("component", cid, "missing", f"not on PATH: {presence}")


def observe_key(row: dict[str, Any]) -> Observation:
    name = str(row["name"])
    verify = row.get("verify") or UNKNOWN
    expiry = row.get("expiry") or "unknown"
    has_argv = isinstance(row.get("verify_argv"), list) and bool(row.get("verify_argv"))
    if has_argv:
        detail = (
            f"verify_argv recorded; verify={verify}; expiry={expiry} "
            "(probe deferred; no value read)"
        )
    else:
        detail = f"reference only; verify={verify}; expiry={expiry} (no value read)"
    return Observation("key", name, "unknown", detail)


def observe_login(row: dict[str, Any]) -> Observation:
    lid = str(row["id"])
    cmd = row.get("command") or UNKNOWN
    if cmd == UNKNOWN:
        return Observation("login", lid, "unknown", "login command not recorded")
    return Observation("login", lid, "unknown", f"login check recorded as {cmd!r}; not executed")


def default_claude_settings_path() -> Path:
    return Path.home() / ".claude" / "settings.json"


def _hook_events_registering(settings: dict[str, Any], needle: str) -> set[str]:
    """Hook event names whose command strings mention ``needle``."""
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return set()
    found: set[str] = set()
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for hook in entry.get("hooks") or []:
                if not isinstance(hook, dict):
                    continue
                cmd = hook.get("command") or ""
                if isinstance(cmd, str) and needle in cmd:
                    found.add(str(event))
                    break
    return found


def load_claude_settings_json(path: Path, *, template: bool = False) -> dict[str, Any]:
    """Parse Claude settings JSON; mask ``{{ … }}`` tags when reading a template."""
    text = path.read_text(encoding="utf-8")
    if template:
        text = _TMPL_TAG.sub("/placeholder", text)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise json.JSONDecodeError("settings root must be an object", text, 0)
    return data


def context_size_nudge_fix_hint(
    live: Path,
    expected: set[str],
    actual: set[str],
) -> str:
    """Human-readable missing-registration detail with a hand-apply hint (order 11)."""
    missing = sorted(expected - actual)
    have = ", ".join(sorted(actual)) if actual else "(none)"
    want = ", ".join(sorted(expected))
    miss = ", ".join(missing) if missing else want
    return (
        f"{CONTEXT_SIZE_NUDGE} missing under hooks.{{{miss}}} in {live} "
        f"(have {have}; template expects {want}). "
        f"Apply by hand (order 11): copy the matching hook-deadline entries from "
        f"agents/claude/settings.json.tmpl into {live}; "
        f"`ade-install doctor` / `just install-doctor` never mutates live settings."
    )


def observe_context_size_nudge(
    *,
    root: Path,
    settings_path: Path | None = None,
    template_path: Path | None = None,
) -> Observation | None:
    """Compare live Claude settings hook registration to the repo template.

    Returns None when the template is absent under ``root`` (fixture catalogs).
    Observe-only: never writes ``~/.claude/settings.json`` (order 11; queue #10).
    """
    tmpl = template_path if template_path is not None else root / CLAUDE_SETTINGS_TMPL
    if not tmpl.is_file():
        return None
    live = settings_path if settings_path is not None else default_claude_settings_path()
    try:
        expected = _hook_events_registering(
            load_claude_settings_json(tmpl, template=True),
            CONTEXT_SIZE_NUDGE,
        )
    except OSError as e:
        return Observation(
            "settings", "context_size_nudge", "error",
            f"template unreadable ({tmpl}): {e}",
        )
    except json.JSONDecodeError as e:
        return Observation(
            "settings", "context_size_nudge", "error",
            f"template JSON invalid ({tmpl}): {e}",
        )
    if not expected:
        return Observation(
            "settings", "context_size_nudge", "error",
            f"template {tmpl} has no {CONTEXT_SIZE_NUDGE} hook registration",
        )
    if not live.is_file():
        return Observation(
            "settings", "context_size_nudge", "missing",
            context_size_nudge_fix_hint(live, expected, set()),
        )
    try:
        actual = _hook_events_registering(
            load_claude_settings_json(live),
            CONTEXT_SIZE_NUDGE,
        )
    except OSError as e:
        return Observation(
            "settings", "context_size_nudge", "error",
            f"live settings unreadable ({live}): {e}",
        )
    except json.JSONDecodeError as e:
        return Observation(
            "settings", "context_size_nudge", "error",
            f"live settings JSON invalid ({live}): {e}",
        )
    if expected - actual:
        return Observation(
            "settings", "context_size_nudge", "missing",
            context_size_nudge_fix_hint(live, expected, actual),
        )
    return Observation(
        "settings", "context_size_nudge", "ok",
        f"{CONTEXT_SIZE_NUDGE} registered under {', '.join(sorted(actual))} in {live}",
    )

def default_credential_bak_path() -> Path:
    """Default path for the Carried #14 credential vault (never deleted by doctor)."""
    return Path.home() / ".local" / "state" / "ade" / "credential-bak"


def observe_credential_bak(
    *,
    today: datetime.date | None = None,
    path: Path | None = None,
    exists_fn: Callable[[Path], bool] | None = None,
) -> Observation:
    """Observe credential-bak delete-after (Carried #14 residual).

    Presence only (``Path.is_dir`` / injected ``exists_fn``). Never lists or
    reads vault contents, never deletes, never asks for sudo. Approaching the
    delete-after date → ``warn`` (doctor FAILs); on/after that date while still
    present → ``error`` (doctor FAILs). Absent → ``ok``.
    """
    day = today or datetime.date.today()
    vault = path if path is not None else default_credential_bak_path()
    try:
        present = exists_fn(vault) if exists_fn is not None else vault.is_dir()
    except OSError as e:
        return Observation(
            "vault",
            "credential-bak",
            "unknown",
            f"could not probe credential-bak at {vault}: {e}; doctor never deletes",
        )
    delete_after = CREDENTIAL_BAK_DELETE_AFTER
    warn_start = delete_after - datetime.timedelta(days=CREDENTIAL_BAK_WARN_LEAD_DAYS)
    if not present:
        return Observation(
            "vault",
            "credential-bak",
            "ok",
            f"credential-bak absent at {vault} "
            f"(delete-after {delete_after.isoformat()} satisfied or never created); "
            f"doctor never deletes",
        )
    if day >= delete_after:
        return Observation(
            "vault",
            "credential-bak",
            "error",
            f"credential-bak still present at {vault} on/after delete-after "
            f"{delete_after.isoformat()} (today {day.isoformat()}); "
            f"ask operator yes before deleting — doctor never deletes",
        )
    if day >= warn_start:
        days_left = (delete_after - day).days
        return Observation(
            "vault",
            "credential-bak",
            "warn",
            f"credential-bak still present at {vault}; delete-after "
            f"{delete_after.isoformat()} in {days_left} day(s) "
            f"(today {day.isoformat()}); ask operator yes after that date — "
            f"doctor never deletes",
        )
    days_left = (delete_after - day).days
    return Observation(
        "vault",
        "credential-bak",
        "ok",
        f"credential-bak present at {vault}; delete-after "
        f"{delete_after.isoformat()} ({days_left} day(s) away); "
        f"doctor never deletes",
    )


SECRETSPEC_CHECK_ARGV = [
    "sudo-secretspec",
    "check",
    "--reason",
    "ade-install keys",
]


def secretspec_verify_argv(name: str, probe_argv: list[str]) -> list[str]:
    """Build ``sudo-secretspec run -- …`` argv for one key verify probe.

    The key name appears only in ``--reason`` (not a secret). Probe argv must
    read the value from the injected environment, never from argv.
    """
    return [
        "sudo-secretspec",
        "run",
        "--reason",
        f"ade-install keys verify {name}",
        "--",
        *probe_argv,
    ]


def _parse_expiring_iso_date(raw: str) -> str | None:
    """Return ``YYYY-MM-DD`` when ``raw`` is exactly that calendar date.

    Docs require ``ADE_KEY_VERIFY:expiring:YYYY-MM-DD``. Refuse datetimes,
    free text, and credential-shaped payloads so they never reach detail
    or ``keys.json``.
    """
    text = (raw or "").strip()
    if len(text) != 10 or text[4] != "-" or text[7] != "-":
        return None
    try:
        date.fromisoformat(text)
    except ValueError:
        return None
    return text


def _safe_verify_marker(stderr: str) -> tuple[str | None, str | None]:
    """Parse a narrow ADE_KEY_VERIFY marker from the first stderr line.

    Returns ``(status, expiring_date)``. Anything that is not an allowlisted
    token is ignored so probe output cannot leak into observations. An
    ``expiring:`` suffix keeps status ``expiring`` only when the date is a
    validated ISO calendar day; otherwise the date is dropped.
    """
    line = (stderr or "").strip().splitlines()
    if not line:
        return None, None
    first = line[0].strip()
    if not first.startswith(VERIFY_MARKER_PREFIX):
        return None, None
    rest = first[len(VERIFY_MARKER_PREFIX) :]
    if rest.startswith("expiring:"):
        return "expiring", _parse_expiring_iso_date(rest.split(":", 1)[1])
    if rest in VERIFY_ALLOWED_MARKERS:
        return rest, None
    return None, None


def classify_verify_result(
    returncode: int,
    *,
    stderr: str = "",
) -> tuple[str, str]:
    """Map probe exit code (+ optional marker) to status/detail. Never echoes bodies."""
    marker_status, expiring_date = _safe_verify_marker(stderr)
    status = VERIFY_STATUS_BY_EXIT.get(returncode)
    if status is None:
        status = "error"
    # Expiry marker may refine ok/expiring only; never override 10/11/12/14/…
    if marker_status == "expiring" and status in {"ok", "expiring"}:
        status = "expiring"
        if expiring_date:
            return status, f"verify expiring {expiring_date} (no value read)"
        return status, "verify expiring (no value read)"
    if status == "expiring":
        return status, "verify expiring (no value read)"
    if marker_status and marker_status != "expiring":
        # Marker may refine an otherwise opaque non-zero when exit is unmapped.
        if returncode not in VERIFY_STATUS_BY_EXIT:
            status = marker_status
    if status == "ok":
        return status, "verify ok under sudo-secretspec run (no value read)"
    if status == "error":
        return status, f"verify error (exit {returncode}; no value read)"
    return status, f"verify {status} (no value read)"


def verify_key_metadata(
    provider: str,
    *,
    environ: Mapping[str, str] | None = None,
    opener: Callable[..., Any] | None = None,
) -> int:
    """Fixed authenticated metadata GETs; return existing verify exit codes.

    Intended for verify_argv under sudo-secretspec run. No URL/key argv, body
    output, retries, inference requests or quota/acceptance decisions. The one
    allowed output is the allowlisted ``ADE_KEY_VERIFY:expiring:`` stderr marker
    when a provider's metadata itself reports a token expiry date (github).
    """
    import http.client
    import math
    import urllib.error
    import urllib.request

    endpoints = {
        "openai": ("OPENAI_API_KEY", "https://api.openai.com/v1/models"),
        "openrouter": ("OPENROUTER_API_KEY", "https://openrouter.ai/api/v1/key"),
        "anthropic": ("ANTHROPIC_API_KEY", "https://api.anthropic.com/v1/models"),
        "gemini": ("GEMINI_API_KEY", "https://generativelanguage.googleapis.com/v1beta/models"),
        "deepseek": ("DEEPSEEK_API_KEY", "https://api.deepseek.com/models"),
        "cursor": ("CURSOR_API_KEY", "https://api.cursor.com/v1/me"),
        "github": ("FIRECRAWL_GITHUB_PUBLIC_TOKEN", "https://api.github.com/rate_limit"),
    }
    if provider == "telegram":
        name, url = "TELEGRAM_BOT_TOKEN", None  # URL built from the injected value only
    elif provider in endpoints:
        name, url = endpoints[provider]
    else:
        return 2
    key = (os.environ if environ is None else environ).get(name)
    if not isinstance(key, str) or not key:
        return VERIFY_EXIT_MISSING
    if any(ord(char) < 33 or ord(char) > 126 for char in key):
        return VERIFY_EXIT_INVALID
    if provider == "telegram":
        # Telegram's documented contract carries the bot token in the URL path
        # (api.telegram.org/bot<token>/getMe); no header form exists. The value
        # is interpolated here, never in argv, output, details or keys state, and
        # the redirect refusal below keeps it from being forwarded elsewhere.
        # Path/query structure characters are rejected first.
        if any(char in "/?#%" for char in key):
            return VERIFY_EXIT_INVALID
        url = "https://api.telegram.org/bot" + key + "/getMe"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None  # never forward Authorization to another request

    open_request = opener or urllib.request.build_opener(NoRedirect()).open
    headers = {"Accept": "application/json"}
    if provider == "gemini":
        headers["x-goog-api-key"] = key  # never put this value in the query string
    elif provider == "telegram":
        pass  # token is the documented path element; Telegram defines no header form
    else:
        headers["Authorization"] = "Bearer " + key
    if provider == "anthropic":
        # Explicit current reference contract, not computed from the date.
        headers["anthropic-version"] = "2026-10-21"
    request = urllib.request.Request(url, method="GET", headers=headers)
    limit = 256 * 1024
    expiration_date = None
    try:
        with open_request(request, timeout=10) as response:
            status = response.getcode()
            if status != 200:
                return VERIFY_EXIT_INVALID if status in (401, 403) else VERIFY_EXIT_UNREACHABLE
            if provider == "github":
                # Best-effort token-expiry information. GitHub documents this
                # response header for expiring tokens but not the exact shape;
                # only a leading ISO calendar date is kept and an absent or
                # unparseable header changes nothing.
                raw_expiration = response.headers.get(
                    "github-authentication-token-expiration")
                expiration_date = _parse_expiring_iso_date((raw_expiration or "")[:10])
            body = response.read(limit + 1)
    except urllib.error.HTTPError as error:
        # Never read/print the error body or stringify the exception.
        error.close()
        return VERIFY_EXIT_INVALID if error.code in (401, 403) else VERIFY_EXIT_UNREACHABLE
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        return VERIFY_EXIT_UNREACHABLE
    except (ValueError, UnicodeError):
        return 1
    if not isinstance(body, bytes) or len(body) > limit:
        return 1

    def reject_nonfinite(_value):
        raise ValueError("nonfinite JSON constant")

    try:
        payload = json.loads(body, parse_constant=reject_nonfinite)
    except (ValueError, UnicodeError, RecursionError):
        return 1
    if not isinstance(payload, dict):
        return 1
    data = payload.get("data")
    if provider in ("openai", "deepseek"):
        valid = payload.get("object") == "list" and isinstance(data, list) and all(
            isinstance(row, dict) and row.get("object") == "model"
            and isinstance(row.get("id"), str) and bool(row["id"])
            for row in data
        )
    elif provider == "anthropic":
        valid = isinstance(data, list) and isinstance(payload.get("has_more"), bool) and all(
            isinstance(row, dict) and row.get("type") == "model"
            and isinstance(row.get("id"), str) and bool(row["id"])
            for row in data
        )
    elif provider == "gemini":
        models = payload.get("models")
        valid = isinstance(models, list) and all(
            isinstance(row, dict) and isinstance(row.get("name"), str)
            and row["name"].startswith("models/") and len(row["name"]) > len("models/")
            for row in models
        )
    elif provider == "cursor":
        key_name = payload.get("apiKeyName")
        valid = isinstance(key_name, str) and bool(key_name)
    elif provider == "telegram":
        result = payload.get("result")
        token_id = result.get("id") if isinstance(result, dict) else None
        valid = (
            payload.get("ok") is True
            and isinstance(result, dict)
            and isinstance(token_id, int) and not isinstance(token_id, bool)
            and result.get("is_bot") is True
        )
    elif provider == "github":
        resources = payload.get("resources")
        core = resources.get("core") if isinstance(resources, dict) else None
        core_limit = core.get("limit") if isinstance(core, dict) else None
        # A token GitHub accepts authenticates at the documented 5000/hour
        # core limit; an unauthenticated 200 would report 60 instead.
        valid = (
            isinstance(resources, dict) and isinstance(core, dict)
            and isinstance(core_limit, int) and not isinstance(core_limit, bool)
            and core_limit >= 5000
        )
    else:
        usage = data.get("usage") if isinstance(data, dict) else None
        valid_usage = (
            isinstance(usage, int) and not isinstance(usage, bool) and usage >= 0
        ) or (isinstance(usage, float) and math.isfinite(usage) and usage >= 0)
        valid = isinstance(data, dict) and isinstance(data.get("is_free_tier"), bool) and valid_usage
    if not valid:
        return 1
    if provider == "github" and expiration_date:
        print(f"{VERIFY_MARKER_PREFIX}expiring:{expiration_date}", file=sys.stderr)
    return VERIFY_EXIT_OK


def observe_key_verify(
    row: dict[str, Any],
    *,
    root: Path,
    runner: Runner | None = None,
    timeout_s: float = 30.0,
) -> Observation:
    """Run one key's ``verify_argv`` under ``sudo-secretspec run``.

    Never calls get/export/set. Never prints or records secret values.
    """
    name = str(row["name"])
    raw_argv = row.get("verify_argv")
    if not isinstance(raw_argv, list) or not raw_argv:
        return observe_key(row)
    try:
        probe_argv = expand_argv(list(raw_argv), root=root)
    except InstallError as e:
        return Observation("key", name, "error", str(e))
    argv = secretspec_verify_argv(name, probe_argv)
    if _probe_executable_missing(argv[0]):
        return Observation(
            "key",
            name,
            "unknown",
            "sudo-secretspec not on PATH; cannot verify (no value read)",
        )
    run = runner or (lambda a, d: _default_runner(a, d, timeout_s=timeout_s))
    try:
        proc = run(argv, root)
    except subprocess.TimeoutExpired:
        return Observation(
            "key",
            name,
            "unreachable",
            f"verify timed out after {timeout_s}s (no value read)",
        )
    except OSError as e:
        return Observation("key", name, "error", f"verify exec error: {e}")
    status, detail = classify_verify_result(
        int(proc.returncode),
        stderr=proc.stderr or "",
    )
    return Observation("key", name, status, detail)


def observe_secretspec_check(
    *,
    runner: Runner | None = None,
    timeout_s: float = 30.0,
    cwd: Path | None = None,
) -> Observation:
    """Observe-only bulk presence check via ``sudo-secretspec check``.

    Never calls get/export/set. Does not print or request secret values.
    """
    if _probe_executable_missing(SECRETSPEC_CHECK_ARGV[0]):
        return Observation(
            "secretspec",
            "check",
            "unknown",
            "sudo-secretspec not on PATH; cannot check presence (no values read)",
        )
    run = runner or (lambda a, d: _default_runner(a, d, timeout_s=timeout_s))
    root = (cwd or Path.cwd()).resolve()
    try:
        proc = run(list(SECRETSPEC_CHECK_ARGV), root)
    except subprocess.TimeoutExpired:
        return Observation(
            "secretspec",
            "check",
            "error",
            f"sudo-secretspec check timed out after {timeout_s}s",
        )
    except OSError as e:
        return Observation("secretspec", "check", "error", f"exec error: {e}")
    # check exit: 0 = required credentials present; non-zero = missing/fail.
    # stdout/stderr may name keys; never treat as values. Truncate one line.
    if proc.returncode == 0:
        return Observation(
            "secretspec",
            "check",
            "ok",
            "sudo-secretspec check: required credentials present (no values read)",
        )
    err = (proc.stderr or proc.stdout or "").strip().splitlines()
    detail = err[0][:200] if err else f"exit {proc.returncode}"
    return Observation(
        "secretspec",
        "check",
        "missing",
        f"sudo-secretspec check failed: {detail}",
    )


def save_keys_state(
    path: Path,
    *,
    observations: list[Observation],
) -> Path:
    """Write verify/presence outcomes atomically. No values and no hashes."""
    keys: dict[str, Any] = {}
    for o in observations:
        if o.kind != "key":
            continue
        keys[o.id] = {
            "status": o.status,
            "detail": o.detail,
        }
    check = next((o for o in observations if o.kind == "secretspec"), None)
    out = {
        "schema_version": KEYS_STATE_SCHEMA_VERSION,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "secretspec_check": (
            {"status": check.status, "detail": check.detail} if check else None
        ),
        "keys": keys,
    }
    _atomic_write_json(path, out)
    return path


def load_keys_plan_cache(path: Path) -> tuple[dict[str, Any], str]:
    """Read bounded nonsecret outcome metadata; never expose parse/error text."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return {}, "invalid"
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            return {}, "invalid"
        data = json.loads(raw)
        if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
                or data.get("schema_version") != KEYS_STATE_SCHEMA_VERSION
                or not isinstance(data.get("keys"), dict)):
            return {}, "invalid"
        return data, "loaded"
    except FileNotFoundError:
        return {}, "missing"
    except (OSError, ValueError, UnicodeError, RecursionError):
        return {}, "invalid"


def keys_plan(catalog: Catalog, *, cache: Mapping[str, Any] | None = None,
              cache_status: str = "missing") -> dict[str, Any]:
    """Pure selected-key worklist from cached outcomes, never current health.

    Ignore cache details and extra fields entirely. Unknown presence and failed
    transport are not evidence a credential needs replacing. No executable argv
    is produced, and every catalog row remains visible, including linkage gaps.
    """
    cache = cache or {}
    timestamp = cache.get("updated_at") if cache_status == "loaded" else None
    valid_timestamp = None
    if isinstance(timestamp, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", timestamp):
        try:
            datetime.datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
            valid_timestamp = timestamp
        except ValueError:
            pass
    outcomes = cache.get("keys")
    if not isinstance(outcomes, dict) or cache_status != "loaded":
        outcomes = {}
    components = {str(row["id"]): row for row in catalog.components}
    allowed = {"ok", "missing", "invalid", "no-quota", "unreachable", "error", "expiring", "unknown"}
    rows = []
    for key in catalog.keys:
        name = str(key["name"])
        linked = list(key.get("components") or [])
        selected = [cid for cid in linked if cid in components and expected_installed(components[cid])]
        unknown = [cid for cid in linked if cid not in components]
        gaps = []
        if not linked:
            gaps.append("unlinked-key")
        if unknown:
            gaps.append("unknown-component")
        if not key.get("verify_argv"):
            gaps.append("no-verify-command")
        url = key.get("create_url")
        if not isinstance(url, str) or not re.fullmatch(r"https://[^/\s?#@]+(?:/[^\s]*)?", url):
            url = None
            gaps.append("creation-url-unknown")
        observation = outcomes.get(name)
        status = observation.get("status") if isinstance(observation, dict) else None
        status = status if isinstance(status, str) and status in allowed else "unknown"
        if not selected:
            action = "resolve-coverage" if not linked or unknown else "skip-unchosen"
        elif status in {"missing", "invalid", "no-quota", "expiring"}:
            action = "review-credential"
        elif status in {"unreachable", "error"}:
            action = "retry-verification"
        elif status == "ok":
            action = "none-cached-ok"
        else:
            action = "resolve-coverage"
        rows.append({"name": name, "components": linked, "selected_components": selected,
                     "purposes": [components[cid].get("summary", cid) for cid in selected],
                     "unknown_components": unknown, "create_url": url,
                     "cached_status": status, "action": action, "coverage_gaps": gaps,
                     "execution_authorized": False})
    return {"mode": "cached-plan-only", "cache_status": cache_status if cache_status in {"loaded", "missing", "invalid"} else "invalid",
            "cached_at": valid_timestamp, "freshness": "unverified",
            "current_verification": "unknown", "setup_complete": False,
            "note": "Cached outcomes only; no current verification, credential replacement or execution authorized.",
            "keys": rows}


def keys_observe(
    catalog: Catalog,
    *,
    runner: Runner | None = None,
    timeout_s: float = 30.0,
    keys_state_path: Path | None = None,
) -> tuple[list[Observation], int]:
    """S3b keys path: bulk presence check, then per-key verify probes.

    Lists catalog key/login references, runs ``sudo-secretspec check`` when the
    binary exists, then runs each recorded ``verify_argv`` under
    ``sudo-secretspec run``. Exit 1 when check fails or any verify lands in
    ``VERIFY_FAIL_STATUSES``. Missing ``sudo-secretspec`` is ``unknown``
    (exit 0) so Linux/CI without the boundary stays observant. Never reads or
    prints secret values; outcomes go to ``keys.json``.
    """
    obs: list[Observation] = [
        Observation("catalog", str(catalog.path), "ok", "catalog validated"),
    ]
    for row in catalog.logins:
        obs.append(observe_login(row))
    check = observe_secretspec_check(
        runner=runner,
        timeout_s=timeout_s,
        cwd=catalog.root,
    )
    obs.append(check)
    can_run = check.status != "unknown"
    for row in catalog.keys:
        raw_argv = row.get("verify_argv")
        if can_run and isinstance(raw_argv, list) and raw_argv:
            obs.append(
                observe_key_verify(
                    row,
                    root=catalog.root,
                    runner=runner,
                    timeout_s=timeout_s,
                )
            )
        else:
            obs.append(observe_key(row))
    state_path = keys_state_path or default_keys_state_path()
    save_keys_state(state_path, observations=obs)
    rc = 0
    if check.status in ("missing", "error"):
        rc = 1
    for o in obs:
        if o.kind == "key" and o.status in VERIFY_FAIL_STATUSES:
            rc = 1
            break
    return obs, rc


# --- S3b batch collection (W15, 2026-11-12) -------------------------------
# One interactive batch of ``sudo-secretspec set`` calls for the selected-key
# worklist. ade-install never sees, reads, captures or prints a value: ``set``
# inherits this process's terminal stdio, so sudo-secretspec's own no-echo
# prompt takes the value. Non-interactive runs only list key names.

KEYS_COLLECT_EXPIRY_LEAD_DAYS = 14
EXIT_KEYS_COLLECT_NEEDS_TERMINAL = 3
SECRET_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")
_EXPIRING_DETAIL_DATE = re.compile(r"verify expiring (\d{4}-\d{2}-\d{2})")
# Delivery route while no Paseo secure credential store has been probed
# (setup-plan S3b.5 fallback): nothing is copied anywhere; consumers get the
# key from the store at launch, under ``sudo-secretspec run``.
DELIVERY_MODE = "launch-under-sudo-secretspec-run"
_PRESENCE_SNIPPET = "import os, sys; sys.exit(0 if os.environ.get(sys.argv[1]) else 14)"


def secretspec_set_argv(name: str) -> list[str]:
    """``sudo-secretspec set NAME --reason …`` argv; the value is never in argv."""
    return ["sudo-secretspec", "set", name, "--reason", f"ade-install keys-collect {name}"]


def secretspec_presence_argv(name: str) -> list[str]:
    """Presence-only probe under ``run`` for keys that record no verify_argv.

    The child reads the injected variable and exits 0 (set) or 14 (empty); it
    prints nothing, so no value or length reaches ade-install.
    """
    return [
        "sudo-secretspec", "run", "--reason", f"ade-install keys-collect presence {name}",
        "--", sys.executable, "-I", "-c", _PRESENCE_SNIPPET, name,
    ]


def observe_key_presence(
    row: dict[str, Any],
    *,
    root: Path,
    runner: Runner | None = None,
    timeout_s: float = 30.0,
) -> Observation:
    """Presence of one key with no verify probe: ``present`` | ``missing`` | ``unknown``."""
    name = str(row["name"])
    if not SECRET_NAME_RE.fullmatch(name):
        return Observation("key", name, "error", "invalid secret name; not probed")
    run = runner or (lambda a, d: _default_runner(a, d, timeout_s=timeout_s))
    try:
        proc = run(secretspec_presence_argv(name), root)
    except subprocess.TimeoutExpired:
        return Observation("key", name, "unknown", f"presence probe timed out after {timeout_s}s")
    except OSError:
        return Observation("key", name, "unknown", "presence probe could not run")
    if proc.returncode == 0:
        return Observation(
            "key", name, "present",
            "present under sudo-secretspec run; no verify command recorded (no value read)")
    if proc.returncode == VERIFY_EXIT_MISSING:
        return Observation("key", name, "missing", "not set under sudo-secretspec run (no value read)")
    return Observation(
        "key", name, "unknown",
        f"presence probe inconclusive (exit {proc.returncode}; no value read)")


def keys_collect_reason(status: str, detail: str, *, today: date | None = None) -> str | None:
    """Why a key belongs in the collection batch, or ``None`` when it does not.

    Missing, invalid and no-quota keys always rejoin. An expiring key rejoins
    when its date is within ``KEYS_COLLECT_EXPIRY_LEAD_DAYS`` (or past), or when
    the probe reported expiry without a date; a later date waits.
    """
    if status in ("missing", "invalid", "no-quota"):
        return status
    if status != "expiring":
        return None
    found = _EXPIRING_DETAIL_DATE.search(detail or "")
    if not found:
        return "expiring (date unknown)"
    try:
        due = date.fromisoformat(found.group(1))
    except ValueError:
        return "expiring (date unknown)"
    left = (due - (today or date.today())).days
    if left > KEYS_COLLECT_EXPIRY_LEAD_DAYS:
        return None
    return f"expiring {due.isoformat()}" if left >= 0 else f"expired {due.isoformat()}"


def keys_collect_worklist(
    catalog: Catalog,
    observations: list[Observation],
    *,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """Selected keys needing a (new) value, from fresh observations.

    Reuses ``keys_plan`` for selection (components chosen, linkage) so a key
    nobody selected never enters the batch. Rows carry names, purposes, the
    creation URL and the consumers (selected components) that receive the key.
    """
    state = {o.id: {"status": o.status} for o in observations if o.kind == "key"}
    details = {o.id: o.detail for o in observations if o.kind == "key"}
    plan_rows = keys_plan(
        catalog,
        cache={"updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "keys": state},
        cache_status="loaded",
    )["keys"]
    by_name = {str(r["name"]): r for r in catalog.keys}
    work: list[dict[str, Any]] = []
    for row in plan_rows:
        if row["action"] != "review-credential":
            continue
        name = row["name"]
        reason = keys_collect_reason(row["cached_status"], details.get(name, ""), today=today)
        if reason is None:
            continue
        work.append({
            "name": name,
            "reason": reason,
            "purposes": row["purposes"],
            "create_url": row["create_url"],
            "consumers": row["selected_components"],
            "delivery": DELIVERY_MODE,
            "verifiable": bool(by_name[name].get("verify_argv")),
        })
    return work


def _inherited_stdio_runner(argv: list[str], cwd: Path) -> int:
    """Run ``argv`` on this process's own terminal: no pipes, no capture.

    stdin/stdout/stderr are deliberately not passed, so ``sudo-secretspec set``
    prompts on the real terminal and the value never touches ade-install.
    """
    return subprocess.run(argv, cwd=cwd, check=False).returncode


_CHOICE_WORDS = {
    "": "", "e": "e", "enter": "e", "s": "s", "skip": "s", "a": "a", "all": "a",
    "r": "r", "retry": "r", "y": "y", "yes": "y", "n": "n", "no": "n",
}


def _printable(text: object) -> str:
    """Catalog-derived text for the terminal: control and escape characters become ``?``."""
    return "".join(
        "?" if (ord(c) < 32 or 0x7F <= ord(c) <= 0x9F) else c for c in str(text))


def _ask_choice(
    ask: Callable[[str], str],
    prompt: str,
    allowed: str,
    default: str,
    warn: Callable[[str], None] = lambda _m: None,
) -> str:
    """One-letter choice from exact tokens only; EOF, interrupt or junk x3 means ``a``.

    Anything that is not an exact token (a pasted key, say) is discarded
    unread and never echoed, and its first letter is never acted on. The
    default ``ask`` is ``getpass`` (no echo), so a value pasted by mistake does
    not reach the scrollback either.
    """
    for _ in range(3):
        try:
            raw = ask(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return "a"
        choice = _CHOICE_WORDS.get(raw) if len(raw) <= 6 else None
        if choice == "":
            return default
        if choice and choice in allowed:
            return choice
        warn("  not a choice: input discarded unread (type a secret only at "
             "sudo-secretspec's own hidden prompt)")
    return "a"


_ANSI_SGR = re.compile(r"\x1b\[[0-9;]*m")
# Allowlist, from secretspec's own source (secrets.rs ``check`` output): a missing
# required secret is exactly ``✗ NAME - description (required)`` (or
# ``✗ NAME (required)`` with no description); found is ``✓``, optional/default
# ``○``. Anything else never counts. Matching is linear (no regex over the tail),
# lines split on ``\n`` only (not U+2028/U+0085), and the matched count must equal
# the ``Summary: N found, M missing`` footer or nothing counts (a stray
# ``✗ … (required)`` line inside a description makes the counts disagree).
_CHECK_MISSING_ENTRY = re.compile(r"^\s*\u2717\s+([A-Z][A-Z0-9_]*)(?:\s+-\s.*)?$")
_CHECK_SUMMARY = re.compile(r"^Summary: \d+ found, (\d+) missing\b")


def check_reported_missing(text: str) -> set[str]:
    """Names ``sudo-secretspec check`` itself marks missing and required; nothing is printed.

    Empty (fail safe: the caller reports unconfirmed, rc 1) when the Summary
    footer is absent or its missing count disagrees with the matched entries.
    """
    names: set[str] = set()
    expected: int | None = None
    for line in _ANSI_SGR.sub("", text).split("\n"):
        line = line.rstrip()
        summary = _CHECK_SUMMARY.match(line.lstrip())
        if summary:
            expected = int(summary.group(1))
            continue
        if line.endswith(" (required)"):
            entry = _CHECK_MISSING_ENTRY.match(line[: -len(" (required)")])
            if entry:
                names.add(entry.group(1))
    return names if expected is not None and expected == len(names) else set()


def _devnull_stdin_runner(timeout_s: float) -> Runner:
    """Captured probe runner with stdin closed, so a probe can never prompt on the tty."""
    def run(argv: list[str], cwd: Path) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(  # noqa: S603 - argv list only, never shell
            argv, cwd=str(cwd), capture_output=True, text=True, check=False, shell=False,
            timeout=timeout_s, stdin=subprocess.DEVNULL)
    return run


def scrub_key_env(catalog: Catalog, environ: Any = None) -> list[str]:
    """Drop catalog key names from the process environment before any probe.

    ``sudo-secretspec run`` hands its child the caller's environment plus the
    store values, so a stale exported ``NAME`` would make a probe pass for a key
    the store lacks. Returns the names removed (names only).
    """
    env = os.environ if environ is None else environ
    removed = []
    for row in catalog.keys:
        name = str(row["name"])
        if name in env:
            del env[name]
            removed.append(name)
    return removed


def keys_collect(
    catalog: Catalog,
    *,
    interactive: bool,
    emit: Callable[[str], None],
    ask: Callable[[str], str] | None = None,
    setter: Callable[[list[str], Path], int] | None = None,
    runner: Runner | None = None,
    timeout_s: float = 30.0,
    keys_state_path: Path | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    """Check, list, then (at a terminal) collect the selected keys in one batch.

    Result ``rc``: 0 nothing left to do, 1 keys skipped/failed/declined/unconfirmed,
    2 sudo-secretspec unavailable, 3 work remains but no terminal (nothing
    prompted, nothing set). Outcomes per key: ok | stored-unverified | skipped
    | failed. Delivery never copies a value: consumers read the key from the
    store at launch under ``sudo-secretspec run`` (``DELIVERY_MODE``). Choices
    are read with ``getpass`` (no echo) unless ``ask`` is injected.
    """
    if ask is None:
        import getpass  # noqa: PLC0415
        ask = getpass.getpass
    state_path = keys_state_path or default_keys_state_path()
    check_text: list[str] = []
    base_runner = runner or _devnull_stdin_runner(timeout_s)

    def recording_runner(argv: list[str], cwd: Path) -> "subprocess.CompletedProcess[str]":
        proc = base_runner(argv, cwd)
        if list(argv) == SECRETSPEC_CHECK_ARGV:
            check_text.append(f"{proc.stdout or ''}\n{proc.stderr or ''}")  # matched, never printed
        return proc

    obs, _rc = keys_observe(
        catalog, runner=recording_runner, timeout_s=timeout_s, keys_state_path=state_path)
    check = next((o for o in obs if o.kind == "secretspec"), None)
    if check is None or check.status == "unknown":
        emit("ade-install keys-collect: sudo-secretspec not on PATH; nothing collected")
        return {"rc": 2, "worklist": [], "results": [], "interactive": interactive}
    by_name = {str(r["name"]): r for r in catalog.keys}
    # Keys with no verify probe are invisible to ``keys``; settle presence here.
    obs = [
        observe_key_presence(by_name[o.id], root=catalog.root, runner=recording_runner,
                             timeout_s=timeout_s)
        if o.kind == "key" and o.status == "unknown" and o.id in by_name
        and not by_name[o.id].get("verify_argv") else o
        for o in obs
    ]
    check_failed = check.status in ("missing", "error")
    if check_failed:
        # ``run`` refuses to start while a required secret is unset, so every
        # probe above is inconclusive. Take the key names ``check`` itself
        # reports (names matched, nothing printed from its output).
        reported = check_reported_missing("\n".join(check_text)) & set(by_name)
        obs = [
            Observation("key", o.id, "missing", "reported missing by sudo-secretspec check (no value read)")
            if o.kind == "key" and o.id in reported and o.status in ("unknown", "error") else o
            for o in obs
        ]
    work = keys_collect_worklist(catalog, obs, today=today)
    if not work:
        save_keys_state(state_path, observations=obs)
        if check_failed:
            emit("ade-install keys-collect: sudo-secretspec check failed but names no selected key; "
                 "probes cannot run, so key health is unconfirmed (nothing collected)")
            return {"rc": 1, "worklist": [], "results": [], "interactive": interactive}
        emit("ade-install keys-collect: no selected key is missing, failing or expiring")
        return {"rc": 0, "worklist": [], "results": [], "interactive": interactive}
    emit(f"ade-install keys-collect: {len(work)} selected key(s) need a value (names only; no values read)")
    for item in work:
        emit(f"  {_printable(item['name'])}: {_printable(item['reason'])}")
        emit(f"    used by: {_printable(', '.join(item['consumers']) or 'UNKNOWN')}; "
             f"purposes: {_printable('; '.join(item['purposes']) or 'UNKNOWN')}")
        emit(f"    create at: {_printable(item['create_url'] or 'UNKNOWN')}; verify: "
             f"{'yes' if item['verifiable'] else 'presence only'}")
    if not interactive:
        save_keys_state(state_path, observations=obs)
        emit("ade-install keys-collect: no terminal; not prompting and nothing set. "
             "Run `just keys-collect` at a terminal.")
        return {"rc": EXIT_KEYS_COLLECT_NEEDS_TERMINAL, "worklist": work, "results": [],
                "interactive": False}
    run_set = setter or _inherited_stdio_runner
    results: list[dict[str, Any]] = []
    enter_prompt = "Press Enter to run sudo-secretspec set (it prompts for the value itself), [s]kip, skip [a]ll: "

    def finish(item: dict[str, Any], outcome: str, detail: str) -> None:
        results.append({"name": item["name"], "outcome": outcome, "detail": detail,
                        "consumers": item["consumers"],
                        "delivery": DELIVERY_MODE if outcome in ("ok", "stored-unverified") else None})

    def choose(prompt: str, allowed: str, default: str) -> str:
        return _ask_choice(ask, prompt, allowed, default, warn=emit)

    if choose(f"Enter these {len(work)} key(s) now, one at a time? [y/N] ", "yn", "n") != "y":
        for item in work:
            finish(item, "skipped", "declined at the batch prompt")
    else:
        skip_all = False
        for index, item in enumerate(work):
            name = item["name"]
            if skip_all:
                finish(item, "skipped", "skip all")
                continue
            if not SECRET_NAME_RE.fullmatch(name):
                finish(item, "failed", "invalid secret name; set not attempted")
                continue
            emit(f"[{index + 1}/{len(work)}] {name}: {_printable(item['reason'])}; used by "
                 f"{_printable(', '.join(item['consumers']) or 'UNKNOWN')}; "
                 f"create at {_printable(item['create_url'] or 'UNKNOWN')}")
            prompt = enter_prompt
            stored = False
            try:
                while True:
                    choice = choose(prompt, "esa", "e")
                    if choice in ("s", "a"):
                        skip_all = skip_all or choice == "a"
                        finish(item, "skipped", "skip all" if choice == "a" else "skipped")
                        break
                    try:
                        set_rc = run_set(secretspec_set_argv(name), catalog.root)
                    except OSError:
                        set_rc = 127
                    if set_rc != 0:
                        # An undeclared name fails here; declaring it is a separate,
                        # explicit `sudo-secretspec add`, never done silently.
                        emit(f"  {name}: sudo-secretspec set exited {set_rc}")
                        follow = choose(
                            "If the name is undeclared, declare it with `sudo-secretspec add` first. "
                            "[r]etry, [s]kip, skip [a]ll: ", "rsa", "s")
                        if follow == "r":
                            prompt = enter_prompt
                            continue
                        skip_all = skip_all or follow == "a"
                        finish(item, "failed", f"sudo-secretspec set exited {set_rc}")
                        break
                    stored = True
                    row = by_name[name]
                    if row.get("verify_argv"):
                        post = observe_key_verify(row, root=catalog.root, runner=recording_runner, timeout_s=timeout_s)
                    else:
                        post = observe_key_presence(row, root=catalog.root, runner=recording_runner, timeout_s=timeout_s)
                    obs = [post if (o.kind == "key" and o.id == name) else o for o in obs]
                    reason = keys_collect_reason(post.status, post.detail, today=today)
                    if reason is None and post.status in ("ok", "present", "expiring"):
                        # "expiring" with no reason: a valid replacement whose expiry is beyond the window.
                        finish(item, "ok", post.detail)
                        emit(f"  {name}: {post.status}; consumers read it at launch from sudo-secretspec "
                             f"({DELIVERY_MODE}); nothing copied")
                        break
                    if reason is None:
                        # unreachable / error / unknown: stored, but this run cannot confirm it.
                        finish(item, "stored-unverified", post.detail)
                        emit(f"  {name}: stored; verification inconclusive ({post.status})")
                        break
                    emit(f"  {name}: stored but {reason}")
                    follow = choose(f"{name} is still {reason} - [r]etry, [s]kip, skip [a]ll: ", "rsa", "s")
                    if follow == "r":
                        stored = False
                        prompt = enter_prompt
                        continue
                    skip_all = skip_all or follow == "a"
                    finish(item, "failed", f"stored but {reason}")
                    break
            except KeyboardInterrupt:
                skip_all = True
                if stored:
                    finish(item, "stored-unverified", "interrupted after set, before verification")
                else:
                    finish(item, "failed", "interrupted during set")
    # `sudo-secretspec run` refuses while ANY required secret is unset, so a key
    # verified early in a multi-key batch may only be inconclusive because a later
    # key was still missing. Re-verify those once now that the batch is done.
    for r in results:
        if r["outcome"] != "stored-unverified" or r["detail"].startswith("interrupted"):
            continue
        row = by_name.get(r["name"])
        if row is None:
            continue
        try:
            if row.get("verify_argv"):
                post = observe_key_verify(row, root=catalog.root, runner=recording_runner, timeout_s=timeout_s)
            else:
                post = observe_key_presence(row, root=catalog.root, runner=recording_runner, timeout_s=timeout_s)
        except KeyboardInterrupt:
            break
        obs = [post if (o.kind == "key" and o.id == r["name"]) else o for o in obs]
        reason = keys_collect_reason(post.status, post.detail, today=today)
        if reason is None and post.status in ("ok", "present", "expiring"):
            r.update(outcome="ok", detail=post.detail, delivery=DELIVERY_MODE)
            emit(f"  {_printable(r['name'])}: confirmed after the batch ({post.status})")
        elif reason is not None:
            r.update(outcome="failed", detail=f"stored but {reason}", delivery=None)
        else:
            r["detail"] = post.detail
    save_keys_state(state_path, observations=obs)
    emit("ade-install keys-collect: summary")
    for r in results:
        emit(f"  {r['outcome']:17} {_printable(r['name'])}: {_printable(r['detail'])}")
    bad = [r for r in results if r["outcome"] != "ok"]
    return {"rc": 1 if bad else 0, "worklist": work, "results": results, "interactive": True}


def default_pi_pool_acceptance_path(root: Path) -> Path:
    return root / "config" / "pi-pool-acceptance.toml"


def observe_pi_pools(
    *,
    root: Path,
    acceptance_path: Path | None = None,
) -> Observation | None:
    """Advisory Pi pool acceptance check via ``ade-pi-pools`` (queue Carried #36).

    When ``config/pi-pool-acceptance.toml`` is under ``root``, report ``warn`` for
    every pool still ``accepted = false`` (or missing for a routing Pi service).
    Accepted pools (Cursor / Z.ai on the shipped file) stay quiet: they are not
    named in a warn detail. A fully-accepted file is ``ok``.

    Observe-only: never writes ``accepted=true`` and never mutates the file.
    Advisory: a ``warn`` does not fail doctor (exit stays 0 from this check).
    Returns None when the acceptance file is absent (fixture catalogs).
    """
    path = acceptance_path if acceptance_path is not None else default_pi_pool_acceptance_path(root)
    if not path.is_file():
        return None
    # Lazy import: route_agent is heavy; skip when the file is absent.
    import ade_pi_pools as pools  # noqa: PLC0415

    try:
        rows = pools.status_rows(path)
    except (OSError, ValueError, UnicodeDecodeError) as e:  # TOMLDecodeError ⊂ ValueError
        return Observation(
            "pools", "ade-pi-pools", "error",
            f"pi-pool-acceptance unreadable ({path}): {e}",
        )
    unaccepted = [r["pool"] for r in rows if not r["accepted"]]
    if unaccepted:
        return Observation(
            "pools", "ade-pi-pools", "warn",
            "UNACCEPTED pool(s): " + ", ".join(unaccepted)
            + f" (flip accepted=true in {path} after operator acceptance; "
            "docs/pi-defaults.md B4; doctor never writes accepted=true)",
        )
    return Observation(
        "pools", "ade-pi-pools", "ok",
        f"every listed Pi pool is accepted ({path})",
    )


def observe_codex_doc_budget(*, home: Path | None = None) -> Observation | None:
    """Codex instruction-budget drift (docs/codex-doc-budget.md); read-only.

    ``missing`` when ``project_doc_max_bytes`` is absent or below the target (the daily
    updater unit ``55-codex-doc-budget`` or ``ade-codex-doc-budget fix`` repairs it),
    ``error`` for an unreadable/malformed ``config.toml``, ``ok`` otherwise. ``None``
    when the host has no Codex home. ``home`` is the user's home (tests pass a temp one);
    ``None`` reads ``$CODEX_HOME`` or ``~/.codex``.
    """
    import ade_codex_doc_budget as budget  # noqa: PLC0415

    codex_dir = (home / ".codex") if home is not None else budget.codex_home()
    try:
        report = budget.check(codex_dir, scan=False)
    except budget.BudgetError as e:
        return Observation("settings", "codex-doc-budget", "error", str(e))
    if report["status"] == "not-installed":
        return None
    detail = (
        f"{budget.KEY}={report['limit']} ({'set' if report['key_present'] else 'key absent, Codex default'}), "
        f"target {report['target']}, largest combined {report.get('largest_combined', 0)} bytes"
    )
    if report["status"] == "below":
        return Observation(
            "settings", "codex-doc-budget", "missing",
            detail + "; fix: bin/ade-codex-doc-budget fix (the daily updater does this)",
        )
    return Observation("settings", "codex-doc-budget", "ok", detail)


def observe_client_wiring(
    *,
    root: Path,
    home: Path | None = None,
    roster_path: Path | None = None,
    runner: Callable[..., Any] | None = None,
) -> list[Observation]:
    """Advisory check that every current TUI has the shared MCP servers and skills.

    TUI roster: the ``targets`` table of ``bin/skill-everywhere``. MCP registry:
    ``config/mcp-registry.toml``. Skills: ``skill-everywhere --check --all`` (read-only).
    Both roster and script absent (fixture catalogs) returns ``[]``; exactly one of them is an error. Statuses: ok, warn
    (a gap, with the exact fix in the detail, never run), unknown (TUI with no
    readable MCP config / not installed; never fails), error (unreadable roster or
    client config). Observe-only: never edits a client config (order 11).
    """
    import ade_client_wiring as cw  # noqa: PLC0415

    rows = cw.observe(root, home=home, roster_path=roster_path, runner=runner)
    return [Observation(kind, rid, status, detail) for kind, rid, status, detail in rows]


def observe_pi_extension_paths(*, home: Path | None = None) -> Observation | None:
    """Check explicit absolute user extension paths without loading code or keys.

    Pi silently skips missing paths. Package sources, relative paths, globs and
    enable/disable patterns belong to Pi's resolver and are not checked here.
    """
    home = home if home is not None else Path.home()
    path = home / ".pi" / "agent" / "settings.json"
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError):
        return Observation("settings", "pi-extension-paths", "error", "Pi settings unreadable")
    try:
        settings = json.loads(raw)
        extensions = settings.get("extensions", [])
        if not isinstance(extensions, list) or any(not isinstance(p, str) for p in extensions):
            raise ValueError("extensions must be a list of strings")
    except (ValueError, AttributeError):
        return Observation("settings", "pi-extension-paths", "error", "Invalid Pi settings or extensions list")
    missing = []
    for entry in extensions:
        if any(c in entry for c in "*?[]{}"):
            continue
        target = home / entry[2:] if entry.startswith("~/") else Path(entry)
        if target.is_absolute() and not target.exists():
            missing.append(entry)
    if missing:
        return Observation(
            "settings", "pi-extension-paths", "missing",
            "Missing Pi extension path(s): " + ", ".join(missing)
            + "; reinstall from a durable checkout, never a disposable worktree (docs/pi-services.md)",
        )
    return Observation("settings", "pi-extension-paths", "ok", "Explicit absolute Pi extension paths exist")


def doctor(
    catalog: Catalog,
    *,
    component_ids: list[str] | None = None,
    runner: Runner | None = None,
    probe_timeout_s: float = 15.0,
    settings_path: Path | None = None,
    jobs_live: Mapping[str, Any] | None = None,
    skip_jobs: bool = False,
    credential_bak: Observation | None = None,
    skip_credential_bak: bool = False,
    pi_pool_acceptance_path: Path | None = None,
    hermes_choice: dict[str, Any] | None = None,
    hermes_choice_state_dir: Path | None = None,
    hermes_home: Path | None = None,
    install_state_dir: Path | None = None,
    wiring_home: Path | None = None,
    skill_check_runner: Callable[..., Any] | None = None,
    paseo_plugins_manifest_path: Path | None = None,
    host_name: str | None = None,
) -> tuple[list[Observation], int]:
    """Observe-only doctor. Exit 1 if any expected component/settings/job drifts
    (including ``paseo_plugin`` missing/disabled when expected), or credential-bak
    WARN/FAIL fires; never repairs, installs, enables, or unloads; never deletes
    the vault; never mutates ``~/.claude/settings.json``.

    With component_ids, validate the full selection before probes and check only
    those components. Unchosen components never probe, including Paseo plugins.
    Skip keys, logins, settings, jobs, credential-bak and pool advisories; success
    describes this selection only. None retains the full doctor behavior.

    Hard deps (including ``graft`` via ``graft --version``) fail the command when
    missing/error. Unchosen ``paseo_plugin`` rows still print missing/disabled
    without failing. The Pi pool advisory (``ade-pi-pools``) may ``warn`` on
    UNACCEPTED pools without changing the exit code; it never writes acceptance.

    With ``install_state_dir`` (full scope only) it also reports W18 crash leftovers
    there (``install-state`` rows; orphaned/corrupt fail the exit code) and never
    repairs them.
    """
    # Validate the entire selection before any probe. None keeps the original
    # full-installation check; an explicit selection checks components only.
    components = catalog.components
    if component_ids is not None:
        if not component_ids:
            raise InstallError("doctor component selection must not be empty")
        unknown = set(component_ids) - {row["id"] for row in components}
        if unknown:
            raise InstallError("unknown doctor component id(s): " + ", ".join(sorted(unknown)))
        components = [row for row in components if row["id"] in component_ids]
    obs: list[Observation] = [
        Observation("catalog", str(catalog.path), "ok", "catalog validated"),
    ]
    selecting_hermes = any(row["id"] == "hermes" for row in components)
    if hermes_choice is None and selecting_hermes:
        hermes_choice = load_hermes_choice(hermes_choice_state_dir)
    hermes_record = hermes_choice or None
    effective = catalog_with_hermes_choice(catalog, hermes_record)
    selected_ids = {row["id"] for row in components}
    components = [row for row in effective.components if row["id"] in selected_ids]

    hard_missing = 0
    for row in components:
        if str(row["id"]) == "hermes" and hermes_record is not None and not hermes_choice_effective(row, hermes_record):
            obs.append(Observation(
                "component", "hermes", "unchosen",
                f"Hermes choice recorded as {hermes_record.get('choice')}; no probe",
            ))
            continue
        if component_ids is not None and not expected_on_host(row):
            status = "never" if row["class"] == "never" else "unchosen"
            obs.append(Observation(
                "component", str(row["id"]), status,
                f"not selected for installation ({not_expected_reason(row)}); no probe",
            ))
            continue
        o = observe_component(
            row,
            root=catalog.root,
            runner=runner,
            probe_timeout_s=probe_timeout_s,
        )
        obs.append(o)
        # Unchosen paseo_plugin rows still report missing/disabled for visibility,
        # but only expected components fail the doctor exit code. Never install/enable.
        if expected_on_host(row) and o.status in ("missing", "disabled", "error"):
            hard_missing += 1
        if (
            str(row["id"]) == "hermes"
            and component_ids is not None
            and hermes_choice_effective(row, hermes_record)
            and o.status in ("ok", "warn")
        ):
            for item in observe_hermes_checklist(
                runner=runner, probe_timeout_s=probe_timeout_s, home=hermes_home,
            ):
                obs.append(item)
                if item.status in ("missing", "error"):
                    hard_missing += 1
    if component_ids is not None:
        return obs, (1 if hard_missing else 0)
    for row in catalog.keys:
        obs.append(observe_key(row))
    for row in catalog.logins:
        obs.append(observe_login(row))
    nudge = observe_context_size_nudge(root=catalog.root, settings_path=settings_path)
    if nudge is not None:
        obs.append(nudge)
        if nudge.status in ("missing", "error"):
            hard_missing += 1
    if not skip_jobs and (catalog.jobs or catalog.retired_jobs):
        # Lazy import: ade_sched is optional at catalog-check time; doctor needs live probes.
        import ade_sched as sched  # noqa: WPS433

        live = jobs_live
        if live is None:
            live = sched.scan_live(paseo_run=_paseo_runner(runner, catalog.root))
        drift_rows = sched.diff_jobs(
            catalog.jobs,
            catalog.retired_jobs,
            live,
            unload=False,  # S4b: never unload; foreign owners always report-only
        )
        for row in drift_rows:
            kind = "retired-job" if row.category == "retired" else "job"
            obs.append(Observation(kind, row.name, row.status, row.detail))
            if row.fail:
                hard_missing += 1
    if not skip_credential_bak:
        bak_obs = (
            credential_bak
            if credential_bak is not None
            else observe_credential_bak()
        )
        obs.append(bak_obs)
        # WARN approaching + FAIL past (and warn itself fails the doctor run).
        if bak_obs.status in ("warn", "error", "missing"):
            hard_missing += 1
    if install_state_dir is not None:
        # W18: orphaned in-progress ledger entries, stale lock holders and
        # half-written temp files. Observe-only; repair is `ade-install recover --yes`.
        import ade_install_recovery as recovery  # noqa: WPS433

        state_obs = recovery.observations(install_state_dir)
        obs.extend(state_obs)
        hard_missing += recovery.failing(state_obs)
    pools_obs = observe_pi_pools(
        root=catalog.root,
        acceptance_path=pi_pool_acceptance_path,
    )
    if pools_obs is not None:
        obs.append(pools_obs)
        # Advisory warn stays exit 0; only a broken acceptance file fails doctor.
        if pools_obs.status == "error":
            hard_missing += 1
    codex_budget = observe_codex_doc_budget(home=wiring_home)
    if codex_budget is not None:
        obs.append(codex_budget)
        if codex_budget.status in ("missing", "error"):
            hard_missing += 1
    obs.extend(observe_progress_integration(
        catalog.root, runner=runner, probe_timeout_s=probe_timeout_s,
    ))
    for plugin_obs in observe_stale_checkout_plugins(
        catalog.root, runner=runner, probe_timeout_s=probe_timeout_s,
    ):
        obs.append(plugin_obs)
        # Advisory warn stays exit 0; a plugin left disabled by ade-update (error) fails doctor.
        if plugin_obs.status == "error":
            hard_missing += 1
    for plugin_obs in observe_paseo_plugin_inventory(
        catalog.root,
        manifest_path=paseo_plugins_manifest_path,
        host=host_name,
        runner=runner,
        probe_timeout_s=probe_timeout_s,
    ):
        obs.append(plugin_obs)
        if plugin_obs.status in ("missing", "disabled", "error"):
            hard_missing += 1
    pi_paths = observe_pi_extension_paths(home=wiring_home)
    if pi_paths is not None:
        obs.append(pi_paths)
        if pi_paths.status in ("missing", "error"):
            hard_missing += 1
    # TUI wiring (MCP registrations + skill links): gaps are advisory warn (exit 0);
    # only a broken roster or unreadable client config fails doctor.
    for wire_obs in observe_client_wiring(
        root=catalog.root, home=wiring_home, runner=skill_check_runner,
    ):
        obs.append(wire_obs)
        if wire_obs.status == "error":
            hard_missing += 1
    return obs, (1 if hard_missing else 0)


def _paseo_runner(
    runner: Runner | None,
    root: Path,
) -> Callable[[list[str]], "subprocess.CompletedProcess[str]"] | None:
    if runner is None:
        return None

    def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
        return runner(argv, root)

    return _run


def expand_argv(
    argv: list[str],
    *,
    root: Path,
    prefix: Path | None = None,
) -> list[str]:
    """Expand {bin}/{root}/{home}/{prefix} tokens; refuse unknown braces."""
    root = root.resolve()
    prefix = (prefix or default_prefix()).expanduser().resolve()
    mapping = {
        "{bin}": str(root / "bin"),
        "{root}": str(root),
        "{home}": str(Path.home()),
        "{prefix}": str(prefix),
    }
    out: list[str] = []
    for part in argv:
        expanded = part
        for token, value in mapping.items():
            expanded = expanded.replace(token, value)
        if "{" in expanded or "}" in expanded:
            raise InstallError(
                f"install_argv part {part!r} still contains braces after known token expansion"
            )
        out.append(expanded)
    return out


def linux_distro_family(os_release: Path | None = None) -> str | None:
    """Return ``arch`` on Arch/Omarchy Linux hosts (from ``/etc/os-release`` or ``/usr/lib/os-release``), else ``None``."""
    candidates = [os_release] if os_release is not None else [Path("/etc/os-release"), Path("/usr/lib/os-release")]
    raw = ""
    for path in candidates:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read(8192)
            break
        except OSError:
            continue
    if not raw:
        return None
    tokens: set[str] = set()
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key not in ("ID", "ID_LIKE"):
            continue
        cleaned = value.strip().strip('"').strip("'").lower()
        tokens.update(cleaned.split())
    if tokens & {"arch", "archlinux", "omarchy"}:
        return "arch"
    return None


def pick_system_argv(
    row: dict[str, Any],
    *,
    system: str | None = None,
    distro_family: str | None = None,
) -> list[str] | None:
    """Choose platform system recipe: Darwin prefers ``system_argv_darwin``, Arch/Omarchy Linux prefers ``system_argv_arch``, else ``system_argv``."""
    sysname = (system or platform.system()).lower()
    if sysname == "darwin":
        darwin = row.get("system_argv_darwin")
        if isinstance(darwin, list) and darwin:
            return list(darwin)
    elif sysname == "linux":
        family = distro_family.lower() if isinstance(distro_family, str) else linux_distro_family()
        if family == "arch":
            arch_argv = row.get("system_argv_arch")
            if isinstance(arch_argv, list) and arch_argv:
                return list(arch_argv)
    generic = row.get("system_argv")
    if isinstance(generic, list) and generic:
        return list(generic)
    return None


def plan(catalog: Catalog) -> list[dict[str, Any]]:
    """Print-only reconciliation plan: what would be required next; does not install."""
    steps: list[dict[str, Any]] = []
    for row in catalog.components:
        cid = row["id"]
        if not expected_on_host(row):
            steps.append({
                "id": cid,
                "action": "skip",
                "reason": not_expected_reason(row),
            })
            continue
        if row.get("needs_system"):
            sys_argv = pick_system_argv(row)
            if sys_argv:
                reason = (
                    "needs_system=true; ade-install apply --system --dry-run / "
                    "--print-system-argv shows system_argv; live needs "
                    "--yes --system --apply-system"
                )
                resolved = None
                try:
                    resolved = expand_argv(sys_argv, root=catalog.root)
                    reason = reason + "; argv=" + " ".join(
                        shlex.quote(a) for a in resolved
                    )
                except InstallError as e:
                    reason = f"{reason}; system_argv invalid: {e}"
                steps.append({
                    "id": cid,
                    "action": "needs-system",
                    "reason": reason,
                    "needs_system": True,
                    **({"argv": resolved} if resolved else {}),
                })
                continue
            # No platform system_argv (e.g. Linux sudo-secretspec): fall through
            # to install_argv when a user-scoped multi-step helper is recorded.
            if not (isinstance(row.get("install_argv"), list) and row.get("install_argv")):
                steps.append({
                    "id": cid,
                    "action": "needs-system",
                    "reason": (
                        "needs_system=true; no system_argv for this platform and "
                        "no install_argv helper recorded"
                    ),
                    "needs_system": True,
                })
                continue
        argv = row.get("install_argv")
        if isinstance(argv, list) and argv:
            try:
                resolved = expand_argv(argv, root=catalog.root)
            except InstallError as e:
                steps.append({
                    "id": cid,
                    "action": "blocked",
                    "reason": str(e),
                })
                continue
            helper_note = (
                "no system_argv on this platform; ade-install apply --yes runs "
                "install_argv helper (not system package argv); default is --dry-run"
                if row.get("needs_system")
                else "ade-install apply --yes runs install_argv; default is --dry-run"
            )
            steps.append({
                "id": cid,
                "action": "would-install",
                "reason": " ".join(shlex.quote(a) for a in resolved),
                "argv": resolved,
                "needs_system": bool(row.get("needs_system")),
                "note": helper_note,
            })
            continue
        install = row.get("install") or UNKNOWN
        if install == UNKNOWN:
            steps.append({
                "id": cid,
                "action": "blocked",
                "reason": "install_argv missing and install UNKNOWN; record argv before apply",
            })
        else:
            steps.append({
                "id": cid,
                "action": "blocked",
                "reason": (
                    f"install text recorded ({install!r}) but install_argv missing; "
                    "apply only executes argv lists"
                ),
            })
    for row in catalog.keys:
        steps.append({
            "id": row["name"],
            "action": "key-reference",
            "reason": "name only; unmanaged probe phase not started",
        })
    return steps


UPDATES_STATE_SCHEMA_VERSION = 1
# Observation statuses that count as a broken component after an update.
DOCTOR_FAIL_STATUSES = ("missing", "disabled", "error")


def apply_updates(
    catalog: Catalog,
    *,
    dry_run: bool = True,
    ids: set[str] | None = None,
    prefix: Path | None = None,
    update_timeout_s: int = 900,
    probe_timeout_s: float = 15.0,
    run: Callable[[list[str]], "subprocess.CompletedProcess[str]"] | None = None,
    doctor_fn: Callable[..., tuple[list[Observation], int]] | None = None,
    state_path: Path | None = None,
) -> tuple[dict[str, Any], int]:
    """S4: execute each candidate's own ``update_argv`` with evidence.

    Candidates are ``update_plan`` rows whose action is ``candidate`` (chosen
    catalog classes with a recorded ``update_argv``); ``ids`` narrows them and
    unknown ids are an InstallError. ``paseo_plugin`` rows stay owner-managed
    and are never executed. Evidence: before each run the component is observed
    (probe_argv / PATH presence, same as doctor); a clearly missing binary is
    skipped (the fix path is ``apply``, not update). ``dry_run`` (the default)
    runs nothing and writes no state. With ``dry_run=False`` every candidate is
    updated, a scoped doctor then validates exactly the updated ids, each
    doctor-failing component gets ONE update retry and is then reported
    (never rolled back), and the outcome evidence is written atomically to
    ``state_path`` (default ``<state_dir>/updates.json``). Exit 0 when every
    updated component ends healthy; 1 when any update command failed or any
    updated component still fails doctor after its retry. Ownership, root
    effects and platform compatibility stay unknown: only catalog-selected
    user-scope ``update_argv`` runs; ``system_argv`` is never touched here.
    """
    if run is None:
        def run(argv: list[str]) -> "subprocess.CompletedProcess[str]":  # noqa: F811
            return subprocess.run(  # noqa: S603 — argv list only
                argv, capture_output=True, text=True, check=False,
                timeout=update_timeout_s,
            )
    if doctor_fn is None:
        def doctor_fn(catalog: Catalog, **kwargs: Any) -> tuple[list[Observation], int]:  # noqa: F811
            return doctor(catalog, **kwargs)

    planned = {
        str(step["id"]): step for step in update_plan(catalog, prefix=prefix)
        if step["action"] in ("candidate", "blocked")
    }
    if ids is not None:
        unknown = ids - set(planned)
        if unknown:
            raise InstallError("unknown update component id(s): " + ", ".join(sorted(unknown)))
        planned = {cid: step for cid, step in planned.items() if cid in ids}

    rows_by_id = {row["id"]: row for row in catalog.components}
    report: dict[str, Any] = {
        "schema_version": UPDATES_STATE_SCHEMA_VERSION,
        "mode": "dry-run" if dry_run else "apply",
        "components": [],
        "doctor": {"before_fail": [], "retried": [], "after_fail": []},
    }
    for cid in sorted(planned):
        entry: dict[str, Any] = {"id": cid}
        if planned[cid]["action"] == "blocked":
            entry.update(action="blocked", reason=planned[cid]["reason"])
            report["components"].append(entry)
            continue
        argv = list(planned[cid]["argv"])
        entry["argv"] = argv
        hold = ade_forks.installer_hold(cid)
        if hold:
            entry.update(action="blocked", reason=hold)
            report["components"].append(entry)
            continue
        if not platform_supported(rows_by_id[cid]):
            # observe_component reports "unchosen" for these, which would let the update run.
            entry.update(action="skip-not-installed", reason=not_expected_reason(rows_by_id[cid]))
            report["components"].append(entry)
            continue
        pre = observe_component(
            rows_by_id[cid], root=catalog.root, probe_timeout_s=probe_timeout_s,
        )
        entry["pre"] = {"status": pre.status, "detail": pre.detail}
        if pre.status == "missing":
            entry.update(action="skip-not-installed", reason=pre.detail)
            report["components"].append(entry)
            continue
        if dry_run:
            entry.update(action="would-update", reason="candidate; no command run, no state written")
            report["components"].append(entry)
            continue
        outcome = _run_update_argv(run, cid, argv)
        entry.update(outcome)
        entry["retried"] = False
        report["components"].append(entry)
        if entry["action"] != "updated":
            report["doctor"]["before_fail"].append(cid)

    if dry_run:
        return report, int(any(e["action"] == "blocked" for e in report["components"]))

    updated_ids = [e["id"] for e in report["components"] if e["action"] in ("updated", "update-failed")]
    if updated_ids:
        obs, _drc = doctor_fn(
            catalog, component_ids=updated_ids, probe_timeout_s=probe_timeout_s,
        )
        failing = _doctor_fail_ids(obs)
        report["doctor"]["before_fail"] = sorted(set(report["doctor"]["before_fail"]) | failing)
        if failing:
            report["doctor"]["retried"] = sorted(failing)
            entries_by_id = {e["id"]: e for e in report["components"]}
            for cid in sorted(failing):
                entry = entries_by_id[cid]
                retry_outcome = _run_update_argv(run, cid, entry["argv"])
                entry["retried"] = True
                entry["retry_rc"] = retry_outcome.get("rc")
                if retry_outcome.get("reason"):
                    entry["retry_reason"] = retry_outcome["reason"]
                if retry_outcome.get("stdout_tail"):
                    entry["retry_stdout_tail"] = retry_outcome["stdout_tail"]
                if retry_outcome.get("stderr_tail"):
                    entry["retry_stderr_tail"] = retry_outcome["stderr_tail"]
            obs, _drc = doctor_fn(
                catalog, component_ids=sorted(failing), probe_timeout_s=probe_timeout_s,
            )
            still = _doctor_fail_ids(obs)
        else:
            still = set()
        report["doctor"]["after_fail"] = sorted(still)
        for e in report["components"]:
            if e["action"] in ("updated", "update-failed"):
                e["doctor"] = "fail" if e["id"] in still else "ok"

    failed = [e for e in report["components"] if e["action"] != "skip-not-installed"]
    # rc and retry_rc are None for timeout and exec errors (no process exit).
    # That is a failed update, not success. Only a real exit 0 counts as ok.
    # An unretried row has no retry_rc key; a retry that never produced an exit
    # stores None and must fail.
    bad = [
        e["id"] for e in failed
        if e.get("doctor") == "fail"
        or e.get("action") == "update-failed"
        or e.get("rc") != 0
        or ("retry_rc" in e and e.get("retry_rc") != 0)
    ]
    rc = 1 if bad else 0
    report["exit"] = rc
    report["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    path = state_path or (default_state_dir() / "updates.json")
    _atomic_write_json(path, report)
    report["state_path"] = str(path)
    return report, rc


def _run_update_argv(
    run: Callable[[list[str]], "subprocess.CompletedProcess[str]"],
    cid: str,
    argv: list[str],
) -> dict[str, Any]:
    """Run one component's update argv once; outcome is evidence, never a rollback."""
    hold = ade_forks.installer_hold(cid)
    if hold:
        return {"id": cid, "action": "blocked", "rc": None, "reason": hold}
    entry: dict[str, Any] = {"id": cid, "action": "updated"}
    try:
        proc = run(list(argv))
    except subprocess.TimeoutExpired:
        entry.update(action="update-failed", rc=None, reason=f"update timed out after timeout: {shlex.join(argv)}")
        return entry
    except OSError as e:
        entry.update(action="update-failed", rc=None, reason=f"update exec error: {e}")
        return entry
    entry["rc"] = proc.returncode
    if proc.stdout:
        entry["stdout_tail"] = proc.stdout.strip()[-400:]
    if proc.stderr:
        entry["stderr_tail"] = proc.stderr.strip()[-400:]
    if proc.returncode != 0:
        entry["action"] = "update-failed"
        entry["reason"] = f"update_argv exited {proc.returncode}"
    return entry


def _doctor_fail_ids(obs: list[Observation]) -> set[str]:
    return {
        o.id for o in obs
        if o.kind == "component" and o.status in DOCTOR_FAIL_STATUSES
    }


def update_plan(catalog: Catalog, *, prefix: Path | None = None) -> list[dict[str, Any]]:
    """Describe configured update candidates, without observing or changing state.

    Selection is catalog policy, not evidence of installation, ownership, host
    compatibility or update safety. No commands run; no probes or ledger reads.
    """
    steps: list[dict[str, Any]] = []
    for row in catalog.components:
        step: dict[str, Any] = {
            "id": row["id"],
            "installed": "unknown", "version": "unknown", "activity": "unknown",
            "ownership": "unknown", "root_effects": "unknown",
            "platform_compatibility": "unknown",
            "platforms": list(row.get("platforms") or []),
            "execution_authorized": False,
            "needs_system": bool(row.get("needs_system")),
            # Only the explicit plugin metadata establishes this integration.
            # All other components have no owner-management field in the schema.
            "owner_managed": True if row.get("paseo_plugin") else None,
        }
        if not expected_installed(row):
            step.update(action="skip", reason=f"class={row['class']} chosen={row.get('chosen')}; not selected")
        elif row.get("paseo_plugin"):
            step.update(action="owner-managed", reason="Paseo plugin metadata is observe-only; use its owner's update path")
        elif (hold := ade_forks.installer_hold(str(row["id"]))):
            step.update(action="blocked", reason=hold)
        elif not row.get("update_argv"):
            step.update(action="unconfigured", reason="no update_argv recorded; update prose is not an executable recipe")
        else:
            try:
                argv = expand_argv(list(row["update_argv"]), root=catalog.root, prefix=prefix)
            except InstallError as error:
                step.update(action="blocked", reason=str(error))
            else:
                step.update(action="candidate", argv=argv, reason="configured command only; installation, activity and authority unverified")
        steps.append(step)
    return steps


def bootstrap_just(
    *,
    root: Path,
    prefix: Path | None = None,
    yes: bool = False,
    runner: Callable[[list[str], Path, dict[str, str]], subprocess.CompletedProcess[str]] | None = None,
    find_just: Callable[[], str | None] | None = None,
) -> tuple[dict[str, Any], int]:
    """Acquire missing user-scoped Just explicitly, then run install's preview.

    Python is already running; acquire_python() is the separate Python step.
    Default mode performs PATH/file metadata checks only, never subprocesses.
    """
    root = root.expanduser().resolve()
    prefix = (prefix or default_prefix()).expanduser().resolve()
    report: dict[str, Any] = {
        "mode": "yes" if yes else "dry-run", "status": "dry-run",
        "just_status": "unknown", "setup_complete": False, "root": str(root),
        "note": "only missing Just may be installed; the next install step is preview only; Python acquisition and full setup are not performed",
    }

    def fail(status: str, reason: str) -> tuple[dict[str, Any], int]:
        report.update(status=status, reason=reason)
        return report, 1

    if not (root / "justfile").is_file():
        return fail("invalid-root", "selected root has no justfile; nothing started")
    try:
        found = (find_just or (lambda: shutil.which("just")))()
        destination = prefix / "just"
        # An existing off-PATH file or dangling link must be verified, not replaced.
        present = found is not None or destination.exists() or destination.is_symlink()
    except OSError:
        return fail("unknown", "Just presence could not be determined; nothing started")
    just = Path(found).absolute() if found is not None else destination
    report.update(just=str(just), just_status="present-unverified" if present else "missing")
    helper = root / "bin" / "ade-user-install"
    install_argv = [sys.executable, "-I", str(helper), "just", "--prefix", str(prefix)]
    preview_argv = [str(just), "--justfile", str(root / "justfile"), "install", "--dry-run"]
    report["preview_argv"] = preview_argv
    report["cwd"] = str(root)
    if not present:
        if not helper.is_file():
            return fail("invalid-root", "Just acquisition helper is missing; nothing started")
        report["install_argv"] = install_argv
    if not yes:
        return report, 0
    run = runner or (lambda argv, cwd, env: subprocess.run(
        argv, cwd=str(cwd), env=env, capture_output=True, text=True,
        check=False, shell=False, stdin=subprocess.DEVNULL,
        timeout=15 if argv[-1:] == ["--version"] else 300,
    ))
    env = dict(os.environ)
    if not present:
        try:
            result = run(install_argv, root, env)
        except (OSError, subprocess.TimeoutExpired):
            report["just_status"] = "unknown"
            return fail("acquisition-failed", "Just acquisition failed or timed out; preview was not started")
        report["install_returncode"] = result.returncode
        if result.returncode != 0:
            report["just_status"] = "unknown"
            return fail("acquisition-failed", "Just acquisition returned failure; preview was not started")
    try:
        result = run([str(just), "--version"], root, env)
    except (OSError, subprocess.TimeoutExpired):
        report["just_status"] = "unknown"
        return fail("unknown", "Just could not be verified; preview was not started")
    if result.returncode != 0:
        report["just_status"] = "broken"
        return fail("broken", "Just --version failed; it was not replaced and preview was not started")
    version = (result.stdout or "").strip()
    if not version.startswith("just ") or "\n" in version:
        report["just_status"] = "unknown"
        return fail("unknown", "Just version output was not recognized; preview was not started")
    report.update(just_status="ready", just_version=version)
    # The selected Just must remain visible even when the user bin prefix was
    # not on PATH before acquisition. Never modify the caller's environment.
    preview_env = dict(env, PATH=str(just.parent) + os.pathsep + (env.get("PATH") or os.defpath))
    report["preview_path_prefix"] = str(just.parent)
    try:
        result = run(preview_argv, root, preview_env)
    except (OSError, subprocess.TimeoutExpired):
        return fail("preview-failed", "installation preview failed or timed out; full setup was not performed")
    report["preview_returncode"] = result.returncode
    report["preview_stdout"] = (result.stdout or "")[-8000:]
    report["preview_stderr"] = (result.stderr or "")[-2000:]
    if result.returncode != 0:
        return fail("preview-failed", "installation preview returned failure; full setup was not performed")
    report["status"] = "preview-complete"
    return report, 0


# W17 Python acquisition (2026-11-12). Python is the one prerequisite the
# catalog cannot install, so acquisition is user-scoped, uv-only (never pip),
# explicit (--yes), serialized by the install ledger lock, and never elevated.
PYTHON_MIN = (3, 11)
PYTHON_REQUEST = "3.13"
PYTHON_PENDING = "python-acquire.pending"
PYTHON_LEDGER_ID = "python"
_PYTHON_PROBE = (
    "import sys; print('%d.%d.%d' % sys.version_info[:3]); "
    "raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
)


def python_pending_path(state_dir: Path) -> Path:
    return state_dir / PYTHON_PENDING


def read_python_pending(state_dir: Path) -> dict[str, str] | None:
    """Parse the pending-acquisition sentinel (key=value lines; the cold-start
    shell bridge writes the same file). Unreadable content is still pending."""
    path = python_pending_path(state_dir)
    if not os.path.lexists(path):
        return None
    raw = read_small_file(path)
    text = (raw or b"").decode("utf-8", errors="replace")  # a non-regular sentinel is still pending, content unknown
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    fields["path"] = str(path)
    return fields


PID_MAX = 2**31 - 1


def _pid_alive(pid: int) -> bool:
    if not 0 < pid <= PID_MAX:
        return False  # state-dir data can name any integer; nothing that large is a process
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, OverflowError):
        return False
    except PermissionError:
        return True
    return True


def _pending_identity(fields: dict[str, str] | None) -> tuple[str, str, str] | None:
    return None if fields is None else (fields.get("pid", ""), fields.get("started", ""), fields.get("token", ""))


def _clear_python_pending(state_dir: Path, observed: dict[str, str] | None) -> None:
    """Remove the sentinel only if it is still the one this call observed or wrote.

    The shell bridge writes it without the ledger lock, so a different sentinel
    (a new owner's evidence) must never be unlinked by a call that did not see it.
    """
    if observed is None:
        return
    if _pending_identity(read_python_pending(state_dir)) == _pending_identity(observed):
        python_pending_path(state_dir).unlink(missing_ok=True)


def _write_python_pending(state_dir: Path, argv: list[str]) -> dict[str, str]:
    """Exclusive create: loses to a concurrent shell bridge or Python owner."""
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    body = f"pid={os.getpid()}\nstarted={started}\nargv={json.dumps(argv)}\n"
    fd = os.open(python_pending_path(state_dir), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
        fh.flush()
        os.fsync(fh.fileno())
    return {"pid": str(os.getpid()), "started": started, "token": ""}


# uv env that hides managed Pythons or points uv at another interpreter to execute.
UV_ENV_DROP = frozenset({
    "UV_NO_MANAGED_PYTHON", "UV_PYTHON_PREFERENCE", "UV_SYSTEM_PYTHON", "VIRTUAL_ENV",
    "CONDA_PREFIX", "CONDA_DEFAULT_ENV", "UV_INTERNAL__PARENT_INTERPRETER",
})
PYTHON_CANDIDATE_NAMES = ("python3.13", "python3.12", "python3.11", "python3")


def _is_macos_python_stub(path: str) -> bool:
    """macOS /usr/bin/python3 is a CLT stub: running it can raise the developer-tools dialog."""
    if sys.platform != "darwin":
        return False
    try:
        return os.path.samefile(path, "/usr/bin/python3")
    except OSError:
        return False


def acquire_python(
    *,
    state_dir: Path | None = None,
    yes: bool = False,
    recover: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
    which: Callable[[str], str | None] | None = None,
    euid: int | None = None,
) -> tuple[dict[str, Any], int]:
    """Find a Python 3.11+ for ADE tools or obtain one with ``uv python install``.

    Default mode only reads PATH/files: no subprocess, download or write.
    ``--yes`` serializes under ``install_ledger_lock``, records ``pending``
    evidence before any download, and verifies the interpreter by running it.
    Refuses as root (no fall-through into a root-owned install) and never calls
    sudo, pip or a system package manager. An unknown outcome (timeout, crash)
    leaves ``python-acquire.pending``; only ``--recover`` clears it, never
    silently and never by re-downloading.
    """
    state_dir = (state_dir or default_state_dir()).expanduser()
    raw_find = which or shutil.which

    def find(name: str) -> str | None:
        # Children run with cwd=state_dir, so a relative PATH hit would resolve elsewhere.
        hit = raw_find(name)
        return os.path.abspath(hit) if hit else None

    # The one-time hand-off token is read once and not passed on to uv or probed interpreters;
    # uv env knobs that hide or force managed Pythons are dropped so install and find agree.
    handoff_token = os.environ.pop("ADE_BOOTSTRAP_TOKEN", "")
    uv_env = {k: v for k, v in os.environ.items() if k not in UV_ENV_DROP}
    # uv runs from the state dir with --no-config: never from the caller's directory, whose
    # .venv, pyproject.toml or uv.toml would otherwise steer interpreter discovery and downloads.
    run = runner or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, check=False, shell=False, cwd=str(state_dir), env=uv_env,
        stdin=subprocess.DEVNULL, timeout=15 if argv[-1:] != [PYTHON_REQUEST] else 900,
    ))
    report: dict[str, Any] = {
        "mode": ("recover-" if recover else "") + ("yes" if yes else "dry-run"),
        "status": "dry-run", "setup_complete": False, "state_dir": str(state_dir),
        "required": ">=%d.%d" % PYTHON_MIN, "python": None,
        "note": "user-scoped uv only; no pip, sudo, root or system-Python writes; Just and full setup are not performed",
    }

    def fail(status: str, reason: str) -> tuple[dict[str, Any], int]:
        report.update(status=status, reason=reason)
        return report, 1

    if (os.geteuid() if euid is None else euid) == 0:
        return fail("refused-root", "refusing to run as root: Python would be installed into root's home; rerun as the target user. Nothing started")
    recover_cmd = "bin/ade-install python --recover --yes"
    uv = find("uv")
    uv_install = [uv or "uv", "--no-config", "python", "install", PYTHON_REQUEST]
    uv_find = [uv or "uv", "--no-config", "python", "find", "--system", "--managed-python", "--no-project", ">=%d.%d" % PYTHON_MIN]
    report["install_argv"] = uv_install
    pending = read_python_pending(state_dir)
    if pending:
        report["pending"] = pending
        report["recover_command"] = recover_cmd
    if not yes:
        if pending and not recover:
            return fail("pending-recovery", f"an earlier Python acquisition left {pending['path']}; inspect then run `{recover_cmd}`. Nothing started")
        if recover and not pending:
            return fail("nothing-to-recover", "no pending Python acquisition; nothing started")
        cand = find("python3")
        report.update(python=cand, python_status="present-unverified" if cand else "missing")
        if not cand and not uv:
            return fail("uv-missing", "no python3 on PATH and no uv; install uv yourself (e.g. `brew install uv`, or Astral's documented user installer), then rerun. Nothing started")
        return report, 0

    def probe(path: str) -> str | None:
        try:
            proc = run([path, "-I", "-c", _PYTHON_PROBE])
        except (OSError, subprocess.TimeoutExpired):
            return None
        out = (proc.stdout or "").strip()
        return out if proc.returncode == 0 and re.fullmatch(r"\d+\.\d+\.\d+", out) else None

    def locate(*, own: bool = False) -> tuple[str, str] | None:
        candidates: list[str] = []
        for name in PYTHON_CANDIDATE_NAMES:
            found = find(name)
            if found and found not in candidates:
                candidates.append(found)
        if uv:
            try:
                proc = run(uv_find)
            except (OSError, subprocess.TimeoutExpired):
                proc = None
            if proc and proc.returncode == 0 and (proc.stdout or "").strip():
                managed = (proc.stdout or "").strip().splitlines()[0]
                if managed not in candidates:
                    candidates.append(managed)
        if own and sys.executable and sys.executable not in candidates:
            candidates.append(sys.executable)  # bridge hand-off / recovery: this process already runs 3.11+
        for cand in candidates:
            if _is_macos_python_stub(cand):
                continue
            version = probe(cand)
            if version:
                return cand, version
        return None

    def record(ledger: dict[str, Any], status: str, **extra: Any) -> None:
        # "installed" only for what uv acquired; an interpreter found on PATH is "present".
        ledger.setdefault("entries", {})[PYTHON_LEDGER_ID] = {
            "status": status, "kind": "python-acquire", "argv": uv_install,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **extra,
        }
        save_ledger(state_dir, ledger)

    with install_ledger_lock(state_dir):
        ledger = load_ledger(state_dir)
        pending = read_python_pending(state_dir)
        adopted = False
        owned: dict[str, str] | None = None  # the sentinel this call may clear: observed-and-adopted/recovered, or written here
        if pending:
            try:
                owner = int(pending.get("pid", ""))
            except ValueError:
                owner = -1
            token = handoff_token
            if owner == os.getpid() and token and pending.get("token") == token:
                adopted = True  # the cold-start bridge exec'd into this process (same pid and one-time token)
                owned = pending
            elif owner > 0 and owner != os.getpid() and sentinel_owner_status(pending) in ("alive", "unverifiable"):
                return fail("owner-active", f"pid {owner} is still acquiring Python; wait for it (if it is certainly gone, remove {pending['path']}). Nothing started")
            elif not recover:
                return fail("pending-recovery", f"an earlier Python acquisition left {pending['path']} with an unknown outcome; run `{recover_cmd}` to verify and clear it. Nothing started")
            else:
                owned = pending
        elif recover:
            return fail("nothing-to-recover", "no pending Python acquisition; nothing started")
        acquired = adopted
        found = locate(own=adopted or recover)
        if found is None and not (adopted or recover):
            if not uv:
                return fail("uv-missing", "no python3 on PATH and no uv; install uv yourself (e.g. `brew install uv`), then rerun. Nothing started")
            try:
                owned = _write_python_pending(state_dir, uv_install)
            except FileExistsError:
                return fail("owner-active", "another Python acquisition just started; wait for it. Nothing started")
            record(ledger, "pending", owner=current_owner())
            try:
                result = run(uv_install)
            except (OSError, subprocess.TimeoutExpired) as error:
                report["detail"] = str(error)
                return fail("unknown-pending", f"uv outcome unknown; evidence left pending. Run `{recover_cmd}` to verify and clear")
            if result.returncode != 0:
                record(ledger, "failed", returncode=result.returncode, detail=((result.stderr or result.stdout or "").strip()[:500]))
                _clear_python_pending(state_dir, owned)
                return fail("acquisition-failed", "uv python install failed; recorded as failed")
            acquired = True
            found = locate()
        if found is None:
            record(ledger, "failed", detail="no supported python after acquisition" if not recover else "recovery found no supported python")
            _clear_python_pending(state_dir, owned)
            return fail("unverified", "no Python 3.11+ could be verified; recorded as failed. Retry with `bin/ade-install python --yes`")
        path, version = found
        if recover:
            record(ledger, "present", source="recovered-found", recovered=True, path=path, version=version)
        elif acquired:
            record(ledger, "installed", source="bridge" if adopted else "acquired", path=path, version=version)
        else:
            record(ledger, "present", source="found", path=path, version=version)
        _clear_python_pending(state_dir, owned)
    report.update(status="ready", python=path, python_status="ready", python_version=version)
    return report, 0


def catalog_summary(catalog: Catalog) -> dict[str, Any]:
    by_class: dict[str, int] = {}
    for row in catalog.components:
        by_class[row["class"]] = by_class.get(row["class"], 0) + 1
    jobs_by_owner: dict[str, int] = {}
    for row in catalog.jobs:
        owner = str(row.get("owner") or "?")
        jobs_by_owner[owner] = jobs_by_owner.get(owner, 0) + 1
    return {
        "path": str(catalog.path),
        "schema_version": catalog.data.get("schema_version"),
        "components": len(catalog.components),
        "keys": len(catalog.keys),
        "logins": len(catalog.logins),
        "jobs": len(catalog.jobs),
        "retired_jobs": len(catalog.retired_jobs),
        "jobs_by_owner": jobs_by_owner,
        "by_class": by_class,
        "provenance": catalog.provenance,
    }


# W18 crash/orphan recovery (2026-11-12). An owner is identified by PID plus the
# process start time, never by a name pattern: a bare PID is reused after a crash.
RECOVERY_EVIDENCE = "recovery-evidence.jsonl"
UNKNOWN_START_TOKEN = "unknown"
START_TOLERANCE_S = 2
SENTINEL_REUSE_GAP_S = 120  # a process starting this long after the sentinel was written is not its writer


def process_start_time(pid: int) -> int | None:
    """Process start as epoch seconds (Linux /proc, else ``ps -o lstart=``); None if unreadable."""
    if pid <= 0:
        return None
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        ticks = int(stat_text.rpartition(")")[2].split()[19])  # field 22; comm may hold spaces
        btime = next(int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines()
                     if line.startswith("btime "))
        return btime + ticks // os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError, StopIteration):
        pass
    ps = "/bin/ps" if os.access("/bin/ps", os.X_OK) else None  # never a PATH-resolved ps
    if not ps:
        return None
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, never shell
            [ps, "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, check=False,
            shell=False, timeout=5, env={"LC_ALL": "C", "TZ": "UTC0"},  # minimal, fixed zone: nothing inherited reaches ps
        )
        text = " ".join((proc.stdout or "").split())
        return int(calendar.timegm(time.strptime(text, "%a %b %d %H:%M:%S %Y"))) if proc.returncode == 0 and text else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def current_owner() -> dict[str, Any]:
    """Identity recorded on in-progress evidence: this process's PID and start time."""
    return {"pid": os.getpid(), "start": process_start_time(os.getpid())}


def _start_token(start: int | None) -> str:
    return UNKNOWN_START_TOKEN if start is None else format(start & 0xFFFFFFFF, "08x")


def owner_status(owner: Any) -> str:
    """``alive`` | ``unverifiable`` (alive, start unknown: treated as live) | ``gone`` | ``reused`` | ``unknown``."""
    if not isinstance(owner, dict):
        return "unknown"
    try:
        pid = int(owner.get("pid"))
    except (TypeError, ValueError):
        return "unknown"
    if not 0 < pid <= PID_MAX:
        return "unknown"
    if not _pid_alive(pid):
        return "gone"
    recorded = owner.get("start")
    now_start = process_start_time(pid)
    if recorded is None or now_start is None:
        return "unverifiable"
    try:
        # +-START_TOLERANCE_S: /proc btime drifts when the wall clock is stepped (NTP, VM resume)
        return "alive" if abs(int(recorded) - now_start) <= START_TOLERANCE_S else "reused"
    except (TypeError, ValueError):
        return "unverifiable"


def sentinel_owner_status(fields: dict[str, str]) -> str:
    """Owner of ``python-acquire.pending``: its ``started`` is the write time, so a
    process that started after it is a reused PID. Missing evidence counts as live."""
    try:
        pid = int(fields.get("pid", ""))
    except ValueError:
        return "unknown"
    if not 0 < pid <= PID_MAX:
        return "unknown"
    if not _pid_alive(pid):
        return "gone"
    now_start = process_start_time(pid)
    try:
        written = calendar.timegm(time.strptime(fields.get("started", ""), "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return "unverifiable"
    if now_start is None:
        return "unverifiable"
    return "reused" if now_start > written + SENTINEL_REUSE_GAP_S else "alive"


def owned_regular_file(fd: int) -> bool:
    """True for a regular, singly-linked file owned by the effective user: the only kind
    this module truncates or appends to (a state-dir symlink must never redirect a write,
    least of all one made by a root run that inherited the user's HOME)."""
    st = os.fstat(fd)
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()


def read_small_file(path: Path, limit: int = 4096) -> bytes | None:
    """Bounded, non-blocking, symlink-refusing read of a regular file; None if absent or not a regular file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return os.pread(fd, limit, 0) if stat.S_ISREG(os.fstat(fd).st_mode) else None
    finally:
        os.close(fd)


# Under euid 0 (sudo keeps the user's HOME) the state directory is only used when every component from "/"
# is a real directory owned by a trusted uid and not writable by others (sticky is the one exception).
# Tests that model "root-owned" on a non-root machine replace this set.
TRUSTED_OWNER_UIDS: frozenset[int] = frozenset({0})
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _before_open_component(parent: str, name: str) -> None:
    """Test seam: runs after ``parent`` was validated and before ``name`` is opened beneath it."""


def _after_state_dir_open(state_dir: Path) -> None:
    """Test seam: runs after the state dir fd is held and before ledger.lock is opened beneath it."""


def _root_refuse(path: str, why: str) -> InstallError:
    return InstallError(f"{path}: refusing to use the install state as root: {why}; run as the target user")


def _require_trusted_dir(fd: int, path: str, *, leaf: bool = False) -> None:
    st = os.fstat(fd)
    if st.st_uid not in TRUSTED_OWNER_UIDS:
        raise _root_refuse(path, f"owned by uid {st.st_uid}, not root")
    if st.st_mode & 0o022 and (leaf or not st.st_mode & stat.S_ISVTX):
        # an ancestor may be sticky (like /tmp); the state directory itself may not be shared at all
        raise _root_refuse(path, "group/world-writable" + ("" if leaf else " without the sticky bit"))


def open_state_dir(state_dir: Path) -> int:
    """Directory fd for the install state dir, created if missing.

    Non-root: a plain mkdir. Root: walk from ``/`` with directory fds (``O_NOFOLLOW``,
    ``dir_fd=``), refuse any existing component that is a symlink, is not root-owned, or is
    group/world-writable without sticky, and create missing components with ``mkdir(dir_fd=)``
    then re-open them ``O_NOFOLLOW``. The lock and the evidence log are opened relative to the
    returned fd, so a swap after the check cannot redirect them; the other root writers (ledger,
    temp files) re-resolve the path, which stays safe because every validated component is
    root-owned and not writable by others, so only root can swap it. Limits: ACL grants to other
    users are not examined, and a ``..`` in the path is refused (it would resolve differently
    from the normalised path that was validated).
    """
    if os.geteuid() != 0:
        state_dir.mkdir(parents=True, exist_ok=True)
        return os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    if ".." in Path(state_dir).parts:
        raise _root_refuse(str(state_dir), "the path contains '..'")
    names = [part for part in os.path.abspath(state_dir).split(os.sep) if part]
    here = os.sep
    fd = os.open(os.sep, _DIR_FLAGS)
    try:
        _require_trusted_dir(fd, here, leaf=not names)
        for index, name in enumerate(names):
            _before_open_component(here, name)
            path = os.path.join(here, name)
            try:
                try:
                    nxt = os.open(name, _DIR_FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    try:
                        os.mkdir(name, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass  # a concurrent root installer made it; the open below judges it like any component
                    nxt = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except OSError as error:
                raise _root_refuse(path, f"not a plain directory it can open or create ({error.strerror or error})") from error
            os.close(fd)
            fd, here = nxt, path
            _require_trusted_dir(fd, here, leaf=index == len(names) - 1)
        return fd
    except BaseException:
        os.close(fd)
        raise


def append_recovery_evidence(state_dir: Path, record: dict[str, Any], *, dir_fd: int | None = None) -> None:
    """Append-only, fsynced evidence of what recovery saw or changed; never rewritten."""
    line = json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **record}, sort_keys=True) + "\n"
    own_dir = dir_fd is None
    try:
        if dir_fd is None:
            dir_fd = open_state_dir(state_dir)
        fd = os.open(RECOVERY_EVIDENCE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    except OSError as error:
        raise InstallError(f"{state_dir / RECOVERY_EVIDENCE}: cannot open the evidence log ({error}); it must be a plain file") from error
    finally:
        if own_dir and dir_fd is not None:
            os.close(dir_fd)
    try:
        if not owned_regular_file(fd):
            raise InstallError(f"{state_dir / RECOVERY_EVIDENCE}: evidence log is not a regular file owned by you; refusing to write")
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    if os.geteuid() == 0:
        os.close(open_state_dir(path.parent))  # root: refuse unsafe ancestry before any write
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    # The temp name carries the writer's pid and start token so a kill between create
    # and replace leaves a half-written artifact that recovery can attribute.
    fd, tmp_name = tempfile.mkstemp(
        prefix=f"{path.name}.{os.getpid()}.{_start_token(process_start_time(os.getpid()))}.",
        suffix=".tmp", dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def load_ledger(state_dir: Path) -> dict[str, Any]:
    path = state_dir / "ledger.json"
    if not path.is_file():
        return {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "entries": {},
        }
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise InstallError(f"{path}: unreadable ledger ({e})") from e
    if not isinstance(raw, dict):
        raise InstallError(f"{path}: ledger root must be an object")
    entries = raw.get("entries")
    if entries is None:
        entries = {}
    if not isinstance(entries, dict):
        raise InstallError(f"{path}: entries must be an object")
    return {
        "schema_version": int(raw.get("schema_version") or LEDGER_SCHEMA_VERSION),
        "entries": entries,
        "updated_at": raw.get("updated_at"),
    }


@contextlib.contextmanager
def install_ledger_lock(state_dir: Path, *, wait: bool = True) -> Iterator[dict[str, Any] | None]:
    """Serialize component planning, execution and ledger read-modify-write.

    Keep the lock on a stable file, not ledger.json (which is replaced). Live
    apply enters this context whenever a component step is executable or
    ledger.lock already exists so executable eligibility is decided or
    re-validated under the lock. The kernel releases the lock on close/process
    exit, including exceptional outcomes.

    W18: while held, ledger.lock carries the holder's pid and start time, cleared
    on a clean release, so a record left behind names a holder that was killed.
    A stale record is appended to the recovery evidence before it is superseded
    and is yielded to the caller; ``wait=False`` raises ``InstallError`` instead
    of blocking when another installer holds the lock.
    """
    try:
        dir_fd = open_state_dir(state_dir)  # root: strict ancestry walk before anything is created or opened
    except OSError as error:
        raise InstallError(f"{state_dir}: cannot open the install state directory ({error})") from error
    try:
        _after_state_dir_open(state_dir)
        try:
            fd = os.open("ledger.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
        except OSError as error:
            raise InstallError(f"{state_dir / 'ledger.lock'}: cannot open the install lock ({error}); it must be a plain file, not a link") from error
        with _closing_after(fd):
            yield from _held_lock(state_dir, fd, dir_fd, wait)
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def _closing_after(fd: int) -> Iterator[None]:
    try:
        yield
    finally:
        os.close(fd)


def _held_lock(state_dir: Path, fd: int, dir_fd: int, wait: bool) -> Iterator[dict[str, Any] | None]:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise InstallError(f"{state_dir / 'ledger.lock'}: the install lock must be a regular file")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
    except BlockingIOError as error:
        raise InstallError(f"{state_dir / 'ledger.lock'}: install lock is held by a running installer") from error
    previous, record_ok = _swap_lock_holder(state_dir, fd, dir_fd) if owned_regular_file(fd) else (None, False)
    try:
        yield previous
    finally:
        if record_ok:  # else keep the flock but never truncate/write through it, nor erase a record we could not log
            with contextlib.suppress(OSError):
                os.ftruncate(fd, 0)


def parse_lock_holder(raw: bytes) -> dict[str, Any] | None:
    try:
        rec = json.loads(raw.decode("utf-8")) if raw.strip() else None
    except (ValueError, UnicodeDecodeError):
        return None
    return rec if isinstance(rec, dict) else None


def _swap_lock_holder(state_dir: Path, fd: int, dir_fd: int) -> tuple[dict[str, Any] | None, bool]:
    """Advisory holder record; failures here never fail the lock.

    Returns ``(stale prior record, whether our record was written)``. The stale record is
    erased only after its evidence line was appended; if the log refuses, it stays put.
    """
    stale = None
    try:
        prior = parse_lock_holder(os.pread(fd, 4096, 0))
        if prior is not None and owner_status(prior) in ("gone", "reused"):
            append_recovery_evidence(state_dir, {"event": "stale-lock-holder-superseded", "holder": prior}, dir_fd=dir_fd)
            stale = prior
        record = {**current_owner(), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps(record).encode("utf-8"), 0)
        os.fsync(fd)
    except Exception:  # noqa: BLE001 - advisory record: no failure here (odd pid data, evidence log refused) may fail the lock
        return None, False
    return stale, True


def save_ledger(state_dir: Path, ledger: dict[str, Any]) -> Path:
    """Atomic low-level replacement; read-modify-write callers hold install_ledger_lock."""
    path = state_dir / "ledger.json"
    out = {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "entries": ledger.get("entries") or {},
    }
    _atomic_write_json(path, out)
    return path


def collect_system_argv(
    catalog: Catalog,
    *,
    ids: set[str] | None = None,
    prefix: Path | None = None,
) -> list[dict[str, Any]]:
    """Print-only: platform ``system_argv`` for selected (or all) ``needs_system`` rows."""
    known = {row["id"] for row in catalog.components}
    if ids:
        unknown = sorted(ids - known)
        if unknown:
            raise InstallError(f"unknown component id(s): {', '.join(unknown)}")
    out: list[dict[str, Any]] = []
    for row in catalog.components:
        cid = str(row["id"])
        if ids is not None and cid not in ids:
            continue
        if not row.get("needs_system"):
            if ids is not None:
                out.append({
                    "id": cid,
                    "ok": False,
                    "action": "skip",
                    "reason": "not needs_system",
                    "argv": None,
                })
            continue
        sys_raw = pick_system_argv(row)
        if not sys_raw:
            out.append({
                "id": cid,
                "ok": False,
                "action": "missing",
                "reason": "needs_system but no system_argv for this platform",
                "argv": None,
            })
            continue
        try:
            argv = expand_argv(list(sys_raw), root=catalog.root, prefix=prefix)
        except InstallError as e:
            out.append({
                "id": cid,
                "ok": False,
                "action": "blocked",
                "reason": str(e),
                "argv": None,
            })
            continue
        out.append({
            "id": cid,
            "ok": True,
            "action": "print-system-argv",
            "reason": "print-only; not executed",
            "argv": argv,
            "detail": shlex.join(argv),
        })
    return out


def build_apply_steps(
    catalog: Catalog,
    *,
    ids: set[str] | None = None,
    force: bool = False,
    allow_system: bool = False,
    apply_system: bool = False,
    prefix: Path | None = None,
) -> list[ApplyStep]:
    """Decide per-component apply actions without executing."""
    steps: list[ApplyStep] = []
    known = {row["id"] for row in catalog.components}
    if ids:
        unknown = sorted(ids - known)
        if unknown:
            raise InstallError(f"unknown component id(s): {', '.join(unknown)}")
    for row in catalog.components:
        cid = str(row["id"])
        if ids is not None and cid not in ids:
            continue
        if row.get("paseo_plugin"):
            # Observe-only: doctor may report missing/disabled; apply never
            # installs or enables a Paseo plugin (operator `paseo plugin install`).
            steps.append(ApplyStep(
                cid,
                "skip" if not expected_on_host(row) else "blocked",
                None,
                "observe-only paseo_plugin; ade-install never installs or enables",
            ))
            continue
        if not expected_on_host(row):
            steps.append(ApplyStep(cid, "skip", None, not_expected_reason(row)))
            continue
        hold = ade_forks.installer_hold(cid)
        if hold:
            steps.append(ApplyStep(cid, "blocked", None, hold))
            continue
        obs = observe_component(row, root=catalog.root)
        if obs.status in ("ok", "warn") and not force:
            steps.append(ApplyStep(cid, "skip", None, f"already present ({obs.detail})"))
            continue
        if obs.status != "missing" and not force:
            steps.append(ApplyStep(
                cid, "blocked", None,
                f"installation presence is {obs.status}, not known missing ({obs.detail}); "
                "repair/verify the probe or explicitly request repair with --force",
            ))
            continue
        if row.get("needs_system"):
            sys_raw = pick_system_argv(row)
            if sys_raw:
                if not allow_system:
                    steps.append(ApplyStep(
                        cid, "refuse-system", None,
                        "needs_system=true; pass --system --dry-run to preview system_argv "
                        "(live: --yes --system --apply-system)",
                    ))
                    continue
                try:
                    argv = expand_argv(list(sys_raw), root=catalog.root, prefix=prefix)
                except InstallError as e:
                    steps.append(ApplyStep(cid, "blocked", None, str(e)))
                    continue
                if apply_system:
                    reason = "ready for --apply-system (operator opt-in)"
                else:
                    reason = (
                        "system dry-run / preview only; live needs "
                        "--yes --system --apply-system"
                    )
                steps.append(ApplyStep(
                    cid, "would-system-install", argv,
                    reason,
                    detail=shlex.join(argv),
                ))
                continue
            # No system_argv on this platform: use install_argv helper when present
            # (Linux sudo-secretspec multi-step media staging via ade-user-install).
            if not (isinstance(row.get("install_argv"), list) and row.get("install_argv")):
                steps.append(ApplyStep(
                    cid, "blocked", None,
                    "needs_system but no system_argv for this platform and no install_argv",
                ))
                continue
        argv_raw = row.get("install_argv")
        if not isinstance(argv_raw, list) or not argv_raw:
            steps.append(ApplyStep(
                cid, "blocked", None,
                "no install_argv recorded (UNKNOWN or prose-only install)",
            ))
            continue
        try:
            argv = expand_argv(list(argv_raw), root=catalog.root, prefix=prefix)
        except InstallError as e:
            steps.append(ApplyStep(cid, "blocked", None, str(e)))
            continue
        steps.append(ApplyStep(
            cid, "would-install", argv,
            "ready", detail=shlex.join(argv),
        ))
    return steps


def _default_runner(
    argv: list[str],
    cwd: Path,
    *,
    timeout_s: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 — argv list only, never shell
        argv,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        shell=False,
        timeout=timeout_s,
    )


def _run_install_argv(
    *,
    step: ApplyStep,
    row: dict[str, Any],
    ledger: dict[str, Any],
    state_dir: Path,
    cwd: Path,
    run: Callable[[list[str], Path], subprocess.CompletedProcess[str]],
    timeout_s: float,
    kind: str,
    completed_reason: str,
) -> bool:
    """Execute under the caller's install_ledger_lock; return True if failed."""
    hold = ade_forks.installer_hold(step.id)
    if hold:
        row.update(action="blocked", ok=False, reason=hold)
        return True
    assert step.argv is not None
    entries = ledger.setdefault("entries", {})
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    entries[step.id] = {
        "status": "pending",
        "kind": kind,
        "argv": list(step.argv),
        "at": stamp,
        "owner": current_owner(),
    }
    save_ledger(state_dir, ledger)
    try:
        proc = run(list(step.argv), cwd)
    except subprocess.TimeoutExpired:
        row["action"] = "failed"
        row["ok"] = False
        row["reason"] = f"timed out after {timeout_s}s"
        entries[step.id] = {
            "status": "failed",
            "kind": kind,
            "argv": list(step.argv),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "detail": row["reason"],
        }
        save_ledger(state_dir, ledger)
        return True
    except OSError as e:
        row["action"] = "failed"
        row["ok"] = False
        row["reason"] = f"exec error: {e}"
        entries[step.id] = {
            "status": "failed",
            "kind": kind,
            "argv": list(step.argv),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "detail": str(e),
        }
        save_ledger(state_dir, ledger)
        return True
    if proc.returncode != 0:
        row["action"] = "failed"
        row["ok"] = False
        row["returncode"] = proc.returncode
        err = (proc.stderr or proc.stdout or "").strip()
        row["reason"] = err[:500] or f"exit {proc.returncode}"
        entries[step.id] = {
            "status": "failed",
            "kind": kind,
            "argv": list(step.argv),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "returncode": proc.returncode,
            "detail": row["reason"],
        }
        save_ledger(state_dir, ledger)
        return True
    row["action"] = "installed"
    row["ok"] = True
    row["returncode"] = 0
    row["reason"] = completed_reason
    entries[step.id] = {
        "status": "installed",
        "kind": kind,
        "argv": list(step.argv),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    save_ledger(state_dir, ledger)
    return False


def labeled_ade_sched_job_names(catalog: Catalog) -> list[str]:
    """ADE-owned ``kind=ade-sched`` jobs that already have ``label`` + ``plist`` (reconcile-ready)."""
    names: list[str] = []
    for row in catalog.jobs:
        if row.get("owner") != OWNER_ADE:
            continue
        if row.get("kind") != "ade-sched":
            continue
        label, plist = row.get("label"), row.get("plist")
        if not isinstance(label, str) or not label or not isinstance(plist, str) or not plist:
            continue
        names.append(str(row["name"]))
    return names


def apply_sched_reconcile(
    catalog: Catalog,
    *,
    dry_run: bool = True,
    names: set[str] | None = None,
    env: Mapping[str, str] | None = None,
    state_dir: Path | None = None,
    allow_no_linger: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    """Run ``ade-sched reconcile`` for labeled ADE jobs (Linux one-step demanual).

    Live writes only when the host backend is a reconcile write backend (systemd, cron,
    launchd). Installs and removals pass ``native_admission=True``: on launchd the
    native admission enables only an exclusive create+bootstrap of an absent job and a bootstrap of an unloaded job whose
    plist byte-matches the render, and reloads or removes a loaded job only when it is wrapper-routed (bin/ade-job-run) and provably ADE's; other loaded jobs, other files and unproven removals defer. On systemd (2026-12-17) it admits only the exclusive create of a job with no unit file and no unit systemd knows (``systemd_admission``); reload, replace and removal defer, as does cron (exit 6).
    """
    import ade_sched as sched  # noqa: WPS433 — optional at catalog-check time

    env = os.environ if env is None else env
    want = names if names is not None else set(labeled_ade_sched_job_names(catalog))
    if not want:
        return [], 0
    try:
        backend = sched.detect(None, env=env)
    except sched.SchedError as e:
        return ([{
            "id": "sched-reconcile",
            "action": "blocked",
            "reason": f"scheduler detect failed: {e}",
            "ok": False,
            "category": "sched",
        }], 1)

    write_backend = getattr(sched, "RECONCILE_WRITE_BACKEND", "systemd")
    write_backends = getattr(sched, "RECONCILE_WRITE_BACKENDS", None)
    if isinstance(write_backends, (set, frozenset)):
        can_write = backend.name in write_backends
    else:
        can_write = backend.name == write_backend
    if not dry_run and not can_write:
        return ([{
            "id": name,
            "action": "skip-reconcile-backend",
            "reason": (
                f"reconcile write backend is {write_backend!r}; host={backend.name!r}; "
                f"use just update-check-install / harden-check-install / keys-check-install "
                f"or ade-sched install on this host"
            ),
            "ok": True,
            "category": "sched",
        } for name in sorted(want)], 0)

    # Implicit checkout (ade=None): Job.from_* refuses linked worktrees. Passing
    # ade=catalog.root would opt out of that guard (CLI --ade semantics) and let a
    # full apply from a task worktree pin persistent timers at a path deleted after merge.
    # Refuse for dry-run too so the plan matches what --yes would do.
    if sched.is_linked_worktree(catalog.root):
        return ([{
            "id": name,
            "action": "blocked",
            "reason": (
                f"catalog root {catalog.root} is a linked git worktree; refuse scheduling "
                f"persistent jobs from an ephemeral checkout (use the primary ADE checkout "
                f"or ade-sched install --ade <persistent-path>)"
            ),
            "ok": False,
            "category": "sched",
        } for name in sorted(want)], 1)

    results, rc = sched.reconcile(
        catalog.jobs,
        catalog.retired_jobs,
        dry_run=dry_run,
        backend=backend,
        root=catalog.root,
        ade=None,
        env=env,
        state_dir=state_dir or sched.jobs_state_dir(env),
        names=want,
        allow_no_linger=allow_no_linger,
        native_admission=True,
    )
    mapped: list[dict[str, Any]] = []
    for row in results:
        mapped.append({
            "id": str(row.get("name") or "sched"),
            "action": str(row.get("action") or "?"),
            "reason": str(row.get("detail") or row.get("reason") or ""),
            "ok": bool(row.get("ok", True)),
            "category": "sched",
            "label": row.get("label"),
        })
    return mapped, rc


def apply(
    catalog: Catalog,
    *,
    dry_run: bool = True,
    ids: set[str] | None = None,
    force: bool = False,
    allow_system: bool = False,
    apply_system: bool = False,
    state_dir: Path | None = None,
    prefix: Path | None = None,
    runner: Runner | None = None,
    timeout_s: float = 300.0,
    reconcile_sched: bool | None = None,
    env: Mapping[str, str] | None = None,
    allow_no_linger: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    """Bounded apply. Default dry-run. ``--yes`` executes user ``install_argv``.

    ``--system`` unlocks dry-run preview of ``system_argv`` (``would-system-install``).
    Live ``system_argv`` requires ``apply_system=True`` (CLI: ``--apply-system`` with
    ``--yes --system``). Without that opt-in, system exec is refused (exit 2).

    After component steps, when ``reconcile_sched`` is true (default: true for a full
    apply with no ``--id`` filter), also plans/runs ``ade-sched reconcile`` for
    ADE-owned labeled jobs (Linux one-step: folds the three ``just *-install``
    check recipes into ``ade-install apply``).

    Exit 0 when every selected step is skip/would-install(dry)/install ok /
    would-system-install(dry) / system installed; 1 when any blocked/failed/
    refuse-system; 2 when a system_argv step was refused without ``--apply-system``.
    """
    if apply_system and not allow_system:
        raise InstallError("--apply-system requires --system")
    if apply_system and dry_run:
        raise InstallError("--apply-system requires --yes (refused with dry-run)")
    if reconcile_sched is None:
        reconcile_sched = ids is None
    state_dir = state_dir or default_state_dir()
    if any(row["id"] == "hermes" and (ids is None or "hermes" in ids)
           for row in catalog.components):
        catalog = catalog_with_hermes_choice(catalog, load_hermes_choice(state_dir))
    def plan_components() -> list[ApplyStep]:
        return build_apply_steps(
            catalog, ids=ids, force=force, allow_system=allow_system,
            apply_system=apply_system, prefix=prefix,
        )

    steps = plan_components()
    state_dir = state_dir or default_state_dir()
    results: list[dict[str, Any]] = []
    failed = 0
    system_exec_refused = 0

    def _run(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if runner is not None:
            return runner(argv, cwd)
        return _default_runner(argv, cwd, timeout_s=timeout_s)

    def has_executable(planned: list[ApplyStep]) -> bool:
        return any(
            step.action == "would-install"
            or (step.action == "would-system-install" and apply_system)
            for step in planned
        )

    # Decide or re-validate executable eligibility under install_ledger_lock so
    # a concurrent installer cannot cause a double or skipped install. When no
    # ledger.lock exists after an all-non-executable plan, no installer has
    # entered the lock before or during planning, so no state or lock file is
    # created.
    lock_path = state_dir / "ledger.lock"
    use_lock = not dry_run and (has_executable(steps) or lock_path.exists())
    with install_ledger_lock(state_dir) if use_lock else contextlib.nullcontext():
        if use_lock:
            # Another apply may have installed or been installing a component
            # while this process planned or waited. Refresh observations under
            # the lock before deciding what executes.
            steps = plan_components()
        executable = not dry_run and has_executable(steps)
        ledger = load_ledger(state_dir) if executable else None

        for step in steps:
            row: dict[str, Any] = {
                "id": step.id,
                "action": step.action,
                "reason": step.reason,
                "ok": step.action in ("skip", "would-install", "would-system-install"),
            }
            if step.argv is not None:
                row["argv"] = list(step.argv)
                row["detail"] = step.detail
            if step.action == "would-system-install" and not dry_run:
                if not apply_system:
                    # Default refuse: --yes --system alone never roots the machine.
                    system_exec_refused += 1
                    row["action"] = "refuse-system-exec"
                    row["ok"] = False
                    row["reason"] = (
                        "system_argv execution refused; preview with --system --dry-run "
                        "or --print-system-argv; live needs --yes --system --apply-system"
                    )
                else:
                    assert ledger is not None
                    if _run_install_argv(
                        step=step,
                        row=row,
                        ledger=ledger,
                        state_dir=state_dir,
                        cwd=catalog.root,
                        run=_run,
                        timeout_s=timeout_s,
                        kind="system_argv",
                        completed_reason="system_argv completed",
                    ):
                        failed += 1
            elif step.action == "would-install" and not dry_run:
                assert step.argv is not None
                assert ledger is not None
                if _run_install_argv(
                    step=step,
                    row=row,
                    ledger=ledger,
                    state_dir=state_dir,
                    cwd=catalog.root,
                    run=_run,
                    timeout_s=timeout_s,
                    kind="install_argv",
                    completed_reason="install_argv completed",
                ):
                    failed += 1
            elif step.action in ("blocked", "refuse-system", "refuse-system-exec"):
                failed += 1
                row["ok"] = False
            results.append(row)

    if system_exec_refused:
        return results, 2

    sched_deferred = False
    if reconcile_sched:
        sched_rows, sched_rc = apply_sched_reconcile(
            catalog,
            dry_run=dry_run,
            env=env,
            allow_no_linger=allow_no_linger,
        )
        results.extend(sched_rows)
        sched_deferred = sched_rc == 6
        if sched_rc not in (0, 6):
            failed += 1

    # dry-run with only skips/would-install/would-system-install → 0; any blocked → 1
    if dry_run:
        rc = 1 if any(
            r["action"] in ("blocked", "refuse-system", "refuse-system-exec")
            or (r.get("category") == "sched" and not r.get("ok", True)
                and r.get("action") not in ("defer", "deferred"))
            for r in results
        ) else (6 if sched_deferred else 0)
    else:
        rc = 1 if failed else (6 if sched_deferred else 0)
    return results, rc
