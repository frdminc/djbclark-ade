"""Provision the user-owned ADE baseline shared by Linux and macOS Paseo seats."""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import tomllib
from pathlib import Path

import ade_claude_account as accounts
import ade_settings_apply as claude_settings


class ParityInstallError(ValueError):
    """The candidate home cannot be provisioned without overwriting user state."""


CLAUDE_BASELINE = {
    "adversary_marker_gate.py",
    "agent_footer_gate.py",
    "archived_send_gate.py",
    "bash_habits_gate.py",
    "bg_test_gate.py",
    "context_size_nudge.py",
    "frontier_agent_gate.py",
    "handed_off_predecessor_guard.py",
    "peer_trust_gate.py",
    "post-edit-check",
    "precompact_handoff.py",
    "ref_integrity_gate.py",
    "secret_read_gate.py",
    "upstream_review_gate.py",
}
SKILLS = ("steps", "self-handoff", "session-handoff")
PI_EXTENSIONS = ("dynamic-defaults", "service-context", "context-handoff", "wait-guard")
REPO_TOOLS = ("git-commit-own", "ade-self-session", "ade-tell-all-local", "ref", "ref-append")
SITE_TOOLS = ("bgrun", "hermes-ping")


def _read(path: Path) -> bytes | None:
    if not os.path.lexists(path):
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ParityInstallError(f"refusing to edit unmanaged settings at {path}")
    return path.read_bytes()


def _json_object(raw: bytes | None, path: Path) -> dict:
    try:
        obj = json.loads(raw) if raw is not None else {}
    except (ValueError, RecursionError):
        raise ParityInstallError(f"invalid JSON settings at {path}") from None
    if not isinstance(obj, dict):
        raise ParityInstallError(f"expected JSON object at {path}")
    return obj


def _json_bytes(obj: dict) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


def _toml_object(raw: bytes, path: Path) -> dict:
    try:
        return tomllib.loads(raw.decode())
    except (ValueError, RecursionError):
        raise ParityInstallError(f"invalid TOML settings at {path}") from None


def _destination(path: Path, home: Path) -> Path:
    parent = path.parent.resolve()
    if not parent.is_relative_to(home):
        raise ParityInstallError(f"destination directory escapes the user home: {path.parent}")
    for part in (parent, *parent.parents):
        if not part.is_relative_to(home):
            break
        if part.exists():
            info = part.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise ParityInstallError(f"unsafe user directory: {part}")
    return parent / path.name


def _new_link(path: Path, target: Path) -> bool:
    if not target.exists():
        raise ParityInstallError(f"required installation source is missing: {target}")
    if path.is_symlink() and path.resolve() == target.resolve():
        return False
    if os.path.lexists(path):
        raise ParityInstallError(f"refusing to replace an existing entry: {path}")
    return True


def _gnu_tool(alias: str, native: str, product: str) -> Path:
    for name in (alias, native):
        if not (program := shutil.which(name)):
            continue
        try:
            info = subprocess.run(
                [program, "--version"], capture_output=True, text=True, timeout=4, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if info.returncode == 0 and product in info.stdout.partition("\n")[0]:
            # Keep a stable package-manager path, even if it points to a versioned binary.
            return Path(program).absolute()
    raise ParityInstallError(f"GNU {native} is missing (needed for {alias})")


def _groups(hooks: dict, event: str) -> list[dict]:
    group = hooks.get(event, [])
    if not isinstance(group, list) or any(
        not isinstance(entry, dict)
        or (entry.get("matcher") is not None and not isinstance(entry["matcher"], str))
        or not isinstance(entry.get("hooks", []), list)
        or any(not isinstance(handler, dict) or not isinstance(handler.get("command", ""), str)
               for handler in entry.get("hooks", []))
        for entry in group
    ):
        raise ParityInstallError(f"invalid settings hook groups for {event}")
    return group


def _selected_claude_hooks(root: Path, home: Path) -> dict:
    template = root / "agents/claude/settings.json.tmpl"
    hooks: dict = {}
    raw = claude_settings.render(template.read_text(), str(home)).encode()
    parsed = _json_object(raw, template)
    for event, group, handler in claude_settings._hooks(parsed):
        command = handler.get("command", "")
        key = claude_settings.hook_key(command, str(home))
        if key is None or Path(key[0]).name not in CLAUDE_BASELINE:
            continue
        if "hook-deadline" in command:
            deadline = home / "ops/site-private-djbclark/bin/hook-deadline"
            if not os.access(deadline, os.X_OK):
                raise ParityInstallError(f"required Claude hook runner is missing: {deadline}")
        if key[0].startswith("~/src/djbclark-ade/") and root != home / "src/djbclark-ade":
            # The existing merger keys repo hooks by their canonical home path.
            # The configured checkout is linked at that path by the host adapter.
            canonical = home / "src/djbclark-ade"
            if canonical.resolve() != root:
                raise ParityInstallError(f"ADE checkout must be reachable at {canonical}")
        hooks.setdefault(event, []).append({**group, "hooks": [handler]})
    return hooks


def _hook_source(path: Path, home: Path, root: Path) -> Path:
    shared = home / ".claude/hooks"
    checkout = home / "src/djbclark-ade"
    if path.is_relative_to(shared):
        return root / "claude/hooks" / path.relative_to(shared)
    if path.is_relative_to(checkout):
        return root / path.relative_to(checkout)
    raise ParityInstallError(f"unexpected managed hook location: {path.name}")


def _claude_hook_files(hooks: dict, home: Path, root: Path) -> dict[Path, Path]:
    files = {}
    for groups in hooks.values():
        for group in groups:
            for handler in group["hooks"]:
                script, _ = claude_settings.hook_key(handler["command"], str(home))
                path = home / script.removeprefix("~/")
                files[path] = _hook_source(path, home, root)
    return files


def _upgrade_archive_matcher(hooks: dict, desired: dict, home: Path) -> bool:
    """Expand the shipped legacy matcher while preserving unrelated handlers."""
    legacy = "Bash|mcp__.*send_agent_prompt"
    current = legacy + "|mcp__paseo__cancel_agent|mcp__.*respond_to_permission"
    key = ("~/.claude/hooks/archived_send_gate.py", "")
    event = "PreToolUse"

    def archived_send(handler):
        return claude_settings.hook_key(handler.get("command", ""), str(home)) == key

    canonical = next((handler for group in _groups(desired, event)
                      if group.get("matcher") == current
                      for handler in group["hooks"] if archived_send(handler)), None)
    if canonical is None:
        return False
    groups = _groups(hooks, event)
    for group in groups:
        handlers = group.get("hooks", [])
        matches = [handler for handler in handlers if archived_send(handler)]
        if group.get("matcher") == legacy and len(matches) == 1:
            others = [handler for handler in handlers if handler is not matches[0]]
            replacement = {**group, "matcher": current, "hooks": [canonical]}
            position = groups.index(group)
            groups[position:position + 1] = ([{**group, "hooks": others}] if others else []) + [replacement]
            return True
    return False


def _hooks_present(hooks: dict, desired: dict, home: Path) -> bool:
    def normalized(command: str) -> str:
        return claude_settings.unrender(command, str(home)).replace(
            claude_settings.HOME_TAG, "$HOME"
        ).replace("${HOME}", "$HOME")

    ready = True
    for event, groups in desired.items():
        current = [
            (group.get("matcher"), handler)
            for group in _groups(hooks, event)
            for handler in group.get("hooks", [])
        ]
        for group in groups:
            for handler in group["hooks"]:
                command = handler["command"]
                key = claude_settings.hook_key(command, str(home))
                existing = [item for item in current
                            if claude_settings.hook_key(item[1].get("command", ""), str(home)) == key]
                if not existing:
                    ready = False
                elif not any(matcher == group.get("matcher") and actual.get("type") == "command"
                             and normalized(actual["command"]) == normalized(command)
                             for matcher, actual in existing):
                    raise ParityInstallError(f"existing Claude hook differs from the baseline for {event}")
    return ready


def _codex_groups(root: Path, home: Path) -> dict:
    # The rest of this template contains operator and SecretSpec placeholders.
    template = root / "agents/codex/config.toml.tmpl"
    source = template.read_text()
    tables = re.search(r"(?ms)^\[\[hooks\.[^\n]+\n.*?(?=^\[(?!\[hooks\.))", source)
    if not tables:
        raise ParityInstallError(f"canonical Codex hook tables are missing from {template}")
    result = _toml_object(tables.group().encode(), template)["hooks"]
    for groups in result.values():
        for group in groups:
            for handler in group["hooks"]:
                command = handler["command"]
                prefix, path = command.split("{{ .home }}", 1)
                executable, sep, args = path.partition(" ")
                handler["command"] = prefix + shlex.quote(str(home) + executable) + sep + args
    return result


def _codex_hook_identity(command: str, *, resolve: bool = True) -> tuple[Path, tuple[str, ...]] | None:
    try:
        parts = shlex.split(command)
    except ValueError:
        return None
    if parts and Path(parts[0]).name in {"python3", "python"}:
        parts = parts[1:]
    if parts and Path(parts[0]).is_absolute():
        path = Path(parts[0])
        return (path.resolve() if resolve else path), tuple(parts[1:])
    return None


def _codex_hook_files(hooks: dict, home: Path, root: Path) -> dict[Path, Path]:
    files = {}
    for groups in hooks.values():
        for group in groups:
            for handler in group["hooks"]:
                target = _codex_hook_identity(handler["command"], resolve=False)
                if target is None:
                    raise ParityInstallError("canonical Codex hook has no absolute executable")
                path, _ = target
                files[path] = _hook_source(path, home, root)
    return files


def _codex_additions(existing: dict, desired: dict) -> dict:
    additions = {}
    for event, groups in desired.items():
        current = [
            (group.get("matcher"), handler)
            for group in _groups(existing, event)
            for handler in group.get("hooks", [])
        ]
        for group in groups:
            for handler in group["hooks"]:
                target = _codex_hook_identity(handler["command"])
                if target is None:
                    raise ParityInstallError(f"canonical Codex hook has no absolute executable for {event}")
                equivalent = [
                    matcher for matcher, current_handler in current
                    if _codex_hook_identity(current_handler.get("command", "")) == target
                ]
                if equivalent:
                    if group.get("matcher") not in equivalent:
                        raise ParityInstallError(f"existing Codex hook has a different matcher for {event}")
                    continue
                additions.setdefault(event, []).append({**group, "hooks": [handler]})
    return additions


def _codex_update(root: Path, home: Path, *, desired: dict | None = None) -> tuple[Path, bytes | None, bytes | None]:
    config = _destination(home / ".codex/config.toml", home)
    json_path = _destination(home / ".codex/hooks.json", home)
    raw = _read(config)
    cfg = _toml_object(raw or b"", config)
    inline = cfg.get("hooks", {})
    if not isinstance(inline, dict):
        raise ParityInstallError(f"expected Codex hooks table in {config}")
    json_raw = _read(json_path)
    external = _json_object(json_raw, json_path)
    hooks = external.get("hooks", {})
    if not isinstance(hooks, dict):
        raise ParityInstallError(f"expected Codex hooks object in {json_path}")
    features = cfg.get("features", {})
    if isinstance(features, dict) and features.get("hooks") is False:
        raise ParityInstallError(f"Codex native hooks are disabled in {config}")
    if desired is None:
        desired = _codex_groups(root, home)
    using_inline = any(event != "state" for event in inline)
    if json_raw is not None and not using_inline:
        additions = _codex_additions(hooks, desired)
        for event, groups in additions.items():
            hooks.setdefault(event, []).extend(groups)
        if additions:
            external["hooks"] = hooks
        return json_path, json_raw, _json_bytes(external) if additions else None
    existing = {event: _groups(inline, event) + _groups(hooks, event) for event in desired}
    additions = _codex_additions(existing, desired)
    if not additions:
        return config, raw, None
    append = []
    for event, groups in additions.items():
        for group in groups:
            append.append(f"[[hooks.{event}]]")
            if "matcher" in group:
                append.append("matcher = " + json.dumps(group["matcher"], ensure_ascii=False))
            for handler in group["hooks"]:
                append.append(f"[[hooks.{event}.hooks]]")
                append.extend(f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in handler.items())
            append.append("")
    new = (raw or b"") + ("\n" + "\n".join(append)).encode()
    _toml_object(new, config)
    return config, raw, new


def _pi_home(home: Path) -> Path:
    override = os.environ.get("PI_CODING_AGENT_DIR")
    return Path(override).expanduser() if override else home / ".pi/agent"


def _pi_update(root: Path, home: Path) -> tuple[Path, bytes | None, bytes | None]:
    path = _destination(_pi_home(home) / "settings.json", home)
    raw = _read(path)
    settings = _json_object(raw, path)
    extensions = settings.get("extensions", [])
    if not isinstance(extensions, list) or any(not isinstance(entry, str) for entry in extensions):
        raise ParityInstallError(f"invalid Pi extensions list in {path}")
    known = set()
    for entry in extensions:
        candidate = Path(entry.replace("~/", str(home) + "/", 1)) if entry.startswith("~/") else Path(entry)
        known.add((path.parent / candidate).resolve())
    if (path.parent / "extensions").is_dir():
        for item in (path.parent / "extensions").iterdir():
            known.add((item / "index.mjs" if item.is_dir() else item).resolve())
    additions = [str(root / f"pi-extensions/{name}/index.mjs") for name in PI_EXTENSIONS
                 if (root / f"pi-extensions/{name}/index.mjs").resolve() not in known]
    if additions:
        settings["extensions"] = [*extensions, *additions]
    return path, raw, _json_bytes(settings) if additions else None


def _write_config(path: Path, old: bytes | None, new: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = stat.S_IMODE(path.stat().st_mode) if old is not None else 0o600
    fd, temp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(new)
            stream.flush()
            os.fsync(stream.fileno())
        if _read(path) != old:
            raise ParityInstallError(f"settings changed during provisioning at {path}; rerun")
        if old is None:
            os.link(temp, path)
        else:
            os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def provision(root: Path, home: Path, prefix: Path, instructions: Path, account_ids: list[str], *,
              apply: bool = False) -> dict:
    """Plan first, then apply only the user-owned links and baseline hook changes."""
    links = {home / name: instructions for name in ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md")}
    codex_instructions = home / ".codex/AGENTS.md"
    if not os.path.lexists(codex_instructions):
        links[codex_instructions] = instructions
    hooks = _selected_claude_hooks(root, home)
    for path, target in _claude_hook_files(hooks, home, root).items():
        if path.is_relative_to(home / ".claude/hooks"):
            links[path] = target
    # Codex's secret-read gate uses the same link as the Claude baseline.
    links[home / ".claude/hooks/handoff-tools"] = root / "claude/hooks/handoff-tools"
    for name in ("adversary", "backend", "fable-deep", "ux"):
        links[home / f".claude/agents/{name}.md"] = root / f"claude/agents/{name}.md"
    # Codex and Pi share .agents/skills. Additional links can shadow that copy.
    for client in (".agents", ".claude"):
        for skill in SKILLS:
            links[home / client / "skills" / skill] = root / "skills" / skill
    for name in REPO_TOOLS:
        links[prefix / name] = root / "bin" / name
    if (root / "bin/ade-host-parity").is_file():
        links[prefix / "ade-host-parity"] = root / "bin/ade-host-parity"
    for name in SITE_TOOLS:
        links[prefix / name] = instructions.parent / "bin" / name
    for alias, native, product in (("gsed", "sed", "GNU sed"), ("gdate", "date", "GNU coreutils")):
        wanted = _gnu_tool(alias, native, product)
        if wanted.name != alias:
            links[prefix / alias] = wanted
    planned_links = {}
    for dest, target in links.items():
        path = _destination(dest, home)
        if _new_link(path, target):
            planned_links[path] = target

    settings_path = _destination(home / ".claude/settings.json", home)
    old = _read(settings_path)
    current = _json_object(old, settings_path)
    if current.get("disableAllHooks") is True:
        raise ParityInstallError(f"Claude hooks are disabled in {settings_path}")
    installed_hooks = current.get("hooks", {})
    if not isinstance(installed_hooks, dict):
        raise ParityInstallError(f"expected Claude hooks object at {settings_path}")
    for event in installed_hooks:
        _groups(installed_hooks, event)
    matcher_upgraded = _upgrade_archive_matcher(installed_hooks, hooks, home)
    needs_claude = not _hooks_present(installed_hooks, hooks, home) or matcher_upgraded
    codex_update = _codex_update(root, home)
    pi_update = _pi_update(root, home)

    selected = []
    if account_ids:
        indexed = {account.id: account for account in accounts.load_accounts(root / "config/claude-accounts.toml", home)}
        for name in dict.fromkeys(account_ids):
            if name not in indexed:
                raise ParityInstallError(f"unknown configured Claude account {name!r}")
            account = indexed[name]
            directory = Path(account.config_dir)
            if not directory.is_relative_to(home):
                raise ParityInstallError(f"Claude account {name!r} must be inside the user home")
            if refusals := accounts._refusals(directory):
                raise ParityInstallError("; ".join(refusals))
            for label in (*accounts.REQUIRED_LINKS, *accounts.OPTIONAL_LINKS):
                path = directory / label
                expected = home / ".claude" / label
                if os.path.lexists(path) and (not path.is_symlink() or path.resolve() != expected.resolve()):
                    raise ParityInstallError(f"refusing to replace an existing Claude account entry: {path}")
            selected.append(account)

    updates = [str(path) for path, _, new in (codex_update, pi_update) if new is not None]
    if needs_claude:
        updates.append(str(settings_path))
    profile_changes = []
    if apply:
        for path, target in planned_links.items():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.symlink_to(target)
        if needs_claude:
            merged, _, _ = claude_settings.merge(current, {"hooks": hooks}, str(home), roots=[root])
            if not _hooks_present(merged.get("hooks", {}), hooks, home):
                raise ParityInstallError("existing Claude hook matcher conflicts with the managed baseline")
            _write_config(settings_path, old, _json_bytes(merged))
        for path, before, new in (codex_update, pi_update):
            if new is not None:
                _write_config(path, before, new)
        for account in selected:
            profile_changes.extend(step for step in accounts.prepare(account, home)
                                   if step.startswith(("created ", "linked ", "tightened ")))
    return {
        "id": "host-parity",
        "action": "applied" if apply else "planned",
        "links": [str(path) for path in planned_links],
        "settings": updates,
        "claude_accounts": [account.id for account in selected],
        "changed": apply and bool(planned_links or updates or profile_changes),
    }
