"""Per-account Claude profiles for djbclark-ade routing (2026-12-05), without cswap and without touching the default login.

Claude Code keeps its credentials per `CLAUDE_CONFIG_DIR`: its own `.credentials.json`, and on macOS its own Keychain
item `Claude Code-credentials-<first 8 hex of sha256(NFC(dir string))>`
(https://code.claude.com/docs/en/authentication, "Credential management" and "Log in with multiple accounts").
A Paseo profile provider (`extends = "claude"` plus `env.CLAUDE_CONFIG_DIR`, https://paseo.sh/docs/custom-providers.md)
therefore runs a worker as that account while `~/.claude` and the plain `claude` provider stay on the default login.

This module is read-only except `prepare`, which writes only the profile dir, plus its parent only when that is missing (never `~/.claude`): it reads `config/claude-accounts.toml`, a profile's `.claude.json` (only
`oauthAccount.emailAddress`) and `~/.paseo/config.json` (only `agents.providers.<id>` env keys), and asks the Keychain
whether an item exists (attribute lookup without `-w`: it never decrypts, so it never prompts and never sees a token).
It never writes `~/.paseo/config.json`, never signs in, never prints a credential. `provider_entry` / the `provider`
subcommand only PRINT the JSON the operator adds (AGENTS.md order 11: live provider settings are the operator's).
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = REPO / "config" / "claude-accounts.toml"
SECURITY = "/usr/bin/security"
_ID_OK = set("abcdefghijklmnopqrstuvwxyz0123456789-")


class AccountConfigError(ValueError):
    """The accounts file is unreadable or an entry is malformed."""


@dataclass(frozen=True)
class Account:
    id: str
    email: str
    config_dir: str          # absolute, ~ expanded: the exact string exported as CLAUDE_CONFIG_DIR (it is hashed verbatim)
    paseo_provider: str
    label: str
    plan: str = ""


def _text(entry: dict[str, Any], key: str, *, required: bool = True) -> str:
    value = entry.get(key, "")
    if not isinstance(value, str) or (required and not value.strip()):
        raise AccountConfigError(f"[[account]] {entry.get('id', '?')!r}: {key} must be a non-empty string")
    return value.strip()


def _provider_id_ok(value: str) -> bool:
    """Paseo's custom-provider id rule: lowercase alphanumeric with hyphens, starting with a letter."""
    return bool(value) and value[0].isalpha() and value[0].islower() and set(value) <= _ID_OK


def expand_dir(raw: str, home: Path | None = None) -> str:
    """`~` and `~/x` become absolute under HOME; the result must be absolute. The string is NOT resolved or normalised
    further: Claude hashes the raw env value, so the same string must be used everywhere (provider env, keychain name)."""
    base = str(home if home is not None else Path.home())
    out = base if raw == "~" else base + raw[1:] if raw.startswith("~/") else raw
    if not os.path.isabs(out):
        raise AccountConfigError(f"config_dir {raw!r} must be absolute or start with ~/")
    return out


def default_claude_dir(home: Path | None = None) -> Path:
    return (home if home is not None else Path.home()) / ".claude"


def _same_file(a: str, b: str) -> bool:
    try:
        sa, sb = os.stat(a), os.stat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _is_default_login_dir(config_dir: str, home: Path | None) -> bool:
    """True for HOME itself, ~/.claude and anything under it, however it is spelled: trailing slash, `.`, `..`, symlinks,
    case variants (APFS is case-insensitive, so `~/.Claude` is `~/.claude`) and firmlink paths such as
    /System/Volumes/Data/Users/x/.claude. Two checks: the case-folded realpath strings (works for paths that do not
    exist yet), and (st_dev, st_ino) of the path and each of its existing ancestors against HOME and ~/.claude."""
    base = str(home if home is not None else Path.home())
    for cand in (os.path.normpath(config_dir).casefold(), os.path.realpath(config_dir).casefold()):
        for root in (os.path.normpath(base).casefold(), os.path.realpath(base).casefold()):
            default = os.path.join(root, ".claude")
            if cand == root or cand == default or cand.startswith(default + os.sep):
                return True
    default_dir = os.path.join(base, ".claude")
    if _same_file(config_dir, base):
        return True
    p = os.path.normpath(config_dir)
    while True:
        if _same_file(p, default_dir):
            return True
        parent = os.path.dirname(p)
        if parent == p:
            return False
        p = parent


def load_accounts(path: Path = DEFAULT_CONFIG, home: Path | None = None) -> list[Account]:
    try:
        data = tomllib.loads(Path(path).read_text())
    except (OSError, tomllib.TOMLDecodeError, RecursionError) as exc:
        raise AccountConfigError(f"{path}: {exc}") from exc
    entries = data.get("account", [])
    if not isinstance(entries, list):
        raise AccountConfigError(f"{path}: [[account]] must be an array of tables")
    out: list[Account] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise AccountConfigError(f"{path}: every [[account]] must be a table")
        acct = Account(
            id=_text(entry, "id"), email=_text(entry, "email").lower(),
            config_dir=expand_dir(_text(entry, "config_dir"), home),
            paseo_provider=_text(entry, "paseo_provider"), label=_text(entry, "label"),
            plan=_text(entry, "plan", required=False),
        )
        if not _provider_id_ok(acct.paseo_provider) or not _provider_id_ok(acct.id):
            raise AccountConfigError(f"[[account]] {acct.id!r}: id and paseo_provider must match [a-z][a-z0-9-]*")
        if acct.paseo_provider in ("claude", "codex"):
            raise AccountConfigError(f"[[account]] {acct.id!r}: paseo_provider must be a new profile id, not a built-in provider")
        if _is_default_login_dir(acct.config_dir, home):
            raise AccountConfigError(f"[[account]] {acct.id!r}: config_dir {acct.config_dir!r} is HOME or the default login's ~/.claude; "
                                     "a profile needs its own directory")
        out.append(acct)
    for attr in ("id", "paseo_provider", "config_dir", "email"):
        values = [getattr(a, attr) for a in out]
        if len(values) != len(set(values)):
            raise AccountConfigError(f"{path}: duplicate {attr} among [[account]] entries")
    return out


def keychain_service(config_dir: str) -> str:
    """Keychain service name Claude Code derives on macOS: the 8-hex head of sha256 over the NFC-normalised, unresolved
    CLAUDE_CONFIG_DIR string (the formula cswap's session.py documents from the Claude Code binary)."""
    digest = hashlib.sha256(unicodedata.normalize("NFC", config_dir).encode("utf-8")).hexdigest()[:8]
    return f"Claude Code-credentials-{digest}"


def provider_entry(acct: Account) -> dict[str, Any]:
    """The `agents.providers.<id>` value for ~/.paseo/config.json (printed for the operator, never written here)."""
    return {"extends": "claude", "label": acct.label, "env": {"CLAUDE_CONFIG_DIR": acct.config_dir}}


def login_command(acct: Account) -> list[str]:
    """argv of the one-time interactive sign-in; the operator runs it (a browser OAuth step), this module never does."""
    return ["env", f"CLAUDE_CONFIG_DIR={acct.config_dir}", "claude", "auth", "login"]


# What a profile must share with the default login so its workers run under the same hooks, deny rules and global
# instructions (no managed-settings file exists on this machine, so they live only in ~/.claude). REQUIRED links are a
# readiness condition; the others are advisory (skills/agents/commands are conveniences, not gates).
REQUIRED_LINKS = ("settings.json", "CLAUDE.md")
OPTIONAL_LINKS = ("agents", "skills", "commands", "rules")


def link_state(acct: Account, name: str, home: Path | None = None) -> bool:
    """`<profile>/<name>` is a symlink whose realpath is the default login's `<name>` (which must exist)."""
    mine, theirs = Path(acct.config_dir) / name, default_claude_dir(home) / name
    return mine.is_symlink() and theirs.exists() and os.path.realpath(mine) == os.path.realpath(theirs)


def dir_private(path: Path) -> bool:
    """lstat: a real directory (not a symlink), owned by this user, no group/other access."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and (st.st_mode & 0o077) == 0


def parent_safe(path: Path) -> bool:
    """The profile's parent: a real directory (not a symlink) owned by this user or root that group/other cannot write to, so
    nobody else can swap the profile dir. It may be world-READABLE (HOME is): the profile dir's own 0700 is what keeps the
    transcripts private, and prepare never changes a parent that already exists."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid in (os.getuid(), 0) and (st.st_mode & 0o022) == 0


class PrepareRefused(ValueError):
    """prepare found something it must not touch; nothing was written."""


def _refusals(d: Path) -> list[str]:
    out: list[str] = []
    if os.path.lexists(d.parent) and not parent_safe(d.parent):
        out.append(f"REFUSED {d.parent}: the profile's parent must be a real directory (no symlink) owned by you or root "
                   "and not group/other-writable; fix it by hand")
    if os.path.lexists(d):
        try:
            st = os.lstat(d)
        except OSError as exc:
            return out + [f"REFUSED {d}: {exc}"]
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            out.append(f"REFUSED {d}: not a real directory owned by you (symlink, dangling link, file or other owner); "
                       "fix it by hand")
    return out


def _tighten(d: Path) -> bool:
    """chmod the profile dir itself to 0700 through an O_NOFOLLOW descriptor, so a swap between the check and the chmod
    cannot redirect it. Returns True when the mode changed."""
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise PrepareRefused(f"REFUSED {d}: owner changed under us")
        if st.st_mode & 0o077:
            os.fchmod(fd, 0o700)
            return True
        return False
    finally:
        os.close(fd)


def prepare(acct: Account, home: Path | None = None) -> list[str]:
    """Create the profile dir mode 0700 (its parent too, only when missing) and link the shared files from the default login INTO
    THE PROFILE. Every refusal is checked before the first write and raises PrepareRefused (nothing is created or linked). Never
    changes an existing parent's mode, never touches ~/.claude, never replaces an existing real file, never signs in."""
    d = Path(acct.config_dir)
    refused = _refusals(d)
    if refused:
        raise PrepareRefused("\n".join(refused))
    done: list[str] = []
    for path in (d.parent, d):
        if not os.path.lexists(path):
            path.mkdir(mode=0o700)
            done.append(f"created {path} (0700)")
    try:
        if _tighten(d):
            done.append(f"tightened {d} to 0700")
    except OSError as exc:
        raise PrepareRefused(f"REFUSED {d}: {exc}") from exc
    default = default_claude_dir(home)
    for name in REQUIRED_LINKS + OPTIONAL_LINKS:
        target, link = default / name, d / name
        if not target.exists():
            done.append(f"skipped {name}: {target} does not exist")
        elif link.is_symlink() or not link.exists():
            if not link_state(acct, name, home):
                link.unlink(missing_ok=True)
                link.symlink_to(target)
                done.append(f"linked {link} -> {target}")
        else:
            done.append(f"LEFT {link}: a real file or dir is there; move it aside to link it")
    return done


def profile_identity(config_dir: str) -> str | None:
    """`oauthAccount.emailAddress` of `<dir>/.claude.json` (lower-cased), or None. Nothing else is read."""
    try:
        raw = json.loads((Path(config_dir) / ".claude.json").read_text())
        mail = raw["oauthAccount"]["emailAddress"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    return mail.strip().lower() or None if isinstance(mail, str) else None


def credentials_file_valid(config_dir: str) -> bool:
    """`<dir>/.credentials.json` parses as an object holding a `claudeAiOauth` key. Only key presence is checked; no value is read
    into the result, so a stray `{}` or an empty file is not a sign-in."""
    try:
        raw = json.loads((Path(config_dir) / ".credentials.json").read_text())
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(raw, dict) and isinstance(raw.get("claudeAiOauth"), dict)


def keychain_item_exists(service: str, *, run: Callable[..., Any] = subprocess.run) -> bool:
    """Whether a generic-password item with this service exists. Attribute-only (`-s`, no `-w`): nothing is decrypted."""
    if not os.path.exists(SECURITY):
        return False
    try:
        r = run([SECURITY, "find-generic-password", "-s", service], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def paseo_provider_env_dir(provider: str, config_path: Path | None = None) -> tuple[bool, str | None]:
    """(provider is defined, its env.CLAUDE_CONFIG_DIR or None) from ~/.paseo/config.json; only those two facts are read."""
    path = config_path or Path.home() / ".paseo" / "config.json"
    try:
        entry = json.loads(path.read_text())["agents"]["providers"][provider]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return False, None
    env = entry.get("env") if isinstance(entry, dict) else None
    value = env.get("CLAUDE_CONFIG_DIR") if isinstance(env, dict) else None
    return True, value if isinstance(value, str) else None


_JS_IDENT_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
_JS_IDENT_PART = _JS_IDENT_START | frozenset("0123456789")
_JS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
_JS_REGEX_PREFIX_CHARS = frozenset("({[,;:=!&|?+-*%^~<>")
_JS_REGEX_PREFIX_KEYWORDS = frozenset({
    "await", "case", "delete", "do", "else", "in", "instanceof", "new", "of",
    "return", "throw", "typeof", "void", "yield",
})


def _python_dict_keys(path: Path, name: str) -> set[str] | None:
    """Return string keys of a top-level dict literal binding in a Python file, without executing it."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError):
        return None
    matches: list[ast.expr | None] = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            matches.append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            matches.append(node.value)
    if len(matches) != 1 or not isinstance(matches[0], ast.Dict):
        return None
    keys: set[str] = set()
    for key in matches[0].keys:
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            return None
        keys.add(key.value)
    return keys


def _skip_js_trivia(src: str, i: int) -> int | None:
    """Advance past JS whitespace and // or /* */ comments; None on an unterminated block comment."""
    n = len(src)
    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
        elif src.startswith("//", i):
            nl = src.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end == -1:
                return None
            i = end + 2
        else:
            break
    return i


def _skip_js_string(src: str, i: int) -> int | None:
    """Advance past a JS string literal (single, double, or plain backtick template); None if malformed."""
    quote = src[i]
    n = len(src)
    i += 1
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            if i > n:
                return None
        elif quote == "`" and ch == "$" and i + 1 < n and src[i + 1] == "{":
            return None
        elif ch == quote:
            return i + 1
        elif quote != "`" and ch in ("\n", "\r"):
            return None
        else:
            i += 1
    return None


def _parse_js_quoted_key(src: str, i: int) -> tuple[str, int] | None:
    quote = src[i]
    n = len(src)
    i += 1
    chars: list[str] = []
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 1
            if i >= n or src[i] not in _JS_ESCAPES:
                return None
            chars.append(_JS_ESCAPES[src[i]])
            i += 1
        elif ch == quote:
            return "".join(chars), i + 1
        elif ch in ("\n", "\r"):
            return None
        else:
            chars.append(ch)
            i += 1
    return None


def _skip_js_regex(src: str, i: int) -> int | None:
    """Advance past a JS regex literal starting at `/`; None if unterminated or newline-containing."""
    n = len(src)
    i += 1
    in_class = False
    while i < n:
        ch = src[i]
        if ch in ("\n", "\r"):
            return None
        if ch == "\\":
            if i + 1 >= n or src[i + 1] in ("\n", "\r"):
                return None
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < n and src[i].isalpha():
                i += 1
            return i
        i += 1
    return None


def _skip_js_template_part(src: str, i: int) -> tuple[str, int] | None:
    """Advance inside a JS template literal until closing backtick ('end') or `${` ('expr')."""
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            if i > n:
                return None
        elif ch == "`":
            return "end", i + 1
        elif ch == "$" and i + 1 < n and src[i + 1] == "{":
            return "expr", i + 2
        else:
            i += 1
    return None


def _skip_js_property_value(src: str, i: int) -> tuple[str, int] | None:
    """Advance across one object property's value until its terminating `,` or `}` at depth 0."""
    n = len(src)
    stack: list[str] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closers = {"}": "{", ")": "(", "]": "["}
    has_token = False
    while i < n:
        nxt = _skip_js_trivia(src, i)
        if nxt is None or nxt >= n:
            return None
        i = nxt
        ch = src[i]
        if not stack and ch in (",", "}"):
            if not has_token:
                return None
            return ch, i + 1
        has_token = True
        if ch in ("'", '"', "`"):
            nxt = _skip_js_string(src, i)
            if nxt is None:
                return None
            i = nxt
        elif ch == "/":
            # Reject unquoted `/` (regex literal or division); `//` and `/*` were already skipped as trivia.
            return None
        elif ch in pairs:
            stack.append(ch)
            i += 1
        elif ch in closers:
            if not stack or stack[-1] != closers[ch]:
                return None
            stack.pop()
            i += 1
        else:
            i += 1
    return None


def _parse_js_object_keys(src: str, start: int) -> tuple[set[str], int] | None:
    """Parse top-level bare-identifier or quoted keys of a JS object literal starting right after `{`."""
    n = len(src)
    i = start
    keys: set[str] = set()
    while i < n:
        nxt = _skip_js_trivia(src, i)
        if nxt is None or nxt >= n:
            return None
        i = nxt
        ch = src[i]
        if ch == "}":
            return keys, i + 1
        if ch in ("'", '"'):
            parsed = _parse_js_quoted_key(src, i)
            if parsed is None:
                return None
            key, i = parsed
        elif ch in _JS_IDENT_START:
            j = i + 1
            while j < n and src[j] in _JS_IDENT_PART:
                j += 1
            key, i = src[i:j], j
        else:
            return None
        nxt = _skip_js_trivia(src, i)
        if nxt is None or nxt >= n or src[nxt] != ":":
            return None
        val_end = _skip_js_property_value(src, nxt + 1)
        if val_end is None:
            return None
        delim, i = val_end
        keys.add(key)
        if delim == "}":
            return keys, i
    return None


def _js_object_keys(path: Path, name: str) -> set[str] | None:
    """Return top-level keys of `export const <name> = { ... }` (or `const <name> = { ... }`) in a JS module."""
    try:
        src = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    decl_re = re.compile(rf"(?:export\s+)?const\s+{re.escape(name)}(?![A-Za-z0-9_$])")
    n = len(src)
    i = 0
    depth = 0
    template_depths: list[int] = []
    matches: list[set[str]] = []
    can_start_regex = True
    after_dot = False
    while i < n:
        nxt = _skip_js_trivia(src, i)
        if nxt is None:
            return None
        i = nxt
        if i >= n:
            break
        ch = src[i]
        if ch in ("'", '"'):
            nxt = _skip_js_string(src, i)
            if nxt is None:
                return None
            i = nxt
            can_start_regex = False
            after_dot = False
            continue
        if ch == "`":
            part = _skip_js_template_part(src, i + 1)
            if part is None:
                return None
            kind, i = part
            if kind == "expr":
                template_depths.append(depth)
                depth += 1
                can_start_regex = True
            else:
                can_start_regex = False
            after_dot = False
            continue
        if ch == "/":
            if can_start_regex:
                nxt = _skip_js_regex(src, i)
                if nxt is None:
                    return None
                i = nxt
                can_start_regex = False
            else:
                i += 1
                can_start_regex = True
            after_dot = False
            continue
        if ch == "{":
            depth += 1
            can_start_regex = True
            after_dot = False
            i += 1
            continue
        if ch == "}":
            depth -= 1
            if depth < 0:
                return None
            if template_depths and depth == template_depths[-1]:
                template_depths.pop()
                part = _skip_js_template_part(src, i + 1)
                if part is None:
                    return None
                kind, i = part
                if kind == "expr":
                    template_depths.append(depth)
                    depth += 1
                    can_start_regex = True
                else:
                    can_start_regex = False
                after_dot = False
                continue
            can_start_regex = False
            after_dot = False
            i += 1
            continue
        if ch in _JS_IDENT_START:
            if depth == 0 and not after_dot and (i == 0 or src[i - 1] not in _JS_IDENT_PART):
                m = decl_re.match(src, i)
                if m is not None:
                    j = _skip_js_trivia(src, m.end())
                    if j is None or j >= n or src[j] != "=":
                        return None
                    j = _skip_js_trivia(src, j + 1)
                    if j is None or j >= n or src[j] != "{":
                        return None
                    parsed = _parse_js_object_keys(src, j + 1)
                    if parsed is None:
                        return None
                    keys, i = parsed
                    matches.append(keys)
                    can_start_regex = False
                    after_dot = False
                    continue
            j = i + 1
            while j < n and src[j] in _JS_IDENT_PART:
                j += 1
            word = src[i:j]
            can_start_regex = (not after_dot) and word in _JS_REGEX_PREFIX_KEYWORDS
            after_dot = False
            i = j
            continue
        can_start_regex = ch in _JS_REGEX_PREFIX_CHARS
        after_dot = ch == "."
        i += 1
    if depth != 0 or template_depths or len(matches) != 1:
        return None
    return matches[0]


def ade_yolo_provider_registered(provider: str, *, repo_root: Path | None = None) -> bool:
    """True only when `provider` is registered in both bin/paseo_yolo.py and plugins/ade-yolo/server/yolo-lib.mjs."""
    if not isinstance(provider, str) or not provider:
        return False
    root = repo_root or REPO
    py_keys = _python_dict_keys(root / "bin" / "paseo_yolo.py", "YOLO_MODE_BY_PROVIDER")
    js_keys = _js_object_keys(root / "plugins" / "ade-yolo" / "server" / "yolo-lib.mjs", "YOLO_BY_PROVIDER")
    return py_keys is not None and js_keys is not None and provider in py_keys and provider in js_keys


def status_row(acct: Account, *, paseo_config: Path | None = None, run: Callable[..., Any] = subprocess.run,
               home: Path | None = None, repo_root: Path | None = None) -> dict[str, Any]:
    """One account's readiness. `ready` needs: the dir, a sign-in as the RIGHT email, a stored credential, the Paseo
    provider pointing at exactly this dir, and ade-yolo table registration."""
    d = Path(acct.config_dir)
    identity = profile_identity(acct.config_dir)
    plain = credentials_file_valid(acct.config_dir)
    service = keychain_service(acct.config_dir)
    keychain = keychain_item_exists(service, run=run)
    defined, provider_dir = paseo_provider_env_dir(acct.paseo_provider, paseo_config)
    checks = {
        "dir_exists": d.is_dir(),
        "dir_private": dir_private(d) and parent_safe(d.parent),
        "shared_settings": all(link_state(acct, n, home) for n in REQUIRED_LINKS),
        "signed_in_as_expected": identity == acct.email,
        "credential_stored": plain or keychain,
        "paseo_provider_defined": defined,
        "paseo_provider_points_here": provider_dir == acct.config_dir,
        "ade_yolo_registered": ade_yolo_provider_registered(acct.paseo_provider, repo_root=repo_root),
    }
    return {
        "id": acct.id, "email": acct.email, "config_dir": acct.config_dir, "paseo_provider": acct.paseo_provider,
        "identity": identity, "keychain_service": service, "credentials_file": plain, "keychain_item": keychain,
        "checks": checks, "ready": all(checks.values()),
        "optional_links": {n: link_state(acct, n, home) for n in OPTIONAL_LINKS},
        "next": next_step(acct, checks),
    }


def next_step(acct: Account, checks: dict[str, bool]) -> str | None:
    if not checks["dir_exists"] or not checks["dir_private"] or not checks["shared_settings"]:
        return f"operator: run `ade-claude-account prepare {acct.id}` first (private 0700 dir + settings.json/CLAUDE.md links)"
    if not checks["credential_stored"] or not checks["signed_in_as_expected"]:
        return "operator: sign in once: " + shlex.join(login_command(acct))
    if not checks["paseo_provider_defined"] or not checks["paseo_provider_points_here"]:
        return f"operator: add provider {acct.paseo_provider!r} to ~/.paseo/config.json (print it: ade-claude-account provider {acct.id}) and `paseo reload`"
    if not checks.get("ade_yolo_registered", True):
        return (
            f"operator: add provider {acct.paseo_provider!r} to YOLO_BY_PROVIDER in "
            "plugins/ade-yolo/server/yolo-lib.mjs and YOLO_MODE_BY_PROVIDER in "
            "bin/paseo_yolo.py (mode bypassPermissions; see docs/claude-account-profiles.md section E step 3)"
        )
    return None
