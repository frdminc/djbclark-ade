"""Build and parse Paseo display names and read the structured window registry.

Current window names are LEAD <repo>, WORKERS <repo>, OTHER <repo> and WATCH all.
Registry boxes keep the stable singular WORKER value. Older display formats
are accepted for migration. Use structured labels and registry entries for
ownership and routing.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import NamedTuple

KINDS = ("LEAD", "WORKER", "OTHER")  # structured boxes
DISPLAY_KIND = {"LEAD": "LEAD", "WORKER": "WORKERS", "OTHER": "OTHER"}
WATCH_NAME = "WATCH all"
LEGACY_KINDS = ("MAIN", "WORKERS", "USER")  # the 2026-11-13 names of the same three boxes
BOX_OF = {"LEAD": "LEAD", "WORKER": "WORKER", "OTHER": "OTHER", "MAIN": "LEAD", "WORKERS": "WORKER", "USER": "OTHER"}
NAME_LIMIT = 100  # docs/workspace-layout.md: keep a window or tab name under ~100 characters
MAX_REGISTRY_BYTES = 1_048_576  # bounded regular-file read for window registries
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
UUID_PAT = re.compile(UUID_RE)
WKS_RE = re.compile(r"wks_[A-Za-z0-9]+")
LEAD_WORD_RE = re.compile(r"\bLEAD\b")
LEAD_TAB_RE = re.compile(r"^LEAD(?:\s|$)")
_LEAD_CASE_PREFIX_RE = re.compile(r"^lead(?:\s+(.*))?$", re.IGNORECASE)
_CURRENT_RE = re.compile(rf"(LEAD|WORKERS|OTHER) ({REPO_RE.pattern})")
_OLD_RE = re.compile(rf"^({'|'.join(KINDS + LEGACY_KINDS)}) ({REPO_RE.pattern}) \((.+)\)$")
_LEGACY_WORKERS_RE = re.compile(rf"^(workers|WORKERS) (.+) ({UUID_RE})$")
_LEGACY_MAIN_RE = re.compile(r"^MAIN (.+)$")


class Name(NamedTuple):
    kind: str   # display spelling, including historical kinds
    repo: str
    work: str

    @property
    def box(self) -> str:
        """LEAD, WORKER or OTHER, whichever spelling of the kind the name uses."""
        return BOX_OF[self.kind]

    @property
    def current(self) -> bool:
        """True when the display name uses the current format."""
        return not self.work and self.kind in DISPLAY_KIND.values()


class Legacy(NamedTuple):
    kind: str            # "WORKERS" or "MAIN" (legacy spellings; `migrated_name` maps them onto WORKER and LEAD)
    middle: str
    lead: str | None  # the lead id of a workers window, None for MAIN


def is_home(cwd: str) -> bool:
    return os.path.realpath(os.path.expanduser(cwd)) == os.path.realpath(Path.home())


def is_watcher_role(role: object) -> bool:
    return isinstance(role, str) and role.strip().lower() in {
        "watch-all", "watcher", "load-watch", "load_watch", "load-watcher", "controller", "operator",
    }


def has_lead_word(name: object) -> bool:
    """True when a display title contains the standalone uppercase word `LEAD`."""
    return isinstance(name, str) and bool(LEAD_WORD_RE.search(name))


def has_lead_prefix(name: object) -> bool:
    """True when a tab title starts with the standalone uppercase word `LEAD`."""
    return isinstance(name, str) and bool(LEAD_TAB_RE.match(name))


def _fit_limit(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if text.endswith(")") and " (" in text:
        head, _, _ = text.rpartition(" (")
        room = limit - len(head) - len(" ()")
        if room >= 1:
            inner = text[len(head) + 2:-1][:room].rstrip()
            if inner:
                return f"{head} ({inner})"
        return head[:limit].rstrip()
    return text[:limit].rstrip()


def lead_tab_name(current_or_topic: str | None = None, *, repo: str | None = None, limit: int = NAME_LIMIT) -> str:
    """Format a lead's Paseo tab title so it always starts with `LEAD`.

    Workers must never call this helper (use `tab_name` for worker/other tabs).
    Names are UI labels only; structured `ade.*` labels remain authoritative.
    """
    clean_repo = repo.strip() if isinstance(repo, str) and REPO_RE.fullmatch(repo.strip()) else None
    raw = current_or_topic if isinstance(current_or_topic, str) else ""
    text = " ".join("".join(c if c.isprintable() else " " for c in raw).split())
    if not text or text == "-":
        candidate = f"LEAD {clean_repo}" if clean_repo else "LEAD"
        return _fit_limit(candidate, limit)
    if has_lead_prefix(text):
        return _fit_limit(text, limit)
    m = _LEAD_CASE_PREFIX_RE.fullmatch(text)
    if m:
        rest = (m.group(1) or "").strip()
        if rest:
            candidate = f"LEAD {rest}"
        else:
            candidate = f"LEAD {clean_repo}" if clean_repo else "LEAD"
        return _fit_limit(candidate, limit)
    if clean_repo:
        if text == clean_repo or text.startswith(f"{clean_repo} ") or text.startswith(f"{clean_repo}("):
            candidate = f"LEAD {text}"
        elif text.startswith("(") and text.endswith(")") and len(text) > 2:
            candidate = f"LEAD {clean_repo} {text}"
        else:
            candidate = f"LEAD {clean_repo} ({text})"
    else:
        candidate = f"LEAD {text}"
    return _fit_limit(candidate, limit)


def lead_pins_state_path() -> Path:
    env_path = (os.environ.get("ADE_LEAD_PINS_STATE") or "").strip()
    if env_path:
        return Path(env_path)
    return Path.home() / ".local/state/djbclark-ade/lead-pins.json"


def read_lead_pins(path: Path | None = None) -> dict[str, dict[str, dict]]:
    """Read LEAD-window auto-pin tracking state (`{"pinned": {...}, "unpinned": {...}}`)."""
    target = path or lead_pins_state_path()
    try:
        text = _read_regular_file(target)
    except FileNotFoundError:
        return {"pinned": {}, "unpinned": {}}
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("lead-pins state must be a JSON object")
    out: dict[str, dict[str, dict]] = {"pinned": {}, "unpinned": {}}
    for section in ("pinned", "unpinned"):
        raw = data.get(section)
        if raw is None:
            continue
        if not isinstance(raw, dict):
            raise ValueError(f"lead-pins {section!r} must be an object")
        for key, meta in raw.items():
            if isinstance(key, str) and key and isinstance(meta, dict):
                out[section][key] = dict(meta)
    return out


def write_lead_pins(state: dict[str, dict[str, dict]], path: Path | None = None) -> None:
    """Atomically write LEAD-window auto-pin tracking state with 0600 permissions."""
    target = path or lead_pins_state_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "pinned": dict(sorted((state.get("pinned") or {}).items())),
        "unpinned": dict(sorted((state.get("unpinned") or {}).items())),
    }
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=target.name + ".")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def check_repo(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
        raise ValueError(f"repo name {repo!r} must match [A-Za-z0-9][A-Za-z0-9._-]*; pass an explicit --repo")
    return repo


def check_work(work: str) -> str:
    if work and (not work.isprintable() or work.strip() != work or len(work) >= NAME_LIMIT):
        raise ValueError(f"window work must be trimmed and printable with fewer than {NAME_LIMIT} characters")
    return work


def build(kind: str, repo: str, work: str | None = None) -> str:
    """Build a display name from a structured box. Older callers may still pass work."""
    if kind not in DISPLAY_KIND:
        raise ValueError(f"kind must be one of {KINDS}, not {kind!r}")
    name = f"{DISPLAY_KIND[kind]} {check_repo(repo)}"
    if len(name) > NAME_LIMIT:
        raise ValueError(f"window name `{name}` exceeds {NAME_LIMIT} characters; shorten the repo name")
    return name


def parse(name: str) -> Name | None:
    """Read a current repo title or a historical parenthesized title for display."""
    if not isinstance(name, str):
        return None
    if m := _CURRENT_RE.fullmatch(name):
        return Name(*m.groups(), "")
    if m := _OLD_RE.fullmatch(name):
        return Name(*m.groups())
    return None


def parse_legacy(name: str) -> Legacy | None:
    """A pre-2026-11-13-ruling name (see module doc), or None. A name `parse` accepts is never legacy."""
    if not isinstance(name, str) or parse(name):
        return None
    m = _LEGACY_WORKERS_RE.match(name)
    if m and m.group(2).strip() == m.group(2):
        return Legacy("WORKERS", m.group(2), m.group(3))
    m = _LEGACY_MAIN_RE.match(name)
    if m and m.group(1).strip() == m.group(1):
        return Legacy("MAIN", m.group(1), None)
    return None


def normalize_work(middle: str, repo: str) -> str:
    """A legacy middle `<repo> Wave 7` becomes the work `Wave 7` (the repo is now its own field); else unchanged."""
    prefix = f"{repo} "
    rest = middle[len(prefix):].strip() if middle.startswith(prefix) else ""
    return rest or middle.strip()


def migrated_name(legacy: Legacy, repo: str) -> str:
    return build(BOX_OF[legacy.kind], repo)


def current_name(name: Name) -> str:
    """Format a parsed repo window under the current display convention."""
    return build(name.box, name.repo)


TAB_PREFIX = {"LEAD": "worker", "WORKER": "worker", "OTHER": "other"}  # the first word of a tab name, by box


_FILLER = re.compile(
    r"^(?:please|(?:can|could|would) you|help me(?: with)?|"
    r"(?:fix|review|check|investigate|update|implement|add|remove|run|look at|work on|set up)"
    r"(?: (?:the|a|an|this|my))?)\b[\s,:-]*", re.IGNORECASE,
)
_TRIVIAL = re.compile(r"(?:hi|hello|hey|thanks|thank you|/steps)[.!?]*", re.IGNORECASE)


def tab_topic(raw: str) -> str | None:
    """Normalize supplied topic text into a compact, single-line tab label."""
    text = " ".join("".join(c for c in raw if c.isprintable() or c.isspace()).split())
    if _TRIVIAL.fullmatch(text):
        return None
    text = re.sub(r"(?<=\w)[_-](?=[a-zA-Z])", " ", text)
    while match := _FILLER.match(text):
        text = text[match.end():]
    words = text.strip(" .,:;!?-").split()[:4]
    topic = " ".join(words)
    if _TRIVIAL.fullmatch(topic):
        return None
    if len(topic) > 20:
        cut = topic[:20]
        if not topic[20].isspace() and " " in cut:
            cut = cut.rsplit(" ", 1)[0]
        topic = cut.rstrip(" .,:;!?-")
    return topic or None


def tab_name(box: str, slice_name: str, lead: str | None = None, worktree: str | None = None) -> str:
    """Concise, human-understandable tab name: `worker <slice>` (or `other <slice>` in the OTHER box), with
    ` [wt: <worktree dir basename>]` when the launch names a worktree.

    Operator ruling 2026-11-25: lead ownership lives in the structured `ade.lead` label, never in the display tab name;
    the optional `lead` parameter is accepted for call-site compatibility and ignored. The worktree part is a display hint,
    so a name over NAME_LIMIT shortens it (with `~`) rather than failing."""
    _ = lead  # ownership is carried by --label ade.lead=<lead>, not the tab title
    topic = tab_topic(slice_name)
    base = f"{TAB_PREFIX[box]} {topic}" if topic else TAB_PREFIX[box]
    if not worktree:
        return base
    d = os.path.basename(os.path.realpath(worktree).rstrip("/")) or worktree
    d = "".join(c for c in d if c.isprintable() and c not in "[]\n")
    room = NAME_LIMIT - len(base) - len(" [wt: ]")
    if not d or room < 1:
        return base
    return f"{base} [wt: {d if len(d) <= room else d[:room - 1] + '~'}]"


def _read_regular_file(path: Path, *, max_bytes: int = MAX_REGISTRY_BYTES, anchor_dir: Path | None = None) -> str:
    """Bounded regular-file read (no symlinks, no FIFOs/devices/dirs, optional anchor dir)."""
    if anchor_dir is not None:
        try:
            ast = os.lstat(anchor_dir)
        except FileNotFoundError:
            raise FileNotFoundError(str(path)) from None
        if not (stat.S_ISDIR(ast.st_mode) or (stat.S_ISLNK(ast.st_mode) and anchor_dir.is_dir())):
            raise OSError(f"state dir is not a directory: {anchor_dir}")
        anchor_real = Path(os.path.realpath(anchor_dir))
        parent_real = Path(os.path.realpath(path.parent))
        if parent_real != anchor_real:
            raise ValueError(f"registry path {path} escapes anchor directory {anchor_dir}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"registry path is not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"registry file exceeds {max_bytes} bytes: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(65536, max_bytes - total + 1))
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"registry file exceeds {max_bytes} bytes: {path}")
            chunks.append(buf)
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"registry file is not valid UTF-8: {path}") from exc


def normalize_window_entry(wks: str, raw: object) -> dict:
    """Validate and normalize one structured window metadata record.

    Raises ValueError on malformed authority (non-dict, mismatched windowId, invalid explicit box,
    or invalid typed metadata fields) so mutators fail closed rather than degrading to display titles.
    """
    if not isinstance(wks, str) or not WKS_RE.fullmatch(wks):
        raise ValueError(f"bad window id: {wks!r}")
    if not isinstance(raw, dict):
        raise ValueError(f"bad entry for {wks}")
    out: dict[str, str] = {"windowId": wks}
    if "windowId" in raw:
        if raw["windowId"] != wks:
            raise ValueError(f"mismatched windowId for {wks}: {raw['windowId']!r}")
    if "box" in raw:
        raw_box = raw["box"]
        if not isinstance(raw_box, str) or "\n" in raw_box or "\r" in raw_box or raw_box.strip().upper() not in BOX_OF:
            raise ValueError(f"invalid box for {wks}: {raw_box!r}")
        out["box"] = BOX_OF[raw_box.strip().upper()]
    if "repo" in raw:
        raw_repo = raw["repo"]
        if not isinstance(raw_repo, str) or "\n" in raw_repo or "\r" in raw_repo or not REPO_RE.fullmatch(raw_repo.strip()):
            raise ValueError(f"invalid repo for {wks}: {raw_repo!r}")
        out["repo"] = raw_repo.strip()
    if "lead" in raw:
        raw_lead = raw["lead"]
        if not isinstance(raw_lead, str) or "\n" in raw_lead or "\r" in raw_lead or not UUID_PAT.fullmatch(raw_lead.strip()):
            raise ValueError(f"invalid lead for {wks}: {raw_lead!r}")
        out["lead"] = raw_lead.strip()
    for key in ("cwd", "work"):
        if key in raw:
            val = raw[key]
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"invalid {key} for {wks}: {val!r}")
            out[key] = val
    return out


def read_window_registry(path: Path, *, anchor_dir: Path | None = None) -> tuple[set[str], dict[str, dict]]:
    """Read `<lead>.windows.json` -> `(window_ids, entries)`.

    Older records with only `{"windows": [...]}` (no `"entries"` key) load cleanly with empty `entries`.
    Corrupt JSON, symlinks/FIFOs, an explicit `"entries": null`, orphan entries absent from `"windows"`,
    or invalid explicit field values raise ValueError/OSError (callers fail closed).
    """
    try:
        text = _read_regular_file(path, anchor_dir=anchor_dir)
    except FileNotFoundError:
        return set(), {}
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("registry root must be an object")
    if "windows" not in data:
        raise ValueError("missing windows list")
    ids = data["windows"]
    if not isinstance(ids, list) or not all(isinstance(i, str) and WKS_RE.fullmatch(i) for i in ids):
        raise ValueError("bad window id")
    id_set = set(ids)
    if "entries" not in data:
        return id_set, {}
    raw_entries = data["entries"]
    if not isinstance(raw_entries, dict):
        raise ValueError("bad entries map")
    entries: dict[str, dict] = {}
    for wks, raw in raw_entries.items():
        if not isinstance(wks, str) or not WKS_RE.fullmatch(wks) or wks not in id_set:
            raise ValueError(f"entry {wks!r} is not in windows list")
        entries[wks] = normalize_window_entry(wks, raw)
    return id_set, entries


def write_window_registry(path: Path, ids: set[str], entries: dict[str, dict] | None = None) -> None:
    """Atomically write `<lead>.windows.json` with both `"windows"` (backward compatible) and structured `"entries"`."""
    if not all(isinstance(i, str) and WKS_RE.fullmatch(i) for i in ids):
        raise ValueError("bad window id")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, object] = {"windows": sorted(ids)}
    if entries:
        clean_entries = {w: normalize_window_entry(w, entries[w]) for w in sorted(ids) if w in entries and entries[w]}
        if clean_entries:
            payload["entries"] = clean_entries
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def default_worker_run_state_dir() -> Path:
    return Path(os.environ.get("ADE_WORKER_RUN_STATE") or Path.home() / ".local/state/ade/worker-run")


def all_registered_windows(state_dir: Path | None = None) -> dict[str, dict]:
    """Best-effort map of `workspaceId -> structured metadata` across all `<lead>.windows.json` files.

    Used by read-only classifiers (such as `ade-pin-workspaces`) so a human-renamed WORKER or OTHER box keeps
    its structured classification. Unreadable or malformed files are skipped (callers that mutate use
    `read_window_registry` directly and fail closed).
    """
    base = state_dir or default_worker_run_state_dir()
    if not base.is_dir():
        return {}
    out: dict[str, dict] = {}
    for path in sorted(base.glob("*.windows.json")):
        owner = path.name[:-len(".windows.json")]
        if not UUID_PAT.fullmatch(owner):
            continue
        try:
            ids, entries = read_window_registry(path, anchor_dir=base)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        for wks in ids:
            meta = dict(entries.get(wks) or {"windowId": wks})
            meta.setdefault("lead", owner)
            out.setdefault(wks, meta)
    return out


def _git(path: str, *argv: str) -> str:
    """One `git -C path ARGV` (GIT_* stripped, bounded, no stdin); its stripped stdout, "" on any failure."""
    try:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        out = subprocess.run(["git", "-C", path, *argv], capture_output=True, text=True, timeout=10,
                             stdin=subprocess.DEVNULL, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def primary_checkout_of(cwd: str, _depth: int = 0) -> str:
    """The primary (non-worktree) checkout of the repo `cwd` is in, else `cwd` itself (not a repo, a missing directory, a bare
    repo with no main worktree). A submodule resolves through its superproject's primary checkout (the submodule's own path
    under it, when that exists): its git common dir is `.../modules/<name>`, not a `.git`. A common dir not named `.git`
    takes the first entry of `git worktree list` (the main worktree) unless that is the git dir itself (a bare repo, or a `--separate-git-dir` repo, whose main work tree git does not record: `cwd` comes back and `linked_worktree` says so).
    Never raises."""
    path = os.path.realpath(cwd)
    if _depth > 4:
        return path
    sup = _git(path, "rev-parse", "--show-superproject-working-tree")
    if sup:
        sup = os.path.realpath(sup)
        primary = primary_checkout_of(sup, _depth + 1)
        top = _git(path, "rev-parse", "--show-toplevel")
        if top:
            cand = os.path.join(primary, os.path.relpath(os.path.realpath(top), sup))
            if os.path.isdir(cand) and _git(cand, "rev-parse", "--show-toplevel") == os.path.realpath(cand):  # not an empty, uninitialised dir
                return os.path.realpath(cand)
        return path
    common = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if not common:
        return path
    if Path(common).name == ".git":
        return os.path.realpath(Path(common).parent) if Path(common).parent.is_dir() else path
    first = _git(path, "worktree", "list", "--porcelain").splitlines()[:3]
    if first and first[0].startswith("worktree ") and "bare" not in first[1:]:
        main = os.path.realpath(first[0][len("worktree "):])
        if os.path.isdir(main) and main != os.path.realpath(common):
            return main
    return path


def linked_worktree(path: str, _depth: int = 0) -> bool:
    """True when `path` is a linked worktree of a repo (its git dir is not its common dir), or a submodule of one."""
    gd = _git(path, "rev-parse", "--path-format=absolute", "--git-dir")
    common = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if gd and common and os.path.realpath(gd) != os.path.realpath(common):
        return True
    sup = _git(path, "rev-parse", "--show-superproject-working-tree") if _depth < 4 else ""
    return bool(sup) and linked_worktree(sup, _depth + 1)


def repo_of(cwd: str) -> str:
    """The repo name for a directory: the main checkout's name via git (so a linked worktree `repo-x-wt` still reads `repo`),
    else the directory's own basename. Never raises on a non-repo or a missing directory."""
    path = os.path.realpath(cwd)
    try:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}  # GIT_DIR & co. would name the wrong repo
        out = subprocess.run(["git", "-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir"],
                             capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        out = None
    if out is not None and out.returncode == 0 and out.stdout.strip():
        common = Path(out.stdout.strip())
        name = common.parent.name if common.name == ".git" else re.sub(r"\.git$", "", common.name)
        if name:
            return name
    return Path(path).name
