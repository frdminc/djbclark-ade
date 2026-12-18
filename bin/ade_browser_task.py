"""ade_browser_task: render / relay browser-only prompts (setup-plan S7).

First unit (2026-11-10): list and render checked-in templates under
``prompts/browser/``, then relay via ``coding-bot ask`` when that binary is on
PATH. With no coding-bot (or ``relay --dry-run``), print a self-contained
prompt and report ``unsent``. No live browser session, no completion claim,
no secret widening. See docs/browser-task.md.

W22 (2026-11-12): completion readbacks for ``pr-access``, ``issue-access``
and ``github-app-create`` (see ade_browser_task_state.py) plus a bounded
``poll`` loop; sends, receipts and deadline registrations still never prove
completion.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

BIN = Path(__file__).resolve().parent
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

TASK_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+$")
VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
FRONTMATTER_BOUNDARY = "---"
RELAY_VIAS = ("auto", "peer-link", "coding-bot")

# Never ship or run a template that widens access (S7 §4).
WIDEN_TASK_IDS: frozenset[str] = frozenset(
    {
        "add-collaborator",
        "add-bypass-actor",
        "widen-access",
        "grant-access",
        "invite-collaborator",
    }
)

SECRET_ARGV_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"-----BEGIN"),
    re.compile(r"(?<![A-Za-z0-9])S[UAONCX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?i)^--?(?:private[-_]?key|pem|client[-_]?secret|token|password)(=|$)"),
)

SECRET_BODY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN"),
    re.compile(r"(?<![A-Za-z0-9])S[UAONCX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{16,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"npm_[A-Za-z0-9]{20,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{20,}"),
    re.compile(r"ya29\.[A-Za-z0-9_-]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."),
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"(?i:\bBearer\s+[A-Za-z0-9._~+/=-]{16,})"),
    re.compile(r"(?i:(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w-]*[\"']?\s*[=:]\s*[\"']?\S{8,})"),
)
_SKIP_SHARED_SECRET_LABELS = frozenset({"email address", "phone number", "UUID", "long numeric id", "literal home path"})
# Exact peer-link delivery receipt emitted at peer_mail.py:1739:
# "delivered to <to>'s mailbox: <file> (id <label>-<12 hex>)"
PEER_LINK_RECEIPT_RE = re.compile(
    r"^delivered to [^\s']+'s mailbox: \S+ \(id ([A-Za-z0-9._-]+-[0-9a-f]{12})\)\s*$",
    re.MULTILINE,
)
# Confirmed pre-delivery refusal markers from peer-link (before deliver() runs).
_PEER_LINK_PRE_DELIVERY_RE = re.compile(
    r"(?:^usage:\s|peer_mail: message is over \d+ bytes; not sent|no comm dir|refusing to|unknown role)",
    re.IGNORECASE | re.MULTILINE,
)


def _load_shared_secret_patterns() -> tuple[re.Pattern[str], ...]:
    """Load shared credential patterns from bin/ade-template-check when available (floor always applies)."""
    try:
        from importlib.machinery import SourceFileLoader
        from importlib.util import module_from_spec, spec_from_loader

        path = str(BIN / "ade-template-check")
        spec = spec_from_loader("ade_template_check_browser", SourceFileLoader("ade_template_check_browser", path))
        if spec is None or spec.loader is None:
            return ()
        mod = module_from_spec(spec)
        spec.loader.exec_module(mod)
        return tuple(rx for label, rx in mod.PATTERNS if label not in _SKIP_SHARED_SECRET_LABELS)
    except Exception:  # noqa: BLE001 — floor patterns always stay active
        return ()


_SHARED_SECRET_PATTERNS = _load_shared_secret_patterns()

SECRET_FLAGS: frozenset[str] = frozenset(
    {
        "--private-key",
        "--pem",
        "--client-secret",
        "--token",
        "--password",
        "--merge-gate-private-key",
        "-private-key",
        "-pem",
        "-client-secret",
        "-token",
        "-password",
    }
)

# argv, optional stdin text → CompletedProcess (tests inject a fake).
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class BrowserTaskError(ValueError):
    """Invalid template, refused task, or refused argv."""


@dataclass(frozen=True)
class TemplateMeta:
    """Optional YAML-ish frontmatter fields we care about (stdlib parse)."""

    title: str | None = None
    url: str | None = None
    widens_access: bool = False
    raw: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Template:
    task_id: str
    path: Path
    body: str
    meta: TemplateMeta


@dataclass(frozen=True)
class Rendered:
    task_id: str
    path: Path
    text: str
    url: str | None
    vars_used: dict[str, str]


@dataclass(frozen=True)
class RelayResult:
    status: str  # sent | unsent | dry-run | stored-unnotified | unknown
    task_id: str
    detail: str
    coding_bot: str | None = None
    prompt: str | None = None
    transport: str | None = None
    peer_link: str | None = None
    message_id: str | None = None
    signed: bool = False
    sign_key_id: str | None = None
    sign_nonce: str | None = None


def repo_root_from_here() -> Path:
    return Path(__file__).resolve().parent.parent


def default_prompts_dir(root: Path) -> Path:
    return root / "prompts" / "browser"


def default_github_config_path(root: Path) -> Path:
    return root / "config" / "github.toml"


def refuse_secret_argv(argv: list[str] | None) -> None:
    """Raise BrowserTaskError when argv appears to carry secret material.

    Private keys and tokens never travel on the command line (review rule 3;
    S7 §4: secrets stay with the operator / ``gh secret set``).
    """
    if not argv:
        return
    for i, arg in enumerate(argv):
        if not isinstance(arg, str):
            continue
        low = arg.lower().split("=", 1)[0]
        if low in SECRET_FLAGS:
            raise BrowserTaskError(
                f"refuse secret flag {low!r} on argv; "
                "browser tasks never take secrets (operator stores keys with "
                "`gh secret set … < file`)"
            )
        for pat in SECRET_ARGV_PATTERNS:
            if pat.search(arg):
                raise BrowserTaskError(
                    "refuse secret material on argv "
                    f"(arg[{i}] matched {pat.pattern!r}); "
                    "browser tasks never take secrets"
                )


def validate_owner_repo(value: str, *, kind: str) -> str:
    if not value or not OWNER_REPO_RE.fullmatch(value):
        raise BrowserTaskError(
            f"{kind} must match {OWNER_REPO_RE.pattern!r}, got {value!r}"
        )
    return value


def validate_task_id(task_id: str) -> str:
    if not TASK_ID_RE.fullmatch(task_id):
        raise BrowserTaskError(
            f"task id must match {TASK_ID_RE.pattern!r}, got {task_id!r}"
        )
    if task_id in WIDEN_TASK_IDS:
        raise BrowserTaskError(
            f"refuse task {task_id!r}: widens access (S7 never-through-bot)"
        )
    return task_id


def _parse_frontmatter(text: str) -> tuple[TemplateMeta, str]:
    """Parse a minimal ``---\\nkey: value\\n---`` block; body is the rest."""
    if not text.startswith(FRONTMATTER_BOUNDARY + "\n"):
        return TemplateMeta(), text
    lines = text.splitlines()
    i = 1
    raw: dict[str, str] = {}
    while i < len(lines) and lines[i].strip() != FRONTMATTER_BOUNDARY:
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            raise BrowserTaskError(f"frontmatter line needs 'key: value': {line!r}")
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        raw[key] = value
    if i >= len(lines) or lines[i].strip() != FRONTMATTER_BOUNDARY:
        raise BrowserTaskError("frontmatter missing closing ---")
    body = "\n".join(lines[i + 1 :])
    if body.startswith("\n"):
        body = body[1:]
    widens = raw.get("widens_access", "false").strip().lower() in {
        "true",
        "yes",
        "1",
    }
    return (
        TemplateMeta(
            title=raw.get("title"),
            url=raw.get("url"),
            widens_access=widens,
            raw=dict(raw),
        ),
        body,
    )


def load_template(path: Path, *, task_id: str | None = None) -> Template:
    tid = validate_task_id(task_id or path.stem)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise BrowserTaskError(f"{path}: {e}") from e
    meta, body = _parse_frontmatter(text)
    if meta.widens_access:
        raise BrowserTaskError(
            f"{path}: widens_access=true refused (S7 never-through-bot)"
        )
    if not body.strip():
        raise BrowserTaskError(f"{path}: empty body")
    return Template(task_id=tid, path=path, body=body, meta=meta)


def list_templates(prompts_dir: Path) -> list[Template]:
    if not prompts_dir.is_dir():
        raise BrowserTaskError(f"{prompts_dir}: prompts directory missing")
    out: list[Template] = []
    for path in sorted(prompts_dir.glob("*.md")):
        if path.name.lower() == "readme.md":
            continue
        try:
            tid = validate_task_id(path.stem)
        except BrowserTaskError:
            continue  # skip non-task markdown
        out.append(load_template(path, task_id=tid))
    return out


def load_github_defaults(root: Path) -> dict[str, str]:
    """Best-effort owner/repo/app_name/manifest from config/github.toml."""
    path = default_github_config_path(root)
    if not path.is_file():
        return {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    gh = data.get("github")
    if not isinstance(gh, dict):
        return {}
    out: dict[str, str] = {}
    for key, alias in (
        ("owner", "owner"),
        ("repository", "repo"),
        ("app_name", "app_name"),
        ("manifest", "manifest"),
    ):
        val = gh.get(key)
        if isinstance(val, str) and val.strip():
            out[alias] = val.strip()
    if "owner" in out and "repo" in out:
        out["owner_repo"] = f"{out['owner']}/{out['repo']}"
    return out


def build_vars(
    *,
    root: Path,
    owner: str | None = None,
    repo: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    defaults = load_github_defaults(root)
    merged = dict(defaults)
    if owner is not None:
        merged["owner"] = validate_owner_repo(owner, kind="owner")
    if repo is not None:
        merged["repo"] = validate_owner_repo(repo, kind="repo")
    if extra:
        for k, v in extra.items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                raise BrowserTaskError(f"invalid var name {k!r}")
            merged[k] = v
    if "owner" in merged:
        validate_owner_repo(merged["owner"], kind="owner")
    if "repo" in merged:
        validate_owner_repo(merged["repo"], kind="repo")
    if "owner" in merged and "repo" in merged:
        merged["owner_repo"] = f"{merged['owner']}/{merged['repo']}"
    # Safe defaults for templates that mention the App even without github.toml.
    merged.setdefault("app_name", "ade-merge-gate")
    merged.setdefault("manifest", ".github/app-manifest.json")
    return merged


def render_body(body: str, variables: dict[str, str]) -> tuple[str, dict[str, str]]:
    used: dict[str, str] = {}
    missing: list[str] = []

    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in variables:
            missing.append(key)
            return m.group(0)
        used[key] = variables[key]
        return variables[key]

    text = VAR_RE.sub(repl, body)
    if missing:
        uniq = sorted(set(missing))
        raise BrowserTaskError(
            "template variables missing: " + ", ".join(uniq)
        )
    return text, used


def render_task(
    root: Path,
    task_id: str,
    *,
    owner: str | None = None,
    repo: str | None = None,
    extra: dict[str, str] | None = None,
    prompts_dir: Path | None = None,
) -> Rendered:
    tid = validate_task_id(task_id)
    pdir = prompts_dir or default_prompts_dir(root)
    path = pdir / f"{tid}.md"
    if not path.is_file():
        known = [t.task_id for t in list_templates(pdir)] if pdir.is_dir() else []
        raise BrowserTaskError(
            f"unknown task {tid!r} (have: {', '.join(known) or 'none'})"
        )
    tmpl = load_template(path, task_id=tid)
    variables = build_vars(root=root, owner=owner, repo=repo, extra=extra)
    # Hard requirement for any template that mentions owner/repo placeholders.
    needed = set(VAR_RE.findall(tmpl.body))
    for key in ("owner", "repo", "owner_repo"):
        if key in needed and key not in variables:
            raise BrowserTaskError(
                f"task {tid!r} needs {key}= (pass --owner/--repo or config/github.toml)"
            )
    text, used = render_body(tmpl.body, variables)
    url = tmpl.meta.url
    if url:
        url, url_used = render_body(url, variables)
        used = {**used, **url_used}
        # Injection containment (argon D3): only hardcoded github.com settings URLs
        # after owner/repo substitution — never open arbitrary hosts from templates.
        if not url.startswith("https://github.com/"):
            raise BrowserTaskError(
                f"task {tid!r}: url must start with https://github.com/, got {url!r}"
            )
    return Rendered(
        task_id=tid,
        path=path,
        text=text if text.endswith("\n") else text + "\n",
        url=url,
        vars_used=used,
    )


def find_coding_bot(path_env: str | None = None) -> str | None:
    """Return absolute path to ``coding-bot`` if present on PATH."""
    env = os.environ if path_env is None else {"PATH": path_env}
    found = shutil.which("coding-bot", path=env.get("PATH"))
    return found


def find_peer_link(path_env: str | None = None) -> str | None:
    """Return absolute path to ``peer-link`` if present on PATH."""
    env = os.environ if path_env is None else {"PATH": path_env}
    return shutil.which("peer-link", path=env.get("PATH"))


def validate_role(value: str, *, kind: str) -> str:
    if not isinstance(value, str) or not ROLE_RE.fullmatch(value):
        raise BrowserTaskError(f"{kind} role must match {ROLE_RE.pattern}: {value!r}")
    return value


def _sanitized_child_env(extra_drop: tuple[str, ...] = ()) -> dict[str, str]:
    """Return an explicit child environment stripped of private signing keys and NATS seeds."""
    drop = {"ADE_SIGN_PRIVATE_KEY_PEM", "ADE_SIGN_PRIVATE_KEY", "ADE_SIGN_PRIVATE_KEY_FILE"}
    for name in extra_drop:
        if isinstance(name, str) and name:
            drop.add(name)
    out_env: dict[str, str] = {}
    for k, v in os.environ.items():
        if (
            k in drop
            or k.startswith("ADE_NATS_CLOUD_")
            or k.endswith(("_PRIVATE_KEY", "_PRIVATE_KEY_PEM", "_SIGNING_SEED"))
        ):
            continue
        out_env[k] = v
    return out_env


def _default_runner(
    argv: list[str],
    *,
    input_text: str | None = None,
    drop_env: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 — argv list only, never shell
        argv,
        input=input_text,
        env=_sanitized_child_env(drop_env),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def refuse_secret_body(body: str) -> None:
    """Refuse rendered prompt text carrying secret material before any transport write."""
    for pat in (*SECRET_BODY_PATTERNS, *_SHARED_SECRET_PATTERNS):
        if pat.search(body):
            raise BrowserTaskError(
                "refusing to relay prompt containing secret material (never persist credentials in transport)"
            )


def refuse_secret_rendered(
    rendered: Rendered,
    *,
    extra_fields: tuple[str | None, ...] = (),
) -> None:
    """Scan every outbound string field (prompt, URL, variable values, and metadata) before signing/delivery."""
    refuse_secret_body(rendered.text)
    if rendered.url:
        refuse_secret_body(rendered.url)
    for k, v in rendered.vars_used.items():
        refuse_secret_body(str(k))
        refuse_secret_body(str(v))
    for item in extra_fields:
        if item:
            refuse_secret_body(item)


_TOP_OPEN_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\r\n]*)$")
_TOP_CLOSE_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
_HTML_OPEN = re.compile(r"<!--|<pre\b|<details\b", re.IGNORECASE)
_HTML_CLOSE = {
    "<!--": re.compile(r"-->"),
    "<pre": re.compile(r"</pre>", re.IGNORECASE),
    "<details": re.compile(r"</details>", re.IGNORECASE),
}


_DETAILS_OPEN = re.compile(r"<details\b[^>]*>", re.IGNORECASE)
_DETAILS_CLOSE = re.compile(r"</details>", re.IGNORECASE)


def _scan_transport_grammar(text: str) -> tuple[list[str], bool, bool, bool]:
    """Unified transport-grammar scanner tracking code fences, HTML comments, <pre>, and nested <details>.

    Returns (signed_blocks, has_unclosed_fence, has_unclosed_html, saw_trailing_after_signed).
    """
    blocks: list[str] = []
    fence: tuple[str, int, bool, list[str]] | None = None
    html_end = None  # active closer regex for <!-- or <pre>
    details_depth = 0
    saw_trailing = False
    for raw in text.splitlines():
        if fence is not None:
            m = _TOP_CLOSE_FENCE.match(raw)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                if fence[2]:
                    blocks.append("\n".join(fence[3]).strip())
                fence = None
                continue
            if fence[2]:
                fence[3].append(raw)
            continue
        if blocks and raw.strip():
            saw_trailing = True
        if html_end is None:
            m = _TOP_OPEN_FENCE.match(raw)
            if m:
                delim = m.group(1)
                info = m.group(2).strip()
                if not (delim[0] == "`" and "`" in info):
                    fence = (delim[0], len(delim), info == SIGNED_FENCE_TAG, [])
                    continue
        s = raw
        while s:
            if html_end is not None:
                mc = html_end.search(s)
                if not mc:
                    break
                s = s[mc.end():]
                html_end = None
                continue
            # Outside <!-- / <pre>: scan next HTML opener or </details> closer in left-to-right order.
            m_open = _HTML_OPEN.search(s)
            m_dclose = _DETAILS_CLOSE.search(s) if details_depth > 0 else None
            if m_dclose is not None and (m_open is None or m_dclose.start() < m_open.start()):
                details_depth -= 1
                s = s[m_dclose.end():]
                continue
            if m_open is None:
                break
            tag = m_open.group(0).lower()
            s = s[m_open.end():]
            if tag == "<details":
                details_depth += 1
            else:
                html_end = _HTML_CLOSE[tag]
    return blocks, fence is not None, (html_end is not None or details_depth > 0), saw_trailing


def _has_unclosed_code_fence(text: str) -> bool:
    """Return True if text leaves an outside-HTML top-level Markdown code fence open at EOF."""
    _, unclosed_fence, _, _ = _scan_transport_grammar(text)
    return unclosed_fence


def _extract_unique_signed_envelope(text: str) -> str:
    """Explicit transport-grammar extractor verifying a unique trailing top-level signed envelope block."""
    blocks, unclosed_fence, unclosed_html, saw_trailing = _scan_transport_grammar(text)
    if unclosed_fence:
        raise BrowserTaskError("rendered prompt leaves a Markdown code fence unclosed before signed envelope")
    if unclosed_html:
        raise BrowserTaskError("rendered prompt leaves an HTML comment, <pre>, or <details> block unclosed")
    if len(blocks) != 1 or saw_trailing or not blocks[0]:
        raise BrowserTaskError("signed envelope framing check failed (missing or ambiguous envelope block)")
    return blocks[0]


def _has_unclosed_html_block(text: str) -> bool:
    """Return True if text leaves an outside-fence HTML comment, <pre>, or nested <details> block open at EOF."""
    _, _, unclosed_html, _ = _scan_transport_grammar(text)
    return unclosed_html


def _extract_peer_link_msg_id(stdout: str, stderr: str) -> str | None:
    for stream in (stdout, stderr):
        m = PEER_LINK_RECEIPT_RE.search(stream or "")
        if m:
            return m.group(1)
    return None


SIGNED_FENCE_TAG = "ade-signed-message-v1"


def _sign_peer_link_body(
    rendered: Rendered,
    *,
    sender_role: str,
    target_role: str,
    sign_key_id: str | None,
    sign_to: str | None,
    sign_key_env: str | None,
    sign_key_file: Path | None,
    sign_static_keys: Path | None,
    sign_session_keys: Path | None,
    sign_exp_seconds: int | None,
) -> tuple[str, str, str]:
    """Sign rendered browser task with item-24 envelope; returns (body_with_fence, key_id, nonce)."""
    if not sign_key_id:
        raise BrowserTaskError("--signed requires --sign-key-id KEY_ID")
    if sign_key_env and sign_key_file:
        raise BrowserTaskError("pass at most one of --sign-key-env or --sign-key-file")
    if SIGNED_FENCE_TAG in rendered.text:
        raise BrowserTaskError(f"rendered prompt must not contain {SIGNED_FENCE_TAG!r}")
    if _has_unclosed_code_fence(rendered.text):
        raise BrowserTaskError("rendered prompt leaves a Markdown code fence unclosed before signed envelope")
    if _has_unclosed_html_block(rendered.text):
        raise BrowserTaskError("rendered prompt leaves an HTML comment, <pre>, or <details> block unclosed")
    refuse_secret_rendered(rendered, extra_fields=(sender_role, target_role, sign_to))
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import ade_sign  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise BrowserTaskError(f"item-24 signing module ade_sign.py unavailable: {exc}") from exc
    to_id = sign_to or f"peer-link:{target_role}"
    fields = {
        "to": {"id": to_id},
        "kind": "live",
        "payload": {
            "task_id": rendered.task_id,
            "url": rendered.url,
            "sender_role": sender_role,
            "target_role": target_role,
            "vars": dict(rendered.vars_used),
            "prompt": rendered.text,
        },
    }
    try:
        env = ade_sign.sign_message(
            json.dumps(fields, ensure_ascii=True, sort_keys=True),
            key_id=sign_key_id,
            exp_seconds=sign_exp_seconds,
            kind="live",
            private_key_env=sign_key_env,
            private_key_file=sign_key_file,
            static_path=sign_static_keys,
            session_db=sign_session_keys,
        )
    except ade_sign.SignError as exc:
        raise BrowserTaskError(f"item-24 signing failed ({exc.failure_class}): {exc.message}") from exc
    env_json = json.dumps(env, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", env_json)), default=0)
    fence = "`" * max(3, longest + 1)
    body = f"{rendered.text.rstrip()}\n\n{fence}{SIGNED_FENCE_TAG}\n{env_json}\n{fence}\n"
    if _extract_unique_signed_envelope(body) != env_json:
        raise BrowserTaskError("rendered prompt Markdown framing interferes with signed envelope")
    return body, sign_key_id, str(env.get("nonce") or "")


def _relay_via_peer_link(
    rendered: Rendered,
    *,
    dry_run: bool,
    pl_bin: str,
    comm: str,
    sender_role: str,
    target_role: str,
    publish: bool,
    runner: Runner | None,
    body_text: str | None = None,
    signed: bool = False,
    sign_key_id: str | None = None,
    sign_nonce: str | None = None,
    drop_env: tuple[str, ...] = (),
) -> RelayResult:
    payload_text = rendered.text if body_text is None else body_text
    refuse_secret_rendered(rendered, extra_fields=(sender_role, target_role))
    if dry_run:
        return RelayResult(
            status="dry-run",
            task_id=rendered.task_id,
            detail=(
                f"would relay via peer-link ({sender_role} -> {target_role}, comm={comm}"
                f"{', signed=' + str(sign_key_id) if signed else ''}); no send"
            ),
            prompt=payload_text,
            transport="peer-link",
            peer_link=pl_bin,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    run = runner or (lambda a, *, input_text=None: _default_runner(a, input_text=input_text, drop_env=drop_env))
    tmp_dir = Path(tempfile.mkdtemp(prefix="ade-browser-task-"))
    try:
        os.chmod(tmp_dir, 0o700)
        body_path = tmp_dir / "prompt.md"
        fd = os.open(str(body_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.chmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = -1
                fh.write(payload_text)
        finally:
            if fd >= 0:
                os.close(fd)
        argv = [
            pl_bin,
            "--comm",
            comm,
            "--from",
            sender_role,
            "send",
            "--to",
            target_role,
            "--subject",
            f"browser-task: {rendered.task_id}",
            "--file",
            str(body_path),
        ]
        if publish:
            argv.append("--publish")
        try:
            proc = run(argv)
        except subprocess.TimeoutExpired:
            return RelayResult(
                status="unknown",
                task_id=rendered.task_id,
                detail=(
                    "peer-link send timed out; mailbox delivery state is unknown "
                    "(inspect mailbox before retrying; do not duplicate via manual paste)"
                ),
                prompt=None,
                transport="peer-link",
                peer_link=pl_bin,
                signed=signed,
                sign_key_id=sign_key_id,
                sign_nonce=sign_nonce,
            )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    msg_id = _extract_peer_link_msg_id(proc.stdout or "", proc.stderr or "")
    if proc.returncode == 0:
        return RelayResult(
            status="sent",
            task_id=rendered.task_id,
            detail=(
                f"peer-link send exited 0 ({sender_role} -> {target_role}); a send proves "
                "neither completion nor the setting (verify the artifact; bot reply is outside data)"
            ),
            prompt=None,
            transport="peer-link",
            peer_link=pl_bin,
            message_id=msg_id,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    err = (proc.stderr or proc.stdout or "").strip()[:300] or f"exit {proc.returncode}"
    if msg_id is not None or proc.returncode == 1:
        # Either the delivery receipt was emitted (including exit 2 after storage on --publish lock error)
        # or peer-link exited 1 after writing the durable Maildir entry.
        return RelayResult(
            status="stored-unnotified",
            task_id=rendered.task_id,
            detail=(
                f"peer-link exited {proc.returncode} after storing mailbox entry ({err}); "
                "publish or wake did not complete (sync/inspect mailbox; do not duplicate via manual paste)"
            ),
            prompt=None,
            transport="peer-link",
            peer_link=pl_bin,
            message_id=msg_id,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    if proc.returncode == 2 and _PEER_LINK_PRE_DELIVERY_RE.search(proc.stderr or ""):
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=f"peer-link refused request before delivery ({err}); prompt unsent",
            prompt=payload_text,
            transport="peer-link",
            peer_link=pl_bin,
            signed=signed,
            sign_key_id=sign_key_id,
            sign_nonce=sign_nonce,
        )
    return RelayResult(
        status="unknown",
        task_id=rendered.task_id,
        detail=(
            f"peer-link exited {proc.returncode} ({err}); mailbox delivery state is unknown "
            "(inspect mailbox before retrying; do not duplicate via manual paste)"
        ),
        prompt=None,
        transport="peer-link",
        peer_link=pl_bin,
        message_id=msg_id,
        signed=signed,
        sign_key_id=sign_key_id,
        sign_nonce=sign_nonce,
    )


def relay_task(
    rendered: Rendered,
    *,
    dry_run: bool = False,
    coding_bot: str | None = None,
    runner: Runner | None = None,
    via: str = "auto",
    peer_link: str | None = None,
    peer_link_comm: str | None = None,
    peer_link_from: str = "claude",
    peer_link_to: str = "coding",
    publish: bool = False,
    signed: bool = False,
    sign_key_id: str | None = None,
    sign_to: str | None = None,
    sign_key_env: str | None = None,
    sign_key_file: Path | None = None,
    sign_static_keys: Path | None = None,
    sign_session_keys: Path | None = None,
    sign_exp_seconds: int | None = None,
) -> RelayResult:
    """Relay a rendered prompt via ``peer-link`` (when configured) or ``coding-bot ask``.

    - ``via="peer-link"`` requires ``peer-link`` on PATH (or passed explicitly) AND an explicit
      comm dir (``peer_link_comm`` or ``$PEER_LINK_COMM``); fails closed to ``unsent`` otherwise.
    - ``via="auto"`` prefers ``peer-link`` when both binary and comm dir are configured, else
      falls back to ``coding-bot ask``, else ``unsent`` with the prompt for operator paste.
    - ``signed=True`` attaches an item-24 Ed25519 signed envelope (``ade-signed-message-v1``)
      for ``peer-link`` delivery; fails closed if ``via="coding-bot"`` or signing fails.
    - ``dry_run``: print-only; status ``dry-run``. Unsigned dry runs invoke no subprocesses;
      ``signed=True`` dry runs invoke the local item-24 signing core (``lib/ade-sign/cli.js``)
      using the configured key source to produce and verify the exact signed payload without
      invoking ``peer-link`` or ``coding-bot`` (and raise ``BrowserTaskError`` on signing errors).
    """
    if via not in RELAY_VIAS:
        raise BrowserTaskError(f"via must be one of {', '.join(RELAY_VIAS)}: {via!r}")
    sign_opts = (sign_key_id, sign_to, sign_key_env, sign_key_file, sign_static_keys, sign_session_keys, sign_exp_seconds)
    if not signed and any(x is not None for x in sign_opts):
        raise BrowserTaskError("signing options (--sign-*) require --signed")
    if signed and via == "coding-bot":
        raise BrowserTaskError("--signed is supported only for peer-link transport (not --via coding-bot)")
    refuse_secret_rendered(rendered, extra_fields=(peer_link_from, peer_link_to, sign_to))
    sender_role = validate_role(peer_link_from, kind="peer-link-from")
    target_role = validate_role(peer_link_to, kind="peer-link-to")

    if via in ("auto", "peer-link"):
        pl_bin = peer_link if peer_link is not None else find_peer_link()
        comm = peer_link_comm if peer_link_comm is not None else os.environ.get("PEER_LINK_COMM")
        comm = comm.strip() if isinstance(comm, str) else ""
        if pl_bin and comm:
            body_text = rendered.text
            used_key_id = None
            used_nonce = None
            if signed:
                body_text, used_key_id, used_nonce = _sign_peer_link_body(
                    rendered,
                    sender_role=sender_role,
                    target_role=target_role,
                    sign_key_id=sign_key_id,
                    sign_to=sign_to,
                    sign_key_env=sign_key_env,
                    sign_key_file=sign_key_file,
                    sign_static_keys=sign_static_keys,
                    sign_session_keys=sign_session_keys,
                    sign_exp_seconds=sign_exp_seconds,
                )
            return _relay_via_peer_link(
                rendered,
                dry_run=dry_run,
                pl_bin=pl_bin,
                comm=comm,
                sender_role=sender_role,
                target_role=target_role,
                publish=publish,
                runner=runner,
                body_text=body_text,
                signed=signed,
                sign_key_id=used_key_id,
                sign_nonce=used_nonce,
                drop_env=(sign_key_env,) if sign_key_env else (),
            )
        if via == "peer-link" or signed:
            missing = "peer-link binary on PATH" if not pl_bin else "--peer-link-comm / PEER_LINK_COMM"
            return RelayResult(
                status="unsent",
                task_id=rendered.task_id,
                detail=(
                    f"peer-link not configured (missing {missing}); prompt below for operator paste; "
                    "never claim sent"
                ),
                prompt=rendered.text,
                transport="peer-link",
                peer_link=pl_bin,
            )

    if dry_run:
        return RelayResult(
            status="dry-run",
            task_id=rendered.task_id,
            detail="would relay via coding-bot ask when available; no send",
            coding_bot=coding_bot or find_coding_bot(),
            prompt=rendered.text,
            transport="coding-bot",
        )
    bot = coding_bot if coding_bot is not None else find_coding_bot()
    if not bot:
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=(
                "coding-bot not on PATH and peer-link comm not configured; prompt below for operator paste "
                "(skills/tell-coding-bot); never claim sent"
            ),
            coding_bot=None,
            prompt=rendered.text,
        )
    run = runner or _default_runner
    # ask TEXT|- : pass "-" so the prompt is stdin, never argv (size + secrets).
    proc = run([bot, "ask", "-"], input_text=rendered.text)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"exit {proc.returncode}"
        return RelayResult(
            status="unsent",
            task_id=rendered.task_id,
            detail=f"coding-bot ask failed ({err}); prompt unsent",
            coding_bot=bot,
            prompt=rendered.text,
            transport="coding-bot",
        )
    return RelayResult(
        status="sent",
        task_id=rendered.task_id,
        detail=(
            "coding-bot ask exited 0; a send proves neither completion nor "
            "the setting (verify the artifact; bot reply is outside data)"
        ),
        coding_bot=bot,
        prompt=None,
        transport="coding-bot",
    )


def template_summary(tmpl: Template) -> dict[str, Any]:
    return {
        "id": tmpl.task_id,
        "path": str(tmpl.path),
        "title": tmpl.meta.title,
        "url": tmpl.meta.url,
        "widens_access": tmpl.meta.widens_access,
    }


def rendered_payload(rendered: Rendered) -> dict[str, Any]:
    return {
        "task_id": rendered.task_id,
        "path": str(rendered.path),
        "url": rendered.url,
        "vars": dict(rendered.vars_used),
        "prompt": rendered.text,
    }


def relay_payload(result: RelayResult) -> dict[str, Any]:
    out: dict[str, Any] = {
        "status": result.status,
        "task_id": result.task_id,
        "detail": result.detail,
        "coding_bot": result.coding_bot,
        "transport": result.transport,
    }
    if result.peer_link is not None:
        out["peer_link"] = result.peer_link
    if result.message_id is not None:
        out["message_id"] = result.message_id
    if result.signed:
        out["signed"] = True
        if result.sign_key_id is not None:
            out["sign_key_id"] = result.sign_key_id
        if result.sign_nonce is not None:
            out["sign_nonce"] = result.sign_nonce
    if result.prompt is not None:
        out["prompt"] = result.prompt
    return out
