#!/usr/bin/env python3
"""Turn bare evidence markers in the dialogue transcript into numbered superscripts.

    python3 -I cite_transcript.py <transcript.md> <evidence.jsonl> [--allow-empty]

(Ported from hiwymi spec/ai-heaven/tools/cite_transcript.py, 2026-10-10.)

Each run of adjacent bare markers (``[E0927]``, ``[E0927][E0931]``,
``[E0927] [E0931]``, ``[E0927], [E0931]``) becomes one
``<sup>[n](#E0927) [m](#E0931)</sup>`` run. Numbers follow first appearance
across the whole file, counting both bare markers and the ids already cited
inside existing ``<sup>`` runs; existing runs are renumbered to match. A marker
whose id is not in the ledger is left alone and listed. Every
``## Citation footnotes`` section already in the file is removed and one
document-wide section is appended at the end, in the format the spec uses
(claim, title, locator, URL). Nothing else changes; the script verifies that
and is idempotent. Stdlib only, no network.

Acceptance (Grok 4.7 ruling 2.3, 2026-10-10): after conversion the file must have
``targets > 0``, i.e. at least one superscript link whose ``#E####`` target is an
anchor in the footnote list. ``markers=0`` after a conversion is expected and is
not the acceptance line. ``--allow-empty`` accepts a file that cites nothing.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import stat
import sys
from collections import Counter
from pathlib import Path
from typing import Any

def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR]
    skill_dir = Path(__file__).resolve().parents[1]
    marker = skill_dir / ".skill-everywhere"
    try:
        if marker.is_file() and not marker.is_symlink():
            first_line = marker.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.startswith("source="):
                src_raw = first_line[len("source="):].strip()
                if src_raw:
                    src_lib = Path(src_raw).resolve().parents[1] / "lib"
                    dirs.append(str(src_lib))
    except (OSError, IndexError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and os.path.isabs(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _fallback_sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = None,
    max_bytes: int | None = None,
    single_line: bool = False,
) -> str:
    """Minimal fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    s = text.decode("utf-8", errors="replace") if isinstance(text, (bytes, bytearray)) else str(text)
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]", "", s)
    s = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1[REDACTED]@", s)
    s = re.sub(r"(?i)(Bearer\s+)[^\s\"']+", r"\1[REDACTED]", s)
    s = re.sub(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})", "[REDACTED]", s)
    s = re.sub(r"(?i)((?:token|secret|password|api[-_]?key)\s*[:=]\s*)[^\s,;\"']+", r"\1[REDACTED]", s)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            cut = max(0, max_bytes - 3)
            s = enc[:cut].decode("utf-8", errors="ignore") + "..." if max_bytes >= 3 else enc[:max_bytes].decode("utf-8", errors="ignore")
    return s


_LIB_DIR = str(Path(__file__).resolve().parents[3] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
except ImportError:
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic  # type: ignore[assignment]
    for _cand in _candidate_lib_dirs():
        if _cand != _LIB_DIR and Path(_cand, "ade_diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
                break
            except ImportError:
                pass

BARE = re.compile(r"\[(E\d{4})\]")
RUN = re.compile(r"\[E\d{4}\](?:[ \t]*(?:,[ \t]*)?\[E\d{4}\])*")
SUP = re.compile(r"<sup>(.*?)</sup>", re.S)
CITE = re.compile(r"\[(\d+)\]\(#(E\d{4})\)")
HEADING = re.compile(r"(?m)^## Citation footnotes[ \t]*$")
ITEM = re.compile(r"^\d+\. <a id=\"E\d{4}\"></a>E\d{4} ")
_ANCHOR = re.compile(r'<a id="(E\d{4})"></a>')

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ID_LEN = 128
MAX_TRANSCRIPT_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_LINES = 100_000
MAX_JSON_LINE_BYTES = 1_048_576
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 1000
MAX_JSON_FLOAT_CHARS = 64
MAX_CITE_NUM_DIGITS = 100
MAX_ERROR_BYTES = 512
_READ_CHUNK_BYTES = 65_536

# Reject NUL, C0/C1 controls, bidi formatting overrides, and lone UTF-16 surrogates.
_BAD_INPUT_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


class InputValidationError(ValueError):
    """Raised when CLI paths, env values, transcript text, or JSONL input fail validation."""


def _is_strict_int(value: Any) -> bool:
    """Return True only for ints, rejecting booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_clean_str(value: str, *, max_len: int) -> bool:
    """Reject empty, oversized (chars or UTF-8 bytes), control, bidi, or surrogate strings."""
    if not value or len(value) > max_len:
        return False
    if _BAD_INPUT_CHAR_RE.search(value) is not None:
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= max_len


def validate_home(value: str) -> str:
    """Validate a HOME path string against length, control, bidi, and surrogate limits."""
    if not isinstance(value, str) or not _validate_clean_str(value, max_len=MAX_HOME_LEN):
        raise InputValidationError("INVALID_HOME")
    return value


def validate_path_arg(raw: str, *, label: str) -> Path:
    """Validate a CLI file path argument against length, control, bidi, and surrogate limits."""
    if not isinstance(raw, str) or not _validate_clean_str(raw, max_len=MAX_PATH_LEN):
        raise InputValidationError(f"invalid {label} path")
    path = Path(raw)
    if path.name in ("", ".", ".."):
        raise InputValidationError(f"invalid {label} path")
    return path


def _validate_transcript_text(text: str) -> None:
    """Reject NUL bytes and lone UTF-16 surrogates in transcript text."""
    if "\x00" in text or _SURROGATE_RE.search(text) is not None:
        raise InputValidationError("transcript contains forbidden NUL or surrogate character")


def _safe_read_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular file without following trailing symlinks, blocking, or exceeding bounds."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{label} is not a regular file")
        if st.st_size > max_bytes:
            raise OSError(f"{label} exceeds size bound ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"{label} exceeds size bound ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safe_read_text(path: Path, *, max_bytes: int, label: str) -> str:
    """Read a regular UTF-8 text file strictly and within byte bounds."""
    raw = _safe_read_bytes(path, max_bytes=max_bytes, label=label)
    try:
        return raw.decode("utf-8", errors="strict").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError as exc:
        raise InputValidationError(f"{label} is not valid UTF-8: {exc}") from exc


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write every byte in data to fd, handling partial writes."""
    view = memoryview(data)
    offset = 0
    total = len(data)
    while offset < total:
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise OSError("short write returned zero bytes")
        offset += written


def _atomic_write_text(path: Path, content: str, *, max_bytes: int = MAX_OUTPUT_BYTES) -> None:
    """Atomically write UTF-8 text via a 0o600 temp file in the target directory."""
    if path.name in ("", ".", ".."):
        raise InputValidationError("invalid output path")
    try:
        encoded = content.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise InputValidationError(f"output contains invalid UTF-8 text: {exc}") from exc
    if len(encoded) > max_bytes:
        raise OSError(f"output exceeds size bound ({max_bytes} bytes)")

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd = os.open(path.parent, dir_flags)
    tmp_name = f".cite_transcript.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    tmp_created = False
    try:
        tmp_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        tmp_created = True
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)

        try:
            target_st = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            target_st = None
        if target_st is not None and not stat.S_ISREG(target_st.st_mode):
            raise OSError("output target is not a regular file")

        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_created = False
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    finally:
        if tmp_created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _check_json_depth(raw: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject JSON text whose container nesting depth exceeds max_depth."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise InputValidationError(f"JSON nesting depth exceeds {max_depth}")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise InputValidationError("unbalanced JSON container")


def _parse_json_int(raw: str) -> int:
    """Parse a JSON integer while capping digit count (safe on Python 3.10)."""
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise InputValidationError("JSON integer exceeds digit limit")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    """Parse a JSON float while capping length and rejecting non-finite results."""
    if len(raw) > MAX_JSON_FLOAT_CHARS:
        raise InputValidationError("JSON float exceeds length limit")
    value = float(raw)
    if not math.isfinite(value):
        raise InputValidationError("non-finite JSON float rejected")
    return value


def _reject_json_constant(value: str) -> Any:
    """Reject non-standard JSON numeric constants."""
    raise InputValidationError(f"invalid JSON constant: {value}")


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate keys and lone surrogates."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if _SURROGATE_RE.search(key) is not None:
            raise InputValidationError("JSON key contains lone surrogate")
        if key in result:
            raise InputValidationError("duplicate JSON object key")
        result[key] = value
    return result


def _parse_json_object(raw: str, *, line_no: int) -> dict[str, Any]:
    """Parse one bounded JSONL line strictly into a dict object."""
    if len(raw.encode("utf-8")) > MAX_JSON_LINE_BYTES:
        raise InputValidationError(f"JSONL line {line_no} exceeds byte cap")
    _check_json_depth(raw, MAX_JSON_DEPTH)
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_dup_pairs_hook,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except InputValidationError:
        raise
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise InputValidationError(f"invalid JSON on line {line_no}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InputValidationError(f"JSONL line {line_no} must be an object")
    row_id = parsed.get("id")
    if not isinstance(row_id, str) or not _validate_clean_str(row_id, max_len=MAX_ID_LEN):
        raise InputValidationError(f"JSONL line {line_no} has invalid id")
    return parsed


def sanitize_diagnostic(
    text: object,
    *,
    max_bytes: int | None = MAX_ERROR_BYTES,
    single_line: bool = False,
) -> str:
    """Delegate diagnostic redaction and sanitization to lib/ade_diag_redact.py."""
    return _shared_sanitize_diagnostic(text, max_len=None, max_bytes=max_bytes, single_line=single_line)


def _write_stderr(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except OSError:
        return


def _cite_num_str(raw_num: str) -> str:
    """Normalize a decimal citation number string without exceeding digit caps."""
    if len(raw_num) > MAX_CITE_NUM_DIGITS:
        return raw_num
    return str(int(raw_num))


def load_rows(path: Path) -> dict[str, dict[str, Any]]:
    """Load evidence rows from a bounded regular JSONL file with strict JSON validation."""
    text = _safe_read_text(path, max_bytes=MAX_EVIDENCE_BYTES, label="evidence")
    rows: dict[str, dict[str, Any]] = {}
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_EVIDENCE_LINES:
        raise InputValidationError(f"evidence exceeds line cap ({MAX_EVIDENCE_LINES})")
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if line:
            row = _parse_json_object(line, line_no=line_no)
            rows[row["id"]] = row
    return rows


def footnote(n: int, eid: str, row: dict[str, Any]) -> str:
    if not _is_strict_int(n):
        raise InputValidationError("footnote number must be a strict int")
    claim = " ".join(str(row.get("claim", "")).split())
    title = " ".join(str(row.get("title", "")).split())
    locator = " ".join(str(row.get("locator", "")).split())
    url = str(row.get("url", "")).strip()
    return f'{n}. <a id="{eid}"></a>{eid} — {claim} — {title}, {locator}. {url}'


def strip_footnotes(text: str) -> tuple[str, int]:
    """Remove every '## Citation footnotes' section (heading, its list items,
    surrounding blank lines). Returns the text and the number of sections."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    removed = 0
    while i < len(lines):
        if HEADING.match(lines[i]):
            removed += 1
            i += 1
            while i < len(lines) and (lines[i].strip() == "" or ITEM.match(lines[i])):
                i += 1
            # drop blank lines already emitted so one blank line separates neighbours
            while out and out[-1].strip() == "":
                out.pop()
            if i < len(lines):
                out.append("")
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out), removed


def tokens(text: str) -> Counter[str]:
    body, _ = strip_footnotes(text)
    body = SUP.sub("", body)
    body = BARE.sub("", body)
    return Counter(body.split())


def convert(text: str, rows: dict[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    _validate_transcript_text(text)
    body, removed = strip_footnotes(text)
    body = body.rstrip("\n")

    # first-appearance order over bare markers and existing sup citations
    events: list[tuple[int, str]] = []
    for m in BARE.finditer(body):
        events.append((m.start(), m.group(1)))
    for m in SUP.finditer(body):
        for c in CITE.finditer(m.group(1)):
            events.append((m.start() + c.start(), c.group(2)))
    events.sort()
    number: dict[str, int] = {}
    unknown: list[str] = []
    for _, eid in events:
        if eid not in rows:
            if eid not in unknown:
                unknown.append(eid)
            continue
        if eid not in number:
            number[eid] = len(number) + 1

    existing_runs = SUP.findall(body)
    renumbered = 0

    def sub_sup(match: re.Match[str]) -> str:
        nonlocal renumbered
        inner = match.group(1)
        new_inner = CITE.sub(
            lambda c: (
                f"[{number[c.group(2)] if c.group(2) in number else _cite_num_str(c.group(1))}]"
                f"(#{c.group(2)})"
            ),
            inner,
        )
        if new_inner != inner:
            renumbered += 1
        return f"<sup>{new_inner}</sup>"

    body = SUP.sub(sub_sup, body)

    converted = 0
    left: list[str] = []

    def sub_run(match: re.Match[str]) -> str:
        nonlocal converted
        ids = BARE.findall(match.group(0))
        if any(eid not in rows for eid in ids):
            left.extend(eid for eid in ids if eid not in rows)
            return match.group(0)
        converted += len(ids)
        return "<sup>" + " ".join(f"[{number[eid]}](#{eid})" for eid in ids) + "</sup>"

    body = RUN.sub(sub_run, body)

    lines = [footnote(n, eid, rows[eid]) for eid, n in sorted(number.items(), key=lambda kv: kv[1])]
    result = body + "\n\n## Citation footnotes\n\n" + "\n".join(lines) + "\n"
    stats: dict[str, Any] = {
        "footnote_sections_removed": removed,
        "existing_sup_runs": len(existing_runs),
        "existing_runs_renumbered": renumbered,
        "markers_converted": converted,
        "unknown_ids": unknown,
        "markers_left": len(left),
    }
    return result, stats


def report(text: str, rows: dict[str, dict[str, Any]], allow_empty: bool = False) -> bool:
    body, _ = strip_footnotes(text)
    bare = BARE.findall(body)
    sups = SUP.findall(body)
    pairs: list[tuple[int, str]] = []
    for s in sups:
        for n, eid in CITE.findall(s):
            if len(n) > MAX_CITE_NUM_DIGITS:
                raise InputValidationError("citation number exceeds digit limit")
            pairs.append((int(n), eid))
    cited = {eid for _, eid in pairs}
    found = HEADING.search(text)
    foot = text[found.end() :] if found else ""
    anchors = _ANCHOR.findall(foot)
    anchor_set = set(anchors)
    by_id: dict[str, set[int]] = {}
    for n, eid in pairs:
        by_id.setdefault(eid, set()).add(n)
    consistent = all(len(v) == 1 for v in by_id.values())
    order_ok = (
        [eid for eid, _ in sorted(((e, min(v)) for e, v in by_id.items()), key=lambda kv: kv[1])]
        == anchors
    )
    numbers_ok = sorted(min(v) for v in by_id.values()) == list(range(1, len(by_id) + 1))
    print(f"bare_markers_remaining={len(bare)} {sorted(set(bare)) if bare else ''}")
    print(f"sup_runs={len(sups)}")
    print(f"distinct_ids_cited={len(cited)}")
    print(f"anchors_defined={len(anchors)}")
    print(f"cited_equals_defined={cited == anchor_set}")
    print(f"numbering_consistent={consistent} dense_1_to_n={numbers_ok} footnote_order={order_ok}")
    print(f"unresolved_cited={[e for e in cited if e not in rows]}")
    targets = sum(1 for _, eid in pairs if eid in anchor_set)
    print(f"targets={targets} (acceptance: targets > 0)")
    return (
        (not bare)
        and cited == anchor_set
        and consistent
        and numbers_ok
        and order_ok
        and (targets > 0 or allow_empty)
    )


def main(argv: list[str] | None = None) -> None:
    try:
        raw_args = sys.argv[1:] if argv is None else argv
        args = [a for a in raw_args if a != "--allow-empty"]
        allow_empty = len(args) != len(raw_args)
        if len(args) != 2:
            raise SystemExit(__doc__)
        path = validate_path_arg(args[0], label="transcript")
        evidence_path = validate_path_arg(args[1], label="evidence")
        rows = load_rows(evidence_path)
        before = _safe_read_text(path, max_bytes=MAX_TRANSCRIPT_BYTES, label="transcript")
        after, stats = convert(before, rows)
        for k, v in stats.items():
            print(f"{k}={v}")
        tb, ta = tokens(before), tokens(after)
        print(
            f"token_check={'PASS' if tb == ta else 'FAIL'} "
            f"before={sum(tb.values())} after={sum(ta.values())}"
        )
        if tb != ta:
            diff = (tb - ta) + (ta - tb)
            print(f"token_diff={list(diff.items())[:10]}")
            raise SystemExit(1)
        if after != before:
            _atomic_write_text(path, after, max_bytes=MAX_OUTPUT_BYTES)
            print(f"wrote={path}")
        else:
            print("unchanged")
        ok = report(after, rows, allow_empty)
        raise SystemExit(0 if ok else 2)
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (InputValidationError, OSError) as exc:
        safe = sanitize_diagnostic(str(exc), max_bytes=MAX_ERROR_BYTES, single_line=True)
        _write_stderr(f"cite_transcript: error: {safe}\n")
        raise SystemExit(1) from exc


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130) from None
