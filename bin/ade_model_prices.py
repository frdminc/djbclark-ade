#!/usr/bin/env python3
"""Standalone reader and cache for models.dev and OpenRouter model prices.

Fetches public pricing JSON from models.dev and OpenRouter (no API keys),
normalizes prices to USD per million tokens, validates changes with a
max-ratio sanity bound (default 5x), and stores them in a local 0600 JSON
cache with per-source UTC fetch timestamps.

Deliberately standalone for now: no routing integration, no config edits, and
no Paseo plugin install (see docs/model-prices.md).

CLI:
  python3 bin/ade_model_prices.py refresh [--cache PATH] [--max-ratio RATIO]
  python3 bin/ade_model_prices.py show [--cache PATH]
  python3 bin/ade_model_prices.py lookup PROVIDER MODEL [--cache PATH]

Exit codes:
  0: ok (refresh fetched all sources with zero rejected rows; show ok; lookup found)
  1: partial or missing (source fetch failed, sanity-check rejection, cache write
     refused/failed, or lookup miss)
  2: usage error
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import http.client
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = 1
DEFAULT_MODELS_DEV_URL = "https://models.dev/api.json"
DEFAULT_OPENROUTER_URL = "https://openrouter.ai/api/v1/models"
DEFAULT_MAX_RATIO = 5.0
DEFAULT_TIMEOUT = 10
DEFAULT_MAX_BYTES = 20_000_000
MAX_CACHE_BYTES = 50_000_000
MAX_DECIMAL_TEXT_LEN = 64
CACHE_FILENAME = "model-prices.json"
SOURCE_MODELS_DEV = "models.dev"
SOURCE_OPENROUTER = "openrouter"
EXIT_OK = 0
EXIT_PARTIAL = 1
EXIT_USAGE = 2

_PER_MILLION = Decimal(1_000_000)
_ALLOWED_SCHEMES = frozenset({"https", "http"})
_DATED_SUFFIX_RE = re.compile(
    r"-(?:20\d{6}|20\d{2}-\d{2}-\d{2}|(?:0[1-9]|1[0-2])-20\d{2})$"
)


class PriceFetchError(RuntimeError):
    """Raised when fetching or decoding a remote pricing payload fails."""


@dataclass(frozen=True)
class PriceRow:
    """Normalized USD per million token prices for one provider/model key."""

    provider: str
    model: str
    input: float
    output: float
    cache_read: float | None = None
    cache_write: float | None = None
    source: str = ""
    fetched_at: str = ""

    def __post_init__(self) -> None:
        if not _is_non_empty_str(self.provider) or not _is_non_empty_str(self.model):
            raise ValueError(
                f"PriceRow provider and model must be non-empty strings, got {self.provider!r}/{self.model!r}"
            )
        if not isinstance(self.source, str) or not isinstance(self.fetched_at, str):
            raise ValueError("PriceRow source and fetched_at must be strings")
        for field_name in ("input", "output"):
            raw_val = getattr(self, field_name)
            parsed = _parse_usd_per_million(raw_val)
            if parsed is None:
                raise ValueError(
                    f"PriceRow.{field_name} must be a finite non-negative number (not bool), got {raw_val!r}"
                )
            object.__setattr__(self, field_name, parsed)
        for field_name in ("cache_read", "cache_write"):
            raw_val = getattr(self, field_name)
            if raw_val is not None:
                parsed_opt = _parse_usd_per_million(raw_val)
                if parsed_opt is None:
                    raise ValueError(
                        f"PriceRow.{field_name} must be None or a finite non-negative number (not bool), got {raw_val!r}"
                    )
                object.__setattr__(self, field_name, parsed_opt)

    @property
    def key(self) -> str:
        return f"{self.provider}/{self.model}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "input": self.input,
            "output": self.output,
            "cache_read": self.cache_read,
            "cache_write": self.cache_write,
            "source": self.source,
            "fetched_at": self.fetched_at,
        }

    @classmethod
    def from_dict(cls, key: str, raw: Any) -> PriceRow | None:
        if not isinstance(key, str) or not isinstance(raw, dict):
            return None
        provider = raw.get("provider")
        model = raw.get("model")
        if not _is_non_empty_str(provider) or not _is_non_empty_str(model):
            return None
        if f"{provider}/{model}" != key:
            return None
        inp = _parse_usd_per_million(raw.get("input"))
        out = _parse_usd_per_million(raw.get("output"))
        if inp is None or out is None:
            return None
        raw_cr = raw.get("cache_read")
        if raw_cr is None:
            cache_read = None
        else:
            cache_read = _parse_usd_per_million(raw_cr)
            if cache_read is None:
                return None
        raw_cw = raw.get("cache_write")
        if raw_cw is None:
            cache_write = None
        else:
            cache_write = _parse_usd_per_million(raw_cw)
            if cache_write is None:
                return None
        source = raw.get("source", "")
        fetched_at = raw.get("fetched_at", "")
        if not isinstance(source, str) or not isinstance(fetched_at, str):
            return None
        return cls(
            provider=provider,
            model=model,
            input=inp,
            output=out,
            cache_read=cache_read,
            cache_write=cache_write,
            source=source,
            fetched_at=fetched_at,
        )


@dataclass
class PriceCache:
    """In-memory representation of the on-disk pricing cache."""

    schema: int = SCHEMA_VERSION
    fetched_at: dict[str, str] = field(default_factory=dict)
    rows: dict[str, PriceRow] = field(default_factory=dict)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_cache_path() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg and Path(xdg).is_absolute():
        base = Path(xdg)
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Caches"
    else:
        base = Path.home() / ".cache"
    return base / "djbclark-ade" / CACHE_FILENAME


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _parse_usd_per_million(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        return None
    return 0.0 if fval == 0.0 else fval


def _parse_optional_usd_per_million(value: Any) -> float | None:
    if value is None:
        return None
    return _parse_usd_per_million(value)


def _validate_price_row(row: Any) -> None:
    if not isinstance(row, PriceRow):
        raise ValueError(f"expected PriceRow, got {row!r}")
    if not _is_non_empty_str(row.provider) or not _is_non_empty_str(row.model):
        raise ValueError(f"invalid PriceRow key fields: {row!r}")
    if not isinstance(row.source, str) or not isinstance(row.fetched_at, str):
        raise ValueError(f"invalid PriceRow metadata fields: {row!r}")
    if _parse_usd_per_million(row.input) is None or _parse_usd_per_million(row.output) is None:
        raise ValueError(f"PriceRow input/output must be finite non-negative numbers: {row!r}")
    if row.cache_read is not None and _parse_usd_per_million(row.cache_read) is None:
        raise ValueError(f"PriceRow cache_read must be None or finite non-negative number: {row!r}")
    if row.cache_write is not None and _parse_usd_per_million(row.cache_write) is None:
        raise ValueError(f"PriceRow cache_write must be None or finite non-negative number: {row!r}")


def _parse_per_token_to_per_million(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
    elif isinstance(value, (int, float)):
        fraw = float(value)
        if not math.isfinite(fraw):
            return None
        text = str(value)
    else:
        return None
    if not text or len(text) > MAX_DECIMAL_TEXT_LEN:
        return None
    try:
        dec = Decimal(text)
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite() or dec < 0:
        return None
    try:
        per_million = float(dec * _PER_MILLION)
    except (InvalidOperation, OverflowError, ValueError):
        return None
    if not math.isfinite(per_million) or per_million < 0.0:
        return None
    return 0.0 if per_million == 0.0 else per_million


def _record_stats(
    stats: dict[str, int] | None,
    *,
    total: int,
    parsed: int,
    malformed: int,
) -> None:
    if stats is not None:
        stats["total"] = total
        stats["parsed"] = parsed
        stats["malformed"] = malformed


def parse_models_dev(
    payload: dict[str, Any],
    *,
    fetched_at: str = "",
    stats: dict[str, int] | None = None,
) -> dict[str, PriceRow]:
    """Parse models.dev api.json into ``<provider>/<model-id>`` PriceRows.

    Ignores entries without finite non-negative numeric input and output costs,
    counts malformed entries in ``stats['malformed']`` when ``stats`` is given,
    and never raises on untrusted payload shapes.
    """
    if not isinstance(payload, dict):
        _record_stats(stats, total=1, parsed=0, malformed=1)
        return {}

    rows: dict[str, PriceRow] = {}
    total = 0
    malformed = 0

    for provider_id, provider_obj in payload.items():
        if not _is_non_empty_str(provider_id) or not isinstance(provider_obj, dict):
            total += 1
            malformed += 1
            continue
        models = provider_obj.get("models")
        if not isinstance(models, dict):
            total += 1
            malformed += 1
            continue
        for model_id, model_obj in models.items():
            total += 1
            if not _is_non_empty_str(model_id) or not isinstance(model_obj, dict):
                malformed += 1
                continue
            cost = model_obj.get("cost")
            if not isinstance(cost, dict):
                malformed += 1
                continue
            inp = _parse_usd_per_million(cost.get("input"))
            out = _parse_usd_per_million(cost.get("output"))
            if inp is None or out is None:
                malformed += 1
                continue
            cache_read = _parse_optional_usd_per_million(cost.get("cache_read"))
            cache_write = _parse_optional_usd_per_million(cost.get("cache_write"))
            row = PriceRow(
                provider=provider_id,
                model=model_id,
                input=inp,
                output=out,
                cache_read=cache_read,
                cache_write=cache_write,
                source=SOURCE_MODELS_DEV,
                fetched_at=fetched_at,
            )
            rows[row.key] = row

    _record_stats(stats, total=total, parsed=len(rows), malformed=malformed)
    return rows


def parse_openrouter(
    payload: dict[str, Any],
    *,
    fetched_at: str = "",
    stats: dict[str, int] | None = None,
) -> dict[str, PriceRow]:
    """Parse OpenRouter /api/v1/models JSON into ``openrouter/<id>`` PriceRows.

    Converts USD per-token decimal strings to USD per million tokens via
    ``Decimal``. Rejects malformed rows and negative sentinel prices (such as
    ``"-1"`` on dynamic router entries) without raising.
    """
    if not isinstance(payload, dict):
        _record_stats(stats, total=1, parsed=0, malformed=1)
        return {}
    data = payload.get("data")
    if not isinstance(data, list):
        _record_stats(stats, total=1, parsed=0, malformed=1)
        return {}

    rows: dict[str, PriceRow] = {}
    total = 0
    malformed = 0

    for item in data:
        total += 1
        if not isinstance(item, dict):
            malformed += 1
            continue
        model_id = item.get("id")
        pricing = item.get("pricing")
        if not _is_non_empty_str(model_id) or not isinstance(pricing, dict):
            malformed += 1
            continue
        inp = _parse_per_token_to_per_million(pricing.get("prompt"))
        out = _parse_per_token_to_per_million(pricing.get("completion"))
        if inp is None or out is None:
            malformed += 1
            continue
        cache_read = _parse_per_token_to_per_million(pricing.get("input_cache_read"))
        cache_write = _parse_per_token_to_per_million(pricing.get("input_cache_write"))
        row = PriceRow(
            provider=SOURCE_OPENROUTER,
            model=model_id,
            input=inp,
            output=out,
            cache_read=cache_read,
            cache_write=cache_write,
            source=SOURCE_OPENROUTER,
            fetched_at=fetched_at,
        )
        rows[row.key] = row

    _record_stats(stats, total=total, parsed=len(rows), malformed=malformed)
    return rows


def _price_jump(
    old_val: float,
    new_val: float,
    max_ratio: float,
) -> tuple[bool, float | None, str | None]:
    old_clean = _parse_usd_per_million(old_val)
    new_clean = _parse_usd_per_million(new_val)
    if old_clean is None or new_clean is None:
        raise ValueError(
            f"prices must be finite non-negative numbers (not bool), got old={old_val!r}, new={new_val!r}"
        )
    if isinstance(max_ratio, bool) or not isinstance(max_ratio, (int, float)):
        raise ValueError(f"max_ratio must be a finite number >= 1.0, got {max_ratio!r}")
    limit = float(max_ratio)
    if not math.isfinite(limit) or limit < 1.0:
        raise ValueError(f"max_ratio must be a finite number >= 1.0, got {max_ratio!r}")
    if old_clean == new_clean:
        return False, 1.0, None
    if old_clean == 0.0:
        return True, None, "zero_to_nonzero"
    if new_clean == 0.0:
        return True, None, "nonzero_to_zero"
    ratio = (new_clean / old_clean) if new_clean >= old_clean else (old_clean / new_clean)
    if not math.isfinite(ratio) or ratio > limit:
        return True, ratio if math.isfinite(ratio) else None, "ratio_exceeded"
    return False, ratio, None


def merge(
    new: dict[str, PriceRow],
    cache: dict[str, PriceRow],
    *,
    max_ratio: float = DEFAULT_MAX_RATIO,
) -> tuple[dict[str, PriceRow], list[dict[str, Any]]]:
    """Merge new PriceRows into cached rows under a max-ratio sanity bound.

    Returns ``(merged_rows, rejected)``. If a row's input or output price moves
    by more than ``max_ratio`` in either direction (or crosses zero), the cached
    row is preserved and an entry is appended to ``rejected``. Rows absent from
    ``new`` are retained with their previous ``fetched_at``.
    """
    if isinstance(max_ratio, bool) or not isinstance(max_ratio, (int, float)):
        raise ValueError(f"max_ratio must be a finite number >= 1.0, got {max_ratio!r}")
    limit = float(max_ratio)
    if not math.isfinite(limit) or limit < 1.0:
        raise ValueError(f"max_ratio must be a finite number >= 1.0, got {max_ratio!r}")

    for cached_row in cache.values():
        _validate_price_row(cached_row)
    for incoming_row in new.values():
        _validate_price_row(incoming_row)

    merged: dict[str, PriceRow] = dict(cache)
    rejected: list[dict[str, Any]] = []

    for key, new_row in new.items():
        old_row = cache.get(key)
        if old_row is None:
            merged[key] = new_row
            continue
        jumps: list[dict[str, Any]] = []
        for field_name in ("input", "output"):
            old_val = getattr(old_row, field_name)
            new_val = getattr(new_row, field_name)
            is_jump, ratio, reason = _price_jump(old_val, new_val, limit)
            if is_jump:
                jumps.append(
                    {
                        "field": field_name,
                        "old": old_val,
                        "new": new_val,
                        "ratio": ratio,
                        "reason": reason,
                    }
                )
        if jumps:
            merged[key] = old_row
            rejected.append(
                {
                    "key": key,
                    "fields": jumps,
                    "old_input": old_row.input,
                    "new_input": new_row.input,
                    "old_output": old_row.output,
                    "new_output": new_row.output,
                    "kept_fetched_at": old_row.fetched_at,
                }
            )
        else:
            merged[key] = new_row

    return merged, rejected


def load_cache(path: str | os.PathLike[str]) -> PriceCache:
    """Load the pricing cache from JSON; return an empty PriceCache on any error.

    Refuses symlinks via both an explicit symlink check and ``O_NOFOLLOW``, opens
    with ``O_NONBLOCK`` so FIFOs never block, and never raises on missing,
    unreadable, oversized, or wrong-schema files.
    """
    cache_path = Path(path)
    if cache_path.is_symlink() or cache_path.parent.is_symlink():
        return PriceCache()

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(cache_path), flags)
    except OSError:
        return PriceCache()

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CACHE_BYTES:
            return PriceCache()
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw_bytes = handle.read(MAX_CACHE_BYTES + 1)
    except OSError:
        return PriceCache()
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw_bytes) > MAX_CACHE_BYTES:
        return PriceCache()
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return PriceCache()

    if not isinstance(data, dict):
        return PriceCache()
    schema = data.get("schema")
    if isinstance(schema, bool) or schema != SCHEMA_VERSION:
        return PriceCache()
    raw_fetched = data.get("fetched_at")
    raw_rows = data.get("rows")
    if not isinstance(raw_fetched, dict) or not isinstance(raw_rows, dict):
        return PriceCache()

    fetched_at: dict[str, str] = {}
    for src, ts in raw_fetched.items():
        if isinstance(src, str) and isinstance(ts, str):
            fetched_at[src] = ts

    rows: dict[str, PriceRow] = {}
    for key, raw_row in raw_rows.items():
        row = PriceRow.from_dict(key, raw_row)
        if row is not None:
            rows[key] = row

    return PriceCache(schema=SCHEMA_VERSION, fetched_at=fetched_at, rows=rows)


def _derive_fetched_at(rows: dict[str, PriceRow]) -> dict[str, str]:
    by_source: dict[str, str] = {}
    for row in rows.values():
        if not row.source or not row.fetched_at:
            continue
        prev = by_source.get(row.source, "")
        if row.fetched_at > prev:
            by_source[row.source] = row.fetched_at
    return by_source


def _check_safe_cache_target(cache_path: Path) -> None:
    try:
        st = os.lstat(cache_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing to write symlinked cache path: {cache_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to overwrite non-regular cache path: {cache_path}")


def _ensure_safe_parent_dir(parent: Path) -> None:
    if parent.is_symlink():
        raise ValueError(f"refusing to write under symlinked parent directory: {parent}")
    probe = parent
    while not probe.exists() and not probe.is_symlink():
        next_probe = probe.parent
        if next_probe == probe:
            break
        probe = next_probe
    if probe.is_symlink():
        raise ValueError(f"refusing to write under symlinked parent directory: {probe}")

    created_parent = not parent.exists()
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    st_parent = os.lstat(parent)
    if stat.S_ISLNK(st_parent.st_mode):
        raise ValueError(f"refusing to write under symlinked parent directory: {parent}")
    if not stat.S_ISDIR(st_parent.st_mode):
        raise ValueError(f"cache parent path is not a directory: {parent}")
    if created_parent or parent == default_cache_path().parent:
        os.chmod(parent, 0o700)


def save_cache(
    path: str | os.PathLike[str],
    rows: dict[str, PriceRow],
    *,
    fetched_at: dict[str, str] | None = None,
) -> None:
    """Atomically write the pricing cache (mode 0600), refusing symlinked paths or parents."""
    for row in rows.values():
        _validate_price_row(row)

    cache_path = Path(path)
    _check_safe_cache_target(cache_path)
    parent = cache_path.parent
    _ensure_safe_parent_dir(parent)
    _check_safe_cache_target(cache_path)

    source_times = dict(fetched_at) if fetched_at is not None else _derive_fetched_at(rows)
    payload = {
        "schema": SCHEMA_VERSION,
        "fetched_at": source_times,
        "rows": {key: row.to_dict() for key, row in sorted(rows.items())},
    }
    encoded = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{cache_path.name}.",
        dir=str(parent),
    )
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(encoded)
            handle.flush()
            os.fchmod(handle.fileno(), 0o600)
            os.fsync(handle.fileno())
        _check_safe_cache_target(cache_path)
        os.replace(tmp_name, cache_path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _norm_sep(text: str) -> str:
    return text.lower().replace(".", "-")


def _strip_dated_suffix(model: str) -> str | None:
    stripped = _DATED_SUFFIX_RE.sub("", model)
    if stripped != model and stripped:
        return stripped
    return None


def lookup(
    rows: dict[str, PriceRow],
    provider: str,
    model: str,
) -> PriceRow | None:
    """Look up a PriceRow by exact match, then documented normalization.

    Precedence:
      1. Exact ``"<provider>/<model>"``.
      2. Case-folded exact match (trimmed).
      3. Separator-normalized match (case-folded, ``"."`` mapped to ``"-"``).
      4. Strip a trailing dated suffix (``-YYYYMMDD``, ``-YYYY-MM-DD``, or
         ``-MM-YYYY``) from ``model`` and retry steps 2 and 3.

    Returns ``None`` when unknown; never raises.
    """
    if not isinstance(rows, dict) or not _is_non_empty_str(provider) or not _is_non_empty_str(model):
        return None

    exact_key = f"{provider}/{model}"
    if exact_key in rows:
        return rows[exact_key]

    prov = provider.strip()
    mod = model.strip()
    lower_target = f"{prov}/{mod}".lower()
    sep_target = f"{prov.lower()}/{_norm_sep(mod)}"

    lower_index: dict[str, str] = {}
    sep_index: dict[str, str] = {}
    for key in sorted(rows):
        if not isinstance(key, str):
            continue
        k_lower = key.lower()
        lower_index.setdefault(k_lower, key)
        if "/" in key:
            k_prov, k_mod = key.split("/", 1)
            sep_index.setdefault(f"{k_prov.lower()}/{_norm_sep(k_mod)}", key)
        else:
            sep_index.setdefault(_norm_sep(key), key)

    if lower_target in lower_index:
        return rows[lower_index[lower_target]]
    if sep_target in sep_index:
        return rows[sep_index[sep_target]]

    undated = _strip_dated_suffix(mod)
    if undated is not None:
        undated_lower = f"{prov}/{undated}".lower()
        if undated_lower in lower_index:
            return rows[lower_index[undated_lower]]
        undated_sep = f"{prov.lower()}/{_norm_sep(undated)}"
        if undated_sep in sep_index:
            return rows[sep_index[undated_sep]]

    return None


def _get_response_status(resp: Any) -> int | None:
    status = getattr(resp, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return status
    getcode = getattr(resp, "getcode", None)
    if callable(getcode):
        code = getcode()
        if isinstance(code, int) and not isinstance(code, bool):
            return code
    return None


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 30x redirects to any non-https:// target URL."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https" or not parsed.netloc:
            raise PriceFetchError(f"refusing redirect to non-https URL: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(
    url: str,
    *,
    opener: Any = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Any:
    """Fetch JSON over HTTP(S) using urllib with a strict byte cap.

    ``opener`` may be a callable ``(request, timeout=...)`` or an object with
    an ``.open(request, timeout=...)`` method (such as ``OpenerDirector``).
    Raises ``PriceFetchError`` on scheme, HTTP, network, size, or JSON errors.
    """
    if not isinstance(url, str):
        raise PriceFetchError(f"invalid URL: {url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in _ALLOWED_SCHEMES or not parsed.netloc:
        raise PriceFetchError(f"unsupported URL scheme or host: {url!r}")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise PriceFetchError(f"timeout must be > 0, got {timeout!r}")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise PriceFetchError(f"max_bytes must be a positive int, got {max_bytes!r}")

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "djbclark-ade-model-prices/1",
            "Accept": "application/json",
        },
    )
    if opener is None:
        open_fn: Callable[..., Any] = urllib.request.build_opener(_HttpsOnlyRedirectHandler()).open
    elif hasattr(opener, "open"):
        open_fn = opener.open
    else:
        open_fn = opener

    try:
        with open_fn(req, timeout=timeout) as resp:
            status = _get_response_status(resp)
            if status is not None and not (200 <= status < 300):
                raise PriceFetchError(f"HTTP {status} from {url}")
            headers = getattr(resp, "headers", None)
            if headers is not None and hasattr(headers, "get"):
                raw_len = headers.get("Content-Length")
                if raw_len is not None:
                    try:
                        declared_len = int(str(raw_len).strip())
                    except ValueError:
                        declared_len = None
                    if declared_len is not None and declared_len > max_bytes:
                        raise PriceFetchError(
                            f"response Content-Length {declared_len} from {url} exceeds {max_bytes} bytes"
                        )
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = max_bytes + 1 - total
                chunk = resp.read(min(65536, remaining))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise PriceFetchError(
                        f"response from {url} exceeded {max_bytes} bytes"
                    )
                chunks.append(chunk)
    except PriceFetchError:
        raise
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        raise PriceFetchError(f"failed to fetch {url}: {exc}") from exc

    raw = b"".join(chunks)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PriceFetchError(f"invalid JSON from {url}: {exc}") from exc


def refresh_cache(
    cache_path: Path,
    *,
    max_ratio: float = DEFAULT_MAX_RATIO,
    opener: Any = None,
    models_dev_url: str = DEFAULT_MODELS_DEV_URL,
    openrouter_url: str = DEFAULT_OPENROUTER_URL,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[int, dict[str, Any]]:
    """Fetch configured sources, merge into cache, save, and return (exit_code, report)."""
    existing = load_cache(cache_path)
    source_stats: dict[str, dict[str, Any]] = {}
    failed_sources: dict[str, str] = {}
    fetched_at_map = dict(existing.fetched_at)
    md_rows: dict[str, PriceRow] = {}
    or_rows: dict[str, PriceRow] = {}

    for source_name, url, parser in (
        (SOURCE_MODELS_DEV, models_dev_url, parse_models_dev),
        (SOURCE_OPENROUTER, openrouter_url, parse_openrouter),
    ):
        ts = utc_now_iso()
        try:
            payload = fetch(url, opener=opener, timeout=timeout, max_bytes=max_bytes)
        except PriceFetchError as exc:
            failed_sources[source_name] = str(exc)
            continue
        stats: dict[str, int] = {}
        parsed_rows = parser(payload, fetched_at=ts, stats=stats)
        if not parsed_rows:
            failed_sources[source_name] = (
                f"parsed 0 valid rows (malformed={stats.get('malformed', 0)}, total={stats.get('total', 0)})"
            )
            continue
        source_stats[source_name] = {**stats, "fetched_at": ts}
        fetched_at_map[source_name] = ts
        if source_name == SOURCE_MODELS_DEV:
            md_rows = parsed_rows
        else:
            or_rows = parsed_rows

    if not source_stats:
        return EXIT_PARTIAL, {
            "cache_path": str(cache_path),
            "sources": source_stats,
            "failed_sources": failed_sources,
            "saved": False,
            "save_error": None,
            "total_rows": len(existing.rows),
            "rejected": [],
        }

    # Prefer OpenRouter's live API for openrouter/* keys over models.dev's mirror.
    # If OpenRouter failed, keep any existing API-sourced openrouter/* cache rows
    # from being overwritten by models.dev's snapshot.
    combined_new: dict[str, PriceRow] = {}
    for key, row in md_rows.items():
        if row.provider == SOURCE_OPENROUTER:
            if SOURCE_OPENROUTER in source_stats:
                continue
            cached = existing.rows.get(key)
            if cached is not None and cached.source == SOURCE_OPENROUTER:
                continue
        combined_new[key] = row
    combined_new.update(or_rows)

    merged, rejected = merge(combined_new, existing.rows, max_ratio=max_ratio)
    saved = False
    save_error: str | None = None
    try:
        save_cache(cache_path, merged, fetched_at=fetched_at_map)
        saved = True
    except (OSError, ValueError) as exc:
        save_error = str(exc)

    exit_code = EXIT_OK
    if failed_sources or rejected or not saved:
        exit_code = EXIT_PARTIAL

    report: dict[str, Any] = {
        "cache_path": str(cache_path),
        "sources": source_stats,
        "failed_sources": failed_sources,
        "saved": saved,
        "save_error": save_error,
        "total_rows": len(merged),
        "rejected": rejected,
    }
    return exit_code, report


def _fmt_price(value: float | None) -> str:
    return "-" if value is None else f"${value:g}"


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--cache",
        type=Path,
        default=argparse.SUPPRESS,
        help="Path to pricing cache JSON (default: $XDG_CACHE_HOME/djbclark-ade/model-prices.json)",
    )

    parser = argparse.ArgumentParser(
        prog="ade_model_prices.py",
        description="Read and cache models.dev and OpenRouter model prices (USD per 1M tokens).",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    refresh_p = sub.add_parser("refresh", parents=[common], help="Fetch and merge model prices into cache.")
    refresh_p.add_argument(
        "--max-ratio",
        type=float,
        default=DEFAULT_MAX_RATIO,
        help=f"Reject input/output price moves above this ratio vs cache (default: {DEFAULT_MAX_RATIO}).",
    )

    sub.add_parser("show", parents=[common], help="Show cache status, fetch timestamps, and row counts.")

    lookup_p = sub.add_parser("lookup", parents=[common], help="Look up cached price for PROVIDER MODEL.")
    lookup_p.add_argument("provider", help="Provider name (e.g. anthropic, openai, openrouter).")
    lookup_p.add_argument("model", help="Model ID (e.g. claude-opus-5-5, gpt-5.6-luna).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    cache_path = getattr(args, "cache", None) or default_cache_path()

    if args.command == "refresh":
        if not math.isfinite(args.max_ratio) or args.max_ratio < 1.0:
            print(f"error: --max-ratio must be a finite number >= 1.0, got {args.max_ratio!r}", file=sys.stderr)
            return EXIT_USAGE
        exit_code, report = refresh_cache(cache_path, max_ratio=args.max_ratio)
        for source_name, stats in report["sources"].items():
            print(
                f"source {source_name}: parsed={stats['parsed']} "
                f"malformed={stats['malformed']} total={stats['total']} "
                f"fetched_at={stats['fetched_at']}"
            )
        for source_name, err in report["failed_sources"].items():
            print(f"error: source {source_name} failed: {err}", file=sys.stderr)
        if report["rejected"]:
            print(f"rejected={len(report['rejected'])}:")
            for item in report["rejected"]:
                fields = ", ".join(
                    f"{f['field']} {f['old']:g}->{f['new']:g} ({f['reason']}"
                    + (f" {f['ratio']:.2f}x" if f["ratio"] is not None else "")
                    + ")"
                    for f in item["fields"]
                )
                print(f"  {item['key']}: {fields} (kept fetched_at={item['kept_fetched_at'] or 'unknown'})")
        else:
            print("rejected=0")
        if report.get("save_error"):
            print(f"error: cache write failed: {report['save_error']}", file=sys.stderr)
        print(f"cache: {report['cache_path']} rows={report['total_rows']} saved={report['saved']}")
        return exit_code

    if args.command == "show":
        if cache_path.is_symlink() or cache_path.parent.is_symlink():
            print(f"warning: refusing symlinked cache path: {cache_path}", file=sys.stderr)
            return EXIT_PARTIAL
        cache = load_cache(cache_path)
        print(f"cache: {cache_path}")
        print(f"schema: {cache.schema}")
        print(f"rows: {len(cache.rows)}")
        if cache.fetched_at:
            for source_name, ts in sorted(cache.fetched_at.items()):
                count = sum(1 for r in cache.rows.values() if r.source == source_name)
                print(f"source {source_name}: rows={count} fetched_at={ts}")
        else:
            print("sources: none")
        return EXIT_OK

    if args.command == "lookup":
        if cache_path.is_symlink() or cache_path.parent.is_symlink():
            print(f"warning: refusing symlinked cache path: {cache_path}", file=sys.stderr)
            return EXIT_PARTIAL
        cache = load_cache(cache_path)
        row = lookup(cache.rows, args.provider, args.model)
        if row is None:
            print(f"not found: {args.provider}/{args.model}", file=sys.stderr)
            return EXIT_PARTIAL
        print(
            f"{row.key}: input={_fmt_price(row.input)} output={_fmt_price(row.output)} "
            f"cache_read={_fmt_price(row.cache_read)} cache_write={_fmt_price(row.cache_write)} "
            f"USD/1M (source={row.source} fetched_at={row.fetched_at})"
        )
        return EXIT_OK

    parser.error(f"unknown command: {args.command}")
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
