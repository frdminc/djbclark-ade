#!/usr/bin/env python3
"""Read-only quota forecasts. No scheduling, routing, model calls or state writes."""
from __future__ import annotations

import argparse
import json
import math
import os
import stat
import subprocess
import sys
import tomllib
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

UTC = timezone.utc
DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / 'config/quota-signals.toml'
MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 86400.0
MAX_STAMP_LENGTH = 128

_O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
_O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)


def _has_control_chars(value):
    return any(unicodedata.category(ch) in ('Cc', 'Cf', 'Zl', 'Zp') for ch in value)


def _validate_cli_path(path):
    if path is None:
        return None
    raw = os.fspath(path)
    if isinstance(raw, str):
        if _has_control_chars(raw):
            raise ValueError('path contains control characters')
    elif isinstance(raw, bytes):
        if any(b < 32 or b == 127 for b in raw):
            raise ValueError('path contains control characters')
    else:
        raise ValueError('invalid path')
    return path


def _read_regular_bytes(path, max_bytes):
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError('invalid size limit')
    try:
        raw_path = os.fspath(path)
    except TypeError as exc:
        raise ValueError('invalid path type') from exc
    if isinstance(raw_path, bytes):
        if b'\x00' in raw_path:
            raise ValueError('path contains NUL byte')
    elif isinstance(raw_path, str):
        if '\x00' in raw_path:
            raise ValueError('path contains NUL byte')
    else:
        raise ValueError('invalid path type')
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(raw_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('path is not a regular file')
        if st.st_size > max_bytes:
            raise ValueError('file exceeds size limit')
        chunks = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError('file exceeds size limit')
            chunks.append(chunk)
        return b''.join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_regular_text(path, max_bytes):
    return _read_regular_bytes(path, max_bytes).decode('utf-8', errors='strict')


def _unique_json_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f'duplicate JSON key: {key!r}')
        obj[key] = value
    return obj


def _reject_nonfinite(token):
    raise ValueError(f'non-finite JSON constant: {token!r}')


def _parse_finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError('non-finite JSON float')
    return value


def _loads_strict_json(text):
    if not isinstance(text, str):
        raise ValueError('JSON input must be text')
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f'invalid JSON: {type(exc).__name__}') from exc


def _pool_family(value):
    return value if isinstance(value, str) and value else 'default'


def stamp(value):
    if not isinstance(value, str) or not value or len(value) > MAX_STAMP_LENGTH or _has_control_chars(value):
        return None
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if result.tzinfo is None or result.tzinfo.utcoffset(result) is None:
            return None
        result.astimezone(UTC)
        return result
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def number(value, maximum=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        as_float = float(value)
        if not math.isfinite(as_float) or value < 0 or (maximum is not None and value > maximum):
            return None
    except (OverflowError, TypeError, ValueError):
        return None
    return as_float


def fresh(value, now, cfg):
    when = stamp(value)
    if when is None or now is None:
        return False
    try:
        age = (now - when).total_seconds()
    except (OverflowError, TypeError):
        return False
    return math.isfinite(age) and 0 <= age <= cfg['max_age_seconds']


def load_config(path):
    try:
        text = _read_regular_text(path, MAX_CONFIG_BYTES)
        cfg = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f'invalid config file: {type(exc).__name__}') from exc
    for key in ('max_age_seconds', 'conserve_deficit_percent', 'surplus_min_percent',
                'surplus_horizon_hours', 'command_timeout_seconds'):
        maximum = MAX_TIMEOUT_SECONDS if key == 'command_timeout_seconds' else None
        value = number(cfg.get(key), maximum)
        if value is None or value <= 0:
            raise ValueError(f'invalid config threshold: {key}')
        if key == 'surplus_horizon_hours' and not math.isfinite(value * 3600):
            raise ValueError(f'invalid config threshold: {key}')
        cfg[key] = value
    pools = cfg.get('pools')
    if not isinstance(pools, list):
        raise ValueError('config pools must be an array')
    for idx, pool in enumerate(pools):
        if not isinstance(pool, dict):
            raise ValueError(f'config pools[{idx}] must be a table')
        provider = pool.get('provider')
        if not isinstance(provider, str) or not provider.strip() or _has_control_chars(provider):
            raise ValueError(f'config pools[{idx}] has invalid provider')
        for opt_key in ('family', 'paseo_source'):
            if opt_key in pool and pool[opt_key] is not None:
                opt_val = pool[opt_key]
                if not isinstance(opt_val, str) or _has_control_chars(opt_val):
                    raise ValueError(f'config pools[{idx}] has invalid {opt_key}')
    return cfg


def collect(path, argv, cfg):
    """Return unknown on CLI failure; never print stderr (may contain account data)."""
    try:
        if path:
            return _loads_strict_json(_read_regular_text(path, MAX_JSON_BYTES))
        if (not isinstance(argv, (list, tuple)) or not argv
                or not all(isinstance(arg, str) and '\x00' not in arg for arg in argv)
                or not argv[0] or argv[0].startswith('-')):
            return None
        timeout = number(cfg.get('command_timeout_seconds'), MAX_TIMEOUT_SECONDS) if isinstance(cfg, dict) else None
        if timeout is None or timeout <= 0:
            return None
        proc = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL,
                              encoding='utf-8', errors='replace',
                              timeout=timeout, check=False)
        # aiuse exit 3 means no usable pools; its JSON can still describe exclusions.
        allowed_rcs = (0, 3) if argv[0] == 'aiuse' else (0,)
        if type(proc.returncode) is not int or proc.returncode not in allowed_rcs:
            return None
        if not isinstance(proc.stdout, str) or len(proc.stdout.encode('utf-8', errors='replace')) > MAX_JSON_BYTES:
            return None
        return _loads_strict_json(proc.stdout)
    except (OSError, ValueError, TypeError, OverflowError, subprocess.SubprocessError, RecursionError):
        return None


def paseo_caps(data, source, now, cfg):
    """Unknown never grants quota; stale zero remains a veto. Fable is a sublimit."""
    caps = []
    if not isinstance(data, list) or not isinstance(source, str) or not source:
        return caps
    for row in data:
        if not isinstance(row, dict):
            continue
        source_id = row.get('sourceId')
        if not isinstance(source_id, str) or source_id != source:
            continue
        report = row.get('report')
        if not isinstance(report, dict) or report.get('status') != 'available':
            continue
        windows = report.get('windows')
        if not isinstance(windows, list):
            continue
        for window in windows:
            if not isinstance(window, dict):
                continue
            if 'fable' in str(window.get('label', '')).lower() or 'fable' in str(window.get('id', '')).lower():
                continue
            rem = number(window.get('remainingPct'), 100)
            if rem is None:
                used = number(window.get('usedPct'), 100)
                rem = 100.0 - used if used is not None else None
            if rem is not None and not (math.isfinite(rem) and 0.0 <= rem <= 100.0):
                rem = None
            reset = stamp(window.get('resetsAt'))
            if reset is not None:
                try:
                    if reset <= now:
                        continue
                except (OverflowError, TypeError):
                    continue
            if rem is not None and (fresh(row.get('fetchedAt'), now, cfg) or rem == 0):
                caps.append(rem)
    return caps


def signal(pool, rows, paseo, now, wave_start, cfg):
    provider, family = pool['provider'], _pool_family(pool.get('family'))
    result = dict(pool=f'{provider}/{family}', routable=False, conserve=False, surplus=False,
                  reason='unknown', windows=[])
    candidates = [r for r in rows if isinstance(r, dict) and r.get('provider') == provider
                  and _pool_family(r.get('pool_family')) == family]
    # Multiple accounts cannot safely be collapsed into one pool entitlement.
    if len(candidates) != 1:
        result['reason'] = 'missing_or_ambiguous_pool'
        return result
    row = candidates[0]
    raw_collected = row.get('collected_at')
    collected = stamp(raw_collected)
    result['collected_at'] = raw_collected if raw_collected is None or isinstance(raw_collected, str) else None
    try:
        stale_or_pre_wave = (not fresh(row.get('collected_at'), now, cfg)
                             or row.get('stale') is True
                             or row.get('fresh') is not True
                             or collected is None
                             or collected <= wave_start)
    except (OverflowError, TypeError):
        stale_or_pre_wave = True
    if stale_or_pre_wave:
        result['reason'] = 'stale_or_pre_wave_reading'
        return result
    if row.get('state') == 'blocked' or row.get('usable_now') is not True or row.get('requires_operator_approval') is True:
        result['reason'] = 'blocked_or_spend_limit' if row.get('state') == 'blocked' else 'not_usable_or_operator_gated'
        return result
    windows = row.get('windows')
    if not isinstance(windows, list) or not windows:
        return result
    headroom = number(row.get('headroom_percent'), 100)
    if headroom is None:
        return result
    caps = paseo_caps(paseo, pool.get('paseo_source', provider if family == 'default' else ''), now, cfg)
    effective = min([headroom, *caps])
    if not math.isfinite(effective):
        return result
    result['remaining_percent'] = effective
    if effective <= 0:
        result['reason'] = 'exhausted'
        result['conserve'] = True
        return result
    forecasts = []
    complete = True
    own_caps = [w for w in windows if isinstance(w, dict)
                and w.get('pool_family') == family and w.get('quota_scope') == 'model_sublimit']
    model_pool = row.get('quota_scope') == 'model_sublimit' or family == 'fable' or bool(own_caps)
    families = {family}
    if model_pool:
        parents = [row.get('shared_pool_family'), *(w.get('shared_pool_family') for w in own_caps)]
        families.update(parent for parent in parents if isinstance(parent, str) and parent)
    for window in windows:
        if not isinstance(window, dict):
            result['reason'] = 'unknown_window'
            return result
        window_family = window.get('pool_family')
        if window_family is not None:
            if not isinstance(window_family, str):
                result['reason'] = 'unknown_window'
                return result
            if window_family and window_family not in families:
                continue
        model_window = (window.get('quota_scope') == 'model_sublimit'
                        or any('fable' in str(window.get(key, '')).lower()
                               for key in ('label', 'id', 'window_id')))
        if model_window and not model_pool:
            continue
        rem = number(window.get('remaining_percent'), 100)
        if rem is None or window.get('state') in ('unknown', 'exhausted') or rem <= 0:
            result['reason'] = 'unknown_or_exhausted_window'
            result['conserve'] = rem == 0 or window.get('state') == 'exhausted'
            return result
        reset = stamp(window.get('resets_at'))
        try:
            reset_elapsed = reset is None or reset <= now
        except (OverflowError, TypeError):
            reset_elapsed = True
        if reset_elapsed:
            result['reason'] = 'missing_or_elapsed_reset'
            return result
        duration = number(window.get('window_minutes'))
        ratio = number(window.get('pace_ratio'))
        item = dict(label=window.get('label'), resets_at=window.get('resets_at'),
                    conserve=False, surplus=False, projected_remaining_percent=None)
        # Early pace and missing clock/pace are not evidence for a forecast.
        try:
            elapsed_to_reset = (reset - collected).total_seconds()
            remaining_from_now = (reset - now).total_seconds()
            duration_seconds = duration * 60 if duration else None
            horizon_seconds = cfg['surplus_horizon_hours'] * 3600
        except (OverflowError, TypeError):
            complete = False
            result['windows'].append(item)
            continue
        if (not duration or duration_seconds is None or not math.isfinite(duration_seconds)
                or not math.isfinite(elapsed_to_reset) or not math.isfinite(remaining_from_now)
                or ratio is None or window.get('pace_early') is not False
                or elapsed_to_reset > duration_seconds):
            complete = False
        else:
            # Apply any tighter Paseo cap pessimistically to each aiuse window.
            left = max(0.0, rem - (headroom - effective))
            minutes = elapsed_to_reset / 60
            try:
                projected = left - ratio * 100.0 / duration * minutes
            except (OverflowError, ZeroDivisionError, ValueError):
                projected = math.nan
            if not (math.isfinite(left) and math.isfinite(minutes) and math.isfinite(projected)):
                complete = False
            else:
                rounded = round(projected, 3)
                if not math.isfinite(rounded):
                    complete = False
                else:
                    item['projected_remaining_percent'] = rounded
                    item['conserve'] = projected <= -cfg['conserve_deficit_percent']
                    item['surplus'] = (projected >= cfg['surplus_min_percent']
                                       and math.isfinite(horizon_seconds)
                                       and remaining_from_now <= horizon_seconds)
                    forecasts.append(item)
        result['windows'].append(item)
    if not result['windows']:
        result['reason'] = 'no_applicable_windows'
        return result
    result['routable'] = True
    result['conserve'] = any(w['conserve'] for w in forecasts)
    # Never recommend spending more while another window is short or unforecastable.
    result['surplus'] = (complete and all(w['projected_remaining_percent'] >= 0 for w in forecasts)
                         and any(w['surplus'] for w in forecasts))
    result['reason'] = 'forecast' if complete else 'pace_unavailable_or_early'
    return result


def evaluate(aiuse, paseo, now, wave_start, cfg):
    rows = aiuse.get('available', []) if isinstance(aiuse, dict) else []
    rows = rows if isinstance(rows, list) else []
    pools = {(p['provider'], _pool_family(p.get('family'))): p for p in cfg['pools']}
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get('provider'), str):
            key = row['provider'], _pool_family(row.get('pool_family'))
            pools.setdefault(key, dict(provider=key[0], family=key[1]))
    return dict(schema_version=1, checked_at=now.isoformat(), wave_start=wave_start.isoformat(),
                pools=[signal(p, rows, paseo, now, wave_start, cfg) for p in pools.values()])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=DEFAULT_CONFIG)
    parser.add_argument('--aiuse-json', type=Path)
    parser.add_argument('--paseo-json', type=Path)
    parser.add_argument('--wave-start', required=True, help='previous dispatch wave start, ISO timestamp')
    parser.add_argument('--now', help='ISO timestamp for reproducible offline evaluation')
    try:
        args = parser.parse_args(argv)
        now = stamp(args.now) if args.now else datetime.now(UTC)
        start = stamp(args.wave_start)
        try:
            bad_window = now is None or start is None or start > now
        except (OverflowError, TypeError):
            bad_window = True
        if bad_window:
            parser.error('timestamps must include timezone; wave start must not be in the future')
        config_path = _validate_cli_path(args.config)
        aiuse_path = _validate_cli_path(args.aiuse_json)
        paseo_path = _validate_cli_path(args.paseo_json)
        cfg = load_config(config_path)
        aiuse = collect(aiuse_path, ['aiuse', '--available', '--json'], cfg)
        paseo = collect(paseo_path, ['paseo', 'usage', 'ls', '--json'], cfg)
        if not args.now:
            now = datetime.now(UTC)
        print(json.dumps(evaluate(aiuse, paseo, now, start, cfg), allow_nan=False))
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        print(f'quota-signals: invalid configuration ({type(exc).__name__})', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
