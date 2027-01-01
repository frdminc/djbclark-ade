"""Secret-safe, fail-closed Pi v3 durable first-turn evidence (local daemon only)."""
from __future__ import annotations
import datetime
import hashlib
import json
import math
import os
import stat
import unicodedata
from pathlib import Path

_O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
_O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)
_READ_CHUNK_BYTES = 65536
_UNSAFE_CHAR_CATEGORIES = ('Cc', 'Cf', 'Cs', 'Zl', 'Zp')

class EvidenceError(RuntimeError):
    pass

def _has_unsafe_chars(value):
    return any(unicodedata.category(ch) in _UNSAFE_CHAR_CATEGORIES for ch in value)

def _unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate json key')
        result[key] = value
    return result

def _reject_nonfinite(_token):
    raise ValueError('non-finite json constant')

def _parse_finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError('non-finite json float')
    return value

def _loads_strict_json(text):
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError):
        raise EvidenceError('malformed native json') from None

def stamp(value):
    if not isinstance(value, str) or not value or len(value) > 128 or _has_unsafe_chars(value):
        raise EvidenceError('invalid native timestamp')
    try:
        result = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
        if result.tzinfo is None or result.tzinfo.utcoffset(result) is None:
            raise ValueError()
        result.astimezone(datetime.timezone.utc)
        return result
    except (OverflowError, OSError, TypeError, ValueError):
        raise EvidenceError('invalid native timestamp') from None

def owned_read(path, limit):
    if type(limit) is not int or limit < 0:
        raise EvidenceError('invalid native evidence size limit')
    try:
        raw_path = os.fspath(path)
    except TypeError:
        raise EvidenceError('unsafe native evidence path') from None
    if isinstance(raw_path, str):
        if not raw_path or '\x00' in raw_path:
            raise EvidenceError('unsafe native evidence path')
    elif isinstance(raw_path, bytes):
        if not raw_path or b'\x00' in raw_path:
            raise EvidenceError('unsafe native evidence path')
    else:
        raise EvidenceError('unsafe native evidence path')
    # Never follow a substituted final symlink or print any file content/error.
    fd = os.open(raw_path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022 or info.st_size > limit:
            raise EvidenceError('unsafe or oversized native evidence file')
        chunks = []
        total = 0
        cap = limit + 1
        while total < cap:
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, cap - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise EvidenceError('oversized native evidence file')
        try:
            return b''.join(chunks).decode('utf-8', errors='strict')
        except UnicodeDecodeError:
            raise EvidenceError('unsafe or malformed native evidence file') from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

def pi_first_turn(home, record, snapshot, *, proof=None, failure_only=False):
    """No credentials or transcript content leave this function, even on failure.

    Conservative subset: new, unbranched Pi v3 session. Native terminal stop,
    generated output, post-ack append timestamp and settled runtime are all required.
    Failure-only inspection needs no ack and can never return completion.
    Unknown providers, branch navigation, schema changes and partial writes fail closed.
    """
    try:
        if not isinstance(record, dict) or not isinstance(snapshot, dict):
            raise EvidenceError('malformed native evidence input')
        if proof is not None and not isinstance(proof, dict):
            raise EvidenceError('malformed native proof')
        if record['provider'] != 'pi':
            raise EvidenceError('first-turn adapter unavailable for this provider')
        if snapshot.get('Status') == 'error':
            return {'state': 'failed', 'cause': 'runtime-error'}
        if snapshot.get('Status') != 'idle' and not (proof and snapshot.get('Status') == 'running'):
            return {'state': 'pending', 'cause': 'turn-not-settled'}
        if not isinstance(home, (str, Path)):
            raise EvidenceError('invalid native home path')
        home_str = os.fspath(home)
        if (not home_str or home_str != home_str.strip()
                or _has_unsafe_chars(home_str) or not Path(home_str).is_absolute()):
            raise EvidenceError('invalid native home path')
        cwd = record['cwd']
        if not isinstance(cwd, str) or not cwd or _has_unsafe_chars(cwd):
            raise EvidenceError('invalid native cwd')
        successor = record['successor']
        if (not isinstance(successor, str) or not successor or successor in ('.', '..')
                or '/' in successor or '\\' in successor or '..' in successor
                or _has_unsafe_chars(successor)):
            raise EvidenceError('invalid native successor id')
        key = cwd.strip('/').replace('/', '-') or 'root'
        if key in ('.', '..') or '\\' in key:
            raise EvidenceError('invalid native cwd')
        agents_dir = Path(home_str) / 'agents' / key
        stored_path = agents_dir / (successor + '.json')
        if stored_path.parent != agents_dir or stored_path.name != successor + '.json':
            raise EvidenceError('invalid native successor id')
        stored = _loads_strict_json(owned_read(stored_path, 1024 * 1024))
        if not isinstance(stored, dict):
            raise EvidenceError('malformed native persistence record')
        handle = stored.get('persistence')
        config = stored.get('config')
        if not isinstance(handle, dict) or not isinstance(config, dict):
            raise EvidenceError('native persistence identity mismatch')
        if (stored.get('id') != successor or stored.get('cwd') != cwd or
                stored.get('provider') != 'pi' or handle.get('provider') != 'pi' or
                config.get('model') != record['model']):
            raise EvidenceError('native persistence identity mismatch')
        native_handle = handle.get('nativeHandle')
        if not isinstance(native_handle, str) or not native_handle or _has_unsafe_chars(native_handle):
            raise EvidenceError('native transcript path is not canonical')
        path = Path(native_handle)
        if not path.is_absolute() or path.suffix != '.jsonl':
            raise EvidenceError('native transcript path is not canonical')
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError):
            raise EvidenceError('native transcript path is not canonical') from None
        if resolved != path:
            raise EvidenceError('native transcript path is not canonical')
        rows = [_loads_strict_json(line) for line in owned_read(path, 16 * 1024 * 1024).splitlines() if line.strip()]
        header = rows[0] if rows else {}
        if (not isinstance(header, dict) or header.get('type') != 'session' or
                type(header.get('version')) is not int or header.get('version') != 3 or
                header.get('id') != handle.get('sessionId') or header.get('cwd') != cwd):
            raise EvidenceError('native session header mismatch')
        after = None if failure_only else stamp(record['ack_observed_at'])
        parent = None
        previous_time = None
        seen = set()
        final = None
        final_time = None
        proven = None
        for entry in rows[1:]:
            if not isinstance(entry, dict):
                raise EvidenceError('malformed native entry')
            eid = entry.get('id')
            if (not isinstance(eid, str) or not eid or eid in seen
                    or 'parentId' not in entry or entry['parentId'] != parent):
                raise EvidenceError('branched or malformed native transcript unsupported')
            seen.add(eid)
            parent = eid
            when = stamp(entry.get('timestamp'))
            if previous_time is not None and when < previous_time:
                raise EvidenceError('non-monotonic native timestamps')
            previous_time = when
            if entry.get('type') != 'message':
                # Only state/metadata entries with known shapes are supported.
                # Context edits, compaction and branch summaries need a separate adapter.
                fields = {'model_change': ('provider', 'modelId'),
                          'thinking_level_change': ('thinkingLevel',),
                          'custom': ('customType',), 'label': ('targetId',),
                          'session_info': ()}
                kind = entry.get('type')
                if not isinstance(kind, str) or kind not in fields:
                    raise EvidenceError('unsupported native entry type')
                if any(not isinstance(entry.get(key), str) or not entry[key] for key in fields[kind]):
                    raise EvidenceError('malformed native metadata')
                optional = {'label': 'label', 'session_info': 'name'}.get(kind)
                if optional in entry and not isinstance(entry[optional], str):
                    raise EvidenceError('malformed native metadata')
                continue
            msg = entry.get('message')
            if not isinstance(msg, dict):
                raise EvidenceError('malformed native message')
            if after is not None and when <= after:
                continue
            if proof and entry['id'] == proof.get('entry_id'):
                proven = (entry, when)
            final, final_time = (entry, when)
        # Entry structure and chronology are checked before transcript failure;
        # saved proof identity/digest checks below are required only for success.
        if final is not None:
            msg = final['message']
            if msg.get('role') == 'assistant' and msg.get('stopReason') in ('error', 'aborted'):
                return {'state': 'failed', 'cause': 'provider-' + msg['stopReason']}
        if failure_only:
            return {'state': 'pending', 'cause': 'acknowledgement-required'}
        if proof:
            if proven is None or header['id'] != proof.get('session_id'):
                raise EvidenceError('accepted native terminal no longer exists')
            final, final_time = proven
            actual = hashlib.sha256(json.dumps(final, sort_keys=True, allow_nan=False).encode()).hexdigest()
            if actual != proof.get('terminal_digest'):
                raise EvidenceError('accepted native terminal changed')
        if final is None:
            return {'state': 'pending', 'cause': 'no-post-ack-turn'}
        msg = final['message']
        usage = msg.get('usage')
        output = usage.get('output') if isinstance(usage, dict) else None
        output_ok = False
        if isinstance(output, (int, float)) and not isinstance(output, bool):
            try:
                output_float = float(output)
                output_ok = math.isfinite(output_float) and output > 0
            except (OverflowError, TypeError, ValueError):
                output_ok = False
        content = msg.get('content')
        if (msg.get('role') != 'assistant' or msg.get('stopReason') != 'stop' or
                not output_ok or
                not isinstance(content, list) or not any(isinstance(c, dict) and c.get('type') == 'text'
                    and isinstance(c.get('text'), str) and c['text'].strip() for c in content)):
            return {'state': 'pending', 'cause': 'no-successful-terminal-output'}
        return {'state': 'complete', 'adapter': 'pi-v3', 'entry_id': final['id'],
                'session_id': header['id'], 'completed_at': final_time.isoformat(),
                'terminal_digest': hashlib.sha256(json.dumps(final, sort_keys=True, allow_nan=False).encode()).hexdigest()}
    except EvidenceError:
        raise
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
        raise EvidenceError('native first-turn evidence unavailable or malformed') from None
