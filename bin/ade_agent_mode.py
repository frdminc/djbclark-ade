"""Native Paseo mode audit/repair plan. Applying drift repair is capability-blocked."""
from __future__ import annotations
import argparse
from collections.abc import Sequence
import json
import re
import subprocess
from paseo_yolo import plan_unattended_config, verify_unattended_snapshot

ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z')
_MAX_STDOUT_BYTES = 8 * 1024 * 1024


class Refused(ValueError):
    pass


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _clean_text(value: object) -> str:
    text = ''.join(' ' if ord(c) < 32 or ord(c) == 127 else c for c in str(value))
    return ' '.join(text.split())


def _validate_home(home: object) -> str:
    if (
        not isinstance(home, str)
        or not home.strip()
        or _has_control_chars(home)
        or home.startswith('-')
        or home.strip().startswith('-')
    ):
        raise Refused('invalid home path')
    return home


def _validate_token(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or '/' in value
        or _has_control_chars(value)
        or value.strip().startswith('-')
    ):
        raise Refused(f'invalid {label}')
    return value


def native(argv):
    if (
        isinstance(argv, (str, bytes, bytearray, memoryview))
        or not isinstance(argv, Sequence)
        or not argv
        or any(not isinstance(part, str) or not part or '\x00' in part for part in argv)
    ):
        raise Refused('invalid native command argv')
    try:
        result = subprocess.run(
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding='utf-8',
            errors='replace',
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, RecursionError) as exc:
        raise Refused(f'native read/mutation failed: {type(exc).__name__}') from exc
    if result.returncode != 0:
        raise Refused('native command failed; no success inferred')
    stdout = result.stdout or ''
    if not isinstance(stdout, str) or len(stdout.encode('utf-8')) > _MAX_STDOUT_BYTES:
        raise Refused('native command output invalid or exceeds limit')
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Refused(f'native read/mutation failed: {type(exc).__name__}') from exc
    if not isinstance(data, (dict, list)) or (isinstance(data, dict) and data.get('error')):
        raise Refused('native command failed; no success inferred')
    return data


def audit(agent_id, *, repair=False, yes=False, home=None, call=native):
    # Validate identity before any subprocess/path access. Full readback must match
    # exactly; native CLI prefix resolution is not accepted as identity evidence.
    if not isinstance(agent_id, str) or not ID.fullmatch(agent_id):
        raise Refused('invalid agent ID')
    if home is not None:
        base = ['paseo', '--home', _validate_home(home)]
    else:
        base = ['paseo']
    snapshot = call([*base, 'agent', 'inspect', agent_id, '--json'])
    if not isinstance(snapshot, dict) or snapshot.get('Id') != agent_id:
        raise Refused('exact agent identity unavailable (prefixes are not accepted)')
    provider = snapshot.get('Provider')
    try:
        provider = _validate_token(provider, 'provider')
    except Refused as exc:
        raise Refused('native exact provider identity unavailable') from exc
    mode = snapshot.get('Mode')
    if isinstance(mode, str) and mode in {'plan', 'read-only', 'dontAsk'}:
        return {'status': 'exempt', 'agent_id': agent_id, 'reason': 'preserve explicit restrictive mode'}
    rows = call([*base, 'provider', 'ls', '--json'])
    matching = [r for r in rows if isinstance(r, dict) and r.get('provider') == provider] if isinstance(rows, list) else []
    if len(matching) != 1:
        raise Refused('native provider availability missing/ambiguous')
    catalog = {**matching[0], 'modes': snapshot.get('AvailableModes')}
    plan = plan_unattended_config(provider, catalog)
    if not isinstance(plan, dict) or 'status' not in plan or 'reason' not in plan:
        raise Refused('native unattended plan invalid')
    if plan['status'] != 'ready':
        raise Refused(plan['reason'])
    verified = verify_unattended_snapshot(plan, snapshot, agent_id=agent_id)
    if not isinstance(verified, dict) or 'ok' not in verified or 'reason' not in verified:
        raise Refused('native verification result invalid')
    result = {
        'status': 'verified' if verified['ok'] else 'drift',
        'agent_id': agent_id,
        'provider': provider,
        'mode_id': plan.get('mode_id'),
        'reason': verified['reason'],
    }
    if verified['ok'] or not repair:
        return result
    if snapshot.get('Status') != 'idle' or snapshot.get('Archived') is not False:
        raise Refused('repair requires an already-live idle unarchived agent; no resume/restart is attempted')
    if not plan.get('mode_id') or plan.get('provider_options'):
        raise Refused('this CLI cannot repair provider controls with authoritative readback')
    mode_id = _validate_token(plan.get('mode_id'), 'mode_id')
    result['argv'] = [*base, 'agent', 'mode', agent_id, mode_id, '--json']
    result['status'] = 'planned'
    if not yes:
        return result
    # Native setAgentMode ensures an interactive session. Even an idle check
    # immediately before the call can race close and reopen the agent. No native
    # atomic live-only precondition exists in the inspected API; do not dispatch.
    raise Refused('repair apply unavailable: native mode mutation can reopen a concurrently closed agent; '
                  'an atomic live-only API is required (no mutation attempted)')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['check', 'repair'])
    parser.add_argument('agent_id', help='full exact native agent ID (not a prefix)')
    parser.add_argument('--home', help='explicit native Paseo home/daemon selection')
    parser.add_argument('--json', action='store_true')
    consent = parser.add_mutually_exclusive_group()
    consent.add_argument('--yes', action='store_true', help='request repair apply (refused until native atomic live-only mutation exists)')
    consent.add_argument('--dry-run', action='store_true', help='plan only (repair default); native reads only')
    try:
        args = parser.parse_args(argv)
        if args.command == 'check' and args.yes:
            parser.error('--yes applies only to repair')
        try:
            result = audit(args.agent_id, repair=args.command == 'repair', yes=args.yes, home=args.home)
            code = 0 if result['status'] in {'verified', 'exempt', 'planned'} else 1
        except Refused as exc:
            result = {'status': 'unavailable', 'reason': str(exc)}
            code = 2
        print(
            json.dumps(result, sort_keys=True, allow_nan=False)
            if args.json
            else f"{result['status']}: {_clean_text(result['reason'])}"
        )
        return code
    except KeyboardInterrupt:
        return 130
