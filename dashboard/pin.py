"""Pin/update a cs widget in an existing OpenClaw session. Never edits the Gateway configuration."""
import argparse
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
NAME = 'claude-switch'
READ = NAME + '.snapshot'
WRITE = NAME + '.apply'


def rpc(method, params):
    exe = os.getenv('CS_OPENCLAW_BIN') or shutil.which('openclaw') or str(Path.home() / '.openclaw/bin/openclaw')
    try:
        p = subprocess.run([exe, 'gateway', 'call', method, '--json', '--timeout', '20000',
                            '--params', json.dumps(params, ensure_ascii=False)], capture_output=True, timeout=55)
        if p.returncode:
            raise ValueError()
        return json.loads(p.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        hint = ' Check the plugin installation and operator.admin access.' if method == READ else ''
        # Gateway replies can include tickets; do not print their raw output.
        raise SystemExit('OpenClaw request failed: ' + method + '.' + hint) from None


def document(lang, data=None):
    template = (HERE / 'widget.html').read_text(encoding='utf-8')
    # Use the same estimate as the CLI (including CS_WEEK_RATIO), without reading the vault.
    ratio = runpy.run_path(str(HERE.parent / 'cs.py'))['WEEK_RATIO']
    boot = json.dumps({'lang': lang, 'snapshot': data, 'fiveCap': 100 / ratio},
                      separators=(',', ':')).replace('<', r'\u003c')
    assert template.count('/*BOOT*/null') == 1
    return template.replace('/*BOOT*/null', boot)


def session_key(value):
    if re.fullmatch(r'agent:[a-zA-Z0-9_-]+:\S+', value):
        return value
    url = urlsplit(value)
    if url.query or url.fragment or url.username or url.password or url.scheme not in ('', 'http', 'https'):
        raise SystemExit('Use a clean Control UI path without query strings, credentials or fragments.')
    # Resolve only via the configured Gateway, never connect to a URL supplied on the command line.
    match = re.search(r'/(?:dashboard|chat)/([A-Za-z0-9_-]+)(?:/(?:[^/]+-)?([0-9a-f]{8,32}))?/?\Z', url.path)
    if not match:
        raise SystemExit('Use a full session key or a standard dashboard link.')
    agent, short = match.groups()
    if not short:
        return 'agent:' + agent + ':main'
    found = rpc('sessions.resolve', {'agentId': agent, 'shortId': short})
    key = found.get('key', '')
    if (found.get('ok') is not True or not key.startswith('agent:' + agent + ':')
            or not key.split(':')[-1].replace('-', '').startswith(short)):
        raise SystemExit('Session missing or ambiguous. Supply its full key.')
    return key


def main():
    parser = argparse.ArgumentParser(prog='cs dashboard', description=__doc__)
    parser.add_argument('--session', required=True, help='dashboard URL or full key, e.g. agent:main:main')
    parser.add_argument('--tab', help='existing dashboard tab ID (default: first tab)')
    parser.add_argument('--after', help='existing widget name on that tab (first pin only)')
    parser.add_argument('--lang', choices=('auto', 'ko', 'en'), default='auto')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--snapshot', action='store_true', help='embed read-only cached limits; no plugin needed')
    mode.add_argument('--refresh-snapshot', action='store_true', help='update an existing read-only copy only')
    args = parser.parse_args()
    key = session_key(args.session)
    owner = {'sessionKey': key, 'agentId': key.split(':')[1]}
    board = rpc('board.get', owner)
    widgets = board['widgets']
    existing = next((w for w in widgets if w['name'] == NAME), None)
    read_only = args.snapshot or args.refresh_snapshot
    if existing:
        if existing['contentKind'] != 'html':
            parser.error('an unrelated widget already uses the name ' + NAME)
        if args.tab and existing['tabId'] != args.tab:
            parser.error('the existing widget is on another tab; move it in the dashboard first')
        if read_only and (existing.get('declared') or {}).get('tools'):
            parser.error('refusing to overwrite a live widget with a snapshot')
    elif args.refresh_snapshot:
        parser.error('snapshot removed; not recreating it')
    params = {**owner, 'name': NAME, 'title': '구독 현황' if args.lang == 'ko' else 'Subscriptions'}
    if not existing:
        tabs = [t['tabId'] for t in board['tabs']]
        tab = args.tab or (tabs[0] if tabs else None)
        placement = {'size': 'xl'}
        if tab:
            if tab not in tabs:
                parser.error('unknown tab; existing IDs: ' + ', '.join(tabs))
            placement['tabId'] = tab
        if args.after:
            if not any(w['name'] == args.after and w['tabId'] == tab for w in widgets):
                parser.error('anchor not found on that tab')
            placement['after'] = args.after
        params['placement'] = placement
    data = None
    if read_only:
        raw = subprocess.check_output([sys.executable, '-I', '-B', str(HERE / 'bridge.py'), 'snapshot'])
        data = json.loads(raw)
        if data.get('schema') != 1:
            raise SystemExit('Cannot read the cs cache; preserving the last widget.')
        # Static copies need no durable account references or write preconditions.
        refs = {r['id']: str(i) for i, r in enumerate(data['rows'])}
        for row in data['rows']:
            row['id'] = refs[row['id']]
        for field in ('next', 'live'):
            data[field] = refs.get(data[field])
        del data['version']
    else:
        if rpc(READ, {}).get('schema') != 1:
            raise SystemExit('Incompatible plugin or unreadable vault. Check the local installation.')
        params['declared'] = {'tools': [READ, WRITE]}
    params['content'] = {'kind': 'html', 'html': document(args.lang, data)}
    result = rpc('board.widget.put', params)
    print('Saved ' + NAME + (' (read-only snapshot).' if read_only else '. Review any permission card on the board.'))
    status = result.get('grantState') or result.get('capabilityState')
    if isinstance(status, str):
        print('Capabilities:', status)


if __name__ == '__main__':
    main()
