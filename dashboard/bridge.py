"""Small local boundary between OpenClaw and cs. stdout is a public, allowlisted JSON document."""
import hashlib
import importlib.util
import json
import math
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('cs', ROOT / 'cs.py')
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


class Rejected(Exception):
    """A fixed error code only, never vendor text or a login identifier."""


def ident(key):
    # Stable across sorting, separates personal and team seats. A reference, NOT a credential.
    return hashlib.sha256(key.encode()).hexdigest()[:24] if key else None


def number(n):
    return cs.is_number(n) and math.isfinite(n)


def limit(pair, now):
    if not isinstance(pair, list) or len(pair) != 2 or not number(pair[0]):
        return None
    reset = cs.reset_ts(pair[1]) if isinstance(pair[1], str) else None
    # A reset is not evidence that the account is still at 100%.
    return {'left': None if reset and reset <= now else cs.left_pct(pair[0]),
            'reset': int(reset * 1000) if reset else None}


def limits(usage, at, now, interval):
    u = usage or {}
    at = int(at) if number(at) and 0 < at <= (now + 60) * 1000 else None
    scoped = next((i for i in u.get('scoped', []) if isinstance(i, list) and len(i) == 3
                   and str(i[0]).lower() == 'fable'), None)
    return {'at': at, 'stale': not at or now - at / 1000 > max(3 * interval, 90),
            'week': limit(u.get('weekly'), now), 'short': limit(u.get('session'), now),
            'fable': limit(scoped[1:], now) if scoped else None}


def verified_login(entries):
    # No profile API, no writes, no token refresh. Fail closed while the CLI is rotating a token.
    oauth = cs.read_live()[2]
    matches = [cs.ekey(e) for e in entries if any(oauth.get(k) and oauth[k] == e['claudeAiOauth'].get(k)
                                                  for k in ('accessToken', 'refreshToken'))]
    return (matches[0] if len(matches) == 1 else None), oauth


def sampled_every(e, live):
    """Seconds between two samples of an account: a setup-token is probed less often than a login is looked up."""
    if cs.is_token(e):
        return cs.TOKEN_LIVE_EVERY if live else cs.TOKEN_IDLE_EVERY
    return cs.LIVE_EVERY if live else cs.IDLE_EVERY


def block_reason(e, u, row):
    if e.get('warn'):
        return 'unverified'
    if e.get('dead') or cs.is_token(e) and not cs.token_fresh(e['claudeAiOauth'], 0):
        return 'expired'
    if u.get('extra'):
        return 'extra'
    if row['stale']:
        return 'stale'
    if not row['week'] or any(w is not None and w['left'] is None for w in (row['week'], row['short'])):
        return 'unknown'
    if any(w and w['left'] == 0 for w in (row['week'], row['short'])):
        return 'empty'
    return None


def state(entries, live):
    now = time.time()
    cs.order_by_reset(entries)
    labels = cs.labels_for(entries)
    rows, recent, amounts = [], {}, []
    for e in entries:
        key = cs.ekey(e)
        ref = ident(key)
        u = cs.usage_of(e) or {}
        row = limits(u, e.get('lastUsageAt'), now, sampled_every(e, key == live))
        label = labels[key]
        if not re.fullmatch(r'[a-zA-Z0-9_.+-]{1,32}', label):
            label = 'user-' + ref[:6]
        plan = cs.plan_name(e, short=True)
        if not re.fullmatch(r'(?:Team|Enterprise|Max)(?: \d+x)?|Pro|Free', plan):
            plan = 'Claude'
        row.update(id=ref, name=label, plan=plan, blocked=block_reason(e, u, row))
        rows.append(row)
        if not row['blocked']:
            recent[key] = {'usage': u}
        amount = cs.week_amount(e, u, now)
        if amount and row['week'] and row['week']['left'] is not None and not row['stale']:
            amounts.append(amount)
    total = None
    if rows and len(amounts) == len(rows):
        total = round(100 * sum(a for a, _ in amounts) / sum(b for _, b in amounts))
    auto = cs.auto_enabled()
    target = cs.auto_target(entries, recent, live, now) if live else None
    cx = cs.load_codex() if cs.openclaw_bin() else None
    codex = None
    if cx:
        plan = cx.get('plan')
        codex = limits(cx['usage'], cx.get('at'), now, cs.IDLE_EVERY)
        codex['plan'] = plan if plan in cs.CODEX_PLANS.values() else 'ChatGPT'
    # Optimistic precondition: a different login, mode or set of seats invalidates an open confirmation.
    version = ident(json.dumps([ident(live), auto, cs.load_settings().get('autoSwitchChangedAt'),
                                sorted(r['id'] for r in rows)]))
    return {'schema': 1, 'now': int(now * 1000), 'rows': rows, 'total': total, 'codex': codex,
            'live': ident(live), 'auto': auto, 'running': auto and bool(cs.auto_holder()),
            'next': ident(cs.ekey(target)) if target else None, 'version': version}


def entries_or_empty():
    try:
        return cs.load_entries()
    except FileNotFoundError:
        return []


def snapshot():
    entries = entries_or_empty()
    live, _ = verified_login(entries) if entries else (None, {})
    return state(entries, live)


def validate(req):
    if not isinstance(req, dict) or req.get('op') not in ('select', 'auto-on', 'auto-off'):
        raise Rejected('invalid')
    refs = ['version', 'target'] if req['op'] == 'select' else ['version']
    if set(req) != {'op', 'confirmed', *refs} or req['confirmed'] is not True:
        raise Rejected('invalid')
    for k in refs:
        if not isinstance(req[k], str) or not re.fullmatch('[0-9a-f]{24}', req[k]):
            raise Rejected('invalid')


def apply(req):
    validate(req)
    with cs.vault_lock():
        entries = entries_or_empty()
        live, oauth = verified_login(entries)
        before = state(entries, live)
        if req['version'] != before['version']:
            raise Rejected('changed')
        if not live and req['op'] != 'auto-off':
            raise Rejected('unverified')
        if req['op'] != 'select':
            enabled = req['op'] == 'auto-on'
            if enabled != before['auto']:
                cs.set_auto(enabled)
            return snapshot()
        targets = [e for e in entries if ident(cs.ekey(e)) == req['target']]
        if len(targets) != 1 or before['live'] == req['target']:
            raise Rejected('changed')
        row = next(r for r in before['rows'] if r['id'] == req['target'])
        if row['blocked']:
            raise Rejected(row['blocked'])
        target = targets[0]
        # Recheck billing and quota on the idle target, not just the values drawn on the board.
        result = cs.fetch_status(target, live, oauth, may_refresh=True, max_age=cs.TOKEN_LIVE_EVERY if cs.is_token(target) else None)
        if not result.get('usage'):
            raise Rejected('unavailable')
        reason = block_reason(target, result['usage'], limits(result['usage'], target.get('lastUsageAt'),
                                                             time.time(), sampled_every(target, False)))
        if reason:
            raise Rejected(reason)
        if snapshot()['version'] != before['version'] or cs.read_live()[2] != oauth:
            raise Rejected('changed')
        # Preserve the outgoing login, including changes to scopes and expiry in the CLI.
        cs.capture(entries, oauth, cs.read_live()[3], live, True, None)
        # Both operations are under the vault lock. Do not re-enable auto if a write only partially succeeded.
        if before['auto']:
            cs.set_auto(False)
        try:
            cs.switch(entries, oauth, live, target, say=lambda *_: None, show_usage=False, require_same_login=True)
        except Exception:
            if before['auto'] and verified_login(entries)[0] == live:
                cs.set_auto(True)
            raise Rejected('failed') from None
        after = snapshot()
        if after['live'] != req['target'] or after['auto']:
            raise Rejected('changed')
        return after


def publish(doc=None):
    """Keep CS_BOARD_FILE up to date for a Gateway that runs as another user. Readable by every user of the machine."""
    if cs.BOARD_FILE:
        cs.write_json(cs.BOARD_FILE, doc or snapshot(), mode=0o644)


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['snapshot']:
            out = snapshot()
        elif sys.argv[1:] == ['apply']:
            out = apply(json.load(sys.stdin))
            try:
                publish(out)  # or the dashboard would show the old state until the next regular write
            except OSError:
                pass
        else:
            raise Rejected('invalid')
    except Rejected as err:
        out = {'error': str(err)}
    except Exception:
        out = {'error': 'unavailable'}
    print(json.dumps(out, allow_nan=False))
