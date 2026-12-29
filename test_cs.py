#!/usr/bin/env python3
"""Tests for cs.py — run against a fake HOME and a fake API server (token rotation · single-use refresh tokens ·
User-Agent check · per-token organizations · per-account reset times · usage call counting · 429 + Retry-After ·
setup-tokens answered on /v1/messages with rate-limit headers, 401 for unknown ones).
The real login files are never touched.

  python3 -I test_cs.py                    # the platform's login store: the file on Linux, the keychain on macOS
  python3 -I test_cs.py --store keychain   # the keychain path anywhere (on Linux through a stand-in for the security tool)
  python3 -I test_cs.py --store file       # the file path on macOS
  --fake-security / --real-security        # use the stand-in / the real security tool in keychain mode
"""
import atexit
import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import json
import os
import pty
import pwd
import re
import secrets
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CS = os.path.join(HERE, 'cs.py')
A, B = 'first.jay@example.com', 'first.joe@example.com'
ORG_T = '7c1e2f0a-1111-4222-8333-944455556666'  # team organization that jay's email also belongs to

# Login store under test (set by main): 'file' = <home>/.claude/.credentials.json · 'keychain' = the macOS keychain item,
# addressed exactly like the CLI does with CLAUDE_CONFIG_DIR=<home>/.claude (service "Claude Code-credentials-<hash>").
STORE = 'file'
SECURITY = 'security'   # the security tool the keychain helpers call — the real one on macOS, fake_security.py elsewhere
KC_SERVICE = KC_ACCOUNT = KC_DB = None
KC_ENV = dict(os.environ)

FAKE_SECURITY = '''#!%s
"""Stand-in for the macOS security tool (generic-password subset) backed by one JSON file; exit codes match the real one."""
import fcntl, json, os, shlex, sys
DB = os.environ['CS_FAKE_KEYCHAIN']
NOT_FOUND = 'security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\\n'
LOCKED = 'security: SecKeychainItemCreateFromContent: User interaction is not allowed.\\n'


def load():
    try:
        with open(DB) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {'items': {}}


def save(d):
    with open(DB + '.tmp', 'w') as f:
        json.dump(d, f)
    os.replace(DB + '.tmp', DB)


def opts(args):
    o, i = {}, 0
    while i < len(args):
        a = args[i]
        if a in ('-U', '-w'):
            o[a] = True
            i += 1
        elif a in ('-a', '-s', '-X', '-l', '-j', '-k'):
            o[a] = args[i + 1]
            i += 2
        else:
            i += 1
    return o


def run(cmd, args, via):
    if os.path.exists(DB + '.locked'):
        sys.stderr.write(LOCKED)
        return 36
    o = opts(args)
    key = o.get('-s', '') + chr(0) + o.get('-a', '')
    with open(DB + '.lock', 'w') as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        d = load()
        if cmd == 'find-generic-password':
            it = d['items'].get(key)
            if it is None:
                sys.stderr.write(NOT_FOUND)
                return 44
            sys.stdout.write(it['text'] + '\\n' if '-w' in o else 'keychain: "login.keychain-db"\\n    "svce"<blob>="%%s"\\n' %% o.get('-s', ''))
            return 0
        if cmd == 'add-generic-password':
            if key in d['items'] and '-U' not in o:
                sys.stderr.write('security: SecKeychainItemCreateFromContent: The specified item already exists in the keychain.\\n')
                return 45
            d['items'][key] = {'text': bytes.fromhex(o['-X']).decode('utf-8'), 'via': via}
            d['last_write_via'] = via
            save(d)
            return 0
        if cmd == 'delete-generic-password':
            if d['items'].pop(key, None) is None:
                sys.stderr.write(NOT_FOUND)
                return 44
            save(d)
            return 0
        sys.stderr.write('security: unknown command "%%s"\\n' %% cmd)
        return 1


def main():
    argv = sys.argv[1:]
    if argv[:1] == ['-i']:  # interactive mode: one command per stdin line, like the CLI uses it
        rc = 0
        for line in sys.stdin.read().splitlines():
            parts = shlex.split(line)
            if parts:
                rc = run(parts[0], parts[1:], 'stdin')
        return rc
    return run(argv[0], argv[1:], 'argv') if argv else 1


sys.exit(main())
'''


def kc_setup(home, fake):
    """Keychain mode: the service name the CLI derives from CLAUDE_CONFIG_DIR=<home>/.claude, the account name, and the
    security tool — the real one, or the stand-in written into the fake home."""
    global SECURITY, KC_SERVICE, KC_ACCOUNT, KC_DB, KC_ENV
    cfg = os.path.join(home, '.claude')
    KC_SERVICE = 'Claude Code-credentials-' + hashlib.sha256(cfg.encode('utf-8')).hexdigest()[:8]
    name = os.environ.get('USER') or pwd.getpwuid(os.getuid()).pw_name
    KC_ACCOUNT = name if re.fullmatch(r'[a-zA-Z0-9._-]+', name) else 'claude-code-user'
    if fake:
        SECURITY = os.path.join(home, 'fake_security.py')
        KC_DB = os.path.join(home, 'fake-keychain.json')
        with open(SECURITY, 'w') as f:
            f.write(FAKE_SECURITY % sys.executable)
        os.chmod(SECURITY, 0o755)
        KC_ENV = dict(os.environ, CS_FAKE_KEYCHAIN=KC_DB)
    else:
        # The real security tool: the item lives in the user's default keychain under the test-only service name above
        # (CI puts a throw-away keychain in front, see .github/workflows/test.yml). The tool finds its keychains through
        # $HOME, so cs then runs with the real HOME and is isolated by CLAUDE_CONFIG_DIR and CS_VAULT_DIR instead.
        SECURITY, KC_DB, KC_ENV = 'security', None, dict(os.environ)
    atexit.register(kc_cleanup)


def kc_cleanup():
    """Remove the test item from a real keychain, whatever happened."""
    if STORE == 'keychain' and KC_DB is None:
        with contextlib.suppress(Exception):
            sec('delete-generic-password', '-a', KC_ACCOUNT, '-s', KC_SERVICE)


def sec(*args, check=False):
    p = subprocess.run([SECURITY, *args], capture_output=True, timeout=20, env=KC_ENV)
    if check and p.returncode != 0:
        raise RuntimeError(f'security {args[0]} failed ({p.returncode}): {p.stderr.decode("utf-8", "replace")}')
    return p


def cfg_path(home):
    """.claude.json — inside CLAUDE_CONFIG_DIR (<home>/.claude) in keychain mode, in <home> otherwise."""
    return os.path.join(home, '.claude', '.claude.json') if STORE == 'keychain' else os.path.join(home, '.claude.json')


def cred_write(home, cred):
    """Put a credentials object where cs will look for the login: the login file, or the (stand-in) keychain item."""
    text = json.dumps(cred, separators=(',', ':'))
    if STORE == 'file':
        cp = os.path.join(home, '.claude', '.credentials.json')
        with open(cp, 'w') as f:
            f.write(text)
        os.chmod(cp, 0o600)
        return
    sec('add-generic-password', '-U', '-a', KC_ACCOUNT, '-s', KC_SERVICE, '-X', text.encode('utf-8').hex(), check=True)
    if KC_DB:  # forget how this helper wrote, so last_write_via only records what cs did
        d = jload(KC_DB)
        d['last_write_via'] = None
        with open(KC_DB, 'w') as f:
            json.dump(d, f)


def cred_text(home):
    """The stored login as text — None when logged out."""
    if STORE == 'file':
        try:
            with open(os.path.join(home, '.claude', '.credentials.json')) as f:
                return f.read()
        except FileNotFoundError:
            return None
    p = sec('find-generic-password', '-a', KC_ACCOUNT, '-w', '-s', KC_SERVICE)
    return p.stdout.decode('utf-8').rstrip('\n') if p.returncode == 0 else None


def cred_read(home):
    t = cred_text(home)
    return None if t is None else json.loads(t)


def cred_delete(home):
    if STORE == 'file':
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(home, '.claude', '.credentials.json'))
        return
    p = sec('delete-generic-password', '-a', KC_ACCOUNT, '-s', KC_SERVICE)
    assert p.returncode in (0, 44), p.stderr


class State:
    """token → (email, organization). Without an organization the email's personal organization 'o-<email>' is used."""
    def __init__(self):
        self.lock = threading.Lock()
        self.at, self.rt = {}, {}
        self.refresh_calls = 0
        self.profile_fail = False
        self.usage = {}
        self.extra = {}
        self.orgs = {}
        self.issued = []
        self.t0 = time.time()  # reference for reset times — the same offset gives every account the same time
        self.resets = {}  # (email, org) or email → (seconds until the 5-hour reset, seconds until the weekly reset) · None = no reset
        self.usage_calls = {}  # (email, org) → number of usage lookups
        self.limited = {}  # (email, org) → Retry-After seconds — usage lookups answer 429
        self.token_delay = 0  # seconds between using up a refresh token and answering with the new one
        # setup-tokens (cs add-token): token → Claude account id; two tokens of one account share its limits and reset times
        self.tok = {}
        self.tusage = {}     # account id → (5-hour used % or None = no 5-hour window running, weekly used %)
        self.tresets = {}    # account id → (seconds until the 5-hour reset, seconds until the weekly reset), from t0
        self.textra = set()  # account ids with extra usage on
        self.tlimited = {}   # account id → Retry-After seconds — /v1/messages answers 429 without rate-limit headers
        self.probes = {}     # token → number of /v1/messages requests
        self.oauth_bearers = []   # every bearer token sent to /api/oauth/* (a setup-token must never be)
        self.refresh_posts = []   # every refresh_token value posted to the token endpoint

    def issue_token(self, acct):
        tok = 'sk-ant-oat01-' + secrets.token_hex(20)
        with self.lock:
            self.tok[tok] = acct
            self.issued.append(tok)
        return tok

    def issue(self, email, org=None):
        who = (email, org or 'o-' + email)
        at, rt = 'at-' + secrets.token_hex(12), 'rt-' + secrets.token_hex(12)
        with self.lock:
            self.at[at] = who
            self.rt[rt] = who
            self.issued += [at, rt]
        return at, rt

    def revoke(self, email):
        with self.lock:
            for d in (self.at, self.rt):
                for k in [k for k, v in d.items() if v[0] == email]:
                    del d[k]

    def org_json(self, who):
        meta = self.orgs.get(who[1]) or {}
        return {'uuid': who[1], 'name': meta.get('name', who[0] + "'s Organization"),
                'organization_type': meta.get('type', 'claude_max')}


S = State()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, raw=None, headers=None):
        b = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain' if raw is not None else 'application/json')
        self.send_header('Content-Length', str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _ua_ok(self):
        if 'claude-cli' not in (self.headers.get('User-Agent') or ''):
            self._send(403, raw=b'error code: 1010\n')  # like Cloudflare
            return False
        return True

    def _who(self):
        auth = self.headers.get('Authorization') or ''
        return S.at.get(auth[7:]) if auth.startswith('Bearer ') else None

    def do_GET(self):
        if not self._ua_ok():
            return
        auth = self.headers.get('Authorization') or ''
        if self.path.startswith('/api/oauth/') and auth.startswith('Bearer '):
            with S.lock:
                S.oauth_bearers.append(auth[7:])
        who = self._who()
        if self.path.startswith('/api/oauth/usage'):
            if not who:
                return self._send(401, {'error': 'unauthorized'})
            with S.lock:
                S.usage_calls[who] = S.usage_calls.get(who, 0) + 1
            if who in S.limited:
                return self._send(429, {'error': {'type': 'rate_limit_error'}},
                                  headers={'Retry-After': str(S.limited[who])})
            ses, wk, fb = S.usage.get(who) or S.usage.get(who[0]) or (10, 20, 30)
            ses_in, wk_in = S.resets.get(who) or S.resets.get(who[0]) or (3 * 3600, 3 * 86400)
            ses_at = iso_at(None if ses_in is None else S.t0 + ses_in)
            wk_at = iso_at(None if wk_in is None else S.t0 + wk_in)
            limits = [{'kind': 'session', 'percent': ses, 'resets_at': ses_at},
                      {'kind': 'weekly_all', 'percent': wk, 'resets_at': wk_at}]
            if fb is not None:
                limits.append({'kind': 'weekly_scoped', 'percent': fb, 'resets_at': wk_at,
                               'scope': {'model': {'display_name': 'Fable'}}})
            return self._send(200, {'limits': limits, 'extra_usage': {'is_enabled': bool(S.extra.get(who[1]))}})
        if self.path.startswith('/api/oauth/profile'):
            if S.profile_fail or not who:
                return self._send(401, {'error': 'unauthorized'})
            return self._send(200, {'account': {'email': who[0], 'uuid': 'u-' + who[0]},
                                    'organization': S.org_json(who)})
        self._send(404, {})

    def do_POST(self):
        if not self._ua_ok():
            return
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'{}')
        if self.path.startswith('/v1/messages'):
            return self._messages(body)
        if self.path.startswith('/v1/oauth/token'):
            with S.lock:
                S.refresh_calls += 1
                S.refresh_posts.append(body.get('refresh_token'))
                who = S.rt.pop(body.get('refresh_token'), None)  # single use
            if who is None:
                return self._send(400, {'error': 'invalid_grant', 'error_description': 'Refresh token not found or invalid'})
            at, rt = S.issue(*who)
            time.sleep(S.token_delay)
            return self._send(200, {'access_token': at, 'refresh_token': rt, 'expires_in': 28800,
                                    'refresh_token_expires_in': 2592000, 'scope': body.get('scope', ''),
                                    'account': {'email_address': who[0]},
                                    'organization': {'uuid': who[1], 'name': S.org_json(who)['name']}})
        self._send(404, {})

    def _messages(self, body):
        """/v1/messages for a setup-token: the account's limits in the unified rate-limit headers (also on a 429), 401 for an
        unknown token. Only the probe cs sends is answered (one output token, the Claude Code system prompt, oauth beta)."""
        auth = self.headers.get('Authorization') or ''
        tok = auth[7:] if auth.startswith('Bearer ') else ''
        with S.lock:
            S.probes[tok] = S.probes.get(tok, 0) + 1
            acct = S.tok.get(tok)
        if acct is None:
            return self._send(401, {'type': 'error', 'error': {'type': 'authentication_error', 'message': 'Invalid bearer token'}})
        if (self.headers.get('anthropic-version') != '2023-06-01' or 'oauth-2025-04-20' not in (self.headers.get('anthropic-beta') or '')
                or body.get('max_tokens') != 1 or 'Claude Code' not in str(body.get('system'))):
            return self._send(400, {'type': 'error', 'error': {'type': 'invalid_request_error', 'message': 'unexpected request'}})
        if acct in S.tlimited:
            return self._send(429, {'type': 'error', 'error': {'type': 'rate_limit_error', 'message': 'slow down'}},
                              headers={'Retry-After': str(S.tlimited[acct])})
        ses, wk = S.tusage.get(acct) or (None, 20)
        ses_in, wk_in = S.tresets.get(acct) or (2 * 3600, 4 * 86400)
        pre = 'anthropic-ratelimit-unified-'
        h = {pre + '7d-utilization': f'{wk / 100:.2f}', pre + '7d-reset': str(int(S.t0 + wk_in)),
             pre + '7d-status': 'rejected' if wk >= 100 else 'allowed', pre + 'representative-claim': 'seven_day',
             pre + 'overage-status': 'allowed' if acct in S.textra else 'rejected'}
        if ses is not None:  # the 5-hour headers only come while that window runs
            h.update({pre + '5h-utilization': f'{ses / 100:.2f}', pre + '5h-reset': str(int(S.t0 + ses_in)),
                      pre + '5h-status': 'rejected' if ses >= 100 else 'allowed'})
        out = wk >= 100 or (ses is not None and ses >= 100)
        h[pre + 'status'] = 'rejected' if out else 'allowed'
        if out:
            return self._send(429, {'type': 'error', 'error': {'type': 'rate_limit_error', 'message': 'usage limit reached'}}, headers=h)
        return self._send(200, {'id': 'msg_test', 'type': 'message', 'role': 'assistant', 'model': body.get('model'),
                                'content': [{'type': 'text', 'text': 'Hi'}], 'stop_reason': 'max_tokens',
                                'usage': {'input_tokens': 21, 'output_tokens': 1}}, headers=h)


FAILS = []


def iso_at(t):
    return None if t is None else datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat()


def table_rows(out):
    """Table rows → [(number, label, is current)]."""
    return [(m.group(2), m.group(3), m.group(1) == '▶')
            for m in re.finditer(r'^(▶| )\s+(\d+)\s+(\S+)\s', out, re.M)]


ANSI_RE = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')


def strip_ansi(s):
    return ANSI_RE.sub('', s).replace('\r\n', '\n').replace('\r', '')


def dwidth(s):
    return sum(2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1 for ch in s)


def screen_rows(frame):
    """Live-screen table rows → [(cursor row?, current account?, number, label)]."""
    return [(m.group(1) == '❯', m.group(2) == '▶', m.group(3), m.group(4))
            for m in re.finditer(r'^([❯ ]) {2}([▶ ]) {2}(\d+)\s+(\S+)', frame, re.M)]


def row_line(frame, name):
    return next((ln for ln in frame.split('\n') if re.match(r'^[❯ ] {2}[▶ ] {2}\d+\s+' + re.escape(name) + r'\s', ln)), '')


class Tui:
    """Runs cs as a live screen on a fake terminal (pty) — a real controlling terminal, so Ctrl-C and resize signals work."""

    def __init__(self, env, cols=130, rows=40, args=()):
        self.master, slave = pty.openpty()
        self.resize(cols, rows, fd=slave)
        boot = ('import os, sys, fcntl, termios; os.setsid(); fcntl.ioctl(0, termios.TIOCSCTTY, 0); '
                f'os.execv(sys.executable, [sys.executable, "-I", {CS!r}] + {list(args)!r})')
        self.p = subprocess.Popen([sys.executable, '-I', '-c', boot], env=env,
                                  stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        self.raw = b''

    def resize(self, cols, rows=40, fd=None):
        fcntl.ioctl(self.master if fd is None else fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))

    def pump(self, timeout=0.1):
        r, _, _ = select.select([self.master], [], [], timeout)
        if not r:
            return False
        try:
            chunk = os.read(self.master, 65536)
        except OSError:
            return False
        self.raw += chunk
        return bool(chunk)

    def frame(self):
        """The last fully drawn frame (\\x1b[H … \\x1b[J)."""
        t = self.raw.decode('utf-8', 'replace')
        end = t.rfind('\x1b[J')
        start = t.rfind('\x1b[H', 0, end) if end >= 0 else -1
        return strip_ansi(t[start + 3:end]) if start >= 0 else ''

    def wait(self, pred, timeout=20):
        deadline = time.time() + timeout
        while time.time() < deadline:
            f = self.frame()
            if f and pred(f):
                return f
            if not self.pump(0.1) and self.p.poll() is not None:
                return None
        return None

    def idle(self, sec):
        deadline = time.time() + sec
        while time.time() < deadline:
            self.pump(0.1)

    def send(self, s):
        os.write(self.master, s.encode() if isinstance(s, str) else s)

    def finish(self, timeout=30):
        deadline = time.time() + timeout
        while self.p.poll() is None and time.time() < deadline:
            self.pump(0.1)
        while self.pump(0.1):
            pass
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        with contextlib.suppress(OSError):
            os.close(self.master)
        return self.p.returncode, self.raw.decode('utf-8', 'replace')


def check(cond, msg):
    print(('  ok   ' if cond else '  FAIL ') + msg)
    if not cond:
        FAILS.append(msg)


def jload(p):
    with open(p, encoding='utf-8') as f:
        return json.load(f)


def write_live(home, email, at, rt, *, expires_in_s=8 * 3600, with_email=True):
    now = int(time.time() * 1000)
    cred_write(home, {'claudeAiOauth': {'accessToken': at, 'refreshToken': rt, 'expiresAt': now + expires_in_s * 1000,
                                        'scopes': ['user:inference', 'user:profile'], 'subscriptionType': 'max',
                                        'rateLimitTier': 'default_claude_max_20x', 'refreshTokenExpiresAt': now + 28 * 86400000,
                                        'subscriptionTypeSource': 'sign_in'}})
    cfgp = cfg_path(home)
    cfg = jload(cfgp) if os.path.exists(cfgp) else {'numStartups': 7, 'projects': {'/home/x': {'allowedTools': []}}}
    if with_email:
        cfg['oauthAccount'] = {'accountUuid': 'u-' + email, 'emailAddress': email, 'displayName': email.split('@')[0]}
    else:
        cfg.pop('oauthAccount', None)
    with open(cfgp, 'w') as f:
        f.write(json.dumps(cfg, indent=2, ensure_ascii=False))
    os.chmod(cfgp, 0o600)


def write_cred_only(home, at, rt, *, sub='max', tier='default_claude_max_20x'):
    """Only the stored login changes, like when Claude refreshes its own token (.claude.json stays)."""
    now = int(time.time() * 1000)
    cred_write(home, {'claudeAiOauth': {'accessToken': at, 'refreshToken': rt, 'expiresAt': now + 8 * 3600000,
                                        'scopes': ['user:inference', 'user:profile'], 'subscriptionType': sub,
                                        'rateLimitTier': tier}})


def live(home):
    return cred_read(home)['claudeAiOauth']


def vault(home, email):
    return jload(os.path.join(home, '.claude-accounts', 'accounts', email + '.json'))


def vault_files(home, email):
    d = os.path.join(home, '.claude-accounts', 'accounts')
    return sorted(f for f in os.listdir(d) if f.endswith('.json') and jload(os.path.join(d, f)).get('email') == email)


def vault_find(home, email, org):
    """(path, entry) — organization from the org field, else oauthAccount.organizationUuid."""
    d = os.path.join(home, '.claude-accounts', 'accounts')
    for f in vault_files(home, email):
        e = jload(os.path.join(d, f))
        if (e.get('org') or (e.get('oauthAccount') or {}).get('organizationUuid')) == org:
            return os.path.join(d, f), e
    return None, None


def main(store='file', fake_security=True):
    global STORE
    STORE = store
    srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{srv.server_port}'
    home = tempfile.mkdtemp(prefix='cs-home-')
    os.makedirs(os.path.join(home, '.claude'))
    if STORE == 'keychain':
        kc_setup(home, fake_security)
    print(f'login store: {STORE}' + (f' · security tool: {SECURITY} · service: {KC_SERVICE}' if STORE == 'keychain' else ''))
    fake = os.path.join(home, 'fake_claude.py')
    login_file = os.path.join(home, 'next_login.json')
    store_code = (
        "def read_cred():\n"
        "    try:\n"
        "        return json.load(open(CP))\n"
        "    except FileNotFoundError:\n"
        "        return {}\n"
        "def write_cred(c):\n"
        "    open(CP, 'w').write(json.dumps(c, separators=(',', ':')))\n"
        if STORE == 'file' else
        "import subprocess\n"
        "def read_cred():\n"
        "    p = subprocess.run([SEC, 'find-generic-password', '-a', ACCT, '-w', '-s', SVC], capture_output=True)\n"
        "    return json.loads(p.stdout.decode('utf-8').strip()) if p.returncode == 0 else {}\n"
        "def write_cred(c):\n"
        "    subprocess.run([SEC, 'add-generic-password', '-U', '-a', ACCT, '-s', SVC, '-X', json.dumps(c, separators=(',', ':')).encode('utf-8').hex()], check=True)\n")
    with open(fake, 'w') as f:
        f.write(f'''#!{sys.executable}
import json, os
CP = os.path.join(os.environ['HOME'], '.claude', '.credentials.json')
SEC, ACCT, SVC = {SECURITY!r}, {KC_ACCOUNT!r}, {KC_SERVICE!r}
{store_code}
d = json.load(open({login_file!r}))
cred = read_cred()
cred['claudeAiOauth'] = {{'accessToken': d['at'], 'refreshToken': d['rt'], 'expiresAt': d['exp'], 'scopes': ['user:inference', 'user:profile'], 'subscriptionType': d.get('sub', 'max'), 'rateLimitTier': d.get('tier', 'default_claude_max_20x')}}
write_cred(cred)
cfgp = os.path.join(os.environ.get('CLAUDE_CONFIG_DIR') or os.environ['HOME'], '.claude.json')
cfg = json.load(open(cfgp))
acct = {{'accountUuid': 'u-' + d['email'], 'emailAddress': d['email']}}
if d.get('org'):
    acct.update(organizationUuid=d['org'], organizationName=d.get('org_name'), organizationType=d.get('org_type'))
cfg['oauthAccount'] = acct
open(cfgp, 'w').write(json.dumps(cfg, indent=2))
print('Login successful.')
''')
    os.chmod(fake, 0o755)
    env = dict(os.environ, HOME=home, CS_API_BASE=base, CS_TOKEN_URL=base + '/v1/oauth/token',
               CS_CLAUDE_BIN=fake, CS_LOCK_WAIT='2', NO_COLOR='1', CS_CRED_STORE=STORE,
               CS_OPENCLAW_BIN='off')  # never ask an OpenClaw that happens to run on this machine (S36 · S37 use a stand-in)
    if STORE == 'keychain':  # the CLI with CLAUDE_CONFIG_DIR set: .claude.json and the locks move there, the keychain service gets a suffix
        env.update(CLAUDE_CONFIG_DIR=os.path.join(home, '.claude'), CS_SECURITY_BIN=SECURITY,
                   CS_VAULT_DIR=os.path.join(home, '.claude-accounts'))
        if KC_DB:
            env['CS_FAKE_KEYCHAIN'] = KC_DB
        elif os.environ.get('HOME'):
            env['HOME'] = os.environ['HOME']  # the real security tool looks for its keychains under $HOME
    cred_file = os.path.join(home, '.claude', '.credentials.json')
    outputs = []

    def run(*args):
        p = subprocess.run([sys.executable, '-I', CS, *args], env=env, capture_output=True, text=True, timeout=60)
        outputs.append(p.stdout + p.stderr)
        return p

    def run_tty(answer):
        """TERM=dumb terminal — asks for a number/name instead of showing the live screen."""
        master, slave = pty.openpty()
        p = subprocess.Popen([sys.executable, '-I', CS], env=dict(env, TERM='dumb'),
                             stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        out, sent, deadline = b'', False, time.time() + 30
        while time.time() < deadline:
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
                if not sent and b'Switch to' in out:
                    os.write(master, (answer + '\n').encode())
                    sent = True
            elif p.poll() is not None:
                break
        p.wait(timeout=10)
        os.close(master)
        text = out.decode('utf-8', 'replace')
        outputs.append(text)
        return p.returncode, text

    S.usage = {A: (3, 60, 62), B: (100, 45, 30)}
    at_a, rt_a = S.issue(A)
    write_live(home, A, at_a, rt_a)
    lock = os.path.join(home, '.claude', '.oauth_refresh.lock')

    print('S1 first run — stores the current login (jay) + table')
    p = run()
    print(p.stdout)
    check(p.returncode == 0, 'exit 0')
    check('jay' in p.stdout and '97%' in p.stdout and '40%' in p.stdout and '38%' in p.stdout, 'table shows jay 97% · 40% · 38%')
    check(vault(home, A)['claudeAiOauth']['refreshToken'] == rt_a, 'vault holds the jay token')
    check(oct(os.stat(os.path.join(home, '.claude-accounts')).st_mode & 0o777) == '0o700', 'vault folder is 700')
    check(oct(os.stat(os.path.join(home, '.claude-accounts', 'accounts', A + '.json')).st_mode & 0o777) == '0o600', 'vault file is 600')

    print('S2 cs add — joe logs in')
    at_b, rt_b = S.issue(B)
    json.dump({'email': B, 'at': at_b, 'rt': rt_b, 'exp': int(time.time() * 1000) + 8 * 3600000}, open(login_file, 'w'))
    p = run('add')
    print(p.stdout + p.stderr)
    check(p.returncode == 0, 'exit 0')
    check(live(home)['refreshToken'] == rt_b, 'current login = joe')
    check(vault(home, B)['claudeAiOauth']['refreshToken'] == rt_b and vault(home, A)['claudeAiOauth']['refreshToken'] == rt_a, 'vault holds both jay and joe')
    check('jay' in p.stdout and 'joe' in p.stdout, 'table shows both')

    print('S3 cs jay — switch')
    p = run('jay')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and '✓ switched to jay' in p.stdout, 'switch message')
    check(live(home)['refreshToken'] == rt_a and live(home)['accessToken'] == at_a, 'login file = jay token')
    cfg = jload(cfg_path(home))
    check(cfg['oauthAccount']['emailAddress'] == A and cfg.get('numStartups') == 7 and 'projects' in cfg, '.claude.json account = jay · other keys kept')
    raw = open(cfg_path(home)).read()
    check('\n  "' in raw and not raw.endswith('\n'), '.claude.json keeps indent 2 · no trailing newline')
    if STORE == 'file':
        check('\n' not in cred_text(home), 'login file stays single-line JSON')
        check(oct(os.stat(cred_file).st_mode & 0o777) == '0o600', 'login file is 600')
    else:
        check('\n' not in cred_text(home), 'keychain item stays single-line JSON')
        check(not os.path.exists(cred_file), 'no .credentials.json was written next to the keychain')
    backups = sorted(os.listdir(os.path.join(home, '.claude-accounts', 'backup')))
    check(backups and jload(os.path.join(home, '.claude-accounts', 'backup', backups[-1]))['credentials']['claudeAiOauth']['refreshToken'] == rt_b, 'the outgoing login (joe) was backed up')
    check(not os.path.exists(lock) and not os.path.exists(home + '/.claude.lock') and not os.path.exists(cfg_path(home) + '.lock')
          and not os.path.exists(os.path.join(home, '.claude', '.storage-write.lock')), 'all locks released')
    check(S.refresh_calls == 0, '0 refresh calls (token still valid)')

    print('S4 idle joe token expires → cs refreshes (rotates) it and stores the result')
    vb = vault(home, B)
    vb['claudeAiOauth']['expiresAt'] = int(time.time() * 1000) - 1000
    json.dump(vb, open(os.path.join(home, '.claude-accounts', 'accounts', B + '.json'), 'w'))
    p = run()
    print(p.stdout)
    nb = vault(home, B)['claudeAiOauth']
    check(S.refresh_calls == 1 and nb['refreshToken'] != rt_b and nb['refreshToken'] in S.rt, 'joe refreshed once · new refresh token stored')
    check(rt_b not in S.rt, 'old joe refresh token discarded by the server')
    check('0%' in p.stdout, 'joe shows 0% left on the 5-hour window')
    check(live(home)['refreshToken'] == rt_a, 'current login (jay) untouched')

    print('S5 Claude rotates the jay token → cs verifies via profile and stores it · never refreshes jay itself')
    at_a2, rt_a2 = S.issue(A)
    S.rt.pop(rt_a, None)
    write_live(home, A, at_a2, rt_a2)
    calls = S.refresh_calls
    p = run()
    check(vault(home, A)['claudeAiOauth']['refreshToken'] == rt_a2, 'vault jay = new token')
    check(S.refresh_calls == calls, '0 refresh calls for the current login')

    print('S6 Claude is refreshing (lock held) → gives up after waiting · a stale lock is removed and the switch goes through')
    os.mkdir(lock)
    p = run('joe')
    print(p.stdout + p.stderr)
    check(p.returncode == 1 and 'refreshing its token' in p.stderr, 'lock held → no switch, explanation')
    check(live(home)['refreshToken'] == rt_a2, 'login unchanged')
    old = time.time() - 120
    os.utime(lock, (old, old))
    p = run('joe')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and live(home)['refreshToken'] == vault(home, B)['claudeAiOauth']['refreshToken'], 'stale lock removed · switched to joe')
    check(not os.path.exists(lock), 'lock released')
    check(vault(home, A)['claudeAiOauth']['refreshToken'] == rt_a2, 'outgoing jay stored with its newest token')
    slock = os.path.join(home, '.claude', '.storage-write.lock')  # the CLI's secure-storage write lock (stale after 15 s)
    os.mkdir(slock)
    p = run('jay')
    check(p.returncode == 1 and 'saving its login' in p.stderr and live(home)['refreshToken'] == vault(home, B)['claudeAiOauth']['refreshToken'],
          'storage-write lock held → no switch, explanation')
    old = time.time() - 30
    os.utime(slock, (old, old))
    p = run('jay')
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_a2 and not os.path.exists(slock), 'stale storage-write lock removed · switched to jay')
    p = run('joe')
    check(p.returncode == 0 and live(home)['refreshToken'] == vault(home, B)['claudeAiOauth']['refreshToken'], 'back on joe')

    print('S7 plain terminal (TERM=dumb) → number prompt instead of the live screen')
    rc, out = run_tty('1')
    print(out)
    check(rc == 0 and '✓ switched to jay' in out and live(home)['refreshToken'] == rt_a2, 'typing 1 → switched to jay')

    print('S8 joe login revoked server-side → shown as expired · switch refused')
    S.revoke(B)
    vb = vault(home, B)
    vb['claudeAiOauth']['expiresAt'] = int(time.time() * 1000) - 1000
    json.dump(vb, open(os.path.join(home, '.claude-accounts', 'accounts', B + '.json'), 'w'))
    p = run()
    print(p.stdout)
    check('login expired' in p.stdout and vault(home, B).get('dead'), 'joe shown as expired · marked in the vault')
    p = run('joe')
    check(p.returncode == 1 and 'expired' in p.stderr and live(home)['refreshToken'] == rt_a2, 'no switch to an expired account')

    print('S9 current login cannot be verified → neither refresh nor switch')
    S.profile_fail = True
    at_x, rt_x = 'at-unknown-' + secrets.token_hex(6), 'rt-unknown-' + secrets.token_hex(6)
    S.issued += [at_x, rt_x]
    write_live(home, A, at_x, rt_x, with_email=False)
    calls = S.refresh_calls
    p = run()
    print(p.stdout + p.stderr)
    check('Could not verify' in p.stdout and S.refresh_calls == calls, 'explanation · 0 refreshes')
    p = run('jay')
    check(p.returncode == 1 and live(home)['refreshToken'] == rt_x, 'switch refused · login unchanged')
    write_live(home, A, at_x, rt_x, with_email=True)  # the config file says jay, but it cannot be verified
    p = run()
    check(vault(home, A)['claudeAiOauth']['refreshToken'] == rt_a2, 'an unverified login does not overwrite the jay entry')
    S.profile_fail = False

    print('S10 logged out → cs jay restores the login')
    cred_delete(home)
    p = run('jay')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_a2, 'jay login restored')

    cfgp = cfg_path(home)
    hour8 = lambda: int(time.time() * 1000) + 8 * 3600000  # noqa: E731

    print('S11 team seat of the same email (jay) — cs add → stored separately · personal jay untouched')
    S.orgs[ORG_T] = {'name': 'AIPM', 'type': 'claude_team'}
    S.usage[(A, ORG_T)] = (25, 50, None)
    S.extra[ORG_T] = True
    at_t, rt_t = S.issue(A, ORG_T)
    json.dump({'email': A, 'at': at_t, 'rt': rt_t, 'exp': hour8(), 'org': ORG_T, 'org_name': 'AIPM',
               'org_type': 'claude_team', 'sub': 'team', 'tier': 'default_claude_max_5x'}, open(login_file, 'w'))
    # ↑ a real team seat reported rateLimitTier default_claude_max_5x
    p = run('add')
    print(p.stdout + p.stderr)
    check(p.returncode == 0, 'exit 0')
    check(live(home)['refreshToken'] == rt_t, 'current login = jay team seat')
    check(len(vault_files(home, A)) == 2, f'2 vault files for jay {vault_files(home, A)}')
    _, pe = vault_find(home, A, 'o-' + A)
    _, te = vault_find(home, A, ORG_T)
    check(pe is not None and pe['claudeAiOauth']['refreshToken'] == rt_a2, 'personal jay entry untouched')
    check(te is not None and te['claudeAiOauth']['refreshToken'] == rt_t
          and te['oauthAccount'].get('organizationUuid') == ORG_T, 'team entry = team token · team organization info')
    check(re.search(r'\d+\s+jay-team\s+Team 5x · AIPM', p.stdout) is not None, 'table shows jay-team · Team 5x · AIPM')
    check('stored: jay-team' in p.stdout and '⚠ extra usage' in p.stdout, 'stored notice · team extra-usage warning')

    print('S12 cs jay ↔ cs team — switching between two organizations of one email')
    p = run('jay')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and '✓ switched to jay (' in p.stdout and live(home)['refreshToken'] == rt_a2, 'switched to jay (personal)')
    check(jload(cfgp)['oauthAccount'].get('organizationUuid') != ORG_T, '.claude.json = personal organization')
    p = run('team')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and '✓ switched to jay-team' in p.stdout and live(home)['refreshToken'] == rt_t, 'cs team → jay-team')
    cfg = jload(cfgp)
    check(cfg['oauthAccount'].get('organizationUuid') == ORG_T and cfg['oauthAccount'].get('organizationName') == 'AIPM'
          and cfg.get('numStartups') == 7, '.claude.json = team organization · other keys kept')
    check('team seat' in p.stdout and '⚠ extra usage on' in p.stdout, 'team policy · extra-usage notice')
    p = run(A)
    check(p.returncode == 1 and 'jay · jay-team' in p.stderr and live(home)['refreshToken'] == rt_t,
          'picking by email lists both names · nothing changed')

    print('S13 Claude rotates the team token → only the team entry updates · personal jay untouched')
    at_t2, rt_t2 = S.issue(A, ORG_T)
    S.rt.pop(rt_t, None)
    write_cred_only(home, at_t2, rt_t2, sub='team', tier='default_claude_max_5x')
    calls = S.refresh_calls
    p = run()
    print(p.stdout)
    check(vault_find(home, A, ORG_T)[1]['claudeAiOauth']['refreshToken'] == rt_t2, 'team entry = new token')
    check(vault_find(home, A, 'o-' + A)[1]['claudeAiOauth']['refreshToken'] == rt_a2, 'personal jay entry untouched')
    check(len(vault_files(home, A)) == 2 and S.refresh_calls == calls, 'still 2 files · 0 refresh calls')
    check(re.search(r'▶\s+\d+\s+jay-team', p.stdout) is not None, '▶ = jay-team row')

    print('S14 meant to add the team but picked the personal organization → personal jay gets the new token · no duplicate · notice')
    at_p3, rt_p3 = S.issue(A)
    json.dump({'email': A, 'at': at_p3, 'rt': rt_p3, 'exp': hour8(), 'org': 'o-' + A,
               'org_name': A + "'s Organization", 'org_type': 'claude_max'}, open(login_file, 'w'))
    p = run('add')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and 'was already stored' in p.stdout and 'choose the team' in p.stdout, 'already-stored notice + how to pick the team')
    check(len(vault_files(home, A)) == 2, 'still 2 vault files for jay')
    check(vault_find(home, A, 'o-' + A)[1]['claudeAiOauth']['refreshToken'] == rt_p3
          and vault_find(home, A, ORG_T)[1]['claudeAiOauth']['refreshToken'] == rt_t2, 'personal = new token · team untouched')

    print('S15 idle team seat token expires → cs refreshes (rotates) the team only')
    tp, te = vault_find(home, A, ORG_T)
    te['claudeAiOauth']['expiresAt'] = int(time.time() * 1000) - 1000
    json.dump(te, open(tp, 'w'))
    calls = S.refresh_calls
    p = run()
    print(p.stdout)
    nt = vault_find(home, A, ORG_T)[1]['claudeAiOauth']
    check(S.refresh_calls == calls + 1 and nt['refreshToken'] != rt_t2 and S.rt.get(nt['refreshToken']) == (A, ORG_T),
          'team refreshed once · the new refresh token belongs to the team organization')
    check(vault_find(home, A, 'o-' + A)[1]['claudeAiOauth']['refreshToken'] == rt_p3 and live(home)['refreshToken'] == rt_p3,
          'personal jay (current login) untouched')
    check(re.search(r'jay-team.*75%', p.stdout) is not None and '⚠ jay-team' not in p.stdout, 'table shows jay-team 75% · no warning')

    print('S16 legacy vault file (no org field · same shape as early vaults) → still read · no extra file after a rotation')
    C, OC = 'first.dean@example.com', '8ca87483-bfb1-4712-929a-c3ebfcc8c808'
    at_c, rt_c = S.issue(C, OC)
    cpath = os.path.join(home, '.claude-accounts', 'accounts', C + '.json')
    json.dump({'email': C, 'savedAt': int(time.time() * 1000),
               'claudeAiOauth': {'accessToken': at_c, 'refreshToken': rt_c, 'expiresAt': hour8(),
                                 'scopes': ['user:inference', 'user:profile'], 'subscriptionType': 'max',
                                 'rateLimitTier': 'default_claude_max_20x'},
               'oauthAccount': {'accountUuid': 'u-' + C, 'emailAddress': C, 'organizationUuid': OC,
                                'organizationType': 'claude_max'}}, open(cpath, 'w'))
    os.chmod(cpath, 0o600)
    p = run('dean')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_c, 'switched to dean')
    at_c2, rt_c2 = S.issue(C, OC)
    S.rt.pop(rt_c, None)
    write_cred_only(home, at_c2, rt_c2)
    p = run()
    print(p.stdout)
    check(vault_files(home, C) == [C + '.json'], 'still one dean file')
    check(jload(cpath)['claudeAiOauth']['refreshToken'] == rt_c2 and jload(cpath).get('org') == OC, 'legacy file got the new token · org field filled in')
    check([r[1] for r in table_rows(p.stdout)] == ['dean', 'jay', 'jay-team', 'joe'],
          'equal resets keep vault order (personal → team) · expired joe last')

    print('S17 soonest weekly reset first — table order · use-first hint · number switching follow the same order')
    S.t0 = time.time()
    S.resets = {(A, ORG_T): (1 * 3600, 5 * 3600), (A, 'o-' + A): (2 * 3600, 30 * 3600), (C, OC): (4 * 3600, 3 * 86400)}
    p = run()
    print(p.stdout)
    rows = table_rows(p.stdout)
    check([r[1] for r in rows] == ['jay-team', 'jay', 'dean', 'joe'] and rows[2][2],
          f'order = jay-team (weekly in 5h) · jay (30h) · dean (3d · ▶) · joe (expired) {rows}')
    check(re.search(r'jay-team .*in 5h', p.stdout) is not None and re.search(r'\n.*2\s+jay .*in 1d 6h', p.stdout) is not None,
          'time until the weekly reset shown')
    check('→ Use first: jay-team (#1) — its weekly reset is the soonest (in 5h), so the remaining 50% (= 14 on the 20x scale) disappears first' in p.stdout,
          'use first = #1 jay-team · reason · 5x seat also on the 20x scale')
    S.usage[(A, ORG_T)] = (25, 100, None)  # jay-team weekly used up
    p = run()
    print(p.stdout)
    check([r[1] for r in table_rows(p.stdout)] == ['jay-team', 'jay', 'dean', 'joe'], 'a used-up jay-team keeps its place in reset order')
    check('→ Use first: jay (#2) — the soonest weekly reset among the usable accounts' in p.stdout, 'use first = #2 jay, skipping the used-up #1')
    p = run('2')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and '✓ switched to jay (' in p.stdout and live(home)['refreshToken'] == rt_p3,
          'cs 2 (without a table) = #2 of the last table = jay')
    check('weekly 40% (resets in 1d 6h)' in p.stdout, 'switch message shows time until the weekly reset')
    p = run()
    check('→ Use first: jay (in use)' in p.stdout and re.search(r'▶\s+2\s+jay\s', p.stdout) is not None,
          'the current jay = use first')
    S.resets[(A, 'o-' + A)] = (2 * 3600, None)  # jay has no weekly reset yet (freshly refilled)
    p = run()
    print(p.stdout)
    rows = table_rows(p.stdout)
    check([r[1] for r in rows] == ['jay-team', 'dean', 'jay', 'joe'], f'jay with an unknown reset sorts after the known ones {rows}')
    check('→ Use first: dean (#2)' in p.stdout, 'use first = dean')
    rc, out = run_tty('2')
    print(out)
    check(rc == 0 and '✓ switched to dean' in out and live(home)['refreshToken'] == vault(home, C)['claudeAiOauth']['refreshToken'],
          'plain terminal: 2 → #2 of the table = dean')
    tp, te = vault_find(home, A, ORG_T)
    te['lastUsage']['weekly'] = [100, iso_at(time.time() - 60)]  # jay-team's weekly reset passed after the last table
    json.dump(te, open(tp, 'w'))
    p = run('1')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and 'already using dean' in p.stdout, 'a passed reset sorts last — cs 1 = the new #1 dean (already in use)')
    S.usage[A] = (100, 60, 62)            # jay 5-hour used up → frees in 2 hours
    S.usage[(C, OC)] = (10, 100, 30)      # dean weekly used up → frees in 3 days
    p = run()
    print(p.stdout)
    check(re.search(r'→ No account is usable right now — the first to free up is jay \(', p.stdout) is not None,
          'everything used up → the first account to free up is named')

    # ── live screen (cs · on a pty, like a real terminal) ──
    tenv = {k: v for k, v in env.items() if k != 'NO_COLOR'}  # colours on (including the inverted cursor row)
    tenv.update(TERM='xterm-256color', CS_INTERVAL='1', CS_IDLE_INTERVAL='4', CS_LIMIT_BACKOFF='30')
    locks = [os.path.join(home, '.claude', '.oauth_refresh.lock'), os.path.join(home, '.claude.lock'),
             cfg_path(home) + '.lock', os.path.join(home, '.claude', '.storage-write.lock')]
    rt_jay = lambda: vault_find(home, A, 'o-' + A)[1]['claudeAiOauth']['refreshToken']  # noqa: E731
    rt_team = lambda: vault_find(home, A, ORG_T)[1]['claudeAiOauth']['refreshToken']  # noqa: E731
    rt_dean = lambda: vault(home, C)['claudeAiOauth']['refreshToken']  # noqa: E731
    four = lambda f: len(screen_rows(f)) == 4  # noqa: E731
    tuis = []

    def tui(**kw):
        t = Tui(tenv, **kw)
        tuis.append(t)
        return t

    print('S18 live screen — ↑↓ to pick, Enter to switch · usage keeps refreshing · q to quit')
    S.t0 = time.time()
    S.usage.update({A: (5, 60, 62), (C, OC): (10, 20, 30), (A, ORG_T): (25, 50, None)})
    S.resets = {(A, ORG_T): (1 * 3600, 5 * 3600), (A, 'o-' + A): (2 * 3600, 30 * 3600), (C, OC): (4 * 3600, 3 * 86400)}
    t = tui()
    f = t.wait(four) or ''
    print(f)
    rows = screen_rows(f)
    check([r[3] for r in rows] == ['jay-team', 'jay', 'dean', 'joe'], f'screen table = reset order {rows}')
    check(bool(rows) and rows[0][0] and rows[2][1], 'initial cursor = use-first account (#1 jay-team) · ▶ = dean')
    check('↑↓ select' in f and 'current account every 1s · others every 4s' in f and 'Fetched' in f, 'key help · refresh intervals · Fetched column')
    check('\x1b[7m' in t.raw.decode('utf-8', 'replace'), 'cursor row inverted')
    t.send('\x1b[B')
    check(t.wait(lambda f: any(r[0] and r[3] == 'jay' for r in screen_rows(f)), 10) is not None, '↓ → cursor on #2 jay')
    t.send('\r')
    f = t.wait(lambda f: '✓ switched to jay' in f and any(r[1] and r[3] == 'jay' for r in screen_rows(f)), 15)
    check(f is not None and live(home)['refreshToken'] == rt_jay(), 'Enter → switched to jay · ▶ moves to jay')
    S.usage[A] = (30, 60, 62)  # an agent is using jay — 5-hour left 95% → 70%
    f = t.wait(lambda f: '70%' in row_line(f, 'jay'), 10)
    check(f is not None, 'the current account (jay) refreshes while the screen is open (95% → 70%)')
    with S.lock:
        S.usage_calls.clear()
    t.idle(6.5)
    calls = dict(S.usage_calls)
    check(calls.get((A, 'o-' + A), 0) >= 5 and calls.get((C, OC), 0) <= 3,
          f'current account every 1s · idle accounts every 4s (jay {calls.get((A, "o-" + A), 0)} · dean {calls.get((C, OC), 0)})')
    check(calls.get((B, 'o-' + B), 0) == 0, 'expired joe is never asked')
    t.send('q')
    rc, raw = t.finish()
    after = strip_ansi(raw.split('\x1b[?1049l')[-1])
    print(after)
    check(rc == 0 and '\x1b[?1049l' in raw and '\x1b[?25h' in raw, 'exit 0 · alternate screen and cursor restored')
    check('Claude accounts · remaining usage' in after and '✓ switched to jay' in after
          and [r[1] for r in table_rows(after)] == ['jay-team', 'jay', 'dean', 'joe'], 'last table and switch result left on the normal screen')
    check(not any(os.path.exists(x) for x in locks), 'all locks released')

    print('S19 another cs runs immediately while the screen is open (no vault lock held) · ▶ follows · ㅂ (Korean-layout q)')
    t = tui()
    t.wait(four)
    t0 = time.monotonic()
    p = run('dean')
    took = time.monotonic() - t0
    check(p.returncode == 0 and took < 5 and live(home)['refreshToken'] == rt_dean(), f'cs dean from another terminal finished in {took:.1f}s')
    check(t.wait(lambda f: any(r[1] and r[3] == 'dean' for r in screen_rows(f)), 10) is not None, '▶ on the screen moves to dean')
    t.send('ㅂ')
    rc, _ = t.finish()
    check(rc == 0, 'ㅂ quits')

    print('S20 usage rate limit (429 · Retry-After) — only that account waits · r respects the wait')
    S.limited[(A, ORG_T)] = 30
    t = tui()
    f = t.wait(lambda f: 'rate limited' in row_line(f, 'jay-team'), 15)
    print(f)
    check(f is not None, 'jay-team row = last value + rate limited')
    with S.lock:
        S.usage_calls.clear()
    t.idle(4)
    t.send('r')
    check(t.wait(lambda f: 'rate limited, still waiting: jay-team' in f, 5) is not None, 'r → says the limited account keeps waiting')
    t.idle(2)
    calls = dict(S.usage_calls)
    check(calls.get((A, ORG_T), 0) == 0 and calls.get((C, OC), 0) >= 4,
          f'jay-team not asked · current account dean keeps refreshing ({calls.get((A, ORG_T), 0)} · {calls.get((C, OC), 0)})')
    t.send('q')
    rc, _ = t.finish()
    check(rc == 0, 'quit')
    del S.limited[(A, ORG_T)]

    print('S21 current account hits a limit — bell · warning · cursor jumps to the next usable account (Enter switches) · Esc')
    t = tui()
    t.wait(four)
    t.send('3')
    check(t.wait(lambda f: any(r[0] and r[3] == 'dean' for r in screen_rows(f)), 5) is not None, '3 → cursor on #3 dean (current)')
    S.usage[(C, OC)] = (100, 20, 30)  # dean 5-hour used up
    f = t.wait(lambda f: '⚠ the current account dean has hit a limit' in f, 10)
    print(f)
    check(f is not None and 'Enter switches to jay-team' in f
          and any(r[0] and r[3] == 'jay-team' for r in screen_rows(f)), 'warning · cursor on jay-team')
    check('\a' in t.raw.decode('utf-8', 'replace'), 'one bell')
    check(live(home)['refreshToken'] == rt_dean(), 'nothing switched by itself')
    t.send('\r')
    f = t.wait(lambda f: '✓ switched to jay-team' in f, 15)
    check(f is not None and live(home)['refreshToken'] == rt_team(), 'Enter → switched to jay-team')
    t.send('\x1b')
    rc, _ = t.finish()
    check(rc == 0, 'Esc quits')
    S.usage[(C, OC)] = (10, 20, 30)

    print('S22 narrow terminal (80 columns) drops columns but keeps a short Fable column · narrower drops it · widening brings everything back · Ctrl-C quits')
    t = tui(cols=80)
    f = t.wait(four) or ''
    print(f)

    def table_of(f):
        return [ln for ln in f.split('\n') if re.match(r'^[❯ ] {2}[▶ ] {2}(\d+|#)', ln) or 'Plan' in ln or 'Total' in ln]

    def header_width(f):  # the header carries no trailing note, so its width is the table width the layout is fitted on
        return dwidth(next((ln for ln in table_of(f) if 'Plan' in ln), '').rstrip())

    table = table_of(f)
    hdr = next((ln for ln in table if 'Plan' in ln), '').rstrip()
    check('Fetched' not in f and 'Fable weekly' not in f, 'narrow → Fetched dropped · per-model header shortened')
    check(hdr.endswith('Fable') and '70%' in row_line(f, 'dean'), 'Fable column kept at 80 columns (header · dean 70% left)')
    w = header_width(f)
    check(bool(table) and 0 < w <= 80, f'table fits in 80 columns ({w} wide · a trailing note such as ⚠extra may run past the edge)')
    t.resize(w - 1)
    f = t.wait(lambda f: 'Fable' not in f and 'Plan' in f, 10) or ''
    check(0 < header_width(f) <= w - 1 and '70%' not in row_line(f, 'dean'),
          f'{w - 1} columns → Fable column dropped · table {header_width(f)} wide')
    t.resize(130)
    check(t.wait(lambda f: 'Fetched' in f and 'Fable weekly' in f, 10) is not None, 'widened to 130 → everything back')
    t.send('\x03')
    rc, raw = t.finish()
    check(rc == 0 and raw.rfind('\x1b[?1049l') > raw.rfind('\x1b[?1049h'), 'Ctrl-C quits · screen restored')

    print('S23 SSH drops (SIGHUP) — finishes the running job and exits · no locks left · next cs runs right away')
    t = tui()
    t.wait(four)
    t.p.send_signal(signal.SIGHUP)
    rc, _ = t.finish()
    check(rc == 128 + signal.SIGHUP, f'exit code {rc}')
    check(not any(os.path.exists(x) for x in locks), 'all locks released')
    p = run()
    check(p.returncode == 0 and 'jay-team' in p.stdout, 'next cs runs right away')

    for t in tuis:
        if t.p.poll() is None:
            t.p.kill()
        outputs.append(t.raw.decode('utf-8', 'replace'))

    print('S24 Left/Total — one 20x week = 100 (a 5x seat ≈ 29) · Total row · ratio override · unknown plans left out')
    S.usage[(A, ORG_T)] = (25, 40, None)  # jay-team weekly 60% left → 0.6 × 100/3.5 = 17.1
    S.usage[A] = (30, 60, 62)             # jay weekly 40% left → 40
    S.usage[(C, OC)] = (10, 20, 30)       # dean weekly 80% left → 80

    def row(out, name):
        return next((ln for ln in out.split('\n') if re.match(r'^[▶ ]\s+\d+\s+' + re.escape(name) + r'\s', ln)), '')

    def total(out):
        return next((ln for ln in out.split('\n') if 'Total' in ln and '×' in ln), '').strip()

    p = run('ls')
    print(p.stdout)
    check(' 40 / 100' in row(p.stdout, 'jay') and ' 17 / 29' in row(p.stdout, 'jay-team')
          and ' 80 / 100' in row(p.stdout, 'dean'), 'per row left / total (jay 40/100 · jay-team 17/29 · dean 80/100)')
    check('login expired' in row(p.stdout, 'joe') and ' / ' not in row(p.stdout, 'joe'), 'expired joe has no amount')
    check('137 / 229' in total(p.stdout) and '= 1.4 × one 20x week' in total(p.stdout), f'total 137 / 229 · 1.4 × one 20x week ({total(p.stdout)})')
    check('a Team/Max 5x week ≈ 29 (20x ≈ 5x × 3.5 · measured estimate' in p.stdout, 'scale explanation line')
    check('remaining 60% (= 17 on the 20x scale) disappears first' in p.stdout, 'use-first hint for a 5x seat also on the 20x scale')
    p = subprocess.run([sys.executable, '-I', CS, 'ls'], env=dict(env, CS_WEEK_RATIO='4'),
                       capture_output=True, text=True, timeout=60)
    outputs.append(p.stdout + p.stderr)
    check(' 15 / 25' in row(p.stdout, 'jay-team') and '135 / 225' in total(p.stdout)
          and 'set by CS_WEEK_RATIO' in p.stdout, 'CS_WEEK_RATIO=4 → jay-team 15/25 · total 135/225')
    dp = os.path.join(home, '.claude-accounts', 'accounts', C + '.json')
    de = jload(dp)
    de['claudeAiOauth'].update(rateLimitTier='default_claude_pro', subscriptionType='pro')
    json.dump(de, open(dp, 'w'))
    p = run('ls')
    print(p.stdout)
    check(re.search(r'dean\s+Pro\s.*\s\?\s', row(p.stdout, 'dean')) is not None, 'unknown plan (Pro) = ?')
    check('57 / 129' in total(p.stdout) and 'dean: unknown plan, not counted' in total(p.stdout), f'dean left out of the total ({total(p.stdout)})')
    de = jload(dp)
    de['claudeAiOauth'].update(rateLimitTier='default_claude_max_20x', subscriptionType='max')
    json.dump(de, open(dp, 'w'))
    spec = importlib.util.spec_from_file_location('cs_under_test', CS)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    e5 = {'claudeAiOauth': {'rateLimitTier': 'default_claude_max_5x'}}
    now = time.time()
    check(m.week_amount(e5, {'weekly': [100, iso_at(now - 60)]}, now) == (100 / 3.5, 100 / 3.5)
          and m.week_amount(e5, {'weekly': [100, iso_at(now + 3600)]}, now)[0] == 0,
          'a stored value whose weekly reset has passed counts as full')
    check(m.amount_text(0.4) == '<1' and m.amount_text(17.14) == '17' and m.amount_text(0) == '0', 'amount text (<1 · 17 · 0)')

    # ── auto-switch ──
    aenv = dict(tenv, CS_AUTO_COOLDOWN='1')
    set_path = os.path.join(home, '.claude-accounts', 'settings.json')
    log_path = os.path.join(home, '.claude-accounts', 'auto-switch.log')

    def atui():
        t = Tui(aenv)
        tuis.append(t)
        return t

    def auto_log():
        try:
            with open(log_path, encoding='utf-8') as f:
                return f.read().splitlines()
        except OSError:
            return []

    def live_name(f):
        return next((r[3] for r in screen_rows(f) if r[1]), None)

    print('S25 auto-switch — cs auto on · the live screen leaves a draining account at the floor (1% left) · extra-usage accounts skipped · log · bell')
    S.t0 = time.time()
    S.resets = {(A, ORG_T): (3600, 5 * 3600), (A, 'o-' + A): (2 * 3600, 30 * 3600), (C, OC): (4 * 3600, 3 * 86400)}
    S.usage.update({A: (95, 60, 62), (C, OC): (10, 20, 30), (A, ORG_T): (25, 40, None)})
    S.extra[ORG_T] = True  # jay-team has extra usage on — first in the table, but auto-switch never goes there
    p = run('jay')
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_jay(), 'start on jay (first in line after the skipped jay-team)')
    p = run('auto')
    check('Auto-switch off' in p.stdout, 'cs auto → off')
    p = run('auto', 'on')
    check('Auto-switch on' in p.stdout and 'no live cs screen or worker is running' in p.stdout and jload(set_path).get('autoSwitch') is True,
          'cs auto on → on · warns that nothing moves without a screen · settings.json')
    t = atui()
    f = t.wait(lambda f: four(f) and '→ dean' in f, 20) or ''
    print(f)
    check('Auto-switch on — jay is first in line · when it runs low' in f and '→ dean' in f,
          'header: on · jay first in line · next is dean (extra-usage jay-team skipped)')
    p = run('ls')
    check('live cs screen (pid' in p.stdout, 'cs ls from another terminal → the live screen is in charge')
    check(live(home)['refreshToken'] == rt_jay(), '5% left → stays')
    bells = t.raw.count(b'\a')
    S.usage[A] = (99, 60, 62)  # jay 5-hour 1% left
    f = t.wait(lambda f: 'auto-switch: jay → dean' in f and live_name(f) == 'dean', 20) or ''
    print(f)
    check(bool(f) and live(home)['refreshToken'] == rt_dean(), 'jay at 1% → moved to dean')
    check(any('jay → dean (jay 5-hour 1% left)' in ln for ln in auto_log()), 'log file: jay → dean')
    check(t.raw.count(b'\a') > bells, 'bell')
    check('auto-switch log' in f, 'log shown on the screen')

    print('S26 first in line — once jay has enough quota again the screen moves back to it (its weekly reset comes first)')
    S.usage[A] = (96, 60, 62)  # jay 4% left — under AUTO_MIN: not worth moving onto
    t.idle(5)
    check(live(home)['refreshToken'] == rt_dean(), 'jay at 4% → stays on dean')
    S.usage[A] = (60, 60, 62)  # jay 5-hour refilled to 40% left
    f = t.wait(lambda f: 'auto-switch: dean → jay' in f and live_name(f) == 'jay', 20) or ''
    print(f)
    check(bool(f) and live(home)['refreshToken'] == rt_jay(), 'jay usable again → moved back to jay although dean was fine')
    check(any(re.search(r'dean → jay \(jay first in line · weekly resets in 1d [56]h\)', ln) for ln in auto_log()),
          'log file: dean → jay (jay first in line · weekly resets in 1d 6h)')

    print('S27 burn rate — moves before the floor when the next check would come too late')
    t.idle(2)  # let the screen see jay sitting at 60 a few times — the rate must come from the burn below (2%/0.5s = 240%/min)
    stop = threading.Event()

    def burn():
        u = 60
        while not stop.is_set() and u < 100:
            S.usage[A] = (u, 60, 62)
            u += 2
            time.sleep(0.5)

    th = threading.Thread(target=burn, daemon=True)
    th.start()
    f = t.wait(lambda f: 'auto-switch: jay → dean' in f and live_name(f) == 'dean', 30) or ''
    stop.set()
    S.usage[A] = (100, 60, 62)  # jay dry — stays idle until it refills
    th.join()
    print(f)
    last = next((ln for ln in reversed(auto_log()) if 'jay → dean' in ln), '')
    mm = re.search(r'jay 5-hour (\d+)% left · draining ([\d.]+)%/min', last)
    check(bool(f) and mm is not None and int(mm.group(1)) >= 5 and 100 <= float(mm.group(2)) <= 500,
          f'moved early from the burn rate (about 240%/min) ({last.split(chr(9))[-1] if last else "-"})')
    t.idle(3)
    check(live(home)['refreshToken'] == rt_dean(), 'login = dean, and it stays there while jay is dry')

    print('S28 nowhere to go — waits, then moves as soon as an account frees up')
    S.usage[(C, OC)] = (99, 20, 30)  # current dean 1% left · jay dry · jay-team extra usage · joe expired
    f = t.wait(lambda f: 'nowhere to go' in f, 20) or ''
    print(f)
    check(bool(f) and live(home)['refreshToken'] == rt_dean(), 'nowhere to go → stays · notice')
    S.usage[A] = (5, 60, 62)         # jay 5-hour refilled
    f = t.wait(lambda f: live_name(f) == 'jay' and 'auto-switch: dean → jay' in f, 30) or ''
    check(bool(f) and live(home)['refreshToken'] == rt_jay(), 'jay refilled → moved right away')

    print('S29 a turns it off → no move · ㅁ (Korean-layout a) turns it back on → moves')
    t.send('a')
    f = t.wait(lambda f: 'Auto-switch off' in f, 10) or ''
    check(bool(f) and jload(set_path).get('autoSwitch') is False, 'a → off · settings.json')
    S.usage[(C, OC)] = (10, 20, 30)  # dean refilled (somewhere to go)
    S.usage[A] = (99, 60, 62)        # current jay 1% left
    t.idle(5)
    check(live(home)['refreshToken'] == rt_jay(), 'off → stays even at 1%')
    t.send('ㅁ')
    f = t.wait(lambda f: 'auto-switch: jay → dean' in f and live_name(f) == 'dean', 20) or ''
    check(bool(f) and live(home)['refreshToken'] == rt_dean() and jload(set_path).get('autoSwitch') is True,
          'ㅁ → on → moves to dean right away')

    print('S30 two screens — only one is in charge; when it quits the other takes over · cs auto off')
    t2 = atui()
    f2 = t2.wait(lambda f: four(f) and 'another cs screen is in charge' in f, 20) or ''
    check(bool(f2), 'second screen: another cs screen is in charge (watch only)')
    t.send('q')
    rc, _ = t.finish()
    check(rc == 0, 'first screen quit')
    f2 = t2.wait(lambda f: 'Auto-switch on — dean is first in line' in f, 20) or ''
    check(bool(f2), 'second screen took over')
    S.usage[A] = (5, 60, 62)  # jay refilled — first in line again
    f2 = t2.wait(lambda f: 'auto-switch: dean → jay' in f, 20) or ''
    check(bool(f2) and live(home)['refreshToken'] == rt_jay(), 'the screen that took over moves back to jay')
    t2.send('q')
    rc, raw = t2.finish()
    after = strip_ansi(raw.split('\x1b[?1049l')[-1])
    check(rc == 0 and 'no live cs screen or worker is running' in after, 'after quitting: on, but no screen is open')
    p = run('auto', 'off')
    check('Auto-switch off' in p.stdout and jload(set_path).get('autoSwitch') is False, 'cs auto off')
    check(oct(os.stat(set_path).st_mode & 0o777) == '0o600' and oct(os.stat(log_path).st_mode & 0o777) == '0o600',
          'settings and log files are 600')
    for x in (t, t2):
        outputs.append(x.raw.decode('utf-8', 'replace'))

    print('S31 decision functions — floor · burn rate · passed reset · picking the target and the preferred account')
    now = time.time()
    fut, past = iso_at(now + 3600), iso_at(now - 60)
    check(m.need_switch({'session': [99, fut], 'weekly': [10, fut]}, None, now) == '5-hour 1% left', '1% left → leave')
    check(m.need_switch({'session': [96, fut], 'weekly': [10, fut]}, None, now) is None, '4% left · rate unknown → stay')
    check((m.need_switch({'session': [96, fut], 'weekly': [10, fut]}, {'session': 3 / 60}, now) or '').endswith('draining 3.0%/min'),
          '4% left · 3%/min (dry before the next check in 60s) → leave')
    check(m.need_switch({'session': [96, fut], 'weekly': [10, fut]}, {'session': 2 / 60}, now) is None, '4% left · 2%/min → stay')
    check(m.need_switch({'session': [100, past], 'weekly': [10, fut]}, None, now) is None, 'used up but the reset passed → stay')
    check(m.need_switch({'session': [10, fut], 'weekly': [99.4, fut]}, None, now) == 'weekly 1% left', 'weekly 1% left → leave')
    mk = lambda em, org: {'email': em, 'org': org, 'claudeAiOauth': {'rateLimitTier': 'default_claude_max_20x'}}  # noqa: E731
    ents = [mk('x@a', 'o1'), mk('y@a', 'o2'), mk('z@a', 'o3'), mk('w@a', 'o4')]
    keys = [m.ekey(e) for e in ents]
    res = {keys[0]: {'usage': {'session': [10, fut], 'weekly': [10, fut], 'extra': True}},
           keys[1]: {'error': 'rate limited — retrying later'},
           keys[2]: {'usage': {'session': [96, fut], 'weekly': [10, fut]}},
           keys[3]: {'usage': {'session': [50, fut], 'weekly': [50, fut]}}}
    check(m.auto_target(ents, res, 'v@a#o9', now) is ents[3], 'target: skips extra usage · failed fetch · ≤5% left, takes the first that remains')
    check(m.auto_preferred(ents, res, 'v@a#o9', None, now) is ents[3], 'preferred (current not in the list): the same first usable account')
    check(m.auto_preferred(ents, res, keys[2], None, now) is ents[2], 'preferred: the current account at 4% is above the floor, so it stays')
    check(m.auto_preferred(ents, res, keys[3], None, now) is ents[3], 'preferred: the current account is first in line → no move')
    check(m.first_in_line_reason(ents[3], res, now) == 'first in line · weekly resets in 1h', 'reason text for a proactive move')
    wch = m.Watch()
    wch.live = 'k'
    for dt, ses in ((0, 50), (60, 52), (120, 56)):
        wch.note_sample('k', {'session': [ses, fut], 'weekly': [10, fut]}, 1000 + dt)
    check(abs(wch.rates('k').get('session', 0) * 60 - 4.0) < 1e-6 and 'weekly' not in wch.rates('k'),
          'burn rate = 4%/min over the last minute (faster than the 3%/min average) · unused weekly absent')
    wch.note_sample('k', {'session': [5, fut], 'weekly': [10, fut]}, 1180)
    check('session' not in wch.rates('k'), 'values from before a reset (used % went down) are ignored')

    print('S32 cs keep — runs inside tmux · survives a closed window (SIGHUP) · re-attaches · q ends it')
    tm = shutil.which('tmux')
    if not tm:
        print('  (tmux not installed — skipped)')
    else:
        tdir = tempfile.mkdtemp(prefix='cs-tmux-')
        kenv = {k: v for k, v in aenv.items() if k != 'TMUX'}
        kenv['TMUX_TMPDIR'] = tdir  # a tmux server just for this test

        def tmux(*a):
            return subprocess.run([tm, *a], env=kenv, capture_output=True, text=True, timeout=10)

        def until(pred, timeout=20):
            deadline = time.time() + timeout
            while time.time() < deadline:
                if pred():
                    return True
                time.sleep(0.2)
            return False

        k1 = Tui(kenv, args=['keep'])
        shown = until(lambda: 'Claude accounts · remaining usage' in tmux('capture-pane', '-p', '-t', 'cs').stdout)
        check(shown, 'cs keep → screen inside tmux session cs')
        k1.p.send_signal(signal.SIGHUP)  # like a dropped SSH session or a closed window
        k1.finish(10)
        time.sleep(1)
        check(tmux('has-session', '-t', 'cs').returncode == 0
              and 'Claude accounts · remaining usage' in tmux('capture-pane', '-p', '-t', 'cs').stdout,
              'cs keeps running inside tmux after the window closed')
        k2 = Tui(kenv, args=['keep'])
        check(until(lambda: tmux('list-clients', '-t', 'cs').stdout.strip() != ''), 'cs keep again → attached to that screen')
        tmux('send-keys', '-t', 'cs', 'q')
        check(until(lambda: tmux('has-session', '-t', 'cs').returncode != 0), 'q → cs ends → tmux session ends')
        k2.finish(10)
        tmux('kill-server')
        shutil.rmtree(tdir, ignore_errors=True)
        outputs.extend(x.raw.decode('utf-8', 'replace') for x in (k1, k2))

    if STORE == 'keychain':
        rt_now = lambda: live(home)['refreshToken']  # noqa: E731
        p = run('jay')
        check(p.returncode == 0, 'start on jay')

        print('K1 keychain + a leftover .credentials.json — the keychain wins · a switch rewrites the file too (mtime bumped)')
        with open(cred_file, 'w') as f:
            f.write(json.dumps({'claudeAiOauth': dict(vault(home, C)['claudeAiOauth'])}, indent=2) + '\n')  # dean's token in the file
        os.chmod(cred_file, 0o600)
        old = time.time() - 600
        os.utime(cred_file, (old, old))
        p = run('ls')
        print(p.stdout)
        check(re.search(r'▶\s+\d+\s+jay\s', p.stdout) is not None, '▶ = jay from the keychain, not dean from the file')
        p = run('dean')
        print(p.stdout + p.stderr)
        check(p.returncode == 0 and rt_now() == rt_dean(), 'switched to dean (keychain)')
        check(jload(cred_file)['claudeAiOauth']['refreshToken'] == rt_dean() and os.stat(cred_file).st_mtime > old + 1,
              'the file holds dean too · its mtime was bumped (a running CLI watches it)')
        raw = open(cred_file).read()
        check('\n  "' in raw and raw.endswith('\n'), 'the file keeps its own formatting (indent 2 · trailing newline)')
        check('within about 30 seconds' in p.stdout, 'switch message: running sessions follow within about 30 seconds')
        os.unlink(cred_file)

        print('K2 keychain empty but the file holds a login (the CLI fallback) — cs reads the file · a switch fills the keychain and the file')
        cred_delete(home)
        with open(cred_file, 'w') as f:
            f.write(json.dumps({'claudeAiOauth': dict(vault(home, C)['claudeAiOauth'])}, separators=(',', ':')))
        os.chmod(cred_file, 0o600)
        p = run('ls')
        print(p.stdout)
        check(re.search(r'▶\s+\d+\s+dean\s', p.stdout) is not None and 'current login' in p.stdout, '▶ = dean from the file')
        p = run('jay')
        check(p.returncode == 0 and rt_now() == rt_jay() and jload(cred_file)['claudeAiOauth']['refreshToken'] == rt_jay(),
              'keychain = jay · file = jay')
        os.unlink(cred_file)
        check(rt_now() == rt_jay(), 'the keychain alone still says jay')

        print('K3 a credentials object with extra keys and a long payload — extra keys kept · long items go as arguments')
        cred = cred_read(home)
        cred['_cs_test_pad'] = 'x' * 2500  # hex-encoded this is longer than the security -i line limit (4032)
        cred_write(home, cred)
        p = run('dean')
        item = cred_read(home)
        check(p.returncode == 0 and item['claudeAiOauth']['refreshToken'] == rt_dean() and item.get('_cs_test_pad') == 'x' * 2500,
              'switched · the extra key survived')
        if KC_DB:
            check(jload(KC_DB).get('last_write_via') == 'argv', 'the long item was written through arguments')
        item.pop('_cs_test_pad')
        cred_write(home, item)
        p = run('jay')
        check(p.returncode == 0 and rt_now() == rt_jay(), 'switched back')
        if KC_DB:
            check(jload(KC_DB).get('last_write_via') == 'stdin', 'a short item goes through security -i')

        if KC_DB:
            print('K4 locked keychain (security exits 36) — clear message · nothing changed · a missing security tool is reported')
            open(KC_DB + '.locked', 'w').close()
            p = run('dean')
            print(p.stderr)
            check(p.returncode == 1 and 'keychain is locked' in p.stderr and 'unlock-keychain' in p.stderr, 'cs dean → locked message')
            p = run('ls')
            check(p.returncode == 1 and 'keychain is locked' in p.stderr, 'cs ls → locked message')
            os.unlink(KC_DB + '.locked')
            check(rt_now() == rt_jay(), 'login unchanged')
            p = subprocess.run([sys.executable, '-I', CS, 'ls'], env=dict(env, CS_SECURITY_BIN='/nonexistent/security'),
                               capture_output=True, text=True, timeout=60)
            outputs.append(p.stdout + p.stderr)
            check(p.returncode == 1 and 'was not found' in p.stderr, 'missing security tool → message')

    print('S34 cs rm — the login in use is refused · asks first (no terminal → needs -y) · moves the file to removed/ · unknown name')
    acc_dir = os.path.join(home, '.claude-accounts', 'accounts')
    rm_dir = os.path.join(home, '.claude-accounts', 'removed')
    p = run('dean')
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_dean(), 'on dean')
    p = run('rm', 'dean')
    check(p.returncode == 1 and 'login in use right now' in p.stderr and 'cs rm dean' in p.stderr
          and os.path.exists(os.path.join(acc_dir, C + '.json')), 'cs rm dean (in use) → refused · file stays')
    p = run('rm')
    check(p.returncode == 1 and 'usage: cs rm' in p.stderr, 'cs rm alone → usage')
    p = run('rm', 'nobody')
    check(p.returncode == 1 and 'no account matches' in p.stderr, 'unknown name → message')
    p = run('rm', 'joe')
    check(p.returncode == 1 and 'cs rm -y joe' in p.stderr and os.path.exists(os.path.join(acc_dir, B + '.json')),
          'no terminal, no -y → nothing removed · tells how')
    dup = os.path.join(acc_dir, B + '--old.json')
    old = vault(home, B)
    old['savedAt'] = 1
    json.dump(old, open(dup, 'w'))  # an older duplicate of joe must go too, or it would bring joe back
    p = run('rm', '-y', 'joe')
    print(p.stdout)
    moved = sorted(os.listdir(rm_dir)) if os.path.isdir(rm_dir) else []
    check(p.returncode == 0 and 'removed joe' in p.stdout and not vault_files(home, B) and len(moved) == 2
          and all(f.startswith(B) for f in moved), f'cs rm -y joe → both joe files moved to removed/ ({moved})')
    check(oct(os.stat(rm_dir).st_mode & 0o777) == '0o700', 'removed/ is 0700')
    p = run('ls')
    check(p.returncode == 0 and table_rows(p.stdout) and not any(' joe ' in ln for ln in p.stdout.split('\n')),
          'cs ls → joe gone')
    check(live(home)['refreshToken'] == rt_dean(), 'login in use untouched')
    os.replace(os.path.join(rm_dir, next(f for f in moved if '--old' not in f)), os.path.join(acc_dir, B + '.json'))
    p = run('ls')
    check(any(' joe ' in ln for ln in p.stdout.split('\n')), 'moving the file back restores joe')

    print('S35 cs rm alone in a terminal — arrow-key picker · the account in use cannot be chosen · q cancels · Enter → y/N → removed')

    def picker_rows(f):  # → [(cursor?, number, label, in use?)]
        return [(m.group(1) == '❯', int(m.group(2)), m.group(3), 'in use' in ln)
                for ln in f.split('\n') for m in [re.match(r'^([❯ ]) +(\d+)  (\S+)', ln)] if m]

    def cursor_label(f):
        return next((r[2] for r in picker_rows(f) if r[0]), None)

    t = Tui(tenv, args=('rm',))
    tuis.append(t)
    f = t.wait(lambda f: 'Remove which account?' in f and picker_rows(f)) or ''
    print(f)
    rows = picker_rows(f)
    check(len(rows) == 4 and any(r[2] == 'dean' and r[3] for r in rows), f'picker lists 4 accounts · dean marked in use ({rows})')
    check(cursor_label(f) not in (None, 'dean'), f'cursor starts on an account that is not in use ({cursor_label(f)})')
    seen = {cursor_label(f)}
    for _ in range(4):
        t.send('\x1b[B')
        f = t.wait(lambda f2: picker_rows(f2), 5) or ''
        t.idle(0.3)
        f = t.frame()
        seen.add(cursor_label(f))
    check('dean' not in seen and len(seen) == 3, f'↓ skips the account in use ({sorted(seen)})')
    dean_n = next(r[1] for r in picker_rows(f) if r[2] == 'dean')
    t.send(str(dean_n))
    t.idle(0.3)
    t.send('\r')
    f = t.wait(lambda f: 'is in use — switch to another account first' in f, 5) or ''
    check(bool(f), 'digit onto dean + Enter → in use message · stays in the picker')
    t.send('q')
    rc, raw = t.finish()
    check(rc == 0 and 'nothing removed' in strip_ansi(raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw)
          and vault_files(home, B), 'q → nothing removed · joe still stored')
    t = Tui(tenv, args=('rm',))
    tuis.append(t)
    f = t.wait(lambda f: picker_rows(f)) or ''
    joe_n = next(r[1] for r in picker_rows(f) if r[2] == 'joe')
    t.send(str(joe_n))
    f = t.wait(lambda f: cursor_label(f) == 'joe', 5) or ''
    check(bool(f), 'digit → cursor on joe')
    t.send('\r')
    deadline = time.time() + 10
    while time.time() < deadline and b'(y/N)' not in t.raw:
        t.pump(0.1)
    check(b'Remove joe (first.joe@example.com' in t.raw, 'Enter → asks Remove joe … (y/N)')
    t.send('y\r')
    rc, raw = t.finish()
    text = strip_ansi(raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw)
    check(rc == 0 and 'removed joe' in text and not vault_files(home, B), 'y → joe removed')
    check(live(home)['refreshToken'] == rt_dean(), 'login in use untouched')

    print('S36 codex row — the ChatGPT/Codex limits OpenClaw reports · under the Total, without a number · a failed lookup keeps the last value')
    oc_dir = os.path.join(home, 'openclaw')
    os.makedirs(oc_dir)
    oc_bin, oc_mode, oc_calls = (os.path.join(oc_dir, n) for n in ('openclaw', 'mode.json', 'calls'))
    with open(oc_bin, 'w') as f:
        f.write(f"""#!{sys.executable}
import json, os, sys, time
with open({oc_calls!r}, 'a') as f:
    f.write(json.dumps([os.getpid(), sys.argv[1:]]) + chr(10))
m = json.load(open({oc_mode!r}))
time.sleep(m['sleep'])
sys.stdout.write(m['out'])
sys.exit(m['rc'])
""")
    os.chmod(oc_bin, 0o755)
    store = os.path.join(home, '.claude-accounts', 'codex.json')
    cenv = dict(env, CS_OPENCLAW_BIN=oc_bin, CS_OPENCLAW_WAIT='3')
    reset_at = (int(time.time()) // 60 + 6 * 1440 + 14 * 60) * 60 + 36  # 6d 14h from now, 36 seconds past the minute

    def login(pid, status='ok', typ='oauth'):
        return {'profileId': pid, 'type': typ, 'status': status, 'source': 'saved'}

    def openai(used=3, logins=(), order=None, **usage):
        """The openai part of a models.authStatus reply, as OpenClaw 2026.12 sends it (a Pro 100 plan has a weekly window only)."""
        p = {'provider': 'openai', 'authProvider': 'openai', 'displayName': 'OpenAI', 'status': 'ok',
             'profiles': list(logins) or [login('openai:account-1', 'expired'), login('openai:me@example.com')],
             'profileOrder': ['openai:me@example.com'] if order is None else order,
             'usage': {'providerId': 'openai', 'windows': [{'label': '168h', 'usedPercent': used, 'resetAt': reset_at * 1000}],
                       'plan': 'prolite', 'billing': [{'type': 'balance', 'amount': 0, 'unit': 'credits'}]}}
        p['usage'].update(usage)
        return p

    def says(*providers, out=None, rc=0, sleep=0):
        if out is None:
            other = {'provider': 'lmstudio', 'status': 'static', 'profiles': [login('lmstudio:default', 'static', 'api_key')]}
            out = json.dumps({'ts': 1, 'providers': [other, *providers], 'usageRefreshAt': 2}, indent=2) + '\n'
        with open(oc_mode + '.tmp', 'w') as f:
            json.dump({'out': out, 'rc': rc, 'sleep': sleep}, f)
        os.replace(oc_mode + '.tmp', oc_mode)

    def oc_log():
        try:
            with open(oc_calls) as f:
                return [json.loads(ln) for ln in f]
        except FileNotFoundError:
            return []

    def gone(pid, timeout=3):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.05)
        return False

    def crun(*args, **extra):
        p = subprocess.run([sys.executable, '-I', CS, *args], env=dict(cenv, **extra), capture_output=True, text=True, timeout=60)
        outputs.append(p.stdout + p.stderr)
        return p

    def codex_line(out):
        return next((ln for ln in out.split('\n') if re.match(r'^[❯ ]?\s*codex(\s|$)', ln)), None)

    S.usage.update({A: (5, 60, 62), (C, OC): (10, 20, 30), (A, ORG_T): (25, 50, None)})
    plain = run('ls')
    says(openai())
    p = crun('ls')
    print(p.stdout)
    lines = p.stdout.split('\n')
    row = codex_line(p.stdout) or ''
    at = datetime.datetime.fromtimestamp(reset_at)
    check(p.returncode == 0 and re.search(r'^ +codex +Pro 100 +97% +in 6d 1[34]h +\(' + at.strftime('%a %H:%M') + r'\) +- +- +via OpenClaw · me@example\.com$', row) is not None,
          f'codex · Pro 100 · 97% · reset {at:%a %H:%M} (seconds dropped) · no 5-hour window · which account ({row.strip()})')
    tot = next(i for i, ln in enumerate(lines) if ln.strip().startswith('Total'))
    check(lines[tot + 1] == row and lines[tot].split() == next(ln for ln in plain.stdout.split('\n') if ln.strip().startswith('Total')).split(),
          'it sits under the Total row · the Claude total does not change')
    check([r[:2] for r in table_rows(p.stdout)] == [r[:2] for r in table_rows(plain.stdout)], 'no row number — the Claude rows keep theirs')
    check([a for _, a in oc_log()] == [['gateway', 'call', 'models.authStatus', '--json', '--timeout', '3000', '--params', '{"refreshUsage":true}']],
          'one openclaw call: models.authStatus with refreshUsage')
    d = jload(store)
    check(oct(os.stat(store).st_mode & 0o777) == '0o600' and set(d) == {'account', 'logins', 'plan', 'usage', 'credits', 'at'},
          f'the last value is kept in codex.json (600) — no tokens in it ({sorted(d)})')
    says(out=json.dumps({'ok': False, 'error': {'type': 'gateway_transport_error', 'kind': 'timeout', 'message': 'gateway timeout after 3000ms'}}), rc=1)
    p = crun('ls')
    row = codex_line(p.stdout) or ''
    check(p.returncode == 0 and ' 97% ' in row and row.endswith('(0m old · OpenClaw gateway not reachable)') and len(table_rows(p.stdout)) == 3,
          f'gateway down → last value with its age · the accounts are unaffected ({row.strip()})')
    says(out=json.dumps({'ok': False, 'error': {'type': 'gateway_request_error', 'message': 'Provider usage refresh failed for openai. Try again later.'}}), rc=1)
    check('(0m old · OpenClaw: Provider usage refresh failed for openai. Try again later.)' in (codex_line(crun('ls').stdout) or ''), 'refused request → its message')
    says(out='openclaw: command moved\n')
    check('(0m old · no usable answer from OpenClaw)' in (codex_line(crun('ls').stdout) or ''), 'output without JSON → last value')
    says(openai(50), sleep=60)
    t0 = time.time()
    p = crun('ls', CS_OPENCLAW_WAIT='1')
    took = time.time() - t0
    check('97%' in (codex_line(p.stdout) or '') and '(0m old · OpenClaw did not answer)' in p.stdout and took < 8, f'a hanging openclaw → last value after a short wait ({took:.1f}s)')
    check(gone(oc_log()[-1][0]), 'the hanging openclaw process was ended')
    check('97%' in (codex_line(crun('ls', CS_OPENCLAW_BIN=oc_bin + '-missing').stdout) or ''), 'an openclaw that does not start → last value')
    n = len(oc_log())
    p = crun('ls', CS_OPENCLAW_BIN='off')
    check(codex_line(p.stdout) is None and len(oc_log()) == n and p.stdout.split('\n')[2:] == plain.stdout.split('\n')[2:],
          'CS_OPENCLAW_BIN=off → nothing is asked, the table is the one without OpenClaw')
    two = [login('openai:me@example.com'), login('openai:work@example.com')]
    says(openai(logins=two, order=[x['profileId'] for x in two], plan='plus', billing=[{'type': 'balance', 'amount': 1250, 'unit': 'credits'}],
                windows=[{'label': '5h', 'usedPercent': 80, 'resetAt': (int(time.time()) + 7200) * 1000}, {'label': 'Week', 'usedPercent': 45, 'resetAt': reset_at * 1000},
                         {'label': 'Day', 'usedPercent': 60}]))
    p = crun('ls')
    print(codex_line(p.stdout))
    check(re.search(r'codex +Plus +55% +in 6d 1[34]h +\(\w{3} \d\d:\d\d\) +20% +\(\d\d:\d\d\) +- +via OpenClaw · the account it uses next \(of 2\) · Day window 40% left · 1,250 credits$',
                    codex_line(p.stdout) or '') is not None, '5-hour + weekly windows in their columns · two logins → no guess which one · other window · credits')
    says(openai(usage=None, logins=[login('openai:me@example.com', 'expired')], windows=[], billing=[]))
    check('login expired — sign in again in OpenClaw' in (codex_line(crun('ls').stdout) or ''), 'expired login → says so')
    says(openai(windows=[], billing=[]))
    check('OpenClaw reports no usage for this login' in (codex_line(crun('ls').stdout) or ''), 'signed in but no usage → says so')
    p = crun('codex')
    check(p.returncode == 1 and 'codex is only shown, not switched' in p.stderr and live(home)['refreshToken'] == rt_dean(), 'cs codex → explains, switches nothing')
    says({'provider': 'openai', 'status': 'static', 'profiles': [login('openai:key', 'static', 'api_key')]})
    p = crun('ls')
    check(codex_line(p.stdout) is None and not os.path.exists(store), 'only an API key in OpenClaw → no row · the kept value is dropped')
    says(out='{}')
    check(codex_line(crun('ls').stdout) is None, 'nothing from OpenAI at all → no row')
    says(out='', rc=1)
    check(codex_line(crun('ls').stdout) is None, 'lookup fails and nothing is known yet → no row')
    check([m.codex_reply({'providers': [openai(plan=x)]})['snap']['plan'] for x in ('prolite', 'pro', 'promax', 'some_new_plan')]
          == ['Pro 100', 'Pro 200', 'Pro 500', 'some new plan'], 'plan names as Codex shows them · an unknown one as it comes')

    print('S37 codex row on the live screen — own thread: a hanging gateway holds up neither switching nor quitting · r asks again · never selectable')
    says(openai())
    lenv = dict(tenv, CS_OPENCLAW_BIN=oc_bin, CS_IDLE_INTERVAL='300')
    t = Tui(lenv, cols=170)
    tuis.append(t)
    f = t.wait(lambda f: len(screen_rows(f)) == 3 and 'via OpenClaw' in f) or ''
    print(f)
    row = codex_line(f) or ''
    check(re.search(r'codex +Pro 100 +97% .* now +via OpenClaw · me@example\.com$', row) is not None, f'row with its age in the Fetched column ({row.strip()})')
    last = screen_rows(f)[-1][3]
    t.send('\x1b[F\x1b[B\x1b[B')  # End, then ↓ ↓
    f = t.wait(lambda f: screen_rows(f) and screen_rows(f)[-1][0], 5) or ''
    check(bool(f) and [r[3] for r in screen_rows(f) if r[0]] == [last] and (codex_line(f) or '').startswith(' '), f'End · ↓ stops at the last account ({last}) — the cursor never reaches codex')
    n = len(oc_log())
    t.idle(1.5)
    check(len(oc_log()) == n, 'asked as rarely as an idle account is')
    t.resize(140)
    f = t.wait(lambda f: (codex_line(f) or '').endswith('via OpenClaw'), 5) or ''
    check(bool(f) and dwidth(codex_line(f)) <= 140, '140 columns: the remark is shortened instead of wrapping')
    t.resize(125)
    f = t.wait(lambda f: 'Fetched' in f and (codex_line(f) or '').endswith('ago') or (codex_line(f) or '').endswith('now'), 5) or ''
    check(bool(f) and dwidth(codex_line(f)) <= 125, '125 columns: no remark · the columns stay')
    t.resize(170)
    says(openai(41))
    t.send('r')
    f = t.wait(lambda f: ' 59% ' in (codex_line(f) or ''), 8) or ''
    check(bool(f) and len(oc_log()) == n + 1, 'r → asks again right away (59%)')
    says(openai(50), sleep=60)
    t.send('r')
    deadline = time.time() + 8
    while len(oc_log()) < n + 2 and time.time() < deadline:
        t.pump(0.1)
    hung = oc_log()[-1][0]
    jay_n = next(r[2] for r in screen_rows(t.frame()) if r[3] == 'jay')
    t0 = time.time()
    t.send(jay_n + '\r')
    f = t.wait(lambda f: '✓ switched to jay' in f, 8) or ''
    check(bool(f) and live(home)['refreshToken'] == rt_jay() and ' 59% ' in (codex_line(f) or ''), f'switching works while openclaw hangs ({time.time() - t0:.1f}s) · the last value stays')
    t0 = time.time()
    t.send('q')
    rc, raw = t.finish()
    took = time.time() - t0
    tail = strip_ansi(raw[raw.rfind('\x1b[?1049l'):])
    check(rc == 0 and took < 5 and gone(hung), f'q quits at once ({took:.1f}s) and ends the hanging openclaw process')
    check(' 59% ' in (codex_line(tail) or ''), 'the table left on the normal screen has the row too')
    says(openai())
    t = Tui(lenv, cols=80)
    tuis.append(t)
    f = t.wait(lambda f: len(screen_rows(f)) == 3 and ' 97% ' in (codex_line(f) or '')) or ''
    print(f)
    row = codex_line(f) or ''
    check(bool(row) and 'via' not in row and dwidth(row) <= 80 and row.rstrip().endswith('-'), f'80 columns: the same columns, no remark ({row.strip()})')
    says(openai(), sleep=60)
    n = len(oc_log())
    t.send('r')
    deadline = time.time() + 8
    while len(oc_log()) < n + 1 and time.time() < deadline:
        t.pump(0.1)
    hung = oc_log()[-1][0]
    os.kill(t.p.pid, signal.SIGHUP)
    t.finish()
    check(gone(hung), 'the terminal goes away (SIGHUP) → the openclaw process is ended as well')
    check(not any(os.path.exists(x) for x in locks), 'no locks left')

    print('S44 cs worker — no terminal: keeps usage fresh · runs auto-switch · shares lookups with a screen · leaves when its stdin closes')

    class Worker:
        """cs worker the way the OpenClaw plugin starts it: pipes instead of a terminal."""

        def __init__(self, stdin=subprocess.PIPE, **extra):
            self.p = subprocess.Popen([sys.executable, '-I', CS, 'worker'], env=dict(aenv, **extra), stdin=stdin,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            self.lines = []
            self.reader = threading.Thread(target=lambda: self.lines.extend(ln.rstrip('\n') for ln in self.p.stdout), daemon=True)
            self.reader.start()

        def said(self, text):
            return any(text in ln for ln in list(self.lines))

        def end(self, how, timeout=10):
            """→ (exit code, seconds it took)"""
            t0 = time.time()
            how()
            try:
                self.p.wait(timeout)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
                return 'still running', time.time() - t0
            self.reader.join(5)
            outputs.append('\n'.join(self.lines))
            return self.p.returncode, time.time() - t0

    def soon(pred, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if pred():
                return True
            time.sleep(0.1)
        return False

    S.extra.clear()
    S.resets = {(A, ORG_T): (3600, 5 * 86400), (A, 'o-' + A): (2 * 3600, 30 * 3600), (C, OC): (4 * 3600, 3 * 86400)}
    S.usage.update({A: (5, 60, 62), (C, OC): (10, 20, 30), (A, ORG_T): (25, 40, None)})
    check(live(home)['refreshToken'] == rt_jay() and 'Auto-switch off' in run('auto', 'off').stdout, 'start: on jay · auto-switch off')
    bg = Worker()
    check(soon(lambda: bg.said('cs worker started (pid ')), 'says that it started')
    S.usage[A] = (7, 60, 62)
    S.usage[(C, OC)] = (12, 20, 30)
    check(soon(lambda: vault(home, A)['lastUsage']['session'][0] == 7 and vault(home, C)['lastUsage']['session'][0] == 12),
          'keeps the stored usage of the current and of idle accounts fresh')
    at2, rt2 = S.issue(A)
    write_cred_only(home, at2, rt2)
    check(soon(lambda: vault(home, A)['claudeAiOauth']['refreshToken'] == rt2), 'claude renews its token → stored without anyone opening cs')
    S.usage[A] = (99, 60, 62)
    time.sleep(3)
    check(live(home)['refreshToken'] == rt2, 'auto-switch off → stays even at 1%')
    run('auto', 'on')
    check(soon(lambda: live(home)['refreshToken'] == rt_dean()), 'cs auto on → moves to dean')
    p = run('auto')
    check(f'the background worker (pid {bg.p.pid} · worker) is in charge' in p.stdout, f'cs auto → the background worker is in charge ({p.stdout.strip()})')
    check(soon(lambda: bg.said('auto-switch: jay → dean (jay 5-hour 1% left)')) and any('jay → dean (jay 5-hour 1% left)' in ln for ln in auto_log()[-2:]),
          'the move is printed and in the log file')
    t = atui()
    f = t.wait(lambda f: 'the background worker is in charge (this one only watches)' in f, 20) or ''
    check(bool(f), 'a live screen next to it only watches')
    t.send('q')
    t.finish()
    outputs.append(t.raw.decode('utf-8', 'replace'))
    S.limited[(C, OC)] = 1
    check(soon(lambda: bg.said('dean: rate limited')), 'a failing lookup is reported')
    n = len(bg.lines)
    time.sleep(3)
    check(len(bg.lines) == n, 'and not repeated while it keeps failing')
    S.limited.clear()
    rc, took = bg.end(bg.p.stdin.close)
    check(rc == 0 and took < 5, f'stdin closes (the Gateway is gone) → it leaves ({rc} · {took:.1f}s)')
    check('no live cs screen or worker is running' in run('auto').stdout, 'auto.lock is free again')
    run('auto', 'off')

    slow = {'CS_INTERVAL': '2', 'CS_IDLE_INTERVAL': '4'}
    bg = Worker(**slow)
    t = Tui(dict(aenv, **slow))
    tuis.append(t)
    check(bool(t.wait(lambda f: len(screen_rows(f)) == 3, 20)), 'a screen and a worker side by side')
    t.idle(3)
    calls, t0 = dict(S.usage_calls), time.time()
    t.idle(12)
    took = time.time() - t0
    made = {who: S.usage_calls.get(who, 0) - calls.get(who, 0) for who in ((C, OC), (A, 'o-' + A), (A, ORG_T))}
    check(took / 2 * 0.5 <= made[(C, OC)] <= took / 2 * 1.35 and made[(A, 'o-' + A)] <= took / 4 * 1.35 + 1,
          f'they share their lookups: in {took:.0f}s {made[(C, OC)]} for the current account, {made[(A, "o-" + A)]} and {made[(A, ORG_T)]} for idle ones (each alone: {took / 2:.0f} and {took / 4:.0f})')
    n = S.usage_calls[(C, OC)]
    t.send('r')
    t.idle(0.8)
    check(S.usage_calls[(C, OC)] > n, 'r on the screen still asks right away')
    t.send('q')
    t.finish()
    outputs.append(t.raw.decode('utf-8', 'replace'))
    rc, took = bg.end(lambda: bg.p.send_signal(signal.SIGTERM))
    check(rc == 0 and took < 5, f'SIGTERM → it leaves ({rc} · {took:.1f}s)')

    path, je = vault_find(home, A, 'o-' + A)
    before = je['claudeAiOauth']['refreshToken']
    je['claudeAiOauth']['expiresAt'] = 1  # idle jay must be renewed at the next lookup
    json.dump(je, open(path, 'w'))
    S.token_delay = 2
    n = S.refresh_calls
    bg = Worker()
    check(soon(lambda: S.refresh_calls > n), 'an idle login is being renewed …')
    rc, took = bg.end(bg.p.stdin.close)
    S.token_delay = 0
    after = jload(path)['claudeAiOauth']['refreshToken']
    check(rc == 0 and after != before and after in S.rt and took > 1, f'… stopping waits until the renewed token is stored ({took:.1f}s)')

    bg = Worker(stdin=subprocess.DEVNULL)
    check(soon(lambda: bg.said('started')) and not soon(lambda: bg.p.poll() is not None, 2), 'run as a service (stdin is /dev/null) → it stays')
    rc, _ = bg.end(lambda: bg.p.send_signal(signal.SIGINT))
    check(rc == 0, 'Ctrl-C → it leaves')

    class Jobs:
        def __init__(self):
            self.jobs = self
            self.got = []

        def put(self, job):
            self.got.append(job)

    wch, jobs = m.Watch(), Jobs()
    wch.schedule(jobs, 1000)
    wch.inflight, wch.loaded = 0, True  # the first look found no account at all
    wch.schedule(jobs, 1001)
    due = wch.next_event()
    wch.schedule(jobs, due)
    check(jobs.got == [('fetch', None)] * 2 and due == 1000 + m.LIVE_EVERY, 'nothing stored yet → looks again once per interval, so a first login is found')
    S.usage[A] = (5, 60, 62)
    check(run('jay').returncode == 0 and live(home)['refreshToken'] == rt_jay(), 'back on jay')
    check(not any(os.path.exists(x) for x in locks), 'no locks left')

    print('S38 cs add-token — token piped in · stored as a token account (600) · never echoed · one probe · plan · same Claude account '
          'warned · a bad token refused · name checks · hidden prompt in a terminal')
    S.t0 = time.time()
    S.tusage = {'acct1': (30, 60), 'acct2': (None, 20)}  # acct2: no 5-hour window running
    S.tresets = {'acct1': (2 * 3600, 2 * 86400), 'acct2': (3 * 3600, 4 * 86400)}
    tok1, tok2, tok3 = S.issue_token('acct1'), S.issue_token('acct2'), S.issue_token('acct1')  # tok3: a second token of acct1
    bad = 'sk-ant-oat01-' + secrets.token_hex(20)
    S.issued.append(bad)

    def trow(out, name):  # a table row by label (row() was reused for a string in S36)
        return next((ln for ln in out.split('\n') if re.match(r'^[▶ ]\s+\d+\s+' + re.escape(name) + r'\s', ln)), '')

    def tfile(name):
        return os.path.join(acc_dir, f'token-{name}.json')

    def run_in(text, *args, **extra):
        p = subprocess.run([sys.executable, '-I', CS, *args], env=dict(env, **extra), input=text,
                           capture_output=True, text=True, timeout=60)
        outputs.append(p.stdout + p.stderr)
        return p

    p = run_in(tok1 + '\n', 'add-token', 't1')
    print(p.stdout + p.stderr)
    e1 = jload(tfile('t1')) if os.path.exists(tfile('t1')) else {}
    o1 = e1.get('claudeAiOauth') or {}
    check(p.returncode == 0 and '✓ stored t1 (Max 20x · token)' in p.stdout, 'cs add-token t1 → stored as Max 20x (the default plan)')
    check(e1.get('kind') == 'token' and e1.get('name') == 't1' and 'email' not in e1 and o1.get('accessToken') == tok1
          and 'refreshToken' in o1 and o1['refreshToken'] is None and o1.get('scopes') == ['user:inference']
          and o1.get('subscriptionType') == 'max' and o1.get('rateLimitTier') == 'default_claude_max_20x'
          and 359 * 86400000 < o1.get('expiresAt', 0) - time.time() * 1000 < 361 * 86400000,
          'vault entry: kind token · name · the token with refreshToken null · user:inference · expires in 360 days')
    check(oct(os.stat(tfile('t1')).st_mode & 0o777) == '0o600', 'token file is 600')
    check(tok1 not in p.stdout + p.stderr, 'the token is not echoed')
    check(S.probes.get(tok1) == 1 and 'weekly 40%' in p.stdout and '5-hour 70%' in p.stdout,
          'one probe · its limits shown (weekly 40% · 5-hour 70% left)')
    p = run_in(f'Your OAuth token (valid for 1 year):\n\n{tok2}\n\nStore this token securely.\n', 'add-token', 't2', 'Max 5x')
    o2 = jload(tfile('t2'))['claudeAiOauth'] if os.path.exists(tfile('t2')) else {}
    check(p.returncode == 0 and o2.get('accessToken') == tok2 and o2.get('rateLimitTier') == 'default_claude_max_5x'
          and '✓ stored t2 (Max 5x · token)' in p.stdout, 'the token is taken out of the text around it · plan Max 5x')
    check('probably the same Claude account' not in p.stdout, 'a token of another account → no warning')
    p = run_in(tok3, 'add-token', 't3')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and re.search(r'weekly reset \(\w{3} \d\d:\d\d\) is the same as t1 — probably the same Claude account',
                                          p.stdout) is not None,
          'a second token of the same account → stored with a warning (same weekly reset as t1)')
    n = len(os.listdir(acc_dir))
    p = run_in(bad, 'add-token', 'bad')
    check(p.returncode == 1 and 'not accepted (HTTP 401' in p.stderr and not os.path.exists(tfile('bad')) and len(os.listdir(acc_dir)) == n,
          'an unknown token → 401 → refused, nothing stored')
    for args, text, want, what in ((('add-token', 't9'), tok1, 'already stored as t1', 'the same token under another name'),
                                    (('add-token', 'jay'), tok2, 'already the name of a stored login', 'the name of a login'),
                                    (('add-token', '7'), tok2, 'cannot be an account name', 'a number as name'),
                                    (('add-token', 'share'), tok2, 'is a cs command', 'a command word as name'),
                                    (('add-token', 't5', 'Ultra'), tok2, 'unknown plan', 'an unknown plan'),
                                    (('add-token', 't5'), 'hello world', 'no token found', 'input without a token'),
                                    (('add-token',), tok2, 'usage: cs add-token', 'no name')):
        p = run_in(text, *args)
        check(p.returncode == 1 and want in p.stderr and len(os.listdir(acc_dir)) == n, f'{what} → refused ({want})')
    t = Tui(tenv, args=('add-token', 'tp'))
    tuis.append(t)
    deadline = time.time() + 15
    while time.time() < deadline and b'input is hidden' not in t.raw:
        t.pump(0.1)
    prompted = b'input is hidden' in t.raw
    t.send(bad + '\r')
    rc, raw = t.finish()
    outputs.append(raw)
    check(prompted and rc == 1 and bad not in raw and 'not accepted' in raw and len(os.listdir(acc_dir)) == n,
          'in a terminal: a hidden prompt — the typed token is not echoed (and is checked: 401)')
    tok4 = S.issue_token('acct3')
    S.tlimited['acct3'] = 60  # its probe answers 429 without any limits
    p = run_in(tok4, 'add-token', 't4')
    check(p.returncode == 0 and '✓ stored t4' in p.stdout and 'lastUsage' not in jload(tfile('t4')),
          'a token answered with a plain 429 is valid too — stored, without numbers')
    del S.tlimited['acct3']
    p = run('rm', '-y', 't4')
    check(p.returncode == 0 and not os.path.exists(tfile('t4')), 'cs rm -y t4')

    print('S39 token accounts in the table — limits from the probe headers · no per-model data · Left/Total · a fresh probe is reused')
    before = dict(S.probes)
    p = run('ls')
    print(p.stdout)
    r1, r2 = trow(p.stdout, 't1'), trow(p.stdout, 't2')
    check(re.search(r't1\s+Max 20x · token\s+40%\s+in [12]d.*\s40 / 100\s+70%\s+\(\d\d:\d\d\)\s+-$', r1) is not None,
          f't1: Max 20x · token · weekly 40% · 40/100 · 5-hour 70% with its reset · per-model column "-" ({r1.strip()})')
    check(re.search(r't2\s+Max 5x · token\s+80%\s+in [34]d.*\s23 / 29\s+100%\s+-$', r2) is not None,
          f't2: Max 5x · weekly 80% · 23/29 · 5-hour 100% (no window running) · "-" ({r2.strip()})')
    check(' 40% ' in trow(p.stdout, 't3') and 'Fable weekly' in p.stdout, 't3 (the same account) shows the same numbers · the Fable column stays for the logins')
    check(S.probes == before, 'the probes cs add-token made are reused — no new probe')
    for name in ('t1', 't2', 't3'):
        d = jload(tfile(name))
        d['lastUsageAt'] -= 20 * 60000
        json.dump(d, open(tfile(name), 'w'))
    S.tusage['acct1'] = (35, 62)
    S.textra.add('acct2')  # extra usage on: the probe says overage-status allowed
    before = dict(S.probes)
    p = run('ls')
    check({k: S.probes.get(k, 0) - before.get(k, 0) for k in (tok1, tok2, tok3)} == {tok1: 1, tok2: 1, tok3: 1}
          and ' 38% ' in trow(p.stdout, 't1'), 'probes older than CS_TOKEN_IDLE_INTERVAL → one new probe each (t1 now 38%)')
    check('⚠ extra usage' in trow(p.stdout, 't2') and '⚠ extra usage' not in trow(p.stdout, 't1'),
          'overage-status allowed → shown as extra usage (auto-switch never moves there by itself)')
    S.textra.discard('acct2')
    d = jload(tfile('t2'))
    d['lastUsageAt'] -= 5 * 60000
    json.dump(d, open(tfile('t2'), 'w'))
    before = dict(S.probes)
    p = run('ls')
    check(S.probes == before and '(probed 5m ago)' in trow(p.stdout, 't2'), 'a 5-minute-old probe is reused and says how old it is')

    print('S40 cs t1 — only claudeAiOauth is replaced · oauthAccount removed · backup first · recognised by its token · cs jay puts oauthAccount back')
    bdir = os.path.join(home, '.claude-accounts', 'backup')
    item = cred_read(home)
    item['mcpOAuth'] = {'srv|1': {'accessToken': 'mcp-x'}}  # another key the CLI keeps in the same item
    cred_write(home, item)
    check(live(home)['refreshToken'] == rt_jay(), 'on jay')
    p = run('t1')
    print(p.stdout + p.stderr)
    item = cred_read(home)
    check(p.returncode == 0 and '✓ switched to t1' in p.stdout and 'weekly 38%' in p.stdout, 'switched to t1 · its last probe shown')
    check(item['claudeAiOauth'] == jload(tfile('t1'))['claudeAiOauth'] and item['claudeAiOauth']['refreshToken'] is None
          and item.get('mcpOAuth') == {'srv|1': {'accessToken': 'mcp-x'}}, 'the item holds the token (refreshToken null) · its other key kept')
    cfg = jload(cfgp)
    check('oauthAccount' not in cfg and cfg.get('numStartups') == 7 and 'projects' in cfg, '.claude.json: oauthAccount removed · other keys kept')
    newest = sorted(os.listdir(bdir))[-1]
    check(jload(os.path.join(bdir, newest))['credentials']['claudeAiOauth']['refreshToken'] == rt_jay(), 'the outgoing jay login was backed up first')
    check(not any(os.path.exists(x) for x in locks), 'all locks released')
    p = run('ls')
    check(re.search(r'▶\s+\d+\s+t1\s', p.stdout) is not None and '▶ current login — every claude' in p.stdout,
          '▶ = t1, recognised by its token (verified)')
    p = run('t2')
    check(p.returncode == 0 and live(home)['accessToken'] == tok2 and 'oauthAccount' not in jload(cfgp), 'cs t2 — token account to token account')
    p = run('jay')
    cfg = jload(cfgp)
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_jay() and (cfg.get('oauthAccount') or {}).get('emailAddress') == A
          and cred_read(home).get('mcpOAuth') == {'srv|1': {'accessToken': 'mcp-x'}}, 'cs jay → jay\'s login · oauthAccount back · the other key kept')
    check(jload(tfile('t2'))['claudeAiOauth']['accessToken'] == tok2, 'the token account is unchanged in the vault')

    print('S41 token accounts are never refreshed or sent to /api/oauth/* · a revoked token shows as such · cs add-token replaces it')
    d = jload(tfile('t1'))
    d['claudeAiOauth']['expiresAt'] = int(time.time() * 1000) + 10 * 60000  # a normal login would be refreshed before the switch
    json.dump(d, open(tfile('t1'), 'w'))
    calls = S.refresh_calls
    p = run('t1')
    check(p.returncode == 0 and live(home)['accessToken'] == tok1 and S.refresh_calls == calls, 'cs t1 with expiresAt 10 minutes away → switched, no refresh')
    p = run('ls')
    check(p.returncode == 0 and S.refresh_calls == calls, 'cs ls while on t1 → no refresh')
    with S.lock:
        del S.tok[tok2]  # revoked
    d = jload(tfile('t2'))
    d['lastUsageAt'] -= 20 * 60000
    json.dump(d, open(tfile('t2'), 'w'))
    p = run('ls')
    check('token expired or revoked' in trow(p.stdout, 't2') and jload(tfile('t2')).get('dead'), 't2 revoked → shown as such · marked in the vault')
    p = run('t2')
    check(p.returncode == 1 and 'expired or was revoked' in p.stderr and 'cs add-token t2' in p.stderr and live(home)['accessToken'] == tok1,
          'cs t2 → refused · login unchanged')
    with S.lock:
        S.tok[tok2] = 'acct2'
    p = run_in(tok2, 'add-token', 't2', 'Max 5x')
    check(p.returncode == 0 and 'replaced the token of t2' in p.stdout and not jload(tfile('t2')).get('dead'), 'cs add-token t2 again → replaced · no longer marked')
    S.tusage['acct2'] = (None, 100)  # t2's weekly limit used up — its probe answers 429, with the limits
    d = jload(tfile('t2'))
    d['lastUsageAt'] -= 20 * 60000
    json.dump(d, open(tfile('t2'), 'w'))
    p = run('ls')
    check(re.search(r't2\s+Max 5x · token\s+0%\s', trow(p.stdout, 't2')) is not None and 'rate limited' not in trow(p.stdout, 't2'),
          f'a token account at its limit (429 with the headers) is still a reading: 0% left ({trow(p.stdout, "t2").strip()})')
    S.tusage['acct2'] = (None, 20)
    d = jload(tfile('t2'))
    d['lastUsageAt'] -= 20 * 60000
    json.dump(d, open(tfile('t2'), 'w'))
    toks = {tok1, tok2, tok3}
    check(not toks & set(S.oauth_bearers) and S.oauth_bearers, f'no token account ever reached /api/oauth/* ({len(S.oauth_bearers)} calls, all by logins)')
    check(all(S.refresh_posts), 'no refresh was ever tried without a refresh token')

    print('S42 auto-switch between token accounts — leaves a draining one at the floor · moves back to the first in line · probes spaced '
          'by CS_TOKEN_INTERVAL / CS_TOKEN_IDLE_INTERVAL · CS_SHARE_CMD runs after each move · cs rm of a token account')
    p = run('rm', '-y', 't3')
    check(p.returncode == 0 and 'removed t3 (setup-token · Max 20x)' in p.stdout and not os.path.exists(tfile('t3'))
          and any(f.startswith('token-t3') for f in os.listdir(rm_dir)), 'cs rm -y t3 → its file moved to removed/')
    p = run('rm', '-y', 't1')
    check(p.returncode == 1 and 'login in use' in p.stderr and os.path.exists(tfile('t1')), 'cs rm t1 (in use) → refused')
    hook_dir = os.path.join(home, 'hook')
    os.makedirs(hook_dir)
    hook, hook_mode, hook_log = (os.path.join(hook_dir, x) for x in ('share.py', 'mode.json', 'calls'))
    with open(hook, 'w') as f:
        f.write(f"""#!{sys.executable}
import json, os, sys, time
data = sys.stdin.read()
m = json.load(open({hook_mode!r}))
with open({hook_log!r}, 'a') as f:
    f.write(json.dumps({{'account': os.environ.get('CS_SHARE_ACCOUNT'), 'args': sys.argv[1:], 'stdin': json.loads(data), 'pid': os.getpid()}}) + chr(10))
time.sleep(m['sleep'])
if m['rc']:
    sys.stderr.write('keychain of lh-test is locked' + chr(10))
sys.exit(m['rc'])
""")
    os.chmod(hook, 0o755)

    def hook_says(rc=0, sleep=0):
        with open(hook_mode, 'w') as f:
            json.dump({'rc': rc, 'sleep': sleep}, f)

    def hook_calls():
        try:
            with open(hook_log) as f:
                return [json.loads(ln) for ln in f]
        except FileNotFoundError:
            return []

    hook_says()
    share_cmd = shlex.quote(hook) + ' --to lh-test'
    S.extra.update({'o-' + A: True, OC: True})  # the logins bill extra usage — auto-switch only moves between the token accounts
    S.tusage = {'acct1': (30, 60), 'acct2': (None, 20)}
    p = run('auto', 'on')
    xenv = dict(aenv, CS_TOKEN_INTERVAL='2', CS_TOKEN_IDLE_INTERVAL='6', CS_SHARE_CMD=share_cmd)
    t = Tui(xenv)
    tuis.append(t)
    f = t.wait(lambda f: len(screen_rows(f)) == 5 and 'Auto-switch on — t1 is first in line' in f and '→ t2' in f, 20) or ''
    print(f)
    check(bool(f) and 'token accounts 2s / 6s' in f, 'header: t1 first in line · next is t2 (the logins bill extra usage) · token intervals')
    with S.lock:
        S.probes.clear()
    t.idle(6.5)
    pr = dict(S.probes)
    check(2 <= pr.get(tok1, 0) <= 5 and pr.get(tok2, 0) <= 2,
          f'the token in use is probed every 2s, the idle one every 6s ({pr.get(tok1, 0)} · {pr.get(tok2, 0)} probes in 6.5s)')
    n_hook = len(hook_calls())
    S.tusage['acct1'] = (99, 60)  # t1: 1% of the 5-hour window left
    f = t.wait(lambda f: 'auto-switch: t1 → t2' in f and live_name(f) == 't2', 20) or ''
    print(f)
    check(bool(f) and live(home)['accessToken'] == tok2, 't1 at 1% → moved to t2')
    check(any('t1 → t2 (t1 5-hour 1% left)' in ln for ln in auto_log()), 'log: t1 → t2 (t1 5-hour 1% left)')
    calls = hook_calls()[n_hook:]
    check(len(calls) == 1 and calls[0]['account'] == 't2' and calls[0]['stdin'] == {'claudeAiOauth': live(home)}
          and 'CS_SHARE_CMD handed t2 to the other users' in f, 'CS_SHARE_CMD ran after the auto move — t2\'s login on stdin')
    S.tusage['acct1'] = (10, 60)  # t1's 5-hour window refilled
    f = t.wait(lambda f: 'auto-switch: t2 → t1' in f and live_name(f) == 't1', 25) or ''
    print(f)
    check(bool(f) and live(home)['accessToken'] == tok1, 't1 usable again → moved back (its weekly reset comes first)')
    check(any(re.search(r't2 → t1 \(t1 first in line · weekly resets in [12]d', ln) for ln in auto_log()), 'log: t2 → t1 (t1 first in line …)')
    calls = hook_calls()[n_hook:]
    check(len(calls) == 2 and calls[1]['account'] == 't1' and calls[1]['stdin'] == {'claudeAiOauth': live(home)}, 'and CS_SHARE_CMD ran for t1')
    with S.lock:
        S.tlimited['acct2'] = 30  # t2's probes answer 429 without limits (Retry-After 30)
    f = t.wait(lambda f: 'rate limited' in row_line(f, 't2'), 15) or ''
    check(bool(f) and ' 80% ' in row_line(f, 't2'), 'a plain 429 for t2 → its last value stays, marked rate limited')
    with S.lock:
        S.probes.clear()
    t.idle(4)
    check(S.probes.get(tok2, 0) == 0 and S.probes.get(tok1, 0) >= 1, 'no probe of t2 during the back-off · t1 is still probed')
    with S.lock:
        del S.tlimited['acct2']
    t.send('q')
    rc, raw = t.finish()
    outputs.append(raw)
    check(rc == 0, 'quit')
    p = run('auto', 'off')

    print('S43 CS_SHARE_CMD — {"claudeAiOauth": …} of a token login only · CS_SHARE_ACCOUNT · a failure is shown and logged · '
          'a hanging one is stopped · cs share')
    senv = dict(env, CS_SHARE_CMD=share_cmd, CS_SHARE_TIMEOUT='2')

    def srun(*args):
        p = subprocess.run([sys.executable, '-I', CS, *args], env=senv, capture_output=True, text=True, timeout=60)
        outputs.append(p.stdout + p.stderr)
        return p

    n0 = len(hook_calls())
    p = srun('t2')
    print(p.stdout + p.stderr)
    calls = hook_calls()
    check(p.returncode == 0 and 'CS_SHARE_CMD handed t2 to the other users' in p.stdout and len(calls) == n0 + 1
          and calls[-1]['account'] == 't2' and calls[-1]['args'] == ['--to', 'lh-test'] and calls[-1]['stdin'] == {'claudeAiOauth': live(home)}
          and live(home)['accessToken'] == tok2, 'cs t2 → the hook ran once: {"claudeAiOauth": <the login in use>} · CS_SHARE_ACCOUNT=t2 · its arguments')
    p = srun('jay')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and live(home)['refreshToken'] == rt_jay() and len(hook_calls()) == n0 + 1
          and 'CS_SHARE_CMD was not run' in p.stdout and 'the other users stay' in p.stdout, 'cs jay (a normal login) → the hook is not run · says the other users stay')
    p = srun('share')
    check(p.returncode == 1 and 'normal login' in p.stderr and len(hook_calls()) == n0 + 1, 'cs share on a normal login → refused, the hook is not run')
    hook_says(rc=3)
    p = srun('t1')
    print(p.stdout + p.stderr)
    check(p.returncode == 0 and live(home)['accessToken'] == tok1
          and '⚠ CS_SHARE_CMD failed for t1 (exit 3: keychain of lh-test is locked) — the other users were not moved' in p.stdout,
          'a failing hook → the switch stands · a warning with its last error line')
    check('share hook failed for t1 (exit 3: keychain of lh-test is locked)' in (auto_log() or [''])[-1], 'and a line in auto-switch.log')
    hook_says()
    p = srun('share')
    calls = hook_calls()
    check(p.returncode == 0 and calls[-1]['account'] == 't1' and calls[-1]['stdin'] == {'claudeAiOauth': live(home)}, 'cs share → the hook runs again for t1')
    hook_says(sleep=30)
    t0 = time.time()
    p = srun('share')
    took = time.time() - t0
    print(p.stdout + p.stderr)
    check(p.returncode == 1 and 'no answer within 2s' in p.stdout and took < 15, f'a hanging hook is stopped after CS_SHARE_TIMEOUT ({took:.1f}s)')
    check(gone(hook_calls()[-1]['pid']), 'and its process is gone')
    hook_says()
    p = run('share')
    check(p.returncode == 1 and 'CS_SHARE_CMD is not set' in p.stderr, 'cs share without CS_SHARE_CMD → says so')
    every = [x['stdin']['claudeAiOauth'] for x in hook_calls()]
    check(len(every) >= 5 and all(o.get('refreshToken') is None and o.get('accessToken') in (tok1, tok2) for o in every),
          f'all {len(every)} hook runs got a token login — never a refresh token')

    print('S45 a pool of token accounts for another user\'s dashboard — CS_BOARD_FILE kept by the worker · no token in it · cs board apply '
          'switches, runs CS_SHARE_CMD and updates the file at once')
    S.t0 = time.time()
    S.tlimited.clear()
    S.textra.clear()
    S.tusage = {'acct1': (30, 60), 'acct2': (None, 20)}
    S.tresets = {'acct1': (2 * 3600, 2 * 86400), 'acct2': (3 * 3600, 4 * 86400)}
    hook_says()
    board = os.path.join(home, 'board.json')
    penv = {'CS_BOARD_FILE': board, 'CS_SHARE_CMD': share_cmd, 'CS_SHARE_TIMEOUT': '5'}
    run('auto', 'off')
    p = srun('t1')
    check(p.returncode == 0 and live(home)['accessToken'] == tok1, f'on t1 ({(p.stdout + p.stderr).strip().splitlines()[-1][:80]})')

    def shown():
        try:
            return jload(board)
        except (OSError, ValueError):
            return {'rows': []}

    def named(doc, key):
        return next((r['name'] for r in doc['rows'] if r['id'] == doc.get(key)), None)

    bg = Worker(**penv)
    check(soon(lambda: named(shown(), 'live') == 't1' and all(r['week'] for r in shown()['rows'] if r['name'] in ('t1', 't2'))), 'the worker writes the file: t1 in use')
    doc = shown()
    raw = open(board).read()
    row = next(r for r in doc['rows'] if r['name'] == 't2')
    check(oct(os.stat(board).st_mode & 0o777) == '0o644' and not any(x in raw for x in S.issued) and '@' not in raw and 'sk-ant' not in raw,
          'other users can read it (644) · no token, no email')
    check(row['plan'].startswith('Max') and row['week']['left'] == 80 and row['stale'] is False and row['blocked'] is None, f't2 as probed: {row["plan"]} · 80% left')
    first = doc['now']
    check(soon(lambda: shown()['now'] > first, 30), 'rewritten while nothing changes (sign of life)')

    def bapply(**req):
        p = subprocess.run([sys.executable, '-I', CS, 'board', 'apply'], env=dict(aenv, **penv), input=json.dumps(req), capture_output=True, text=True, timeout=60)
        outputs.append(p.stdout + p.stderr)
        return json.loads(p.stdout)

    calls = len(hook_calls())
    doc = shown()
    got = bapply(op='select', confirmed=True, version=doc['version'], target=row['id'])
    check(named(got, 'live') == 't2' and live(home)['accessToken'] == tok2, 'cs board apply select → on t2')
    check(len(hook_calls()) == calls + 1 and hook_calls()[-1]['account'] == 't2', 'and the other users were moved too (CS_SHARE_CMD)')
    check(named(shown(), 'live') == 't2', 'the file shows it at once')
    check(bapply(op='select', confirmed=True, version=doc['version'], target=row['id']) == {'error': 'changed'}, 'the same confirmation again → refused')
    got = bapply(op='auto-on', confirmed=True, version=got['version'])
    check(got['auto'] is True and soon(lambda: shown().get('running') is True), 'auto on → the worker takes it over, the file says so')
    run('auto', 'off')
    check(soon(lambda: shown().get('auto') is False, 5), 'cs auto off in a terminal → in the file within seconds')
    rc, _ = bg.end(bg.p.stdin.close)
    p = run('board', 'snapshot')
    check(rc == 0 and json.loads(p.stdout)['schema'] == 1, 'cs board snapshot prints the same JSON')
    p = run('board', 'rm')
    check(p.returncode == 1 and 'usage: cs board' in p.stderr, 'nothing else')
    bg = Worker(**dict(penv, CS_BOARD_FILE=os.path.join(home, 'missing', 'board.json')))
    check(soon(lambda: bg.said('CS_BOARD_FILE could not be written')) and bg.p.poll() is None, 'a file that cannot be written is reported, the worker goes on')
    bg.end(bg.p.stdin.close)
    check(run('jay').returncode == 0, 'back on jay')

    print('S33 no token ever appears in the output')
    blob = '\n'.join(outputs)
    check(not any(t in blob for t in S.issued), '0 token strings')

    srv.shutdown()
    if STORE == 'keychain':
        cred_delete(home)
        kc_cleanup()
    shutil.rmtree(home, ignore_errors=True)
    print()
    print('FAIL:', FAILS) if FAILS else print('all passed')
    return 1 if FAILS else 0


if __name__ == '__main__':
    store = 'keychain' if sys.platform == 'darwin' else 'file'
    fake_sec = sys.platform != 'darwin'
    args, i = sys.argv[1:], 0
    while i < len(args):
        a = args[i]
        if a.startswith('--store='):
            store = a.split('=', 1)[1]
        elif a == '--store' and i + 1 < len(args):
            store = args[i + 1]
            i += 1
        elif a == '--fake-security':
            fake_sec = True
        elif a == '--real-security':
            fake_sec = False
        else:
            print(__doc__)
            sys.exit(2)
        i += 1
    if store not in ('file', 'keychain'):
        sys.exit('--store must be file or keychain')
    sys.exit(main(store, fake_sec))
