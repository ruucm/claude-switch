"""Run with python3 -I dashboard/test_bridge.py. No external service or real login."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Dashboard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        env = patch.dict(os.environ, {'HOME': tmp.name, 'CS_CRED_STORE': 'file',
                                     'CS_OPENCLAW_BIN': 'dummy'}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.b = load('bridge')
        cs = self.cs = self.b.cs
        self.http = patch.object(cs, 'http_json', side_effect=AssertionError('network'))
        self.http.start()
        self.addCleanup(self.http.stop)
        Path(cs.CLAUDE_DIR).mkdir()
        with cs.vault_lock():
            self.a = self.seat('alice', 'org-a', 40)
            self.bob = self.seat('bob', 'org-b', 10)
            self.team = self.seat('bob', 'org-c', 30, team=True)
            cs.write_json(cs.CRED_PATH, {'claudeAiOauth': self.a['claudeAiOauth']})
            cs.write_json(cs.CONFIG_PATH, {'oauthAccount': self.a['oauthAccount']})
            cs.set_auto(True)
        cs.store_codex({'account': 'private@example.org', 'plan': 'Pro 200', 'at': cs.now_ms(),
                        'usage': {'weekly': [33, None]}})
        self.before = self.b.snapshot()
        self.req = {'op': 'select', 'confirmed': True, 'version': self.before['version'],
                    'target': self.b.ident(cs.ekey(self.bob))}

    def seat(self, name, org, pct, team=False):
        cs = self.cs
        email = 'test.' + name + '@example.org'
        v = {'email': email, 'org': org, 'savedAt': cs.now_ms(), 'lastUsageAt': cs.now_ms(),
             'claudeAiOauth': {'accessToken': 'access-' + org, 'refreshToken': 'refresh-' + org,
                               'expiresAt': cs.now_ms() + 86400000,
                               'subscriptionType': 'team' if team else 'max',
                               'rateLimitTier': 'default_claude_max_20x'},
             'oauthAccount': {'emailAddress': email, 'organizationUuid': org, 'organizationName': 'Secret Inc'},
             'lastUsage': {'weekly': [pct, '2099-02-01T00:00:00Z'], 'session': None, 'extra': False,
                           'scoped': [['Fable', 93, None]]}}
        cs.save_entry(v)
        return v

    def test_read_only_and_redaction(self):
        paths = list(self.dir.rglob('*.json'))
        before = [p.stat().st_mtime_ns for p in paths]
        s = self.b.snapshot()
        self.assertEqual(before, [p.stat().st_mtime_ns for p in paths])
        wire = json.dumps(s)
        for secret in ('@', 'access-', 'refresh-', 'Token', 'Secret Inc', 'org-', self.cs.HOME):
            self.assertNotIn(secret, wire)
        self.assertEqual(s['codex']['week']['left'], 67)
        self.assertEqual(len(set(r['id'] for r in s['rows'])), 3)
        self.assertEqual(s['rows'][0]['fable']['left'], 7)
        self.assertEqual(s['rows'][0]['week']['left'], 60)
        self.assertIsNone(s['rows'][0]['short'])
        self.assertTrue(s['auto'])
        self.assertFalse(s['running'])

    def test_confirmed_select_and_replay(self):
        with patch.object(self.cs, 'fetch_usage', return_value=self.bob['lastUsage']):
            result = self.b.apply(self.req)
        self.assertEqual(result['live'], self.req['target'])
        self.assertFalse(result['auto'])
        self.assertEqual(self.cs.read_live()[3]['organizationUuid'], 'org-b')
        self.assertTrue(list(Path(self.cs.BACKUP_DIR).iterdir()))
        with self.assertRaisesRegex(self.b.Rejected, 'changed'):
            self.b.apply(self.req)

    def test_auto_without_watcher(self):
        req = {k: v for k, v in self.req.items() if k != 'target'}
        s = self.b.apply(dict(req, op='auto-off'))
        self.assertFalse(s['auto'])
        s = self.b.apply(dict(req, op='auto-on', version=s['version']))
        self.assertTrue(s['auto'])
        self.assertFalse(s['running'])
        self.assertEqual(s['live'], self.before['live'])

    def test_closed_request_shape(self):
        for changes in [{'confirmed': False}, {'confirmed': 1}, {'op': 'auto-off'}, {'target': '1'},
                        {'target': 'codex'}, {'target': 'bob;exit'}, {'code': 'auto on'},
                        {'target': '0' * 24}, {'version': '0' * 24}, {'target': self.before['live']}]:
            with self.assertRaises(self.b.Rejected):
                self.b.apply(dict(self.req, **changes))
        self.assertTrue(self.cs.auto_enabled())

    def test_safety_rechecked(self):
        for override in [{'extra': True}, {'weekly': [100, None]}, {'session': [100, None]}, {'weekly': None}]:
            status = dict(self.bob['lastUsage'], **override)
            with patch.object(self.cs, 'fetch_usage', return_value=status), self.assertRaises(self.b.Rejected):
                self.b.apply(self.req)
            self.cs.save_entry(self.bob)
        with patch.object(self.cs, 'switch', side_effect=self.cs.CsError('secret')), \
                patch.object(self.cs, 'fetch_usage', return_value=self.bob['lastUsage']), \
                self.assertRaisesRegex(self.b.Rejected, '^failed$'):
            self.b.apply(self.req)
        self.assertTrue(self.cs.auto_enabled())
        self.assertEqual(self.b.snapshot()['live'], self.before['live'])

    def test_changed_login(self):
        self.cs.write_json(self.cs.CRED_PATH, {'claudeAiOauth': {'accessToken': 'unmatched'}})
        self.assertIsNone(self.b.snapshot()['live'])
        with self.assertRaises(self.b.Rejected):
            self.b.apply(self.req)

    def test_old_or_expired(self):
        self.bob['lastUsageAt'] = 1
        self.cs.save_entry(self.bob)
        with self.assertRaisesRegex(self.b.Rejected, 'stale'):
            self.b.apply(self.req)
        self.bob['dead'] = True
        self.cs.save_entry(self.bob)
        with self.assertRaisesRegex(self.b.Rejected, 'expired'):
            self.b.apply(self.req)
        self.assertIsNone(self.b.limit([95, '2000-01-01T00:00:00Z'], 1700000000)['left'])

    def test_setup_tokens(self):
        cs = self.cs
        entry = {'kind': 'token', 'name': 'carol', 'savedAt': cs.now_ms(), 'lastUsageAt': cs.now_ms() - 20 * 60000,
                 'claudeAiOauth': {'accessToken': 'sk-ant-oat01-secret', 'refreshToken': None, 'expiresAt': cs.now_ms() + 86400000,
                                   'subscriptionType': 'max', 'rateLimitTier': 'default_claude_max_20x'},
                 'lastUsage': {'weekly': [25, '2099-01-01T00:00:00Z'], 'session': [0, None], 'extra': False, 'scoped': []}}
        cs.save_entry(entry)
        s = self.b.snapshot()
        row = next(r for r in s['rows'] if r['name'] == 'carol')
        self.assertEqual((row['plan'], row['week']['left'], row['short']['left'], row['blocked'], row['stale']), ('Max 20x', 75, 100, None, False))
        self.assertNotIn('sk-ant', json.dumps(s))
        # An old probe is not good enough for a confirmed switch; a revoked token never is.
        req = {'op': 'select', 'confirmed': True, 'version': s['version'], 'target': row['id']}
        with patch.object(cs, 'probe', return_value=(200, dict(entry['lastUsage'], weekly=[100, '2099-01-01T00:00:00Z']))) as probe, \
                self.assertRaisesRegex(self.b.Rejected, 'empty'):
            self.b.apply(req)
        probe.assert_called_once()
        cs.save_entry(entry)
        with patch.object(cs, 'probe', return_value=(200, entry['lastUsage'])):
            self.assertEqual(self.b.apply(req)['live'], row['id'])
        self.assertEqual(cs.read_live()[2]['accessToken'], 'sk-ant-oat01-secret')
        entry['claudeAiOauth']['expiresAt'] = 1
        cs.save_entry(entry)
        self.assertEqual(next(r for r in self.b.snapshot()['rows'] if r['name'] == 'carol')['blocked'], 'expired')

    def test_board_file(self):
        self.b.publish()  # no CS_BOARD_FILE: nothing to do
        path = self.dir / 'board.json'
        with patch.object(self.cs, 'BOARD_FILE', str(path)):
            self.b.publish()
        wire = path.read_text()
        self.assertEqual(json.loads(wire)['version'], self.before['version'])
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        for secret in ('@', 'access-', 'refresh-', 'Secret Inc'):
            self.assertNotIn(secret, wire)

    def test_dashboard_link(self):
        pin = load('pin')
        key = 'agent:demo:dashboard:12345678-0909-4444-bbbb-333333333333'
        url = 'https://example.org/dashboard/demo/ops-12345678'
        with patch.object(pin, 'rpc', return_value={'ok': True, 'key': key}) as call:
            self.assertEqual(pin.session_key(url), key)
            call.assert_called_once_with('sessions.resolve', {'agentId': 'demo', 'shortId': '12345678'})
            self.assertEqual(pin.session_key('/dashboard/demo'), 'agent:demo:main')
            with self.assertRaises(SystemExit):
                pin.session_key(url + '#token=test')
        with patch.object(pin, 'rpc', return_value={'ok': False}):
            with self.assertRaises(SystemExit):
                pin.session_key(url)

    def test_pin(self):
        pin = load('pin')
        boot = pin.document('en', {'seats': ['</script>']})
        self.assertEqual(boot.count('</script>'), 1)
        board = {'tabs': [{'tabId': 'home'}], 'widgets': []}
        calls = []

        def rpc(method, params):
            calls.append((method, params))
            return {'board.get': board, pin.READ: self.before, 'board.widget.put': {}}[method]

        with patch.object(pin, 'rpc', rpc), patch.object(sys, 'argv', ['cs', '--session', 'agent:main:main']):
            pin.main()
            params = calls[-1][1]
            self.assertEqual(params['placement']['tabId'], 'home')
            self.assertEqual(params['declared']['tools'], [pin.READ, pin.WRITE])
            self.assertNotIn(self.req['target'], params['content']['html'])
            board['widgets'].append(dict(params, contentKind='html', tabId='home'))
            pin.main()
            self.assertNotIn('placement', calls[-1][1])
            sys.argv.append('--refresh-snapshot')
            with self.assertRaises(SystemExit):
                pin.main()


if __name__ == '__main__':
    unittest.main()
