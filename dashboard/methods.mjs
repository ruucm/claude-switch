// Optional OpenClaw plugin. No HTTP listener, tools, timers, or arbitrary command execution.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

// Agent-approved plugin archives contain one compiled backend. Use the existing local cs install,
// never a command supplied by the board. Pin both Python sources to the reviewed checkout.
function checkedBridge(expected) {
  const cli = realpathSync(join(homedir(), '.local', 'bin', 'cs'));
  const bridge = join(dirname(cli), 'dashboard', 'bridge.py');
  const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
  if (cli !== join(dirname(cli), 'cs.py') || digest(cli)!==expected.cli || digest(bridge)!==expected.bridge)
    throw new Error('cs version mismatch');
  return bridge;
}
const ref = v => typeof v === 'string' && /^[0-9a-f]{24}$/.test(v);

function valid(p, write) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return false;
  if (!write) return Object.keys(p).length === 0;
  if (!ref(p.version) || p.confirmed !== true) return false;
  const keys = Object.keys(p).sort().join(',');
  if (p.op === 'select') return keys === 'confirmed,op,target,version' && ref(p.target);
  return ['auto-on', 'auto-off'].includes(p.op) && keys === 'confirmed,op,version';
}

function run(write, params, expected) {
  const bridge = checkedBridge(expected);
  // Do not inherit Gateway tokens, API keys, Python paths or endpoint overrides.
  const env = {};
  for (const k of ['HOME', 'USER', 'PATH', 'LANG', 'LC_ALL', 'CLAUDE_CONFIG_DIR', 'CS_VAULT_DIR',
                   'CS_INTERVAL', 'CS_IDLE_INTERVAL', 'CS_WEEK_RATIO', 'CS_AUTO_FLOOR', 'CS_AUTO_MIN',
                   'CS_CRED_STORE', 'CS_OPENCLAW_BIN']) {
    if (process.env[k]) env[k] = process.env[k];
  }
  env.CS_LOCK_WAIT = '3';
  return new Promise((resolve, reject) => {
    const child = execFile('python3', ['-I', '-B', bridge, write ? 'apply' : 'snapshot'],
      { env, maxBuffer: 128 * 1024, timeout: write ? 90000 : 10000 },
      (error, stdout) => {
        if (error) return reject(new Error('bridge failed'));
        try { resolve(JSON.parse(stdout)); } catch { reject(new Error('invalid reply')); }
      });
    child.stdin.on('error', () => {}); // child may already have exited
    child.stdin.end(write ? JSON.stringify(params) : '');
  });
}

export function registerDashboard(api, expected) {
  let writing = false;
  for (const write of [false, true]) {
    const method = write ? 'claude-switch.apply' : 'claude-switch.snapshot';
    api.registerGatewayMethod(method, async ctx => {
      const { params, client, respond } = ctx;
      const deny = message => respond(false, undefined, { code: 'INVALID_REQUEST', message });
      // The board protocol requires read/write scopes. Enforce admin *also* on direct RPC.
      const scopes = client?.connect?.scopes;
      if (!Array.isArray(scopes) || !scopes.includes('operator.admin') ||
          ctx.signal?.aborted || ctx.hasCurrentClientAuthority?.() === false) {
        return deny('Claude Switch requires an active administrator.');
      }
      if (!valid(params, write)) return deny('Invalid Claude Switch request.');
      if (write && writing) return respond(true, { error: 'busy' });
      ctx.assertHandlerCurrent?.();
      if (write) writing = true;
      let result;
      try { result = await run(write, params, expected); }
      catch { return deny('Cannot run the local Claude Switch bridge. Check python3 and matching ~/.local/bin/cs checkout.'); }
      finally { if (write) writing = false; }
      ctx.assertHandlerCurrent?.();
      respond(true, result);
    }, { scope: write ? 'operator.write' : 'operator.read' });
  }
}
