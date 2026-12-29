// Optional OpenClaw plugin: two dashboard methods and one background worker. No HTTP listener, no tools, no command input.
// Everything that runs is a Python file whose hash was fixed when this version was built.
import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { createInterface } from 'node:readline';

// Git, directory and npm installs bring cs.py and bridge.py along. An agent-approved archive holds one compiled backend
// only and uses the checkout behind ~/.local/bin/cs. Nothing here is supplied by the board.
function locate(expected, root) {
  const folders = root ? [root] : [];
  try {
    const cli = realpathSync(join(homedir(), '.local', 'bin', 'cs'));
    if (basename(cli) === 'cs.py') folders.push(dirname(cli));
  } catch { /* cs is not installed separately */ }
  const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
  for (const folder of folders) {
    const cli = join(folder, 'cs.py'), bridge = join(folder, 'dashboard', 'bridge.py');
    try {
      if (digest(cli) === expected.cli && digest(bridge) === expected.bridge) return { cli, bridge };
    } catch { /* not in this folder */ }
  }
  throw new Error('no cs.py and dashboard/bridge.py of this plugin version found');
}

// Do not inherit Gateway tokens, API keys, Python paths or endpoint overrides.
function childEnv(extra) {
  const env = { ...extra };
  for (const k of ['HOME', 'USER', 'PATH', 'LANG', 'LC_ALL', 'TZ', 'CLAUDE_CONFIG_DIR', 'CS_VAULT_DIR',
                   'CS_INTERVAL', 'CS_IDLE_INTERVAL', 'CS_LIMIT_BACKOFF', 'CS_WEEK_RATIO', 'CS_AUTO_FLOOR', 'CS_AUTO_MIN',
                   'CS_AUTO_COOLDOWN', 'CS_CRED_STORE', 'CS_OPENCLAW_BIN']) {
    if (process.env[k]) env[k] = process.env[k];
  }
  return env;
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

function run(write, params, { bridge }) {
  return new Promise((resolve, reject) => {
    const child = execFile('python3', ['-I', '-B', bridge, write ? 'apply' : 'snapshot'],
      { env: childEnv({ CS_LOCK_WAIT: '3' }), maxBuffer: 128 * 1024, timeout: write ? 90000 : 10000 },
      (error, stdout) => {
        if (error) return reject(new Error('bridge failed'));
        try { resolve(JSON.parse(stdout)); } catch { reject(new Error('invalid reply')); }
      });
    child.stdin.on('error', () => {}); // child may already have exited
    child.stdin.end(write ? JSON.stringify(params) : '');
  });
}

// Keeps one `cs worker` running while the Gateway runs: it samples the limits and, if auto-switch is on, switches.
// The Gateway starts and stops it, so no terminal has to stay open. → whether it is running
export function registerWorker(api, expected, { retry = 5000, retryMax = 300000, settled = 60000, stopWait = 4000 } = {}) {
  let child, timer, up = false, wait = retry;

  function again(ctx, reason) {
    const error = new Error(`cs worker: ${reason}`);
    ctx.serviceHealth?.reportFailure(error);
    ctx.logger.warn(`${error.message}; next try in ${Math.round(wait / 1000)}s`);
    timer = setTimeout(launch, wait, ctx);
    timer.unref();
    wait = Math.min(wait * 2, retryMax);
  }

  function launch(ctx) {
    timer = undefined;
    let files;
    try { files = locate(expected, api.rootDir); } catch (error) { return again(ctx, error.message); }
    const since = Date.now(), proc = spawn('python3', ['-I', '-B', files.cli, 'worker'], { env: childEnv(), stdio: 'pipe' });
    let complaint = '';
    child = proc;
    const ended = reason => {
      if (child !== proc) return; // stopped on purpose, or already replaced
      child = undefined;
      up = false;
      if (Date.now() - since > settled) wait = retry;
      again(ctx, reason);
    };
    proc.stdin.on('error', () => {});
    proc.stderr.on('data', data => { complaint = (complaint + data).slice(-400); });
    createInterface({ input: proc.stdout }).on('line', line => {
      if (child === proc && !up) {
        up = true;
        ctx.serviceHealth?.clearFailure();
      }
      ctx.logger.info(line.slice(0, 300));
    });
    proc.once('error', error => ended(error.message)); // no python3
    proc.once('close', (code, signal) => ended([`ended (${signal ?? code})`, complaint.trim().split('\n').pop()].filter(Boolean).join(' ')));
  }

  api.registerService({
    id: 'worker',
    start(ctx) {
      wait = retry;
      launch(ctx);
    },
    async stop() {
      const proc = child;
      clearTimeout(timer);
      child = timer = undefined;
      up = false;
      if (!proc) return;
      // The closed pipe tells cs to leave. It first finishes a lookup that is under way: a login token it has just
      // renewed must reach the vault. That can outlast this wait, so it is never killed here.
      const gone = new Promise(resolve => proc.once('close', resolve));
      proc.stdin.end();
      let limit;
      await Promise.race([gone, new Promise(resolve => { limit = setTimeout(resolve, stopWait); })]);
      clearTimeout(limit);
    }
  });
  return () => up;
}

export function registerDashboard(api, expected, running = () => false) {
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
      try { result = await run(write, params, locate(expected, api.rootDir)); }
      catch { return deny('Cannot run the local Claude Switch bridge. Check python3 and reinstall the plugin.'); }
      finally { if (write) writing = false; }
      ctx.assertHandlerCurrent?.();
      respond(true, result.schema === 1 ? { ...result, worker: running() } : result);
    }, { scope: write ? 'operator.write' : 'operator.read' });
  }
}
