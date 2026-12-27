import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync, readFileSync, mkdirSync, symlinkSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { registerDashboard } from './methods.mjs';

const methods = new Map();
const cli = fileURLToPath(new URL('../cs.py', import.meta.url));
const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const expected = {cli:digest(cli),bridge:digest(new URL('bridge.py', import.meta.url))};
registerDashboard({registerGatewayMethod(name, handler, opts) {
  methods.set(name, {handler, ...opts});
}}, expected);
const read='claude-switch.snapshot', write='claude-switch.apply';
async function invoke(name, params, scopes=['operator.admin'], current=true) {
  let result;
  await methods.get(name).handler({client:{connect:{scopes}}, params,
    hasCurrentClientAuthority:()=>current, respond:(ok, data)=>{result={ok,data}}});
  return result;
}

test('only the two declared dashboard methods, with board-compatible scopes', () => {
  const {dashboard} = JSON.parse(readFileSync(new URL('../openclaw.plugin.json', import.meta.url)));
  assert.deepEqual([...methods.keys()], [read,write]);
  assert.equal(methods.get(dashboard.dataBindings[0].method).scope,'operator.read');
  assert.equal(methods.get(dashboard.actionVerbs[0].method).scope,'operator.write');
});

test('admin and closed input required even for direct RPC', async () => {
  const args={version:'f'.repeat(24),op:'auto-off',confirmed:true};
  for (const [name, params] of [[read,{}],[write,args]]) {
    for(const scopes of [[],['operator.read'],['operator.write']])
      assert.equal((await invoke(name,params,scopes)).ok,false);
    assert.equal((await invoke(name,params,undefined,false)).ok,false);
  }
  for(const p of [{...args,confirmed:false},{...args,script:'ls'},{...args,op:'shell'}, {...args,target:'x'}])
    assert.equal((await invoke(write,p)).ok,false);
  assert.equal((await invoke(read,args)).ok,false);
});

test('real child process, empty isolated vault, no host credentials', async () => {
  const home=mkdtempSync(join(tmpdir(),'cs-board-'));
  const old={...process.env};
  Object.assign(process.env,{HOME:home, CS_VAULT_DIR:join(home,'vault'), CLAUDE_CONFIG_DIR:home,
                             CS_OPENCLAW_BIN:'off',CS_CRED_STORE:'file'});
  try {
    mkdirSync(join(home,'.local/bin'),{recursive:true});
    symlinkSync(cli,join(home,'.local/bin/cs'));
    const {ok,data}=await invoke(read,{});
    assert.equal(ok,true);
    assert.deepEqual(data.rows,[]);
    const req={version:data.version, op:'auto-on',confirmed:true};
    assert.equal((await invoke(write,req)).data.error,'unverified');
    const hash=expected.cli;
    expected.cli='0'.repeat(64);
    assert.equal((await invoke(read,{})).ok,false);
    expected.cli=hash;
  } finally {
    process.env=old;
    rmSync(home,{recursive:true,force:true});
  }
});
