import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { copyFileSync, existsSync, mkdtempSync, rmSync, readFileSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { poolOf, registerDashboard, registerWorker } from './methods.mjs';

const cli = fileURLToPath(new URL('../cs.py', import.meta.url));
const bridge = fileURLToPath(new URL('bridge.py', import.meta.url));
const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const read='claude-switch.snapshot', write='claude-switch.apply';

// Everything runs with an empty HOME and vault: no real login is read and nothing is looked up.
const home=mkdtempSync(join(tmpdir(),'cs-board-'));
Object.assign(process.env,{HOME:home, CS_VAULT_DIR:join(home,'vault'), CLAUDE_CONFIG_DIR:home, CS_OPENCLAW_BIN:'off', CS_CRED_STORE:'file',
                           OPENCLAW_GATEWAY_TOKEN:'secret', ANTHROPIC_API_KEY:'secret', CS_API_BASE:'http://127.0.0.1:9'});
after(()=>rmSync(home,{recursive:true,force:true}));

function plugin(expected, rootDir, options, pluginConfig) {
  const methods=new Map(), services=[], log=[], health=[];
  const api={rootDir, pluginConfig, registerGatewayMethod:(name,handler,opts)=>methods.set(name,{handler,...opts}), registerService:s=>services.push(s)};
  const running=registerWorker(api, expected, options);
  registerDashboard(api, expected, running);
  const ctx={logger:{info:m=>log.push(m), warn:m=>log.push(m)},
             serviceHealth:{reportFailure:e=>health.push(e.message), clearFailure:()=>health.push('ok')}};
  async function invoke(name, params, scopes=['operator.admin'], current=true) {
    let result;
    await methods.get(name).handler({client:{connect:{scopes}}, params,
      hasCurrentClientAuthority:()=>current, respond:(ok, data)=>{result={ok,data}}});
    return result;
  }
  return {methods, services, log, health, running, invoke, start:()=>services[0].start(ctx), stop:()=>services[0].stop(ctx)};
}
const real={cli:digest(cli),bridge:digest(bridge)};

// A plugin folder like the ones git, directory and npm installs leave behind.
function folder(name, script) {
  const root=join(home,name);
  mkdirSync(join(root,'dashboard'),{recursive:true});
  copyFileSync(bridge,join(root,'dashboard/bridge.py'));
  if(script) writeFileSync(join(root,'cs.py'),script); else copyFileSync(cli,join(root,'cs.py'));
  return {root, expected:{cli:digest(join(root,'cs.py')), bridge:real.bridge}};
}
async function until(check, ms=8000) {
  for(const end=Date.now()+ms; Date.now()<end; await new Promise(r=>setTimeout(r,20))) if(check()) return true;
  return false;
}
const alive=pid=>{ try { process.kill(pid,0); return true; } catch { return false; } };

test('the two declared dashboard methods with board-compatible scopes, and one service', () => {
  const {methods, services}=plugin(real);
  const {dashboard} = JSON.parse(readFileSync(new URL('../openclaw.plugin.json', import.meta.url)));
  assert.deepEqual([...methods.keys()], [read,write]);
  assert.equal(methods.get(dashboard.dataBindings[0].method).scope,'operator.read');
  assert.equal(methods.get(dashboard.actionVerbs[0].method).scope,'operator.write');
  assert.deepEqual(services.map(s=>s.id), ['worker']);
});

test('admin and closed input required even for direct RPC', async () => {
  const {invoke}=plugin(real);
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

test('only files of this version run: the ones in the plugin folder, else the checkout behind ~/.local/bin/cs', async () => {
  const own=folder('own');
  const {ok,data}=await plugin(own.expected, own.root).invoke(read,{});
  assert.equal(ok,true);
  assert.deepEqual(data.rows,[]);
  assert.equal(data.worker,false);
  const empty=join(home,'archive');
  mkdirSync(empty);
  assert.equal((await plugin(real, empty).invoke(read,{})).ok,false);
  mkdirSync(join(home,'.local/bin'),{recursive:true});
  symlinkSync(cli,join(home,'.local/bin/cs'));
  try {
    const p=plugin(real, empty), snapshot=await p.invoke(read,{});
    assert.equal(snapshot.ok,true);
    const req={version:snapshot.data.version, op:'auto-on',confirmed:true};
    assert.deepEqual((await p.invoke(write,req)).data,{error:'unverified'});
    assert.equal((await plugin({...real,cli:'0'.repeat(64)}, own.root).invoke(read,{})).ok,false);
  } finally { rmSync(join(home,'.local'),{recursive:true}); }
});

test('the real cs worker runs with the service and leaves with it', async () => {
  const own=folder('real'), p=plugin(own.expected, own.root);
  p.start();
  assert.ok(await until(p.running), p.log.join('\n'));
  const pid=Number(/pid (\d+)/.exec(p.log[0])[1]);
  assert.equal((await p.invoke(read,{})).data.worker,true);
  assert.deepEqual(p.health,['ok']);
  await p.stop();
  assert.equal(alive(pid),false);
  assert.equal(p.running(),false);
  p.start(); // the Gateway may start the same service again after a failed replacement
  assert.ok(await until(p.running));
  await p.stop();
  assert.deepEqual(p.health,['ok','ok']);
});

test('the worker gets no Gateway secrets and no endpoint override', async () => {
  const own=folder('env','import os,sys\nprint(" ".join(sorted(os.environ)),flush=True)\nsys.stdin.read()\n'), p=plugin(own.expected, own.root);
  p.start();
  assert.ok(await until(p.running));
  await p.stop();
  for(const name of ['OPENCLAW_GATEWAY_TOKEN','ANTHROPIC_API_KEY','CS_API_BASE']) assert.ok(!p.log[0].split(' ').includes(name), name);
  assert.ok(p.log[0].split(' ').includes('CS_VAULT_DIR'));
});

test('a worker that ends is started again, with growing pauses, until the service stops', async () => {
  const runs=join(home,'runs');
  const own=folder('crash',`import sys\nopen(${JSON.stringify(runs)},'a').write('x')\nprint('up',flush=True)\nsys.exit('broken')\n`);
  const p=plugin(own.expected, own.root, {retry:20, retryMax:80});
  p.start();
  assert.ok(await until(()=>existsSync(runs) && readFileSync(runs,'utf8').length>=3));
  await p.stop();
  assert.ok(p.health.includes('cs worker: ended (1) broken'), p.health.join('\n'));
  assert.ok(p.log.some(line=>line.includes('next try in')));
  await new Promise(r=>setTimeout(r,150));
  const count=readFileSync(runs,'utf8').length;
  await new Promise(r=>setTimeout(r,300));
  assert.equal(readFileSync(runs,'utf8').length,count);
});

test('a missing or different cs.py is reported and picked up once it is there', async () => {
  const own=folder('late'), p=plugin(own.expected, own.root, {retry:20, retryMax:40});
  writeFileSync(join(own.root,'cs.py'),'print("not the reviewed file")');
  p.start();
  assert.ok(await until(()=>p.health.length>2));
  assert.ok(p.health.every(m=>m.includes('of this plugin version')));
  assert.equal(p.running(),false);
  copyFileSync(cli,join(own.root,'cs.py'));
  assert.ok(await until(p.running));
  assert.equal(p.health.at(-1),'ok');
  await p.stop();
});

test('stopping does not wait forever and does not kill a worker that is still busy', async () => {
  const mark=join(home,'finished');
  const own=folder('busy',`import sys,time\nprint('up',flush=True)\nsys.stdin.read()\ntime.sleep(1)\nopen(${JSON.stringify(mark)},'w').write('x')\n`);
  const p=plugin(own.expected, own.root, {stopWait:100});
  p.start();
  assert.ok(await until(p.running));
  const t0=Date.now();
  await p.stop();
  assert.ok(Date.now()-t0<800);
  assert.equal(existsSync(mark),false);
  assert.ok(await until(()=>existsSync(mark)));
});

// A pool of another user: a file to read and, optionally, one command for changes.
function pool(name, change={}, apply) {
  const board=join(home,name+'.json');
  const doc={schema:1, now:Date.now(), rows:[{id:'a'.repeat(24),name:'nico',plan:'Max 20x',stale:false,blocked:null},
                                            {id:'b'.repeat(24),name:'leo',plan:'Max 20x',stale:false,blocked:'empty'}],
             auto:true, running:true, live:'a'.repeat(24), next:null, version:'c'.repeat(24), total:50, codex:null, ...change};
  writeFileSync(board,JSON.stringify(doc));
  return {board, doc, p:plugin(real, join(home,'nowhere'), undefined, {board, ...(apply?{apply}:{})})};
}

test('a pool is read from its file, starts no worker and is view only without a command', async () => {
  const {p}=pool('view');
  p.start();
  assert.match(p.log[0],/cs pool: showing .*view\.json \(view only\)/);
  const {ok,data}=await p.invoke(read,{});
  assert.equal(ok,true);
  assert.deepEqual([data.worker,data.running,data.pool,data.readonly],[true,true,true,true]);
  assert.deepEqual(data.rows.map(r=>r.blocked),[null,'empty']);
  assert.equal((await p.invoke(write,{version:data.version,op:'auto-off',confirmed:true})).ok,false);
  assert.equal((await p.invoke(read,{},['operator.read'])).ok,false);
  await p.stop();
  assert.equal(poolOf(undefined),null);
  assert.equal(poolOf({}),null);
});

test('a pool file nobody rewrites any more is shown as delayed and stopped; an unreadable one is an error', async () => {
  const {p,board}=pool('old',{now:Date.now()-180000});
  const {data}=await p.invoke(read,{});
  assert.deepEqual([data.worker,data.running],[false,false]);
  assert.ok(Date.now()-data.now<5000);
  assert.deepEqual(data.rows.map(r=>[r.stale,r.blocked]),[[true,'stale'],[true,'empty']]);
  for(const text of ['{','{"schema":2}','{"schema":1,"now":1}']) {
    writeFileSync(board,text);
    assert.deepEqual(await p.invoke(read,{}),{ok:true,data:{error:'pool'}});
  }
  rmSync(board);
  assert.deepEqual((await p.invoke(read,{})).data,{error:'pool'});
});

test('a confirmed change to a pool goes to the configured command, without a shell', async () => {
  const seen=join(home,'seen'), script=join(home,'change.py');
  writeFileSync(script,`import json,sys\njson.dump([sys.argv[1:],json.load(sys.stdin)],open(${JSON.stringify(seen)},'w'))\nprint(json.dumps({'schema':1,'auto':False,'rows':[]}))\n`);
  const {p,doc}=pool('full',{},['python3',script,'board','apply; touch x']);
  assert.equal((await p.invoke(read,{})).data.readonly,false);
  const req={version:doc.version,op:'auto-off',confirmed:true};
  assert.deepEqual((await p.invoke(write,req)).data,{schema:1,auto:false,rows:[],worker:true,pool:true,readonly:false});
  assert.deepEqual(JSON.parse(readFileSync(seen,'utf8')),[['board','apply; touch x'],req]);
  assert.equal((await p.invoke(write,{...req,confirmed:false})).ok,false);
  const broken=pool('broken',{},['/does/not/exist']).p;
  const res=await broken.invoke(write,req);
  assert.equal(res.ok,false);
});
