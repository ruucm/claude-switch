// Optional visual test and README capture. Needs Playwright and Chromium.
// Synthetic data only; no Gateway, Python, live logins or cookies used.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root,'dashboard/widget.html'),'utf8');
const now = Date.UTC(2026,8,7,10,15);
const rows = ['alice','bob','carol','drew-team','drew'].map((name,i) => {
  const reset = now + 3600000 * [4,26,51,88,109][i];
  return {name, id: String(i+1).repeat(24), plan: i===3?'Team 5x':'Max 20x',
    at:now-i*45000, week:{left:[36,75,84,99,100][i],reset}, fable:{left:[6,61,78,99,100][i],reset},
    short: i===3?{left:95,reset:now+3600000}:null, blocked:i===4?'extra':null};
});
const data={schema:1,now,rows,auto:true,running:true,worker:true,live:rows[0].id,next:rows[1].id,total:75,
  version:'a'.repeat(24),codex:{plan:'Pro 200',week:{left:92,reset:now+123*3600000},at:now-61000}};
const style='<style>body{margin:18px;--text:#222933;--muted:#626b77;--ok:#087456;--danger:#b54919;--font-body:system-ui;background:white}</style>';
function mockHost(sample){
  window.sent=[];
  window.openclaw={
    data:{read:async key=>{ if(key!=='claude-switch.snapshot')throw Error();return sample; }},
    action:{run:async(key,p)=>{
      if(key!=='claude-switch.apply')throw Error();
      window.sent.push(p);
      if(p.op==='select')sample.live=p.target;
      sample.auto=sample.running=p.op==='auto-on';
      return sample;
    }}
  };
}
const mock='<script>('+mockHost.toString()+')('+JSON.stringify(data)+')</script>';
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined});
  try {
    for(const [width,lang,snapshot] of [[820,'en',false],[360,'ko',false],[318,'en',false],[680,'ko',true]]) {
      const page=await browser.newPage({viewport:{width,height:1024},timezoneId:'UTC',deviceScaleFactor:1.5});
      page.setDefaultTimeout(4000);
      const errors=[];
      page.on('pageerror',e=>errors.push(e.message));
      await page.setContent(style+(snapshot?'':mock)+html.replace('/*BOOT*/null',JSON.stringify({lang,snapshot:snapshot?{...data,running:false,worker:undefined}:null})));
      await page.waitForSelector('#cs-list .seat.current');
      assert.equal(await page.locator('.seat:not(.labels)').count(),3);
      assert.equal(await page.locator('#cs-usage .usage-used b').innerText(),lang==='ko'?'24.6% 사용':'24.6% used');
      assert.equal(await page.locator('#cs-usage .usage-left .small').innerText(),'323.3 / 428.6');
      assert.equal(await page.locator('#cs-usage .eta').innerText(),lang==='ko'?'4시간 후':'In 4h');
      assert.equal(await page.locator('#cs-summary .eta').last().innerText(),lang==='ko'?'5일 3시간 후':'In 5d 3h');
      assert.match(await page.locator('.current .used').innerText(),/64%.*64 \/ 100/);
      // A pinned snapshot needs a terminal to keep cs running. With the plugin nothing is left to do, so nothing is said.
      if(snapshot) assert.match(await page.locator('#cs-alert').innerText(),/cs keep/);
      else assert.equal(await page.locator('#cs-alert').innerText(),'');
      await page.click('#cs-more');
      assert.equal(await page.locator('.seat:not(.labels)').count(),5);
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth && document.querySelector('#cs-board').scrollWidth<=document.querySelector('#cs-board').clientWidth+1));
      if(width===820 && process.argv.includes('--capture')){
        await page.mouse.move(0,0);
        const box=await page.locator('#cs-board').boundingBox();
        await page.screenshot({path:path.join(root,'assets/dashboard.png'),clip:{x:0,y:0,width,height:Math.ceil(box.y+box.height+18)}});
      }
      if(snapshot) assert.equal(await page.locator('#cs-auto,.act').count(),0);
      else {
        const pick=page.locator('button[aria-label^="bob "]');
        assert.equal(await page.locator('button[aria-label^="drew "]').isDisabled(),true);
        await pick.click(); await page.click('#cs-no');
        assert.equal(await page.evaluate(()=>sent.length),0);
        await pick.click(); await page.click('#cs-yes');
        assert.deepEqual(await page.evaluate(()=>sent[0]),{confirmed:true,op:'select',version:data.version,target:rows[1].id});
        assert.equal(await page.locator('#cs-auto').getAttribute('aria-pressed'),'false');
        await page.click('#cs-auto'); await page.click('#cs-yes');
        assert.equal(await page.evaluate(()=>sent[1].op),'auto-on');
        await page.click('#cs-auto'); await page.click('#cs-yes');
        assert.equal(await page.evaluate(()=>sent[2].op),'auto-off');
        // Advance the clock past a reset, and simulate one delayed sample.
        await page.evaluate(async()=>{
          const s=await openclaw.data.read('claude-switch.snapshot');
          s.total=null; s.now+=4*3600000; s.rows[0].week.left=null; s.rows[2].stale=true;
        });
        await page.click('#cs-retry');
        assert.match(await page.locator('#cs-usage .tag').innerText(),/4\/5/);
        assert.match(await page.locator('#cs-usage .delayed').innerText(),/carol/);
        assert.match(await page.locator('#cs-usage .usage-used b').innerText(),/^12\.6%/);
        assert.equal(await page.locator('#cs-usage .eta').innerText(),lang==='ko'?'22시간 후':'In 22h');
        assert.equal(await page.locator('#cs-summary .eta').first().innerText(),lang==='ko'?'22시간 후':'In 22h');
        const says=async change=>{
          await page.evaluate(async c=>Object.assign(await openclaw.data.read('claude-switch.snapshot'),c),change);
          await page.click('#cs-retry');
          return page.locator('#cs-alert').innerText();
        };
        assert.match(await says({worker:false}),lang==='ko'?/백그라운드 갱신이 멈춰/:/background updates are not running/);
        assert.match(await says({worker:true,live:null}),lang==='ko'?/어느 계정인지 확인하는 중/:/Checking whose login/);
        assert.doesNotMatch(await says({live:rows[1].id}),/cs keep|확인|Check/);
        // The same board on a machine whose pool belongs to another user: no buttons, the pool's own cs does the work.
        const same=await page.evaluate(async()=>structuredClone(await openclaw.data.read('claude-switch.snapshot')));
        assert.doesNotMatch(await says({pool:true,readonly:true,auto:true,running:true}),/./);
        assert.equal(await page.locator('.act,button#cs-auto').count(),0);
        assert.match(await page.locator('#cs-asof').innerText(),lang==='ko'?/보기 전용/:/view only/);
        assert.match(await page.locator('#cs-summary .kpi').first().innerText(),lang==='ko'?/자동 전환 켜짐/:/Auto on/);
        assert.match(await says({worker:false,running:false}),lang==='ko'?/계정 풀을 갱신하는 cs가 멈췄어/:/keeps this pool up to date has stopped/);
        await page.evaluate(()=>{window.good=openclaw.data.read;openclaw.data.read=async()=>({error:'pool'})});
        await page.click('#cs-retry');
        await page.waitForFunction(()=>/board/.test(document.querySelector('#cs-alert').textContent));
        await page.evaluate(()=>{openclaw.data.read=window.good});
        assert.equal(await says({...same,pool:undefined,readonly:undefined}),'');
        assert.ok(await page.locator('.act').count()>0);
        await page.evaluate(()=>{openclaw.data.read=()=>Promise.reject(Error())});
        await page.click('#cs-retry');
        await page.waitForSelector('#cs-auto:disabled');
        assert.match(await page.locator('#cs-summary').innerText(),/bob/);
      }
      assert.deepEqual(errors,[]);
      await page.close();
      console.log('ok',width,lang,snapshot?'snapshot':'interactive');
    }
  } finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
