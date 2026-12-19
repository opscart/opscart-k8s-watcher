import {spawn} from 'node:child_process';
import {existsSync, readFileSync, mkdtempSync, mkdirSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
const [base, chromeBin, tmp, output] = process.argv.slice(2);
mkdirSync(output,{recursive:true});
const profile=mkdtempSync(join(tmp,'chrome-'));
const chrome=spawn(chromeBin,['--headless=new','--remote-debugging-port=0',`--user-data-dir=${profile}`,'--no-first-run','--no-default-browser-check','about:blank'],{stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let failures=0;
const check=(label,ok)=>{console.log(`${ok?'PASS':'FAIL'} ${label}`);if(!ok)failures++;};
try {
 let port;
 for(let i=0;i<150&&!port;i++){await sleep(100);const file=join(profile,'DevToolsActivePort');if(existsSync(file))port=readFileSync(file,'utf8').split('\n')[0];}
 if(!port)throw Error('Chrome did not start');
 const page=(await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find(x=>x.type==='page');
 const ws=new WebSocket(page.webSocketDebuggerUrl);await new Promise(r=>ws.addEventListener('open',r,{once:true}));
 let seq=0;const pending=new Map();const waiters=[];
 ws.addEventListener('message',e=>{const m=JSON.parse(e.data);if(m.id&&pending.has(m.id)){const {res,rej}=pending.get(m.id);pending.delete(m.id);m.error?rej(Error(JSON.stringify(m.error))):res(m.result)}else if(m.method){for(const w of waiters.filter(w=>w.method===m.method)){waiters.splice(waiters.indexOf(w),1);w.res()}}});
 const send=(method,params={})=>new Promise((res,rej)=>{const id=++seq;pending.set(id,{res,rej});ws.send(JSON.stringify({id,method,params}))});
 const loaded=()=>new Promise(res=>waiters.push({method:'Page.loadEventFired',res}));
 const js=async expr=>{const r=await send('Runtime.evaluate',{expression:`(async()=>{${expr}})()`,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.exception?.description);return r.result.value};
 const open=async url=>{const l=loaded();await send('Page.navigate',{url:base+url});await l;await sleep(250)};
 await send('Page.enable');await send('Runtime.enable');await send('Network.enable');
 await send('Network.setExtraHTTPHeaders',{headers:{Authorization:'Basic '+Buffer.from(process.env.REVIEW_AUTH).toString('base64')}});
 for(const width of [1440,1280,1024,768,390]){
  await send('Emulation.setDeviceMetricsOverride',{width,height:1000,deviceScaleFactor:1,mobile:width<600});
  await open('/infrastructure?tab=capacity&cluster=one');
  const state=await js(`return {heading:document.querySelector('h1')?.textContent,rows:document.querySelectorAll('.capacity-table>tbody').length,overflow:document.documentElement.scrollWidth>innerWidth,price:/pricing|savings|finops/i.test(document.querySelector('main').innerText)}`);
  check(`${width}px page`,state.heading.includes('Pool consolidation')&&state.rows===5&&!state.overflow&&!state.price);
  if(width===1440||width===390){const shot=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});writeFileSync(join(output,`capacity-${width}.png`),Buffer.from(shot.data,'base64'))}
 }
 await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
 for(const name of ['applications','workers','batch']){
  await open('/infrastructure?tab=capacity&cluster=one');
  const selected=await js(`return [...document.querySelectorAll('.capacity-table>tbody')].find(x=>x.querySelector('.capacity-pool-link')?.textContent.includes('${name}'))?.querySelector('.capacity-pool-link')?.getAttribute('href')`);
  if(selected) await open('/infrastructure'+selected);
  check(`${name} evidence opens`,await js(`return document.querySelector('.capacity-detail[open]')!==null`));
  const shot=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});writeFileSync(join(output,`${name}-1440.png`),Buffer.from(shot.data,'base64'));
  if(name==='applications'){await send('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});await sleep(150);await js(`scrollTo(0,0);document.querySelectorAll('div[title^="Incident history will not survive"]').forEach(e=>e.remove());`);const view=await send('Page.captureScreenshot',{format:'png'});writeFileSync(join(output,'readme-capacity.png'),Buffer.from(view.data,'base64'));await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false})}
 }
 for(const width of [1440,390]){
  await send('Emulation.setDeviceMetricsOverride',{width,height:1000,deviceScaleFactor:1,mobile:width<600});
  await open('/infrastructure?tab=capacity&cluster=one');
  const selected=await js(`return [...document.querySelectorAll('.capacity-table>tbody')].find(x=>x.querySelector('.capacity-pool-link')?.textContent.includes('data'))?.querySelector('.capacity-pool-link')?.getAttribute('href')`);
  await open('/infrastructure'+selected);
  const insufficient=await js(`const d=document.querySelector('.capacity-detail[open]');const ex=d.querySelector('.capacity-examples');ex.open=true;await new Promise(r=>setTimeout(r,150));const t=d.innerText;return {allocatable:t.includes('Node allocatable differs within this pool: memory 186.4 GB to 186.4 GB (8 KiB apart)'),lead:t.includes('45 Pods have scheduling or storage constraints')&&t.includes('Placement feasibility remains unknown.'),readable:d.textContent.includes('Scheduling constraints — · Partially supported')&&!/supported_scheduling_semantics/.test(d.textContent),observation:t.includes('not a placement result')&&d.querySelectorAll('[aria-label="Resource capacity observations"] tbody tr').length===2&&t.includes('Pod slots is not shown'),groups:d.querySelectorAll('.capacity-constraints tbody tr').length===2&&t.includes('Affected: 45 Pods, 42 PVCs, 42 PVs'),examples:ex.querySelectorAll('li').length===5&&t.includes('37 more not shown'),noEnvelope:!t.includes('skipped because'),noPlacement:!d.querySelector('.capacity-placements'),overflow:document.documentElement.scrollWidth>innerWidth}`);
  check(`${width}px insufficient evidence`,insufficient.allocatable&&insufficient.lead&&insufficient.readable&&insufficient.observation&&insufficient.groups&&insufficient.examples&&insufficient.noEnvelope&&insufficient.noPlacement&&!insufficient.overflow);
  if(!(insufficient.lead&&insufficient.observation&&insufficient.groups&&insufficient.examples))console.log(JSON.stringify(insufficient));
  const resource=await js(`const d=document.querySelector('.capacity-candidates');if(!d)return false;d.open=true;await new Promise(r=>setTimeout(r,300));const ok=d.textContent.includes("CPU left (resource-only)")&&d.textContent.includes("5.3 cores left")&&document.documentElement.scrollWidth<=innerWidth;return ok||[d.innerText.slice(0,500),document.documentElement.scrollWidth,innerWidth]`);
  check(`${width}px resource-only candidates`,resource===true);if(resource!==true)console.log(JSON.stringify(resource));
  const shot=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});writeFileSync(join(output,`insufficient-${width}.png`),Buffer.from(shot.data,'base64'));
 }
 await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
 await open('/infrastructure?tab=capacity&cluster=one');
 const href=await js(`return document.querySelector('.capacity-pool-link').getAttribute('href')`);await open('/infrastructure'+href);
 const placements=await js(`const d=document.querySelector('.capacity-placements');d.open=true;await new Promise(r=>setTimeout(r,300));const input=d.querySelector('input[type=checkbox]');input.checked=true;input.dispatchEvent(new Event('change'));return {rows:d.querySelectorAll('tr[data-moved]').length,hidden:d.querySelectorAll('tr[data-moved][hidden]').length}`);
 check('lazy placements and moved-only filter',placements.rows===2&&placements.hidden===1);
 const candidates=await js(`const d=document.querySelector('.capacity-candidates');const before=performance.getEntriesByType('resource').length;d.open=true;await new Promise(r=>setTimeout(r,300));return {rows:d.querySelectorAll('.capacity-candidate-content tbody tr').length,summary:d.querySelector('summary').textContent,requests:performance.getEntriesByType('resource').length-before}`);
 check('inline candidate outcomes without a request',candidates.rows===3&&candidates.summary.includes('not evaluated')&&candidates.requests===0);
 await open('/infrastructure'+href.split('#')[0]);
 const stale=await js(`const d=document.querySelector('.capacity-placements');d.dataset.href=d.dataset.href.replace(/generation=\\d+/,'generation=41');d.open=true;await new Promise(r=>setTimeout(r,300));const a=d.querySelector('a.capacity-refresh');if(!a)return false;const u=new URL(a.href);return u.pathname==='/infrastructure'&&u.searchParams.get('tab')==='capacity'&&u.searchParams.get('cluster')==='one'&&u.searchParams.get('pool_id')!==null&&u.hash.startsWith('#capacity-')&&d.textContent.includes('newer simulation')&&!d.querySelector('tr[data-moved]')`);
 check('stale placements offer a scoped reload',stale===true);
 if(stale===true){const reload=await js(`return document.querySelector('a.capacity-refresh').getAttribute('href')`);await open(reload);check('reload keeps the pool open',await js(`return document.querySelector('.capacity-detail[open]')!==null`));}
 await open('/node-optimization?cluster=one');check('legacy navigation',await js(`return location.pathname==='/infrastructure'&&new URLSearchParams(location.search).get('tab')==='capacity'`));
 await open('/infrastructure?tab=capacity&cluster=two');check('cluster isolation',await js(`return document.body.innerText.includes('other-cluster-only')&&!document.body.innerText.includes('applications')`));
} catch(e){console.error(e);failures++} finally {chrome.kill();process.exitCode=failures?1:0}
