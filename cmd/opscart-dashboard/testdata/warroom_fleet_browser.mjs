import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [base, chromeBin, tmp, shots] = process.argv.slice(2);
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok ? '' : `: ${detail}`}`);
  if (!ok) failures++;
};

try {
  let port;
  for (let i = 0; i < 150 && !port; i++) {
    await sleep(100);
    const file = join(profile, 'DevToolsActivePort');
    if (existsSync(file)) port = readFileSync(file, 'utf8').split('\n')[0];
  }
  if (!port) throw new Error('Chrome did not start');
  const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find(p => p.type === 'page');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(resolve => ws.addEventListener('open', resolve, { once: true }));
  let seq = 0;
  const pending = new Map(), waiters = [], exceptions = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
    } else if (msg.method) {
      for (const waiter of waiters.filter(w => w.method === msg.method)) {
        waiters.splice(waiters.indexOf(waiter), 1); waiter.resolve();
      }
    }
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const loaded = () => new Promise(resolve => waiters.push({ method: 'Page.loadEventFired', resolve }));
  const js = async expression => {
    const result = await send('Runtime.evaluate', { expression: `(async()=>{${expression}})()`, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || expression);
    return result.result.value;
  };
  const open = async path => {
    const l = loaded();
    await send('Page.navigate', { url: base + path });
    await l;
    await sleep(220);
  };
  const waitFor = async expression => {
    for (let i = 0; i < 50; i++) {
      try { if (await js(`return ${expression};`)) return true; } catch { /* navigation can replace the context */ }
      await sleep(100);
    }
    return false;
  };
  const screenshot = async (name, width = 1440, height = 900) => {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await sleep(150);
    const { data } = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
    writeFileSync(join(shots, name + '.png'), Buffer.from(data, 'base64'));
    const size = await js('return {scroll:document.documentElement.scrollWidth, viewport:innerWidth};');
    check(`${name} has no horizontal overflow`, size.scroll <= size.viewport + 1, JSON.stringify(size));
  };
  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64') } });
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

  await open('/warroom?cluster=east');
  await screenshot('01-single-cluster');
  const allLink = await js("return document.querySelector('.picker-all').getAttribute('href');");
  check('ALL from War Room targets aggregate', allLink === '/warroom?scope=all', allLink);
  await js("document.querySelector('.fleet-picker summary').click(); document.querySelector('.picker-all').click(); return true;");
  check('clicking ALL stays in War Room', await waitFor("location.pathname === '/warroom' && new URLSearchParams(location.search).get('scope') === 'all'"));
  await js('history.back(); return true;');
  check('browser Back restores single cluster', await waitFor("new URLSearchParams(location.search).get('cluster') === 'east'"));
  await js('history.forward(); return true;');
  check('browser Forward restores aggregate', await waitFor("new URLSearchParams(location.search).get('scope') === 'all'"));
  await send('Page.reload');
  check('refresh preserves aggregate scope', await waitFor("document.readyState === 'complete' && new URLSearchParams(location.search).get('scope') === 'all'"));
  await screenshot('02-all-clusters');
  check('War Room active and All Clusters selected', await js("return !!document.querySelector('.nav-item.active[href^=\"/warroom\"]') && document.querySelector('.picker-label').textContent.trim() === 'All Clusters';"));
  check('identical workloads remain separate', await js("return [...document.querySelectorAll('a.room-row')].filter(r=>r.textContent.includes('checkout-0')).length >= 2;"));
  const westLink = await js("return [...document.querySelectorAll('.fleet-picker nav a')].find(a=>a.title==='west')?.getAttribute('href') || ''; ");
  await open(westLink);
  check('selecting west opens its single-cluster War Room', await js("return location.pathname === '/warroom' && new URLSearchParams(location.search).get('cluster') === 'west' && !document.querySelector('.room-fleet-row');"));
  await open('/fleet');
  check('Fleet Overview keeps its ALL destination', await js("return !!document.querySelector('.fleet-nav.active') && document.querySelector('.picker-all').getAttribute('href') === '/fleet';"));

  await open('/warroom?scope=all&severity=critical');
  await screenshot('03-critical', 1920, 1080);
  await open('/warroom?scope=all&origin=west');
  await screenshot('04-cluster-filtered', 1280, 800);
  check('cluster filter selects west only', await js("return [...document.querySelectorAll('a.room-row .room-cluster')].every(e=>e.textContent.trim()==='west');"));
  await open('/warroom?scope=all&q=west');
  await screenshot('05-cross-cluster-search');
  await open('/warroom?scope=all');
  await js("document.querySelector('.room-coverage').open=true; return true;");
  await screenshot('06-partial-availability');
  await screenshot('07-identical-workloads', 1280, 800);

  const saved = '/warroom?scope=all&origin=west&severity=critical&q=checkout&page=1';
  await open(saved);
  const href = await js("return document.querySelector('.wr-actions .investigate-btn')?.getAttribute('href') || ''; ");
  check('investigation carries west and return route', href.includes('cluster=west') && href.includes('return='), href);
  if (href) {
    await open(href);
    await screenshot('08-investigation');
    const back = await js("return document.querySelector('.back-link')?.getAttribute('href') || ''; ");
    check('back link restores aggregate state', back.includes('scope=all') && back.includes('origin=west') && back.includes('severity=critical'), back);
    if (back) await open(back);
    await screenshot('09-return-filtered');
  }
  await open('/warroom?scope=all&origin=healthy');
  await screenshot('10-healthy-empty');
  await open('/warroom?scope=all&origin=unavailable');
  await screenshot('15-selected-unavailable');
  check('unavailable cluster has unknown counters', await js("return document.querySelector('.oc-metrics strong').textContent.trim() === '—' && document.querySelector('.room-coverage').textContent.includes('Current findings unavailable');"));
  await open('/warroom?scope=all&origin=east');
  const ai = await js("return document.querySelector('.ai-chip')?.getAttribute('href') || ''; ");
  if (ai) await open(ai);
  await screenshot('11-ai-disabled');
  await open('/warroom?scope=all&q=aks-production-very-long-region-cluster-01');
  await screenshot('12-long-cluster-name');
  check('long cluster name is discoverable', await js("return !!document.querySelector('.room-cluster[title=\"aks-production-very-long-region-cluster-01\"]');"));
  await open('/warroom?scope=all');
  await screenshot('13-narrow-768', 768, 900);
  await screenshot('14-mobile-390', 390, 844);
  check('no browser script exceptions', exceptions.length === 0, exceptions.join('; '));
  console.log(`screenshots: ${shots}`);
  if (failures) process.exitCode = 1;
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  chrome.kill();
}
