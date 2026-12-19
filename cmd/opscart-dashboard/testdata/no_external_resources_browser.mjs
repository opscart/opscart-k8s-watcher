// Verifies that OpsCart-owned dashboard pages request no resource from a host
// other than the dashboard itself (fonts included). Chrome runs with every
// external host unresolvable, so a stray request is also visible as a failure.
// Run through TestDashboardPagesRequestNoExternalResources.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';

const [base, chromeBin, tmp] = process.argv.slice(2);
const auth = 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ' — ' + detail}`);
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
  const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find(t => t.type === 'page');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener('open', r, { once: true }));
  let seq = 0;
  const pending = new Map(), waiters = [], requests = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id); pending.delete(msg.id);
      msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result);
    } else if (msg.method === 'Network.requestWillBeSent') {
      requests.push(msg.params.request.url);
    } else if (msg.method) {
      for (const w of waiters.filter(w => w.method === msg.method)) { waiters.splice(waiters.indexOf(w), 1); w.res(); }
    }
  });
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = ++seq; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params }));
  });
  await send('Page.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });

  const origin = new URL(base).origin;
  const paths = ['/', '/warroom', '/infrastructure', '/namespaces', '/optimizations', '/incidents?cluster=east',
    '/security', '/waste', '/node-optimization', '/node-optimization/evidence', '/settings'];
  for (const path of paths) {
    const before = requests.length;
    const loaded = new Promise(res => waiters.push({ method: 'Page.loadEventFired', res }));
    await send('Page.navigate', { url: base + path });
    await Promise.race([loaded, sleep(8000)]);
    await sleep(300);
    const external = requests.slice(before).filter(u => /^https?:/.test(u) && new URL(u).origin !== origin);
    check(`${path} requests no external resource`, external.length === 0, external.join(', '));
    const fonts = await send('Runtime.evaluate', { returnByValue: true, expression:
      `[...document.querySelectorAll('link[href]')].map(l => l.href).filter(h => /fonts\\.(googleapis|gstatic)/.test(h)).length` });
    check(`${path} has no font service link`, fonts.result.value === 0);
  }
  ws.close();
} catch (err) {
  console.log('FAIL harness — ' + err.message);
  failures++;
} finally {
  const exited = new Promise(res => chrome.once('exit', res));
  chrome.kill();
  await Promise.race([exited, sleep(5000)]);
}
console.log(failures ? `${failures} browser check(s) failed` : 'all browser checks passed');
process.exit(failures ? 1 : 0);
