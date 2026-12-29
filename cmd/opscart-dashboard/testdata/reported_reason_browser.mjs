// Browser acceptance checks for the reason an application reported, on the
// Evidence page. Run through TestReportedReasonBrowser against its synthetic
// fixture. Uses only Node built-ins and Chrome's DevTools protocol. With
// OPSCART_SCREENSHOTS=<dir> it also writes screenshots. Exits non-zero when
// any check fails.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [chromeBin, tmp] = process.argv.slice(2);
const fixture = JSON.parse(process.env.REASON_FIXTURE);
const shots = process.env.OPSCART_SCREENSHOTS || '';
const auth = 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
let failures = 0, passes = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ' — ' + JSON.stringify(detail).slice(0, 900)}`);
  ok ? passes++ : failures++;
};

const LABEL = 'Reason reported by the application', UNKNOWN = /does not interpret this kind of failure/;
const ABSENT = /reported no reason for this failure/, WITHHELD = /withheld it because it could not be shown safely/;
// What each pod's default view must say once its log is analyzed.
const cases = {
  'unknown-lab': s => s.reason === 'settlement window for 2026-12-20 is closed by treasury <img src=x onerror="window.__reason=1">' &&
    s.label === LABEL && UNKNOWN.test(s.note) && /^Check whether settlement window for 2026-12-20 is still closed/.test(s.next),
  'expired-lab': s => /^AADSTS7000222: The provided client secret keys for app '\[CLIENT_ID_1\]' are expired\.$/.test(s.reason) &&
    s.headline === 'Client secret has expired' && /example\.azconfig\.io/.test(s.next) && !/aka\.ms|0f1e2d3c/.test(s.text) &&
    /^Confirm with its issuer/.test(s.next) && !/^(Renew|Rotate)/.test(s.next),
  'nested-lab': s => s.reason === 'catalogue 2026-Q4 is sealed until the audit closes' && s.context === "Logged with Error creating bean with name 'pricing'" && /opening catalogue/.test(s.view) &&
    /CatalogueSealedException at Store\.java:77/.test(s.headline),
  'structured-lab': s => s.reason === 'corridor NORTH-3 is in blackout until dawn' && s.context === 'Logged with dispatch refused' && /E4417/.test(s.text),
  'withheld-lab': s => !s.reason && WITHHELD.test(s.note) && !ABSENT.test(s.text) && !/does not say why|S3cret/.test(s.text) && /authorized access/.test(s.next),
  'silent-lab': s => !s.reason && ABSENT.test(s.note) && !WITHHELD.test(s.text) && /Pipeline\.java line 40/.test(s.next),
  // Nothing separates the two failures: both are in view and neither leads.
  'competing-lab': s => s.headline === 'Several failures reported; none is shown to lead' && !s.reason && /tide table is out of date/.test(s.view) &&
    /chamber 2 is occupied/.test(s.view),
  'sidecar-lab': s => s.reason === 'schedule W52 has overlapping crews on vessel 9' && /container app/.test(s.run) && !/peer list/.test(s.text),
};

try {
  let port;
  for (let i = 0; i < 150 && !port; i++) {
    await sleep(100);
    const file = join(profile, 'DevToolsActivePort');
    if (existsSync(file)) port = readFileSync(file, 'utf8').split('\n')[0];
  }
  if (!port) throw new Error('Chrome did not start');
  const target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find(t => t.type === 'page');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener('open', r, { once: true }));
  let seq = 0;
  const pending = new Map(), waiters = [], problems = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id); pending.delete(msg.id);
      msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      problems.push(msg.params.exceptionDetails.text);
    } else if (msg.method === 'Runtime.consoleAPICalled') {
      problems.push(msg.params.args.map(a => a.value).join(' '));
    } else if (msg.method) {
      for (const w of waiters.filter(w => w.method === msg.method)) { waiters.splice(waiters.indexOf(w), 1); w.res(); }
    }
  });
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = ++seq; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params }));
  });
  const js = async expr => {
    const r = await send('Runtime.evaluate', { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(`${expr.slice(0, 120)}: ${r.exceptionDetails.exception?.description}`);
    return r.result.value;
  };
  const open = async (url, pod) => {
    const l = new Promise(res => waiters.push({ method: 'Page.loadEventFired', res }));
    await send('Page.navigate', { url: `${url}/investigate?cluster=opscart&ns=apps&pod=${pod}&type=crash_loop` });
    await l; await sleep(100);
  };
  const viewport = width => send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: width < 600 });
  const analyze = async () => {
    await js(`document.getElementById('inv-intel-body').dataset.marker = 'old'; document.getElementById('inv-intel-run').click();`);
    for (let i = 0; i < 150 && await js(`return !!document.querySelector('#inv-intel-body[data-marker]');`); i++) await sleep(40);
    await sleep(60);
  };
  const panel = () => js(`const p = document.getElementById('opscart-intelligence'), e = document.getElementById('inv-intel-evidence');
    const t = n => n ? n.textContent.replace(/\\s+/g, ' ').trim() : '', q = s => p.querySelector('#inv-intel-body > .inv-diag > .inv-intel-reason ' + s);
    const text = t(p), more = t(e);
    return { headline: [...document.getElementById('inv-intel-headline').childNodes].filter(n => n.nodeType === 3).map(n => n.textContent).join('').trim(),
      label: t(q('.inv-intel-reason-label')), reason: t(q('blockquote')), context: t(q('.inv-intel-reason-context')), note: t(q('.inv-intel-reason-note')),
      next: t(document.getElementById('inv-intel-next-text')), run: t(p.querySelector('.inv-intel-run-note')), text, more, view: text.replace(more, ''),
      markup: p.querySelectorAll('.inv-intel-reason img, .inv-intel-reason a, .inv-intel-reason script').length };`);
  const shot = async name => {
    if (!shots) return;
    await js(`document.getElementById('opscart-intelligence').scrollIntoView(); scrollBy(0, -20);`);
    await sleep(120);
    const r = await send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(join(shots, name + '.png'), Buffer.from(r.data, 'base64'));
  };
  const state = async url => (await fetch(`${url}/__test/state`, { headers: { Authorization: auth } })).json();
  const providerCalls = async () => (await (await fetch(`${fixture.provider}/__control`)).json()).calls;

  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });

  const seen = {};
  for (const { name: server, url } of fixture.servers) {
    await viewport(1440);
    for (const [pod, want] of Object.entries(cases)) {
      await open(url, pod);
      const before = await panel(), r0 = (await state(url)).reads.opscart || 0;
      check(`${server} ${pod}: no reason is claimed before a log is read`, !before.reason && !before.note, before);
      await analyze();
      const s = await panel();
      check(`${server} ${pod}: the view after analysis`, want(s), s);
      check(`${server} ${pod}: one log read`, (await state(url)).reads.opscart === r0 + 1);
      check(`${server} ${pod}: the reason is text, shown once`, s.markup === 0 && (!s.reason || s.text.split(s.reason).length === 2), s.text);
      // AI configuration changes nothing about the local diagnosis.
      if (seen[pod]) check(`${pod}: the same with AI disabled and enabled`, JSON.stringify([s.headline, s.reason, s.note, s.next]) === seen[pod]);
      seen[pod] = JSON.stringify([s.headline, s.reason, s.note, s.next]);
      if (server === 'ai-disabled') await shot(`${pod}-1440`);
    }
    // Reloading forgets the reason; the browser kept nothing.
    await open(url, 'unknown-lab');
    const after = await panel();
    check(`${server}: a reload shows no reason`, !after.reason && !/settlement window/.test(after.text), after.text);
    check(`${server}: nothing in browser storage`, await js(`return localStorage.length + sessionStorage.length + (await indexedDB.databases()).length;`) === 0);
    check(`${server}: markup in a log did not run`, await js(`return window.__reason === undefined;`));
  }
  check('no provider call', (await providerCalls()) === 0);

  for (const width of [1024, 768, 390]) {
    await viewport(width);
    const over = [];
    for (const pod of ['unknown-lab', 'expired-lab', 'nested-lab', 'competing-lab']) {
      await open(fixture.servers[0].url, pod); await analyze();
      await js(`document.getElementById('inv-intel-evidence').open = true;`);
      const wide = await js(`return document.documentElement.scrollWidth > innerWidth || [...document.querySelectorAll('.inv-intel-reason, .inv-intel-reason *')]
        .some(e => e.getBoundingClientRect().right > innerWidth + 1 || e.scrollWidth > e.clientWidth + 1 && e.tagName !== 'SPAN');`);
      if (wide) over.push(pod);
      await js(`document.getElementById('inv-intel-evidence').open = false;`);
      if (width !== 1024) await shot(`${pod}-${width}`);
    }
    check(`${width}px: the reason fits`, over.length === 0, over);
  }
  check('no console output or page exception', problems.length === 0, problems);
  ws.close();
} catch (err) {
  console.log('FAIL harness — ' + err.message);
  failures++;
} finally {
  const exited = new Promise(res => chrome.once('exit', res));
  chrome.kill();
  await Promise.race([exited, sleep(5000)]);
}
console.log(failures ? `${failures} browser check(s) failed, ${passes} passed` : `all ${passes} browser checks passed`);
process.exit(failures ? 1 : 0);
