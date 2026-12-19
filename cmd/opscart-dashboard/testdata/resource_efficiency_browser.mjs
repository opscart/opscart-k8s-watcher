// Browser interaction checks for the Resource Hygiene page. Run through
// TestResourceEfficiencyBrowser; uses only Node built-ins and Chrome's
// DevTools protocol. Exits non-zero when any check fails.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';

const [base, chromeBin, tmp] = process.argv.slice(2);
const auth = 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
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
  const pending = new Map(), waiters = [], exceptions = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id); pending.delete(msg.id);
      msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
    } else if (msg.method) {
      for (const w of waiters.filter(w => w.method === msg.method)) { waiters.splice(waiters.indexOf(w), 1); w.res(); }
    }
  });
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = ++seq; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params }));
  });
  const loaded = () => new Promise(res => waiters.push({ method: 'Page.loadEventFired', res }));
  const js = async expr => {
    const r = await send('Runtime.evaluate', { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`${expr}: ${r.exceptionDetails.exception?.description}`);
    await sleep(120);
    return r.result.value;
  };
  const open = async () => { const l = loaded(); await send('Page.navigate', { url: base + '/waste?cluster=one' }); await l; await sleep(300); };
  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });

  const helpers = `
    const $ = id => document.getElementById(id);
    const visible = () => [...document.querySelectorAll('#resource-rows tr[data-id]')].filter(r => !r.hidden);
    const set = (el, value) => { el.value = value; el.dispatchEvent(new Event(el.tagName === 'INPUT' ? 'input' : 'change')); };
    const row = name => document.querySelector('tr[data-name="' + name + '"]');`;

  // Navigation and naming: Resource Hygiene sits under Governance with Security,
  // and the page presents no monetary or FinOps content.
  await open();
  const nav = await js(`return { h1: document.querySelector('h1').textContent, title: document.title,
    labels: [...document.querySelectorAll('.nav-label')].map(l => l.textContent.trim()),
    active: document.querySelector('.nav-item.active')?.textContent.trim(),
    governance: [...document.querySelectorAll('.nav-section')].find(s => s.querySelector('.nav-label')?.textContent.trim() === 'Governance')
      ?.querySelectorAll('.nav-item').length,
    money: /\$\s?\d|finops|savings|pricing|efficiency/i.test(document.body.innerText) };`);
  check('Resource Hygiene is the heading, title and active Governance item',
    nav.h1 === 'Resource Hygiene' && nav.title.startsWith('Resource Hygiene') && nav.active === 'Resource Hygiene' &&
    nav.governance === 2 && nav.labels.includes('Governance') && !nav.labels.includes('Efficiency') && !nav.money, JSON.stringify(nav));

  // Sorting: unknown values sort last in both directions.
  for (const [key, tab, unknown] of [['age', 'all', 'migrate'], ['capacity', 'Storage', 'ledger-archive']]) {
    for (const direction of ['ascending', 'descending']) {
      await open();
      const last = await js(`${helpers}
        document.querySelector('[data-tab="${tab}"]').click(); set($('page-size'), '50');
        const button = document.querySelector('[data-sort="${key}"]');
        button.click(); ${direction === 'descending' ? 'button.click();' : ''}
        const names = visible().map(r => r.dataset.name);
        const known = visible().filter(r => r.dataset['${key}'] !== '').map(r => Number(r.dataset['${key}']));
        const sorted = known.every((v, i) => i === 0 || (${direction === 'ascending' ? 'known[i - 1] <= v' : 'known[i - 1] >= v'}));
        return { tail: names[names.length - 1], sorted, names };`);
      check(`${key} ${direction}: unknown sorts last`, last.tail === unknown && last.sorted, JSON.stringify(last.names.slice(-3)));
    }
  }

  // Inspection: aria-expanded always reflects panel visibility.
  await open();
  let state = await js(`${helpers}
    const inspect = row('ledger-data').querySelector('.inspect-button'); inspect.click();
    const panel = $(inspect.getAttribute('aria-controls'));
    const opened = inspect.getAttribute('aria-expanded') === 'true' && !panel.hidden;
    set($('resource-search'), 'zzz-no-match'); set($('resource-search'), '');
    const restored = inspect.getAttribute('aria-expanded') === String(!panel.hidden);
    panel.querySelector('.close-detail').click();
    return { opened, restored, closed: inspect.getAttribute('aria-expanded') === 'false' && panel.hidden,
             focus: document.activeElement === inspect };`);
  check('inspection opens with aria-expanded=true', state.opened);
  check('inspection state stays synchronized across filtering', state.restored);
  check('closing returns focus and aria-expanded=false', state.closed && state.focus);

  // Selection persists across pages and filters, and explains filter override.
  await open();
  state = await js(`${helpers}
    row('web-00').querySelector('.row-select').click();
    $('next-page').click(); $('previous-page').click();
    const persisted = row('web-00').querySelector('.row-select').checked;
    set($('namespace-filter'), 'payments');
    return { persisted, notice: $('selection-count').textContent, scope: $('export-scope').textContent,
             flagged: $('resource-efficiency').classList.contains('selection-overrides') };`);
  check('selection persists across pagination', state.persisted);
  check('hidden selection is explained', /1 hidden by current filters/.test(state.notice) && /filters are ignored/.test(state.notice), state.notice);
  check('export scope states that filters are ignored', /1 selected resource \(filters ignored\)/.test(state.scope), state.scope);
  check('selection override is highlighted', state.flagged);

  // Drilldowns show exactly the set each card or bar counts.
  await open();
  state = await js(`${helpers}
    const card = metric => document.querySelector('[data-metric="' + metric + '"] strong').textContent.trim();
    const count = () => $('result-count').textContent;
    document.querySelector('[data-metric="zero"]').click(); const zero = [card('zero'), count()];
    set($('resource-search'), 'ledger'); document.querySelector('[data-metric="Retention"]').click();
    const retention = [card('Retention'), count(), $('resource-search').value];
    const bar = document.querySelector('.bar-row[data-category="Storage"]'); bar.click();
    const storage = [bar.querySelector('strong').textContent.trim(), count()];
    const nsBar = document.querySelector('.bar-row[data-namespace="analytics"]'); nsBar.click();
    return { zero, retention, storage, ns: [$('namespace-filter').value, nsBar.querySelector('strong').textContent.trim(), count()] };`);
  check('zero-replica card drilldown matches card', state.zero[1].startsWith(state.zero[0] + ' resource'), JSON.stringify(state.zero));
  check('retention card drilldown resets filters and matches findings', state.retention[2] === '' && state.retention[1].endsWith(state.retention[0] + ' findings'), JSON.stringify(state.retention));
  check('category bar drilldown matches findings', state.storage[1].endsWith(state.storage[0] + ' findings'), JSON.stringify(state.storage));
  check('namespace bar drilldown filters namespace', state.ns[0] === 'analytics' && state.ns[2].endsWith(state.ns[1] + ' findings'), JSON.stringify(state.ns));

  // Clipboard failure falls back to a selected command and instructions.
  await open();
  state = await js(`${helpers}
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject(new Error('denied')) } });
    const r = row('ledger-data'); r.querySelector('.inspect-button').click();
    const panel = document.getElementById('detail-' + r.dataset.id); panel.querySelector('.copy-command').click();
    await new Promise(res => setTimeout(res, 100));
    return { status: panel.querySelector('.copy-status').textContent, selection: String(window.getSelection()) };`);
  check('clipboard failure shows manual-copy fallback', /press Ctrl\+C/.test(state.status) && state.selection.startsWith('kubectl get pvc'), JSON.stringify(state));

  // Export: a valid selection downloads; a stale selection reports why.
  await open();
  state = await js(`${helpers}
    row('ledger-data').querySelector('.row-select').click(); row('cache').querySelector('.row-select').click();
    document.querySelector('[data-format="csv"]').click();
    for (let i = 0; i < 40 && /Preparing/.test($('export-status').textContent); i++) await new Promise(r => setTimeout(r, 50));
    return $('export-status').textContent;`);
  check('selected export downloads', /^Downloaded resource-hygiene\.csv/.test(state), state);
  await fetch(base + '/__test/rescan');
  state = await js(`${helpers}
    document.querySelector('[data-format="xlsx"]').click();
    for (let i = 0; i < 40 && /Preparing|Downloaded/.test($('export-status').textContent); i++) await new Promise(r => setTimeout(r, 50));
    return { text: $('export-status').textContent, error: $('export-status').classList.contains('error') };`);
  check('stale selection export shows actionable error', state.error && /Reload the page/.test(state.text) && /1 of 2/.test(state.text), state.text);

  // Presentation: empty Other tab hidden, kind badges, indicators, chart axis.
  await open();
  state = await js(`${helpers}
    const badge = kind => document.querySelector('.type-badge[data-kind="' + kind + '"]');
    const color = el => el && getComputedStyle(el).color;
    const axes = [...document.querySelectorAll('.eff-charts .eff-panel')].map(panel => {
      const scale = panel.querySelector('.axis-scale'), width = scale.getBoundingClientRect().width;
      const ticks = [...scale.children].map(t => Number(t.textContent));
      const max = Math.max(...[...panel.querySelectorAll('.bar-row strong')].map(n => Number(n.textContent)));
      const bars = [...panel.querySelectorAll('.bar-row:not([hidden])')].filter(r => r.offsetParent).map(r => ({
        ratio: r.querySelector('.bar').getBoundingClientRect().width / width,
        want: Number(r.querySelector('strong').textContent) / max }));
      const tickPos = [...scale.children].map(t => parseFloat(t.style.left) / 100);
      return { ticks, max, bars, tickPos };
    });
    return { other: !!document.querySelector('[data-tab="Other"]'),
      kinds: ['PersistentVolumeClaim', 'Deployment', 'ReplicaSet', 'Job', 'CronJob', 'StatefulSet'].map(k => color(badge(k))),
      indicators: [...document.querySelectorAll('#resource-rows tr[data-id] .finding-pill')]
        .every(p => getComputedStyle(p, '::before').content !== 'none' && p.dataset.category),
      axes };`);
  check('empty Other category has no tab', !state.other);
  check('type badges differ by kind and unlisted kinds stay neutral',
    new Set(state.kinds.slice(0, 5)).size === 5 && state.kinds.every(Boolean), JSON.stringify(state.kinds));
  check('every finding carries an indicator', state.indicators);
  check('axis starts at zero with at most six ticks within range', state.axes.every(a =>
    a.ticks[0] === 0 && a.ticks.length <= 6 && a.ticks.every(t => t <= a.max) &&
    a.ticks.every((t, i) => Math.abs(a.tickPos[i] - t / a.max) < 0.001)), JSON.stringify(state.axes.map(a => a.ticks)));
  check('bar lengths stay proportional to counts on the axis scale', state.axes.every(a =>
    a.bars.every(b => Math.abs(b.ratio - b.want) < 0.02)), JSON.stringify(state.axes.map(a => a.bars)));

  await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 850, deviceScaleFactor: 1, mobile: true });
  await open();
  state = await js(`const tabs = [...document.querySelectorAll('.tabs button')];
    return { overflow: document.documentElement.scrollWidth - innerWidth,
      controls: [...document.querySelectorAll('.inventory-controls label')]
        .every(l => l.getBoundingClientRect().right <= innerWidth),
      tabs: tabs.every(t => t.scrollWidth <= t.clientWidth + 1) };`);
  check('390px filters fit the viewport and tab labels are not clipped',
    state.overflow === 0 && state.controls && state.tabs, JSON.stringify(state));
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });

  for (const [cluster, want] of [['single', [0, 1]], ['large', [0, 500, 1000]], ['empty', null]]) {
    const l = loaded(); await send('Page.navigate', { url: base + '/waste?cluster=' + cluster }); await l; await sleep(300);
    state = await js(`return { ticks: [...document.querySelectorAll('.eff-charts .eff-panel')].map(p =>
        p.querySelector('.bar-axis').hidden ? null : [...p.querySelectorAll('.axis-scale > span')].map(t => Number(t.textContent))),
      bars: document.querySelectorAll('.bar-row').length,
      overflow: document.documentElement.scrollWidth - innerWidth,
      labelClipped: [...document.querySelectorAll('.bar-row > span:first-child')].every(l => l.title === l.textContent) };`);
    const ok = want ? state.ticks.every(t => JSON.stringify(t) === JSON.stringify(want)) && state.labelClipped
      : state.bars === 0 && state.ticks.every(t => t === null);
    check(`chart axis for ${cluster} dataset`, ok && state.overflow === 0, JSON.stringify(state));
  }

  check('no uncaught page exceptions', exceptions.length === 0, exceptions.join(' | '));
  ws.close();
} catch (err) {
  console.log('FAIL harness — ' + err.message);
  failures++;
} finally {
  // Wait for exit so the profile directory can be removed by the Go test.
  const exited = new Promise(res => chrome.once('exit', res));
  chrome.kill();
  await Promise.race([exited, sleep(5000)]);
}
console.log(failures ? `${failures} browser check(s) failed` : 'all browser checks passed');
process.exit(failures ? 1 : 0);
