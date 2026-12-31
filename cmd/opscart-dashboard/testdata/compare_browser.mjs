// Browser checks for the Compare page. Run through TestCompareBrowser.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const [base, chromeBin, tmp, shots, downloads] = process.argv.slice(2);
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok ? '' : `: ${detail}`}`);
  if (!ok) failures++;
};

const connect = async url => {
  const ws = new WebSocket(url);
  await new Promise(resolve => ws.addEventListener('open', resolve, { once: true }));
  let seq = 0;
  const pending = new Map(), listeners = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
    } else if (msg.method) listeners.forEach(listener => listener(msg));
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  return { send, on: listener => listeners.push(listener) };
};

try {
  let port;
  for (let i = 0; i < 150 && !port; i++) {
    await sleep(100);
    const file = join(profile, 'DevToolsActivePort');
    if (existsSync(file)) port = readFileSync(file, 'utf8').split('\n')[0];
  }
  if (!port) throw new Error('Chrome did not start');
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const { send, on } = await connect(targets.find(p => p.type === 'page').webSocketDebuggerUrl);
  const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  const browser = await connect(version.webSocketDebuggerUrl);
  await browser.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads });

  const [username, password] = process.env.REVIEW_AUTH.split(':');
  const exceptions = [], foreign = [];
  let hold = null, held = null;
  on(msg => {
    const p = msg.params;
    if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
    } else if (msg.method === 'Fetch.authRequired') {
      send('Fetch.continueWithAuth', { requestId: p.requestId,
        authChallengeResponse: { response: 'ProvideCredentials', username, password } });
    } else if (msg.method === 'Fetch.requestPaused') {
      if (!p.request.url.startsWith(base) && !p.request.url.startsWith('data:')) foreign.push(p.request.url);
      if (hold && p.request.url.includes(hold)) held = p.requestId;
      else send('Fetch.continueRequest', { requestId: p.requestId });
    }
  });
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Fetch.enable', { handleAuthRequests: true });
  const size = (width, height) =>
    send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  await size(1440, 1000);

  const js = async expression => {
    const result = await send('Runtime.evaluate',
      { expression: `(async()=>{${expression}})()`, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || expression);
    return result.result.value;
  };
  const waitFor = async expression => {
    for (let i = 0; i < 80; i++) {
      try { if (await js(`return document.readyState === 'complete' && !!(${expression});`)) return true; } catch { /* navigating */ }
      await sleep(50);
    }
    return false;
  };
  const open = async path => {
    await send('Page.navigate', { url: base + path });
    await waitFor(`location.pathname + location.search === ${JSON.stringify(path)}`);
  };
  // Acts and waits for the page it navigates to.
  const navigate = async action => {
    await js(`window.previousPage = true; ${action}; return true;`);
    await waitFor('!window.previousPage');
  };
  const screenshot = async name => {
    const { data } = await send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(join(shots, name + '.png'), Buffer.from(data, 'base64'));
  };
  const choose = (name, value) => js(`const s = document.querySelector('select[name="${name}"]');
    s.value = ${JSON.stringify(value)}; s.dispatchEvent(new Event('change', { bubbles: true })); return true;`);
  const listed = name => waitFor(`!document.querySelector('select[name="${name}"]').disabled &&
    document.querySelector('select[name="${name}"]').options.length > 1`);
  const state = () => js(`const rows = [...document.querySelectorAll('.cmp-row')];
    const value = n => document.querySelector('select[name="' + n + '"]').value;
    return { rows: rows.length, names: rows.map(r => r.querySelector('button span:last-child').textContent),
      range: document.querySelector('.oc-pager [role=status]')?.textContent.trim(),
      hidden: document.querySelector('[data-results]').hidden,
      selection: ['ref_cluster', 'ref_ns', 'tgt_cluster', 'tgt_ns'].map(value).join(' '),
      tiles: [...document.querySelectorAll('.cmp-summary a')].map(a => a.textContent.replace(/\\s+/g, ' ').trim()) };`);
  // Changes a filter control and waits for the replaced results, without a
  // navigation.
  const filter = async (name, value) => {
    await js(`window.samePage = true; window.oldBody = document.querySelector('[data-live=body]');
      const c = document.querySelector('.cmp-filters [name="${name}"]');
      if (c.type === 'checkbox') c.checked = ${JSON.stringify(value)}; else c.value = ${JSON.stringify(value)};
      c.dispatchEvent(new Event(c.type === 'search' ? 'input' : 'change', { bubbles: true })); return true;`);
    await waitFor('window.samePage && document.querySelector("[data-live=body]") !== window.oldBody');
  };
  const press = async (key, code, text) => {
    for (const type of ['keyDown', 'keyUp']) {
      await send('Input.dispatchKeyEvent', { type, key, code: key, windowsVirtualKeyCode: code,
        text: type === 'keyDown' ? text : undefined });
    }
  };

  // Navigation and selection.
  await open('/settings?cluster=east');
  await navigate(`[...document.querySelectorAll('.nav-item')].find(a => a.textContent.trim() === 'Compare').click()`);
  check('sidebar opens Compare on the viewed cluster',
    await js(`return location.pathname === '/compare' && document.querySelector('.nav-item.active').textContent.trim() === 'Compare';`));
  check('empty state', await js(`return document.body.textContent.includes('No comparison selected');`));
  await listed('ref_ns');
  await choose('ref_ns', 'orders');

  // A slow reply for a cluster chosen earlier must not replace a newer one.
  hold = 'namespaces?cluster=west';
  await choose('tgt_cluster', 'west');
  for (let i = 0; i < 50 && !held; i++) await sleep(50);
  hold = null;
  await choose('tgt_cluster', 'north');
  await waitFor(`document.querySelector('fieldset[data-side=tgt_cluster]').textContent.includes('No inventory')`);
  await send('Fetch.continueRequest', { requestId: held }).catch(() => {});
  await sleep(300);
  check('a late namespace reply is ignored', await js(`const s = document.querySelector('select[name=tgt_ns]');
    return s.options.length === 1 && document.querySelector('fieldset[data-side=tgt_cluster]').textContent.includes('No inventory');`));
  await screenshot('unavailable-cluster');

  await choose('tgt_cluster', 'west');
  await listed('tgt_ns');
  await choose('tgt_ns', 'orders');
  await navigate(`document.querySelector('.cmp-compare').click()`);
  let s = await state();
  check('compare shows the summary', s.tiles.join('|') ===
    '32 Total workloads|25 Unchanged|5 Changed|1 Reference only|1 Target only|0 Incomplete', s.tiles.join('|'));
  check('20 rows by default', s.rows === 20 && s.range === 'Showing 1–20 of 32 workloads', s.range);
  const visible = await js(`const box = document.querySelector('.cmp-scroll').getBoundingClientRect();
    return [...document.querySelectorAll('.cmp-row')].filter(r => r.getBoundingClientRect().bottom <= Math.min(box.bottom, innerHeight)).length;`);
  check('20 complete rows visible at 1440x1000', visible === 20, visible);
  await screenshot('comparison');

  // Expansion.
  await js(`[...document.querySelectorAll('.cmp-row button')].find(b => b.textContent.includes('worker')).click(); return true;`);
  const detail = await js(`const d = document.querySelector('.cmp-detail:not([hidden])'); return d?.textContent || '';`);
  check('expansion lists every difference', detail.includes('Image registry') && detail.includes('Image tag') &&
    detail.includes('Runtime health'), detail);
  await screenshot('expanded');

  // Changing the selection hides the old results and disables exports.
  await choose('tgt_ns', 'empty');
  s = await state();
  check('old results are hidden after a change', s.hidden && await js(`return [...document.querySelectorAll('[data-result]')].every(a => a.getAttribute('aria-disabled') === 'true');`));
  await choose('tgt_ns', 'orders');
  check('restoring the selection shows them again', !(await state()).hidden);

  // Swap, then compare the other direction.
  await js(`document.querySelector('.cmp-swap').click(); return true;`);
  s = await state();
  check('swap exchanges both sides', s.selection === 'west orders east orders' && s.hidden, s.selection);
  await navigate(`document.querySelector('.cmp-compare').click()`);
  s = await state();
  check('swapped comparison', s.selection === 'west orders east orders' && !s.hidden && s.names.includes('adopted'), s.selection);
  await choose('ref_cluster', 'east');
  await listed('ref_ns');
  check('a namespace the new cluster also lists is kept', (await state()).selection.startsWith('east orders'));
  check('identical sides are refused with an explanation', await js(`return document.querySelector('.cmp-compare').disabled &&
    !document.querySelector('[data-message=identical]').hidden;`));
  await choose('ref_cluster', 'west');
  await listed('ref_ns');
  await navigate(`document.querySelector('.cmp-actions a.cmp-action').click()`);
  s = await state();
  check('refresh keeps the compared selection', s.selection === 'west orders east orders' && s.rows === 20, s.selection);

  // Pagination and page size.
  await navigate(`document.querySelector('.oc-pager a[rel=next]').click()`);
  s = await state();
  check('next page', s.rows === 12 && s.range === 'Showing 21–32 of 32 workloads', s.range);
  await navigate(`document.querySelector('.oc-sizes a[aria-label="50 rows per page"]').click()`);
  s = await state();
  check('page size 50 returns to the first page', s.rows === 32 && s.range === 'Showing 1–32 of 32 workloads', s.range);
  await navigate(`document.querySelector('.oc-sizes a[aria-label="20 rows per page"]').click()`);

  // Filters.
  await filter('q', 'STEADY');
  s = await state();
  check('search ignores case', s.range === 'Showing 1–20 of 25 workloads (filtered)', s.range);
  await filter('q', '');
  await filter('diff', true);
  s = await state();
  check('differences only', s.rows === 7, s.rows);
  await screenshot('differences-only');
  await filter('field', 'image.tag');
  await filter('q', 'work');
  s = await state();
  check('filters combine', s.rows === 1 && s.names[0] === 'worker', s.names);
  await filter('q', 'nothing-here');
  check('no matching rows', await js(`return document.body.textContent.includes('No rows match the filters');`));
  await navigate(`document.querySelector('.cmp-filters a').click()`);
  await navigate(`document.querySelector('.cmp-summary a[data-status=changed]').click()`);
  s = await state();
  check('a summary count filters the table', s.rows === 5 && s.tiles[0] === '32 Total workloads', s.rows);

  // An export of an outdated review is refused on the page, and nothing is
  // saved. Refresh makes it work.
  await js(`await fetch('/__test/change'); [...document.querySelectorAll('[data-export]')].find(a => a.textContent.trim() === 'CSV').click(); return true;`);
  check('a refused export explains why', await waitFor(`!document.querySelector('[data-message=export]').hidden &&
    document.querySelector('[data-message=export]').textContent.includes('Configuration, workload pairing or coverage changed')`));
  await sleep(300);
  check('a refused export saves nothing', readdirSync(downloads).length === 0, readdirSync(downloads));
  await screenshot('export-refused');
  await navigate(`document.querySelector('[data-message=export] a').click()`);
  check('refresh after a refusal keeps the filter', (await state()).rows === 5);

  // Typing in the workload filter.
  await open('/compare?cluster=east&ref_cluster=west&ref_ns=orders&tgt_cluster=east&tgt_ns=orders&sort=name&size=50');
  check('the cluster switcher is hidden here', await js(`return getComputedStyle(document.querySelector('.fleet-picker')).display === 'none';`));
  check('comparing does not change the active cluster', await js(`return [...document.querySelectorAll('.sidebar .nav-item')]
    .filter(a => a.href.includes('cluster=')).every(a => a.href.endsWith('cluster=east'));`));
  const focusFilter = () => js(`window.samePage = true; const i = document.querySelector('.cmp-filters [type=search]');
    i.focus(); i.select(); return true;`);
  const at = () => js(`const e = document.activeElement; return { same: !!window.samePage, path: location.pathname,
    params: location.search, label: e.getAttribute('aria-label'), caret: e.selectionStart, value: e.value,
    scroll: scrollY, rows: document.querySelectorAll('.cmp-row').length,
    csv: document.querySelector('[data-export][href*=csv]').getAttribute('href') };`);
  await size(1440, 600);
  await focusFilter();
  await js(`scrollTo(0, 150); return true;`);
  await send('Input.insertText', { text: 'steady' });
  await sleep(100);
  check('nothing is requested before the debounce', (await at()).rows === 32);
  await waitFor(`document.querySelectorAll('.cmp-row').length === 25`);
  let f = await at();
  check('typing filters in place', f.same && f.path === '/compare' && f.label === 'Filter workloads' && f.caret === 6, JSON.stringify(f));
  check('scroll position is kept', f.scroll === 150, f.scroll);
  check('other choices, URL and export scope follow',
    ['q=steady', 'sort=name', 'size=50', 'cluster=east'].every(p => f.params.includes(p) && f.csv.includes(p)), f.params + ' ' + f.csv);
  await screenshot('interactive-search');
  await focusFilter();
  await send('Input.insertText', { text: 'pric' });
  await press('Enter', 13, '\r');
  await sleep(150);
  f = await at();
  check('Enter filters immediately, in place', f.same && f.rows === 1 && f.path === '/compare' && f.label === 'Filter workloads', JSON.stringify(f));
  await focusFilter();
  await send('Input.insertText', { text: 'check' });
  await press('Tab', 9);
  await sleep(600);
  f = await at();
  check('Tab moves focus without navigating', f.same && f.path === '/compare' && f.label === 'Kind' && f.rows === 1, JSON.stringify(f));

  // A slow earlier reply must not replace a newer one.
  hold = 'q=steady';
  held = null;
  await focusFilter();
  await send('Input.insertText', { text: 'steady' });
  for (let i = 0; i < 50 && !held; i++) await sleep(50);
  hold = null;
  await focusFilter();
  await send('Input.insertText', { text: 'pric' });
  await waitFor(`location.search.includes('q=pric')`);
  await send('Fetch.continueRequest', { requestId: held }).catch(() => {});
  await sleep(300);
  check('a superseded reply is ignored', (await at()).rows === 1);
  await focusFilter();
  await press('Backspace', 8);
  await waitFor(`document.querySelectorAll('.cmp-row').length === 32`);
  f = await at();
  check('clearing restores the rows', f.rows === 32 && !f.params.includes('q='), f.params);
  await size(1440, 1000);
  await open('/compare?ref_cluster=east&ref_ns=orders&tgt_cluster=west&tgt_ns=orders&status=changed');

  // Exports of the filtered rows.
  for (const label of ['CSV', 'Excel']) {
    await js(`[...document.querySelectorAll('.cmp-action')].find(a => a.textContent.trim() === '${label}').click(); return true;`);
  }
  for (let i = 0; i < 80 && readdirSync(downloads).filter(f => /\.(csv|xlsx)$/.test(f)).length < 2; i++) await sleep(100);
  check('both exports download', readdirSync(downloads).filter(f => /\.(csv|xlsx)$/.test(f)).length === 2, readdirSync(downloads));

  // Evidence states.
  await open('/compare?ref_cluster=east&ref_ns=orders&tgt_cluster=north&tgt_ns=orders');
  check('unavailable cluster is not reported as missing workloads',
    await js(`const t = document.body.textContent; return t.includes('Target cluster unavailable') && t.includes('Not comparable') && !t.includes('Missing');`));
  await screenshot('incomplete-evidence');
  await open('/compare?ref_cluster=east&ref_ns=empty&tgt_cluster=west&tgt_ns=empty');
  check('empty namespaces', await js(`return document.body.textContent.includes('Both namespaces are empty');`));

  // The page is the only vertical scroller, and the header stays with it.
  const shop = '/compare?ref_cluster=east&ref_ns=orders&tgt_cluster=west&tgt_ns=orders';
  await size(1366, 768);
  await open(shop);
  await js(`document.querySelector('.cmp-row button').click(); scrollTo(0, 450); return true;`);
  await sleep(100);
  check('sticky header without a nested scroller', await js(`const s = document.querySelector('.cmp-scroll');
    const head = s.querySelector('thead th').getBoundingClientRect();
    return Math.abs(head.top) < 2 && s.scrollHeight === s.clientHeight && getComputedStyle(s).overflowY === 'visible';`));
  check('detail columns align across groups', await js(`const d = document.querySelector('.cmp-detail:not([hidden]) .cmp-fields');
    const lefts = [...d.querySelectorAll('tbody tr:not(.cmp-group)')].map(r => Math.round(r.cells[r.cells.length - 1].getBoundingClientRect().left));
    return lefts.length > 1 && new Set(lefts).size === 1;`));

  // Tablet: the sidebar collapses, and both value columns fit.
  await size(820, 1180);
  await open(shop);
  await sleep(200);
  check('the sidebar starts collapsed on a tablet', await js(`return document.querySelector('.layout').classList.contains('rail');`));
  check('both value columns fit on a tablet', await js(`const s = document.querySelector('.cmp-scroll');
    return s.scrollWidth <= s.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth + 1;`));
  check('no tablet cell spills into the next', await js(`return [...document.querySelectorAll('.cmp-row>*')]
    .every(c => c.scrollWidth <= c.clientWidth + 1);`));
  await screenshot('tablet');

  // Phone: each row shows both values.
  await size(390, 844);
  await open(shop);
  check('no page overflow on a narrow screen', await js(`return document.documentElement.scrollWidth <= innerWidth + 1;`));
  check('a phone row labels both values', await js(`const cells = [...document.querySelector('.cmp-row').querySelectorAll('.cmp-value')];
    return cells.length === 2 && cells.every(c => c.getBoundingClientRect().right <= innerWidth && c.dataset.label);`));
  await js(`document.querySelector('.cmp-row button').click(); return true;`);
  check('phone details fit', await js(`return document.querySelector('.cmp-detail:not([hidden]) .cmp-fields').getBoundingClientRect().right <= innerWidth + 1;`));
  await screenshot('phone');

  check('no script errors', exceptions.length === 0, exceptions.join(' | '));
  check('no external requests', foreign.length === 0, foreign.join(' '));
} catch (error) {
  check('browser run', false, error.stack);
} finally {
  // The test removes the profile directory, so Chrome must be gone first.
  const gone = new Promise(resolve => chrome.once('exit', resolve));
  chrome.kill();
  await Promise.race([gone, sleep(5000)]);
  await sleep(200);
  process.exit(failures ? 1 : 0);
}
