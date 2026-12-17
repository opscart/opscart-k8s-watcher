// Browser interaction checks for the Incidents page. Run through
// TestIncidentsBrowser against its synthetic fixture; uses only Node built-ins
// and Chrome's DevTools protocol. Exits non-zero when any check fails.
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
    const r = await send('Runtime.evaluate',
      { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`${expr}: ${r.exceptionDetails.exception?.description}`);
    await sleep(120);
    return r.result.value;
  };
  const open = async path => {
    const l = loaded(); await send('Page.navigate', { url: base + path }); await l; await sleep(250);
  };
  // Navigation triggered from inside the page (link click, form submit).
  const navigate = async expr => { const l = loaded(); await js(expr); await l; await sleep(250); };
  // Real key presses; Enter carries text so Chrome activates the focused button.
  const keyCodes = { Enter: 13, Escape: 27, ArrowDown: 40 };
  const key = async k => {
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: k, code: k, windowsVirtualKeyCode: keyCodes[k],
      ...(k === 'Enter' ? { text: '\r' } : {}) });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key: k, code: k, windowsVirtualKeyCode: keyCodes[k] });
    await sleep(120);
  };
  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  const viewport = (width, height) =>
    send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  await viewport(1440, 1000);

  const helpers = `
    const group = name => [...document.querySelectorAll('.ir-group')]
      .find(g => g.querySelector('.ir-name').textContent.trim() === name);
    const state = g => ({ expanded: g.classList.contains('expanded'),
      aria: g.querySelector('.ir-toggle').getAttribute('aria-expanded'),
      visible: getComputedStyle(g.querySelector('.ir-detail')).display !== 'none',
      open: new URL(location.href).searchParams.get('open') });`;
  const east = '/incidents?cluster=east';

  // Expand and collapse through real clicks on the row and the toggle.
  await open(east);
  let s = await js(`${helpers}
    const g = group('checkout-api'); g.querySelector('.ir-row td[data-label="Namespace"]').click();
    const opened = state(g); g.querySelector('.ir-toggle').click();
    return { opened, closed: state(g), id: g.dataset.id };`);
  check('row click expands with aria-expanded and URL state',
    s.opened.expanded && s.opened.aria === 'true' && s.opened.visible && s.opened.open === s.id,
    JSON.stringify(s.opened));
  check('toggle click collapses and clears URL state',
    !s.closed.expanded && s.closed.aria === 'false' && !s.closed.visible && s.closed.open === null,
    JSON.stringify(s.closed));

  // Keyboard: Enter toggles, ArrowDown moves focus, Escape collapses.
  await js(`${helpers} group('checkout-api').querySelector('.ir-toggle').focus();`);
  await key('Enter');
  s = await js(`${helpers} return state(group('checkout-api'));`);
  check('Enter on the disclosure button expands', s.expanded && s.aria === 'true', JSON.stringify(s));
  await key('Escape');
  s = await js(`${helpers} return state(group('checkout-api'));`);
  check('Escape collapses the expanded group', !s.expanded && s.aria === 'false', JSON.stringify(s));
  await key('ArrowDown');
  s = await js(`return document.activeElement.closest('.ir-group')?.querySelector('.ir-name').textContent.trim();`);
  check('ArrowDown moves focus to the next resource', s === 'sandbox', s);

  // One resource with two findings: each keeps its own investigation.
  await open(east);
  s = await js(`${helpers}
    const g = group('checkout-api'); g.querySelector('.ir-toggle').click();
    return [...g.querySelectorAll('.ir-nested tbody tr')].map(r => ({
      finding: r.querySelector('th b').textContent, status: r.querySelector('.ir-status').textContent.trim(),
      investigate: r.querySelector('.ir-primary').getAttribute('href'),
      timeline: r.querySelector('.ir-timeline').getAttribute('href'),
      copy: r.querySelector('.ir-copy').dataset.href,
      oneRow: (() => { const a = r.querySelector('.ir-actions').children;
        return a[0].getBoundingClientRect().top === a[1].getBoundingClientRect().top ||
          Math.abs(a[0].getBoundingClientRect().bottom - a[2].getBoundingClientRect().bottom) < 12; })() }));`);
  const crash = s.find(f => f.finding === 'CrashLoopBackOff'), probe = s.find(f => f.finding === 'Probe Failure');
  check('expanded resource lists both classifications', s.length === 2 && crash && probe, JSON.stringify(s));
  check('Active and Reopened findings in one group',
    crash?.status === 'Active' && probe?.status === 'Reopened', JSON.stringify(s.map(f => f.status)));
  check('each Investigate names its own pod and classification',
    /pod=checkout-api-7d9f8c6b5-aaaaa&type=crash_loop/.test(crash?.investigate) &&
    /pod=checkout-api-7d9f8c6b5-bbbbb&type=probe_failure/.test(probe?.investigate) &&
    s.every(f => f.investigate.includes('cluster=east')), JSON.stringify(s.map(f => f.investigate)));
  check('copy link and timeline match their finding',
    s.every(f => f.copy === f.investigate && f.timeline === f.investigate + '#incident-timeline'));
  check('desktop actions sit on one row', s.every(f => f.oneRow));

  // Timeline navigation keeps the exact destination.
  await navigate(`${helpers} const g = group('checkout-api'); g.querySelector('.ir-toggle').click();
    g.querySelector('.ir-nested tbody tr .ir-timeline').click();`);
  s = await js(`return location.pathname + location.search + location.hash;`);
  check('Timeline navigates to the finding timeline', s === crash?.timeline, s);

  // Copy link: success writes the absolute investigation URL; failure explains.
  await open(east);
  s = await js(`${helpers}
    let written = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true,
      value: { writeText: text => { written = text; return Promise.resolve(); } } });
    const g = group('checkout-api'); g.querySelector('.ir-toggle').click();
    const button = g.querySelector('.ir-copy'); button.click();
    await new Promise(r => setTimeout(r, 50));
    return { hidden: button.hidden, label: button.getAttribute('aria-label'), title: button.title,
      status: button.parentElement.querySelector('.ir-copystatus').textContent, written,
      expected: new URL(button.dataset.href, location.origin).href };`);
  check('copy icon button is labelled',
    !s.hidden && /^Copy incident link for /.test(s.label) && s.title === 'Copy link',
    JSON.stringify(s));
  check('copy link success writes the absolute link', s.written === s.expected && s.status === 'Link copied',
    JSON.stringify(s));
  s = await js(`${helpers}
    Object.defineProperty(navigator, 'clipboard', { configurable: true,
      value: { writeText: () => Promise.reject(new Error('denied')) } });
    const status = group('checkout-api').querySelector('.ir-copystatus');
    group('checkout-api').querySelector('.ir-copy').click();
    await new Promise(r => setTimeout(r, 50));
    return { text: status.textContent, bad: status.classList.contains('bad') };`);
  check('copy failure shows guidance', s.bad && /Copy failed\. Use Investigate/.test(s.text), JSON.stringify(s));
  const noClipboard = await send('Page.addScriptToEvaluateOnNewDocument',
    { source: `Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });` });
  await open(east);
  s = await js(`return [...document.querySelectorAll('.ir-copy')].every(b => b.hidden) &&
    document.querySelectorAll('.ir-primary').length > 0;`);
  check('without clipboard access copy stays hidden and Investigate remains', s);
  await send('Page.removeScriptToEvaluateOnNewDocument', { identifier: noClipboard.identifier });

  // Count disclosure.
  await open(east);
  s = await js(`const d = document.querySelector('.ir-why'); d.querySelector('summary').click();
    return { open: d.open, text: d.querySelector('p').textContent.replace(/\\s+/g, ' '),
      strip: document.querySelector('.ir-strip').textContent.replace(/\\s+/g, ' ').trim(),
      warroom: document.querySelector('.ir-wr a')?.getAttribute('href') };`);
  check('Why counts differ discloses the explanation', s.open && /retained history/.test(s.text), s.text);
  check('strip shows live findings and open records',
    /^1 live critical finding now · 29 open incident records$/.test(s.strip),
    s.strip);
  check('War Room link keeps cluster scope', s.warroom === '/warroom?cluster=east', s.warroom);

  // Recurring filter through the real checkbox (auto-submits).
  await navigate(`document.querySelector('.ir-check input').click();`);
  s = await js(`return { url: location.search, groups: [...document.querySelectorAll('.ir-group .ir-name')]
    .map(n => n.textContent.trim()) };`);
  check('recurring filter keeps only reopened resources',
    /recurring=1/.test(s.url) && s.groups.join() === 'checkout-api', JSON.stringify(s));

  // All clusters, then navigate into the stale cluster.
  await open('/incidents?scope=all');
  s = await js(`return { cluster: [...document.querySelectorAll('td[data-label="Cluster"]')].map(t => t.textContent),
    links: [...document.querySelectorAll('.ir-primary')].map(a => new URL(a.href).searchParams.get('cluster')),
    strip: document.querySelector('.ir-strip').textContent.replace(/\\s+/g, ' ').trim() };`);
  check('all clusters shows rows from each cluster with cluster-scoped links',
    s.cluster.includes('east') && s.cluster.includes('west') && s.links.every(c => c === 'east' || c === 'west'),
    JSON.stringify(s.cluster));
  check('all-clusters strip counts reporting clusters only', /across 1 reporting cluster/.test(s.strip), s.strip);
  await navigate(`document.querySelector('a[href="/incidents?cluster=west"]').click();`);
  s = await js(`return { url: location.search, stale: document.body.textContent.includes('Stale data.'),
    strip: document.querySelector('.ir-strip').textContent.replace(/\\s+/g, ' ').trim(),
    retained: !!document.querySelector('.ir-hist'),
    live: document.body.textContent.includes('live critical finding') };`);
  check('navigating to the stale cluster keeps its scope', s.url === '?cluster=west', s.url);
  check('stale cluster claims no live findings and marks records retained',
    s.stale && s.retained && !s.live && /^No cluster in this view is currently reporting/.test(s.strip),
    JSON.stringify(s));

  // Desktop: the by-incident table fits without inner scrolling.
  await viewport(1440, 1000);
  await open(east + '&view=incident');
  s = await js(`const box = document.querySelector('.ir-scroll'); return box.scrollWidth - box.clientWidth;`);
  check('by-incident table fits at 1440px', s <= 0, String(s));

  // Intermediate widths: wide tables scroll inside their container only.
  for (const width of [1280, 1024]) {
    await viewport(width, 900);
    for (const view of ['', '&view=incident']) {
      await open(east + view);
      s = await js(`return document.documentElement.scrollWidth - innerWidth;`);
      check(`no page-level overflow at ${width}px${view ? ' by incident' : ''}`, s === 0, String(s));
    }
  }

  // Narrow viewport: stacked cards, no page-level horizontal overflow.
  await viewport(390, 850);
  await open(east);
  s = await js(`${helpers}
    const g = group('checkout-api'); g.querySelector('.ir-toggle').click();
    const actions = [...g.querySelectorAll('.ir-actions > :is(a,button)')].map(el => el.getBoundingClientRect());
    return { overflow: document.documentElement.scrollWidth - innerWidth,
      headHidden: document.querySelector('.ir-table > thead').getBoundingClientRect().height <= 1,
      expanded: state(g).expanded, inView: actions.every(r => r.right <= innerWidth && r.left >= 0) };`);
  check('narrow viewport has no page-level horizontal overflow', s.overflow === 0, String(s.overflow));
  check('narrow viewport stacks cards and keeps actions in view', s.headHidden && s.expanded && s.inView,
    JSON.stringify(s));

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
