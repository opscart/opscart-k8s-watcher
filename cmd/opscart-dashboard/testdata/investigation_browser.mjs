// Browser checks for the Evidence page. Run through TestInvestigationBrowser
// against its synthetic fixture; uses only Node built-ins and Chrome's
// DevTools protocol. With OPSCART_SCREENSHOTS=<dir> it also writes review
// screenshots. Exits non-zero when any check fails.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [base, chromeBin, tmp] = process.argv.slice(2);
const shots = process.env.OPSCART_SCREENSHOTS || '';
const auth = 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
let failures = 0, passes = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ' — ' + detail}`);
  ok ? passes++ : failures++;
};

const NS = 'payments';
const pods = {
  checkout: 'checkout-api-7464f77dbb-nqk8k', ledger: 'ledger-worker-5c9d7f6b8-q2w4e',
  orders: 'orders-api-6d8f9c7b5-r7t2y', inventory: 'inventory-sync-58c7d9f6b-x2k4p',
  fraud: 'fraud-detection-6b7c8d9f5-vtrg5', deleted: 'billing-6f7d8c9b5-zz9qq',
  gateway: 'payments-gateway-7d9f8c6b4-m3n8p',
};
const incomplete = '/investigate?cluster=east&ns=reports&pod=report-builder-6c8d7f9b5-p7r2k&type=crash_loop';
const inv = (pod, type, cluster = 'east') => `/investigate?cluster=${cluster}&ns=${NS}&pod=${pod}&type=${type}`;
const checkout = inv(pods.checkout, 'crash_loop');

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
  const pending = new Map(), waiters = [], exceptions = [], consoleCalls = [], requests = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id); pending.delete(msg.id);
      msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
    } else if (msg.method === 'Runtime.consoleAPICalled') {
      consoleCalls.push(msg.params.type);
    } else if (msg.method === 'Network.requestWillBeSent') {
      requests.push(new URL(msg.params.request.url).pathname);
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
      { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(`${expr.slice(0, 120)}: ${r.exceptionDetails.exception?.description}`);
    return r.result.value;
  };
  const open = async path => {
    const l = loaded(); await send('Page.navigate', { url: base + path }); await l; await sleep(200);
  };
  const until = async (expr, ms = 5000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
      if (await js(`return !!(${expr});`)) return true;
    }
    return false;
  };
  const mode = m => fetch(`${base}/__test/logs?mode=${m}`, { headers: { Authorization: auth } }).then(r => r.text());
  const keyCodes = { Enter: 13, Escape: 27, Tab: 9 };
  const key = async (k, shift = false) => {
    const common = { key: k, code: k, windowsVirtualKeyCode: keyCodes[k], modifiers: shift ? 8 : 0 };
    await send('Input.dispatchKeyEvent', { type: 'keyDown', ...common, ...(k === 'Enter' ? { text: '\r' } : {}) });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...common });
    await sleep(80);
  };
  const viewport = (width, height = 1000) =>
    send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  const shot = async (name, full = true) => {
    if (!shots) return;
    // Full-page captures start at the top so the sticky sidebar stays aligned.
    if (full) await send('Runtime.evaluate', { expression: 'scrollTo(0, 0)' });
    await sleep(150);
    const m = await send('Page.getLayoutMetrics');
    const width = m.cssLayoutViewport.clientWidth;
    const height = full ? Math.min(Math.ceil(m.cssContentSize.height), 7000) : m.cssLayoutViewport.clientHeight;
    const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full,
      clip: { x: 0, y: full ? 0 : m.cssLayoutViewport.pageY, width, height, scale: 1 } });
    writeFileSync(join(shots, name + '.png'), Buffer.from(r.data, 'base64'));
  };
  // The workload summary: Pod details, opened to be measured, above OpsCart
  // Intelligence, each full width at its natural height, the observation's
  // labelled values in columns.
  const summaryLayout = `(() => {
    const top = document.querySelector('.inv-stack'), f = document.querySelector('.inv-diag'), o = document.querySelector('.inv-observe');
    const strip = document.getElementById('inv-pod-details');
    if (!top || !f || !o || !strip) return null;
    const was = strip.open;
    strip.open = true;
    const slack = p => { const kids = [...p.children].filter(c => c.getClientRects().length && !c.classList.contains('inv-sr')), last = kids.at(-1);
      return Math.round(p.getBoundingClientRect().bottom - parseFloat(getComputedStyle(p).paddingBottom) - last.getBoundingClientRect().bottom - parseFloat(getComputedStyle(last).marginBottom)); };
    const t = top.getBoundingClientRect(), fr = f.getBoundingClientRect(), or = o.getBoundingClientRect();
    const cells = [...o.querySelectorAll(':scope > .inv-rows > .inv-row')].map(r => r.getBoundingClientRect());
    const shape = { full: Math.abs(fr.width - t.width) <= 1 && or.width <= t.width + 1, stacked: fr.top >= or.bottom, closed: !was,
      slack: [slack(f), slack(o)], cols: new Set(cells.map(c => Math.round(c.left))).size, cells: cells.length,
      tallest: Math.round(Math.max(...cells.map(c => c.height))),
      fixed: [f, o].some(p => p.style.height || !['auto', '0px'].includes(getComputedStyle(p).minHeight)) };
    strip.open = was;
    return shape;
  })()`;
  // Natural height: no more than a few pixels between a panel's content and its edge.
  const natural = l => l && l.closed && l.full && l.stacked && !l.fixed && l.slack.every(g => g >= -1 && g <= 4) && l.tallest <= 90;
  const rows = `Object.fromEntries([...document.querySelectorAll('.inv-row')].map(r =>
    [r.children[0].textContent.trim(), r.children[1].textContent.trim()]))`;
  const logRequests = () => requests.filter(p => p === '/api/investigation/logs').length;
  const viewer = `({ status: document.getElementById('inv-log-status').dataset.state,
    statusText: document.getElementById('inv-log-status').textContent,
    error: document.getElementById('inv-log-error').hidden ? '' : document.getElementById('inv-log-error').textContent,
    errorState: document.getElementById('inv-log-error').dataset.state || '',
    lines: [...document.querySelectorAll('#inv-log-output .inv-ln')].map(l => l.textContent),
    count: document.getElementById('inv-log-count').textContent,
    load: document.getElementById('inv-log-load').textContent })`;
  const loadLogs = async () => {
    await js(`document.getElementById('inv-log-load').click();`);
    await until(`document.getElementById('inv-log-status').dataset.state !== 'loading'`);
    return js(`return ${viewer};`);
  };

  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  await viewport(1440);

  // ── Identity, observation and summary (CrashLoopBackOff, Spring Boot) ──
  await open('/warroom?cluster=east');
  await viewport(1440, 900);
  await js(`document.querySelectorAll('div[title^="Incident history will not survive"]').forEach(e=>e.remove());`);
  await shot('readme-warroom', false);
  await viewport(1440);
  await open(checkout);
  await shot('01-default-evidence');
  let s = await js(`return { h1: document.querySelector('h1').textContent,
    sev: document.querySelector('.inv-sev').textContent.trim(),
    cls: document.querySelector('.inv-pill').textContent, path: document.querySelector('.inv-path').textContent.replace(/\\s+/g, ' ').trim(),
    tab: document.querySelector('.inv-tab.active')?.textContent.trim(), back: document.querySelector('.back-link').getAttribute('href'),
    fresh: document.getElementById('inv-age').textContent.replace(/\\s+/g, ' ').trim(),
    headline: document.getElementById('inv-intel-headline').textContent.trim(), rows: ${rows},
    facts: document.querySelector('.inv-intel-summary').textContent };`);
  check('resource-first heading with severity and classification',
    s.h1 === 'checkout-api' && /Critical/.test(s.sev) && s.cls === 'CrashLoopBackOff', JSON.stringify(s));
  check('breadcrumb shows cluster, namespace, kind and focus pod',
    s.path === `east / payments / Deployment / Focus pod: ${pods.checkout} · app`, s.path);
  check('Evidence is the default tab and back link is validated',
    s.tab === 'Evidence' && s.back === '/warroom?cluster=east', JSON.stringify([s.tab, s.back]));
  check('freshness names a live read', /^Live details read (just now|\d+ seconds? ago)$/.test(s.fresh), s.fresh);
  check('current waiting reason is separate from previous termination',
    s.rows['Container state'] === 'Waiting' && s.rows['Waiting reason'] === 'CrashLoopBackOff' &&
    s.rows['Last termination'] === 'Error · exit code 1' && s.rows['Last termination at'] === '2026-12-18 16:55:10 UTC',
    JSON.stringify(s.rows));
  check('pod phase Running is separate from container readiness',
    s.rows['Pod phase'] === 'Running' && s.rows['Container ready'] === 'No' && s.rows['Restarts'] === '12',
    JSON.stringify(s.rows));
  check('OpsCart Intelligence leads with the engine finding, without a cause',
    s.headline === 'Container app exits with code 1' && /previous run ended with Error, exit code 1/.test(s.facts) &&
    !/because|caused|root cause|payments\.base-url/i.test(s.facts), s.facts);
  check('no log request on page load', logRequests() === 0, String(logRequests()));
  s = await js(`const intel = document.querySelector('.inv-intel'), observe = document.querySelector('.inv-observe'), logs = document.querySelector('.inv-logs');
    const after = (a, b) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    const next = intel.querySelector('[data-kind=next]');
    return { first: !observe.checkVisibility() && after(observe, intel) && after(intel, document.getElementById('inv-evidence-tabs')) && !logs.checkVisibility(),
      generic: document.querySelectorAll('.inv-check, .inv-hints, #inv-failure-title').length + [...document.querySelectorAll('h2')].filter(h => /Recommended (check|investigation)/.test(h.textContent)).length,
      cmd: next.querySelector('.inv-copy')?.dataset.copy, nextBottom: next.getBoundingClientRect().bottom,
      headTop: document.getElementById('inv-intel-headline').getBoundingClientRect().top, vh: innerHeight,
      jump: observe.querySelector('[data-log-jump]')?.textContent.trim(), local: intel.querySelector('.inv-intel-local')?.textContent,
      analyze: document.getElementById('inv-intel-run')?.textContent || '', unavailable: intel.querySelector('.inv-intel-analyze .inv-muted')?.textContent || '' };`);
  check('Intelligence leads with pod details and logs one action away; no generic hint cards remain', s.first && s.generic === 0 &&
    s.local === 'No data sent to AI' && s.analyze.trim() === 'Analyze logs locally', JSON.stringify(s));
  check('the next check carries the context-safe engine command and is visible without scrolling',
    s.cmd === `kubectl logs '${pods.checkout}' -n 'payments' -c 'app' --previous --context 'east'` && s.nextBottom <= s.vh && s.headTop < 400 &&
    /previous/i.test(s.jump || ''), JSON.stringify(s));
  s = await js(`const copies = sel => [...document.querySelectorAll(sel)].map(b => b.dataset.copy);
    return { menu: copies('#inv-kubectl .inv-copy'), intel: copies('.inv-intel .inv-copy'), open: document.getElementById('inv-kubectl').open };`);
  check('the kubectl menu starts closed and lists every read-only command once, with the cluster context', !s.open && s.menu.length === 6 &&
    new Set(s.menu).size === 6 && new Set(s.intel).size === s.intel.length && s.menu.every(c => c.includes("--context 'east'")) &&
    ['kubectl describe pod', 'kubectl get events', 'kubectl logs', 'kubectl rollout history', 'kubectl get deployment', 'kubectl top pod'].every(k => s.menu.some(c => c.startsWith(k))),
    JSON.stringify(s));
  s = await js(`const menu = document.getElementById('inv-kubectl'), sum = menu.querySelector('summary');
    let written = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: t => { written = t; return Promise.resolve(); } } });
    sum.click(); menu.querySelector('.inv-copy').click(); await new Promise(r => setTimeout(r, 50));
    const open = menu.open, box = menu.querySelector('.inv-menu-body').getBoundingClientRect(), inView = box.left >= 0 && box.right <= innerWidth;
    menu.querySelector('.inv-copy').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    return { open, inView, written, first: menu.querySelector('.inv-copy').dataset.copy, closed: !menu.open, focus: document.activeElement === sum };`);
  check('the kubectl menu copies a command, and Escape closes it and returns focus', s.open && s.inView && s.written === s.first && s.closed && s.focus, JSON.stringify(s));

  // ── Supporting evidence tabs ──
  const tabState = `(() => { const t = [...document.querySelectorAll('.inv-evd-tab')];
    return { names: t.map(e => e.textContent), selected: t.filter(e => e.getAttribute('aria-selected') === 'true').map(e => e.id).join(),
      stops: t.filter(e => e.tabIndex === 0).map(e => e.id).join(), shown: [...document.querySelectorAll('.inv-panel')].filter(p => p.checkVisibility()).map(p => p.id).join(),
      focus: document.activeElement.id }; })()`;
  s = await js(`return ${tabState};`);
  check('six evidence tabs, Events selected, only its panel shown', s.names.join('|') === 'Events|Logs|Resources & probes|Blast radius|Related resources|Timeline' &&
    s.selected === 'inv-tab-events' && s.stops === 'inv-tab-events' && s.shown === 'inv-panel-events', JSON.stringify(s));
  const walk = [];
  await js(`document.getElementById('inv-tab-events').focus();`);
  for (const k of ['ArrowRight', 'ArrowRight', 'End', 'ArrowRight', 'ArrowLeft', 'Home']) {
    await js(`document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: '${k}', bubbles: true, cancelable: true }));`);
    s = await js(`return ${tabState};`);
    walk.push(s.focus === s.selected && s.stops === s.selected && s.shown === s.selected.replace('tab', 'panel') ? s.selected.slice(8) : 'broken');
  }
  check('arrow keys, Home and End move the evidence tabs and wrap', walk.join() === 'logs,spec,timeline,events,timeline,events', walk.join());
  s = {};
  for (const id of ['events', 'logs', 'spec', 'blast', 'related', 'timeline']) {
    s[id] = await js(`document.getElementById('inv-tab-${id}').click();
      const p = document.getElementById('inv-panel-${id}');
      return { shown: p.checkVisibility(), only: [...document.querySelectorAll('.inv-panel')].filter(x => x.checkVisibility()).length, text: p.innerText.trim().length,
        over: document.documentElement.scrollWidth - innerWidth };`);
    if (id !== 'events' && id !== 'logs') await shot(`19-tab-${id}`, false);
  }
  check('every evidence tab shows its own content alone', Object.values(s).every(p => p.shown && p.only === 1 && p.text > 20 && p.over === 0), JSON.stringify(s));
  s = await js(`return { blast: document.getElementById('inv-panel-blast').innerText, tools: document.getElementById('inv-log-tools').hidden,
    secret: document.getElementById('inv-panel-related').innerText };`);
  check('blast radius states no shared cause; viewer controls wait for logs', /does not establish a shared cause/i.test(await js(`return document.getElementById('inv-panel-blast').textContent;`)) && s.tools,
    JSON.stringify(s));
  await js(`document.getElementById('inv-tab-events').click(); document.getElementById('inv-pod-details').open = true;`);
  await shot('19-pod-details', false);
  await js(`document.getElementById('inv-pod-details').open = false; document.getElementById('inv-kubectl').open = true;`);
  await shot('19-kubectl-menu', false);
  await js(`document.getElementById('inv-kubectl').open = false;`);
  check('switching tabs and copying commands read no log', logRequests() === 0, String(logRequests()));

  // ── Previous logs, safe rendering, search, wrap, expand ──
  requests.length = 0;
  s = await js(`return { source: document.getElementById('inv-log-source').value,
    container: document.getElementById('inv-log-container').value };`);
  check('selected container defaults to the previous run when it restarted',
    s.source === 'previous' && s.container === 'app', JSON.stringify(s));
  await js(`document.querySelector('.inv-observe [data-log-jump]').click();`);
  await until(`document.getElementById('inv-log-status').dataset.state === 'loaded'`);
  s = await js(`return ${viewer};`);
  check('the observation link opens the Logs tab', await js(`return document.getElementById('inv-panel-logs').checkVisibility() && !document.getElementById('inv-log-tools').hidden;`));
  check('the observation link loads the previous run', s.lines.length === 8 && /BeanCreationException/.test(s.lines.join('\n')),
    JSON.stringify(s).slice(0, 300));
  check('actual loaded line count is shown', s.count === '8 lines loaded from the previous run of app.', s.count);
  check('load button becomes Refresh logs', s.load === 'Refresh logs', s.load);
  s = await js(`const out = document.getElementById('inv-log-output');
    return { xss: window.__xss, elements: out.querySelectorAll('script,img').length,
      text: out.textContent.includes('<script>window.__xss=1</script><img src=x'),
      ts: out.querySelector('.inv-ts')?.textContent, error: out.querySelector('[data-level=error]')?.textContent,
      warn: !!out.querySelector('[data-level=warn]') };`);
  check('hostile log text renders as text only', s.xss === undefined && s.elements === 0 && s.text, JSON.stringify(s));
  check('timestamps and levels are presented', s.ts === '16:55:09.101' && /Application run failed/.test(s.error) && s.warn,
    JSON.stringify(s));
  await shot('02-previous-logs-loaded');
  // Documentation screenshot: the log viewer in view at a fixed desktop viewport.
  await viewport(1440, 900);
  // The fixture's hostile-markup test line and the fixture-only ephemeral-storage banner are
  // hidden in this capture only; both are test-environment artefacts, not product content.
  await js(`document.querySelectorAll('#inv-log-output .inv-ln').forEach(l => { if (/__xss/.test(l.textContent)) l.remove(); });
    document.querySelectorAll('div[title^="Incident history will not survive"]').forEach(e=>e.remove());
    document.getElementById('container-logs').scrollIntoView({ block: 'start' });`);
  await shot('readme-evidence-logs', false);
  await js(`scrollTo(0, 0);`);
  await viewport(1440);

  const before = logRequests();
  await js(`const q = document.getElementById('inv-log-search'); q.value = 'caused'; q.dispatchEvent(new Event('input'));`);
  s = await js(`return { matches: document.getElementById('inv-log-matches').textContent,
    marks: [...document.querySelectorAll('#inv-log-output mark')].map(m => m.textContent) };`);
  check('search highlights matches in loaded lines', s.matches === '1 of 1 match' && s.marks.join() === 'Caused', JSON.stringify(s));
  await js(`const q = document.getElementById('inv-log-search'); q.value = 'info'; q.dispatchEvent(new Event('input'));`);
  s = await js(`return document.getElementById('inv-log-matches').textContent;`);
  await js(`document.getElementById('inv-log-next').click(); document.getElementById('inv-log-next').click();`);
  const afterNext = await js(`return { m: document.getElementById('inv-log-matches').textContent,
    current: [...document.querySelectorAll('#inv-log-output mark')].findIndex(m => m.classList.contains('current')) };`);
  await js(`document.getElementById('inv-log-prev').click();`);
  const afterPrev = await js(`return document.getElementById('inv-log-matches').textContent;`);
  check('next and previous move between matches',
    s === '1 of 4 matches' && afterNext.m === '3 of 4 matches' && afterNext.current === 2 && afterPrev === '2 of 4 matches',
    JSON.stringify([s, afterNext, afterPrev]));
  await js(`document.getElementById('inv-log-search').focus();`);
  await key('Enter');
  s = await js(`return document.getElementById('inv-log-matches').textContent;`);
  check('Enter in the search field moves to the next match', s === '3 of 4 matches', s);
  check('local search makes no requests', logRequests() === before && requests.length === before, JSON.stringify(requests));
  await shot('03-search-results');

  s = await js(`const out = document.getElementById('inv-log-output'); const b = document.getElementById('inv-log-wrap');
    const on = getComputedStyle(out).whiteSpace; b.click(); const off = getComputedStyle(out).whiteSpace;
    const pressed = b.getAttribute('aria-pressed'); b.click();
    return { on, off, pressed, back: getComputedStyle(out).whiteSpace };`);
  check('wrap toggle switches line wrapping', s.on === 'pre-wrap' && s.off === 'pre' && s.pressed === 'false' && s.back === 'pre-wrap',
    JSON.stringify(s));
  s = await js(`const b = document.getElementById('inv-log-times'); b.click();
    const hidden = getComputedStyle(document.querySelector('.inv-ts')).display; b.click();
    return { hidden, shown: getComputedStyle(document.querySelector('.inv-ts')).display };`);
  check('timestamp toggle hides and restores timestamps', s.hidden === 'none' && s.shown !== 'none', JSON.stringify(s));

  await js(`document.getElementById('inv-log-expand').click();`);
  s = await js(`const p = document.getElementById('container-logs'), r = p.getBoundingClientRect(), b = document.getElementById('inv-log-expand');
    return { pos: getComputedStyle(p).position, w: r.width, vw: innerWidth, pressed: b.getAttribute('aria-pressed'), label: b.textContent };`);
  check('expand fills the viewport', s.pos === 'fixed' && s.w > s.vw - 40 && s.pressed === 'true' && s.label === 'Restore', JSON.stringify(s));
  await shot('04-expanded-log-viewer', false);
  await key('Escape');
  s = await js(`const p = document.getElementById('container-logs');
    return { pos: getComputedStyle(p).position, pressed: document.getElementById('inv-log-expand').getAttribute('aria-pressed'),
      focus: document.activeElement.id };`);
  check('Escape restores the viewer and keeps focus on the control', s.pos === 'static' && s.pressed === 'false' &&
    s.focus === 'inv-log-expand', JSON.stringify(s));

  // ── Copy: clipboard, legacy fallback, and both blocked ──
  s = await js(`let written = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: t => { written = t; return Promise.resolve(); } } });
    const b = document.getElementById('inv-log-copy'); b.click(); await new Promise(r => setTimeout(r, 50));
    return { label: b.textContent, lines: written ? written.split('\\n').length : 0, raw: written && written.startsWith('2026-12-18T16:55:09.101Z') };`);
  check('copy writes the loaded log text', s.label === 'Copied 8 lines' && s.lines === 9 && s.raw, JSON.stringify(s));
  s = await js(`let used = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    document.execCommand = c => { used = c; return true; };
    await new Promise(r => setTimeout(r, 1700));
    const b = document.getElementById('inv-log-copy'); b.click(); await new Promise(r => setTimeout(r, 50));
    return { used, label: b.textContent };`);
  check('copy falls back without the Clipboard API', s.used === 'copy' && s.label === 'Copied 8 lines', JSON.stringify(s));
  s = await js(`Object.defineProperty(navigator, 'clipboard', { configurable: true,
      value: { writeText: () => Promise.reject(new Error('denied')) } });
    document.execCommand = () => false;
    await new Promise(r => setTimeout(r, 1700));
    const b = document.getElementById('inv-log-copy'); b.click(); await new Promise(r => setTimeout(r, 50));
    const sel = getSelection().toString();
    return { label: b.textContent, bad: b.classList.contains('bad'), selected: sel.includes('Application run failed') };`);
  check('blocked copy explains and selects the lines', s.bad && /Copy blocked/.test(s.label) && s.selected, JSON.stringify(s));
  s = await js(`const b = document.querySelector('.inv-intel [data-kind=next] .inv-copy'); let written = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: t => { written = t; return Promise.resolve(); } } });
    b.click(); await new Promise(r => setTimeout(r, 50));
    return { written, label: b.textContent, aria: b.getAttribute('aria-label') };`);
  check('command copy writes the command and is labelled',
    s.written === `kubectl logs '${pods.checkout}' -n 'payments' -c 'app' --previous --context 'east'` && s.label === 'Copied' && s.aria === 'Copy command', JSON.stringify(s));

  // ── Run change clears content; a waiting container has no current run; refresh ──
  await js(`const src = document.getElementById('inv-log-source'); src.value = 'previous'; src.dispatchEvent(new Event('change'));`);
  s = await js(`return ${viewer};`);
  check('changing the run clears loaded content', s.lines.length === 0 && s.status === 'idle' && s.count === '' && s.load === 'Load logs',
    JSON.stringify(s));
  s = await js(`return { disabled: document.getElementById('inv-log-current').disabled, source: document.getElementById('inv-log-source').value,
    note: document.getElementById('inv-log-previous-note').textContent };`);
  check('a container waiting to restart offers no current run, and says so', s.disabled && s.source === 'previous' &&
    s.note === 'app is waiting to restart, so it has no current run. Its latest run is the previous run.', JSON.stringify(s));
  const n = logRequests();
  s = await loadLogs();
  check('refresh reads again', logRequests() === n + 1 && s.lines.length === 8, String(logRequests()));

  // ── Keyboard: Tab from the run select reaches Load, Enter loads ──
  await js(`document.getElementById('inv-log-source').focus();`);
  await key('Tab');
  s = await js(`const el = document.activeElement; return { id: el.id, outline: getComputedStyle(el).outlineStyle };`);
  check('keyboard focus reaches Load with a visible focus ring', s.id === 'inv-log-load' && s.outline !== 'none', JSON.stringify(s));
  const k = logRequests();
  await key('Enter');
  await until(`document.getElementById('inv-log-status').dataset.state === 'loaded'`);
  check('Enter on Load reads logs', logRequests() === k + 1);

  // ── Stale responses cannot replace a newer selection ──
  await mode('slow');
  await js(`const src = document.getElementById('inv-log-source'); src.value = 'current'; src.dispatchEvent(new Event('change'));
    document.getElementById('inv-log-load').click();
    await new Promise(r => setTimeout(r, 100));
    src.value = 'previous'; src.dispatchEvent(new Event('change'));
    document.getElementById('inv-log-load').click();`);
  await until(`document.getElementById('inv-log-status').dataset.state === 'loaded'`);
  await sleep(1200);
  s = await js(`return ${viewer};`);
  check('a delayed response does not replace the newer selection',
    s.lines.length === 8 && /previous run of app/.test(s.count) && !s.lines.join().includes('16:56:40'), JSON.stringify(s).slice(0, 300));
  await mode('');

  // ── Empty, denied, limit-reached ──
  await mode('empty');
  s = await loadLogs();
  check('empty logs are stated, not hidden', s.status === 'empty' && /no log output for the previous run of app/.test(s.statusText) &&
    s.count === '0 lines loaded from the previous run of app.', JSON.stringify(s));
  await mode('deny');
  s = await loadLogs();
  check('denied log access is distinct', s.errorState === 'denied' && /^Log access denied\. Logs could not be read: permission denied\./.test(s.error) &&
    s.lines.length === 0, JSON.stringify(s));
  await mode('full');
  s = await loadLogs();
  check('200 lines are reported only when 200 were loaded', s.lines.length === 200 &&
    /^200 lines loaded .* 200-line limit was reached/.test(s.count), s.count);
  await mode('');

  // ── AI disabled, transmission off: no preview, no provider traffic ──
  s = await js(`return { preview: !!document.getElementById('inv-evidence-preview'),
    ai: document.getElementById('inv-tab-ai')?.textContent.replace(/\\s+/g, ' ').trim() };`);
  check('AI not configured: tab marked Setup and no evidence preview', !s.preview && s.ai === 'AI Analysis Setup', JSON.stringify(s));
  await shot('12-ai-disabled-evidence', false);

  // ── Deep link to the timeline (one of the evidence tabs on live pages) ──
  await open(checkout + '&from=incidents#incident-timeline');
  await sleep(300);
  s = await js(`const t = document.getElementById('incident-timeline'), r = t.getBoundingClientRect();
    const bottom = scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
    return { open: t.checkVisibility(), tab: document.querySelector('.inv-evd-tab[aria-selected=true]').id, top: r.top, vh: innerHeight, bottom, scrolled: scrollY > 0, text: t.textContent.replace(/\\s+/g, ' '),
      back: document.querySelector('.back-link').textContent };`);
  check('timeline deep link opens and scrolls to the timeline', s.open && s.tab === 'inv-tab-timeline' && (s.scrolled || s.bottom) && s.top >= 0 &&
    (s.top < s.vh / 2 || (s.bottom && s.top < s.vh - 80)) &&
    /crash_loop first detected/.test(s.text), JSON.stringify(s).slice(0, 200));
  check('from=incidents keeps the Incidents back link', s.back === '← Back to Incidents', s.back);
  await shot('13-timeline-deep-link', false);
  await open(checkout);
  s = await js(`return document.getElementById('incident-timeline').checkVisibility();`);
  check('timeline is collapsed by default on a live workload page', s === false);

  // ── Other workload scenarios ──
  await open(inv(pods.ledger, 'oomkilled'));
  const headline = `document.getElementById('inv-intel-headline').textContent.trim()`;
  s = await js(`return { rows: ${rows}, head: ${headline},
    sev: document.querySelector('.inv-sev').textContent.trim(), evidence: document.querySelector('.inv-evidence h3')?.textContent };`);
  check('OOMKilled is the previous termination while the container now waits',
    s.rows['Container state'] === 'Waiting' && s.rows['Waiting reason'] === 'CrashLoopBackOff' &&
    s.rows['Last termination'] === 'OOMKilled · exit code 137' && s.head === 'Container worker OOMKilled' &&
    s.evidence === 'Termination evidence' && s.rows['Exit code'] === '137' && s.rows['Memory limit'] === '512Mi' &&
    /^\S+ \S+ UTC · 50 minutes ago$/.test(s.rows['Terminated at']) && s.rows['Last termination at'] + ' · 50 minutes ago' === s.rows['Terminated at'],
    JSON.stringify(s));
  s = await js(`return ${rows};`);
  check('memory request and limit are shown; an unset CPU limit says so',
    s['Memory request / limit'] === '256Mi / 512Mi' && s['CPU request / limit'] === '250m / Not set', JSON.stringify(s));
  await shot('05-oomkilled');

  await open(inv(pods.orders, 'probe_failure'));
  s = await js(`return { rows: ${rows}, head: ${headline},
    pill: document.querySelector('.inv-ready').textContent, event: document.querySelector('.inv-event')?.textContent.replace(/\\s+/g, ' '),
    source: document.getElementById('inv-log-source').value, prevDisabled: document.getElementById('inv-log-previous').disabled,
    note: document.getElementById('inv-log-previous-note').textContent };`);
  check('readiness failure: running is not ready, headed by the observed 503', s.rows['Container state'] === 'Running' &&
    s.rows['Container ready'] === 'No' && s.pill === 'Not ready' && s.head === 'Running but failing readiness (HTTP 503)' &&
    s.rows['Probe type'] === 'Readiness' && s.rows['Configured endpoint'] === 'HTTP GET /ready on port 8080' &&
    /^\S+ \S+ UTC · \d+ seconds ago$/.test(s.rows['Last observed failure']) && s.rows['Occurrences'] === '41', JSON.stringify(s));
  check('a threshold of one reads 1 consecutive failure', s.rows['Failure threshold'] === '1 consecutive failure', s.rows['Failure threshold']);
  check('probe event and configuration are shown', /Readiness probe failed: HTTP probe failed with statuscode: 503/.test(s.event) &&
    s.rows['Readiness probe'].startsWith('HTTP GET /ready on port 8080') && s.rows['Startup probe'].startsWith('Exec command (not shown)') &&
    !/synthetic/.test(s.rows['Startup probe']), JSON.stringify(s.rows));
  check('no previous run: option disabled, with no restart text for a container that never restarted', s.source === 'current' && s.prevDisabled &&
    s.note === '', JSON.stringify(s));
  s = await js(`return document.querySelector('.inv-sev').textContent.trim();`);
  check('a medium finding is labelled Medium, not Critical', s === 'Severity: Medium', s);
  await shot('06-readiness-failure');

  await open(inv(pods.inventory, 'image_pull_backoff'));
  s = await js(`return { rows: ${rows}, head: ${headline},
    facts: document.querySelector('.inv-intel-summary').textContent,
    fix: document.querySelector('.inv-intel [data-kind=fix]')?.textContent.replace(/\\s+/g, ' ').trim() };`);
  check('ImagePullBackOff names the image and the kubelet error',
    s.head === 'Image pull failing' && s.rows['Pod phase'] === 'Pending' &&
    s.rows['Last termination'] === undefined && /cannot pull image registry\.example\/inventory-sync:9\.9\.9-missing/.test(s.facts) &&
    s.rows['Reported error'] === 'Failed to pull image "registry.example/inventory-sync:9.9.9-missing": not found' &&
    /· 1 minute ago$/.test(s.rows['Last pull failure']), JSON.stringify(s));
  check('the engine remediation is shown as the recommended action', /^Recommended action Point container sync at a repository, tag or digest that exists/.test(s.fix || ''), s.fix);
  s = await js(`return document.querySelector('.inv-sev').textContent.trim();`);
  check('a high finding is labelled High', s === 'Severity: High', s);
  const unread = logRequests();
  s = await js(`return { load: document.getElementById('inv-log-load').disabled, note: document.getElementById('inv-log-previous-note').textContent,
    jump: !!document.querySelector('[data-log-jump]'), source: document.getElementById('inv-log-source').disabled,
    runs: [...document.querySelectorAll('#inv-log-source option')].filter(o => !o.hidden).map(o => o.textContent) };`);
  check('a container that never started offers no run to read, no log jump, and makes no read', s.load && !s.jump && logRequests() === unread &&
    s.note === 'Kubernetes reports no run of sync with a log yet, so there is nothing to read.', JSON.stringify(s));
  check('a container with no run says so in one disabled choice', s.source && s.runs.join('|') === 'No container run available', JSON.stringify(s.runs));
  await shot('07-imagepullbackoff');

  await open(inv(pods.fraud, 'crash_loop'));
  s = await js(`return [...document.querySelectorAll('#inv-log-container option')].map(o => o.textContent.trim());`);
  check('multi-container workload lists each container with restarts', s.join('|') === 'app · 4 restarts|istio-proxy', s.join('|'));
  s = await loadLogs();
  check('app previous run loads', /model file \/models\/fraud.onnx not found/.test(s.lines.join()), JSON.stringify(s.lines));
  await js(`const c = document.getElementById('inv-log-container'); c.value = 'istio-proxy'; c.dispatchEvent(new Event('change'));`);
  s = await js(`return { lines: document.querySelectorAll('#inv-log-output .inv-ln').length,
    source: document.getElementById('inv-log-source').value, prev: document.getElementById('inv-log-previous').disabled };`);
  check('changing container clears logs and resets an impossible run', s.lines === 0 && s.source === 'current' && s.prev, JSON.stringify(s));
  s = await loadLogs();
  check('sidecar current run loads', s.lines.length === 1 && /Envoy proxy is ready/.test(s.lines[0]) &&
    /current run of istio-proxy/.test(s.count), JSON.stringify(s));
  await shot('08-multi-container');

  // ── Liveness probe HTTP 404 (the reviewed example) ──
  await open(inv(pods.gateway, 'probe_failure'));
  s = await js(`const sums = document.querySelectorAll('[data-copy]');
    const unhealthy = [...document.querySelectorAll('.inv-event')].find(e => /Unhealthy/.test(e.textContent));
    return { rows: ${rows}, head: ${headline},
      facts: [...document.querySelectorAll('.inv-intel-evidence .inv-intel-list > li > b')].map(l => l.textContent),
      notes: [...document.querySelectorAll('.inv-note')].map(n => n.textContent).join(' '),
      sev: document.querySelector('.inv-sev').textContent.trim(),
      describe: [...sums].filter(b => /^kubectl describe pod /.test(b.dataset.copy)).length,
      option: document.querySelector('#inv-log-container option').textContent.trim(),
      tag: document.querySelector('.inv-logs .inv-tag').textContent, event: unhealthy && unhealthy.cells[2].textContent + '|' + unhealthy.cells[3].textContent,
      layout: ${summaryLayout} };`);
  // Six routine events are more recent than the pod's one warning.
  const listed = `[...document.querySelectorAll('.inv-event')].filter(e => e.checkVisibility()).map(e => e.querySelector('b').textContent).join()`;
  const events = await js(`const all = document.getElementById('inv-events-all'), first = ${listed}, label = all.textContent;
    all.click(); const open = ${listed}, expanded = all.getAttribute('aria-expanded'), less = all.textContent;
    all.click(); return { first, label, open, expanded, less, again: ${listed}, reset: all.textContent === label };`);
  check('an older warning is listed below newer routine events, and the rest open in order',
    events.first === 'Started,Created,Pulled,Pulling,Unhealthy' && events.label === 'Show all 7 events' &&
    events.open === 'Started,Created,Pulled,Pulling,Scheduled,Killing,Unhealthy' && events.expanded === 'true' && events.less === 'Show fewer events' &&
    events.again === events.first && events.reset, JSON.stringify(events));
  check('liveness 404 headline with probe evidence', s.head === 'Liveness probe failing (HTTP 404)' &&
    s.rows['Probe type'] === 'Liveness' && s.rows['Configured endpoint'] === 'HTTP GET /this-path-does-not-exist on port 8080' &&
    s.rows['Observed response'] === 'HTTP 404' && s.rows['Failure threshold'] === '3 consecutive failures' &&
    /^\S+ \S+ UTC · 4 minutes ago$/.test(s.rows['Last observed failure']) && s.rows['Occurrences'] === '3,612', JSON.stringify(s.rows));
  check('probe evidence is not presented as the cause', /does not by itself establish why/.test(s.notes) &&
    !/(caused|root cause)/i.test(s.head + s.facts.join(' ') + s.notes) &&
    s.facts.join('|') === 'Container gateway restarted after a failing liveness probe|Container gateway exits with code 0|Container gateway in CrashLoopBackOff', JSON.stringify(s));
  check('restart counts use thousands separators', s.rows['Restarts'] === '1,204' && s.option === 'gateway · 1,204 restarts' &&
    s.rows['Pod age'] === '9 days' && s.event === '3,612|4 minutes ago', JSON.stringify([s.rows['Restarts'], s.option, s.event]));
  check('log viewer is labelled on-demand, not live', s.tag === 'On-demand · Not stored', s.tag);
  check('describe command appears once on the page', s.describe === 1, String(s.describe));
  check('detailed probe summary and observation are full width at natural height', natural(s.layout), JSON.stringify(s.layout));
  check('a high probe finding is labelled High', s.sev === 'Severity: High', s.sev);
  await shot('16-liveness-404');
  await open(checkout);
  s = await js(`return { describe: [...document.querySelectorAll('[data-copy]')].filter(b => /^kubectl describe pod /.test(b.dataset.copy)).length,
    layout: ${summaryLayout}, height: Math.round(document.querySelector('.inv-intel').getBoundingClientRect().height) };`);
  check('short crash loop summary is compact and shows describe once', s.describe === 1 && natural(s.layout) && s.height < 560, JSON.stringify(s));
  // Each summary shape: short, detailed probe, OOMKilled, image pull, multi-container, incomplete data.
  const shapes = {};
  for (const [name, p] of Object.entries({ crashloop: checkout, probe: inv(pods.gateway, 'probe_failure'), readiness: inv(pods.orders, 'probe_failure'),
    oom: inv(pods.ledger, 'oomkilled'), imagepull: inv(pods.inventory, 'image_pull_backoff'), multi: inv(pods.fraud, 'crash_loop'), incomplete })) {
    await open(p);
    shapes[name] = await js(`return ${summaryLayout};`);
  }
  check('every summary shape is full width at natural height without filler', Object.values(shapes).every(natural), JSON.stringify(shapes));
  check('current observation lays out in four or five columns at 1440px', Object.values(shapes).every(l => l.cols >= 4 && l.cols <= 5 || l.cells < 4),
    JSON.stringify(Object.fromEntries(Object.entries(shapes).map(([k, v]) => [k, v.cols]))));
  await open(incomplete);
  s = await js(`return { rows: ${rows}, head: ${headline}, observed: document.querySelector('.inv-intel-observed')?.textContent.trim(),
    facts: document.querySelector('.inv-diag > .inv-intel-limits').textContent, outcome: document.querySelector('.inv-intel-outcome').textContent,
    pill: document.querySelector('.inv-ready')?.textContent };`);
  check('incomplete data stays explicit: no status, unknown readiness and restarts', s.head === 'No local rule explains this state' &&
    s.outcome === 'No local diagnosis' && /Container status is not reported$/.test(s.observed) &&
    /state, readiness and restarts are unknown/.test(s.facts) && s.rows['Restarts'] === 'Not reported' && s.rows['Pod phase'] === 'Pending',
    JSON.stringify(s));
  await shot('18-incomplete-data');

  // ── Deleted pod, node, namespace, stale cluster ──
  await open(inv(pods.deleted, 'crash_loop') + '&from=incidents');
  s = await js(`const t = document.getElementById('incident-timeline');
    return { notice: document.querySelector('.inv-notice').textContent, open: t?.open, text: t?.textContent,
      logs: !!document.getElementById('container-logs'), h1: document.querySelector('h1').textContent,
      path: document.querySelector('.inv-path').textContent.replace(/\\s+/g, ' ').trim() };`);
  check('deleted pod keeps retained history open', /Pod not found/.test(s.notice) && s.open && /crash_loop first detected/.test(s.text) &&
    !s.logs && s.h1 === 'billing', JSON.stringify(s));
  check('deleted pod kind is not invented', s.path === `east / payments / Workload / Focus pod: ${pods.deleted}`, s.path);
  s = await js(`return document.querySelector('.inv-sev').textContent.replace(/\\s+/g, ' ').trim();`);
  check('deleted pod severity is marked as last recorded', s === 'Severity: Critical · last recorded', s);
  await shot('09-deleted-pod');

  await open('/investigate?cluster=east&node=worker-21&type=DiskPressure');
  s = await js(`return { h1: document.querySelector('h1').textContent, logs: !!document.getElementById('container-logs'),
    focus: document.body.textContent.includes('Focus pod'), rows: ${rows}, scan: document.getElementById('inv-age').textContent,
    placement: document.body.textContent.includes('not a claim of causation') };`);
  check('node investigation has no workload controls', s.h1 === 'worker-21' && !s.logs && !s.focus &&
    s.rows['Kubernetes condition'] === 'DiskPressure · True' && s.placement, JSON.stringify(s));
  check('node freshness is the last scan', /^Last successful scan/.test(s.scan.trim()), s.scan);
  await shot('10-node-investigation');

  await open('/investigate?cluster=east&ns=sandbox&type=unprotected_namespace');
  s = await js(`return { h1: document.querySelector('h1').textContent, logs: !!document.getElementById('container-logs'), rows: ${rows} };`);
  check('namespace investigation shows its finding without workload controls', s.h1 === 'sandbox' && !s.logs &&
    s.rows['Pods affected'] === '8', JSON.stringify(s));
  s = await js(`let written = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: t => { written = t; return Promise.resolve(); } } });
    document.querySelector('[data-copy-target=np-yaml]').click(); await new Promise(r => setTimeout(r, 50));
    return written;`);
  check('NetworkPolicy YAML copies', /kind: NetworkPolicy[\s\S]*namespace: sandbox/.test(s || ''), s);
  await shot('11-namespace-investigation');

  await open(`/investigate?cluster=west&ns=media&pod=transcoder-5d8f7c9b6-xk2lp&type=crash_loop`);
  s = await js(`return { notice: document.querySelector('[data-live-unavailable]')?.textContent.replace(/\\s+/g, ' '),
    banner: !!document.querySelector('.cluster-banner'), logs: !!document.getElementById('container-logs'),
    fresh: document.getElementById('inv-age').textContent.replace(/\\s+/g, ' ').trim(), rows: ${rows} };`);
  check('stale, unreachable cluster shows retained evidence once', /Live cluster data unavailable/.test(s.notice) &&
    /Cluster status: Stale/.test(s.notice) && !s.banner && !s.logs && s.rows['Restarts recorded'] === '9', JSON.stringify(s));
  check('retained view labels last-known freshness', /^Last successful scan/.test(s.fresh), s.fresh);
  await shot('14-stale-cluster');

  // ── Responsive layout ──
  const gateway = inv(pods.gateway, 'probe_failure');
  const pages = [checkout, gateway, inv(pods.orders, 'probe_failure'), inv(pods.ledger, 'oomkilled'), inv(pods.inventory, 'image_pull_backoff'), incomplete, '/investigate?cluster=east&node=worker-21&type=DiskPressure',
    '/investigate?cluster=east&ns=sandbox&type=unprotected_namespace', inv(pods.deleted, 'crash_loop')];
  const columns = {};
  for (const width of [1920, 1440, 1280, 1024, 768, 390]) {
    await viewport(width, 900);
    const over = [];
    for (const p of pages) {
      await open(p);
      if (p === checkout) {
        await mode('full');
        await js(`document.getElementById('inv-tab-logs').click();`);
        await loadLogs();
        await js(`document.getElementById('inv-log-wrap').click();`);
        await mode('');
      }
      const o = await js(`return document.documentElement.scrollWidth - innerWidth;`);
      if (o !== 0) over.push(`${p}: ${o}`);
      if (p === checkout) {
        // The decision reads top to bottom: next check, then recovery.
        const r = await js(`const b = s => document.querySelector(s)?.getBoundingClientRect();
          const a = b('.inv-intel-action'), v = b('[data-kind=verify]');
          return { stacked: v.top >= a.bottom - 1 };`);
        if (!r.stacked) over.push(`Intelligence not stacked: ${JSON.stringify(r)}`);
      }
      if (p === checkout) {
        const r = await js(`const t = document.getElementById('inv-log-load').getBoundingClientRect();
          const f = [...document.querySelectorAll('.inv-log-find > *')].map(e => e.getBoundingClientRect());
          return { inView: f.every(b => b.left >= 0 && b.right <= innerWidth + 1) && t.right <= innerWidth + 1 };`);
        if (!r.inView) over.push(`${p}: log controls out of view`);
        if (width !== 768) {
          await js(`document.getElementById('inv-log-wrap').click(); scrollTo(0, 0);`);
          await shot(`15-layout-${width}`);
        }
      }
      if (p === gateway || p === checkout) {
        const r = await js(`return ${summaryLayout};`);
        if (!natural(r)) over.push(`${p}: summary not full width at natural height: ${JSON.stringify(r)}`);
        if (p === gateway) {
          columns[width] = r.cols;
          if (width !== 768) await shot(`17-liveness-404-${width}`);
        }
      }
    }
    check(`layout at ${width}px: no page overflow, summary stacked at natural height`, over.length === 0, over.join(' | '));
  }
  check('observation columns reduce progressively with width', columns[1920] === 5 && columns[1440] >= 4 &&
    [1920, 1440, 1280, 1024, 768, 390].every((w, i, all) => i === 0 || columns[w] <= columns[all[i - 1]]) && columns[390] === 1, JSON.stringify(columns));
  await viewport(1440);

  const forbidden = requests.filter(p => /\/api\/(warroom\/ai-|investigation\/ai\/|investigation\/local-analysis)/.test(p));
  check('no AI, evidence or local analysis requests were made without an Analyze action', forbidden.length === 0, forbidden.join());
  check('no console output', consoleCalls.length === 0, consoleCalls.join());
  check('no uncaught page exceptions', exceptions.length === 0, exceptions.join(' | '));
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
