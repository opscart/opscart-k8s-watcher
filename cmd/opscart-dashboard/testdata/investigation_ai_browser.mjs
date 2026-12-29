// Browser checks for the AI Analysis tab. Run through TestInvestigationAIBrowser
// against its synthetic fixture: the real dashboard under several AI policies
// and a fake OpenAI-compatible provider on loopback. Uses only Node built-ins
// and Chrome's DevTools protocol. With OPSCART_SCREENSHOTS=<dir> it also writes
// review screenshots. Exits non-zero when any check fails.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [chromeBin, tmp, provider, ...named] = process.argv.slice(2);
const servers = Object.fromEntries(named.map(n => n.split(/=(.*)/s).slice(0, 2)));
const shots = process.env.OPSCART_SCREENSHOTS || '';
const auth = 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
let failures = 0, passes = 0;
const watchdog = setTimeout(() => {
  console.log(`FAIL watchdog — checks did not finish; ${failures} failed, ${passes} passed`);
  chrome.kill(); process.exit(1);
}, 480000);
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ' — ' + detail}`);
  ok ? passes++ : failures++;
};

const NS = 'payments';
const checkoutPod = 'checkout-api-7464f77dbb-nqk8k';
const evidencePath = `/investigate?cluster=east&ns=${NS}&pod=${checkoutPod}&type=crash_loop`;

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
      const u = new URL(msg.params.request.url);
      requests.push({ origin: u.origin, path: u.pathname, search: u.search, method: msg.params.request.method, body: msg.params.request.postData || '' });
    } else if (msg.method) {
      for (const w of waiters.filter(w => w.method === msg.method)) { waiters.splice(waiters.indexOf(w), 1); w.res(); }
    }
  });
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = ++seq; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params }));
  });
  // A load that never comes fails the check that waited for it instead of hanging the run.
  const loaded = () => new Promise(res => {
    const w = { method: 'Page.loadEventFired', res: () => res(true) };
    waiters.push(w);
    setTimeout(() => { if (waiters.includes(w)) { waiters.splice(waiters.indexOf(w), 1); res(false); } }, 8000);
  });
  const js = async expr => {
    const r = await send('Runtime.evaluate',
      { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(`${expr.slice(0, 120)}: ${r.exceptionDetails.exception?.description}`);
    return r.result.value;
  };
  const open = async url => {
    const l = loaded(); await send('Page.navigate', { url }); await l; await sleep(200);
  };
  const until = async (expr, ms = 6000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
      if (await js(`return !!(${expr});`)) return true;
    }
    return false;
  };
  const keyCodes = { Enter: 13, Escape: 27, Tab: 9, ' ': 32 };
  const key = async (k, shift = false) => {
    const common = { key: k, code: k === ' ' ? 'Space' : k, windowsVirtualKeyCode: keyCodes[k], modifiers: shift ? 8 : 0 };
    await send('Input.dispatchKeyEvent', { type: 'keyDown', ...common, ...(k === 'Enter' ? { text: '\r' } : k === ' ' ? { text: ' ' } : {}) });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...common });
    await sleep(80);
  };
  const viewport = (width, height = 1000) =>
    send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  const shot = async (name, full = true) => {
    if (!shots) return;
    if (full) await send('Runtime.evaluate', { expression: 'scrollTo(0, 0)' });
    await sleep(150);
    const m = await send('Page.getLayoutMetrics');
    const width = m.cssLayoutViewport.clientWidth;
    const height = full ? Math.min(Math.ceil(m.cssContentSize.height), 7000) : m.cssLayoutViewport.clientHeight;
    const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full,
      clip: { x: 0, y: full ? 0 : m.cssLayoutViewport.pageY, width, height, scale: 1 } });
    writeFileSync(join(shots, name + '.png'), Buffer.from(r.data, 'base64'));
  };
  const control = async (mode) => {
    const q = mode === undefined ? '' : `?mode=${mode}`;
    return (await fetch(`${provider}/__control${q}`)).json();
  };
  const calls = async () => (await control()).calls;
  const scanChange = (server, change) => fetch(`${servers[server]}/__test/scan?change=${change}`, { headers: { Authorization: auth } });
  const logReads = async server => Number(await (await fetch(`${servers[server]}/__test/logs`, { headers: { Authorization: auth } })).text());
  // The AI tab is opened as an operator would: through the Evidence tab's link.
  const aiTab = async (server, path = evidencePath) => {
    await open(servers[server] + path);
    const href = await js(`return document.getElementById('inv-tab-ai')?.getAttribute('href') || '';`);
    if (href) await open(servers[server] + href);
    return href;
  };
  const page = `({ status: document.getElementById('ai-status')?.dataset.status, label: document.getElementById('ai-status')?.textContent,
    message: document.getElementById('ai-message')?.textContent.trim(), error: document.getElementById('ai-error')?.hidden ? '' : document.getElementById('ai-error')?.textContent,
    text: document.querySelector('main').innerText })`;
  const overflow = () => js(`return document.documentElement.scrollWidth - innerWidth;`);
  const clickAndReload = async expr => { const l = loaded(); await js(expr); await l; await sleep(250); };

  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  await viewport(1440);
  await control('');

  // ── Before generation (incident evidence, excerpts permitted) ──
  const href = await aiTab('excerpts');
  check('Evidence tab links to AI Analysis with an opaque selector only', /^\/investigate\?/.test(href) &&
    /tab=ai/.test(href) && /issue=/.test(href) && !/pod=|ns=|container=/.test(href), href);
  let s = await js(`return { h1: document.querySelector('h1').textContent, sev: document.querySelector('.inv-sev').textContent.trim(),
    cls: document.querySelector('.inv-pill')?.textContent, path: document.querySelector('.inv-path').textContent.replace(/\\s+/g, ' ').trim(),
    tab: document.querySelector('.inv-tab.active')?.textContent.trim(), back: document.querySelector('.back-link').getAttribute('href'),
    fresh: document.getElementById('inv-age').textContent.replace(/\\s+/g, ' ').trim(), nav: document.querySelector('.nav-item.active')?.textContent.trim(),
    h1s: document.querySelectorAll('h1').length, ...${page} };`);
  check('AI tab keeps the investigation header, severity and classification', s.h1 === 'checkout-api' && s.h1s === 1 &&
    s.sev === 'Severity: Critical' && s.cls === 'CrashLoopBackOff', JSON.stringify([s.h1, s.h1s, s.sev, s.cls]));
  check('AI tab identifies cluster, namespace, kind and focus pod', s.path === `east / payments / Deployment / Focus pod: ${checkoutPod}`, s.path);
  check('AI tab is active, back link and navigation preserved', /AI Analysis/.test(s.tab) && s.back === '/warroom?cluster=east' &&
    /War Room/.test(s.nav || ''), JSON.stringify([s.tab, s.back, s.nav]));
  check('header freshness is the last scan, not a live read', /^Last successful scan/.test(s.fresh), s.fresh);
  s = await js(`return { ...${page}, before: !!document.querySelector('.ai-before'), preview: !!document.getElementById('ai-preview-evidence'),
    gen: document.getElementById('ai-generate')?.checkVisibility(), panelHidden: document.getElementById('ai-evidence-preview').hidden,
    current: !!document.getElementById('ai-current-evidence'), buttons: [...document.querySelectorAll('main button')].filter(b => b.checkVisibility()).map(b => b.textContent.trim()).join('|') };`);
  check('not generated: readable status and one primary action', s.status === 'NOT_GENERATED' && s.label === 'Not generated' &&
    s.before && s.preview && s.gen === false && s.buttons === 'Preview evidence' && s.panelHidden, JSON.stringify(s).slice(0, 300));
  check('before generation states provider, model and excerpt policy', /Provider openai · Model fixture-model/.test(s.text) &&
    /sanitized excerpt from the selected container run/.test(s.text) && /sensitive data that automatic masking may miss/.test(s.text) &&
    /makes no provider call/.test(s.text) && /review the exact request, then approve sending it/.test(s.text), s.text.slice(0, 600));
  check('no AI, log or provider request on page load', (await calls()) === 0 && (await logReads('excerpts')) === 0 &&
    !requests.some(r => /\/api\/(warroom\/ai-|investigation\/(ai|logs))/.test(r.path)), JSON.stringify(requests.filter(r => r.path.startsWith('/api'))));
  await shot('ai-01-before');

  // ── Preview by keyboard ──
  await js(`document.getElementById('ai-preview-evidence').focus();`);
  await key('Enter');
  await until(`!document.getElementById('ai-evidence-preview').hidden`);
  s = await js(`const items = [...document.querySelectorAll('#ai-evidence-items .ai-ev-item')];
    return { focus: document.activeElement.id, provider: document.getElementById('ai-pv-provider').textContent,
      dest: document.getElementById('ai-pv-destination').textContent, model: document.getElementById('ai-pv-model').textContent,
      captured: document.getElementById('ai-pv-captured').textContent, logs: document.getElementById('ai-pv-logs').textContent,
      identity: document.getElementById('ai-disclosure').textContent, wireOpen: document.getElementById('ai-wire').open,
      wire: document.getElementById('ai-wire-body').textContent, snapshot: document.getElementById('ai-generate').dataset.snapshot || '',
      items: items.map(i => i.querySelector('summary').textContent.trim()), excerpt: items.find(i => /log excerpt/.test(i.textContent))?.textContent || '',
      openRows: items.filter(i => i.open).length, current: document.getElementById('ai-current-evidence')?.hidden,
      text: document.querySelector('main').innerText };`);
  check('preview by keyboard reveals and focuses Evidence to send', s.focus === 'ai-preview-heading' && s.snapshot.length === 32, JSON.stringify([s.focus, s.snapshot]));
  check('preview names provider, disclosed destination, model and capture time', s.provider === 'openai' && s.dest === provider &&
    s.model === 'fixture-model' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s.captured) && /Cluster \[CLUSTER_[A-Z2-7]+\] · Namespace payments/.test(s.identity),
    JSON.stringify([s.provider, s.dest, s.model, s.captured, s.identity]));
  check('loopback development transport is warned about', /unencrypted loopback HTTP/.test(s.identity), s.identity);
  check('selected evidence is numbered and the excerpt is open for review', s.items.length >= 3 && s.items.map(i => Number(i.match(/^\[(\d+)\] /)?.[1])).sort((a, b) => a - b).every((n, i) => n === i + 1) &&
    s.items.some(i => /Selected sanitized container log excerpt/.test(i)) && s.openRows === 1 && s.current === true, JSON.stringify(s.items));
  // The bounded failure context the server selects; the profile banner exists only in the local logs.
  check('excerpt carries the Spring failure but not the local-only profile banner', /run=previous/.test(s.excerpt) &&
    /Application run failed/.test(s.excerpt) && !/profile is active|"prd"|\\"prd\\"/.test(s.excerpt + s.wire), s.excerpt.slice(0, 400));
  check('log statement does not claim anonymity or complete secret removal', /Sanitized application log excerpt included.*Review the masked content/.test(s.logs) &&
    !/anonym|all secrets|secrets (are|were) removed/i.test(s.text), s.logs);
  check('full request body is collapsed and contains the instructions', !s.wireOpen && /"instructions"/.test(s.wire) &&
    /"input"/.test(s.wire) && /fixture-model/.test(s.wire), s.wire.slice(0, 200));
  check('no credential or private path is displayed', !/FAKE-API-KEY|Authorization|Bearer|\/v1\/responses/.test(s.text + s.wire), '');
  await js(`document.querySelector('#ai-wire > summary').focus();`);
  await key('Enter');
  s = await js(`const pre = document.getElementById('ai-wire-body'); pre.focus();
    return { open: document.getElementById('ai-wire').open, focus: document.activeElement.id, ws: getComputedStyle(pre).whiteSpace,
      over: document.documentElement.scrollWidth - innerWidth };`);
  check('request body opens by keyboard, is focusable and wraps', s.open && s.focus === 'ai-wire-body' && s.ws === 'pre-wrap' && s.over === 0, JSON.stringify(s));
  check('preview made no provider call', (await calls()) === 0);
  s = await js(`const box = q => document.querySelector(q).getBoundingClientRect(), e = box('.ai-review-evidence'), d = box('.ai-destination');
    return { side: Math.abs(e.top - d.top) < 2 && d.left >= e.right, count: document.getElementById('ai-review-count').textContent,
      groups: [...document.querySelectorAll('.ai-ev-group > summary')].map(g => g.textContent.trim()), run: document.getElementById('ai-review-run').textContent,
      actions: [...document.querySelectorAll('.ai-destination button')].map(b => b.textContent.trim() + (b.disabled ? ' (disabled)' : '')).join('|'),
      before: document.getElementById('ai-before').hidden, masked: document.getElementById('ai-pv-masked').checkVisibility(), text: document.getElementById('ai-review-title').textContent };`);
  const grouped = s.groups.reduce((n, g) => n + Number(g.match(/(\d+)$/)?.[1]), 0);
  check('review: evidence by kind beside its destination, approval and refresh together', s.side && s.count === `${grouped} items` && s.before && s.masked &&
    /^Application log excerpt\s+1$/.test(s.groups[0]) && s.run === 'Container app · previous run' && s.actions === 'Approve and investigate|Refresh preview', JSON.stringify(s));
  await shot('ai-02-preview');

  // Canceling a refresh leaves nothing to approve; previewing again recovers.
  await js(`window.__fetch = window.fetch; window.fetch = (u, o) => new Promise((_, no) => o.signal.addEventListener('abort', () => no(new DOMException('', 'AbortError'))));
    document.getElementById('ai-preview-evidence').click();`);
  s = await js(`const p = document.getElementById('ai-preview-evidence'); p.click();
    return { attempt: document.getElementById('ai-attempt').textContent, busy: p.disabled, label: p.textContent, gen: document.getElementById('ai-generate').disabled,
      cancel: document.getElementById('ai-collect-cancel').checkVisibility(), panel: document.getElementById('ai-evidence-preview').hidden };`);
  check('collecting: progress is stated, nothing can be submitted, and it can be canceled', /^Collecting evidence .*Nothing is sent to the provider\.$/.test(s.attempt) &&
    s.busy && s.label === 'Collecting…' && s.gen && s.cancel && s.panel, JSON.stringify(s));
  await js(`document.getElementById('ai-collect-cancel').click(); await new Promise(r => setTimeout(r, 50)); window.fetch = window.__fetch;`);
  s = await js(`const p = document.getElementById('ai-preview-evidence'), g = document.getElementById('ai-generate');
    return { error: document.getElementById('ai-error').textContent, ready: !p.disabled && p.checkVisibility() && p.textContent === 'Preview evidence', focus: document.activeElement === p,
      gen: g.checkVisibility() || 'snapshot' in g.dataset, busy: !document.getElementById('ai-attempt').hidden || !document.getElementById('ai-collect-cancel').hidden, url: location.search };`);
  check('a canceled preview recovers its action and attaches nothing', /^Preview canceled\. Nothing was sent to the provider\./.test(s.error) && s.ready && s.focus &&
    !s.gen && !s.busy && !/snapshot=/.test(s.url) && (await calls()) === 0, JSON.stringify(s));
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden`);

  const shownBody = await js(`return document.getElementById('ai-wire-body').textContent;`);
  const shownItems = await js(`return document.querySelectorAll('#ai-evidence-items .ai-ev-item').length;`);
  const shownSnapshot = await js(`return document.getElementById('ai-generate').dataset.snapshot;`);

  // ── Investigate: repeated clicks, generating state, exact body ──
  await control('slow');
  const before = await calls();
  const reload = loaded();
  await js(`const b = document.getElementById('ai-generate'); b.click(); b.click(); b.focus();`);
  await key('Enter');
  s = await js(`return { ...${page}, disabled: document.getElementById('ai-generate').disabled, label: document.getElementById('ai-generate').textContent,
    preview: document.getElementById('ai-preview-evidence').disabled, attempt: document.getElementById('ai-attempt').textContent,
    badge: document.getElementById('ai-delivery').textContent, note: document.getElementById('ai-evidence-note').textContent };`);
  check('generating: status, attempt line and disabled actions', s.status === 'GENERATING' && s.label === 'Investigating…' && s.disabled && s.preview &&
    /^Submission in progress\. Collecting incident evidence/.test(s.attempt), JSON.stringify(s).slice(0, 300));
  check('submitting: the preview says Submission in progress, not Not sent', s.badge === 'Submission in progress' &&
    /^Submitting exactly this request/.test(s.note), JSON.stringify([s.badge, s.note]));
  await shot('ai-03-generating', false);
  await reload; await sleep(300);
  await control('');
  let c = await control();
  check('repeated clicks and Enter send one provider request', c.calls === before + 1, String(c.calls - before));
  check('provider received exactly the displayed request body', c.last === shownBody, `${c.last.length} vs ${shownBody.length}`);
  const aiPosts = () => requests.filter(r => r.method === 'POST' && r.path === '/api/warroom/ai-analysis').map(r => new URLSearchParams(r.body).get('snapshot'));
  check('the submitted snapshot is the previewed one', aiPosts().length >= 1 && aiPosts().every(id => id === shownSnapshot), JSON.stringify([aiPosts(), shownSnapshot]));

  // ── Generated incident result ──
  s = await js(`const main = document.querySelector('.ai-main').getBoundingClientRect(), aside = document.querySelector('.ai-used').getBoundingClientRect();
    return { ...${page}, eyebrow: document.getElementById('ai-finding-title').textContent, finding: document.querySelector('.ai-finding-text').textContent,
      refs: [...document.querySelectorAll('.ai-finding .ai-ref')].map(a => a.textContent),
      steps: [...document.querySelectorAll('.ai-step h3')].map(h => h.textContent), nums: [...document.querySelectorAll('.ai-num')].map(n => n.textContent),
      used: document.getElementById('ai-used-title').textContent, rows: document.querySelectorAll('.ai-used details.ai-ev-row').length,
      openRows: document.querySelectorAll('.ai-used details[open]').length, cited: [...document.querySelectorAll('.ai-used .ai-cited')].map(c => c.closest('details').id),
      meta: document.querySelector('.ai-used-meta').textContent, times: document.querySelector('.ai-times').textContent,
      foot: document.querySelector('.ai-used-foot')?.textContent, split: main.width / (main.width + aside.width), side: Math.abs(main.top - aside.top) < 2,
      buttons: [...document.querySelectorAll('main button')].map(b => b.textContent.trim()) };`);
  check('incident result: Finding, Next check and Verify in reading order', s.status === 'GENERATED' && s.label === 'Generated' &&
    s.eyebrow === 'Finding' && /Application run failed/.test(s.finding) && s.steps.join() === 'Next check,Verify' &&
    s.nums.join() === '1,2', JSON.stringify(s).slice(0, 400));
  check('finding evidence numbers are links, not raw text', s.refs.length === 2 && s.refs.every(r => /^\[\d+\]$/.test(r)) && !/\[\d/.test(s.finding),
    JSON.stringify([s.refs, s.finding]));
  check('evidence used lists every item sent, collapsed, with cited items marked', s.used === 'Evidence used for this result' &&
    s.rows === shownItems && s.openRows === 0 && s.cited.length >= 1 && new RegExp(`^${shownItems} items sent`).test(s.meta), JSON.stringify([s.rows, shownItems, s.cited, s.meta]));
  check('times, provider and model are each shown once; no confidence score', /^Evidence captured .+ · Generated [^·]+$/.test(s.times) &&
    s.foot === 'openai · fixture-model' && s.text.split('fixture-model').length === 2 && !/confidence/i.test(s.text), s.times);
  check('desktop split is about 65/35 with natural heights', s.side && s.split > 0.6 && s.split < 0.7, String(s.split));
  check('no action executes changes', !s.buttons.some(b => /apply|execute|run |restart|delete|scale/i.test(b)), s.buttons.join('|'));
  check('no corrected profile is inferred', !/\bprod\b|\bprd\b/.test(s.text), '');
  s = await js(`const a = document.querySelector('.ai-finding .ai-ref'); a.click(); await new Promise(r => setTimeout(r, 100));
    const t = document.getElementById(a.getAttribute('href').slice(1));
    return { open: t.open, focus: document.activeElement.closest('details')?.id, id: t.id };`);
  check('an evidence number opens and focuses its evidence item', s.open && s.focus === s.id, JSON.stringify(s));
  await js(`document.querySelectorAll('.ai-used details').forEach(d => d.open = false);`);
  await shot('ai-04-generated');
  await viewport(1440, 900);
  await js(`document.querySelectorAll('div[title^="Incident history will not survive"]').forEach(e=>e.remove());`);
  await shot('readme-ai-analysis', false);
  await viewport(1440);

  // ── Preview for the next investigation leaves the result's evidence alone ──
  const usedBefore = await js(`return document.querySelector('.ai-used').innerHTML;`);
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden`);
  s = await js(`const p = document.getElementById('ai-evidence-preview'), r = p.getBoundingClientRect(), res = document.querySelector('.ai-result').getBoundingClientRect();
    return { tag: p.tagName, open: p.open, title: document.getElementById('ai-preview-heading').textContent, unsent: p.querySelector('.ai-unsent').textContent,
      focus: document.activeElement.tagName + '|' + (document.activeElement.closest('details')?.id || ''), below: r.top >= res.bottom, full: Math.abs(r.width - res.width) < 2,
      note: document.getElementById('ai-evidence-note').textContent, captured: document.getElementById('ai-pv-captured').textContent, used: document.querySelector('.ai-used').innerHTML,
      cited: p.querySelectorAll('.ai-cited').length, btn: document.getElementById('ai-preview-evidence').textContent };`);
  check('next preview is a separate full-width disclosure below the result', s.tag === 'DETAILS' && s.open && s.below && s.full &&
    s.title === 'Preview for next investigation' && s.unsent === 'Not sent' && s.btn === 'Refresh preview', JSON.stringify(s).slice(0, 300));
  check('next preview is revealed with focus and its own capture time', s.focus === 'SUMMARY|ai-evidence-preview' &&
    s.note === 'Not yet sent. The evidence used for the result above is unchanged.' && /^\d{4}-\d\d-\d\dT[\d:]+Z$/.test(s.captured), JSON.stringify([s.focus, s.note, s.captured]));
  check('previewing the next request leaves the evidence used unchanged', s.used === usedBefore && s.cited === 0);
  check('next preview made no provider call', (await calls()) === c.calls);
  await shot('ai-05-next-preview');

  // ── Invalid and changed snapshots are never reused ──
  await js(`document.getElementById('ai-generate').dataset.snapshot = '0'.repeat(32); document.getElementById('ai-generate').click();`);
  await until(`!document.getElementById('ai-error').hidden`);
  s = await js(`return { ...${page}, snapshot: 'snapshot' in document.getElementById('ai-generate').dataset, url: location.search,
    hidden: document.getElementById('ai-evidence-preview').hidden, disabled: document.getElementById('ai-generate').disabled };`);
  check('an invalid snapshot is rejected as not sent, cleared and not retried', s.status === 'GENERATED' && s.label === 'Generated' &&
    /^Latest attempt failed at .+: The preview expired or the target changed\. Preview the evidence again\. This attempt sent nothing to the provider\. The result below/.test(s.error) &&
    !s.snapshot && !/snapshot=/.test(s.url) && s.hidden && s.disabled && (await calls()) === c.calls, JSON.stringify(s).slice(0, 400));
  await shot('ai-06-error-expired', false);
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden`);
  await scanChange('excerpts', 'pod');
  await js(`document.getElementById('ai-generate').click();`);
  await until(`!document.getElementById('ai-error').hidden`);
  s = await js(`return ${page};`);
  check('a preview for a replaced pod is refused without a provider call', /preview expired or the target changed/.test(s.error) &&
    (await calls()) === c.calls, s.error);
  await scanChange('excerpts', 'reset');

  // ── Stale results ──
  await scanChange('excerpts', 'event');
  await open(servers.excerpts + href);
  s = await js(`const notice = document.querySelector('.ai-stale'), result = document.querySelector('.ai-result');
    return { ...${page}, first: notice && result && !!(notice.compareDocumentPosition(result) & Node.DOCUMENT_POSITION_FOLLOWING),
      eyebrow: document.getElementById('ai-finding-title').textContent, historical: document.querySelector('.ai-steps .ai-historical')?.textContent,
      gen: document.getElementById('ai-generate')?.textContent };`);
  check('stale reason is shown before the retained result', s.status === 'STALE' && s.label === 'Stale' && s.first &&
    /New evidence is available/.test(s.message), JSON.stringify(s).slice(0, 300));
  check('stale result marks its finding and actions as earlier', s.eyebrow === 'Earlier finding' && /earlier result/.test(s.historical || '') &&
    s.gen === 'Investigate again', JSON.stringify([s.eyebrow, s.historical, s.gen]));
  await shot('ai-07-stale');
  await scanChange('excerpts', 'inactive');
  await open(servers.excerpts + href);
  s = await js(`return { ...${page}, h1: document.querySelector('h1').textContent, sev: document.querySelector('.inv-sev').textContent.replace(/\\s+/g, ' ').trim(),
    gen: !!document.getElementById('ai-generate'), preview: !!document.getElementById('ai-preview-evidence') };`);
  check('an inactive issue keeps its result as stale, with no new actions', s.status === 'STALE' && /no longer active/.test(s.message) &&
    !s.gen && !s.preview && s.h1 === 'checkout-api' && s.sev === 'Severity: Critical · last recorded', JSON.stringify(s).slice(0, 300));
  await scanChange('excerpts', 'reset');

  // ── Remediation, sanitized errors, hostile model text ──
  const review = async () => {
    await js(`document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-generate').disabled && !!document.getElementById('ai-generate').dataset.snapshot`);
  };
  const regenerate = async mode => {
    await open(servers.excerpts + href);
    await control(mode);
    await review();
    const n = await calls();
    await js(`document.getElementById('ai-generate').click();`);
    await until(`document.getElementById('ai-status').dataset.status !== 'GENERATING'`, 4000);
    await sleep(400);
    await control('');
    return (await calls()) - n;
  };
  const steps = `return { steps: [...document.querySelectorAll('.ai-step h3')].map(h => h.textContent), label: document.querySelector('.ai-steps').getAttribute('aria-label'), text: document.querySelector('.ai-steps').textContent };`;
  await regenerate('unsupported');
  s = await js(steps);
  check('a change the evidence does not support is withheld and is no remediation', s.steps.join() === 'Next check,Verify' && s.label === 'Next check and verification' &&
    /OpsCart withheld the AI's advice/.test(s.text) && !/Correct the failing/.test(s.text), JSON.stringify(s));
  // A useful check longer than the earlier 220-byte limit is shown whole.
  await regenerate('long');
  s = await js(`return { status: document.getElementById('ai-status').dataset.status, action: document.querySelector('.ai-step p')?.textContent || '',
    error: document.getElementById('ai-error').hidden ? '' : document.getElementById('ai-error').textContent };`);
  check('a longer useful recommendation is accepted and shown whole', s.status === 'GENERATED' && !s.error &&
    s.action.includes('note the bean, property or configuration source it names before comparing it with the deployed application configuration.'),
    JSON.stringify(s).slice(0, 400));
  // Each failure after OpsCart contacted the provider: one request, the retained
  // result untouched, one error message. The preview reads Provider responded
  // when the endpoint answered, and Delivery unconfirmed when it did not.
  const retained = `({ used: document.querySelector('.ai-used').innerHTML, times: document.querySelector('.ai-times').textContent,
    finding: document.querySelector('.ai-finding-text').textContent })`;
  for (const [mode, want, secret, answered] of [['denied', /authentication|authoriz|credential|API key/i, 'FAKE-PROVIDER-SECRET', true],
    ['fail', /The AI provider reported a server error \(HTTP 500\)\./, 'FAKE-INTERNAL-DETAIL', true],
    ['invalid', /The AI provider responded, but its finding cited evidence that is not part of this request\./, 'finding_sources', true],
    ['overlong', /The AI provider responded, but its recommendation exceeded the permitted length \(\d+ bytes; the limit is 400\)\./, 'FAKE-OVERLONG-TEXT', true],
    ['refusal', /The AI provider responded, but declined to produce an analysis\./, 'FAKE-REFUSAL-TEXT', true],
    ['incomplete', /The AI provider responded, but its output reached the output token limit before it was complete\./, '', true],
    ['hang', /AI analysis timed out\./, '', false]]) {
    await open(servers.excerpts + href);
    await js(`document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-evidence-preview').hidden`);
    const kept = await js(`return ${retained};`);
    await control(mode);
    const n = await calls();
    await js(`document.getElementById('ai-generate').click();`);
    await until(`!document.getElementById('ai-error').hidden`, 9000);
    await sleep(mode === 'hang' ? 1500 : 600);
    await control('');
    s = await js(`return { ...${page}, kept: ${retained}, badge: document.getElementById('ai-delivery').textContent,
      delivery: document.getElementById('ai-delivery').dataset.delivery, note: document.getElementById('ai-evidence-note').textContent,
      recover: document.getElementById('ai-recover').checkVisibility(), attempt: document.getElementById('ai-attempt').hidden, snapshot: !!document.getElementById('ai-generate').dataset.snapshot };`);
    const sent = (await calls()) - n;
    check(`provider ${mode}: one request, no retry, sanitized`, sent === 1 && want.test(s.error) && (!secret || !s.text.includes(secret)) &&
      !/stack|panic|goroutine/i.test(s.text), `${sent} ${s.error}`);
    if (answered) {
      check(`provider ${mode}: preview reads Analysis failed · Provider responded`, s.badge === 'Analysis failed · Provider responded' &&
        s.delivery === 'responded' && /provider endpoint received this request and answered, but no result was accepted\. Nothing is retried automatically/.test(s.note) &&
        s.snapshot && !/unconfirmed|cannot confirm/i.test(s.badge + s.note + s.error), JSON.stringify([s.badge, s.note, s.error]));
    } else {
      check(`provider ${mode}: preview reads Analysis failed · Delivery unconfirmed`, s.badge === 'Analysis failed · Delivery unconfirmed' &&
        s.delivery === 'unconfirmed' && /cannot confirm whether the provider received this request\. Nothing is retried automatically/.test(s.note) && s.snapshot,
        JSON.stringify([s.badge, s.note]));
    }
    check(`provider ${mode}: the AI configuration is offered only for rejected credentials`, s.recover === (mode === 'denied'));
    const deliveryText = answered ? 'The provider endpoint received this request and answered\\.' : 'Delivery to the provider is unconfirmed\\.';
    check(`provider ${mode}: the earlier result is kept and the failure is reported once`, s.status === 'GENERATED' && s.attempt &&
      new RegExp(`^Latest attempt failed at .+ ${deliveryText} The result below is from the earlier investigation and is unchanged\\.$`).test(s.error) &&
      JSON.stringify(s.kept) === JSON.stringify(kept) && s.text.split(s.error.slice(0, 40)).length === 2,
      JSON.stringify([s.status, s.error]));
    if (mode === 'fail') {
      await shot('ai-08-provider-error');
      // Refreshing the same URL restores the submitted snapshot, never as Not sent.
      const n1 = await calls();
      await open(await js(`return location.href;`));
      s = await js(`return { badge: document.getElementById('ai-delivery').textContent, delivery: document.getElementById('ai-delivery').dataset.delivery,
        note: document.getElementById('ai-evidence-note').textContent, snapshot: document.getElementById('ai-generate').dataset.snapshot || '',
        hidden: document.getElementById('ai-evidence-preview').hidden, url: new URLSearchParams(location.search).get('snapshot') };`);
      check('refresh after a failed submission the provider answered restores the snapshot as Provider responded', s.delivery === 'responded' &&
        s.badge === 'Provider responded' && /the provider endpoint received it and answered, but no result was accepted/.test(s.note) && !s.hidden &&
        !!s.snapshot && s.snapshot === s.url && (await calls()) === n1, JSON.stringify(s));
      await shot('ai-08-refreshed-responded', false);
    }
    if (mode === 'overlong') await shot('ai-08-overlong-recommendation');
    if (mode === 'hang') {
      // A timed-out submission is never shown as answered after a refresh.
      await open(await js(`return location.href;`));
      s = await js(`return { badge: document.getElementById('ai-delivery').textContent, delivery: document.getElementById('ai-delivery').dataset.delivery,
        note: document.getElementById('ai-evidence-note').textContent };`);
      check('refresh after a timed-out submission restores the snapshot as Delivery unconfirmed', s.delivery === 'unconfirmed' &&
        s.badge === 'Delivery unconfirmed' && /cannot confirm whether the provider received it/.test(s.note), JSON.stringify(s));
      await shot('ai-08-refreshed-unconfirmed', false);
    }
  }
  // A request OpsCart rejects before contacting the provider, with no explicit proof in the response.
  await open(servers.excerpts + href);
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden`);
  await scanChange('excerpts', 'inactive');
  let n0 = await calls();
  await js(`document.getElementById('ai-generate').click();`);
  await until(`!document.getElementById('ai-error').hidden`);
  s = await js(`return { ...${page}, badge: document.getElementById('ai-delivery').textContent, note: document.getElementById('ai-evidence-note').textContent };`);
  // No provider call happened, but a status code alone is not proof the page can rely on.
  check('a rejection without delivery proof stays Delivery unconfirmed', (await calls()) === n0 &&
    s.badge === 'Analysis failed · Delivery unconfirmed' && /cannot confirm whether the provider received this request/.test(s.note) &&
    /Delivery to the provider is unconfirmed\./.test(s.error) && !/Not sent|sent nothing/.test(s.badge + s.note + s.error),
    JSON.stringify([s.badge, s.note, s.error]));
  await shot('ai-08-rejected-unconfirmed', false);
  await scanChange('excerpts', 'reset');
  // A failed regeneration over a stale result keeps the stale warning and the earlier result.
  await scanChange('excerpts', 'event');
  await open(servers.excerpts + href);
  const staleKept = await js(`return ${retained};`);
  await control('fail');
  await review();
  await js(`document.getElementById('ai-generate').click();`);
  await until(`!document.getElementById('ai-error').hidden`);
  await control('');
  s = await js(`return { ...${page}, kept: ${retained}, eyebrow: document.getElementById('ai-finding-title').textContent };`);
  check('failed regeneration keeps the stale warning, the earlier result and its times', s.status === 'STALE' &&
    /New evidence is available/.test(s.message) && s.eyebrow === 'Earlier finding' && JSON.stringify(s.kept) === JSON.stringify(staleKept) &&
    /^Latest attempt failed at /.test(s.error) && s.message !== s.error, JSON.stringify([s.status, s.message, s.error]));
  await shot('ai-08-stale-failed');
  await scanChange('excerpts', 'reset');
  await regenerate('hostile');
  s = await js(`return { xss: window.__aiXss, el: document.querySelectorAll('.ai-finding script, .ai-finding img').length,
    text: document.querySelector('.ai-finding-text').textContent, over: document.documentElement.scrollWidth - innerWidth };`);
  check('hostile model text renders as text', s.xss === undefined && s.el === 0 && /<script>__aiXss=1<\/script>/.test(s.text) && s.over === 0, JSON.stringify(s).slice(0, 200));
  await viewport(390, 900);
  check('hostile long text does not overflow on mobile', (await overflow()) === 0);
  await viewport(1440);
  await regenerate('');

  // ── Responsive layout of the generated result and the next preview ──
  for (const width of [1920, 1440, 1280, 1024, 768, 390]) {
    await viewport(width, 900);
    await open(servers.excerpts + href);
    await js(`document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-evidence-preview').hidden`);
    await js(`document.getElementById('ai-wire').open = true; scrollTo(0, 0);`);
    const r = await js(`const box = s => document.querySelector(s).getBoundingClientRect();
      const [f, st, u, p] = ['.ai-finding', '.ai-steps', '.ai-used', '#ai-evidence-preview'].map(box);
      return { over: document.documentElement.scrollWidth - innerWidth, side: Math.abs(f.top - u.top) < 2, stacked: f.bottom <= st.top && st.bottom <= u.top && u.bottom <= p.top };`);
    const ok = r.over === 0 && (width > 900 ? r.side : r.stacked);
    check(`AI layout at ${width}px: no page overflow, ${width > 900 ? 'side by side' : 'finding, actions, evidence, preview in order'}`, ok, JSON.stringify(r));
    await js(`document.getElementById('ai-wire').open = false;`);
    if (width !== 768) await shot(`ai-09-generated-${width}`);
  }
  await viewport(1440);

  // ── Excerpts permitted, but none could be collected ──
  const logMode = m => fetch(`${servers.excerpts}/__test/logs?mode=${m}`, { headers: { Authorization: auth } });
  for (const [mode, why] of [['empty', /The selected run produced no log output\./], ['deny', /Kubernetes denied OpsCart access to the container log\./]]) {
    await open(servers.excerpts + href);
    await logMode(mode);
    await js(`document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-evidence-preview').hidden`);
    await logMode('');
    s = await js(`const box = document.getElementById('ai-pv-logs'), ref = Number(box.textContent.match(/Item \\[(\\d+)\\] records why/)?.[1]);
      const item = [...document.querySelectorAll('#ai-evidence-items .ai-ev-item')].find(i => i.querySelector('.ai-ev-num').textContent === '[' + ref + ']');
      return { excerpt: box.dataset.excerpt, text: box.textContent, seen: box.checkVisibility(), above: box.getBoundingClientRect().top < document.getElementById('ai-generate').getBoundingClientRect().bottom,
        item: item?.closest('.ai-ev-group').querySelector('summary').textContent.trim(), wire: document.getElementById('ai-wire-body').textContent };`);
    check(`log ${mode}: a missing excerpt is stated with its reason before approval`, s.excerpt === 'false' && s.seen && s.above && why.test(s.text) &&
      /^No application log excerpt included/.test(s.text) && /The provider will only see Kubernetes evidence\./.test(s.text) && /^Log availability\s+1$/.test(s.item || '') &&
      !/Application run failed/.test(s.wire), JSON.stringify([s.excerpt, s.text, s.item]));
    if (mode === 'empty') {
      await js(`document.activeElement.blur();`);
      await shot('ai-16-no-excerpt-preview');
    }
  }

  // ── A server that never answers: the page stops waiting ──
  {
    await open(servers.excerpts + href);
    const n = await calls();
    // Long timers fire at once; short ones are left alone.
    const stall = `window.__timer = window.setTimeout; window.__fetch = window.fetch;
      window.setTimeout = (f, ms, ...a) => window.__timer(f, ms >= 20000 ? 60 : ms, ...a);
      window.fetch = (u, o) => new Promise((_, no) => o.signal.addEventListener('abort', () => no(new DOMException('', 'AbortError'))));`;
    const resume = `window.setTimeout = window.__timer; window.fetch = window.__fetch;`;
    await js(stall + `document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-error').hidden`);
    s = await js(resume + `return { error: document.getElementById('ai-error').textContent, ready: !document.getElementById('ai-preview-evidence').disabled };`);
    check('a preview that never returns ends, sends nothing and can be repeated', /^Collecting the evidence took too long\. Nothing was sent to the provider\./.test(s.error) && s.ready, JSON.stringify(s));
    await review();
    await js(stall + `document.getElementById('ai-generate').click();`);
    await until(`!document.getElementById('ai-error').hidden`);
    s = await js(resume + `return { ...${page}, badge: document.getElementById('ai-delivery').textContent, ready: !document.getElementById('ai-generate').disabled };`);
    check('an investigation that never returns ends as Delivery unconfirmed, without a retry', /The server did not answer in time\./.test(s.error) &&
      s.badge === 'Analysis failed · Delivery unconfirmed' && s.status === 'GENERATED' && s.ready && (await calls()) === n, JSON.stringify([s.error, s.badge, s.status]));
  }

  // ── Policy off: incident evidence without logs ──
  await aiTab('off');
  s = await js(`return ${page};`);
  check('log sharing off is stated before generation', /No container log content is sent/.test(s.text) &&
    /AI log sharing for incident evidence is off by server policy/.test(s.text), s.text.slice(0, 900));
  let reads = await logReads('off');
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden`);
  s = await js(`return { logs: document.getElementById('ai-pv-logs').textContent, wire: document.getElementById('ai-wire-body').textContent,
    items: [...document.querySelectorAll('#ai-evidence-items summary')].map(i => i.textContent) };`);
  check('policy off: preview reads no logs and includes no log content', (await logReads('off')) === reads &&
    /No container log content is included AI log sharing for incident evidence is off/.test(s.logs) &&
    !/BeanCreationException|payments\.base-url|log_excerpt/.test(s.wire), JSON.stringify(s.items));
  await shot('ai-10-policy-off-preview');
  await clickAndReload(`document.getElementById('ai-generate').click();`);
  s = await js(`return { ...${page}, gap: document.querySelector('.ai-gap')?.textContent };`);
  check('a result without a log excerpt says so', s.status === 'GENERATED' && /^No container log excerpt was sent with this request\./.test(s.gap || ''),
    JSON.stringify([s.status, s.gap]));
  check('policy off: investigation read no logs', (await logReads('off')) === reads);
  await shot('ai-11-insufficient');

  // ── Logs disabled: both log-derived paths blocked ──
  await aiTab('nologs');
  reads = await logReads('nologs');
  s = await js(`return { ...${page}, deeper: !!document.getElementById('ai-investigate-deeper') };`);
  check('logs disabled: no excerpt is offered', /No container log content is sent/.test(s.text) &&
    /Container log reads are also disabled on this server\./.test(s.text) && !s.deeper, s.text.slice(0, 900));
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden || !document.getElementById('ai-error').hidden`);
  s = await js(`return { error: ${page}.error, wire: document.getElementById('ai-wire-body').textContent };`);
  check('logs disabled: preview reads no logs and sends none', (await logReads('nologs')) === reads && !/BeanCreationException|log_excerpt/.test(s.wire),
    JSON.stringify(s).slice(0, 300));
  s = await js(`return ${page};`);
  check('logs disabled: wording does not promise local logs', /Container log reads are disabled on this server\./.test(s.text) &&
    !/can still be read|remains available|remain available/.test(s.text), s.message);
  // A first attempt that fails: one error message, the page message unchanged.
  const firstMessage = s.message;
  await control('fail');
  n0 = await calls();
  await js(`document.getElementById('ai-generate').click();`);
  await until(`!document.getElementById('ai-error').hidden`);
  await control('');
  s = await js(`return { ...${page}, badge: document.getElementById('ai-delivery').textContent };`);
  check('a failed first attempt: Failed, Provider responded, one error message', (await calls()) === n0 + 1 && s.status === 'ERROR' && s.label === 'Failed' &&
    s.badge === 'Analysis failed · Provider responded' &&
    s.error === 'The AI provider reported a server error (HTTP 500). The provider endpoint received this request and answered.' &&
    s.message === firstMessage, JSON.stringify([s.status, s.badge, s.error, s.message]));
  await shot('ai-10b-first-attempt-failed', false);

  // ── Scan-only assessment and refinement ──
  await aiTab('scan');
  s = await js(`return { ...${page}, gen: document.getElementById('ai-generate')?.textContent, disclaimer: document.querySelector('.ai-disclaimer')?.textContent };`);
  check('scan mode: Generate states that no log content is sent', s.gen === 'Generate' &&
    /No container log content is sent: Generate sends the published scan and incident history/.test(s.text) && /AI-generated hypothesis/.test(s.disclaimer || ''),
    JSON.stringify([s.gen, s.disclaimer]));
  reads = await logReads('scan');
  await clickAndReload(`document.getElementById('ai-generate').click();`);
  s = await js(`return { ...${page}, eyebrow: document.getElementById('ai-finding-title').textContent,
    heads: [...document.querySelectorAll('.ai-checks h2')].map(h => h.textContent), refs: document.querySelectorAll('.ai-ref').length,
    used: document.getElementById('ai-used-title').textContent, cited: document.querySelector('.ai-evidence-toggle summary')?.textContent,
    unverified: document.querySelector('.ai-evidence-toggle')?.textContent, steps: document.querySelectorAll('.ai-step').length,
    deeper: !!document.getElementById('ai-investigate-deeper'), marks: document.querySelectorAll('.ai-cited').length };`);
  check('scan-only result keeps its own structure', s.status === 'GENERATED' && s.eyebrow === 'AI assessment' &&
    s.heads.join('|') === "Possible causes|Read-only checks|What's needed next" && s.steps === 0, JSON.stringify(s).slice(0, 300));
  check('scan evidence is supplied, model citations stay unverified and unlinked', s.used === 'Evidence supplied by OpsCart' &&
    s.cited === 'Evidence cited by AI (2)' && /Unverified/.test(s.unverified) && s.refs === 0 && s.marks === 0, JSON.stringify([s.used, s.cited, s.refs]));
  check('scan generation read no logs', (await logReads('scan')) === reads);
  await shot('ai-12-scan-only');
  check('eligible scan result offers Investigate deeper', s.deeper);
  if (s.deeper) {
    const n = await calls();
    await js(`document.getElementById('ai-investigate-deeper').click();`);
    await until(`document.getElementById('ai-preview-dialog').open || (!document.getElementById('ai-investigate-result').hidden && !document.getElementById('ai-investigate-deeper').disabled)`);
    s = await js(`return { open: document.getElementById('ai-preview-dialog').open, inline: document.getElementById('ai-investigate-result').textContent,
      list: document.getElementById('ai-preview-list').textContent, focus: document.activeElement.id };`);
    check('refinement preview is local and makes no provider call', (await calls()) === n && (s.open ? /0 raw log lines will be sent/.test(s.list) : /No AI request/i.test(s.inline)),
      JSON.stringify(s).slice(0, 300));
    if (s.open) {
      check('refinement shows the complete request', await js(`return document.getElementById('ai-refine-body').textContent.includes('log_signals') && document.getElementById('ai-refine-summary').textContent.includes('[CLUSTER_');`));
      await shot('ai-13-refine-preview', false);
      await key('Escape');
      s = await js(`return { open: document.getElementById('ai-preview-dialog').open, focus: document.activeElement.id };`);
      check('Escape cancels the refinement preview and restores focus', !s.open && s.focus === 'ai-investigate-deeper', JSON.stringify(s));
      await js(`document.getElementById('ai-investigate-deeper').click();`);
      await until(`!document.getElementById('ai-investigate-deeper').disabled`);
      s = await js(`return { open: document.getElementById('ai-preview-dialog').open, inline: document.getElementById('ai-investigate-result').textContent.trim() };`);
      check('an immediate second preview is held by the cooldown without a provider call', !s.open && /wait|moment|recently|again/i.test(s.inline) &&
        (await calls()) === n, JSON.stringify(s));
      await sleep(1700);
      await js(`document.getElementById('ai-investigate-deeper').click();`);
      await until(`document.getElementById('ai-preview-dialog').open && !document.getElementById('ai-preview-refine').disabled`);
      await clickAndReload(`document.getElementById('ai-preview-refine').click();`);
      s = await js(`return { ...${page}, note: document.querySelector('.ai-refined-note')?.textContent.trim(), meta: document.querySelector('.ai-used-meta')?.textContent };`);
      const sent = (await calls()) - n;
      check('confirmed refinement sends once and shows the refined state', sent === 1 && s.status === 'GENERATED' &&
        /Raw logs were not sent/.test(s.note || '') && /refined request/.test(s.meta || ''), JSON.stringify([sent, s.status, s.message, s.error, s.note, s.meta]));
    }
  }

  // ── Snapshot lifecycle: Evidence preview A, replacement B, reload ──
  {
    const aiPath = '/api/warroom/ai-analysis';
    await open(servers.excerpts + evidencePath + '&from=incidents');
    await js(`document.getElementById('inv-evidence-preview').click();`);
    await until(`/snapshot=/.test(document.getElementById('inv-tab-ai').getAttribute('href'))`);
    const linkA = await js(`return document.getElementById('inv-tab-ai').getAttribute('href');`);
    const A = new URLSearchParams(linkA.split('?')[1]).get('snapshot');
    await open(servers.excerpts + linkA + '#keep');
    s = await js(`return { snapshot: document.getElementById('ai-generate').dataset.snapshot, hidden: document.getElementById('ai-evidence-preview').hidden };`);
    check('Evidence-to-AI navigation carries the deliberate preview', !!A && s.snapshot === A && !s.hidden, JSON.stringify([A, s]));
    await js(`document.getElementById('ai-preview-evidence').click();`);
    await until(`document.getElementById('ai-generate').dataset.snapshot && document.getElementById('ai-generate').dataset.snapshot !== '${A}'`);
    s = await js(`const q = new URLSearchParams(location.search);
      return { B: document.getElementById('ai-generate').dataset.snapshot, url: q.get('snapshot'), from: q.get('from'), tab: q.get('tab'), hash: location.hash };`);
    const B = s.B;
    check('a replacement preview replaces the URL snapshot and keeps other state', s.url === B && s.from === 'incidents' && s.tab === 'ai' && s.hash === '#keep',
      JSON.stringify(s));
    const posted = requests.length;
    await clickAndReload(`document.getElementById('ai-generate').click();`);
    const sentIds = requests.slice(posted).filter(r => r.method === 'POST' && r.path === aiPath).map(r => new URLSearchParams(r.body).get('snapshot'));
    s = await js(`const q = new URLSearchParams(location.search);
      return { status: document.getElementById('ai-status').dataset.status, url: q.get('snapshot'), from: q.get('from'), hash: location.hash,
        offered: document.getElementById('ai-generate').dataset.snapshot || '', hidden: document.getElementById('ai-evidence-preview').hidden };`);
    check('Investigate submits the snapshot the operator selected, not the one in the original link', sentIds.length === 1 && sentIds[0] === B && B !== A,
      JSON.stringify({ sentIds, A, B }));
    check('after the result, the used preview leaves the URL and none is offered', s.status === 'GENERATED' && s.url === null && s.from === 'incidents' &&
      s.hash === '#keep' && !s.offered && s.hidden, JSON.stringify(s));
    await open(servers.excerpts + linkA);
    s = await js(`return { offered: document.getElementById('ai-generate').dataset.snapshot || '', hidden: document.getElementById('ai-evidence-preview').hidden };`);
    check('reopening the original link never offers superseded snapshot A', !s.offered && s.hidden, JSON.stringify(s));
    // A replacement preview that fails leaves no snapshot attached, and says so.
    await js(`document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-evidence-preview').hidden`);
    await js(`window.__fetch = window.fetch; window.fetch = (u, o) => String(u).includes('evidence-preview') ? Promise.reject(new TypeError('offline')) : window.__fetch(u, o);
      document.getElementById('ai-preview-evidence').click();`);
    await until(`!document.getElementById('ai-error').hidden`);
    s = await js(`window.fetch = window.__fetch; return { snapshot: 'snapshot' in document.getElementById('ai-generate').dataset, url: location.search,
      hidden: document.getElementById('ai-evidence-preview').hidden, error: document.getElementById('ai-error').textContent };`);
    check('a failed replacement preview requires fresh approval', !s.snapshot && !/snapshot=/.test(s.url) && s.hidden &&
      /No preview is attached/.test(s.error) && await js(`return document.getElementById('ai-generate').disabled;`), JSON.stringify(s));
  }

  // ── Evidence list controls ──
  await open(servers.excerpts + href);
  await js(`document.getElementById('ai-preview-evidence').click();`);
  await until(`!document.getElementById('ai-evidence-preview').hidden`);
  s = await js(`const used = () => [...document.querySelectorAll('#ai-used-list details')].filter(d => d.open).length;
    const next = () => [...document.querySelectorAll('#ai-evidence-items details')].filter(d => d.open).length;
    const total = document.querySelectorAll('#ai-used-list details').length, before = next();
    document.querySelector('[data-ev-tools="ai-used-list"] [data-ev-open="1"]').click();
    const expanded = used(), nextAfter = next();
    document.querySelector('[data-ev-tools="ai-used-list"] [data-ev-open="0"]').click();
    const collapsed = used();
    document.querySelector('[data-ev-tools="ai-evidence-items"] [data-ev-open="1"]').click();
    const nextAll = next() === document.querySelectorAll('#ai-evidence-items details').length, usedStill = used();
    return { total, expanded, collapsed, before, nextAfter, nextAll, usedStill, wire: document.getElementById('ai-wire').open };`);
  check('Expand all and Collapse all act only on their own evidence list', s.total > 0 && s.expanded === s.total && s.collapsed === 0 &&
    s.nextAfter === s.before && s.nextAll && s.usedStill === 0 && !s.wire, JSON.stringify(s));

  // ── AI disabled ──
  await open(servers.disabled + evidencePath);
  s = await js(`return { tab: document.getElementById('inv-tab-ai')?.textContent.replace(/\\s+/g, ' ').trim(), evidence: document.querySelector('.inv-tab').getAttribute('href') };`);
  check('AI disabled: tab is marked Setup', s.tab === 'AI Analysis Setup', s.tab);
  await aiTab('disabled');
  s = await js(`return { ...${page}, back: [...document.querySelectorAll('.ai-setup a')].map(a => a.textContent.trim() + '=' + a.getAttribute('href')),
    gen: !!document.getElementById('ai-generate'), preview: !!document.getElementById('ai-preview-evidence'), panel: !!document.getElementById('ai-evidence-preview') };`);
  check('AI disabled: explains, links to configuration status and back to Evidence', s.status === 'NOT_CONFIGURED' && s.label === 'Not configured' &&
    /Configure AI analysis/.test(s.text) && s.back.some(b => b.startsWith('← Back to Evidence=/investigate?')) &&
    s.back.some(b => /^View AI configuration status →=\/settings\?cluster=east$/.test(b)), JSON.stringify(s.back));
  check('AI disabled: no generation, preview or log permission is offered', !s.gen && !s.preview && !s.panel &&
    !/sanitized excerpt|log sharing allows/i.test(s.text), '');
  await shot('ai-14-disabled');

  // ── Node, namespace and stale cluster ──
  const nodeHref = await aiTab('excerpts', '/investigate?cluster=east&node=worker-21&type=DiskPressure');
  if (nodeHref) {
    s = await js(`return { h1: document.querySelector('h1').textContent, crumb: document.querySelector('.inv-crumbs').textContent, path: document.querySelector('.inv-path').textContent.replace(/\\s+/g, ' ').trim() };`);
    check('node AI tab keeps node identity without workload fields', s.h1 === 'worker-21' && /Node investigation/.test(s.crumb) && !/Focus pod/.test(s.path) &&
      /Node \/ userpool/.test(s.path), JSON.stringify(s));
  } else check('node AI tab keeps node identity without workload fields', false, 'no AI tab for the node finding');
  const nsHref = await aiTab('excerpts', '/investigate?cluster=east&ns=sandbox&type=unprotected_namespace');
  if (nsHref) {
    s = await js(`return { h1: document.querySelector('h1').textContent, path: document.querySelector('.inv-path').textContent.replace(/\\s+/g, ' ').trim() };`);
    check('namespace AI tab keeps namespace identity', s.h1 === 'sandbox' && !/Focus pod/.test(s.path), JSON.stringify(s));
  } else check('namespace AI tab keeps namespace identity', false, 'no AI tab for the namespace finding');
  const westHref = await aiTab('excerpts', '/investigate?cluster=west&ns=media&pod=transcoder-5d8f7c9b6-xk2lp&type=crash_loop');
  if (westHref) {
    s = await js(`return { ...${page}, gen: !!document.getElementById('ai-generate') };`);
    check('stale cluster: no new analysis is offered', s.status === 'NOT_GENERATED' && !s.gen && s.message.length > 0, JSON.stringify([s.status, s.message]));
    await shot('ai-15-stale-cluster', false);
  } else check('stale cluster: no new analysis is offered', false, 'no AI tab for the stale cluster finding');

  const providerOrigin = new URL(provider).origin;
  check('the browser never contacts the provider', !requests.some(r => r.origin === providerOrigin));
  check('no AI request uses a query string for evidence', !requests.some(r => /\/api\/(warroom\/ai-|investigation\/ai\/)/.test(r.path) && /issue=|snapshot=/.test(r.search)),
    JSON.stringify(requests.filter(r => /issue=|snapshot=/.test(r.search)).map(r => r.path)));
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
clearTimeout(watchdog);
console.log(failures ? `${failures} browser check(s) failed, ${passes} passed` : `all ${passes} browser checks passed`);
process.exit(failures ? 1 : 0);
