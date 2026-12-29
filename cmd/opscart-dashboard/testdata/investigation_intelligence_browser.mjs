// Browser acceptance checks for OpsCart Intelligence on the Evidence page.
// Run through TestIntelligenceBrowser against its synthetic fixture: the
// acceptance workloads on two clusters, under several dashboard
// configurations. Uses only Node built-ins and Chrome's DevTools protocol.
// With OPSCART_SCREENSHOTS=<dir> it also writes review screenshots. Exits
// non-zero when any check fails.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [chromeBin, tmp] = process.argv.slice(2);
const fixture = JSON.parse(process.env.INTEL_FIXTURE);
const servers = Object.fromEntries(fixture.servers.map(s => [s.name, s.url]));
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
const info = text => console.log('INFO ' + text);

const LAB = 'opscart-ai-lab';
const SPRING_BEFORE = 'Container relay killed without an OOM report', UNSEEN_BEFORE = 'Container sync exits with code 1';
const page = (cluster, ns, pod, type) => `/investigate?cluster=${cluster}&ns=${ns}&pod=${pod}&type=${type}`;
const work = {
  javaIdentity: page('opscart', LAB, 'java-identity-7c9d8-abcde', 'probe_failure'),
  java404: page('opscart', LAB, 'java-downstream-404-7c9d8-abcde', 'probe_failure'),
  init401: page('opscart', LAB, 'init-identity-401-lab', 'crash_loop'),
  initDrill: page('opscart', LAB, 'init-identity-lab', 'pod_startup_blocked'),
  trace: page('opscart', LAB, 'trace-lab-1796224596', 'crash_loop'),
  pvc: page('opscart', LAB, 'missing-pvc-lab', 'pod_startup_blocked'),
  checkout: page('minikube', 'payments', 'checkout-api-6d8f9c7b5-x2x9q', 'crash_loop'),
  spring: page('opscart', 'payments', 'relay-7f9c6d8b5-qx2lp', 'crash_loop'),
  unseen: page('opscart', 'payments', 'ledger-sync-5b7d9c4f6-m3k8t', 'crash_loop'),
};
const traceTwin = page('minikube', LAB, 'trace-lab-1796224596', 'crash_loop');
const hostile = page('opscart', LAB, 'hostile-lab', 'crash_loop');
const multi = page('opscart', LAB, 'multi-run-lab', 'crash_loop');
// Internal identifiers the panel must never show.
const internal = /\b(F\d+|log\d+\.\d+|obs\d+|cause_not_verified|diagnosis_(supported|partial)|evidence_insufficient|next_check|remediation|exit_nonzero|token_rejected)\b/;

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
  let seq = 0, onPaused = null;
  const pending = new Map(), waiters = [], exceptions = [], consoleCalls = [], requests = [];
  ws.addEventListener('message', event => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id); pending.delete(msg.id);
      msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
    } else if (msg.method === 'Runtime.consoleAPICalled') {
      consoleCalls.push(msg.params.type + ': ' + msg.params.args.map(a => a.value).join(' '));
    } else if (msg.method === 'Network.requestWillBeSent') {
      requests.push(msg.params.request.url);
    } else if (msg.method === 'Fetch.requestPaused') {
      onPaused?.(msg.params);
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
  let server = 'local';
  const open = async (path, on = server) => {
    server = on;
    const l = loaded(); await send('Page.navigate', { url: servers[on] + path }); await l; await sleep(150);
  };
  const until = async (expr, ms = 5000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(40)) {
      if (await js(`return !!(${expr});`)) return true;
    }
    return false;
  };
  const control = (path, on = server) => fetch(`${servers[on]}/__test/${path}`, { headers: { Authorization: auth } });
  const state = async (on = server) => (await control('state', on)).json();
  const reads = async (cluster, on = server) => (await state(on)).reads[cluster] || 0;
  const actions = async (cluster, on = server) => (await state(on)).actions[cluster] || [];
  const providerCalls = async () => (await (await fetch(`${fixture.provider}/__control`)).json()).calls;
  const providerLast = async () => (await (await fetch(`${fixture.provider}/__control`)).json()).last;
  const keyCodes = { Enter: 13, Tab: 9 };
  const key = async k => {
    const common = { key: k, code: k, windowsVirtualKeyCode: keyCodes[k] };
    await send('Input.dispatchKeyEvent', { type: 'keyDown', ...common, ...(k === 'Enter' ? { text: '\r' } : {}) });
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
  // The panel as an operator reads it.
  const panel = () => js(`const p = document.getElementById('opscart-intelligence'), b = document.getElementById('inv-intel-body');
    const t = e => e ? e.textContent.replace(/\\s+/g, ' ').trim() : '';
    const q = s => p.querySelector(s), all = s => [...p.querySelectorAll(s)];
    return { present: !!p, state: b?.dataset.state, analyzed: b?.dataset.analyzed,
      headline: [...(document.getElementById('inv-intel-headline')?.childNodes || [])].filter(n => n.nodeType === 3).map(n => n.textContent).join('').replace(/\\s+/g, ' ').trim(), outcome: t(q('.inv-intel-outcome')),
      reason: t(q('.inv-intel-reason blockquote')), coverage: t(q('.inv-intel-coverage')), note: t(q('.inv-intel-run-note')), stats: t(q('.inv-intel-stats')), notice: t(q('.inv-intel-notice')),
      src: t(q('.inv-intel-headline .inv-intel-src')), summary: t(q('.inv-diag > .inv-intel-summary')), caveat: t(q('.inv-intel-caveat')),
      supporting: all('.inv-intel-evidence .inv-intel-list > li > b').map(t),
      relations: all('.inv-intel-relation').map(r => ({ kind: r.dataset.relationship, label: t(r.querySelector('h4')), text: t(r.querySelector('p')) })),
      limits: all('.inv-intel-evidence .inv-intel-limits li').map(t), refs: all('.inv-intel-refs a').map(t),
      label: t(q('.inv-intel-action > h4')), next: t(q('#inv-intel-next-text')), cmd: q('.inv-intel-action .inv-copy')?.dataset.copy || '',
      kind: q('.inv-intel-action')?.dataset.kind || '', impact: t(q('.inv-intel-impact')), verify: t(q('.inv-intel-verify-text')),
      others: all('.inv-intel-steps > li > p:first-child').map(t), otherVerify: all('.inv-intel-evidence .inv-intel-verify li').map(t),
      evidence: !!q('#inv-intel-evidence'), evidenceOpen: !!q('#inv-intel-evidence')?.open,
      height: Math.round(p.getBoundingClientRect().height), run: t(document.getElementById('inv-intel-run')),
      runShown: !!document.getElementById('inv-intel-run')?.offsetParent, runDisabled: !!document.getElementById('inv-intel-run')?.disabled,
      target: ((c, r) => c && r ? t(c) + ' · ' + t(r).split(' · ')[0] : '')(q('#inv-intel-container')?.selectedOptions[0], q('#inv-intel-target')?.selectedOptions[0]),
      options: all('#inv-intel-target option').map(o => o.dataset.container + ' · ' + t(o).split(' · ')[0]),
      privacy: t(q('.inv-intel-privacy')), unavailable: t(q('.inv-intel-analyze .inv-muted')),
      error: q('#inv-intel-error')?.hidden ? '' : t(q('#inv-intel-error')), progress: q('#inv-intel-progress')?.hidden ? '' : t(q('#inv-intel-progress')),
      stale: !document.getElementById('inv-intel-stale').hidden, staleText: t(document.getElementById('inv-intel-stale')),
      refresh: document.querySelector('.inv-intel-refresh')?.getAttribute('href'), ai: q('.inv-intel-ai')?.getAttribute('href') || '',
      live: t(document.getElementById('inv-intel-live')), text: t(p) };`);
  // settled: the request in flight, if any, has ended: the body was
  // replaced (it no longer carries the marker analyze sets), or the panel
  // shows an error or the stale banner.
  const settled = `(() => { const e = document.getElementById('inv-intel-error'), s = document.getElementById('inv-intel-stale'), run = document.getElementById('inv-intel-run');
    return (!document.querySelector('#inv-intel-body[data-marker]') && !(run && run.disabled)) || (e && !e.hidden) || (s && !s.hidden); })()`;
  // analyze presses Analyze and waits for the panel to update, fail or go stale.
  const analyze = async () => {
    await js(`document.getElementById('inv-intel-body').dataset.marker = 'old'; document.getElementById('inv-intel-run').click();`);
    await until(settled, 6000);
    await sleep(60);
    return panel();
  };
  const overflow = () => js(`return document.documentElement.scrollWidth - innerWidth;`);
  const noPercent = text => !/\d\s?%|confidence/i.test(text);

  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  await viewport(1440, 1000);

  // ── The acceptance workloads, before and after local analysis ──
  // After analysis the primary finding is the one the evidence makes most
  // specific; the Kubernetes finding it supersedes stays as supporting
  // evidence, and no relationship is claimed beyond "possible". Impact states
  // only what the header above does not; '' means the row is gone.
  const decision = (s, headline, next, impact, verify) => s.headline === headline && s.src === 'From logs' &&
    s.label === 'Next check' && next.test(s.next) && s.impact === impact && verify.test(s.verify) &&
    s.evidence && !s.evidenceOpen && s.relations.every(r => r.kind === 'possible');
  const expected = {
    javaIdentity: {
      before: 'Running but failing readiness (HTTP 503)', run: 'Analyze logs locally', target: 'app · Current run',
      after: s => s.coverage === 'Kubernetes + current run logs' &&
        decision(s, 'Token acquisition rejected (HTTP 401)', /^Check the identity provider's diagnostic for this failed acquire_token request to mock-identity and whether the simulated expiry is still being injected/,
          'Readiness probe HTTP 503', /^Confirm the acquire_token request to mock-identity succeeds and the container becomes Ready\.$/) &&
        s.supporting.includes('Running but failing readiness (HTTP 503)') && s.caveat === 'Not established: whether this failure caused the readiness failure.' &&
        s.relations.length === 1 && s.relations[0].label === 'Possible relationship' &&
        /Whether one caused the other is not verified/.test(s.relations[0].text) && !/rotate it only|invalid_client|detail=/.test(s.text),
    },
    java404: {
      before: 'Running but failing readiness (HTTP 503)', run: 'Analyze logs locally', target: 'app · Current run',
      after: s => decision(s, 'Outbound GET /v1/catalog returned HTTP 404', /^Compare the observed dependency route GET \/v1\/catalog for load_catalog on mock-catalog with the deployed mock-catalog API\.$/,
          'Readiness probe HTTP 503', /^Confirm the GET \/v1\/catalog request to mock-catalog succeeds and the container becomes Ready\.$/) &&
        s.supporting.includes('Running but failing readiness (HTTP 503)') && !/change the|\/v2|token/i.test(s.text),
    },
    init401: {
      before: 'Init container setup exits with code 1', run: 'Analyze logs locally', target: 'setup (init) · Previous run',
      after: s => s.coverage === 'Kubernetes + init container logs' &&
        decision(s, 'Token acquisition rejected (HTTP 401)', /^Check the identity provider's diagnostic for this failed acquire_token request to mock-identity to identify the rejection reason\.$/,
          'Application containers not started',
          /the init container exits 0 so the application containers can start\.$/) &&
        s.supporting.includes('Init container setup exits with code 1') && s.supporting.includes('Application containers wait for an init container') &&
        !/Container app \(|rejection caused/.test(s.text),
    },
    initDrill: {
      before: 'Init container setup exits with code 1', run: 'Analyze logs locally', target: 'setup (init) · Current run',
      after: s => s.coverage === 'Kubernetes + init container logs' && s.headline === 'Token acquisition rejected (HTTP 401)' &&
        /simulated client secret expiry from a fault drill/.test(s.text) && /do not rotate the credential on the strength of a simulated expiry/.test(s.next) &&
        !/rotate it only/.test(s.text),
    },
    trace: {
      before: 'Container trace exits with code 1', run: 'Analyze logs locally', target: 'trace · Current run',
      after: s => s.coverage === 'Kubernetes + current run logs' && /^Current run of container trace · exited .* with code 1$/.test(s.note) &&
        s.stats === '5 lines examined, 1 signal recognized · 1 log finding' && s.outcome === 'Partial diagnosis' &&
        decision(s, 'Python TypeError at check.py:3', /^Inspect how the value used at check\.py line 3 is populated, and handle a missing \(None\) value before that operation\.$/,
          '', /^Confirm a new run no longer reports TypeError at check\.py line 3 and the container keeps running without new restarts\.$/) &&
        s.summary === 'The application used a None value where a value was required. The runtime reported it as unhandled.' &&
        s.refs.includes('TypeError at check.py:3') && s.supporting.includes('Container trace exits with code 1') &&
        // The interpreter's own words appear once, quoted as the application's reason.
        s.reason === 'can only concatenate str (not "NoneType") to str' && s.text.split(s.reason).length === 2 &&
        !/NoneType|can only concatenate|required_value|TEST-SENTINEL|password|Traceback|probe|memory|Secret|ConfigMap|caused the exit/.test(s.text.replace(s.reason, '')),
    },
    spring: {
      before: SPRING_BEFORE, run: 'Analyze logs locally', target: 'relay · Previous run',
      after: s => /^Previous run of container relay · exited .* with code 137$/.test(s.note) && s.stats === '200 lines examined, 2 signals recognized · 1 log finding' &&
        decision(s, 'Messaging entity could not be found',
          /^Compare the messaging entity the application names, example\.servicebus\.windows\.net\/orders\/subscriptions\/order-consumer, and its parent scope with the resources deployed in the intended environment/,
          'Exit code 137 without OOMKilled · Startup probe HTTP 500',
          /^Confirm EntityClient initializes successfully, the startup probe passes and the container keeps running without new restarts\.$/) &&
        s.caveat === 'Not established: whether this failure caused the restarts or the startup probe failure.' &&
        s.supporting.includes(SPRING_BEFORE) && /memory exhaustion is not established/.test(s.text) &&
        !/deleted|was verified|caused the exit|probe killed|ran out of memory|memory exhaustion was|BeanCreationNotAllowed|executor|error-channel|Recommended action/.test(s.text),
    },
    unseen: {
      before: UNSEEN_BEFORE, run: 'Analyze logs locally', target: 'sync · Previous run',
      after: s => /^12 lines examined, 1 signal recognized · 1 log finding$/.test(s.stats) &&
        decision(s, 'Node.js LedgerCursorRewoundError at cursor.js:141', /while resuming LedgerCursor at cursor\.js line 141 is set, and compare it with what that operation expects \(error code ELEDGER_CURSOR_REWOUND\)\.$/,
          '', /^Confirm LedgerCursor resumes successfully and the container keeps running without new restarts\.$/) &&
        s.supporting.includes(UNSEEN_BEFORE) && !/rewound past retention|cursor \$\{id\}|Recommended action|@quasar/.test(s.text),
    },
    checkout: {
      before: 'Probable: liveness probe HTTP 404 at /this-path-does-not-exist causes the restarts', run: 'Analyze logs locally', target: 'nginx · Previous run',
      after: s => s.headline === 'Probable: liveness probe HTTP 404 at /this-path-does-not-exist causes the restarts' && s.src === '' &&
        s.supporting.includes('Container nginx exits with code 0 under restartPolicy Always') &&
        s.stats === '4 lines examined, 1 signal recognized · 1 log finding' && s.notice === '' && !/\/health|\/ready|outbound|dependency route|is healthy|application is running/.test(s.text),
    },
  };
  const findings = {};
  for (const [name, path] of Object.entries(work)) {
    await open(path, 'local');
    const cluster = new URL(servers.local + path).searchParams.get('cluster');
    const r0 = await reads(cluster), a0 = (await actions(cluster)).length;
    await open(path, 'local');
    const before = await panel();
    findings[name] = { before, pageActions: (await actions(cluster)).slice(a0) };
    check(`${name}: Kubernetes diagnosis renders without a log read`, before.present && before.analyzed === 'false' &&
      before.coverage === 'Kubernetes evidence only' && (await reads(cluster)) === r0, JSON.stringify([before.coverage, r0]));
    check(`${name}: no internal identifiers or percentages`, !internal.test(before.text) && noPercent(before.text), before.text.slice(0, 300));
    if (name === 'java404') {
      const probe = await js(`return [...document.querySelectorAll('.inv-note, .inv-muted, p')].map(e => e.textContent).join(' ');`);
      check('java-downstream-404: a container with no restart is not said to have restarted',
        /The event records the failed probe\./.test(probe) && !/why the container last restarted/.test(probe), probe.slice(0, 300));
    }
    if (name === 'pvc') {
      check('missing-pvc-lab: the claim the scheduler reports missing leads, supported, no log action or log command',
        before.headline === 'Referenced PersistentVolumeClaim not found (scheduler report)' && before.outcome === 'Supported finding' && !before.run &&
        /^Ask an operator with existing read access to verify whether claim opscart-lab-absent-data exists in namespace opscart-ai-lab; the scheduler reported it not found\.$/.test(before.next) &&
        before.verify === 'Pod missing-pvc-lab reports PodScheduled=True and its containers start.' && before.src === '' &&
        before.unavailable === 'No application logs are available because this container has not started.' && !/kubectl logs|log of|restart the/.test(before.text) &&
        /opscart-lab-absent-data/.test(before.text), JSON.stringify(before).slice(0, 600));
      const page = await js(`const t = e => e.textContent.replace(/\\s+/g, ' ').trim();
        return { cmd: [...document.querySelectorAll('#opscart-intelligence code')].map(t),
          events: [...document.querySelectorAll('.inv-event')].map(r => [t(r.cells[0]), r.dataset.type, t(r.cells[2]), t(r.cells[3])].join('|')),
          tiles: [...document.querySelectorAll('.inv-tiles .inv-tile')].map(t),
          run: t(document.getElementById('inv-log-current') || document.body), prevHidden: document.getElementById('inv-log-previous')?.hidden,
          load: document.getElementById('inv-log-load')?.disabled };`);
      check('missing-pvc-lab: the claim check names the claim and the context, read-only',
        page.cmd.includes("kubectl describe pvc 'opscart-lab-absent-data' -n 'opscart-ai-lab' --context 'opscart'"), JSON.stringify(page.cmd));
      check('missing-pvc-lab: the scheduler event shows its series count and time, never 0× or unknown',
        page.events.length === 1 && /^Warning FailedScheduling\|Warning\|14\|\d+ (second|minute|hour|day)s? ago$/.test(page.events[0]), JSON.stringify(page.events));
      check('missing-pvc-lab: a standalone pod has no empty Blast radius card',
        page.tiles.length > 0 && page.tiles.every(x => x !== '') && page.tiles[0].startsWith('Namespace'), JSON.stringify(page.tiles));
      check('missing-pvc-lab: a never-started container offers one disabled choice and no read',
        page.run === 'No container run available' && page.prevHidden === true && page.load === true, JSON.stringify(page));
      await shot('04-missing-pvc', false);
      continue;
    }
    const want = expected[name];
    check(`${name}: headline, outcome and analyze action`, (want.before instanceof RegExp ? want.before.test(before.headline) : before.headline === want.before) &&
      before.outcome === 'Partial diagnosis' && before.run === want.run && before.runShown && before.target === want.target &&
      before.privacy === 'Reads the selected container logs on request. Logs are analyzed locally, without storage or AI transmission.',
      JSON.stringify([before.headline, before.outcome, before.run, before.target]));
    if (name === 'javaIdentity') await shot('01-java-identity-before', false);
    const after = await analyze();
    findings[name].after = after;
    const r1 = await reads(cluster), acts = (await actions(cluster)).slice(a0 + findings[name].pageActions.length);
    findings[name].analysisActions = acts;
    check(`${name}: one analysis is one log read`, r1 === r0 + 1, String(r1 - r0));
    check(`${name}: analysis made only read-only Kubernetes requests`, acts.every(a => /^(get|list) /.test(a)) && acts.length <= 4, acts.join(', '));
    check(`${name}: findings after analysis`, after.analyzed === 'true' && want.after(after), JSON.stringify(after).slice(0, 900));
    check(`${name}: analyzed panel shows no internal identifiers or percentages`, !internal.test(after.text) && noPercent(after.text), after.text.slice(0, 300));
    check(`${name}: reanalysis is offered and the result is announced`, after.run === 'Analyze again' && /^Local analysis complete\./.test(after.live),
      JSON.stringify([after.run, after.live]));
    check(`${name}: log viewer was not filled by the analysis`, await js(`return document.querySelectorAll('#inv-log-output .inv-ln').length === 0;`));
    check(`${name}: the default view shows one action, never truncated`, after.next.length > 0 && !/Show full check|…$/.test(after.text) &&
      await js(`const e = document.getElementById('inv-intel-next-text'); return e.scrollHeight <= e.clientHeight + 1;`), after.next);
    findings[name].height = { before: before.height, after: after.height };
    if (name === 'javaIdentity') await shot('02-java-identity-after', false);
    if (name === 'java404') await shot('18-java-downstream-404-after', false);
    if (name === 'trace') await shot('03-trace-lab-after', false);
    if (name === 'init401') await shot('05-init-failure', false);
    if (name === 'checkout') await shot('06-checkout-api', false);
    if (name === 'spring') await shot('16-spring-messaging-after', false);
    if (name === 'unseen') await shot('17-unseen-exception-after', false);
  }
  check('no provider call during any workload analysis', (await providerCalls()) === 0);
  info('Kubernetes requests per page load: ' + JSON.stringify(Object.fromEntries(Object.entries(findings).map(([k, v]) => [k, v.pageActions]))));
  info('Kubernetes requests per analysis: ' + JSON.stringify(Object.fromEntries(Object.entries(findings).map(([k, v]) => [k, v.analysisActions || []]))));
  for (const [name, f] of Object.entries(findings)) {
    info(`${name}: ${f.before.outcome} · ${f.before.headline}` + (f.after ? ` → ${f.after.headline} | ${f.after.label}: ${f.after.next} | ${f.after.impact} | ${f.after.relations.map(r => r.label).join('; ')}` : ''));
  }
  info('panel height at 1440px (before → after analysis): ' + JSON.stringify(Object.fromEntries(Object.entries(findings).map(([k, v]) => [k, v.height]))));
  // The default view is one decision; at desktop width it stays compact.
  const tall = Object.entries(findings).filter(([, f]) => f.height && Math.max(f.height.before, f.height.after) > 500).map(([k, f]) => `${k}: ${JSON.stringify(f.height)}`);
  check('default panel stays compact at 1440px (at most 500px)', tall.length === 0, tall.join(' | '));

  // ── Supporting findings, more checks, verification, fallback ──
  await open(work.init401, 'local');
  let s = await panel();
  check('Kubernetes-only init diagnosis shows next check with a context-safe command', /^kubectl logs 'init-identity-401-lab' -n 'opscart-ai-lab' -c 'setup' --previous --context 'opscart'$/.test(s.cmd),
    s.cmd);
  check('one recovery check in the default view, others listed once in the supporting evidence', s.verify !== '' &&
    !s.otherVerify.includes(s.verify) && new Set(s.otherVerify).size === s.otherVerify.length, JSON.stringify([s.verify, s.otherVerify]));
  s = await analyze();
  check('the chosen check is not repeated among the other checks', s.others.length > 0 && !s.others.includes(s.next), JSON.stringify([s.next, s.others]));
  check('supporting evidence starts closed', s.evidence && !s.evidenceOpen &&
    await js(`return !document.querySelector('#inv-intel-evidence .inv-intel-list').checkVisibility();`));
  await js(`document.querySelector('#inv-intel-evidence > summary').click();`);
  s = await js(`return { open: document.getElementById('inv-intel-evidence').open,
    titles: [...document.querySelectorAll('#inv-intel-evidence .inv-intel-list li > b')].filter(b => b.getClientRects().length).map(b => b.textContent) };`);
  check('expanding the supporting evidence reveals every other finding', s.open && s.titles.includes('Init container setup exits with code 1') &&
    s.titles.some(x => /CrashLoopBackOff/.test(x)), JSON.stringify(s));
  await shot('19-init-failure-evidence-open', false);
  await open(page('opscart', LAB, 'hostile-lab', 'crash_loop'), 'local');

  // ── Hostile strings: Kubernetes-reported and log-derived markup stays text ──
  s = await panel();
  const injected = `document.querySelectorAll('img[src=x], [onerror], [onload]').length`;
  let h = await js(`return { flag: window.__intel, img: ${injected},
    page: document.querySelector('main').textContent.includes('<img src=x onerror=') };`);
  check('hostile Kubernetes text stays text; the panel does not repeat an unrecognised reason', h.flag === undefined && h.img === 0 && h.page &&
    /ended with an unreported reason/.test(s.text) && !s.text.includes('<img'), JSON.stringify([h, s.summary]));
  s = await analyze();
  h = await js(`return { flag: window.__intel, img: ${injected} };`);
  check('hostile log content is not executed or rendered', h.flag === undefined && h.img === 0 && !/onload=|<svg/.test(s.text), JSON.stringify([h, s.text.slice(0, 300)]));

  // ── Duplicate clicks, Enter, focus ──
  await control('reset', 'local');
  await open(work.javaIdentity, 'local');
  await control('mode?m=slow', 'local');
  await js(`const b = document.getElementById('inv-intel-run'); b.click(); b.click(); b.focus();`);
  await key('Enter');
  s = await panel();
  check('while analyzing: progress shown, Analyze disabled, busy', /^Analyzing the current run of app locally…$/.test(s.progress) && s.runDisabled &&
    await js(`return document.getElementById('inv-intel-analyze').getAttribute('aria-busy') === 'true';`), JSON.stringify([s.progress, s.runDisabled]));
  await shot('09-analyzing', false);
  await until(settled, 6000); await sleep(60);
  check('repeated clicks and Enter make one log read', (await reads('opscart', 'local')) === 1, String(await reads('opscart', 'local')));
  s = await js(`return { focus: document.activeElement.id, outline: getComputedStyle(document.activeElement).outlineStyle };`);
  check('focus returns to the Analyze button with a visible focus ring', s.focus === 'inv-intel-run' && s.outline !== 'none', JSON.stringify(s));
  await control('mode?m=', 'local');
  const n0 = await reads('opscart', 'local');
  await js(`document.getElementById('inv-intel-run').focus();`);
  await key('Enter');
  await until(settled); await sleep(60);
  check('Analyze again reads once more', (await reads('opscart', 'local')) === n0 + 1);

  // ── The toolbar and the log viewer keep one selection ──
  await open(page('opscart', 'orders', 'order-engine-v2-59df9bdc78-abcde', 'oomkilled'), 'local');
  {
    const n = await reads('opscart', 'local');
    const both = () => js(`const o = document.getElementById('inv-intel-target').selectedOptions[0], $ = id => document.getElementById(id);
      const seen = [...document.querySelectorAll('#inv-intel-target optgroup')].filter(g => !g.hidden).map(g => g.dataset.container);
      return { toolbar: [$('inv-intel-container').value, o.dataset.container, o.dataset.run].join(), viewer: [$('inv-log-container').value, $('inv-log-source').value].join(), seen: seen.join() };`);
    let b = await both();
    check('toolbar and log viewer start on the same container and run', b.toolbar === 'order-engine-v2,order-engine-v2,previous' &&
      b.viewer === 'order-engine-v2,previous' && b.seen === 'order-engine-v2', JSON.stringify(b));
    await js(`const c = document.getElementById('inv-intel-container'); c.value = 'istio-proxy'; c.dispatchEvent(new Event('change', { bubbles: true }));`);
    b = await both();
    check('choosing a container in the toolbar offers its runs and selects it in the viewer', b.toolbar.startsWith('istio-proxy,istio-proxy,') &&
      b.viewer === b.toolbar.replace('istio-proxy,', '') && b.seen === 'istio-proxy', JSON.stringify(b));
    check('changing the selection reads no log', (await reads('opscart', 'local')) === n);
  }

  // ── Out-of-order: changing the run cancels the earlier request ──
  await open(multi, 'local');
  s = await panel();
  check('two readable runs are offered, the failed previous run first', s.options.join('|') === 'app · Previous run|app · Current run' &&
    s.run === 'Analyze logs locally' && await js(`return !!document.querySelector('label[for=inv-intel-target]');`), JSON.stringify(s.options));
  await control('mode?m=slow', 'local');
  await js(`document.getElementById('inv-intel-run').click(); await new Promise(r => setTimeout(r, 150));
    const t = document.getElementById('inv-intel-target'); t.selectedIndex = 1; t.dispatchEvent(new Event('change', { bubbles: true }));`);
  s = await panel();
  check('choosing another run cancels the running analysis', !s.runDisabled && !s.progress && s.analyzed === 'false', JSON.stringify([s.runDisabled, s.progress]));
  await js(`document.getElementById('inv-intel-run').click();`);
  await until(settled, 6000); await sleep(1700);
  s = await panel();
  check('only the latest selection is shown', /^Current run of container app/.test(s.note) && !s.error, JSON.stringify([s.note, s.error]));
  await control('mode?m=', 'local');
  // A response for another pod is never shown as this pod's diagnosis.
  await open(work.trace, 'local');
  const foreign = await (await fetch(servers.local + '/api/investigation/local-analysis?cluster=minikube', { method: 'POST',
    headers: { Authorization: auth, Accept: 'text/html', Origin: servers.local, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ type: 'crash_loop', ns: LAB, pod: 'trace-lab-1796224596', pod_uid: 'uid-trace-minikube', workload: '',
      container: 'trace', run: 'previous', container_id: 'containerd://trace-twin-6' }).toString() })).text();
  await send('Fetch.enable', { patterns: [{ urlPattern: '*local-analysis*', requestStage: 'Request' }] });
  const fulfil = (status, type, body) => {
    onPaused = p => send('Fetch.fulfillRequest', { requestId: p.requestId, responseCode: status,
      responseHeaders: [{ name: 'Content-Type', value: type }], body: Buffer.from(body).toString('base64') });
  };
  fulfil(200, 'text/html; charset=utf-8', foreign);
  s = await analyze();
  check('a response for a different pod marks the page stale instead of replacing it', s.stale && s.headline === 'Container trace exits with code 1' &&
    s.analyzed === 'false', JSON.stringify([s.stale, s.headline]));

  // ── Failures keep the Kubernetes diagnosis and hide server text ──
  const failure = async (status, body, want) => {
    await open(work.trace, 'local');
    fulfil(status, 'application/json; charset=utf-8', body);
    const r = await analyze();
    check(`HTTP ${status}: specific message, diagnosis kept, server text hidden`, want.test(r.error) && / The diagnosis shown is unchanged\.$/.test(r.error) &&
      r.headline === 'Container trace exits with code 1' && r.analyzed === 'false' && !/RAW-SERVER-DETAIL/.test(r.text) && !r.runDisabled,
      JSON.stringify([r.error, r.headline]));
    return r;
  };
  await failure(504, '{"error":"RAW-SERVER-DETAIL timeout"}', /^Reading from the cluster timed out, so the logs were not analyzed\./);
  await failure(500, '{"error":"RAW-SERVER-DETAIL panic"}', /^Local analysis failed on the server\./);
  await failure(200, 'RAW-SERVER-DETAIL not html', /^Local analysis failed on the server\.|^The analysis request was rejected\./);
  await send('Fetch.disable'); onPaused = null;

  // Real failures from the server.
  await control('reset', 'local');
  await open(work.trace, 'local');
  await control('down?on=1', 'local');
  s = await analyze();
  check('cluster connection failure (502): explained, diagnosis kept', /^OpsCart could not read from the cluster, so the logs were not analyzed\. The diagnosis shown is unchanged\.$/.test(s.error) &&
    s.headline === 'Container trace exits with code 1' && !/synthetic|refused/.test(s.text), s.error);
  await shot('10-analysis-failed', false);
  await control('down?on=0', 'local');
  await control('mode?m=deny', 'local');
  s = await analyze();
  check('log read failure: stated, never presented as analyzed or healthy', s.notice === 'The log read failed, so the logs were not analyzed. The Kubernetes diagnosis is unchanged.' &&
    s.coverage === 'Kubernetes evidence only' && !/healthy|no failure/i.test(s.text) && !/synthetic stream reset/.test(s.text) &&
    s.headline === 'Container trace exits with code 1', JSON.stringify([s.notice, s.coverage]));
  await control('mode?m=', 'local');
  // 429: both analysis slots for the cluster are busy.
  await control('mode?m=slow', 'local');
  s = await js(`const box = document.getElementById('inv-intel-analyze'), o = document.querySelector('#inv-intel-target option');
    const body = new URLSearchParams({ type: box.dataset.type, ns: box.dataset.ns, pod: box.dataset.pod, pod_uid: box.dataset.podUid,
      workload: box.dataset.workload, container: o.dataset.container, run: o.dataset.run, container_id: o.dataset.containerId }).toString();
    const post = () => fetch(document.getElementById('opscart-intelligence').dataset.endpoint, { method: 'POST', body,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'text/html' } });
    window.__busy = [post(), post()]; await new Promise(r => setTimeout(r, 200)); return true;`);
  s = await analyze();
  check('concurrency limit (429): try again later, diagnosis kept', /^Other local analyses are already running\. Try again in a moment\./.test(s.error), s.error);
  await js(`await Promise.allSettled(window.__busy);`);
  await control('mode?m=', 'local');
  // 409: the run changed since the page loaded.
  await open(work.trace, 'local');
  await control('restart?cluster=opscart&ns=' + LAB + '&pod=trace-lab-1796224596', 'local');
  const staleReads = await reads('opscart', 'local');
  s = await analyze();
  check('stale run (409): banner with a refresh link that keeps cluster and investigation', s.stale && s.runDisabled &&
    /restarted since this page was loaded/.test(s.staleText) && s.headline === 'Container trace exits with code 1' &&
    /[?&]cluster=opscart\b/.test(s.refresh) && /pod=trace-lab-1796224596/.test(s.refresh) && /type=crash_loop/.test(s.refresh), JSON.stringify([s.staleText, s.refresh]));
  await js(`document.getElementById('inv-intel-run').click();`); await sleep(200);
  check('a stale run is refused without a log read, and the page sends no further analysis', (await reads('opscart', 'local')) === staleReads,
    String((await reads('opscart', 'local')) - staleReads));
  await shot('11-stale', false);
  await control('reset', 'local');
  await open(work.trace, 'local');
  await control('replace?cluster=opscart&ns=' + LAB + '&pod=trace-lab-1796224596', 'local');
  s = await analyze();
  check('replaced pod (409): stale banner, no log read', s.stale && (await reads('opscart', 'local')) === 0, JSON.stringify([s.stale, s.error]));
  await control('reset', 'local');
  await open(work.trace, 'local');
  await control('inactive?cluster=opscart&pod=trace-lab-1796224596', 'local');
  s = await analyze();
  check('finding no longer active (404): stale banner names the reason, diagnosis kept', s.stale &&
    /^The investigation is out of date\. This finding is no longer in OpsCart’s latest scan/.test(s.staleText) &&
    s.headline === 'Container trace exits with code 1', s.staleText);
  await control('reset', 'local');

  // ── Evidence references and the log viewer ──
  await open(work.javaIdentity, 'local');
  s = await panel();
  check('Kubernetes evidence references are shown as chips', s.refs.includes('Readiness HTTP 503') && s.refs.includes('Running, not ready'), JSON.stringify(s.refs));
  await js(`[...document.querySelectorAll('.inv-intel-refs a')].find(a => a.textContent === 'Readiness HTTP 503').click();`);
  await sleep(150);
  s = await js(`const f = document.activeElement; return { focus: f.id, top: Math.round(f.getBoundingClientRect().top), vh: innerHeight, hash: location.hash,
    seen: f.checkVisibility(), tab: document.querySelector('.inv-evd-tab[aria-selected=true]').id, end: scrollY + innerHeight >= document.documentElement.scrollHeight - 2 };`);
  check('an evidence chip moves focus to its section without changing the URL', /^inv-(observe|events|spec)-title$/.test(s.focus) &&
    s.seen && s.top >= 0 && (s.top < s.vh / 3 || (s.end && s.top < s.vh - 40)) && s.hash === '',
    JSON.stringify(s));
  s = await js(`let written = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: t => { written = t; return Promise.resolve(); } } });
    const b = document.querySelector('.inv-intel [data-kind=next] .inv-copy'); b.click(); await new Promise(r => setTimeout(r, 50));
    return { written, label: b.textContent, aria: b.getAttribute('aria-label') };`);
  check('next check command copies with cluster context', s.written === "kubectl logs 'java-identity-7c9d8-abcde' -n 'opscart-ai-lab' -c 'app' --context 'opscart'" &&
    s.label === 'Copied', JSON.stringify(s));
  await open(work.trace, 'local');
  await analyze();
  const r0 = await reads('opscart', 'local');
  await js(`[...document.querySelectorAll('.inv-intel-refs a')].find(a => a.textContent === 'Current container log').click();`);
  await sleep(200);
  s = await js(`return { container: document.getElementById('inv-log-container').value, source: document.getElementById('inv-log-source').value,
    lines: document.querySelectorAll('#inv-log-output .inv-ln').length, focus: document.activeElement.closest('#container-logs') !== null };`);
  check('the log chip selects that run in the viewer without loading it', s.container === 'trace' && s.source === 'current' && s.lines === 0 && s.focus &&
    (await reads('opscart', 'local')) === r0, JSON.stringify(s));
  await js(`document.getElementById('inv-log-load').click();`);
  await until(`document.getElementById('inv-log-status').dataset.state === 'loaded'`);
  s = await js(`return document.querySelectorAll('#inv-log-output .inv-ln').length;`);
  check('the log viewer still loads on request', s === 5 && (await reads('opscart', 'local')) === r0 + 1, String(s));

  // ── trace-lab: observed between runs, its older run removed, then waiting ──
  await control('reset', 'local');
  await open(work.trace, 'local');
  const viewer = () => js(`const t = e => e ? e.textContent.replace(/\\s+/g, ' ').trim() : '', $ = id => document.getElementById(id);
    return { source: $('inv-log-source').value, options: [...$('inv-log-source').options].map(o => [o.value, t(o), o.disabled]),
      lines: document.querySelectorAll('#inv-log-output .inv-ln').length, state: $('inv-log-status').dataset.state,
      error: $('inv-log-error').hidden ? '' : t($('inv-log-error')), count: t($('inv-log-count')), note: t($('inv-log-previous-note')),
      refresh: $('inv-log-refresh').hidden ? '' : $('inv-log-refresh').getAttribute('href'),
      jump: t(document.querySelector('[data-log-jump]')), describe: [...document.querySelectorAll('#inv-kubectl .inv-copy')].map(b => b.dataset.copy).find(c => c.startsWith('kubectl describe pod ')) };`);
  let v = await viewer();
  s = await panel();
  check('trace-lab: the latest, ended run is the default in the viewer and the analysis', v.source === 'current' &&
    /^Current run · exited \d{4}-\d\d-\d\d .* with code 1$/.test(v.options[0][1]) && /^Previous run · exited .* with code 1$/.test(v.options[1][1]) &&
    s.options[0] === 'trace · Previous run' && s.options[1] === 'trace · Current run' &&
    await js(`return document.getElementById('inv-intel-target').selectedOptions[0].dataset.run;`) === 'current' &&
    v.jump === 'View current container logs ↓' && v.describe === "kubectl describe pod 'trace-lab-1796224596' -n 'opscart-ai-lab' --context 'opscart'",
    JSON.stringify([v, s.options]));
  check('trace-lab: classified from its state, not as a probe failure', !/Probe Failure|Probe evidence/.test(await js(`return document.querySelector('main').textContent;`)));
  await js(`const s = document.getElementById('inv-log-source'); s.value = 'previous'; s.dispatchEvent(new Event('change', { bubbles: true }));
    document.getElementById('inv-log-load').click();`);
  await until(`!document.getElementById('inv-log-error').hidden`);
  v = await viewer();
  check('trace-lab: the removed older run is reported unavailable, and nothing is loaded', v.lines === 0 &&
    /^Log unavailable\. Kubernetes no longer retains this run's log\. Nothing was loaded/.test(v.error) && !/docker:|unable to retrieve|1 line/.test(v.error + v.count) &&
    /[?&]cluster=opscart\b/.test(v.refresh) && /type=crash_loop/.test(v.refresh), JSON.stringify(v));
  await js(`const t = document.getElementById('inv-intel-target'); t.selectedIndex = 0; t.dispatchEvent(new Event('change', { bubbles: true }));`);
  s = await analyze();
  check('trace-lab: analysing the removed run analyses nothing and counts no line', s.notice === 'Kubernetes retains no log for the selected run, so nothing was analyzed.' &&
    s.coverage === 'Kubernetes evidence only' && !/examined|recognized|unable to retrieve|docker:/.test(s.text) && s.headline === 'Container trace exits with code 1',
    JSON.stringify([s.notice, s.coverage, s.note]));
  await shot('13-trace-lab-older-run-unavailable', false);
  // The selected run ends while the operator reads: it is now the previous run.
  await control('advance?cluster=opscart&ns=' + LAB + '&pod=trace-lab-1796224596', 'local');
  await js(`const s = document.getElementById('inv-log-source'); s.value = 'current'; s.dispatchEvent(new Event('change', { bubbles: true }));
    document.getElementById('inv-log-load').click();`);
  await until(`document.getElementById('inv-log-status').dataset.state === 'loaded' || !document.getElementById('inv-log-error').hidden`);
  v = await viewer();
  check('trace-lab: after the transition to waiting, the selected run is still the one read', v.lines === 5 && !v.error &&
    /This is the run selected as current: it has since ended, and Kubernetes now reports it as the previous run\.$/.test(v.count), JSON.stringify(v));
  check('trace-lab: the viewer showed the traceback, and the panel never repeated it', await js(`return document.getElementById('inv-log-output').textContent.includes('can only concatenate');`) &&
    !/can only concatenate|NoneType|required_value|TEST-SENTINEL|password/.test((await panel()).text));
  await js(`const t = document.getElementById('inv-intel-target'); t.selectedIndex = 1; t.dispatchEvent(new Event('change', { bubbles: true }));`);
  s = await analyze();
  check('trace-lab: the selected run is analyzed as the previous run it became', s.analyzed === 'true' && s.coverage === 'Kubernetes + previous run logs' &&
    /^Previous run of container trace · exited .* with code 1$/.test(s.note) && s.stats.startsWith('5 lines examined') &&
    s.headline === 'Python TypeError at check.py:3' && !/TEST-SENTINEL|password/.test(s.text), JSON.stringify([s.coverage, s.note, s.stats]));
  await shot('14-trace-lab-after-transition');
  await open(page('opscart', LAB, 'trace-lab-1796224596', 'probe_failure'), 'local');
  s = await js(`const n = document.querySelector('[data-stale-finding]'); return { text: n?.textContent.replace(/\\s+/g, ' ').trim() || '',
    href: n?.querySelector('a')?.getAttribute('href') || '', logs: !!document.getElementById('inv-log-load'), run: !!document.getElementById('inv-intel-run') };`);
  check('a stale probe_failure link explains itself and links the current finding', /^This Probe Failure finding is not in OpsCart's latest scan\./.test(s.text) &&
    /type=crash_loop/.test(s.href) && /cluster=opscart/.test(s.href) && !s.logs && !s.run, JSON.stringify(s));
  await shot('15-trace-lab-stale-link', false);
  await control('reset', 'local');

  // ── Multi-cluster: the same pod name on another cluster ──
  await control('reset', 'local');
  await open(traceTwin, 'local');
  s = await analyze();
  check('same pod name on minikube shows its own evidence and reads only minikube', s.headline === 'Container trace exits with code 3' &&
    (await reads('minikube', 'local')) === 1 && (await reads('opscart', 'local')) === 0, JSON.stringify([s.headline, (await state('local')).reads]));
  check('analysis endpoint carries the page cluster', await js(`return document.getElementById('opscart-intelligence').dataset.endpoint;`) ===
    '/api/investigation/local-analysis?cluster=minikube');

  // ── Logs disabled ──
  await open(work.javaIdentity, 'nologs');
  s = await panel();
  check('logs disabled: diagnosis kept, analysis explained as disabled', s.headline === 'Running but failing readiness (HTTP 503)' && !s.run &&
    s.unavailable === 'Application log analysis is disabled in this deployment.', JSON.stringify([s.headline, s.unavailable]));

  // ── AI off and on ──
  await open(work.javaIdentity, 'local');
  check('AI not configured: no second-opinion link', (await panel()).ai === '');
  const calls0 = await providerCalls();
  for (const name of ['ai-off', 'ai-signals', 'ai-excerpts']) {
    await control('reset', name);
    await open(work.javaIdentity, name);
    s = await panel();
    const tab = await js(`return document.getElementById('inv-tab-ai')?.getAttribute('href');`);
    check(`${name}: subtle second-opinion link goes to the AI tab`, s.ai !== '' && s.ai === tab, JSON.stringify([s.ai, tab]));
    s = await analyze();
    check(`${name}: local analysis is unchanged by the log sharing policy`, s.headline === 'Token acquisition rejected (HTTP 401)' &&
      (await reads('opscart', name)) === 1 && (await providerCalls()) === calls0, JSON.stringify(s.headline));
    if (name === 'ai-signals') await shot('08-ai-enabled', false);
  }
  // Following the link only navigates; generation still sends only the AI tab's own request.
  const l = loaded();
  await js(`document.querySelector('.inv-intel-ai').click();`);
  await l; await sleep(300);
  s = await js(`return { tab: document.querySelector('.inv-tab.active')?.textContent.trim(), url: location.search,
    store: localStorage.length + sessionStorage.length };`);
  check('second-opinion link opens AI Analysis without a provider call', /AI Analysis/.test(s.tab) && (await providerCalls()) === calls0 &&
    !/Token|diagnos|finding/i.test(s.url) && s.store === 0, JSON.stringify(s));
  const preview = await js(`const b = document.getElementById('ai-preview-evidence'); if (!b) return null; b.click();
    for (let i = 0; i < 100 && !document.getElementById('ai-wire-body')?.textContent; i++) await new Promise(r => setTimeout(r, 50));
    return document.getElementById('ai-wire-body')?.textContent || '';`);
  check('AI preview still works and carries none of the local diagnosis', typeof preview === 'string' && preview.length > 0 &&
    !/OpsCart Intelligence|Possible relationship|Whether one caused the other|Analyze again|Supported finding|Partial diagnosis/.test(preview) &&
    (await providerCalls()) === calls0, preview === null ? 'no preview button: ' + await js(`return document.querySelector('main').innerText.slice(0, 400);`) : preview.slice(0, 200));
  if (preview) {
    const reload = loaded();
    await js(`document.getElementById('ai-generate').click();`);
    await reload; await sleep(300);
    check('AI generation sends exactly the previewed request once', (await providerCalls()) === calls0 + 1 && (await providerLast()) === preview,
      String((await providerCalls()) - calls0));
  }

  // ── Multi-container pods: the incident container, wherever it sits ──
  // A healthy service-mesh proxy first in the specification and an OOMKilled
  // application, then the inverse. Every section describes the container
  // the OOM kill happened in; the other stays one choice away.
  for (const [name, pod, failing, well] of [['application', 'order-engine-v2-59df9bdc78-abcde', 'order-engine-v2', 'istio-proxy'],
    ['proxy', 'order-gateway-7c4d9f8b6-fghij', 'istio-proxy', 'order-engine-v2']]) {
    await control('reset', 'local');
    await open(page('opscart', 'orders', pod, 'oomkilled'), 'local');
    const mesh = () => js(`const t = e => e ? e.textContent.replace(/\\s+/g, ' ').trim() : '';
      const rows = Object.fromEntries([...document.querySelectorAll('.inv-observe > .inv-rows > .inv-row, #inv-panel-spec .inv-spec .inv-row')]
        .map(r => [t(r.children[0]), t(r.children[1])]));
      return { focus: t(document.querySelector('[title="Focus container"]')), rows, configured: t(document.querySelector('#inv-panel-spec > .inv-muted')).split('.')[0],
        container: document.getElementById('inv-log-container').value, source: document.getElementById('inv-log-source').value,
        target: document.getElementById('inv-intel-target')?.selectedOptions[0]?.dataset.container || '',
        targetRun: document.getElementById('inv-intel-target')?.selectedOptions[0]?.dataset.run || '',
        headline: t(document.getElementById('inv-intel-headline')), main: t(document.querySelector('main')),
        commands: [...document.querySelectorAll('[data-copy]')].map(b => b.dataset.copy),
        note: t(document.querySelector('[data-focus-note]')), output: t(document.getElementById('inv-log-output')) };`);
    let m = await mesh();
    const headline = m.headline;
    check(`mesh ${name}: header, observation and resources describe ${failing}`, m.focus === failing && m.rows['Container'] === failing &&
      m.rows['Restarts'] === '3' && m.rows['Last termination'] === 'OOMKilled · exit code 137' && m.rows['Container state'] === 'Running' &&
      (failing !== 'order-engine-v2' || (m.configured === 'Configured on order-engine-v2' && m.rows['Memory request / limit'] === '4Gi / 4Gi')) && !m.note,
      JSON.stringify([m.focus, m.rows, m.configured, m.note]));
    check(`mesh ${name}: raw logs and local analysis default to ${failing}'s previous run`, m.container === failing && m.source === 'previous' &&
      m.target === failing && m.targetRun === 'previous', JSON.stringify([m.container, m.source, m.target, m.targetRun]));
    check(`mesh ${name}: no OOMKilled statement about the healthy ${well}`, !new RegExp('OOMKilled termination for ' + well).test(m.main) &&
      !new RegExp(well + ' (was|is) OOMKilled').test(m.main), m.main.slice(0, 400));
    check(`mesh ${name}: commands name the cluster context and never the healthy container`, m.commands.length > 0 &&
      m.commands.every(c => /--context 'opscart'$/.test(c) && !c.includes(`-c '${well}'`)), JSON.stringify(m.commands));
    check(`mesh ${name}: opening the page read no log`, (await reads('opscart', 'local')) === 0);
    await shot(name === 'application' ? '20-mesh-application-oom' : '21-mesh-proxy-oom');
    // The operator reads the healthy container; nothing else changes.
    await js(`const c = document.getElementById('inv-log-container'); c.value = ${JSON.stringify(well)}; c.dispatchEvent(new Event('change', { bubbles: true }));
      const s = document.getElementById('inv-log-source'); s.value = 'current'; s.dispatchEvent(new Event('change', { bubbles: true }));
      document.getElementById('inv-log-load').click();`);
    await until(`document.getElementById('inv-log-status').dataset.state === 'loaded'`);
    m = await mesh();
    check(`mesh ${name}: the healthy ${well} logs load on request and nothing is reattributed`, m.output.includes(`${well} ready`) &&
      !m.output.includes('warming order cache') && m.focus === failing && m.rows['Container'] === failing && m.headline === headline &&
      (await reads('opscart', 'local')) === 1, JSON.stringify([m.output.slice(0, 200), m.focus, m.headline]));
    check(`mesh ${name}: the analysis toolbar follows the run chosen in the log viewer`, m.target === well && m.targetRun === 'current',
      JSON.stringify([m.target, m.targetRun]));
    if (name === 'application') {
      await js(`document.getElementById('inv-log-container').scrollIntoView({ block: 'center' });`);
      await shot('22-mesh-sidecar-logs-selected', false);
    }
    await js(`const c = document.getElementById('inv-log-container'); c.value = ${JSON.stringify(failing)}; c.dispatchEvent(new Event('change', { bubbles: true }));
      const s = document.getElementById('inv-log-source'); s.value = 'previous'; s.dispatchEvent(new Event('change', { bubbles: true }));`);
    m = await mesh();
    check(`mesh ${name}: switching back clears the other container's lines`, !m.output.includes(`${well} ready`) && m.target === failing && m.targetRun === 'previous',
      JSON.stringify([m.output.slice(0, 200), m.target, m.targetRun]));
    await js(`document.getElementById('inv-log-load').click();`);
    await until(`document.getElementById('inv-log-status').dataset.state === 'loaded'`);
    m = await mesh();
    check(`mesh ${name}: the previous run of ${failing} loads its own lines`, m.output.includes('warming order cache') && !m.output.includes(`${well} ready`),
      m.output.slice(0, 200));
    const after = await analyze();
    check(`mesh ${name}: local analysis reads ${failing}'s previous run`, /^Previous run of container /.test(after.note) && after.note.includes(failing) &&
      (await reads('opscart', 'local')) === 3, JSON.stringify([after.note, after.headline]));
  }
  for (const server of ['ai-signals', 'nologs']) {
    await open(page('opscart', 'orders', 'order-engine-v2-59df9bdc78-abcde', 'oomkilled'), server);
    const f = await js(`return document.querySelector('[title="Focus container"]')?.textContent.trim();`);
    const p = await panel();
    check(`mesh application on ${server}: same focus, AI link ${server === 'ai-signals' ? 'offered' : 'absent'}`, f === 'order-engine-v2' &&
      (server === 'ai-signals' ? p.ai !== '' : p.ai === ''), JSON.stringify([f, p.ai]));
  }

  // ── Without JavaScript the Kubernetes diagnosis is complete ──
  await send('Emulation.setScriptExecutionDisabled', { value: true });
  await open(work.javaIdentity, 'local');
  s = await send('Runtime.evaluate', { expression: `JSON.stringify({ h: document.getElementById('inv-intel-headline').textContent.trim(),
    next: !!document.querySelector('.inv-intel [data-kind=next] p'), controls: document.querySelector('.inv-intel-controls').hidden,
    privacy: !!document.querySelector('.inv-intel-privacy') })`, returnByValue: true });
  s = JSON.parse(s.result.value);
  check('without JavaScript: diagnosis and next check render, analysis controls stay hidden', s.h === 'Running but failing readiness (HTTP 503)' &&
    s.next && s.controls, JSON.stringify(s));
  await send('Emulation.setScriptExecutionDisabled', { value: false });

  // ── Responsive layout ──
  for (const width of [1920, 1440, 1280, 1024, 768, 390]) {
    await viewport(width, 900);
    const over = [];
    for (const [name, path] of Object.entries(work)) {
      await open(path, 'local');
      // Analyzed views carry the longest impact and recovery texts.
      if (['javaIdentity', 'init401', 'spring', 'unseen'].includes(name)) await analyze();
      const o = await overflow();
      if (o !== 0) over.push(`${name}: ${o}px`);
      const wide = await js(`return [...document.querySelectorAll('#opscart-intelligence *')].filter(e => e.getBoundingClientRect().right > innerWidth + 1 && e.getClientRects().length).map(e => e.className || e.tagName).slice(0, 3);`);
      if (wide.length) over.push(`${name}: ${wide.join(',')}`);
      // Nothing in the decision is clipped or spills out of its box.
      const clipped = await js(`return [...document.querySelectorAll('.inv-intel-decision p, .inv-intel-decision h4')].filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.textContent.slice(0, 40));`);
      if (clipped.length) over.push(`${name}: clipped ${clipped.join(',')}`);
      if (name === 'javaIdentity' || name === 'spring') {
        // One labelled line each, in reading order; on a phone the label
        // sits above its text.
        const r = await js(`const b = s => document.querySelector(s).getBoundingClientRect();
          const a = b('.inv-intel-action'), i = b('[data-kind=impact]'), v = b('[data-kind=verify]');
          const h = b('.inv-intel-action > h4'), text = b('#inv-intel-next-text');
          return { ordered: i.top >= a.bottom - 1 && v.top >= i.bottom - 1, beside: text.left >= h.right - 1 && text.top < h.bottom, above: text.top >= h.bottom - 1 };`);
        const want = r.ordered && (width > 760 ? r.beside : r.above);
        if (!want) over.push(`${name}: ${JSON.stringify(r)}`);
        if (name === 'spring' && width === 390) await shot('07-mobile-390-spring');
        if (name === 'javaIdentity' && width === 390) await shot('07-mobile-390');
        else if (name === 'javaIdentity' && width !== 1440) await shot(`12-java-identity-${width}`, false);
      }
    }
    check(`layout at ${width}px: no horizontal overflow, decision in order with labels ${width > 760 ? 'beside' : 'above'} their text`,
      over.length === 0, over.join(' | '));
  }
  await viewport(1440);

  // ── The analyzed run is stated once ──
  await open(work.unseen, 'local');
  const runView = () => js(`const o = document.getElementById('inv-intel-target'), v = e => e && e.checkVisibility() ? e.innerText.trim() : '';
    return { choice: o.selectedOptions[0].textContent, tip: o.title, gap: !document.getElementById('inv-intel-run-gap').hidden,
      viewer: document.getElementById('inv-log-previous-note').textContent, name: document.querySelector('.inv-intel-run-note > span')?.className || '',
      note: v(document.querySelector('.inv-intel-run-note')) };`);
  const unread = await runView();
  await analyze();
  const read = await runView();
  check('toolbar names the run; its tooltip and the diagnosis keep when it ended', unread.choice === 'Previous run' && read.choice === 'Previous run' &&
    /^Previous run · exited .+ UTC with code 1$/.test(unread.tip) && read.tip === unread.tip && read.note.endsWith(unread.tip.replace('Previous run', '').trim()) && read.name === 'inv-sr',
    JSON.stringify([unread, read]));
  check('the run explanation leaves the toolbar once that run is analyzed, not the log viewer', unread.gap && !read.gap && read.viewer !== '', JSON.stringify([unread, read]));

  // ── Privacy and isolation ──
  s = await js(`return { store: localStorage.length + sessionStorage.length, url: location.href };`);
  check('nothing kept in browser storage or the URL', s.store === 0 && !/diagnos|finding|log=|Token/i.test(s.url), JSON.stringify(s));
  const origins = new Set(Object.values(servers).map(u => new URL(u).origin));
  const external = requests.filter(u => !u.startsWith('data:') && !origins.has(new URL(u).origin));
  check('no external requests (fonts, scripts, telemetry)', external.length === 0, [...new Set(external)].slice(0, 5).join());
  check('no console output', consoleCalls.length === 0, consoleCalls.slice(0, 5).join(' | '));
  check('no uncaught page exceptions', exceptions.length === 0, exceptions.slice(0, 5).join(' | '));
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
