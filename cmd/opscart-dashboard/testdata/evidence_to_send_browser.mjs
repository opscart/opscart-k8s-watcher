// Browser checks for the Evidence page's "Evidence to send" control. Run through
// TestEvidenceToSendBrowser: the real dashboard and a synthetic provider on
// loopback, whose received request is what the checks read. Uses only Node
// built-ins and Chrome's DevTools protocol. Exits non-zero when a check fails.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';

const [chromeBin, tmp, provider, ...named] = process.argv.slice(2);
const servers = Object.fromEntries(named.map(n => n.split(/=(.*)/s).slice(0, 2)));
const auth = 'Basic ' + Buffer.from(process.env.REVIEW_AUTH).toString('base64');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
let failures = 0, passes = 0;
const watchdog = setTimeout(() => {
  console.log(`FAIL watchdog — checks did not finish; ${failures} failed, ${passes} passed`);
  chrome.kill(); process.exit(1);
}, 90000);
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ' — ' + detail}`);
  ok ? passes++ : failures++;
};

const page = '/investigate?cluster=prod&ns=payments&pod=payments-0&type=crash_loop';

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

  await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
  await send('Network.setExtraHTTPHeaders', { headers: { Authorization: auth } });
  const received = async () => (await fetch(provider + '/__control')).json();
  const settled = `!document.getElementById('inv-evidence-preview').disabled && (!document.getElementById('inv-evidence-note').hidden || !document.getElementById('inv-log-error').hidden)`;
  const preview = async () => {
    await js(`document.getElementById('inv-evidence-preview').click();`);
    await until(settled);
  };
  const posted = () => {
    const last = requests.filter(r => r.method === 'POST' && r.path === '/api/warroom/ai-evidence-preview').pop();
    return Object.fromEntries(new URLSearchParams(last.body));
  };
  const view = () => js(`return { shown: document.getElementById('inv-log-container').value, note: document.getElementById('inv-evidence-note').textContent,
    error: document.getElementById('inv-log-error').textContent, choices: [...document.querySelectorAll('#inv-evidence-choose button')].map(b => b.textContent),
    link: document.getElementById('inv-tab-ai').getAttribute('href') };`);
  // Approve on the AI tab and return the evidence the provider received.
  const approve = async (base, link) => {
    await open(base + (link || (await view()).link));
    const before = (await received()).calls;
    const l = loaded();
    await js(`document.getElementById('ai-generate').click();`);
    await l; await sleep(200);
    const after = await received();
    check('one approval sends one request', after.calls === before + 1, `${before} -> ${after.calls}`);
    return JSON.stringify(JSON.parse(JSON.parse(after.last).input).evidence);
  };

  // The scan attributes the finding to app: the untouched page sends its log,
  // whether app waits or runs between two failures.
  let v, sent;
  for (const name of ['waiting', 'running']) {
    await open(servers[name] + page);
    await preview();
    v = await view();
    check(`${name}: an untouched page submits no container or run`, Object.keys(posted()).join() === 'issue', JSON.stringify(posted()));
    check(`${name}: the page opens with the identified container`, v.shown === 'app', v.shown);
    check(`${name}: the preview names the identified container`, /for app \(previous run\), the container OpsCart identified/.test(v.note) && !v.choices.length, JSON.stringify(v));
    sent = await approve(servers[name]);
    check(`${name}: the identified container is sent`, sent.includes('target_container=app') && sent.includes('container=app; run=previous') && sent.includes('connection refused') && !sent.includes('listener closed'), sent);
    const strip = await js(`return document.querySelector('.inv-strip')?.textContent || '';`);
    check(`${name}: the status strip is shown`, /5 restarts/.test(strip) && /exit code 2/i.test(strip), strip);
  }

  // Both modes name themselves, show the body that is sent, and send no
  // complete identifier. Only Balanced shows part of one.
  for (const [name, title, shown] of [['strict', 'Strict', /server at \\"orders-db\\" \(\[IP_[A-Z2-7]{16}\]\), port 5432 failed.*user \\"\[USER_[A-Z2-7]{16}\]\\"/],
    ['balanced', 'Balanced', /server at \\"orders-db\\" \(10\.111\.x\.x \[IP-1\]\), port 5432 failed.*user \\"dev\*\*\* \[USER-1\]\\"/]]) {
    await open(servers[name] + page);
    await preview();
    v = await view();
    check(`${name}: the Evidence page names the mode`, v.note.includes(`Disclosure mode: ${title}.`), v.note);
    check(`${name}: the Evidence page states a reidentification risk only when there is one`, /may allow reidentification/.test(v.note) === (name === 'balanced'), v.note);
    await open(servers[name] + v.link);
    const review = await js(`return { mode: document.getElementById('ai-pv-mode').textContent, text: document.getElementById('ai-pv-mode-text').textContent,
      visible: document.getElementById('ai-pv-mode-text').checkVisibility(), body: document.getElementById('ai-wire-body').textContent };`);
    check(`${name}: the review names the mode`, review.mode === title && review.visible && /may allow reidentification/.test(review.text) === (name === 'balanced'), JSON.stringify([review.mode, review.text]));
    sent = await approve(servers[name], v.link);
    check(`${name}: the shown body is the sent body`, (await received()).last === review.body);
    check(`${name}: the failure keeps its meaning`, shown.test(sent), sent);
    check(`${name}: no complete identifier or credential is sent`, !/10\.111\.43|43\.219|devuser|marmot/.test(review.body), review.body);
  }

  // No container is established: whatever the list shows, no log is prepared.
  for (const [name, shown] of [['proxyfirst', 'app'], ['appfirst', 'app']]) {
    await open(servers[name] + page);
    const calls = (await received()).calls;
    await preview();
    v = await view();
    check(`${name}: the list default is not submitted`, v.shown === shown && Object.keys(posted()).join() === 'issue', JSON.stringify([v.shown, posted()]));
    check(`${name}: no container log, and only shareable containers are offered`, /without a container log/.test(v.note) && v.choices.join() === 'app,worker', JSON.stringify(v));
    // An explicit choice, including of the container already shown.
    await js(`document.querySelector('#inv-evidence-choose button').click();`);
    await until(`/the container you selected/.test(document.getElementById('inv-evidence-note').textContent)`);
    check(`${name}: the chosen container is submitted`, posted().container === 'app' && !!posted().run, JSON.stringify(posted()));
    check(`${name}: previewing sends nothing`, (await received()).calls === calls);
    sent = await approve(servers[name]);
    check(`${name}: only the chosen container's log is sent`, sent.includes('container=app; run=previous') && !sent.includes('listener closed'), sent);
  }

  // The server refuses the proxy even when it is chosen; the viewer still reads it.
  await open(servers.appfirst + page);
  await js(`const c = document.getElementById('inv-log-container'); c.value = 'istio-proxy'; c.dispatchEvent(new Event('change'));`);
  await preview();
  v = await view();
  check('an explicitly chosen proxy is refused', posted().container === 'istio-proxy' && /not shared with an AI provider/.test(v.error) && !/snapshot=/.test(v.link), JSON.stringify(v));
  check('the chosen container stays selected', v.shown === 'istio-proxy', v.shown);
  await js(`document.getElementById('inv-log-load').click();`);
  check('the proxy log is still readable locally', await until(`document.getElementById('inv-log-output').textContent.includes('listener closed')`));
  check('no page errors', exceptions.length === 0, exceptions.join('; '));
  ws.close();
} catch (err) {
  check('run', false, err.stack);
} finally {
  clearTimeout(watchdog);
  // The test removes the profile directory, so wait until Chrome is done with it.
  const gone = new Promise(resolve => chrome.once('exit', resolve));
  chrome.kill();
  await Promise.race([gone, sleep(5000)]);
}
console.log(`${failures} failed, ${passes} passed`);
process.exit(failures ? 1 : 0);
