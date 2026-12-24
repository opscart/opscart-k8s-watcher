// Browser checks for War Room and Incidents across many clusters. Run through
// TestMultiClusterBrowser against its synthetic fixtures; SHOTS_ONLY=1 takes
// the screenshots without checking behaviour.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [base, crowded, chromeBin, tmp, shots] = process.argv.slice(2);
const profile = mkdtempSync(join(tmp, 'chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
let failures = 0;
const shotsOnly = !!process.env.SHOTS_ONLY;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok ? '' : `: ${detail}`}`);
  if (!ok && !shotsOnly) failures++;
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
    await send('Page.navigate', { url: path.startsWith('http') ? path : base + path });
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

  const size = (width, height) =>
    send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  const click = async expression => { const l = loaded(); await js(`${expression}.click(); return true;`); await l; await sleep(220); };
  const range = () => js("return document.querySelector('.oc-pager [role=status]').textContent.trim();");
  const param = name => js(`return new URLSearchParams(location.search).get('${name}');`);
  const widths = [['desktop', 1920, 1080], ['laptop', 1366, 768], ['tablet', 768, 1024], ['mobile', 390, 844]];

  for (const [name, width, height] of widths) {
    await size(width, height);
    await open('/warroom?scope=all');
    await screenshot(`warroom-${name}`, width, height);
    await open('/incidents?scope=all');
    await screenshot(`incidents-${name}`, width, height);
  }
  await open(crowded + '/incidents?scope=all');
  await screenshot('incidents-50-clusters', 1366, 768);
  await open(crowded + '/warroom?scope=all');
  await screenshot('warroom-50-clusters', 1366, 768);
  if (!shotsOnly) {
    // Queue layout: the list scrolls by itself with its header in place.
    await size(1366, 768);
    await open('/warroom?scope=all');
    let s = await js(`const box = document.querySelector('.room-scroll'), label = box.querySelector('.room-label');
      box.scrollTop = 400; await new Promise(r => requestAnimationFrame(r));
      const details = document.querySelector('.room-details section:not([hidden])').getBoundingClientRect();
      return { scrolls: box.scrollHeight > box.clientHeight + 50, moved: box.scrollTop, page: scrollY,
        header: Math.abs(label.getBoundingClientRect().top - box.getBoundingClientRect().top),
        fits: box.clientHeight < innerHeight, details: details.left > box.getBoundingClientRect().right - 1 && details.top < innerHeight };`);
    check('queue scrolls independently', s.scrolls && s.moved > 300 && s.page === 0 && s.fits, JSON.stringify(s));
    check('column headers stay visible while scrolling', s.header < 2, JSON.stringify(s));
    check('details stay on the right', s.details, JSON.stringify(s));
    check('default is 25 rows across clusters', await range() === 'Showing 1–25 of 362 workload findings' &&
      await js("return document.querySelector('.room-order [aria-current]').textContent === 'Across clusters';"), await range());
    check('first rotation shows every cluster with findings',
      await js("return new Set([...document.querySelectorAll('.room-cluster')].slice(0, 8).map(e => e.title)).size === 8;"));

    // Selection survives refresh and keeps identity, actions and commands.
    s = await js(`const row = document.querySelectorAll('a.room-row')[17]; row.click();
      const panel = document.querySelector('.room-details section:not([hidden])');
      return { hash: location.hash, cluster: row.querySelector('.room-cluster').title, text: panel.textContent,
        command: panel.querySelector('code').textContent, ai: !!panel.querySelector('.ai-chip'),
        investigate: panel.querySelector('.investigate-btn').getAttribute('href') };`);
    check('selected row drives identity, AI, kubectl and investigation', s.hash === '#finding-18' && s.ai &&
      s.text.includes('Cluster: ' + s.cluster) && s.command.includes(`--context='${s.cluster}'`) &&
      new URLSearchParams(s.investigate.split('?')[1]).get('cluster') === s.cluster, JSON.stringify(s));
    check('details explain the ranking', /clusters take turns.*This is number \d+/s.test(s.text));
    let l = loaded(); await send('Page.reload'); await l; await sleep(250);
    s = await js(`const row = document.querySelector('a.room-row[aria-current]'), box = document.querySelector('.room-scroll').getBoundingClientRect(),
      r = row.getBoundingClientRect(); return { hash: row.hash, shown: r.top >= box.top && r.bottom <= box.bottom + 1 };`);
    check('refresh keeps the selected row in view', s.hash === '#finding-18' && s.shown, JSON.stringify(s));

    // Pagination, page size, order and history.
    await click(`document.querySelector('.oc-pager a[aria-label="Next page"]')`);
    check('next page', await range() === 'Showing 26–50 of 362 workload findings', await range());
    await click(`document.querySelector('.oc-pager a[aria-label="Last page"]')`);
    check('last page', await range() === 'Showing 351–362 of 362 workload findings', await range());
    await click(`document.querySelector('.oc-pager a[aria-label="Page 14"]')`);
    check('numbered page', await range() === 'Showing 326–350 of 362 workload findings', await range());
    await js('history.back(); return true;');
    check('Back restores the last page', await waitFor("document.querySelector('.oc-pager [aria-current=page]')?.textContent === '15'"));
    await js('history.forward(); return true;');
    check('Forward restores page 14', await waitFor("document.querySelector('.oc-pager [aria-current=page]')?.textContent === '14'"));
    for (const n of [10, 25, 50, 100]) {
      await click(`document.querySelector('.oc-sizes a[aria-label="${n} rows per page"]')`);
      check(`${n} rows per page`, await range() === `Showing 1–${n} of 362 workload findings` &&
        await js(`return document.querySelectorAll('a.room-row').length === ${n};`), await range());
    }
    await js("document.querySelector('.room-scroll').scrollTop = 1500; document.querySelector('.oc-pager').scrollIntoView({ block: 'end' }); return true;");
    await screenshot('warroom-100-rows', 1366, 768);
    await click(`document.querySelectorAll('.room-order a')[1]`);
    check('priority order keeps the page size', await param('order') === 'priority' && await param('limit') === '100' &&
      await js("return [...document.querySelectorAll('.room-cluster')].slice(0, 20).every(e => e.title === 'cluster-01');"));
    await screenshot('warroom-priority', 1366, 768);
    await click(`document.querySelectorAll('.room-tabs a')[1]`);
    check('Namespaces tab keeps size and order', await param('order') === 'priority' && await param('limit') === '100' &&
      await range() === 'Showing 1–100 of 352 namespace findings', await range());

    // Filters return to the first page; the investigation returns to all of it.
    await open('/warroom?scope=all&limit=10&page=5&order=priority');
    l = loaded();
    await js(`const f = document.querySelector('.toolbar'); f.severity.value = 'high'; f.requestSubmit(); return true;`);
    await l; await sleep(300);
    check('filtering returns to page 1 and keeps size and order', await param('page') === null && await param('limit') === '10' &&
      await param('order') === 'priority' && /^Showing 1–10 of \d+ workload findings \(filtered\)$/.test(await range()), await range());
    await click(`document.querySelector('.oc-pager a[aria-label="Page 3"]')`);
    const before = await js('return [...new URLSearchParams(location.search)].sort().join("&");');
    await click(`document.querySelector('.room-details section:not([hidden]) .investigate-btn')`);
    check('investigation opens', await js("return location.pathname === '/investigate';"));
    await click(`document.querySelector('.back-link')`);
    check('investigation returns to the same page', await js('return [...new URLSearchParams(location.search)].sort().join("&");') === before, before);

    // Single cluster: default size, unchanged ranking and its own return.
    await open('/warroom?cluster=cluster-01');
    check('single cluster defaults to 10 without order options', /^Showing 1–10 of 146 /.test(await range()) &&
      await js("return !document.querySelector('.room-order');"), await range());
    await screenshot('warroom-single', 1366, 768);
    await open('/warroom?cluster=cluster-01&limit=25&page=2');
    await click(`document.querySelector('.room-details section:not([hidden]) .investigate-btn')`);
    await click(`document.querySelector('.back-link')`);
    check('single-cluster investigation returns to page 2', await param('page') === '2' && await param('limit') === '25' && await param('cluster') === 'cluster-01');
    await open('/warroom?scope=all&origin=empty-dev');
    check('empty cluster shows an empty queue', await js("return document.querySelector('.room-list').textContent.includes('No findings in this queue') && !document.querySelector('.oc-pager');"));

    // Oldest Active: without a dated finding it opens Incidents in the same scope.
    const oldest = "document.querySelector('.oc-metrics > a:last-child')";
    await click(oldest);
    check('undated Oldest Active keeps All Clusters', await js("return location.pathname + location.search === '/incidents?scope=all' && document.title === 'Incidents — All clusters';"));
    await open('/warroom?cluster=empty-dev');
    await click(oldest);
    check('undated Oldest Active keeps the single cluster', await js("return location.pathname + location.search === '/incidents?cluster=empty-dev';"));
    await open('/warroom?scope=all');
    await click(oldest);
    check('dated Oldest Active opens the finding', await js("return location.pathname === '/investigate';"));

    // Small screens: one column, no nested surprises, selection moves focus.
    for (const [name, width, height] of widths.slice(2)) {
      await size(width, height);
      await open('/warroom?scope=all');
      s = await js(`const row = document.querySelectorAll('a.room-row')[4]; row.click(); await new Promise(r => setTimeout(r, 100));
        const panel = document.querySelector('.room-details section:not([hidden])'), r = panel.getBoundingClientRect();
        return { focus: document.activeElement === panel, seen: r.top < innerHeight && r.bottom > 0, wide: r.right <= innerWidth + 1 };`);
      check(`${name}: selecting a row brings its details into view`, s.focus && s.seen && s.wide, JSON.stringify(s));
    }

    // Incidents: compact coverage, one All Clusters button, page sizes.
    for (const [origin, count] of [[base, 11], [crowded, 50]]) for (const [name, width, height] of widths) {
      await size(width, height);
      await open(origin + '/incidents?scope=all');
      s = await js(`const d = document.querySelector('.ir-clusters'), compact = d.getBoundingClientRect().height,
        text = d.querySelector('summary').innerText; d.open = true;
        const live = document.querySelector('.ir-live').getBoundingClientRect(), button = document.querySelector('.ir-allroom').getBoundingClientRect();
        const cards = [...d.querySelectorAll('.ir-grid li')];
        return { compact, text, cards: cards.length, links: d.querySelectorAll('a[href^="/warroom?cluster="]').length,
          button: button.right <= live.right && button.left >= live.left,
          inside: cards.every(c => [c, ...c.querySelectorAll('*')].every(e => e.getBoundingClientRect().right <= c.getBoundingClientRect().right + 1)
            && c.getBoundingClientRect().right <= d.getBoundingClientRect().right), overflow: document.documentElement.scrollWidth - innerWidth };`);
      check(`${count} clusters on ${name}: coverage and button stay inside their panels`, s.cards === count && s.links === count &&
        s.button && s.inside && s.overflow <= 0 && s.compact < (width < 600 ? 190 : 90), JSON.stringify(s));
      check(`${count} clusters on ${name}: stale and unavailable are named while collapsed`,
        /1 Stale\s+stale-staging/.test(s.text) && /1 Unavailable\s+unavailable-dr/.test(s.text), s.text);
      if (count === 11) await screenshot(`incidents-${name}-expanded`, width, height);
    }
    await size(1366, 768);
    await open('/incidents?scope=all&severity=high');
    await click(`document.querySelector('.oc-sizes a[aria-label="10 rows per page"]')`);
    await click(`document.querySelector('.oc-pager a[aria-label="Next page"]')`);
    check('incident page size keeps filters', await param('severity') === 'high' && await param('per_page') === '10' &&
      /^Showing 11–20 of \d+ resources \(filtered\)$/.test(await range()), await range());
    await click(`document.querySelectorAll('.ir-tabs a')[1]`);
    check('By incident keeps the page size', await param('view') === 'incident' && await param('page') === null &&
      /^Showing 1–10 of \d+ incident records/.test(await range()), await range());
    await screenshot('incidents-by-incident', 1366, 768);
    await click(`document.querySelector('.ir-allroom')`);
    check('button opens the All Clusters War Room', await js("return location.pathname + location.search === '/warroom?scope=all';"));
  }
  check('no browser script exceptions', exceptions.length === 0, exceptions.join('; '));
  console.log(`screenshots: ${shots}`);
  if (failures) process.exitCode = 1;
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  chrome.kill();
}
