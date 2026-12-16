(() => {
  const bar = document.querySelector('.fleetbar');
  if (!bar) return;
  function read(key, fallback) {
    try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; }
  }
  function save(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* Private browsing. */ }
  }
  const field = bar.querySelector('input');
  field.value = location.pathname === '/fleet' ? new URLSearchParams(location.search).get('q') || '' : '';
  const picker = bar.querySelector('details');
  const hint = bar.querySelector('kbd');
  if (hint && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) hint.textContent = '\u2318 K';
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault(); picker.open = false; field.focus(); field.select();
    }
    if (e.key !== 'Escape') return;
    if (picker.open) { picker.open = false; picker.querySelector('summary').focus(); }
    else if (document.activeElement === field) field.blur();
  });
  // Close on outside click and when keyboard focus leaves the switcher.
  document.addEventListener('click', e => { if (picker.open && !picker.contains(e.target)) picker.open = false; });
  picker.addEventListener('focusout', e => {
    if (picker.open && e.relatedTarget && !picker.contains(e.relatedTarget)) picker.open = false;
  });
  picker.addEventListener('toggle', () => {
    if (picker.open) picker.querySelector('[aria-current]')?.scrollIntoView({block: 'nearest'});
  });
  picker.addEventListener('keydown', e => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const links = [...picker.querySelectorAll('nav a')];
    const at = links.indexOf(document.activeElement);
    e.preventDefault(); picker.open = true;
    links[e.key === 'ArrowDown' ? (at + 1) % links.length : at <= 0 ? links.length - 1 : at - 1].focus();
  });
  const layout = bar.closest('.layout');
  const collapse = layout.querySelector('.nav-collapse');
  for (const link of layout.querySelectorAll('.sidebar .nav-item')) {
    link.title = link.textContent.trim();
    link.setAttribute('aria-label', link.title);
    if (link.classList.contains('active')) link.setAttribute('aria-current', 'page');
  }
  function setCollapsed(value) {
    layout.classList.toggle('rail', value);
    collapse.setAttribute('aria-expanded', String(!value));
    collapse.setAttribute('aria-label', value ? 'Expand navigation' : 'Collapse navigation');
  }
  setCollapsed(read('opscart.rail', false));
  collapse.onclick = () => {
    setCollapsed(!layout.classList.contains('rail')); save('opscart.rail', layout.classList.contains('rail'));
  };
  const main = document.querySelector('.fleet-main');
  if (!main) return;
  const updated = main.querySelector('.fleet-updated');
  if (updated) bar.append(updated);
  const rows = [...main.querySelectorAll('tbody tr')];
  const asOf = Number(main.querySelector('.fleet-table').dataset.asof) || 0;
  const stored = read('opscart.favorites', []);
  const saved = new Set(Array.isArray(stored) ? stored : []);

  // Incident trend: 24 hourly buckets, oldest first. '-' means no observation
  // and is drawn as a gap; nothing is interpolated or invented.
  const SVG = 'http://www.w3.org/2000/svg';
  const W = 144, H = 26, STEP = 6, PAD = 3, BASE = 22, SPAN = 17;
  const tip = Object.assign(document.createElement('div'), {className: 'spark-tip', hidden: true});
  tip.setAttribute('role', 'status');
  document.body.append(tip);
  function node(name, attrs, parent) {
    const n = document.createElementNS(SVG, name);
    for (const key in attrs) n.setAttribute(key, attrs[key]);
    if (parent) parent.append(n);
    return n;
  }
  const clock = seconds => new Date(seconds * 1000).toISOString().slice(11, 16);
  function drawTrend(spark, end) {
    const samples = spark.dataset.history.trim().split(/\s+/);
    const seen = samples.filter(s => s !== '-').length;
    const svg = node('svg', {viewBox: `0 0 ${W} ${H}`, 'aria-hidden': 'true'});
    spark.textContent = '';
    spark.append(svg);
    spark.setAttribute('role', 'img');
    if (!seen) {
      node('line', {class: 'placeholder', x1: PAD, x2: W - PAD, y1: H / 2, y2: H / 2}, svg);
      spark.title = 'No incident history in the last 24 hours';
      spark.setAttribute('aria-label', spark.title);
      return;
    }
    const peak = Math.max(1, ...samples.filter(s => s !== '-').map(Number));
    const at = i => PAD + i * STEP;
    const yOf = i => BASE - SPAN * Number(samples[i]) / peak;
    let run = [];
    const flush = () => {
      if (run.length > 1) node('path', {class: 'line', d: run.map((i, n) => `${n ? 'L' : 'M'}${at(i)} ${yOf(i)}`).join('')}, svg);
      run = [];
    };
    samples.forEach((sample, i) => { if (sample === '-') flush(); else run.push(i); });
    flush();
    samples.forEach((sample, i) => {
      if (sample === '-') return;
      const lone = !(i > 0 && samples[i - 1] !== '-') && !(i < 23 && samples[i + 1] !== '-');
      node('circle', {class: 'dot', cx: at(i), cy: yOf(i), r: lone ? 3 : 2}, svg);
    });
    const cursor = node('line', {class: 'cursor', y1: 0, y2: H, visibility: 'hidden'}, svg);
    const describe = i => {
      const from = end - 86400 + i * 3600;
      const span = end ? `${clock(from)}\u2013${clock(from + 3600)} UTC` : `${24 - i}h ago`;
      if (samples[i] === '-') return `No observation \u00b7 ${span}`;
      return `Peak ${samples[i]} finding${samples[i] === '1' ? '' : 's'} \u00b7 ${span}`;
    };
    const show = i => {
      cursor.setAttribute('x1', at(i)); cursor.setAttribute('x2', at(i)); cursor.setAttribute('visibility', 'visible');
      tip.textContent = describe(i);
      tip.hidden = false;
      const box = svg.getBoundingClientRect();
      const x = box.left + at(i) * box.width / W;
      const left = Math.min(Math.max(8, x - tip.offsetWidth / 2), innerWidth - tip.offsetWidth - 8);
      tip.style.left = left + 'px';
      tip.style.top = (box.top - tip.offsetHeight - 6 < 0 ? box.bottom + 6 : box.top - tip.offsetHeight - 6) + 'px';
    };
    const hide = () => { cursor.setAttribute('visibility', 'hidden'); tip.hidden = true; };
    for (let i = 0; i < 24; i++) {
      const hit = node('rect', {class: 'hit', x: at(i) - STEP / 2, y: 0, width: STEP, height: H}, svg);
      hit.addEventListener('mouseenter', () => show(i));
    }
    const last = samples.map((s, i) => s === '-' ? -1 : i).reduce((a, b) => Math.max(a, b), -1);
    spark.setAttribute('aria-label', `Hourly peak findings over the last 24 hours, ${seen} of 24 hours observed. ${describe(last)}. Use left and right arrow keys to inspect each hour.`);
    spark.tabIndex = 0;
    let active = last;
    spark.addEventListener('mouseleave', hide);
    spark.addEventListener('blur', hide);
    spark.addEventListener('focus', () => show(active));
    spark.addEventListener('keydown', e => {
      const step = {ArrowLeft: -1, ArrowRight: 1}[e.key];
      if (step === undefined && e.key !== 'Home' && e.key !== 'End') return;
      e.preventDefault();
      active = e.key === 'Home' ? 0 : e.key === 'End' ? 23 : Math.min(23, Math.max(0, active + step));
      show(active);
    });
  }
  const favorites = main.querySelector('#favorites'), attention = main.querySelector('#attention');
  const all = main.querySelector('#all'), status = main.querySelector('#status');
  let onlyStars = false, needsAttention = false;
  function filter() {
    favorites.setAttribute('aria-pressed', onlyStars);
    attention.setAttribute('aria-pressed', needsAttention);
    all.setAttribute('aria-pressed', !onlyStars && !needsAttention && !status.value);
    for (const row of rows) {
      const starred = saved.has(row.dataset.name);
      row.querySelector('button').textContent = starred ? '★' : '☆';
      row.querySelector('button').setAttribute('aria-pressed', starred);
      row.hidden = (onlyStars && !starred) || (needsAttention && row.dataset.status === 'Healthy') ||
        (status.value !== '' && status.value !== row.dataset.status);
    }
    main.querySelector('#fleet-empty').hidden = rows.some(r => !r.hidden);
  }
  for (const row of rows) {
    row.querySelector('button').onclick = () => {
      const name = row.dataset.name;
      if (saved.has(name)) saved.delete(name); else saved.add(name);
      save('opscart.favorites', [...saved]); filter();
    };
    row.onclick = e => { if (!e.target.closest('button,a')) row.querySelector('a').click(); };
    drawTrend(row.querySelector('.spark'), asOf);
  }
  all.onclick = () => { onlyStars = needsAttention = false; status.value = ''; filter(); };
  favorites.onclick = () => { onlyStars = !onlyStars; filter(); };
  attention.onclick = () => { needsAttention = !needsAttention; filter(); };
  status.onchange = filter;
  filter();
})();
