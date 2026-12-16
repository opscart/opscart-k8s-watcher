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
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault(); field.focus(); field.select();
    }
    if (e.key === 'Escape') bar.querySelector('details').open = false;
  });
  const layout = bar.closest('.layout');
  const collapse = layout.querySelector('.nav-collapse');
  for (const link of layout.querySelectorAll('.sidebar .nav-item')) {
    link.title = link.textContent.trim();
    link.setAttribute('aria-label', link.title);
  }
  function setCollapsed(value) {
    layout.classList.toggle('rail', value);
    collapse.textContent = value ? '»' : '«';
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
  const stored = read('opscart.favorites', []);
  const saved = new Set(Array.isArray(stored) ? stored : []);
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
    const spark = row.querySelector('.spark');
    const samples = spark.dataset.history.trim().split(/\s+/);
    const peak = Math.max(1, ...samples.filter(s => s !== '-').map(Number));
    if (samples.every(s => s === '-')) continue;
    spark.textContent = '';
    spark.setAttribute('role', 'img');
    spark.setAttribute('aria-label', 'Hourly peak findings, oldest first: ' + samples.join(', '));
    const plot = document.createElement('canvas');
    plot.width = 144; plot.height = 22;
    const pen = plot.getContext('2d');
    const tone = getComputedStyle(row).getPropertyValue('--tone').trim();
    pen.strokeStyle = pen.fillStyle = tone;
    pen.lineWidth = 1.8;
    let previous = null;
    samples.forEach((sample, index) => {
      if (sample === '-') { previous = null; return; }
      const x = 2 + index * 6, y = 20 - 17 * Number(sample) / peak;
      if (previous) {
        pen.beginPath();
        pen.moveTo(previous.x, previous.y);
        pen.lineTo(x, y);
        pen.stroke();
      } else {
        pen.fillRect(x - 1, y - 1, 2, 2);
      }
      previous = {x, y};
    });
    spark.append(plot);
  }
  all.onclick = () => { onlyStars = needsAttention = false; status.value = ''; filter(); };
  favorites.onclick = () => { onlyStars = !onlyStars; filter(); };
  attention.onclick = () => { needsAttention = !needsAttention; filter(); };
  status.onchange = filter;
  filter();
})();
