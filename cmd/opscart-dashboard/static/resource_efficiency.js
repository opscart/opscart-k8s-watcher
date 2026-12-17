// Resource Efficiency inventory: client-side filtering, sorting, pagination,
// selection, inspection and export. Selection is keyed by stable resource
// IDs, so it survives sorting, paging and filtering; exports send each
// resource's token and the server rejects any selection that no longer
// matches the current evidence.
(function () {
  'use strict';
  const root = document.getElementById('resource-efficiency');
  const body = document.getElementById('resource-rows');
  if (!root || !body) return;
  const $ = id => document.getElementById(id);
  const rows = Array.from(body.querySelectorAll('tr[data-id]'));
  const byId = new Map(rows.map(row => [row.dataset.id, row]));
  const search = $('resource-search'), ns = $('namespace-filter'), kind = $('type-filter'), size = $('page-size');
  const selected = new Set(), open = new Set();
  let tab = 'all', zeroOnly = false, page = 1, sortKey = 'name', descending = false;
  const plural = (n, one, many) => n + ' ' + (n === 1 ? one : many);
  const detail = row => $('detail-' + row.dataset.id);

  function fill(select, key) {
    const values = new Set(rows.map(row => row.dataset[key] || (key === 'namespace' ? 'Cluster-scoped' : '')));
    [...values].filter(Boolean).sort((a, b) => a.localeCompare(b)).forEach(value => {
      const option = document.createElement('option');
      option.value = value; option.textContent = value; select.appendChild(option);
    });
  }
  fill(ns, 'namespace'); fill(kind, 'kind');

  function matches(row) {
    const term = search.value.trim().toLocaleLowerCase();
    return (tab === 'all' || row.dataset.category === tab) &&
      (!zeroOnly || row.dataset.zero === 'yes') &&
      (!ns.value || (row.dataset.namespace || 'Cluster-scoped') === ns.value) &&
      (!kind.value || row.dataset.kind === kind.value) &&
      (!term || row.dataset.search.toLocaleLowerCase().includes(term));
  }

  // Unknown or not-applicable numbers sort after every known value in both
  // directions; ties fall back to the stable resource ID.
  function compare(a, b) {
    if (sortKey === 'age' || sortKey === 'capacity') {
      const av = a.dataset[sortKey], bv = b.dataset[sortKey];
      if (av === '' || bv === '') return (av === '') - (bv === '') || a.dataset.id.localeCompare(b.dataset.id);
      const order = Number(av) - Number(bv);
      return (descending ? -order : order) || a.dataset.id.localeCompare(b.dataset.id);
    }
    const order = (a.dataset[sortKey] || '').toLocaleLowerCase().localeCompare((b.dataset[sortKey] || '').toLocaleLowerCase());
    return (descending ? -order : order) || a.dataset.id.localeCompare(b.dataset.id);
  }
  const filtered = () => rows.filter(matches).sort(compare);
  const pageRows = matching => matching.slice((page - 1) * Number(size.value), page * Number(size.value));

  function render() {
    const matching = filtered(), pages = Math.max(1, Math.ceil(matching.length / Number(size.value)));
    page = Math.min(page, pages);
    const visible = new Set(pageRows(matching));
    rows.forEach(row => { row.hidden = true; detail(row).hidden = true; });
    matching.forEach(row => {
      if (!visible.has(row)) return;
      const panel = detail(row), expanded = open.has(row.dataset.id);
      row.hidden = false; panel.hidden = !expanded;
      body.appendChild(row); body.appendChild(panel);
      row.querySelector('.row-select').checked = selected.has(row.dataset.id);
      row.querySelector('.inspect-button').setAttribute('aria-expanded', String(expanded));
    });
    const findings = matching.reduce((n, row) => n + Number(row.dataset.findings || 1), 0);
    $('result-count').textContent = plural(matching.length, 'resource', 'resources') + ' · ' + plural(findings, 'finding', 'findings');
    $('page-status').textContent = 'Page ' + page + ' of ' + pages + ' · ' + plural(matching.length, 'matching resource', 'matching resources');
    $('previous-page').disabled = page === 1;
    $('next-page').disabled = page === pages;
    $('no-results').hidden = matching.length !== 0;
    const shown = [...visible], picked = shown.filter(row => selected.has(row.dataset.id)).length;
    $('select-page').checked = shown.length > 0 && picked === shown.length;
    $('select-page').indeterminate = picked > 0 && picked < shown.length;
    renderSelection(matching);
  }

  function renderSelection(matching) {
    const status = $('selection-count'), scope = $('export-scope');
    if (!selected.size) {
      const all = plural(matching.length, 'matching resource', 'matching resources');
      status.textContent = '0 selected · export uses ' + (matching.length === 1 ? 'the ' : 'all ') + all;
      scope.textContent = matching.length > 1 ? all + ' across all pages' : all;
      root.classList.remove('selection-overrides');
      return;
    }
    const inView = new Set(matching.map(row => row.dataset.id));
    const hidden = [...selected].filter(id => !inView.has(id)).length;
    status.textContent = selected.size + ' selected' + (hidden ? ' · ' + hidden + ' hidden by current filters' : '') +
      ' · export uses the selection only; filters are ignored';
    scope.textContent = plural(selected.size, 'selected resource', 'selected resources') + ' (filters ignored)';
    root.classList.toggle('selection-overrides', hidden > 0);
  }

  function resetFilters() { search.value = ''; ns.value = ''; kind.value = ''; zeroOnly = false; page = 1; }
  function showTab(next) {
    tab = next;
    document.querySelectorAll('[data-tab]').forEach(item => item.classList.toggle('active', item.dataset.tab === tab));
  }
  const toInventory = () => $('inventory').scrollIntoView({ block: 'start' });

  [search, ns, kind, size].forEach(control =>
    control.addEventListener(control === search ? 'input' : 'change', () => { page = 1; render(); }));
  document.querySelectorAll('[data-tab]').forEach(button => button.addEventListener('click', () => {
    zeroOnly = false; page = 1; showTab(button.dataset.tab); render();
  }));
  // Drilldowns show exactly the set the card or bar counts.
  document.querySelectorAll('[data-metric]').forEach(button => button.addEventListener('click', () => {
    const metric = button.dataset.metric;
    resetFilters(); zeroOnly = metric === 'zero'; showTab(metric === 'zero' ? 'Workloads' : metric); render(); toInventory();
  }));
  document.querySelectorAll('.bar-row[data-category]').forEach(button => button.addEventListener('click', () => {
    resetFilters(); showTab(button.dataset.category); render(); toInventory();
  }));
  document.querySelectorAll('.bar-row[data-namespace]').forEach(button => button.addEventListener('click', () => {
    resetFilters(); showTab('all'); ns.value = button.dataset.namespace; render(); toInventory();
  }));
  document.querySelectorAll('[data-sort]').forEach(button => button.addEventListener('click', () => {
    descending = sortKey === button.dataset.sort ? !descending : false; sortKey = button.dataset.sort; page = 1; render();
  }));
  $('previous-page').addEventListener('click', () => { page--; render(); });
  $('next-page').addEventListener('click', () => { page++; render(); });
  $('select-page').addEventListener('change', event => {
    pageRows(filtered()).forEach(row => event.target.checked ? selected.add(row.dataset.id) : selected.delete(row.dataset.id));
    render();
  });
  $('clear-selection').addEventListener('click', () => { selected.clear(); render(); });
  body.addEventListener('change', event => {
    if (!event.target.matches('.row-select')) return;
    const id = event.target.closest('tr').dataset.id;
    event.target.checked ? selected.add(id) : selected.delete(id);
    render();
  });

  function setOpen(row, expanded) {
    expanded ? open.add(row.dataset.id) : open.delete(row.dataset.id);
    detail(row).hidden = !expanded;
    row.querySelector('.inspect-button').setAttribute('aria-expanded', String(expanded));
  }
  function copyCommand(button) {
    const status = button.closest('.detail').querySelector('.copy-status');
    const fallback = () => {
      const range = document.createRange();
      range.selectNodeContents(button.parentElement.querySelector('code'));
      const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
      status.textContent = 'Automatic copy is unavailable here. The command is selected; press Ctrl+C or ⌘C to copy it.';
    };
    if (!navigator.clipboard || !window.isSecureContext) { fallback(); return; }
    navigator.clipboard.writeText(button.dataset.command)
      .then(() => { status.textContent = 'Command copied.'; }, fallback);
  }
  body.addEventListener('click', event => {
    const inspect = event.target.closest('.inspect-button');
    if (inspect) { const row = inspect.closest('tr'); setOpen(row, !open.has(row.dataset.id)); return; }
    const close = event.target.closest('.close-detail');
    if (close) {
      const row = byId.get(close.closest('.detail-row').id.slice('detail-'.length));
      setOpen(row, false); row.querySelector('.inspect-button').focus(); return;
    }
    const copy = event.target.closest('.copy-command');
    if (copy) copyCommand(copy);
  });

  function exportRequest(format) {
    const url = new URL(root.dataset.export, location.origin);
    url.searchParams.set('format', format);
    if (!selected.size) {
      if (tab !== 'all') url.searchParams.set('category', tab);
      if (zeroOnly) url.searchParams.set('zero', 'true');
      if (ns.value) url.searchParams.set('namespace', ns.value);
      if (kind.value) url.searchParams.set('kind', kind.value);
      if (search.value.trim()) url.searchParams.set('search', search.value.trim());
      return [url, { credentials: 'same-origin' }];
    }
    // POST keeps large selections out of the URL.
    const form = new URLSearchParams({ evidence: root.dataset.evidence });
    selected.forEach(id => form.append('selected', byId.get(id).dataset.token));
    return [url, { method: 'POST', body: form, credentials: 'same-origin' }];
  }
  async function exportFailure(response) {
    try { const data = await response.clone().json(); if (data.message) return data.message; } catch (_) { /* not JSON */ }
    const text = (await response.text()).trim();
    return text || 'Export failed (HTTP ' + response.status + ').';
  }
  async function exportReport(format) {
    const status = $('export-status');
    status.className = ''; status.textContent = 'Preparing export…';
    try {
      const [url, init] = exportRequest(format);
      const response = await fetch(url, init);
      if (!response.ok) { status.className = 'error'; status.textContent = await exportFailure(response); return; }
      const name = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '');
      const link = document.createElement('a');
      link.href = URL.createObjectURL(await response.blob());
      link.download = name ? name[1] : 'resource-efficiency.' + format;
      document.body.appendChild(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 10000);
      status.textContent = 'Downloaded ' + link.download + '.';
    } catch (_) {
      status.className = 'error';
      status.textContent = 'Export failed: the dashboard could not be reached. Check the connection and try again.';
    }
  }
  document.querySelectorAll('[data-format]').forEach(button =>
    button.addEventListener('click', () => exportReport(button.dataset.format)));

  // Numeric axis under each chart. Bar widths are count / max, so ticks are
  // placed at value / max on the same scale; at most six ticks.
  function renderAxis(panel) {
    const axis = panel.querySelector('.bar-axis');
    if (!axis) return;
    const counts = [...panel.querySelectorAll('.bar-row strong')].map(el => Number(el.textContent));
    const max = Math.max(0, ...counts);
    axis.hidden = max === 0;
    if (!max) return;
    const raw = max / 5, unit = 10 ** Math.floor(Math.log10(raw));
    const step = Math.max(1, [1, 2, 5, 10].map(m => m * unit).find(v => v >= raw));
    const scale = document.createElement('span');
    scale.className = 'axis-scale';
    for (let value = 0; value <= max; value += step) {
      const tick = document.createElement('span');
      tick.style.left = (value / max * 100) + '%';
      tick.textContent = value;
      scale.appendChild(tick);
    }
    axis.replaceChildren(document.createElement('span'), scale);
  }
  document.querySelectorAll('.eff-charts .eff-panel').forEach(renderAxis);

  const more = $('show-namespaces');
  if (more) more.addEventListener('click', () => { $('more-namespaces').hidden = false; more.hidden = true; });
  render();
})();
