// Workload comparison: namespace lists, swap, stale-result handling,
// interactive filtering, exports and row expansion. Everything read from the server is set as text.
(() => {
  const form = document.querySelector('.cmp-select');
  if (!form) return;
  const results = document.querySelector('[data-results]');
  const message = name => document.querySelector(`[data-message="${name}"]`);
  const sides = [...form.querySelectorAll('fieldset')].map(box => ({
    box,
    cluster: box.querySelector('[data-role=cluster]'),
    namespace: box.querySelector('[data-role=namespace]'),
    requested: 0,
  }));
  const selects = sides.flatMap(s => [s.cluster, s.namespace]);
  const selection = () => selects.map(s => s.value);
  // What the server rendered the results for.
  const shown = selects.map(s => s.querySelector('option[selected]')?.value ?? '');

  // A closed cluster box that cannot hold its name drops the middle, keeping
  // the end that tells similar clusters apart, and shows the full name below.
  // The open list always has full names.
  const ruler = document.createElement('canvas').getContext('2d');
  const restore = select => {
    for (const option of select.options) {
      if (option.dataset.full) option.textContent = option.dataset.full;
    }
  };
  const fit = select => {
    restore(select);
    const option = select.selectedOptions[0];
    const full = select.parentElement.querySelector('.cmp-full');
    const name = option?.value ? option.textContent : '';
    ruler.font = getComputedStyle(select).font;
    const room = select.clientWidth - 40; // padding and the arrow
    const cut = !!name && room > 0 && ruler.measureText(name).width > room;
    select.title = name;
    full.textContent = cut ? name : '';
    full.hidden = !cut;
    if (!cut) return;
    option.dataset.full = name;
    let keep = name.length - 1, short = name;
    while (keep > 4 && ruler.measureText(short).width > room) {
      const head = Math.floor(keep / 3);
      short = `${name.slice(0, head)}…${name.slice(name.length - (keep - head))}`;
      keep--;
    }
    option.textContent = short;
  };
  const fitAll = () => sides.forEach(side => document.activeElement === side.cluster || fit(side.cluster));
  for (const { cluster } of sides) {
    for (const type of ['focus', 'pointerdown']) cluster.addEventListener(type, () => restore(cluster));
    cluster.addEventListener('blur', () => fit(cluster));
  }
  window.addEventListener('resize', fitAll);

  const review = () => {
    fitAll();
    const [refCluster, refNS, tgtCluster, tgtNS] = selection();
    const identical = !!refNS && refCluster === tgtCluster && refNS === tgtNS;
    const changed = selection().join('\n') !== shown.join('\n');
    results.hidden = changed;
    if (changed) message('export').hidden = true;
    message('changed').hidden = !changed || identical;
    message('identical').hidden = !identical;
    form.querySelector('.cmp-compare').disabled = identical;
    for (const link of form.querySelectorAll('[data-result]')) {
      link.classList.toggle('off', changed);
      if (changed) {
        link.setAttribute('aria-disabled', 'true');
        link.tabIndex = -1;
      } else {
        link.removeAttribute('aria-disabled');
        link.removeAttribute('tabindex');
      }
    }
  };

  const describe = (side, state, note) => {
    const line = side.box.querySelector('.cmp-availability');
    line.dataset.state = state;
    line.title = note;
    line.querySelector('[data-role=state]').textContent = state || 'No cluster selected';
    line.querySelector('[data-role=note]').textContent = note ? ` · ${note}` : '';
  };

  // Loads the cluster's namespaces. Only the newest request of a side may
  // apply, and a namespace the new cluster does not list is dropped.
  const loadNamespaces = async side => {
    const request = ++side.requested;
    const previous = side.namespace.value;
    const cluster = side.cluster.value;
    side.namespace.replaceChildren(new Option('Select a namespace', ''));
    side.namespace.disabled = !!cluster;
    describe(side, '', cluster ? 'Loading namespaces…' : '');
    review();
    if (!cluster) return;
    let inventory;
    try {
      const response = await fetch(`/api/compare/namespaces?${new URLSearchParams({ cluster })}`, { cache: 'no-store' });
      if (!response.ok) throw new Error(response.status);
      inventory = await response.json();
    } catch {
      inventory = { namespaces: [], availability: 'Unknown', note: 'The namespace list could not be loaded.' };
    }
    if (request !== side.requested) return;
    for (const name of inventory.namespaces) side.namespace.add(new Option(name, name));
    side.namespace.value = inventory.namespaces.includes(previous) ? previous : '';
    side.namespace.disabled = false;
    describe(side, inventory.availability, inventory.note || '');
    review();
  };

  for (const side of sides) {
    side.cluster.addEventListener('change', () => loadNamespaces(side));
    side.namespace.addEventListener('change', review);
  }

  form.querySelector('.cmp-swap').addEventListener('click', () => {
    const [a, b] = sides;
    const take = side => ({
      cluster: side.cluster.value,
      options: [...side.namespace.options].map(o => new Option(o.textContent, o.value)),
      namespace: side.namespace.value,
      line: side.box.querySelector('.cmp-availability'),
    });
    const [first, second] = [take(a), take(b)];
    const [firstState, secondState] = [first, second].map(t =>
      [t.line.dataset.state, t.line.title]);
    for (const [side, from, state] of [[a, second, secondState], [b, first, firstState]]) {
      side.requested++;
      side.cluster.value = from.cluster;
      side.namespace.replaceChildren(...from.options);
      side.namespace.value = from.namespace;
      side.namespace.disabled = false;
      describe(side, ...state);
    }
    review();
  });

  const loading = () => {
    message('loading').hidden = false;
    results.setAttribute('aria-busy', 'true');
  };
  // Downloads through fetch, so that a refusal is shown here and nothing is
  // saved. Without scripts the link opens the server's explanation.
  const notify = (text, refresh) => {
    const box = message('export');
    box.querySelector('[data-role=text]').textContent = text;
    box.querySelector('a').href = refresh || location.href;
    box.hidden = false;
  };
  const download = async link => {
    message('export').hidden = true;
    link.setAttribute('aria-busy', 'true');
    try {
      const response = await fetch(link.href, { cache: 'no-store', headers: { Accept: 'application/json' } });
      if (!response.ok) {
        const refusal = response.status === 409 ? await response.json() : {};
        notify(`Nothing was exported. ${refusal.message || `The server answered ${response.status}.`}`, refusal.refresh);
        return;
      }
      const url = URL.createObjectURL(await response.blob());
      const save = document.createElement('a');
      save.href = url;
      save.download = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '')?.[1] || '';
      save.click();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      notify('Nothing was exported. The dashboard could not be reached.');
    } finally {
      link.removeAttribute('aria-busy');
    }
  };

  form.addEventListener('submit', loading);
  form.addEventListener('click', event => {
    const link = event.target.closest('[data-result]');
    if (!link) return;
    if (link.getAttribute('aria-disabled') === 'true') event.preventDefault();
    else if (link.hasAttribute('data-export')) {
      event.preventDefault();
      download(link);
    } else loading();
  });

  // Filtering replaces the live parts of the results and leaves the filter
  // controls in place, so focus and the cursor stay where they are.
  const filters = document.querySelector('.cmp-filters');
  let timer, pending, latest = 0;
  const filterURL = () => {
    const params = new URLSearchParams();
    for (const [key, value] of new FormData(filters)) {
      if (value && !(key === 'sort' && value === 'status')) params.append(key, value);
    }
    return `/compare?${params}`;
  };
  // Only the newest request may apply.
  const applyFilters = async () => {
    clearTimeout(timer);
    pending?.abort();
    pending = new AbortController();
    const request = ++latest;
    const url = filterURL();
    results.setAttribute('aria-busy', 'true');
    message('filter').hidden = true;
    try {
      const response = await fetch(url, { cache: 'no-store', signal: pending.signal });
      if (!response.ok) throw new Error(response.status);
      const next = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (request !== latest) return;
      if (!next.querySelector('.cmp-filters')) throw new Error('no results');
      // Keeps the scroll position when the new list is shorter.
      results.style.minHeight = `${Math.max(0, innerHeight - results.getBoundingClientRect().top)}px`;
      for (const part of document.querySelectorAll('[data-live]')) {
        const replacement = next.querySelector(`[data-live="${part.dataset.live}"]`);
        if (replacement) part.replaceWith(replacement);
      }
      filters.elements.rev.value = next.querySelector('.cmp-filters [name=rev]').value;
      const links = next.querySelectorAll('.cmp-actions a[data-result]');
      form.querySelectorAll('a[data-result]').forEach((link, i) => {
        link.setAttribute('href', links[i].getAttribute('href'));
        link.title = links[i].title;
      });
      history.replaceState(null, '', url);
      message('export').hidden = true;
      review();
    } catch (error) {
      if (request !== latest || error.name === 'AbortError') return;
      message('filter').hidden = false;
    }
    results.removeAttribute('aria-busy');
  };
  filters?.addEventListener('input', event => {
    if (event.target.type !== 'search') return;
    clearTimeout(timer);
    timer = setTimeout(applyFilters, 300);
  });
  // Leaving the search box fires change; typing has already filtered.
  filters?.addEventListener('change', event => {
    if (event.target.type !== 'search') applyFilters();
  });
  filters?.addEventListener('submit', event => {
    event.preventDefault();
    applyFilters();
  });

  results.addEventListener('click', event => {
    const button = event.target.closest('.cmp-row button');
    if (!button) return;
    const open = button.getAttribute('aria-expanded') !== 'true';
    button.setAttribute('aria-expanded', String(open));
    document.getElementById(button.getAttribute('aria-controls')).hidden = !open;
  });

  // On a tablet the sidebar starts collapsed. It runs after the shared script
  // has applied the saved choice, and saves nothing.
  document.addEventListener('DOMContentLoaded', () => {
    const toggle = document.querySelector('.nav-collapse');
    if (!toggle || !matchMedia('(min-width: 761px) and (max-width: 1100px)').matches) return;
    toggle.closest('.layout').classList.add('rail');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-label', 'Expand navigation');
  });

  // Back and forward restore a page with its old form state and overlay.
  window.addEventListener('pageshow', () => {
    message('loading').hidden = true;
    results.removeAttribute('aria-busy');
    review();
  });
})();
