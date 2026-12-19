(() => {
  const root = document.querySelector('main.nd');
  if (!root) return;

  // Filters submit as soon as a select changes; Enter submits the search box.
  const filters = root.querySelector('.nd-filters');
  filters?.querySelectorAll('select').forEach((select) => {
    select.addEventListener('change', () => filters.requestSubmit());
  });

  const table = root.querySelector('.nd-table');
  const groups = table ? Array.from(table.tBodies) : [];

  function setOpen(group, open) {
    group.classList.toggle('expanded', open);
    group.querySelector('.nd-toggle').setAttribute('aria-expanded', String(open));
  }

  function remember(group, open) {
    const url = new URL(location.href);
    url.searchParams.delete('open');
    url.searchParams.delete('open_cluster');
    if (open) {
      url.searchParams.set('open', group.dataset.node);
      if (url.searchParams.get('scope') === 'all') {
        url.searchParams.set('open_cluster', group.dataset.cluster);
      }
    }
    history.replaceState(null, '', url);
  }

  function toggle(group) {
    const open = !group.classList.contains('expanded');
    // One node is expanded at a time, so its detail stays paired with its row.
    groups.forEach((other) => other !== group && setOpen(other, false));
    setOpen(group, open);
    remember(group, open);
  }

  groups.forEach((group) => {
    const row = group.querySelector('.nd-row');
    row.addEventListener('click', (event) => {
      if (event.target.closest('a, details, select, input')) return;
      toggle(group);
    });
  });

  // Up and Down move between node disclosure buttons.
  table?.addEventListener('keydown', (event) => {
    const button = event.target.closest('.nd-toggle');
    if (!button || (event.key !== 'ArrowDown' && event.key !== 'ArrowUp')) return;
    const buttons = Array.from(table.querySelectorAll('.nd-toggle'));
    const next = buttons[buttons.indexOf(button) + (event.key === 'ArrowDown' ? 1 : -1)];
    if (next) {
      event.preventDefault();
      next.focus();
    }
  });

  // Copy kubectl command, with a manual fallback when the clipboard is blocked.
  root.querySelectorAll('.nd-kubectl').forEach((box) => {
    const button = box.querySelector('.nd-copy');
    const status = box.querySelector('.nd-copystatus');
    if (!navigator.clipboard?.writeText) return;
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(box.dataset.command);
        box.classList.remove('failed');
        status.textContent = 'Command copied';
      } catch {
        box.classList.add('failed');
        box.querySelector('.nd-cmd').open = true;
        status.textContent = 'Copy failed. Select the command below and copy it manually.';
      }
    });
  });

  // View all pods loads the searchable, paginated list inline. Without
  // scripting the same link opens it as its own page.
  async function loadPods(box, href) {
    const url = new URL(href, location.href);
    url.searchParams.set('fragment', '1');
    const response = await fetch(url, { credentials: 'same-origin' });
    if (!response.ok) throw new Error(String(response.status));
    box.innerHTML = await response.text();
  }

  root.querySelectorAll('[data-pods-toggle]').forEach((link) => {
    const box = document.getElementById(link.getAttribute('aria-controls'));
    link.addEventListener('click', async (event) => {
      event.preventDefault();
      const open = link.getAttribute('aria-expanded') !== 'true';
      if (open && !box.dataset.loaded) {
        try {
          await loadPods(box, link.href);
          box.dataset.loaded = '1';
        } catch {
          location.href = link.href;
          return;
        }
      }
      box.hidden = !open;
      link.setAttribute('aria-expanded', String(open));
    });
    box.addEventListener('click', async (event) => {
      const next = event.target.closest('.nd-pager a');
      if (!next) return;
      event.preventDefault();
      try { await loadPods(box, next.href); } catch { location.href = next.href; }
    });
    box.addEventListener('submit', async (event) => {
      const form = event.target.closest('.nd-podsearch');
      if (!form) return;
      event.preventDefault();
      const url = new URL(form.action);
      new FormData(form).forEach((value, key) => url.searchParams.set(key, value));
      try { await loadPods(box, url.href); } catch { form.submit(); }
    });
    box.addEventListener('click', async (event) => {
      const clear = event.target.closest('.nd-podsearch a');
      if (!clear) return;
      event.preventDefault();
      try { await loadPods(box, clear.href); } catch { location.href = clear.href; }
    });
  });
})();
