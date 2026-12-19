(() => {
  const root = document.querySelector('main.ir');
  if (!root) return;

  // Selects and the recurring checkbox apply immediately; Enter submits search.
  const filters = root.querySelector('.ir-filters');
  filters?.querySelectorAll('select, input[type=checkbox]').forEach((control) => {
    control.addEventListener('change', () => filters.requestSubmit());
  });

  const table = root.querySelector('.ir-table:not(.ir-records)');
  const groups = table ? Array.from(table.tBodies) : [];

  function setOpen(group, open) {
    group.classList.toggle('expanded', open);
    group.querySelector('.ir-toggle').setAttribute('aria-expanded', String(open));
  }

  // The expanded group is kept in the URL so reloads and shared links keep it.
  function remember(group, open) {
    const url = new URL(location.href);
    if (open) url.searchParams.set('open', group.dataset.id);
    else url.searchParams.delete('open');
    history.replaceState(null, '', url);
  }

  function toggle(group) {
    const open = !group.classList.contains('expanded');
    // One group at a time, so its findings stay paired with their row.
    groups.forEach((other) => other !== group && setOpen(other, false));
    setOpen(group, open);
    remember(group, open);
  }

  groups.forEach((group) => {
    group.querySelector('.ir-row').addEventListener('click', (event) => {
      if (event.target.closest('a, select, input, .ir-help')) return;
      toggle(group);
    });
  });

  // Up and Down move between group disclosure buttons; Escape collapses.
  table?.addEventListener('keydown', (event) => {
    const button = event.target.closest('.ir-toggle');
    if (!button) return;
    if (event.key === 'Escape' && button.getAttribute('aria-expanded') === 'true') {
      toggle(button.closest('tbody'));
      return;
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    const buttons = Array.from(table.querySelectorAll('.ir-toggle'));
    const next = buttons[buttons.indexOf(button) + (event.key === 'ArrowDown' ? 1 : -1)];
    if (next) {
      event.preventDefault();
      next.focus();
    }
  });

  // Copy incident link: the existing investigation URL, made absolute.
  // Without clipboard access the button stays hidden and Investigate remains.
  if (navigator.clipboard?.writeText) {
    root.querySelectorAll('.ir-copy').forEach((button) => {
      button.hidden = false;
      const status = button.nextElementSibling;
      button.addEventListener('click', async () => {
        const link = new URL(button.dataset.href, location.origin).href;
        try {
          await navigator.clipboard.writeText(link);
          status.classList.remove('bad');
          status.textContent = 'Link copied';
        } catch {
          status.classList.add('bad');
          status.textContent = 'Copy failed. Use Investigate and copy the address.';
        }
        clearTimeout(button.statusTimer);
        button.statusTimer = setTimeout(() => { status.textContent = ''; }, 4000);
      });
    });
  }
})();
