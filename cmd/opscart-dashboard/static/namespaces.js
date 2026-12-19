(() => {
  const root = document.querySelector('main.ns');
  const table = root?.querySelector('table');
  if (!table) return;

  const groups = Array.from(table.tBodies);
  const filters = root.querySelectorAll('[data-filter]');
  const search = root.querySelector('input[type=search]');
  const footer = root.querySelector('footer');
  const pager = footer.querySelector('nav');
  const size = 8;
  let page = 1;
  let filter = 'all';

  function expand(group, open) {
    group.rows[0].querySelector('button').setAttribute('aria-expanded', String(open));
    group.rows[1].hidden = !open;
    group.classList.toggle('expanded', open);
  }

  for (const group of groups) {
    expand(group, false);
    group.rows[0].addEventListener('click', () => {
      const open = group.rows[1].hidden;
      const previous = table.querySelector('.expanded');
      if (previous) expand(previous, false);
      expand(group, open);
    });
    const copy = group.querySelector('.ns-copy');
    copy.hidden = !navigator.clipboard;
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(copy.previousElementSibling.textContent);
        copy.textContent = 'Copied';
      } catch {
        copy.textContent = 'Copy manually';
      }
      setTimeout(() => { copy.textContent = 'Copy command'; }, 2000);
    });
  }

  function matches({ health, policy }) {
    if (filter === 'attention') return health !== 'Healthy';
    if (filter === 'missing') return policy === 'Unprotected';
    return filter === 'all' || filter === health;
  }

  function pageButton(label, target, total) {
    const button = document.createElement('button');
    button.textContent = label;
    button.disabled = target < 1 || target > total;
    if (target === page) button.setAttribute('aria-current', 'page');
    button.setAttribute('aria-label', label === '‹' ? 'Previous page' :
      label === '›' ? 'Next page' : 'Page ' + target);
    button.addEventListener('click', () => {
      page = target;
      render();
      pager.querySelector('[aria-current]').focus();
    });
    pager.append(button);
  }

  function render() {
    const query = search.value.trim().toLowerCase();
    const start = (page - 1) * size;
    let count = 0;
    for (const group of groups) {
      const match = group.dataset.namespace.includes(query) && matches(group.dataset);
      group.hidden = !match || count < start || count >= start + size;
      if (match) count++;
    }
    footer.querySelector('[role=status]').textContent = count
      ? (start + 1) + '–' + Math.min(start + size, count) + ' of ' + count
      : 'No matching namespaces';
    pager.replaceChildren();
    const total = Math.ceil(count / size);
    if (total <= 1) return;
    pageButton('‹', page - 1, total);
    for (let n = Math.max(1, page - 2); n <= Math.min(total, page + 2); n++) {
      pageButton(String(n), n, total);
    }
    pageButton('›', page + 1, total);
  }

  filters.forEach(button => button.addEventListener('click', () => {
    filter = button.dataset.filter;
    filters.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.filter === filter)));
    page = 1;
    render();
  }));
  search.addEventListener('input', () => { page = 1; render(); });

  const collator = new Intl.Collator('en', { numeric: true });
  const headers = Array.from(table.tHead.rows[0].cells);
  headers.forEach((header, column) => {
    const button = document.createElement('button');
    button.textContent = header.textContent;
    header.replaceChildren(button);
    button.addEventListener('click', () => {
      const ascending = header.getAttribute('aria-sort') !== 'ascending';
      headers.forEach(h => h.removeAttribute('aria-sort'));
      header.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
      const value = group => column === 5 ? group.dataset.restarts :
        group.rows[0].cells[column].textContent.trim();
      groups.sort((a, b) => collator.compare(value(a), value(b)) * (ascending ? 1 : -1)
        || collator.compare(a.dataset.namespace, b.dataset.namespace));
      groups.forEach(group => table.append(group));
      page = 1;
      render();
    });
    header.append(button);
  });

  root.querySelector('.ns-tools').hidden = false;
  footer.hidden = false;
  render();
})();
