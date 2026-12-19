(() => {
  const result = document.getElementById('capacity-result');
  result?.addEventListener('change', () => result.form.requestSubmit());
  // Lazy placements must come from the page's own snapshot generation. When
  // a newer simulation was published, or the pool left the result, nothing
  // is mixed in; the operator gets a reload that keeps cluster, tab and pool.
  const unavailable = (content, message, href) => {
    const note = document.createElement('p');
    note.textContent = message;
    content.replaceChildren(note);
    if (!href) return;
    const refresh = document.createElement('a');
    refresh.href = href;
    refresh.className = 'capacity-refresh';
    refresh.textContent = 'Load the current result';
    content.append(refresh);
  };
  document.querySelectorAll('.capacity-placements').forEach(section => {
    section.addEventListener('toggle', async () => {
      if (!section.open || section.dataset.loaded || section.dataset.loading) return;
      section.dataset.loading = 'true';
      const content = section.querySelector('.capacity-placement-content');
      try {
        const response = await fetch(section.dataset.href, {credentials: 'same-origin'});
        if (response.status === 409) { unavailable(content, 'A newer simulation was published after this page loaded. Its placements are not shown here, so they cannot be mixed with the result above.', section.dataset.refresh); return; }
        if (response.status === 404) { unavailable(content, 'This pool has no placements in the current simulation.', section.dataset.refresh); return; }
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        content.innerHTML = await response.text();
        section.dataset.loaded = 'true';
        const onlyMoved = content.querySelector('input[type=checkbox]');
        onlyMoved?.addEventListener('change', () => {
          content.querySelectorAll('tr[data-moved]').forEach(row => { row.hidden = onlyMoved.checked && row.dataset.moved !== 'true'; });
        });
      } catch { content.textContent = 'Placement evidence is unavailable. Try the direct evidence link.'; }
      finally { delete section.dataset.loading; }
    });
  });
})();
