(() => {
  const result = document.getElementById('capacity-result');
  result?.addEventListener('change', () => result.form.requestSubmit());
  document.querySelectorAll('.capacity-placements').forEach(section => {
    section.addEventListener('toggle', async () => {
      if (!section.open || section.dataset.loaded || section.dataset.loading) return;
      section.dataset.loading = 'true';
      const content = section.querySelector('.capacity-placement-content');
      try {
        const response = await fetch(section.dataset.href, {credentials: 'same-origin'});
        if (response.status === 409) { content.textContent = 'The simulation was updated. Reload the page to see the current result.'; return; }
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
(() => {
  document.querySelectorAll('.capacity-candidates').forEach(section => {
    section.addEventListener('toggle', async () => {
      if (!section.open || section.dataset.loaded || section.dataset.loading) return;
      section.dataset.loading = 'true';
      const content = section.querySelector('.capacity-candidate-content');
      try {
        const response = await fetch(section.dataset.href, {credentials: 'same-origin'});
        if (response.status === 409) { content.textContent = 'The simulation was updated. Reload the page to see the current result.'; return; }
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        content.innerHTML = await response.text();
        section.dataset.loaded = 'true';
      } catch { content.textContent = 'Candidate outcomes are unavailable.'; }
      finally { delete section.dataset.loading; }
    });
  });
})();
