(() => {
  const root = document.querySelector('.room');
  if (!root) return;
  const rows = Array.from(root.querySelectorAll('a.room-row'));
  const panels = rows.map(row => document.getElementById(row.getAttribute('aria-controls')));
  function select(index) {
    rows.forEach((row, i) => {
      panels[i].hidden = i !== index;
      if (index === i) row.setAttribute('aria-current', 'true');
      else row.removeAttribute('aria-current');
    });
  }
  if (rows.length && panels.every(Boolean)) {
    select(Math.max(0, rows.findIndex(row => row.hash === location.hash)));
    rows.forEach((row, index) => {
      row.addEventListener('click', event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        select(index);
        if (matchMedia('(max-width:1080px)').matches || event.detail === 0) {
          panels[index].focus();
        }
      });
    });
  }
  root.querySelectorAll('.copy-btn').forEach(button => {
    button.addEventListener('click', async () => {
      const code = button.nextElementSibling;
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = 'Copied';
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = 'Select and copy';
      }
      setTimeout(() => { button.textContent = 'Copy'; }, 2400);
    });
  });
  const clock = document.getElementById('room-clock');
  if (!clock) return;
  const bar = document.querySelector('.fleetbar');
  if (bar && matchMedia('(min-width:1100px)').matches) bar.append(clock);
  const stamp = Number(clock.dataset.time);
  if (stamp > 0) {
    function refresh() {
      const seconds = Math.max(0, Math.floor((Date.now()-stamp)/1000));
      clock.querySelector('strong').textContent = seconds < 60 ? seconds+'s ago' :
        seconds < 3600 ? Math.floor(seconds/60)+'m ago' : Math.floor(seconds/3600)+'h ago';
    }
    refresh();
    setInterval(refresh, 1000);
  }
})();
