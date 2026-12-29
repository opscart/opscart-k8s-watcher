// Container log viewer for the Evidence page. Logs are read only when the
// operator asks, rendered strictly as text (never as HTML), searched and
// copied locally, and discarded on any selection change or page exit.
// Nothing here stores, prints or forwards log content.
(function () {
  'use strict';
  var panel = document.getElementById('container-logs');
  if (!panel || !document.getElementById('inv-log-load')) return;
  function $(id) { return document.getElementById(id); }
  var shared = window.OpsCartInvestigation || {};
  var container = $('inv-log-container');
  var source = $('inv-log-source');
  var previous = $('inv-log-previous');
  var currentRun = $('inv-log-current');
  var refresh = $('inv-log-refresh');
  var load = $('inv-log-load');
  var output = $('inv-log-output');
  var error = $('inv-log-error');
  var status = $('inv-log-status');
  var note = $('inv-log-previous-note');
  var count = $('inv-log-count');
  var search = $('inv-log-search');
  var matchCount = $('inv-log-matches');
  var prevMatch = $('inv-log-prev');
  var nextMatch = $('inv-log-next');
  var wrap = $('inv-log-wrap');
  var times = $('inv-log-times');
  var copy = $('inv-log-copy');
  var expand = $('inv-log-expand');
  var tools = $('inv-log-tools'); // shown only with loaded lines

  // The server's bounds (investigation_logs.go); used only to say when a
  // response reached them.
  var TAIL_LINES = 200;
  var MAX_BYTES = 256 * 1024;
  var TIMESTAMP = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) ?/;

  var loaded = null; // {raw, lines, container, run}
  var request = 0; // bumped on every invalidation; older responses are dropped
  var inflight = null;
  var marks = [];
  var current = -1;

  function setStatus(state, text) {
    status.dataset.state = state;
    status.textContent = text;
    status.hidden = !text;
  }

  function showError(state, text, stale) {
    setStatus(state, '');
    error.dataset.state = state;
    error.textContent = text;
    error.hidden = false;
    if (refresh) refresh.hidden = !stale;
  }

  function clearLogs() {
    request++;
    if (inflight) { inflight.abort(); inflight = null; }
    loaded = null;
    output.textContent = '';
    output.hidden = true;
    error.textContent = '';
    error.hidden = true;
    if (refresh) refresh.hidden = true;
    count.textContent = '';
    search.value = '';
    search.disabled = true;
    copy.disabled = true;
    tools.hidden = !panel.classList.contains('inv-expanded'); // Restore stays reachable
    marks = [];
    current = -1;
    showMatches();
    load.textContent = 'Load logs';
    var none = !runOf(source.value);
    load.disabled = none;
    setStatus('idle', none ? '' : 'Choose a container and run, then load logs. Nothing is read until you do.');
  }

  // The runs Kubernetes reported for each container when the page loaded,
  // each bound to its execution (investigation_runs.go).
  function selectedContainer() { return container.options[container.selectedIndex]; }
  function runOf(run) {
    var d = selectedContainer().dataset;
    var execution = run === 'previous' ? d.previousExecution : d.currentExecution;
    return execution ? { execution: execution, label: run === 'previous' ? d.previousLabel : d.currentLabel } : null;
  }

  // syncSource offers only the runs the selected container has, labelled
  // with when they ran, and selects the default run when the selection is
  // not one of them (or the container changed).
  function syncSource(reset) {
    var selected = selectedContainer();
    var cur = runOf('current'), prev = runOf('previous');
    var none = !cur && !prev;
    currentRun.disabled = !cur;
    previous.disabled = !prev;
    // A container with no run offers one disabled choice that says so,
    // rather than two runs that are each "not available".
    previous.hidden = none;
    currentRun.textContent = none ? 'No container run available' : cur ? cur.label : 'Current run · not available';
    previous.textContent = prev ? prev.label : 'Previous run · not available';
    source.disabled = none;
    if (reset || !runOf(source.value)) source.value = selected.dataset.default || (cur || none ? 'current' : 'previous');
    var text = '';
    if (!cur && !prev) {
      text = 'Kubernetes reports no run of ' + selected.value + ' with a log yet, so there is nothing to read.';
    } else if (!cur) {
      text = selected.value + ' is waiting to restart, so it has no current run. Its latest run is the previous run.';
    } else if (!prev && Number(selected.dataset.restarts) > 0) {
      text = 'Previous run unavailable: Kubernetes reports no earlier run of ' + selected.value + ' to read.';
    }
    note.textContent = text;
    note.hidden = !text;
  }

  function levelOf(text) {
    if (/\b(ERROR|FATAL|SEVERE|PANIC)\b|level=(error|fatal)/.test(text)) return 'error';
    if (/\bWARN(ING)?\b|level=warn/.test(text)) return 'warn';
    if (/\bINFO\b|level=info/.test(text)) return 'info';
    return '';
  }

  function parse(raw) {
    var parts = raw.split('\n');
    if (parts.length && parts[parts.length - 1] === '') parts.pop();
    return parts.map(function (line) {
      var m = TIMESTAMP.exec(line);
      return m ? { ts: m[1], text: line.slice(m[0].length) } : { ts: '', text: line };
    });
  }

  function shortTime(ts) {
    var m = /T(\d\d:\d\d:\d\d(?:\.\d{1,3})?)/.exec(ts);
    return m ? m[1] : ts;
  }

  // render draws loaded lines with createElement/textContent only; search
  // matches become <mark> elements around text nodes.
  function render() {
    var query = search.value.toLowerCase();
    var fragment = document.createDocumentFragment();
    marks = [];
    loaded.lines.forEach(function (line) {
      var row = document.createElement('span');
      row.className = 'inv-ln';
      var level = levelOf(line.text);
      if (level) row.dataset.level = level;
      if (line.ts) {
        var ts = document.createElement('span');
        ts.className = 'inv-ts';
        ts.textContent = shortTime(line.ts);
        ts.title = line.ts;
        row.appendChild(ts);
      }
      var text = document.createElement('span');
      text.className = 'inv-tx';
      appendHighlighted(text, line.text, query);
      row.appendChild(text);
      fragment.appendChild(row);
    });
    output.textContent = '';
    output.appendChild(fragment);
    current = marks.length ? 0 : -1;
    showMatches();
  }

  function appendHighlighted(parent, text, query) {
    if (!query) { parent.textContent = text; return; }
    var lower = text.toLowerCase();
    var at = 0;
    for (var hit = lower.indexOf(query); hit !== -1; hit = lower.indexOf(query, at)) {
      if (hit > at) parent.appendChild(document.createTextNode(text.slice(at, hit)));
      var mark = document.createElement('mark');
      mark.textContent = text.slice(hit, hit + query.length);
      parent.appendChild(mark);
      marks.push(mark);
      at = hit + query.length;
    }
    if (at < text.length) parent.appendChild(document.createTextNode(text.slice(at)));
  }

  function showMatches() {
    var searching = !!search.value;
    marks.forEach(function (m, i) { m.classList.toggle('current', i === current); });
    matchCount.textContent = !searching ? '' : marks.length ?
      (current + 1) + ' of ' + marks.length + ' match' + (marks.length === 1 ? '' : 'es') : 'No matches';
    prevMatch.disabled = nextMatch.disabled = marks.length < 2;
    if (current >= 0) marks[current].scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }

  function step(delta) {
    if (!marks.length) return;
    current = (current + delta + marks.length) % marks.length;
    showMatches();
  }

  function describe(lines, bytes, name, run) {
    var parts = [lines + ' line' + (lines === 1 ? '' : 's') + ' loaded from the ' + run + ' run of ' + name];
    if (lines >= TAIL_LINES) parts.push('the 200-line limit was reached, so earlier lines were not requested');
    if (bytes >= MAX_BYTES) parts.push('the 256 KiB limit was reached, so output may be cut');
    return parts.join(' · ') + '.';
  }

  function show(raw, name, run, moved) {
    loaded = { raw: raw, lines: parse(raw), container: name, run: run };
    var bytes = new Blob([raw]).size;
    count.textContent = describe(loaded.lines.length, bytes, name, run) + (moved ?
      ' This is the run selected as current: it has since ended, and Kubernetes now reports it as the previous run.' : '');
    if (!loaded.lines.length) {
      setStatus('empty', 'Kubernetes returned no log output for the ' + run + ' run of ' + name + '.');
      return;
    }
    setStatus('loaded', '');
    var stamped = loaded.lines.some(function (l) { return l.ts; });
    times.disabled = !stamped;
    times.title = stamped ? '' : 'Kubernetes returned no timestamps';
    search.disabled = false;
    copy.disabled = false;
    tools.hidden = false;
    output.hidden = false;
    render();
  }

  function failure(response, payload) {
    var message = (payload && payload.error) || 'logs could not be loaded';
    message = message.charAt(0).toUpperCase() + message.slice(1) + '.';
    if (/permission denied/i.test(message) || response.status === 403) {
      return ['denied', 'Log access denied. ' + message + ' OpsCart’s Kubernetes identity may not read logs for this pod.'];
    }
    if (payload && payload.reason === 'log_unavailable') {
      return ['unavailable', 'Log unavailable. ' + message + ' Nothing was loaded: Kubernetes keeps the logs of only a limited number of ended runs, so an older run’s log may already be removed.', true];
    }
    if (response.status === 409) return ['unavailable', 'Logs unavailable. ' + message, true];
    if (response.status === 404) return ['unavailable', 'Logs unavailable. ' + message];
    return ['failed', 'Logs could not be loaded. ' + message];
  }

  async function fetchLogs() {
    clearLogs();
    var token = request;
    var controller = new AbortController();
    inflight = controller;
    var name = container.value;
    var run = source.value;
    var selectedRun = runOf(run);
    if (!selectedRun) return;
    load.disabled = true;
    load.textContent = 'Loading…';
    setStatus('loading', 'Loading the ' + run + ' run of ' + name + '…');
    var params = new URLSearchParams({
      cluster: panel.dataset.cluster,
      ns: panel.dataset.namespace,
      pod: panel.dataset.pod,
      type: panel.dataset.issueType,
      container: name,
      previous: String(run === 'previous'),
      execution: selectedRun.execution
    });
    var response, payload = null;
    try {
      response = await fetch('/api/investigation/logs?' + params.toString(), {
        credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' },
        signal: controller.signal
      });
      payload = await response.json().catch(function () { return null; });
    } catch (err) {
      if (token !== request) return;
      inflight = null;
      showError('failed', 'Logs could not be loaded. The request did not complete.');
      load.disabled = false;
      load.textContent = 'Load logs';
      return;
    }
    // The selection changed while this request was in flight: drop it.
    if (token !== request) return;
    inflight = null;
    load.disabled = false;
    // The read must be of the selected execution: under its own name, or as
    // the previous run once the selected current run has ended.
    var matches = payload && payload.container === name && payload.execution === selectedRun.execution &&
      (payload.source === run || (payload.moved && run === 'current' && payload.source === 'previous'));
    if (!response.ok || !matches) {
      var f = response.ok ? ['failed', 'Logs could not be loaded. The response did not match the selection.'] : failure(response, payload);
      showError(f[0], f[1], f[2]);
      load.textContent = 'Load logs';
      return;
    }
    show(payload.logs || '', name, payload.source, payload.moved);
    load.textContent = 'Refresh logs';
  }

  function toggle(button, on) {
    button.setAttribute('aria-pressed', String(on));
  }

  function setExpanded(on) {
    panel.classList.toggle('inv-expanded', on);
    document.documentElement.classList.toggle('inv-locked', on);
    toggle(expand, on);
    expand.textContent = on ? 'Restore' : 'Expand';
    expand.setAttribute('aria-label', on ? 'Restore log viewer' : 'Expand log viewer');
    tools.hidden = !on && !loaded;
  }

  syncSource(false);
  clearLogs();
  load.addEventListener('click', fetchLogs);
  container.addEventListener('change', function () { syncSource(true); clearLogs(); });
  source.addEventListener('change', clearLogs);
  search.addEventListener('input', function () { if (loaded) render(); });
  search.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') { event.preventDefault(); step(event.shiftKey ? -1 : 1); }
  });
  prevMatch.addEventListener('click', function () { step(-1); });
  nextMatch.addEventListener('click', function () { step(1); });
  wrap.addEventListener('click', function () {
    toggle(wrap, output.classList.toggle('inv-wrap'));
  });
  times.addEventListener('click', function () {
    toggle(times, !output.classList.toggle('inv-no-ts'));
  });
  copy.addEventListener('click', function () {
    if (!loaded || !shared.copyText) return;
    shared.copyText(loaded.raw).then(function () {
      shared.flash(copy, 'Copied ' + loaded.lines.length + ' lines');
    }, function () {
      // Last resort: select the visible lines so the operator can copy them.
      var range = document.createRange();
      range.selectNodeContents(output);
      var selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      shared.flash(copy, 'Copy blocked — lines selected, press Ctrl+C', true);
    });
  });
  expand.setAttribute('aria-label', 'Expand log viewer');
  expand.addEventListener('click', function () { setExpanded(!panel.classList.contains('inv-expanded')); });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && panel.classList.contains('inv-expanded')) { setExpanded(false); (tools.hidden ? load : expand).focus(); }
  });
  document.querySelectorAll('[data-log-jump]').forEach(function (link) {
    link.addEventListener('click', function (event) {
      event.preventDefault();
      if (runOf(link.dataset.logJump)) source.value = link.dataset.logJump;
      if (shared.reveal) shared.reveal('container-logs');
      fetchLogs();
    });
  });

  // "Evidence to send": a sanitized preview for AI Analysis. Any change to the
  // selection discards the preview, so AI Analysis can never be handed
  // evidence collected for a different container or run. The container and run
  // are submitted only once the operator changed them: what this page shows by
  // default never decides whose log is prepared for a provider.
  var previewBtn = $('inv-evidence-preview');
  var evidenceOut = $('inv-evidence-output');
  var evidenceNote = $('inv-evidence-note');
  var aiTab = $('inv-tab-ai');
  var aiTabBase = aiTab ? aiTab.getAttribute('href') : '';
  var evidenceVersion = 0;
  var containerChosen = false, runChosen = false;
  function clearEvidence() {
    evidenceVersion++;
    if (!previewBtn) return;
    while (evidenceOut.firstChild) evidenceOut.removeChild(evidenceOut.firstChild);
    evidenceOut.hidden = true;
    evidenceNote.hidden = true;
    if (aiTab) aiTab.setAttribute('href',aiTabBase);
  }
  // offerContainers lets the operator name a container when OpsCart could not
  // establish one, including the one the list already shows.
  function offerContainers() {
    var box = document.createElement('div');
    box.className = 'inv-evidence-item';
    box.id = 'inv-evidence-choose';
    var title = document.createElement('h3');
    title.textContent = 'Choose the container to include';
    box.appendChild(title);
    Array.prototype.forEach.call(container.options, function (option) {
      if (option.dataset.notShared) return;
      var pick = document.createElement('button');
      pick.type = 'button';
      pick.className = 'inv-tool';
      pick.textContent = option.value;
      pick.addEventListener('click', function () {
        container.value = option.value;
        container.dispatchEvent(new Event('change'));
        previewBtn.focus();
        previewBtn.click();
      });
      box.appendChild(pick);
      box.appendChild(document.createTextNode(' '));
    });
    evidenceOut.insertBefore(box, evidenceOut.firstChild);
  }
  if (previewBtn) {
    container.addEventListener('change', function () { containerChosen = true; clearEvidence(); });
    source.addEventListener('change', function () { runChosen = true; clearEvidence(); });
    previewBtn.addEventListener('click', async function () {
      clearEvidence(); clearLogs();
      var version = evidenceVersion;
      previewBtn.disabled = true;
      var label = previewBtn.textContent;
      previewBtn.textContent = 'Collecting…';
      var chosen = containerChosen;
      var form = { issue: previewBtn.dataset.selector };
      if (chosen) form.container = container.value;
      if (chosen || runChosen) form.run = source.value;
      try {
        var response = await fetch(previewBtn.dataset.endpoint, {
          method: 'POST', credentials: 'same-origin', cache: 'no-store',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
          body:new URLSearchParams(form).toString()
        });
        var payload = await response.json();
        if (version !== evidenceVersion) return;
        if (!response.ok) throw new Error(payload.message || payload.error || 'Evidence could not be previewed');
        var disclosure = document.createElement('div');
        disclosure.className = 'inv-evidence-item';
        var summary = document.createElement('pre');
        summary.textContent = payload.disclosure.summary;
        var details = document.createElement('details');
        var heading = document.createElement('summary');
        heading.textContent = 'Full request body including instructions';
        var wire = document.createElement('pre');
        wire.className = 'inv-wire';
        wire.textContent = payload.disclosure.body;
        details.appendChild(heading);
        details.appendChild(wire);
        disclosure.appendChild(summary);
        disclosure.appendChild(details);
        evidenceOut.appendChild(disclosure);
        payload.items.forEach(function (item) {
          var card = document.createElement('div'); card.className = 'inv-evidence-item';
          var title = document.createElement('h3'); title.textContent = '[' + item.index + '] ' + (item.heading || item.summary); card.appendChild(title);
          var body = document.createElement('pre'); body.textContent = item.details; card.appendChild(body);
          evidenceOut.appendChild(card);
        });
        var review = payload.review;
        evidenceNote.textContent = (review.container ? 'Sanitized evidence for ' + review.container + (review.run ? ' (' + review.run + ' run)' : '') +
          (chosen ? ', the container you selected' : ', the container OpsCart identified') : 'Sanitized evidence without a container log') +
          ', captured ' + payload.captured_at + '. ' + 'Disclosure mode: ' + review.disclosure_mode + '. ' + (review.excerpt ? review.disclosure_text : review.log_text) + ' ' + 'AI Analysis sends exactly this evidence; nothing is sent until you choose Investigate there.';
        if (review.choose_container) offerContainers();
        evidenceNote.hidden = false;
        evidenceOut.hidden = false;
        if (aiTab) aiTab.setAttribute('href', aiTabBase + (aiTabBase.indexOf('?') === -1 ? '?' : '&') + 'snapshot='+encodeURIComponent(payload.snapshot_id));
      } catch (err) {
        if (version !== evidenceVersion) return;
        showError('failed', err.message || 'Evidence could not be previewed');
      } finally {
        previewBtn.disabled = false;
        previewBtn.textContent = label;
      }
    });
  }
  window.addEventListener('pagehide', function () { setExpanded(false); clearLogs(); clearEvidence(); });
  window.addEventListener('pageshow', function (event) { if (event.persisted) { clearLogs(); clearEvidence(); } });
})();
