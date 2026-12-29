// OpsCart Intelligence on the Evidence page: explicit local log analysis
// and evidence references. The panel is server-rendered; an analysis
// replaces its body with the same template rendered by the local analysis
// endpoint. A request is made only when the operator chooses Analyze, for
// the run the backend listed; nothing here reads logs into the log viewer,
// calls an AI provider, or keeps the response beyond the page.
(function () {
  'use strict';
  var panel = document.getElementById('opscart-intelligence');
  if (!panel) return;
  function $(id) { return document.getElementById(id); }
  var shared = window.OpsCartInvestigation || {};
  var live = $('inv-intel-live');
  var stale = $('inv-intel-stale');
  var staleText = $('inv-intel-stale-text');
  var first = $('inv-intel-body');
  // The pod this page was rendered for. A response for any other pod is
  // never shown here.
  var podUID = first ? first.dataset.podUid : '';
  var request = 0; // bumped on every new request or selection change
  var inflight = null;

  // Explanations by the endpoint's reason code, else by status. Server
  // messages are not shown.
  var failures = {
    401: 'Your dashboard session has expired. Reload the page to sign in again.',
    404: 'Log analysis is not available for this target. Refresh the investigation to see the current state.',
    429: 'Other local analyses are already running. Try again in a moment.',
    502: 'OpsCart could not read from the cluster, so the logs were not analyzed.',
    504: 'Reading from the cluster timed out, so the logs were not analyzed.'
  };
  var reasons = {
    disabled: 'Local log analysis is disabled in this deployment.'
  };
  // Reasons that mean the page no longer describes the cluster: shown in
  // the out-of-date banner, with its refresh link.
  var staleReasons = {
    finding_inactive: 'This finding is no longer in OpsCart’s latest scan, so OpsCart no longer reads this pod’s logs for it.',
    pod_not_found: 'Kubernetes reports that this pod no longer exists.',
    container_not_found: 'Kubernetes no longer reports the selected container in this pod.',
    pod_replaced: 'Kubernetes now reports a different pod of this name.',
    workload_changed: 'The pod no longer belongs to the workload this page was loaded for.',
    run_changed: 'The selected run is no longer one Kubernetes reports: the container restarted since this page was loaded.',
    current_not_running: 'The container restarted since this page was loaded and is waiting to start again.',
    run_unavailable: 'Kubernetes no longer reports a log for the selected run.'
  };
  var staleReason = 'Kubernetes now reports a different pod, workload or container run than this page was loaded with.';
  var staleTail = ' The findings shown describe the earlier state.';

  function announce(text) {
    live.textContent = '';
    setTimeout(function () { live.textContent = text; }, 30);
  }

  function setup() {
    var root = $('inv-intel-body');
    if (!root) return;
    root.querySelectorAll('[data-needs-script]').forEach(function (el) { el.hidden = false; });
    trimImpact();
    describeChoice();
    showRunGap();
  }

  // Impact adds to the header above it: a value the header already shows for
  // the same container is dropped, and the row goes when nothing is left. It
  // compares with the header as drawn, so an analysis that found a newer
  // value than the page was loaded with still states it.
  function trimImpact() {
    var row = panel.querySelector('[data-kind=impact]'), strip = $('inv-pod-details');
    if (!row || !strip || !row.dataset.container || row.dataset.container !== strip.dataset.container) return;
    var shown = [].map.call(document.querySelectorAll('.inv-facts > span, .inv-pill'), function (el) {
      return el.textContent.trim().replace(/^Last exit code/, 'Exit code');
    });
    var text = row.querySelector('.inv-intel-impact');
    text.querySelectorAll('span:not(.inv-intel-sep)').forEach(function (item) {
      if (shown.indexOf(item.textContent.trim()) < 0) return;
      var sep = item.previousElementSibling || item.nextElementSibling;
      if (sep) sep.remove();
      item.remove();
    });
    if (!text.children.length) row.remove();
  }

  // A closed choice names the container and run; its tooltip has the full
  // name and when the run ran or ended.
  function describeChoice() {
    var option = selected(), container = $('inv-intel-container');
    if (!option || !container) return;
    $('inv-intel-target').title = option.title;
    container.title = container.options[container.selectedIndex].textContent;
  }

  function selected() {
    var select = $('inv-intel-target');
    return select && select.options[select.selectedIndex];
  }

  // The Run choice shows the runs of the chosen container only.
  function showRuns() {
    var name = $('inv-intel-container').value;
    $('inv-intel-target').querySelectorAll('optgroup').forEach(function (group) {
      group.hidden = group.disabled = group.dataset.container !== name;
    });
  }

  function pick(option) {
    option.selected = true;
    $('inv-intel-container').value = option.dataset.container;
    showRuns();
    describeChoice();
    selectionChanged();
  }

  // The toolbar and the log viewer describe one selection: a choice the
  // operator makes in either is offered in the other. The defaults the page
  // was rendered with are left alone, and nothing is loaded.
  var syncing = false;
  function toViewer(option) {
    var container = $('inv-log-container'), source = $('inv-log-source');
    if (!container || !source || syncing) return;
    syncing = true;
    chooseLog(option.dataset.container, option.dataset.run);
    syncing = false;
    showRunGap();
  }
  function fromViewer() {
    var target = $('inv-intel-target');
    if (!target || syncing) return;
    var name = $('inv-log-container').value, run = $('inv-log-source').value;
    var option = [].find.call(target.options, function (o) { return o.dataset.container === name && o.dataset.run === run; });
    if (option && !option.selected) pick(option);
    showRunGap();
  }

  // chooseLog selects a container and run in the log viewer without loading.
  function chooseLog(name, runName) {
    var container = $('inv-log-container'), source = $('inv-log-source');
    if (![].some.call(container.options, function (o) { return o.value === name; })) return;
    if (container.value !== name) {
      container.value = name;
      container.dispatchEvent(new Event('change', { bubbles: true }));
    }
    var run = [].find.call(source.options, function (o) { return o.value === runName; });
    if (run && !run.disabled && source.value !== run.value) {
      source.value = run.value;
      source.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }

  // Why a run of the chosen container cannot be read, as the log viewer
  // states it for the same container. Once the run shown was analyzed, the
  // diagnosis names it and only the log viewer keeps the explanation.
  function showRunGap() {
    var option = selected(), body = $('inv-intel-body');
    var analyzed = body && body.dataset.analyzed === 'true' && option && option.defaultSelected;
    var gap = $('inv-intel-run-gap'), note = $('inv-log-previous-note'), viewer = $('inv-log-container'), mine = $('inv-intel-container');
    if (!gap) return;
    gap.textContent = !analyzed && note && viewer && mine && viewer.value === mine.value ? note.textContent : '';
    gap.hidden = !gap.textContent;
  }

  function selectionChanged() {
    if (inflight) { cancel(); busy(false); showProgress(''); }
    showError('');
  }

  function showProgress(text) {
    var progress = $('inv-intel-progress');
    if (!progress) return;
    progress.textContent = text || '';
    progress.hidden = !text;
  }

  function showError(text) {
    var error = $('inv-intel-error');
    if (!error) return;
    error.textContent = text || '';
    error.hidden = !text;
  }

  // While a request runs only Analyze is disabled; choosing another run
  // cancels it.
  function busy(on) {
    var box = $('inv-intel-analyze'), run = $('inv-intel-run');
    if (box) box.setAttribute('aria-busy', on ? 'true' : 'false');
    if (run) run.disabled = on;
  }

  function markStale(reason) {
    var root = $('inv-intel-body');
    if (root) root.dataset.stale = 'true';
    var text = (staleReasons[reason] || staleReason) + staleTail;
    staleText.textContent = text;
    stale.dataset.reason = reason || '';
    stale.hidden = false;
    var run = $('inv-intel-run');
    if (run) run.disabled = true;
    announce('The investigation is out of date. ' + text);
  }

  // reasonOf reads the reason code of a rejected request; nothing else of
  // the response is used.
  function reasonOf(result) {
    try {
      var reason = JSON.parse(result.text).reason;
      return typeof reason === 'string' ? reason : '';
    } catch (e) { return ''; }
  }

  function cancel() {
    request++;
    if (inflight) { inflight.abort(); inflight = null; }
  }

  function analyze() {
    var box = $('inv-intel-analyze'), option = selected();
    if (inflight || !box || !option || stale.hidden === false) return;
    var mine = ++request;
    var controller = new AbortController();
    inflight = controller;
    var form = new URLSearchParams({
      type: box.dataset.type, ns: box.dataset.ns, pod: box.dataset.pod, pod_uid: box.dataset.podUid,
      workload: box.dataset.workload, container: option.dataset.container, run: option.dataset.run,
      container_id: option.dataset.containerId
    });
    showError('');
    showProgress('Analyzing the ' + option.dataset.run + ' run of ' + option.dataset.container + ' locally…');
    busy(true);
    announce('Analyzing logs locally.');
    fetch(panel.dataset.endpoint, {
      method: 'POST', credentials: 'same-origin', signal: controller.signal, cache: 'no-store',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'text/html' },
      body: form.toString()
    }).then(function (response) {
      return response.text().then(function (text) { return { response: response, text: text }; });
    }).then(function (result) {
      if (mine !== request) return; // superseded
      inflight = null;
      var response = result.response;
      var reason = response.ok ? '' : reasonOf(result);
      if (response.status === 409 || (response.status === 404 && staleReasons[reason])) {
        busy(false); showProgress(''); markStale(staleReasons[reason] ? reason : '');
        return;
      }
      var type = response.headers.get('Content-Type') || '';
      if (!response.ok || type.indexOf('text/html') !== 0) {
        fail(reasons[reason] || failures[response.status] ||
          (response.status >= 500 ? 'Local analysis failed on the server.' : 'The analysis request was rejected.'));
        return;
      }
      var fresh = new DOMParser().parseFromString(result.text, 'text/html').getElementById('inv-intel-body');
      var current = $('inv-intel-body');
      if (!fresh || !current || fresh.dataset.podUid !== podUID) {
        busy(false); showProgress(''); markStale();
        return;
      }
      // The endpoint renders the diagnosis only; the page's own link to AI
      // Analysis moves to the new one.
      var ai = current.querySelector('.inv-intel-ai'), foot = fresh.querySelector('.inv-diag-foot');
      if (ai && foot) foot.appendChild(ai);
      current.replaceWith(document.adoptNode(fresh));
      setup();
      var run = $('inv-intel-run');
      if (run) run.focus({ preventScroll: true });
      var headline = $('inv-intel-headline');
      announce('Local analysis complete. ' + (headline ? headline.textContent.trim() : ''));
    }).catch(function (err) {
      if (mine !== request) return;
      inflight = null;
      fail(err && err.name === 'AbortError' ? '' : 'OpsCart did not respond, so the logs were not analyzed.');
    });
  }

  // fail keeps the diagnosis already shown, which is the Kubernetes-only one
  // unless an earlier analysis of this page succeeded.
  function fail(text) {
    busy(false);
    showProgress('');
    showError(text ? text + ' The diagnosis shown is unchanged.' : '');
    if (text) announce(text);
  }

  // An evidence reference reveals its section; a log reference also
  // selects its container and run in the log viewer without loading it.
  function follow(link) {
    var id = link.getAttribute('href').slice(1);
    if (link.dataset.logContainer && $('inv-log-container') && $('inv-log-source')) {
      syncing = true; // reading a reference does not change what to analyze
      chooseLog(link.dataset.logContainer, link.dataset.logRun);
      syncing = false;
    }
    return shared.reveal ? shared.reveal(id, true) : false;
  }

  panel.addEventListener('click', function (event) {
    if (event.target.closest('#inv-intel-run')) { analyze(); return; }
    var link = event.target.closest('.inv-intel-refs a, .inv-intel-action a[href^="#"]');
    if (link && follow(link)) event.preventDefault();
  });
  panel.addEventListener('change', function (event) {
    var target = $('inv-intel-target');
    if (event.target.id === 'inv-intel-container') {
      var name = event.target.value;
      var runs = [].filter.call(target.options, function (o) { return o.dataset.container === name; });
      pick(runs.find(function (o) { return o.dataset.preferred; }) || runs[0]);
    } else if (event.target.id === 'inv-intel-target') {
      pick(selected());
    } else {
      return;
    }
    toViewer(selected());
  });
  document.addEventListener('change', function (event) {
    if (event.target.id === 'inv-log-container' || event.target.id === 'inv-log-source') fromViewer();
  });
  // The log viewer states its run notes once its own script has run.
  document.addEventListener('DOMContentLoaded', showRunGap);
  window.addEventListener('pagehide', cancel);
  setup();
})();
