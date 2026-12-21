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
    429: 'Another local analysis is already running for this cluster. Try again in a moment.',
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
    var text = $('inv-intel-next-text'), more = root.querySelector('.inv-intel-expand');
    if (text && more) {
      text.dataset.clamped = 'true';
      // Only a check longer than the clamp offers expansion.
      if (text.scrollHeight - text.clientHeight > 2) more.hidden = false;
      else delete text.dataset.clamped;
    }
  }

  function expand(button) {
    var text = $('inv-intel-next-text'), open = button.getAttribute('aria-expanded') !== 'true';
    if (open) delete text.dataset.clamped; else text.dataset.clamped = 'true';
    button.setAttribute('aria-expanded', open ? 'true' : 'false');
    button.textContent = open ? 'Show less' : 'Show full check';
  }

  function selected() {
    var select = $('inv-intel-target');
    return select && select.options[select.selectedIndex];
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

  // An evidence reference scrolls to its section; a log reference also
  // selects its container and run in the log viewer without loading it.
  function follow(link) {
    var id = link.getAttribute('href').slice(1);
    var target = $(id);
    if (!target) return false;
    if (target.tagName === 'DETAILS') target.open = true;
    var container = $('inv-log-container'), source = $('inv-log-source');
    if (link.dataset.logContainer && container && source &&
        [].some.call(container.options, function (o) { return o.value === link.dataset.logContainer; })) {
      if (container.value !== link.dataset.logContainer) {
        container.value = link.dataset.logContainer;
        container.dispatchEvent(new Event('change', { bubbles: true }));
      }
      var run = [].find.call(source.options, function (o) { return o.value === link.dataset.logRun; });
      if (run && !run.disabled && source.value !== run.value) {
        source.value = run.value;
        source.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }
    var heading = target.matches('h2,h3') ? target : target.querySelector('h2') || target;
    target.scrollIntoView({ block: 'start' });
    if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
    heading.focus({ preventScroll: true });
    return true;
  }

  panel.addEventListener('click', function (event) {
    if (event.target.closest('#inv-intel-run')) { analyze(); return; }
    var toggle = event.target.closest('.inv-intel-expand');
    if (toggle) { expand(toggle); return; }
    var link = event.target.closest('.inv-intel-refs a, .inv-intel-action a[href^="#"]');
    if (link && follow(link)) event.preventDefault();
  });
  panel.addEventListener('change', function (event) {
    if (event.target.id !== 'inv-intel-target') return;
    if (inflight) { cancel(); busy(false); showProgress(''); }
    showError('');
  });
  window.addEventListener('pagehide', cancel);
  setup();
})();
