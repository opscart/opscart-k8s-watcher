// Evidence page behaviour shared by every investigation scope: evidence
// freshness, copy buttons and the #incident-timeline deep link. It makes no
// network requests.
(function () {
  'use strict';
  var api = window.OpsCartInvestigation = window.OpsCartInvestigation || {};

  // copyText writes text to the clipboard. When the async Clipboard API is
  // missing (insecure origin) or refused, it falls back to a temporary
  // textarea; the returned promise rejects only when both fail.
  api.copyText = function (text) {
    function legacy() {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.top = '0';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(area);
      return ok ? Promise.resolve() : Promise.reject(new Error('copy unavailable'));
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text).catch(legacy);
    }
    return legacy();
  };

  // flash shows a short result on a button and restores its label.
  api.flash = function (button, label, failed) {
    if (!button.dataset.label) button.dataset.label = button.textContent;
    button.textContent = label;
    button.classList.toggle('bad', !!failed);
    clearTimeout(button._invTimer);
    button._invTimer = setTimeout(function () {
      button.textContent = button.dataset.label;
      button.classList.remove('bad');
    }, failed ? 4000 : 1600);
  };

  document.addEventListener('click', function (event) {
    var button = event.target.closest('.inv-copy');
    if (!button) return;
    var text = button.dataset.copy;
    if (text === undefined && button.dataset.copyTarget) {
      var target = document.getElementById(button.dataset.copyTarget);
      text = target ? target.textContent : '';
    }
    api.copyText(text || '').then(function () {
      api.flash(button, 'Copied');
    }, function () {
      api.flash(button, 'Copy failed — select the text', true);
    });
  });

  // Freshness: how long ago the live read (or the last scan) happened.
  var age = document.getElementById('inv-age');
  var stamp = age && Number(age.dataset.time);
  if (stamp) {
    var label = age.querySelector('strong');
    label.title = new Date(stamp).toISOString().replace('.000', '');
    // Same wording as the server's elapsedWords: "12 minutes ago", "3 days ago".
    var words = function (n, unit) { return n + ' ' + unit + (n === 1 ? '' : 's') + ' ago'; };
    var update = function () {
      var s = Math.max(0, Math.floor((Date.now() - stamp) / 1000));
      label.textContent = s < 5 ? 'just now' : s < 60 ? words(s, 'second') :
        s < 3600 ? words(Math.floor(s / 60), 'minute') : s < 86400 ? words(Math.floor(s / 3600), 'hour') :
          words(Math.floor(s / 86400), 'day');
    };
    update();
    setInterval(update, 1000);
  }

  // A link to #incident-timeline (from Incidents) opens the timeline panel
  // and scrolls it into view. A live workload page shows it in a tab
  // instead (investigation_tabs.js).
  function openTimeline() {
    if (location.hash !== '#incident-timeline') return;
    var timeline = document.getElementById('incident-timeline');
    if (!timeline || timeline.tagName !== 'DETAILS') return;
    timeline.open = true;
    timeline.scrollIntoView({ block: 'start' });
  }
  openTimeline();
  window.addEventListener('hashchange', openTimeline);
  window.addEventListener('load', openTimeline);
})();
