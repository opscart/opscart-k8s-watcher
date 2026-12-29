// Progressive disclosure on a live workload's Evidence page: the supporting
// evidence tabs, the full event list, and links that reveal the section they
// name wherever it is collapsed. It makes no network requests and does not
// change the URL.
(function () {
  'use strict';
  var api = window.OpsCartInvestigation = window.OpsCartInvestigation || {};
  var box = document.getElementById('inv-evidence-tabs');
  if (!box) return;
  var tabs = [].slice.call(box.querySelectorAll('[role=tab]'));

  function panelOf(tab) { return document.getElementById(tab.getAttribute('aria-controls')); }

  function select(tab, focus) {
    tabs.forEach(function (t) {
      var on = t === tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      panelOf(t).hidden = !on;
    });
    if (focus) tab.focus();
    // Keeps the selected tab in view where the tab list itself scrolls.
    var list = tab.parentNode;
    if (tab.offsetLeft < list.scrollLeft || tab.offsetLeft + tab.offsetWidth > list.scrollLeft + list.clientWidth) {
      list.scrollLeft = tab.offsetLeft - 16;
    }
  }

  box.addEventListener('click', function (event) {
    var tab = event.target.closest('[role=tab]');
    if (tab) select(tab);
  });
  box.addEventListener('keydown', function (event) {
    var at = tabs.indexOf(event.target);
    if (at < 0) return;
    var to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    select(tabs[(to + tabs.length) % tabs.length], true);
  });

  // reveal selects the tab and opens the disclosures that hold the element
  // with this id, scrolls to it and, when asked, moves focus to its heading.
  api.reveal = function (id, focus) {
    var target = document.getElementById(id);
    if (!target) return false;
    var panel = target.closest('[role=tabpanel]');
    if (panel) select(document.getElementById(panel.getAttribute('aria-labelledby')));
    for (var el = target; el; el = el.parentElement) if (el.tagName === 'DETAILS') el.open = true;
    (panel ? box : target).scrollIntoView({ block: 'start' });
    if (focus) {
      var heading = target.matches('h2,h3') ? target : target.querySelector('h2') || target;
      if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
      heading.focus({ preventScroll: true });
    }
    return true;
  };

  var all = document.getElementById('inv-events-all');
  if (all) {
    var label = all.textContent;
    all.addEventListener('click', function () {
      var open = all.getAttribute('aria-expanded') !== 'true';
      document.querySelectorAll('#inv-events-list [data-later]').forEach(function (row) { row.hidden = !open; });
      all.setAttribute('aria-expanded', String(open));
      all.textContent = open ? all.dataset.less : label;
    });
  }

  // The kubectl menu closes like a menu: Escape, or a click elsewhere.
  var menu = document.getElementById('inv-kubectl');
  if (menu) {
    document.addEventListener('click', function (event) { if (!menu.contains(event.target)) menu.open = false; });
    menu.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && menu.open) { menu.open = false; menu.querySelector('summary').focus(); }
    });
  }

  function followHash() {
    var id = location.hash.slice(1);
    if (id && document.getElementById(id)) api.reveal(id);
  }
  followHash();
  window.addEventListener('hashchange', followHash);
  window.addEventListener('load', followHash);
})();
