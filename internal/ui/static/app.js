/* Progressive enhancement for the support desk. No framework, no build step.
 * Everything here is optional: the server-rendered pages work without it.
 */
(function () {
  'use strict';

  /* ---------- ticket queue: search + status filter ---------- */
  function initQueue() {
    var list = document.getElementById('ticket-list');
    if (!list) return;
    var rows = Array.prototype.slice.call(list.querySelectorAll('.ticket-row'));
    var search = document.getElementById('ticket-search');
    var note = document.getElementById('filter-note');
    var controls = document.querySelectorAll('[data-filter]');
    var state = { status: 'all', q: '' };

    function apply() {
      var shown = 0;
      rows.forEach(function (row) {
        var st = row.getAttribute('data-status') || '';
        var hay = (row.getAttribute('data-q') || '').toLowerCase();
        var okStatus = state.status === 'all' || st === state.status;
        var okQuery = !state.q || hay.indexOf(state.q) !== -1;
        var show = okStatus && okQuery;
        row.style.display = show ? '' : 'none';
        if (show) shown++;
      });
      controls.forEach(function (c) {
        var on = c.getAttribute('data-filter') === state.status;
        c.classList.toggle('is-active', on);
        if (c.tagName === 'BUTTON') c.setAttribute('aria-pressed', on ? 'true' : 'false');
        else c.setAttribute('aria-current', on ? 'true' : 'false');
      });
      if (note) {
        var total = rows.length;
        note.textContent = shown === total && state.status === 'all' && !state.q
          ? ''
          : 'Showing ' + shown + ' of ' + total + ' tickets' + (state.q ? ' matching “' + state.q + '”' : '') + '.';
      }
    }

    controls.forEach(function (c) {
      c.addEventListener('click', function () {
        state.status = c.getAttribute('data-filter') || 'all';
        apply();
      });
    });
    if (search) {
      var t;
      search.addEventListener('input', function () {
        clearTimeout(t);
        t = setTimeout(function () { state.q = search.value.trim().toLowerCase(); apply(); }, 80);
      });
    }
    apply();
  }

  /* ---------- segmented status: reflect the swapped pill ---------- */
  function syncSeg(pill) {
    if (!pill) return;
    var text = (pill.textContent || '').trim().toLowerCase();
    var seg = pill.closest('.detail-grid') ? document.querySelector('.seg') : null;
    if (!seg) return;
    seg.querySelectorAll('button').forEach(function (b) {
      var on = (b.value || '').toLowerCase() === text;
      b.classList.toggle('is-current', on);
      if (on) b.setAttribute('aria-current', 'true');
      else b.removeAttribute('aria-current');
    });
  }

  document.addEventListener('htmx:afterSwap', function (ev) {
    var t = ev.target;
    if (t && t.classList && t.classList.contains('pill')) syncSeg(t);
  });

  /* ---------- keep the composer usable after a reply ---------- */
  document.addEventListener('htmx:afterRequest', function (ev) {
    var form = ev.target && ev.target.closest ? ev.target.closest('.composer') : null;
    if (form && ev.detail && ev.detail.successful) {
      var ta = form.querySelector('textarea');
      if (ta) ta.value = '';
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initQueue);
  } else {
    initQueue();
  }
})();
