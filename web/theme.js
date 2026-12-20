// Applies the saved light/dark choice before the page paints. Loaded from
// <head>, from this origin, so the strict Content-Security-Policy allows it.
(function () {
  'use strict';
  var KEY = 'firewatch-theme';
  function saved() { try { return localStorage.getItem(KEY) === 'dark' ? 'dark' : 'light'; } catch (e) { return 'light'; } }
  function apply(t) {
    if (t === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
  }
  apply(saved());
  window.fwTheme = {
    current: saved,
    toggle: function () {
      var next = saved() === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(KEY, next); } catch (e) { /* private mode: lasts for this page only */ }
      apply(next);
      return next;
    },
  };
}());
