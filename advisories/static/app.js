// Local times and "5 min ago" for every <time data-ts>; the server writes UTC as a fallback.
(function () {
  function ago(t) {
    var s = Math.round(Date.now() / 1000 - t);
    if (s < 0) s = 0;
    return s < 90 ? s + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago';
  }
  function draw() {
    document.querySelectorAll('time[data-ts]').forEach(function (el) {
      var t = +el.getAttribute('data-ts');
      if (!t) return;
      var d = new Date(t * 1000);
      el.title = d.toLocaleString();
      el.setAttribute('datetime', d.toISOString());
      if (el.hasAttribute('data-ago')) el.textContent = ago(t);
      else if (el.hasAttribute('data-date')) el.textContent = d.toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: 'numeric'});
      else el.textContent = d.toLocaleString(undefined, {year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
    });
  }
  document.addEventListener('DOMContentLoaded', function () {
    draw();
    setInterval(draw, 30000);
    // The overview refreshes itself every 5 minutes, unless you have an advisory open.
    if (location.pathname === '/') setInterval(function () {
      if (!document.querySelector('details[open]') && document.visibilityState === 'visible') location.reload();
    }, 300000);
  });
})();
