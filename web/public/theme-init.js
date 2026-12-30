(function () {
  try {
    var t = localStorage.getItem('tier2_theme');
    if (t === 'dark' || t === 'light') {
      document.documentElement.dataset.theme = t;
    }
  } catch (e) {}
})();
