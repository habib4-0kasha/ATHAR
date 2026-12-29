// Runs before the page is drawn, so a saved light choice shows without a flash. Dark is the default.
(function () {
  var t = null;
  try { t = localStorage.getItem("theme"); } catch (e) { /* storage blocked: stay dark */ }
  if (t === "light") document.documentElement.dataset.theme = "light";
})();
