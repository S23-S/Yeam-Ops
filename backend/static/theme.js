// Runs before first paint so the saved theme never flashes.
(function () {
  var t = "dark";
  try { t = localStorage.getItem("yeam-theme") || "dark"; } catch (e) { /* storage blocked */ }
  document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
})();
// Hide the login form while a saved session resumes (avoids a login-page flash on refresh).
(function () {
  try {
    var last = Number(sessionStorage.getItem("yeam-last") || 0);
    if (sessionStorage.getItem("yeam-token") && Date.now() - last < 30 * 60 * 1000)
      document.documentElement.classList.add("resuming");
  } catch (e) { /* storage blocked */ }
})();
