// Fills in "Member since" from the JSON API. Uses textContent, never innerHTML (US-07 AC-4).
document.addEventListener("DOMContentLoaded", function () {
  var el = document.getElementById("member-since");
  if (!el) { return; }
  fetch("/api/users/" + encodeURIComponent(el.dataset.userId), { credentials: "same-origin" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (u) {
      if (u) { el.textContent = "Member since " + String(u.created_at).slice(0, 10) + " · " + u.role + " account"; }
    });
});
