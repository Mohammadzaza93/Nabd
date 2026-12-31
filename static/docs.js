/* Nabd API docs: instant endpoint filter. */
(function () {
  "use strict";
  var input = document.getElementById("docs-q");
  if (!input) return;
  input.addEventListener("input", function () {
    var q = input.value.trim().toLowerCase();
    document.querySelectorAll(".row").forEach(function (row) {
      row.style.display =
        row.dataset.text.toLowerCase().includes(q) ? "" : "none";
    });
  });
})();
