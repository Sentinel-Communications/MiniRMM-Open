// MiniRMM dashboard: small progressive enhancements, no framework.
// (The plan names htmx; it can replace this once there are enough
// interactive pages to justify vendoring it.)
"use strict";

// On phones the stylesheet shows each table row as a card. Give every cell
// its column's heading as a label, and mark cells with nothing in them so
// the card leaves them out. Runs again on content that was refreshed.
function labelTables(root) {
  root.querySelectorAll("table:not(.flow)").forEach(function (table) {
    if (!table.tHead) return;
    var heads = Array.prototype.map.call(table.tHead.rows[0].cells, function (th) { return th.textContent.trim(); });
    Array.prototype.forEach.call(table.tBodies, function (body) {
      Array.prototype.forEach.call(body.rows, function (row) {
        var col = 0;
        Array.prototype.forEach.call(row.cells, function (td) {
          if (td.colSpan === 1 && heads[col]) td.dataset.label = heads[col];
          td.classList.toggle("empty", !td.textContent.trim() && !td.querySelector("input, button, select, img"));
          col += td.colSpan;
        });
      });
    });
  });
}

// The menu button shown on narrow screens.
function setupMenu() {
  var button = document.querySelector("button.menu");
  if (!button) return;
  var bar = document.getElementById("menubar");
  function show(open) {
    bar.classList.toggle("open", open);
    button.setAttribute("aria-expanded", open ? "true" : "false");
  }
  button.addEventListener("click", function () { show(!bar.classList.contains("open")); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && bar.classList.contains("open")) { show(false); button.focus(); }
  });
}

// Graphs: show the nearest point's time and value under the pointer.
function setupPlots() {
  document.querySelectorAll(".plot[data-points]").forEach(function (plot) {
    var points = JSON.parse(plot.dataset.points);
    var cross = plot.querySelector("line.cross");
    var tip = plot.parentNode.querySelector(".tip");
    plot.addEventListener("pointermove", function (e) {
      var box = plot.getBoundingClientRect();
      var x = (e.clientX - box.left) / box.width * 400;
      var best = points[0];
      points.forEach(function (p) { if (Math.abs(p[0] - x) < Math.abs(best[0] - x)) best = p; });
      cross.setAttribute("x1", best[0]);
      cross.setAttribute("x2", best[0]);
      plot.classList.add("hover");
      tip.textContent = best[2] + ": " + best[3];
    });
    plot.addEventListener("pointerleave", function () {
      plot.classList.remove("hover");
      tip.textContent = "";
    });
  });
}

// The hosts list: refreshed every N seconds from a partial endpoint, with
// the filter, search and order in the page's address, and searched as you
// type.
function setupHosts() {
  var table = document.querySelector("table[data-refresh]");
  if (!table) return;
  var latest = 0;
  // Replace a part only when it changed, so the keyboard focus stays.
  function swap(cur, fresh) {
    if (!cur || !fresh || cur.outerHTML === fresh.outerHTML) return;
    cur.replaceWith(fresh);
  }
  function load() {
    var mine = ++latest;
    fetch(table.dataset.refresh + location.search, { credentials: "same-origin", headers: { "Accept": "text/html" } })
      .then(function (r) {
        if (r.status === 401 || r.redirected) { location.reload(); return null; }
        return r.ok ? r.text() : null;
      })
      .then(function (html) {
        if (!html || mine !== latest) return; // a newer answer is on its way
        var tpl = document.createElement("template");
        tpl.innerHTML = html;
        var body = tpl.content.querySelector("#hosts-body");
        if (body) {
          // Keep the selection of the hosts still shown.
          var checked = {};
          table.querySelectorAll("input.sel:checked").forEach(function (c) { checked[c.value] = true; });
          body.querySelectorAll("input.sel").forEach(function (c) { c.checked = !!checked[c.value]; });
          table.querySelector("tbody").replaceWith(body);
          swap(table.tHead, tpl.content.querySelector("thead"));
          labelTables(table.parentNode);
          updateBulkCount();
        }
        swap(document.getElementById("summary"), tpl.content.querySelector("#summary"));
        swap(document.getElementById("pages"), tpl.content.querySelector("#pages"));
      })
      .catch(function () {});
  }
  setInterval(function () { if (!document.hidden) load(); }, parseInt(table.dataset.every || "15", 10) * 1000);

  var form = document.querySelector("form.search");
  if (!form) return;
  var timer;
  form.addEventListener("input", function () {
    clearTimeout(timer);
    timer = setTimeout(function () {
      var q = new URLSearchParams();
      new FormData(form).forEach(function (v, k) { if (v.trim()) q.set(k, v.trim()); });
      var s = q.toString();
      history.replaceState(null, "", location.pathname + (s ? "?" + s : ""));
      load();
    }, 250);
  });
}

// Live output follows the end, like tail -f: the page and the output box
// stay scrolled to the bottom while new lines arrive, unless the reader
// has scrolled up to look at something; scrolling back down resumes it.
function pageAtEnd() {
  var doc = document.documentElement;
  return window.innerHeight + window.scrollY >= doc.scrollHeight - 40;
}

function toEnd(pre, page) {
  if (pre) pre.scrollTop = pre.scrollHeight;
  if (page) window.scrollTo(0, document.documentElement.scrollHeight);
}

// Poll an element: re-fetch the page every N seconds and replace the
// element with the same id, until the new copy has no data-poll (the job
// finished). Used for live job output.
function setupPoll() {
  var el = document.querySelector("[data-poll]");
  if (!el) return;
  // A running job opens at the end of its output. Only pages marked
  // data-follow (job output) move the page itself.
  var follow = el.hasAttribute("data-follow");
  toEnd(el.querySelector("pre.output"), follow && !location.hash);
  var every = parseInt(el.dataset.every || "5", 10) * 1000;
  var timer = setInterval(function () {
    if (document.hidden) return;
    fetch(el.dataset.poll, { credentials: "same-origin" })
      .then(function (r) {
        if (r.status === 401 || r.redirected) { location.reload(); return null; }
        return r.ok ? r.text() : null;
      })
      .then(function (html) {
        if (!html) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        var fresh = doc.getElementById(el.id);
        if (!fresh) return;
        var pre = el.querySelector("pre.output");
        var preEnd = !pre || pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
        var followPage = follow && pageAtEnd();
        el.replaceWith(fresh);
        el = fresh;
        setupConfirmIn(el);
        labelTables(el);
        toEnd(preEnd && el.querySelector("pre.output"), followPage);
        if (!el.dataset.poll) clearInterval(timer);
      })
      .catch(function () {});
  }, every);
}

// Bulk selection on the hosts page: the bar shows once something is
// selected. Only hosts that are shown can be.
function updateBulkCount() {
  var bar = document.getElementById("bulk");
  if (!bar) return;
  var n = document.querySelectorAll("input.sel:checked").length;
  bar.classList.toggle("empty", !n);
  document.getElementById("bulk-count").textContent = n + " selected";
  var total = document.querySelectorAll("input.sel").length;
  document.querySelectorAll("input.select-all").forEach(function (c) {
    c.checked = n > 0 && n === total;
    c.indeterminate = n > 0 && n < total;
  });
}

function setupBulk() {
  var bar = document.getElementById("bulk");
  if (!bar) return;
  document.addEventListener("change", function (e) {
    if (e.target.matches("input.select-all")) {
      document.querySelectorAll("input.sel").forEach(function (c) { c.checked = e.target.checked; });
    }
    if (e.target.matches("input.select-all, input.sel")) updateBulkCount();
  });
  updateBulkCount(); // a browser may restore the checkboxes on "back"
  bar.addEventListener("submit", function (e) {
    var n = document.querySelectorAll("input.sel:checked").length;
    if (!n) { e.preventDefault(); alert("Select at least one host."); return; }
    bar.elements.query.value = location.search;
    var b = e.submitter;
    var q = b && b.dataset.confirm;
    if (q && !confirm(b.textContent + " on " + n + " host" + (n === 1 ? "" : "s") + ": " + q)) e.preventDefault();
  });
}

// A select with data-autosubmit sends its form when changed (the form's
// button is for browsers without scripts).
function setupAutosubmit() {
  document.querySelectorAll("select[data-autosubmit]").forEach(function (s) {
    s.addEventListener("change", function () { s.form.requestSubmit ? s.form.requestSubmit() : s.form.submit(); });
    var b = s.form.querySelector("button.noscript");
    if (b) b.hidden = true;
  });
}

// A checkbox with data-check-all="name" ticks every enabled checkbox of
// that name in its form.
function setupCheckAll() {
  document.querySelectorAll("input[data-check-all]").forEach(function (all) {
    all.addEventListener("change", function () {
      all.form.querySelectorAll('input[type=checkbox][name="' + all.dataset.checkAll + '"]:not(:disabled)').forEach(function (c) { c.checked = all.checked; });
    });
  });
}

// Groups, hosts and devices to tick count only with "only what is ticked".
function setupScopes() {
  document.querySelectorAll(".scope").forEach(function (box) {
    var lists = box.querySelector("fieldset.lists");
    function update() {
      var on = box.querySelector("input[name=scope]:checked");
      lists.disabled = !on || on.value !== "some";
    }
    box.addEventListener("change", update);
    update();
  });
}

// Ask before submitting forms marked data-confirm.
function setupConfirm() { setupConfirmIn(document); }

function setupConfirmIn(root) {
  root.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) {
      if (!confirm(f.dataset.confirm)) e.preventDefault();
    });
  });
  // Or a single button of a form that has several.
  root.querySelectorAll("button[data-ask]").forEach(function (b) {
    b.form.addEventListener("submit", function (e) {
      if (e.submitter === b && !confirm(b.dataset.ask)) e.preventDefault();
    });
  });
}

// A second click on a button before the answer is there sends nothing.
// This runs after the questions above: a form that wasn't sent (the answer
// was "cancel") can be sent right away.
function setupOnce() {
  document.addEventListener("submit", function (e) {
    var f = e.target, now = Date.now();
    if (e.defaultPrevented || (f.getAttribute("method") || "").toLowerCase() !== "post") return;
    if (now - (f.dataset.sent || 0) < 5000) { e.preventDefault(); return; }
    f.dataset.sent = now;
  });
}

// With several tenants, a list shows one or all of them, as its address
// says. The pages about one thing don't have that choice, so the tab
// remembers it for the links from there back to the lists.
function setupTenants() {
  var form = document.querySelector("form.tenants");
  try {
    if (form) {
      sessionStorage.setItem("tenant", form.dataset.tenant);
      return;
    }
    var id = sessionStorage.getItem("tenant");
    if (!/^[1-9][0-9]*$/.test(id || "")) return;
    document.querySelectorAll("a[data-list]").forEach(function (a) {
      var u = new URL(a.href);
      if (u.searchParams.has("tenant")) return;
      u.searchParams.set("tenant", id);
      a.href = u.pathname + u.search;
    });
  } catch (e) {} // no storage: the lists show all
}

// Click a pre.copy to copy its text.
function setupCopy() {
  document.querySelectorAll("pre.copy").forEach(function (pre) {
    pre.title = "Click to copy";
    pre.addEventListener("click", function () {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(pre.textContent).then(function () {
        pre.classList.add("copied");
        setTimeout(function () { pre.classList.remove("copied"); }, 1200);
      });
    });
  });
}

document.addEventListener("DOMContentLoaded", function () {
  labelTables(document);
  setupMenu();
  setupPlots();
  setupHosts();
  setupCheckAll();
  setupAutosubmit();
  setupTenants();
  setupScopes();
  setupConfirm();
  setupOnce();
  setupCopy();
  setupPoll();
  setupBulk();
});
