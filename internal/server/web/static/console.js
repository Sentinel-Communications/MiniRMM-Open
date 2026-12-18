// Remote console: the live terminal and the player for recordings.
(function () {
  "use strict";
  var box = document.getElementById("terminal");
  if (!box || !window.Terminal) return;
  var DATA = 0, RESIZE = 1, CLOSE = 2, STATUS = 4, CHUNK = 16 * 1024;
  var status = document.getElementById("console-status");
  var say = function (t) { status.textContent = t; };
  var options = { fontSize: 14, scrollback: 5000, fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" };

  if (box.dataset.live) live(); else if (box.dataset.replay) replay();

  function live() {
    var build = parseInt(box.dataset.build, 10);
    if (build) options.windowsPty = { backend: "conpty", buildNumber: build };
    options.cursorBlink = true;
    var term = new Terminal(options), fit = new FitAddon.FitAddon(), enc = new TextEncoder(), dec = new TextDecoder();
    term.loadAddon(fit);
    term.open(box);
    fit.fit();
    var ws = new WebSocket("wss://" + location.host + box.dataset.live), over = false;
    ws.binaryType = "arraybuffer";
    function send(type, bytes) {
      if (ws.readyState !== WebSocket.OPEN) return;
      var m = new Uint8Array(bytes.length + 1);
      m[0] = type; m.set(bytes, 1);
      ws.send(m);
    }
    function size() { send(RESIZE, [term.cols >> 8, term.cols & 255, term.rows >> 8, term.rows & 255]); }
    function end(why) {
      if (over) return;
      over = true;
      term.options.cursorBlink = false;
      term.options.disableStdin = true;
      status.textContent = "Session ended: " + why + ". ";
      var a = document.createElement("a");
      a.href = box.dataset.record; a.textContent = "Session details";
      status.appendChild(a);
      document.getElementById("console-end").disabled = true;
    }
    ws.onopen = function () { size(); term.focus(); };
    ws.onmessage = function (e) {
      var m = new Uint8Array(e.data), body = m.subarray(1);
      if (m[0] === DATA) term.write(body);
      else if (m[0] === STATUS) say(dec.decode(body) || "Connected.");
      else if (m[0] === CLOSE) end(dec.decode(body));
    };
    ws.onclose = function () { end("the connection to the server was lost"); };
    term.onData(function (s) {
      var b = enc.encode(s);
      for (var i = 0; i < b.length; i += CHUNK) send(DATA, b.subarray(i, i + CHUNK));
    });
    term.onBinary(function (s) { send(DATA, Uint8Array.from(s, function (c) { return c.charCodeAt(0) & 255; })); });
    term.onResize(size);
    var t;
    new ResizeObserver(function () { clearTimeout(t); t = setTimeout(function () { fit.fit(); }, 100); }).observe(box);
    document.getElementById("console-end").addEventListener("click", function () { end("you ended it"); ws.close(); });
    window.addEventListener("beforeunload", function (e) { if (!over) e.preventDefault(); });
  }

  function replay() {
    var term = null, run = 0, play = document.getElementById("play"), speed = document.getElementById("speed");
    play.addEventListener("click", function () {
      var mine = ++run;
      say("Loading…");
      fetch(box.dataset.replay).then(function (r) {
        if (!r.ok) throw new Error("status " + r.status);
        return r.text();
      }).then(function (text) {
        if (mine !== run) return;
        var lines = text.split("\n"), head = JSON.parse(lines[0]), events = [];
        for (var i = 1; i < lines.length; i++) {
          try { if (lines[i]) events.push(JSON.parse(lines[i])); } catch (err) { break; } // cut short
        }
        if (term) term.dispose();
        options.disableStdin = true;
        options.cols = head.width; options.rows = head.height;
        term = new Terminal(options);
        term.open(box);
        play.textContent = "Play again";
        step(term, events, 0, 0, mine);
      }).catch(function (err) { say("Can't play it: " + err.message); });
    });
    function step(term, events, i, at, mine) {
      if (mine !== run) return;
      var factor = Number(speed.value);
      while (i < events.length) {
        var e = events[i];
        // Long pauses are cut to two seconds.
        var wait = factor ? Math.min(e[0] - at, 2) * 1000 / factor : 0;
        if (wait > 5) {
          setTimeout(function () { step(term, events, i, e[0], mine); }, wait);
          return;
        }
        at = e[0];
        if (e[1] === "o") term.write(e[2]);
        else if (e[1] === "r") { var d = e[2].split("x"); term.resize(Number(d[0]), Number(d[1])); }
        else if (e[1] === "m") say(e[2]);
        i++;
        if (i % 200 === 0) say(clock(at) + " of " + clock(events[events.length - 1][0]));
      }
      say("End of the recording.");
    }
    function clock(s) { s = Math.floor(s); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); }
  }
})();
