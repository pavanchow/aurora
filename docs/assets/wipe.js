"use strict";
(function () {
  // ---- real ChaCha20 keystream (RFC 8439), used to show honest ciphertext ----
  function rotl(a, b) { return ((a << b) | (a >>> (32 - b))) >>> 0; }
  function le32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

  function chachaBlock(key, counter, nonce) {
    var st = [
      0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
      key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
      counter >>> 0, nonce[0], nonce[1], nonce[2]
    ];
    var x = st.slice();
    function qr(a, b, c, d) {
      x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
      x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
      x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
      x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
    }
    for (var i = 0; i < 10; i++) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    var out = new Uint8Array(64);
    for (var j = 0; j < 16; j++) {
      var v = (x[j] + st[j]) >>> 0;
      out[j * 4] = v & 0xff; out[j * 4 + 1] = (v >>> 8) & 0xff;
      out[j * 4 + 2] = (v >>> 16) & 0xff; out[j * 4 + 3] = (v >>> 24) & 0xff;
    }
    return out;
  }

  function chachaEncrypt(keyBytes, nonceBytes, plain) {
    var key = [];
    for (var i = 0; i < 8; i++) key.push(le32(keyBytes, i * 4));
    var nonce = [le32(nonceBytes, 0), le32(nonceBytes, 4), le32(nonceBytes, 8)];
    var out = new Uint8Array(plain.length);
    var counter = 1;
    for (var b = 0; b < plain.length; b += 64) {
      var ks = chachaBlock(key, counter, nonce);
      counter++;
      for (var k = 0; k < 64 && b + k < plain.length; k++) out[b + k] = plain[b + k] ^ ks[k];
    }
    return out;
  }

  // ---- helpers ----
  function makeRng(seed) {
    var s = seed >>> 0;
    return function () { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s; };
  }
  function randBytes(rng, n) {
    var a = new Uint8Array(n);
    for (var i = 0; i < n; i++) a[i] = rng() & 0xff;
    return a;
  }
  function strBytes(s) {
    var a = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i) & 0xff;
    return a;
  }
  function hex(b) {
    var s = "";
    for (var i = 0; i < b.length; i++) { var h = b[i].toString(16); s += (h.length < 2 ? "0" : "") + h; }
    return s;
  }
  var h2 = function (n) { var h = (n & 0xff).toString(16); return (h.length < 2 ? "0" : "") + h; };

  // ---- fixed session content ----
  var SENTINEL = "SENTINEL::AURORA"; // 16 bytes, planted by the amnesia proof
  var SECRETS = [
    { key: "api_key", value: "demo" },
    { key: "zone", value: "west" }
  ];
  var VAULT_CELLS = 64;
  var FRAME_CELLS = 64;

  // ---- steps ----
  var STEPS = [
    { head: "Start with a known marker", desc: "The model places a public marker in the frame pool before the task runs. The vault is empty." },
    { head: "Create a session key", desc: "The model generates 32 illustrative bytes. In the kernel the session key protects vault entries in RAM." },
    { head: "Seal the first entry", desc: "The vault now holds a nonce, ciphertext and an illustrative tag. Open the sample table to compare the input with the stored bytes." },
    { head: "Seal a second entry", desc: "A different nonce changes the keystream. The two sample records fill the 64 bytes shown." },
    { head: "Run a task", desc: "Scratch data appears in the frame pool. The marker remains visible before cleanup." },
    { head: "Clear the key", desc: "The simulated key reads zero. The vault still contains ciphertext and the frame pool still contains the marker." },
    { head: "Clear the vault", desc: "The two stored entries are gone. Look for the marker in the frame pool." },
    { head: "Clear the frame pool", desc: "The marker and scratch data now read zero. The model shows one region at a time to illustrate the order." },
    { head: "Check the displayed bytes", desc: "The key, vault and frame pool all read zero. This visualization cannot erase browser memory or measure physical RAM." }
  ];

  var key, entries, frameBytes, frameKinds;

  function buildSession() {
    var rng = makeRng((Date.now() ^ 0x9e3779b9) >>> 0);
    key = randBytes(rng, 32);
    entries = SECRETS.map(function (s) {
      var nonce = randBytes(rng, 12);
      var pt = strBytes(s.value);
      var ct = chachaEncrypt(key, nonce, pt);
      var tag = randBytes(rng, 16); // illustrative Poly1305-style tag
      return { key: s.key, plain: s.value, nonce: nonce, ct: ct, tag: tag };
    });
    // frame pool: sentinel at the front, scratch added when the task runs
    frameBytes = new Uint8Array(FRAME_CELLS);
    frameKinds = new Array(FRAME_CELLS).fill("zero");
    var sb = strBytes(SENTINEL);
    for (var i = 0; i < sb.length && i < FRAME_CELLS; i++) { frameBytes[i] = sb[i]; frameKinds[i] = "sentinel"; }

  }

  // ---- derive display state for a given step index ----
  function stateAt(step) {
    var hasKey = step >= 1;
    var keyZeroed = step >= 5;
    var vaultZeroed = step >= 6;
    var nSecrets = vaultZeroed ? 0 : Math.min(entries.length, Math.max(0, step - 1));
    var frameZeroed = step >= 7;
    var taskRan = step >= 4;

    // vault region bytes
    var vBytes = new Uint8Array(VAULT_CELLS);
    var vKinds = new Array(VAULT_CELLS).fill("zero");
    if (!vaultZeroed) {
      var off = 0;
      for (var e = 0; e < nSecrets; e++) {
        var en = entries[e];
        var parts = [{ b: en.nonce, k: "nonce" }, { b: en.ct, k: "cipher" }, { b: en.tag, k: "tag" }];
        for (var p = 0; p < parts.length; p++) {
          for (var i = 0; i < parts[p].b.length && off < VAULT_CELLS; i++, off++) {
            vBytes[off] = parts[p].b[i]; vKinds[off] = parts[p].k;
          }
        }
      }
    }

    // frame pool bytes
    var fBytes = new Uint8Array(FRAME_CELLS);
    var fKinds = new Array(FRAME_CELLS).fill("zero");
    if (!frameZeroed) {
      for (var j = 0; j < FRAME_CELLS; j++) { fBytes[j] = frameBytes[j]; fKinds[j] = frameKinds[j]; }
      if (taskRan) {
        var scratch = randBytes(makeRng(0xa17e), 20);
        for (var s = 0; s < scratch.length; s++) { fBytes[24 + s] = scratch[s]; fKinds[24 + s] = "cipher"; }
      }
    }

    var sentinelGone = frameZeroed;

    return {
      hasKey: hasKey, keyZeroed: keyZeroed, nSecrets: nSecrets,
      vBytes: vBytes, vKinds: vKinds, fBytes: fBytes, fKinds: fKinds,
      sentinelGone: sentinelGone
    };
  }

  // ---- rendering ----
  var stepIdx = 0;

  function renderStepList() {
    var host = document.getElementById("steps");
    host.innerHTML = "";
    for (var i = 0; i < STEPS.length; i++) {
      var d = document.createElement("div");
      d.className = i <= stepIdx ? "passed" : "";

      host.appendChild(d);
    }
  }

  function renderKey(st) {
    var row = document.getElementById("keyrow");
    row.innerHTML = "";

    if (!st.hasKey) {
      for (var i = 0; i < 32; i++) { var c = document.createElement("div"); c.className = "kb zero"; c.textContent = ".."; row.appendChild(c); }
      document.getElementById("s-key").textContent = "none";
      return;
    }
    for (var j = 0; j < 32; j++) {
      var b = document.createElement("div");
      if (st.keyZeroed) { b.className = "kb zero"; b.textContent = "00"; }
      else { b.className = "kb"; b.textContent = h2(key[j]); }
      row.appendChild(b);
    }
    document.getElementById("s-key").textContent = st.keyZeroed ? "zeroed" : "live";
  }

  function renderGrid(id, bytes, kinds) {
    var host = document.getElementById(id);
    host.innerHTML = "";
    for (var i = 0; i < bytes.length; i++) {
      var c = document.createElement("div");
      c.className = "rb " + (kinds[i] === "zero" ? "" : kinds[i]);
      c.textContent = h2(bytes[i]);
      host.appendChild(c);
    }
  }

  function renderSentinel(st) {
    var el = document.getElementById("sentinel-read");
    if (st.sentinelGone) el.innerHTML = '<span class="gone">Marker cleared · 16 zero bytes</span>';
    else el.innerHTML = '<span class="plain">' + SENTINEL + '</span>';
  }

  function renderTable(st) {
    var tb = document.querySelector("#vaulttable tbody");
    tb.innerHTML = "";
    if (st.nSecrets === 0) {
      var tr = document.createElement("tr");
      tr.innerHTML = '<td colspan="3" class="emptxt">Vault is empty.</td>';
      tb.appendChild(tr);
      return;
    }
    for (var i = 0; i < st.nSecrets; i++) {
      var e = entries[i];
      var tr2 = document.createElement("tr");
      var ctHex = hex(e.ct);
      tr2.innerHTML = "<td>" + e.key + "</td>" +
        '<td class="plain">' + e.plain + "</td>" +
        '<td class="cipher">' + ctHex + "</td>";
      tb.appendChild(tr2);
    }
  }

  function renderStats(st) {
    document.getElementById("s-secrets").textContent = st.nSecrets + (st.nSecrets === 1 ? " entry" : " entries");
  }

  function renderStepBox() {
    var s = STEPS[stepIdx];
    document.getElementById("step-tag").textContent = "Step " + (stepIdx + 1) + " of " + STEPS.length;
    document.getElementById("step-head").textContent = s.head;
    document.getElementById("step-desc").textContent = s.desc;
  }

  function render() {
    var st = stateAt(stepIdx);
    renderStepBox();
    renderStepList();
    renderKey(st);
    renderGrid("vaultgrid", st.vBytes, st.vKinds);
    renderGrid("framegrid", st.fBytes, st.fKinds);
    renderSentinel(st);
    renderTable(st);
    renderStats(st);
    document.getElementById("back").disabled = stepIdx === 0;
    document.getElementById("next").firstChild.textContent = stepIdx === STEPS.length - 1 ? "Run again " : "Next step ";
  }

  window.vaultDemo = {
    reset() { buildSession(); stepIdx = 0; render(); },
    move(delta) { stepIdx = Math.max(0, Math.min(stepIdx + delta, STEPS.length - 1)); render(); },
    last() { return stepIdx === STEPS.length - 1; }
  };
  window.vaultDemo.reset();
})();
