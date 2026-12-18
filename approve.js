// HomeHub approvals: the owner's approval page on GitHub Pages (T-028, owner 2026-12-18 "GitHub page + passkey",
// redesigned after panel + Grok: "Approve package"). It lives in a GitHub ORGANIZATION of his that holds only this
// page (RP ID = <org>.github.io: no other Pages site shares it; the hub's write token can't reach that org).
// Static, no build step, nothing from another site; text goes in with textContent / value only. Four things:
//  1. Make the approval passkey ("HomeHub approvals"): a NEW passkey for THIS website, user verification required;
//     shows approver-key.json (to commit in this repo) + its fingerprint. Two at first set-up: phone + a backup.
//  2. Set up a machine: the hub gives only a single-use set-up code (<machine>.<token>), pasted here by the owner (he
//     opens this page from his own bookmark: the hub never links a set-up). This page fetches homehub_helper.py from this repo ITSELF, computes its SHA-256 and the approval
//     keys' fingerprints, and shows the line to paste on the machine (download, compare the hash, only then run).
//  3. Approve: the hub links here with what to approve in the address's FRAGMENT (#m=..&k=..&p=..&r=..&n=..&t=..;
//     never sent to GitHub's servers). Those values are UNTRUSTED: shown as text, their shapes checked. The approval
//     passkey signs sha256("homehub-approve-v2\n" + canonical JSON {key, machine, n, project, repo, t}) - the same
//     bytes as homehub/machines.py and helper/homehub_helper.py approve_challenge - and the page sends the answer
//     back to the hub named in approver-key.json (never one from the address), in the fragment again.
//  4. Helper update (the hub never hands out the helper): shows the commit the file came from, its message
//     ("helper from HomeHub <sha>" by convention) + a compare link to the previous helper commit (api.github.com, no token); one tap signs sha256("homehub-helper-v1\n" + canonical {n, sha, t, version}) for the helper in
//     this repo (sha computed here); the hub relays it; each machine checks it and the file itself.
// The machine's helper checks everything itself with the keys it pinned at first set-up.
(function () {
  "use strict";
  var CTX = "homehub-approve-v2";
  var UCTX = "homehub-helper-v1";
  var HELPER = "homehub_helper.py";
  var TTL = 24 * 3600;
  var MAXN = 1e12;   // a higher approval number is refused: such a link may not come from his hub
  var BACK = "/home/mystuff/project/approved";
  var $ = function (id) { return document.getElementById(id); };
  var host = location.hostname;
  var onPages = /^[a-z0-9](?:[a-z0-9-]{0,38})\.github\.io$/.test(host) && location.protocol === "https:";
  var testCopy = host === "localhost" || host === "127.0.0.1";
  var enc = new TextEncoder();
  // this repository as org/name: a project site /<repo>/, or the org's own site repo <org>.github.io at the root
  var seg = location.pathname.split("/").filter(function (x) { return x; });
  var SRC = host.split(".")[0] + "/" + (seg.length && !/\.html?$/.test(seg[0]) ? seg[0] : host);

  // ---------------------------------------------------------------- bytes
  function b64u(buf) {
    var b = new Uint8Array(buf), s = "";
    for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    var b = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4) { b += "="; }
    var bin = atob(b), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }
  function sha256(bytes) { return crypto.subtle.digest("SHA-256", bytes); }
  // JSON with sorted keys and no spaces = Python's json.dumps(sort_keys=True, separators=(",", ":")) for the
  // ASCII strings and integers used here
  function canonical(v) {
    if (v === null || typeof v !== "object") { return JSON.stringify(v); }
    if (Array.isArray(v)) { return "[" + v.map(canonical).join(",") + "]"; }
    return "{" + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ":" + canonical(v[k]); }).join(",") + "}";
  }
  function fingerprint(pin) {
    return sha256(enc.encode(canonical(pin))).then(function (h) {
      var b = new Uint8Array(h), s = "";
      for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
      return "SHA256:" + btoa(s).replace(/=+$/, "");
    });
  }
  function challenge(o) {
    var body = canonical({ key: o.k, machine: o.m, n: o.n, project: o.p, repo: o.r, t: o.t });
    return sha256(enc.encode(CTX + "\n" + body));
  }
  function updateChallenge(u) {
    var body = canonical({ n: u.n, sha: u.sha, t: u.t, version: u.version });
    return sha256(enc.encode(UCTX + "\n" + body));
  }
  function hex(buf) {
    var b = new Uint8Array(buf), s = "";
    for (var i = 0; i < b.length; i++) { s += (b[i] < 16 ? "0" : "") + b[i].toString(16); }
    return s;
  }

  // a minimal CBOR reader (attestationObject + COSE keys only): ints, byte / text strings, arrays, maps
  function cbor(bytes) {
    var i = 0;
    function len(info) {
      if (info < 24) { return info; }
      var n = { 24: 1, 25: 2, 26: 4 }[info];
      if (!n) { throw new Error("cbor"); }
      var v = 0;
      for (var j = 0; j < n; j++) { v = v * 256 + bytes[i++]; }
      return v;
    }
    function item() {
      if (i >= bytes.length) { throw new Error("cbor"); }
      var b = bytes[i++], major = b >> 5, n = len(b & 31), out, k;
      if (major === 0) { return n; }
      if (major === 1) { return -1 - n; }
      if (major === 2) { out = bytes.slice(i, i + n); i += n; return out; }
      if (major === 3) { out = new TextDecoder().decode(bytes.slice(i, i + n)); i += n; return out; }
      if (major === 4) { out = []; for (k = 0; k < n; k++) { out.push(item()); } return out; }
      if (major === 5) { out = new Map(); for (k = 0; k < n; k++) { var key = item(); out.set(key, item()); } return out; }
      throw new Error("cbor");
    }
    var v = item();
    return { value: v, used: i };
  }

  // the new passkey's public key (from the attestation's authenticator data) -> the pin the helper takes:
  // {id, alg, x, y} (ES256) / {id, alg, x} (Ed25519) / {id, alg, n, e} (RS256)
  function pinFrom(rawId, attObj) {
    var att = cbor(new Uint8Array(attObj)).value, ad = att.get("authData");
    if (!(ad instanceof Uint8Array) || ad.length < 55 || (ad[32] & 0x45) !== 0x45) { throw new Error("authData"); }
    var idLen = ad[53] * 256 + ad[54], at = 55 + idLen;
    var key = cbor(ad.slice(at)).value, alg = key.get(3), id = b64u(rawId);
    if (key.get(1) === 2 && alg === -7 && key.get(-1) === 1) {
      return { id: id, alg: -7, x: b64u(key.get(-2)), y: b64u(key.get(-3)) };
    }
    if (key.get(1) === 1 && alg === -8 && key.get(-1) === 6) { return { id: id, alg: -8, x: b64u(key.get(-2)) }; }
    if (key.get(1) === 3 && alg === -257) { return { id: id, alg: -257, n: b64u(key.get(-1)), e: b64u(key.get(-2)) }; }
    throw new Error("alg");
  }

  // ---------------------------------------------------------------- approver-key.json (this repo, this website)
  function loadKeys() {
    return fetch("approver-key.json", { cache: "no-store", credentials: "omit" }).then(function (r) {
      if (!r.ok) { return null; }
      return r.json();
    }).then(function (d) {
      if (!d || d.v !== 1 || d.rp !== host || d.origin !== location.origin || !Array.isArray(d.keys) || !d.keys.length
          || typeof d.hub !== "string" || !/^https:\/\/[a-z0-9.-]{1,253}(:[0-9]{1,5})?$/.test(d.hub)) { return null; }
      return d;
    }).catch(function () { return null; });
  }

  // the helper in THIS repository: its SHA-256 (computed here) + the version and date it names; null if missing
  function loadHelper() {
    return fetch(HELPER, { cache: "no-store", credentials: "omit" }).then(function (r) {
      if (!r.ok) { return null; }
      return r.arrayBuffer();
    }).then(function (buf) {
      if (!buf) { return null; }
      var text = new TextDecoder("utf-8").decode(buf);
      var v = /^HELPER_VERSION = ([0-9]{1,6})\b/m.exec(text), dt = /^HELPER_DATE = "([0-9]{4}-[0-9]{2}-[0-9]{2})"/m.exec(text);
      if (!v) { return null; }
      return sha256(buf).then(function (h) { return { sha: hex(h), version: Number(v[1]), date: dt ? dt[1] : "?" }; });
    }).catch(function () { return null; });
  }

  function say(el, text) { el.textContent = text; el.hidden = !text; }

  // one approval passkey answer over ch -> {id, cd, ad, sig} (throws when it isn't one of this repo's keys)
  function assertWith(keys, ch) {
    return navigator.credentials.get({ publicKey: {
      challenge: ch, rpId: host, userVerification: "required", timeout: 120000,
      allowCredentials: keys.keys.map(function (x) { return { type: "public-key", id: unb64u(x.id) }; })
    } }).then(function (cred) {
      if (!cred) { throw new Error("none"); }
      var id = b64u(cred.rawId);
      if (!keys.keys.some(function (x) { return x.id === id; })) { throw new Error("That isn't your approval passkey."); }
      var r = cred.response;
      return { id: id, cd: b64u(r.clientDataJSON), ad: b64u(r.authenticatorData), sig: b64u(r.signature) };
    });
  }

  // ---------------------------------------------------------------- 1. approve
  var SHAPES = {
    m: /^[a-z0-9][a-z0-9-]{0,39}$/, p: /^[a-z0-9][a-z0-9-]{0,39}$/, k: /^SHA256:[A-Za-z0-9+/]{43}$/,
    r: /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/, n: /^[1-9][0-9]{0,15}$/, t: /^[1-9][0-9]{0,11}$/
  };
  function asked() {
    var q = new URLSearchParams(String(location.hash || "").replace(/^#/, "")), o = {};
    for (var k in SHAPES) {
      var v = q.get(k);
      if (v === null || !SHAPES[k].test(v)) { return null; }
      o[k] = v;
    }
    var name = o.r.split("/")[1];
    if (name === "." || name === ".." || /\.git$/i.test(name)) { return null; }
    o.n = Number(o.n);
    o.t = Number(o.t);
    if (!Number.isSafeInteger(o.n) || !Number.isSafeInteger(o.t)) { return null; }
    // display names: untrusted text, shown only (control characters out, cut short)
    o.mn = String(q.get("mn") || "").replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, "").slice(0, 60);
    o.pn = String(q.get("pn") || "").replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, "").slice(0, 80);
    return o;
  }

  function showAsk(o, keys) {
    $("approve").hidden = false;
    $("a-p").textContent = o.p;
    $("a-pn").textContent = o.pn ? "(" + o.pn + ")" : "";
    $("a-r").textContent = o.r;
    $("a-m").textContent = o.m;
    $("a-mn").textContent = o.mn ? "(" + o.mn + ")" : "";
    $("a-k").textContent = o.k;
    $("a-n").textContent = String(o.n);
    $("a-t").textContent = new Date(o.t * 1000).toLocaleString();
    var now = Date.now() / 1000, bad = $("a-bad"), go = $("a-go");
    var warn = [];
    if (o.t < now - TTL || o.t > now + 600) {
      say(bad, "This request is more than a day old (or from the future). Start again from the project's page on your hub.");
      go.disabled = true;
      return;
    }
    if (o.n > MAXN) {
      say(bad, "This link's number is wrong - it may not come from your hub. Do nothing and tell the PM.");
      go.disabled = true;
      return;
    }
    if (!keys) {
      say(bad, "approver-key.json isn't in this repository yet (or isn't right): make the approval passkey below first.");
      go.disabled = true;
      return;
    }
    if (o.r.split("/")[0].toLowerCase() === host.split(".")[0]) {
      warn.push("The repository is in the approval organization itself. The machine takes only repositories on the " +
                "GitHub account it is signed in with.");
    }
    say($("a-warn"), warn.join(" "));
    go.addEventListener("click", function () {
      go.disabled = true;
      say(bad, "");
      challenge(o).then(function (ch) {
        return assertWith(keys, ch);
      }).then(function (a) {
        var answer = { v: 2, machine: o.m, key: o.k, project: o.p, repo: o.r, n: o.n, t: o.t, a: a };
        var url = keys.hub + BACK + "#a=" + b64u(enc.encode(JSON.stringify(answer)));
        $("a-back").href = url;
        $("a-done").hidden = false;
        location.assign(url);
      }).catch(function (e) {
        go.disabled = false;
        say(bad, e && e.message && e.message.indexOf("approval passkey") >= 0 ? e.message :
            "Not approved (the passkey was cancelled or didn't answer). Nothing was sent.");
      });
    });
  }

  // ---------------------------------------------------------------- 2. make the approval passkey
  function setup(keys) {
    if (keys) {
      say($("s-have"), "This repository already has approver-key.json with " + keys.keys.length + " key(s)." +
          (keys.keys.length < 2 ? " Make the second one now on your OTHER device (a security key or a second phone or " +
           "computer): machines need two at first set-up." : " Making another adds it; a machine trusts it only after " +
           "you run its approver step there."));
      $("s-hub").value = keys.hub;
    }
    $("s-go").addEventListener("click", function () {
      var bad = $("s-bad"), hub = String($("s-hub").value || "").trim().replace(/\/+$/, "");
      say(bad, "");
      if (!/^https:\/\/[a-z0-9.-]{1,253}(:[0-9]{1,5})?$/.test(hub)) {
        say(bad, "Type your hub's address, starting with https:// (nothing after the name).");
        return;
      }
      var uid = new Uint8Array(16), ch = new Uint8Array(32);
      crypto.getRandomValues(uid);
      crypto.getRandomValues(ch);
      $("s-go").disabled = true;
      navigator.credentials.create({ publicKey: {
        rp: { id: host, name: "HomeHub approvals" },
        user: { id: uid, name: "HomeHub approvals", displayName: "HomeHub approvals" },
        challenge: ch, timeout: 120000, attestation: "none",
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        excludeCredentials: (keys ? keys.keys : []).map(function (x) { return { type: "public-key", id: unb64u(x.id) }; })
      } }).then(function (cred) {
        var pin = pinFrom(cred.rawId, cred.response.attestationObject);
        var list = (keys ? keys.keys : []).concat([pin]);
        var file = { v: 1, rp: host, origin: location.origin, hub: hub, keys: list };
        $("s-json").value = JSON.stringify(file, null, 1) + "\n";
        return fingerprint(pin);
      }).then(function (fp) {
        $("s-fp").textContent = fp;
        $("s-out").hidden = false;
        $("s-go").disabled = false;
      }).catch(function () {
        $("s-go").disabled = false;
        say(bad, "No passkey was made (cancelled, or this device can't make one with a fingerprint, face or PIN).");
      });
    });
  }

  // a line box: select all on tap; its Copy button copies it (phones)
  function copyable(boxId, btnId) {
    var box = $(boxId), btn = $(btnId);
    box.addEventListener("focus", function () { box.select(); });
    box.addEventListener("click", function () { box.select(); });
    btn.addEventListener("click", function () {
      var done = function () { btn.textContent = "Copied"; setTimeout(function () { btn.textContent = "Copy"; }, 2000); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(box.value).then(done, function () { box.select(); });
      } else { box.select(); }
    });
  }

  // ---------------------------------------------------------------- 3. set up a machine (the line comes from HERE)
  var CODE = /^([a-z0-9][a-z0-9-]{0,39})\.([A-Za-z0-9_-]{20,100})$/;
  function machineSetup(keys, helper) {
    var bad = $("m-bad"), box = $("m-code");
    copyable("m-unix", "m-copy-unix");
    copyable("m-win", "m-copy-win");
    $("m-go").addEventListener("click", function () {
      say(bad, "");
      $("m-out").hidden = true;
      var c = CODE.exec(String(box.value || "").trim());
      if (!c) { say(bad, "Paste the set-up code from your hub (My Stuff -> Projects -> the machine -> Set it up)."); return; }
      if (!keys) { say(bad, "approver-key.json isn't in this repository yet (or isn't right): make the approval passkeys first."); return; }
      if (keys.keys.length < 2) { say(bad, "Make your second approval passkey first: a machine pins two at set-up."); return; }
      if (!helper) { say(bad, HELPER + " isn't in this repository (or names no version): upload it first."); return; }
      if (!/^\/(?:[A-Za-z0-9._-]{1,100}\/)?(?:[A-Za-z0-9._-]{1,100})?$/.test(location.pathname)) {
        say(bad, "Open this page at its plain address (https://<org>.github.io/<repository>/).");
        return;
      }
      Promise.all(keys.keys.map(fingerprint)).then(function (fps) {
        var url = location.origin + location.pathname.replace(/[^/]*$/, "") + HELPER;
        // each argument in single quotes: PowerShell would read the comma in --keys as an array (review)
        var args = "enrol '--hub=" + keys.hub + "' '--machine=" + c[1] + "' '--approver=" + SRC + "' '--keys=" +
          fps.join(",") + "'";
        var check = "import hashlib,sys; sys.exit(0 if hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest() == '" +
          helper.sha + "' else 'Hash mismatch: the helper was NOT run.')";
        $("m-unix").value = "(T='" + c[2] + "'; d=\"$(mktemp -d)\" && curl -fsS -o \"$d/" + HELPER + "\" '" + url +
          "' && python3 -c \"" + check + "\" \"$d/" + HELPER + "\" && HOMEHUB_SETUP_TOKEN=\"$T\" python3 \"$d/" + HELPER +
          "\" " + args + ")";
        $("m-win").value = "$t = '" + c[2] + "'; $d = Join-Path $env:TEMP (\"hh-\" + [guid]::NewGuid()); " +
          "New-Item -ItemType Directory $d | Out-Null; $f = Join-Path $d \"" + HELPER + "\"; " +
          "Invoke-WebRequest -UseBasicParsing -Uri '" + url + "' -OutFile $f; " +
          "if ((Get-FileHash -Algorithm SHA256 $f).Hash -eq '" + helper.sha + "') { $env:HOMEHUB_SETUP_TOKEN = $t; " +
          "python $f " + args + "; Remove-Item Env:HOMEHUB_SETUP_TOKEN } else { throw 'Hash mismatch: the helper was NOT run.' }";
        $("m-sha").textContent = helper.sha;
        $("m-ver").textContent = String(helper.version) + " (" + helper.date + ")";
        $("m-fps").textContent = fps.join("  ");
        $("m-out").hidden = false;
      });
    });
  }

  // ---------------------------------------------------------------- 4. a signed helper update (one tap)
  // which commit of THIS repository the helper file came from + a compare link to the previous helper commit, so the
  // owner sees what changed before he taps (GitHub's public API, no token; the hub plays no part)
  function helperCommits() {
    var api = "https://api.github.com/repos/" + SRC + "/commits?path=" + HELPER + "&per_page=2";
    fetch(api, { cache: "no-store", credentials: "omit", headers: { Accept: "application/vnd.github+json" } })
      .then(function (r) { return r.ok ? r.json() : null; }).then(function (rows) {
        var hexs = (Array.isArray(rows) ? rows : []).map(function (x) { return x && x.sha; })
          .filter(function (x) { return typeof x === "string" && /^[0-9a-f]{40}$/.test(x); });
        if (!hexs.length) { $("u-commit").textContent = "(GitHub didn't say)"; return; }
        $("u-commit").textContent = hexs[0].slice(0, 12);
        // the commit's message (text only): the publisher writes "helper from HomeHub <sha>" there = the source commit
        var msg = rows[0] && rows[0].commit && typeof rows[0].commit.message === "string" ? rows[0].commit.message : "";
        $("u-msg").textContent = msg.split("\n")[0].slice(0, 200) || "(no message)";
        var a = $("u-compare");
        a.href = "https://github.com/" + SRC + (hexs[1] ? "/compare/" + hexs[1] + "..." + hexs[0] : "/commit/" + hexs[0]);
        a.textContent = hexs[1] ? "See what changed since the previous helper (" + hexs[1].slice(0, 12) + ")" :
          "See this commit (the first helper here)";
        a.hidden = false;
      }).catch(function () { $("u-commit").textContent = "(GitHub didn't answer)"; });
  }

  function helperUpdate(keys, helper) {
    var bad = $("u-bad"), go = $("u-go");
    if (!helper) { say(bad, HELPER + " isn't in this repository (or names no version): upload the new one first."); go.disabled = true; return; }
    $("u-ver").textContent = String(helper.version) + " (" + helper.date + ")";
    $("u-sha").textContent = helper.sha;
    helperCommits();
    if (!keys) { say(bad, "approver-key.json isn't in this repository yet: make the approval passkeys first."); go.disabled = true; return; }
    go.addEventListener("click", function () {
      go.disabled = true;
      say(bad, "");
      var n = Date.now(), u = { sha: helper.sha, version: helper.version, t: Math.floor(n / 1000), n: n };
      updateChallenge(u).then(function (ch) { return assertWith(keys, ch); }).then(function (a) {
        var answer = { u: 1, sha: u.sha, version: u.version, t: u.t, n: u.n, a: a };
        var url = keys.hub + BACK + "#u=" + b64u(enc.encode(JSON.stringify(answer)));
        $("u-back").href = url;
        $("u-done").hidden = false;
        location.assign(url);
      }).catch(function (e) {
        go.disabled = false;
        say(bad, e && e.message && e.message.indexOf("approval passkey") >= 0 ? e.message :
            "Not approved (the passkey was cancelled or didn't answer). Nothing was sent.");
      });
    });
  }

  // ---------------------------------------------------------------- start
  function start() {
    if (testCopy) { $("test").hidden = false; }
    if (!onPages && !testCopy) {
      $("wrongsite").hidden = false;
      $("s-go").disabled = true;
      return;
    }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      $("nopk").hidden = false;
      $("s-go").disabled = true;
    }
    // the hub never links to "Set up a machine" (fix round: it must not pick where a set-up goes): the owner opens
    // this page from his own bookmark and pastes the code
    var frag = String(location.hash || "");
    Promise.all([loadKeys(), loadHelper()]).then(function (got) {
      var keys = got[0], helper = got[1];
      var o = asked();
      if (o) {
        showAsk(o, keys);
        if (!window.PublicKeyCredential) { $("a-go").disabled = true; }
      } else if (frag.length > 1) {
        $("broken").hidden = false;   // a fragment that isn't a whole, well-formed request: never silent
      } else {
        $("nothing").hidden = false;
        if (!keys || keys.keys.length < 2) { $("setup").open = true; }
      }
      setup(keys);
      machineSetup(keys, helper);
      helperUpdate(keys, helper);
    });
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", start); } else { start(); }
})();
