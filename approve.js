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
//     ("helper from HomeHub <sha>" by convention) and links to a REVIEW of the change since the previous helper commit
//     (review.js, T-032); after the review one tap signs sha256("homehub-helper-v1\n" + canonical {n, sha, t,
//     version}) for the helper in this repo (sha computed here, and checked against the reviewed commit's file); the
//     hub relays it; each machine checks it and the file itself.
//  5. Review a change (review.js, T-032): #review=1&k=..&r=..&b=..&h=.. - files, packages, diffs, then authorize.
//  6. "Update this computer" (T-050): #upd=1&m=..&mn=..&v=..[&av=..] from the hub's computer row = the helper review
//     of 4 on one short screen (Approve on top, the review folded); m / mn / v / av are only shown, never signed.
// The machine's helper checks everything itself with the keys it pinned at first set-up.
(function () {
  "use strict";
  var CTX = "homehub-approve-v2";
  var UCTX = "homehub-helper-v1";
  var XCTX = "homehub-action-v1";   // T-037: a signed action (homehub/machines.py + the helper: the same bytes)
  // the FIXED menu: action -> its arguments (whole numbers, [low, high]); a new action only comes with a helper update
  var ACTIONS = { "nord-pause": { minutes: [5, 240] }, "nord-resume": {}, "install-list": {}, "helper-update": {},
    "helper-restart": {} };
  var GCTX = "homehub-grant-v1";          // T-040: a standing permission (hub + helper: the same bytes)
  var GRCTX = "homehub-grant-revoke-v1";  // T-040: its revoke
  var GDAYS = [1, 7, 30, 90];   // fix round: 90 days at most
  var REVOKED = "approver-revoked.json";   // beside approver-key.json: the computers read it from GitHub hourly
  var HELPER = "homehub_helper.py";
  var ONBOARD = "onboard.ps1";   // T-033: the Windows onboarding package (this repository only, never the hub)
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
  // T-053 "lives at": the same shape rule as homehub/machines.py + the helper's path_shape_ok (printable ASCII,
  // absolute /... or X:\..., no empty / . / .. part, no trailing separator); the machine checks the rest itself
  function pathOk(p) {
    if (typeof p !== "string" || p.length < 2 || p.length > 240 || !/^[\x20-\x7e]+$/.test(p)) { return false; }
    var parts;
    if (p.charAt(0) === "/") {
      if (p.indexOf("\\") >= 0) { return false; }
      parts = p.slice(1).split("/");
    } else if (/^[A-Za-z]:\\/.test(p)) {
      if (/[:*?"<>|\/]/.test(p.slice(3))) { return false; }
      parts = p.slice(3).split("\\");
    } else { return false; }
    return parts.every(function (x) { return x && x !== "." && x !== ".." && x === x.replace(/[ .]+$/, ""); });
  }
  function challenge(o) {
    var c = { key: o.k, machine: o.m, n: o.n, project: o.p, repo: o.r, t: o.t };
    if (o.at) { c.path = o.at; }   // only when given: without one, exactly the old bytes
    var body = canonical(c);
    return sha256(enc.encode(CTX + "\n" + body));
  }
  function updateChallenge(u) {
    var body = canonical({ n: u.n, sha: u.sha, t: u.t, version: u.version });
    return sha256(enc.encode(UCTX + "\n" + body));
  }
  function actionChallenge(x) {
    var body = canonical({ action: x.action, args: x.args, exp: x.exp, machines: x.machines.slice().sort(), n: x.n, t: x.t });
    return sha256(enc.encode(XCTX + "\n" + body));
  }
  function grantChallenge(g) {
    var body = canonical({ action: g.action, exp: g.exp, machines: g.machines.slice().sort(), max_minutes: g.max_minutes,
      max_per_day: g.max_per_day, max_total: g.max_total, n: g.n, t: g.t });
    return sha256(enc.encode(GCTX + "\n" + body));
  }
  function revokeChallenge(r) {
    var body = canonical({ grant: r.grant, machines: r.machines.slice().sort(), n: r.n, t: r.t });
    return sha256(enc.encode(GRCTX + "\n" + body));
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

  // T-033: onboard.ps1 in THIS repository: its SHA-256 (computed here); null if missing
  function loadOnboard() {
    return fetch(ONBOARD, { cache: "no-store", credentials: "omit" }).then(function (r) {
      return r.ok ? r.arrayBuffer() : null;
    }).then(function (buf) {
      return buf ? sha256(buf).then(function (h) { return { sha: hex(h) }; }) : null;
    }).catch(function () { return null; });
  }
  // the Windows onboarding line (tests/approve_line.py onboard mirrors it): download onboard.ps1, compare the hash
  // computed HERE, only then run it as this user; with a code = first set-up, without = "check this computer"
  function onboardLine(page, ob, helper, code, fps, hub) {
    var run = "powershell -NoProfile -ExecutionPolicy Bypass -File $o -Page '" + page + "' -HelperSha '" + helper.sha + "'";
    if (code) {
      run += " -Hub '" + hub + "' -Machine '" + code[1] + "'";
    }
    run += " -Approver '" + SRC + "' -Keys '" + fps.join(",") + "'";   // the admin copy pins these (fix round)
    if (code) {
      run = "$env:HOMEHUB_SETUP_TOKEN = '" + code[2] + "'; " + run + "; Remove-Item Env:HOMEHUB_SETUP_TOKEN";
    }
    return "$d = Join-Path $env:TEMP (\"hh-\" + [guid]::NewGuid()); New-Item -ItemType Directory $d | Out-Null; " +
      "$o = Join-Path $d \"" + ONBOARD + "\"; Invoke-WebRequest -UseBasicParsing -Uri '" + page + ONBOARD + "' -OutFile $o; " +
      "if ((Get-FileHash -Algorithm SHA256 $o).Hash -eq '" + ob.sha + "') { " + run + " } " +
      "else { throw 'Hash mismatch: onboarding was NOT run.' }";
  }

  function say(el, text) { el.textContent = text; el.hidden = !text; }
  // T-052: a commit id shows 7 characters; the full id is one tap away (the <details> around it: <id>-s = the short)
  function shortId(id, full) { $(id).textContent = full; $(id + "-s").textContent = String(full).slice(0, 7); }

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
    o.mn = String(q.get("mn") || "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 60);
    o.pn = String(q.get("pn") || "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 80);
    return o;
  }

  function showAsk(o, keys) {
    $("approve").hidden = false;
    // ONE plain sentence first (names as the hub gave them: untrusted, shown as text; the ids are under Details)
    $("a-lead").textContent = "You're allowing " + (o.mn || o.m) + " to work on " + (o.pn || o.p) + ".";
    cancelBtn("a-no", keys);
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
      var at = String($("a-at").value || "").trim();
      if (at && !pathOk(at)) {
        say(bad, "\"Lives at\" must be a full path like /srv/hub/src or C:\\Finance (no .., no odd characters, " +
            "no slash at the end). Nothing was signed.");
        return;
      }
      o.at = at;
      go.disabled = true;
      say(bad, "");
      challenge(o).then(function (ch) {
        return assertWith(keys, ch);
      }).then(function (a) {
        var answer = { v: 2, machine: o.m, key: o.k, project: o.p, repo: o.r, n: o.n, t: o.t, a: a };
        if (o.at) { answer.path = o.at; }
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

  // ---------------------------------------------------------------- 1b. a signed action (T-037)
  // #act=1&m=<id>[,<id>...]&mn=<names>: the ids and names come from the hub's link (untrusted: shapes checked, names
  // only shown); the owner picks the action HERE from the fixed menu
  function askedAction(any) {
    var q = new URLSearchParams(String(location.hash || "").replace(/^#/, ""));
    if (q.get("act") !== "1" && !any) { return null; }
    var ms = String(q.get("m") || "").split(",");
    if (!ms.length || ms.length > 10 || !ms.every(function (x) { return SHAPES.m.test(x); }) ||
        new Set(ms).size !== ms.length) { return null; }
    var mn = String(q.get("mn") || "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 200);
    return { machines: ms.sort(), mn: mn };
  }

  // "No, cancel" = back to the hub's Projects page (nothing was signed); only when the hub's address is known
  function cancelBtn(id, keys) {
    var b = $(id);
    if (!keys) { b.hidden = true; return; }
    b.addEventListener("click", function () { location.assign(keys.hub + "/home/mystuff/projects"); });
  }

  function showAction(x, keys) {
    $("act").hidden = false;
    cancelBtn("x-no", keys);
    $("x-count").textContent = x.machines.length === 1 ? "1 computer" : x.machines.length + " computers";
    x.machines.forEach(function (id) { var li = document.createElement("li"); li.textContent = id; $("x-m").appendChild(li); });
    $("x-mn").textContent = x.mn || "(none)";
    var sel = $("x-action"), box = $("x-min-box"), bad = $("x-bad"), go = $("x-go");
    var shown = function () { box.hidden = sel.value !== "nord-pause"; };
    sel.addEventListener("change", shown);
    shown();
    if (!keys) {
      say(bad, "approver-key.json isn't in this repository yet (or isn't right): make the approval passkeys first.");
      go.disabled = true;
      return;
    }
    go.addEventListener("click", function () {
      say(bad, "");
      var action = sel.value;
      if (!Object.prototype.hasOwnProperty.call(ACTIONS, action)) { say(bad, "Pick an action from the list."); return; }
      var args = {};
      if (action === "nord-pause") {
        var mins = Number($("x-min").value);
        var lim = ACTIONS[action].minutes;
        if (!Number.isInteger(mins) || mins < lim[0] || mins > lim[1]) { say(bad, "Minutes: a whole number from 5 to 240."); return; }
        args.minutes = mins;
      }
      var valid = Number($("x-valid").value);
      if ([15, 60, 1440].indexOf(valid) < 0) { valid = 15; }
      var n = Date.now(), t = Math.floor(n / 1000);
      var req = { machines: x.machines, action: action, args: args, n: n, t: t, exp: t + valid * 60 };
      go.disabled = true;
      actionChallenge(req).then(function (ch) { return assertWith(keys, ch); }).then(function (a) {
        var answer = { x: 1, machines: req.machines, action: req.action, args: req.args, n: req.n, t: req.t,
          exp: req.exp, a: a };
        $("x-done").hidden = false;
        location.assign(keys.hub + BACK + "#x=" + b64u(enc.encode(JSON.stringify(answer))));
      }).catch(function (e) {
        go.disabled = false;
        say(bad, e && e.message && e.message.indexOf("approval passkey") >= 0 ? e.message :
            "Not signed (the passkey was cancelled or didn't answer). Nothing was sent.");
      });
    });
  }

  // ---------------------------------------------------------------- 1c. a standing permission (T-040)
  // #grant=1&m=<ids>&mn=<names>: "the hub may pause NordVPN on these computers" - the owner picks the limits HERE;
  // #grevoke=1&g=<n>&m=<ids>: sign the revoke of exactly that permission
  function askedGrant() {
    var q = new URLSearchParams(String(location.hash || "").replace(/^#/, ""));
    var x = q.get("grant") === "1" ? askedAction(true) : null;
    if (q.get("grevoke") === "1") {
      x = askedAction(true);
      var g = String(q.get("g") || "");
      if (!x || !SHAPES.n.test(g) || !Number.isSafeInteger(Number(g))) { return null; }
      x.revoke = Number(g);
      // what it allowed, as the hub says (untrusted: whole numbers only, shown as text)
      x.info = ["mm", "k", "tot", "exp"].map(function (k) { var v = String(q.get(k) || ""); return /^[0-9]{1,12}$/.test(v) ? Number(v) : null; });
    }
    return x;
  }

  function showGrant(x, keys) {
    var rv = x.revoke !== undefined;
    $(rv ? "grv" : "grant").hidden = false;
    var pre = rv ? "v-" : "g-";
    cancelBtn(pre + "no", keys);
    x.machines.forEach(function (id) { var li = document.createElement("li"); li.textContent = id; $(pre + "m").appendChild(li); });
    $(pre + "mn").textContent = x.mn || "(none)";
    if (rv) {
      $("v-g").textContent = String(x.revoke);
      var i = x.info;
      $("v-what").textContent = i[0] !== null && i[1] !== null ? "Pause NordVPN up to " + i[0] + " min, " + i[1] +
        " times and " + (i[2] || "?") + " minutes in all per 24 hours" +
        (i[3] ? ", until " + new Date(i[3] * 1000).toLocaleString() : "") : "(the hub didn't say)";
      $("v-file").value = JSON.stringify({ v: 1, revoked: [x.revoke] });
      $("v-fname").textContent = REVOKED;
    }
    var bad = $(pre + "bad"), go = $(pre + "go");
    if (!keys) {
      say(bad, "approver-key.json isn't in this repository yet (or isn't right): make the approval passkeys first.");
      go.disabled = true;
      return;
    }
    go.addEventListener("click", function () {
      say(bad, "");
      var n = Date.now(), t = Math.floor(n / 1000), req, ch, frag;
      if (rv) {
        req = { machines: x.machines, grant: x.revoke, n: n, t: t };
        ch = revokeChallenge(req);
        frag = function (a) { return "#v=" + b64u(enc.encode(JSON.stringify({ v: 1, machines: req.machines,
          grant: req.grant, n: req.n, t: req.t, a: a }))); };
      } else {
        var mm = Number($("g-min").value), k = Number($("g-day").value), days = Number($("g-valid").value);
        var tot = Number($("g-tot").value);
        if (!Number.isInteger(mm) || mm < 5 || mm > 240) { say(bad, "Minutes: a whole number from 5 to 240."); return; }
        if (!Number.isInteger(k) || k < 1 || k > 24) { say(bad, "Times in 24 hours: a whole number from 1 to 24."); return; }
        if (!Number.isInteger(tot) || tot < 5 || tot > 480 || tot < mm) {
          say(bad, "Minutes in all per 24 hours: a whole number from 5 to 480, at least the longest pause."); return;
        }
        if (GDAYS.indexOf(days) < 0) { days = 7; }
        req = { machines: x.machines, action: "nord-pause", max_minutes: mm, max_per_day: k, max_total: tot, n: n, t: t,
          exp: t + days * 86400 };
        ch = grantChallenge(req);
        frag = function (a) { return "#g=" + b64u(enc.encode(JSON.stringify({ g: 1, machines: req.machines,
          action: req.action, max_minutes: req.max_minutes, max_per_day: req.max_per_day, max_total: req.max_total,
          n: req.n, t: req.t,
          exp: req.exp, a: a }))); };
      }
      go.disabled = true;
      ch.then(function (c) { return assertWith(keys, c); }).then(function (a) {
        $(pre + "done").hidden = false;
        location.assign(keys.hub + BACK + frag(a));
      }).catch(function (e) {
        go.disabled = false;
        say(bad, e && e.message && e.message.indexOf("approval passkey") >= 0 ? e.message :
            "Not signed (the passkey was cancelled or didn't answer). Nothing was sent.");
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
        var file = { v: 1, rp: host, origin: location.origin, hub: hub, keys: list };   // revokes: approver-revoked.json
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
  function machineSetup(keys, helper, ob) {
    var bad = $("m-bad"), box = $("m-code");
    copyable("m-unix", "m-copy-unix");
    copyable("m-win", "m-copy-win");
    copyable("m-onb", "m-copy-onb");
    copyable("m-chk", "m-copy-chk");
    var page = location.origin + location.pathname.replace(/[^/]*$/, "");
    // T-052 (owner 2026-12-20: "A drop down for selecting the operating system. Changing the whole page contents to
    // match."): the choice swaps every [data-os] part of the set-up; remembered on this device; else this device's OS
    var os = $("m-os"), OSES = ["windows", "linux", "mac", "winhelper"];
    var showOs = function () {
      Array.prototype.forEach.call(document.querySelectorAll("#machine [data-os]"), function (e) {
        e.hidden = e.getAttribute("data-os").split(" ").indexOf(os.value) < 0;
      });
      // no onboarding package in this repository: Windows falls back to the helper alone (as before)
      $("m-onb-box").hidden = os.value !== "windows" || !ob;
      $("m-win-box").hidden = !(os.value === "winhelper" || (os.value === "windows" && !ob));
    };
    var saved = "";
    try { saved = String(window.localStorage.getItem("hh-os") || ""); } catch (e) { saved = ""; }
    if (OSES.indexOf(saved) < 0) {
      var ua = String(navigator.userAgent || "") + " " + String(navigator.platform || "");
      saved = /Win/.test(ua) ? "windows" : /Mac|iPhone|iPad/.test(ua) ? "mac" : /Linux|X11|CrOS|Android/.test(ua) ? "linux" : "windows";
    }
    os.value = saved;
    os.addEventListener("change", function () {
      try { window.localStorage.setItem("hh-os", os.value); } catch (e) { /* a private window: not remembered */ }
      showOs();
    });
    showOs();
    $("m-check").addEventListener("click", function () {   // T-033: no code = check a Windows computer again
      var bad = $("c-bad");
      say(bad, "");
      if (!ob || !helper) { say(bad, ONBOARD + " or " + HELPER + " isn't in this repository: upload both first."); return; }
      if (!keys || keys.keys.length < 2) { say(bad, "approver-key.json needs your two approval passkeys first."); return; }
      if (!/^\/(?:[A-Za-z0-9._-]{1,100}\/)?(?:[A-Za-z0-9._-]{1,100})?$/.test(location.pathname)) {
        say(bad, "Open this page at its plain address (https://<org>.github.io/<repository>/).");
        return;
      }
      Promise.all(keys.keys.map(fingerprint)).then(function (fps) {
        $("m-chk").value = onboardLine(page, ob, helper, null, fps, "");
        $("m-chk-out").hidden = false;
      });
    });
    $("m-go").addEventListener("click", function () {
      say(bad, "");
      $("m-out").hidden = true;
      $("m-other").hidden = true;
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
        $("m-onb").value = ob ? onboardLine(page, ob, helper, c, fps, keys.hub) : "";
        $("m-onb-box").hidden = !ob;
        $("m-sha").textContent = helper.sha;
        $("m-ver").textContent = String(helper.version) + " (" + helper.date + ")";
        $("m-fps").textContent = fps.join("  ");
        $("m-out").hidden = false;
        $("m-other").hidden = false;
        showOs();
      });
    });
  }

  // ---------------------------------------------------------------- 4. a signed helper update (review first, T-032)
  // which commit of THIS repository the helper file came from + its message; the owner REVIEWS the change from the
  // previous helper commit (review.js: files, diffs, jumps) and authorizes there (GitHub's public API, no token)
  // the newest two commits of the helper in THIS repository (GitHub's public API, no token)
  function newestHelper() {
    var api = "https://api.github.com/repos/" + SRC + "/commits?path=" + HELPER + "&per_page=2";
    return fetch(api, { cache: "no-store", credentials: "omit", headers: { Accept: "application/vnd.github+json" } })
      .then(function (r) { return r.ok ? r.json() : null; });
  }
  function helperCommits(helper) {
    newestHelper().then(function (rows) {
        rows = Array.isArray(rows) ? rows : [];
        var hexs = rows.map(function (x) { return x && x.sha; })
          .filter(function (x) { return typeof x === "string" && /^[0-9a-f]{40}$/.test(x); });
        if (!hexs.length) { $("u-commit-s").textContent = $("u-commit").textContent = "(GitHub didn't say)"; return; }
        shortId("u-commit", hexs[0]);
        // the commit's message (text only): the publisher writes "helper from HomeHub <sha>" there = the source commit
        var msg = rows[0] && rows[0].commit && typeof rows[0].commit.message === "string" ? rows[0].commit.message : "";
        $("u-msg").textContent = msg.split("\n")[0].slice(0, 200) || "(no message)";
        // the change to review: from the previous helper commit (or, for the first helper here, its parent)
        var par = rows[0] && Array.isArray(rows[0].parents) && rows[0].parents[0] ? rows[0].parents[0].sha : "";
        var base = hexs[1] || (typeof par === "string" && /^[0-9a-f]{40}$/.test(par) ? par : "");
        if (!base || !helper) { return; }
        var go = $("u-review");
        go.href = window.HHReview.link(SRC, base, hexs[0], "helper");
        go.hidden = false;
        $("u-bar").hidden = false;
      }).catch(function () { $("u-commit-s").textContent = $("u-commit").textContent = "(GitHub didn't answer)"; });
  }

  function helperUpdate(keys, helper) {
    var bad = $("u-bad");
    if (!helper) { say(bad, HELPER + " isn't in this repository (or names no version): upload the new one first."); return; }
    $("u-ver").textContent = String(helper.version) + " (" + helper.date + ")";
    $("u-sha").textContent = helper.sha;
    helperCommits(helper);
    if (!keys) { say(bad, "approver-key.json isn't in this repository yet: make the approval passkeys first."); }
  }

  // ---------------------------------------------------------------- 4b. "Update this computer" (T-050)
  // #upd=1&m=<id>&mn=<name>&v=<its version>[&av=<its admin part's version>] from a computer's row on the hub. Every
  // value is UNTRUSTED: shapes checked, shown only (the name, the versions); nothing from it is signed. The page asks
  // GitHub ITSELF for the newest helper commit and runs the SAME helper review (review.js: every check, the same
  // T-028 signature) on one short screen.
  function askedUpdate() {
    var q = new URLSearchParams(String(location.hash || "").replace(/^#/, ""));
    if (q.get("upd") !== "1") { return null; }
    var m = q.get("m");
    if (m === null || q.getAll("m").length !== 1 || !SHAPES.m.test(m)) { return false; }
    var ver = function (k) { var x = q.get(k); return x !== null && /^[0-9]{1,6}$/.test(x) ? Number(x) : null; };
    var mn = String(q.get("mn") || "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 60);
    return { m: m, mn: mn, v: ver("v"), av: ver("av") };
  }

  function showUpdate(u, cx) {
    var fail = function (m) { window.HHReview.start(cx, { o: null, upd: u, fail: m }); };
    if (!cx.helper) { fail(HELPER + " isn't in this repository (or names no version): nothing to update to yet."); return; }
    newestHelper().then(function (rows) {
        rows = Array.isArray(rows) ? rows : [];
        var hexs = rows.map(function (x) { return x && x.sha; })
          .filter(function (x) { return typeof x === "string" && /^[0-9a-f]{40}$/.test(x); });
        var par = rows[0] && Array.isArray(rows[0].parents) && rows[0].parents[0] ? rows[0].parents[0].sha : "";
        var base = hexs[1] || (typeof par === "string" && /^[0-9a-f]{40}$/.test(par) ? par : "");
        if (!hexs.length || !base || base === hexs[0]) { fail("GitHub didn't name the newest version. Try again later."); return; }
        window.HHReview.start(cx, { o: { repo: SRC, base: base, head: hexs[0], kind: "helper" }, upd: u });
      }).catch(function () { fail("GitHub couldn't be reached. Try again later."); });
  }

  // the T-028 helper update signature, unchanged (machines with helper 3 check exactly this): one tap signs
  // sha256("homehub-helper-v1\n" + canonical {n, sha, t, version}); called by review.js after the review
  function signUpdate(keys, helper) {
    var n = Date.now(), u = { sha: helper.sha, version: helper.version, t: Math.floor(n / 1000), n: n };
    return updateChallenge(u).then(function (ch) { return assertWith(keys, ch); }).then(function (a) {
      var answer = { u: 1, sha: u.sha, version: u.version, t: u.t, n: u.n, a: a };
      backTo(keys, "#u=" + b64u(enc.encode(JSON.stringify(answer))));
    });
  }

  // back to the hub named in approver-key.json (never one from the address), the answer in the fragment
  function backTo(keys, frag) {
    var url = keys.hub + BACK + frag;
    $("rv-hub").href = url;
    $("rv-done").hidden = false;
    location.assign(url);
  }

  // T-075: "page files from HomeHub <sha>, <time>": homehub-sync.json is written by the sync workflow in THIS repo
  // ({sha, prev, t}); shown as text only, shapes checked, the link is built from a FIXED github.com address + the
  // checked hex. Display only: nothing here is signed, and a missing / odd file shows nothing.
  function showSynced() {
    return fetch("homehub-sync.json", { cache: "no-store", credentials: "omit" }).then(function (r) {
      return r.ok ? r.json() : null;
    }).then(function (d) {
      var hex40 = /^[0-9a-f]{7,40}$/;
      if (!d || typeof d.sha !== "string" || !hex40.test(d.sha) || typeof d.t !== "number" || !(d.t > 1e9 && d.t < 4e9)) { return; }
      $("sy-sha").textContent = d.sha.slice(0, 7);
      $("sy-t").textContent = new Date(d.t * 1000).toLocaleString();
      var base = "https://github.com/tglaesmann/HomeHub/";
      $("sy-cmp").href = (typeof d.prev === "string" && hex40.test(d.prev) && d.prev !== d.sha)
        ? base + "compare/" + d.prev + "..." + d.sha : base + "commit/" + d.sha;
      $("synced").hidden = false;
    }).catch(function () {});
  }

  // ---------------------------------------------------------------- start
  function start() {
    if (testCopy) { $("test").hidden = false; }
    showSynced();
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
    // a review link opened from this page (Update the helper -> Review) changes only the fragment: start afresh
    window.addEventListener("hashchange", function () { location.reload(); });
    Promise.all([loadKeys(), loadHelper(), loadOnboard()]).then(function (got) {
      var keys = got[0], helper = got[1], ob = got[2];
      var o = asked(), x = askedAction(), g = askedGrant(), u = askedUpdate();
      var cx = { keys: keys, helper: helper, SRC: SRC, HELPER: HELPER, canonical: canonical,
          sha256: sha256, hex: hex, enc: enc, b64u: b64u, assertWith: assertWith,
          back: function (f) { backTo(keys, f); }, signUpdate: function (h) { return signUpdate(keys, h); } };
      if (u === false) {
        $("broken").hidden = false;   // an update link that isn't whole: never silent
      } else if (u && window.HHReview) {   // T-050: "Update this computer" from the hub - one short screen
        showUpdate(u, cx);
        if (!window.PublicKeyCredential) { $("rv-go").disabled = true; }
      } else if (g) {   // T-040: a standing permission (or its revoke)
        showGrant(g, keys);
        if (!window.PublicKeyCredential) { $(g.revoke !== undefined ? "v-go" : "g-go").disabled = true; }
      } else if (x) {   // T-037: a signed action from the fixed menu
        showAction(x, keys);
        if (!window.PublicKeyCredential) { $("x-go").disabled = true; }
      } else if (window.HHReview && window.HHReview.isReview(frag)) {   // T-032: review a change, then authorize it
        window.HHReview.start(cx);
        if (!window.PublicKeyCredential) { $("rv-go").disabled = true; }
      } else if (o) {
        showAsk(o, keys);
        if (!window.PublicKeyCredential) { $("a-go").disabled = true; }
      } else if (frag.length > 1) {
        $("broken").hidden = false;   // a fragment that isn't a whole, well-formed request: never silent
      } else {
        // T-052: one view at a time (?show=...); a form, a command or a button gets its own view, never a fold
        var VIEWS = { machine: "machine", check: "check", update: "update", keys: "setup", about: "about" };
        var want = new URLSearchParams(location.search).get("show") || "";
        if (Object.prototype.hasOwnProperty.call(VIEWS, want)) {
          $(VIEWS[want]).hidden = false;
        } else {
          $("nothing").hidden = false;
          if (!keys || keys.keys.length < 2) { $("setup").hidden = false; }   // the first step, right there
        }
      }
      setup(keys);
      machineSetup(keys, helper, ob);
      helperUpdate(keys, helper);
    });
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", start); } else { start(); }
})();
