// HomeHub approvals: REVIEW a change before authorizing it (T-032, owner 2026-12-19: "a link or preview for every
// package where I can easily see the files, packages, edits listed out and click on each one to open the contents and
// diffs. With jumps to changes. Then when I'm satisfied ... I can authorize.").
// The link carries #review=1&k=<kind>&r=<owner/repo>&b=<base sha>&h=<head sha> - UNTRUSTED: shapes checked, shown as
// text. Everything shown comes from GitHub (api.github.com compare + contents, no token), never from the hub. Text from
// GitHub (file names, diffs, contents, commit messages, package fields) goes in with textContent only; links only for
// https addresses, set as properties. Big things are cut (limits below) with an "open on GitHub" link instead.
// Authorize (approve.js gives the signing): kind "list" = the approval passkey over sha256("homehub-review-v1\n" +
// canonical {base, head, kind, n, repo, t}) - the exact head commit; kind "helper" = the T-028 helper update signature
// (sha256 of the helper file AT THAT HEAD COMMIT, checked here against GitHub and this site's copy).
// window.HHReview: the pure parts are exposed for tests (tests/test_review_page_browser.py).
(function () {
  "use strict";
  var API = "https://api.github.com";
  var RCTX = "homehub-review-v2";   // v2 (T-033 fix round 2): the list's path + the SHA-256 of its bytes at head are signed too
  var LIMIT = { patch: 200 * 1024, patchLines: 5000, file: 1024 * 1024, fileLines: 20000, list: 256 * 1024,
                packages: 500, commits: 50, files: 300 };
  var SHAPE = { r: /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/, b: /^[0-9a-f]{40}$/,
                h: /^[0-9a-f]{40}$/, k: /^(?:helper|list)$/ };
  var KINDS = { helper: "Update of the HomeHub program on your computers", list: "Install list (what a computer installs)" };
  var SOURCES = ["winget", "pip", "pipx", "npm", "apt", "brew", "scoop", "choco", "other"];
  var LISTNAME = "install-list.json";
  var CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;
  // in diffs and files: characters that can hide or reorder code ("Trojan Source") are SHOWN, never applied
  var HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\u115f\u1160\u180e\u3164\uffa0]/g;
  var CONTROL1 = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;

  // ---------------------------------------------------------------- pure parts
  // the review link -> {repo, base, head, kind} or null (anything off = null: never a half-read link)
  function parseLink(hash) {
    var q = new URLSearchParams(String(hash || "").replace(/^#/, ""));
    if (q.get("review") !== "1") { return null; }
    var o = {};
    for (var k in SHAPE) {
      var v = q.get(k);
      if (v === null || q.getAll(k).length !== 1 || !SHAPE[k].test(v)) { return null; }
      o[k] = v;
    }
    var name = o.r.split("/")[1];
    if (name === "." || name === ".." || /\.git$/i.test(name) || o.b === o.h) { return null; }
    return { repo: o.r, base: o.b, head: o.h, kind: o.k };
  }
  function isReview(hash) { return new URLSearchParams(String(hash || "").replace(/^#/, "")).get("review") !== null; }
  function link(repo, base, head, kind) {
    return "#review=1&k=" + kind + "&r=" + repo + "&b=" + base + "&h=" + head;
  }
  // untrusted text for display: control + direction characters out, cut short
  function clean(s, max) { return String(s === undefined || s === null ? "" : s).replace(CONTROL, "").slice(0, max || 300); }
  // a path for a URL: each part encoded (a hostile name can't add a query, a fragment or another folder); a path
  // with an empty, "." or ".." part = "" (never fetched: the browser would resolve it to another address)
  function encPath(p) {
    var parts = String(p).split("/");
    if (parts.some(function (x) { return x === "" || x === "." || x === ".."; })) { return ""; }
    return parts.map(encodeURIComponent).join("/");
  }
  // a line of a diff or file for display: hidden / direction characters as visible markers -> {s, hid}
  function visible(s) {
    var hid = false;
    var out = String(s).replace(HIDDEN, function (c) {
      hid = true;
      return "\u27ea U+" + ("000" + c.charCodeAt(0).toString(16).toUpperCase()).slice(-4) + " \u27eb";
    });
    return { s: out, hid: hid };
  }
  // an address from a list: https only, no user:password, no spaces; "" otherwise
  function safeUrl(u) {
    if (typeof u !== "string" || u.length > 300 || /[\s<>"'\\]/.test(u) || CONTROL1.test(u)) { return ""; }
    try {
      var x = new URL(u);
      if (x.protocol !== "https:" || x.username || x.password || !x.hostname || x.hostname.indexOf(".") < 0) { return ""; }
      return x.href;
    } catch (e) { return ""; }
  }

  // a unified diff ("patch" from the compare API) -> lines {t: hunk|add|del|ctx|note, s: text, o: old no, n: new no}
  function parsePatch(patch) {
    var out = [], o = 0, n = 0, rows = String(patch || "").split("\n");
    for (var i = 0; i < rows.length; i++) {
      var s = rows[i], c = s.charAt(0), m;
      if (c === "@" && (m = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(s))) {
        o = Number(m[1]); n = Number(m[2]);
        out.push({ t: "hunk", s: s });
      } else if (c === "+") { out.push({ t: "add", s: s.slice(1), n: n++ }); }
      else if (c === "-") { out.push({ t: "del", s: s.slice(1), o: o++ }); }
      else if (c === "\\") { out.push({ t: "note", s: s }); }
      else if (s === "" && i === rows.length - 1) { /* the patch's last newline */ }
      else { out.push({ t: "ctx", s: s.slice(1), o: o++, n: n++ }); }
    }
    return out;
  }
  // the first line of each run of changed lines (what "next / previous change" jumps between)
  function changeStarts(lines, isChange) {
    var at = [], prev = false;
    for (var i = 0; i < lines.length; i++) {
      var c = isChange(lines[i]);
      if (c && !prev) { at.push(i); }
      prev = c;
    }
    return at;
  }
  // new-side line numbers the patch added (the whole-file view marks them)
  function addedLines(lines) {
    var s = {};
    lines.forEach(function (x) { if (x.t === "add") { s[x.n] = true; } });
    return s;
  }

  // install-list.json (draft schema v1, docs/rules/projects.md "Install lists"):
  // {"v": 1, "packages": [{"id", "source", "version", "admin": bool, "url"}]} -> {ok, packages, error}
  var PID = /^@?[A-Za-z0-9][A-Za-z0-9._+-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9._+-]{0,99})?$/, PVER = /^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,39}$/;
  var NONASCII = /[^\u0020-\u007e]/;
  function readList(text) {
    var d;
    try { d = JSON.parse(text); } catch (e) { return { ok: false, error: "not JSON" }; }
    if (!d || typeof d !== "object" || Array.isArray(d) || d.v !== 1 || !Array.isArray(d.packages)) {
      return { ok: false, error: "not an install list (v 1 with a packages list)" };
    }
    if (d.packages.length > LIMIT.packages) { return { ok: false, error: "more than " + LIMIT.packages + " packages" }; }
    var seen = {}, out = [];
    for (var i = 0; i < d.packages.length; i++) {
      var p = d.packages[i], why = "";
      if (!p || typeof p !== "object" || Array.isArray(p)) { why = "not an object"; }
      else if (Object.keys(p).some(function (k) { return ["id", "source", "version", "admin", "url"].indexOf(k) < 0; })) { why = "an unknown field"; }
      else if (typeof p.id !== "string" || NONASCII.test(p.id)) { why = "its id has non-ASCII letters (could imitate another package)"; }
      else if (!PID.test(p.id)) { why = "its id"; }
      else if (SOURCES.indexOf(p.source) < 0) { why = "its source"; }
      else if (typeof p.version !== "string" || !PVER.test(p.version)) { why = "its version"; }
      else if (typeof p.admin !== "boolean") { why = "admin (true or false)"; }
      else if (typeof p.url !== "string" || NONASCII.test(p.url) || /(^|[./])xn--/i.test(safeUrl(p.url))) { why = "its url has non-ASCII letters (could imitate another website)"; }
      else if (!safeUrl(p.url)) { why = "its url (https only)"; }
      if (why) { return { ok: false, error: "package " + (i + 1) + ": " + why }; }
      var key = p.source + ":" + p.id.toLowerCase();
      if (seen[key]) { return { ok: false, error: "package " + (i + 1) + " is listed twice" }; }
      seen[key] = true;
      out.push({ key: key, id: p.id, source: p.source, version: p.version, admin: p.admin, url: safeUrl(p.url) });
    }
    return { ok: true, packages: out };
  }
  // old list, new list (either may be null = the file isn't there) -> rows {key, change, old, new, what}
  function diffLists(oldP, newP) {
    var a = {}, b = {}, rows = [];
    (oldP || []).forEach(function (p) { a[p.key] = p; });
    (newP || []).forEach(function (p) { b[p.key] = p; });
    Object.keys(a).concat(Object.keys(b).filter(function (k) { return !a[k]; })).sort().forEach(function (k) {
      var o = a[k], n = b[k], what = [];
      if (o && n) {
        ["version", "admin", "url"].forEach(function (f) { if (o[f] !== n[f]) { what.push(f); } });
      }
      rows.push({ key: k, change: !o ? "added" : !n ? "removed" : what.length ? "changed" : "same", old: o || null,
                  "new": n || null, what: what });
    });
    var order = { added: 0, changed: 1, removed: 2, same: 3 };
    return rows.sort(function (x, y) { return order[x.change] - order[y.change] || (x.key < y.key ? -1 : 1); });
  }
  function isList(path) { var p = String(path); return p === LISTNAME || p.slice(-LISTNAME.length - 1) === "/" + LISTNAME; }

  // ---------------------------------------------------------------- GitHub (no token, nothing but api.github.com)
  // GET with a size cap: {status, bytes} (bytes = null when longer than cap), or throws on a network error
  function getCapped(url, cap, accept) {
    return fetch(url, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer",
                        headers: { Accept: accept || "application/vnd.github+json" } }).then(function (r) {
      var limited = r.status === 429 || (r.status === 403 && r.headers.get("X-RateLimit-Remaining") === "0");
      if (!r.ok || !r.body) { return { status: r.status, limited: limited, bytes: null }; }
      var rd = r.body.getReader(), parts = [], got = 0;
      function pump() {
        return rd.read().then(function (x) {
          if (x.done) {
            var all = new Uint8Array(got), at = 0;
            parts.forEach(function (p) { all.set(p, at); at += p.length; });
            return { status: r.status, bytes: all };
          }
          got += x.value.length;
          if (got > cap) { rd.cancel(); return { status: r.status, bytes: null, big: true }; }
          parts.push(x.value);
          return pump();
        });
      }
      return pump();
    });
  }
  function text(bytes) { return new TextDecoder("utf-8").decode(bytes); }
  function raw(repo, path, ref, cap) {
    if (!encPath(path)) { return Promise.resolve({ status: 0, bytes: null }); }
    return getCapped(API + "/repos/" + repo + "/contents/" + encPath(path) + "?ref=" + ref, cap, "application/vnd.github.raw");
  }

  // ---------------------------------------------------------------- the page
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, txt) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (txt !== undefined) { e.textContent = txt; }
    return e;
  }
  function a(href, txt) {   // only https addresses we built or checked
    var x = el("a", "", txt);
    x.href = href;
    x.rel = "noopener noreferrer";
    x.target = "_blank";
    return x;
  }
  function say(e, t) { e.textContent = t; e.hidden = !t; }
  // T-052: a commit id shows 7 characters; the full id stays one tap away (the <details> around it)
  function setId(id, v) { $(id).textContent = v; $(id + "-s").textContent = /^[0-9a-f]{40}$/.test(v) ? v.slice(0, 7) : v; }

  var st = null;   // {o, cx, files, view}

  // T-050 (owner 2026-12-20: the update path was a jumble): a helper update is ONE short screen - what changes in one
  // sentence, ONE Approve, and the whole review (facts, compare link, commits, files, diffs) folded under "Review the
  // code". Only the layout and words move: every check below and the signature stay exactly as they were.
  function helperLayout(cx, upd) {
    var h = cx.helper, v = h ? Number(h.version) : 0;
    var who = upd ? (upd.mn || upd.m) : "";
    $("rv-h2").textContent = (upd ? "Update this computer" : "Update your computers") + (v ? " to version " + v : "");
    var now = upd && upd.v !== null ? " " + who + " runs version " + upd.v +
      (upd.av !== null ? " (its admin part: version " + upd.av + ")" : "") + " now." : "";
    $("rv-upd-what").textContent = (v ? "Version " + v : "A new version") + " of the HomeHub program on your computers " +
      "is ready." + now + " One Approve sends it to all of them - each one (and its admin part) checks it again, " +
      "installs it by itself and keeps the old version to fall back to.";
    $("rv-upd").hidden = false;
    if (upd && v && upd.v !== null && upd.v >= v && (upd.av === null || upd.av >= v)) {
      say($("rv-upd-same"), who + " already runs version " + v + ". Nothing to update.");
      $("rv-auth").hidden = true;
    }
    var more = el("details");
    more.id = "rv-more";
    more.appendChild(el("summary", "", "Review the code"));
    var body = $("rv-body");
    body.parentNode.insertBefore(more, body);
    more.appendChild(body);
    more.parentNode.insertBefore($("rv-auth"), more);
    $("rv-auth-h").hidden = true;
    $("rv-auth-note").textContent = "Your approval passkey signs exactly this version (its SHA-256, under Review the " +
      "code). Each computer checks the signature and the file again before it installs it.";
    $("rv-go").textContent = "Approve";
    $("rv-what").textContent = "Sends this version to your computers. Each one checks it again.";
    $("rv-done").firstChild.textContent = "Approved. Taking you back to your hub... ";
    if (h) {
      $("rv-hv").textContent = String(h.version) + " (" + h.date + ")";
      $("rv-hsha").textContent = h.sha;
      $("rv-hfacts").hidden = false;
    }
  }

  function start(cx, opt) {
    opt = opt || {};
    var o = opt.o !== undefined ? opt.o : parseLink(location.hash);
    $("review").hidden = false;
    if ((o && o.kind === "helper") || opt.upd) { helperLayout(cx, opt.upd || null); }
    if (!o) {
      say($("rv-bad"), opt.fail || "This review link is incomplete or damaged. Start again from where you got it.");
      $("rv-go").disabled = true;
      return;
    }
    st = { o: o, cx: cx, files: [], heads: [], ok: false, pending: 0, onMain: false, truncated: false, notNewest: false,
           noList: false, unseen: [] };
    $("rv-checked").addEventListener("change", ready);
    $("rv-kind").textContent = KINDS[o.kind];
    if (o.kind !== "helper") {   // ONE plain sentence first (a helper update has its own, above)
      say($("rv-lead"), "You're allowing your computers to use the new version of your install list. Look at what changed, then say yes.");
    }
    $("rv-repo").textContent = o.repo;
    setId("rv-base", o.kind === "helper" ? "(the previous helper version: GitHub is asked)" : o.base);
    setId("rv-head", o.head);
    $("rv-go").disabled = true;
    $("rv-prev").addEventListener("click", function () { jump(-1); });
    $("rv-next").addEventListener("click", function () { jump(1); });
    $("rv-back").addEventListener("click", closeView);
    $("rv-mode-diff").addEventListener("click", function () { openFile(st.view.f, "diff"); });
    $("rv-mode-file").addEventListener("click", function () { openFile(st.view.f, "file"); });
    $("rv-go").addEventListener("click", authorize);
    if (o.kind === "helper" && o.repo.toLowerCase() !== cx.SRC.toLowerCase()) {
      say($("rv-bad"), "That helper isn't in this approval repository: a helper update is reviewed only here.");
      return;
    }
    say($("rv-wait"), "Asking GitHub for this change...");
    var stop = function (m) { say($("rv-wait"), ""); if (m) { say($("rv-bad"), m); } return Promise.reject(null); };
    // 1. the repository must be public (this page holds no token): else nothing to show and, for a list, nothing to authorize
    gh("/repos/" + o.repo, 256 * 1024).then(function (r) {
      var m = trouble(r);
      if (m === "hidden" && o.kind === "list") { $("rv-private").hidden = false; return stop(""); }
      if (m === "hidden") { return stop("GitHub doesn't show this repository to this page."); }
      if (m) { return stop(m); }
      var d = readJson(r), def = d && typeof d.default_branch === "string" ? d.default_branch : "";
      if (!/^[A-Za-z0-9._\/-]{1,100}$/.test(def) || !encPath(def)) { return stop("GitHub didn't name this repository's main branch. Try again later."); }
      st.branch = def;
      $("rv-branch").textContent = def;
      // 2. the new version must be on the main branch (a side branch could be rewritten or never merged)
      return gh("/repos/" + o.repo + "/compare/" + encPath(def) + "..." + o.head, 8 * 1024 * 1024);
    }).then(function (r) {
      var m = trouble(r, "these versions");
      if (m === "hidden") { return stop("GitHub doesn't know this version in this repository."); }
      if (m) { return stop(m); }
      var d = readJson(r), status = d ? String(d.status || "") : "";
      st.onMain = status === "behind" || status === "identical";
      if (!st.onMain) {
        say($("rv-main"), "This version isn't on the repository's main branch (" + st.branch + "). Do not authorize; tell the PM.");
      }
      // 3. a helper update: the page picks the old version itself (the commit of the previous HELPER_VERSION)
      return o.kind === "helper" ? helperBase() : null;
    }).then(function () {
      setId("rv-base", o.base);
      $("rv-gh").appendChild(a("https://github.com/" + o.repo + "/compare/" + o.base + "..." + o.head, "Open this change on github.com"));
      return gh("/repos/" + o.repo + "/compare/" + o.base + "..." + o.head, 8 * 1024 * 1024);
    }).then(function (r) {
      var m = trouble(r, "these versions");
      if (m === "hidden") { return stop("GitHub doesn't know these versions in this repository."); }
      if (m) { return stop(m); }
      say($("rv-wait"), "");
      var d = readJson(r);
      if (!d) { return stop("GitHub's answer wasn't readable."); }
      show(d);
    }).catch(function (e) {
      if (e !== null) { say($("rv-wait"), ""); say($("rv-bad"), "GitHub couldn't be reached. Try again later."); }
    });
  }

  function gh(path, cap) { return getCapped(API + path, cap); }
  function readJson(r) { try { return JSON.parse(text(r.bytes)); } catch (e) { return null; } }
  // what went wrong with a GitHub answer: "" (fine), "hidden" (404 / 401: not public or not there), or words to show.
  // A 403 is "try later", never "private" (GitHub answers 403 for rate limits and abuse checks too).
  function trouble(r) {
    if (r.limited) { return "GitHub says this page asked too often (its limit for pages without a sign-in). Try again in an hour."; }
    if (r.status === 404 || r.status === 401) { return "hidden"; }
    if (r.status === 403) { return "GitHub refused to answer for now (403). Try again later."; }
    if (!r.bytes) { return r.big ? "This is too big to show here: review it on github.com." : "GitHub didn't answer (" + r.status + "). Try again later."; }
    return "";
  }
  // the helper's old version = the newest earlier commit of homehub_helper.py whose HELPER_VERSION is LOWER than the
  // one at head (never the link's b); the link's h must be the newest helper commit
  function helperBase() {
    var o = st.o, cx = st.cx, path = "/repos/" + o.repo + "/commits?path=" + cx.HELPER + "&per_page=30";
    var ver = function (sha) {
      return raw(o.repo, cx.HELPER, sha, 2 * 1024 * 1024).then(function (r) {
        var m = r.bytes ? /^HELPER_VERSION = ([0-9]{1,6})\b/m.exec(text(r.bytes)) : null;
        return m ? Number(m[1]) : -1;
      });
    };
    return gh(path, 1024 * 1024).then(function (r) {
      var rows = r.bytes ? readJson(r) : null;
      rows = Array.isArray(rows) ? rows.filter(function (x) { return x && typeof x.sha === "string" && SHAPE.h.test(x.sha); }) : [];
      var msg = rows.length && rows[0].commit && typeof rows[0].commit.message === "string" ? rows[0].commit.message : "";
      $("rv-hmsg").textContent = clean(msg.split("\n")[0], 200) || "(no message)";
      if (!rows.length || rows[0].sha !== o.head) {
        st.notNewest = true;
        say($("rv-main"), "That isn't the newest version in this repository. Start again from \"Update this computer\" on your hub.");
      }
      return ver(o.head).then(function (top) {
        var i = 1;
        function next() {
          if (i >= rows.length) {   // no lower version in the last 30 helper commits: from before the oldest one
            var par = rows.length && Array.isArray(rows[rows.length - 1].parents) && rows[rows.length - 1].parents[0];
            if (par && SHAPE.b.test(par.sha)) { o.base = par.sha; return null; }
            return Promise.reject(new Error("base"));
          }
          var row = rows[i++];
          return ver(row.sha).then(function (v) { if (v >= 0 && v < top) { o.base = row.sha; return null; } return next(); });
        }
        return next();
      });
    }).catch(function () { say($("rv-wait"), ""); say($("rv-bad"), "GitHub didn't show the helper's earlier versions. Try again later."); return Promise.reject(null); });
  }

  // Authorize only when GitHub confirmed the versions, every install list was read, and the keys are here
  // + the new version is on the main branch, and (a list) GitHub showed every changed file
  function ready() {
    $("rv-go").disabled = !(st.ok && st.onMain && !st.notNewest && st.pending === 0 && st.cx.keys &&
                            !(st.o.kind === "list" && (st.truncated || st.noList)) &&
                            (!st.unseen.length || $("rv-checked").checked));
  }

  function show(d) {
    var o = st.o, files = Array.isArray(d.files) ? d.files : [], commits = Array.isArray(d.commits) ? d.commits : [];
    var last = commits.length ? commits[commits.length - 1] : null;
    var status = String(d.status || "");
    // the link's shas must be what GitHub compared: the newest commit = head (when the change has commits)
    var whole = commits.length === Number(d.ahead_by);   // GitHub lists up to 250 commits: then the last one is head
    if (status !== "ahead" || !last || (whole && last.sha !== o.head) || !d.merge_base_commit || d.merge_base_commit.sha !== o.base) {
      say($("rv-bad"), status === "identical" ? "Nothing changed between these two versions: nothing to authorize." :
          status === "behind" ? "The \"new\" version is OLDER than the \"old\" one (GitHub: behind). Do not authorize; tell the PM." :
          status === "diverged" ? "The new version doesn't build on the old one (GitHub: diverged): it may hide other changes. Do not authorize; tell the PM." :
          "GitHub's answer doesn't match this link's versions. Do not authorize; tell the PM.");
    } else {
      st.ok = true;
    }
    var adds = 0, dels = 0;
    files.forEach(function (f) { adds += Number(f.additions) || 0; dels += Number(f.deletions) || 0; });
    var ahead = Number(d.ahead_by) || commits.length;
    $("rv-sum").textContent = ahead + " commit" + (ahead === 1 ? "" : "s") + ", " + files.length + " file" +
      (files.length === 1 ? "" : "s") + " changed, +" + adds + " -" + dels + " lines.";
    st.truncated = files.length >= LIMIT.files;
    if (st.truncated && o.kind === "list") {
      say($("rv-big"), "GitHub shows only part of a change this big (300 files or more), so it can't be authorized here. " +
          "Ask the PM to split it.");
    } else if (st.truncated || ahead > commits.length) {
      say($("rv-big"), "GitHub shows only part of a change this big here. Review the rest on github.com (link above) before you authorize.");
    }
    var ul = $("rv-commits");
    commits.slice(-LIMIT.commits).reverse().forEach(function (c) {
      var li = el("li");
      li.appendChild(el("code", "", clean(c && c.sha, 40).slice(0, 12)));
      var msg = c && c.commit && typeof c.commit.message === "string" ? c.commit.message.split("\n")[0] : "";
      li.appendChild(el("span", "", " " + clean(msg, 200)));
      var who = c && c.author && typeof c.author.login === "string" ? c.author.login : "";
      if (who) { li.appendChild(el("span", "muted", " (" + clean(who, 40) + ")")); }
      ul.appendChild(li);
    });
    $("rv-commits-n").textContent = String(Math.min(commits.length, LIMIT.commits));
    st.files = files.filter(function (f) { return f && typeof f.filename === "string"; });
    listFiles();
    // files this page can't show line by line (no diff from GitHub: too big or not text; or over the caps): listed
    // next to Authorize, and he ticks that he checked them on github.com before Authorize turns on
    st.unseen = st.files.filter(function (f) {
      var p = typeof f.patch === "string" ? f.patch : "";
      return !p || p.length > LIMIT.patch || p.split("\n").length > LIMIT.patchLines;
    });
    if (st.unseen.length) {
      var n = st.unseen.length;
      $("rv-unseen-t").textContent = n + " file" + (n === 1 ? " can't" : "s can't") + " be shown here - check " +
        (n === 1 ? "it" : "them") + " on github.com first: " + st.unseen.slice(0, 20).map(function (f) {
          return clean(f.filename, 200); }).join(", ") + (n > 20 ? " and " + (n - 20) + " more." : ".");
      $("rv-unseen").hidden = false;
    }
    if (o.kind === "list" && !st.files.some(function (f) { return isList(f.filename) || (f.previous_filename && isList(f.previous_filename)); })) {
      st.noList = true;
      say($("rv-nolist"), "This change doesn't touch an install list: nothing to authorize here.");
    }
    packages();
    ready();
    if (!st.cx.keys) { say($("rv-bad"), "approver-key.json isn't in this repository yet (or isn't right): make the approval passkeys first."); }
  }

  var WORD = { added: "new", removed: "deleted", modified: "changed", renamed: "renamed", copied: "copied", changed: "changed" };
  function listFiles() {
    var ul = $("rv-files");
    st.files.forEach(function (f) {
      var li = el("li"), b = el("button", "rvfile");
      b.type = "button";
      b.appendChild(el("span", "rvst rv-" + (WORD[f.status] ? f.status : "changed"), WORD[f.status] || "changed"));
      b.appendChild(el("span", "rvname", clean(f.filename, 400)));
      var c = el("span", "rvcount");
      c.appendChild(el("span", "rvadd", "+" + (Number(f.additions) || 0)));
      c.appendChild(el("span", "rvdel", " -" + (Number(f.deletions) || 0)));
      b.appendChild(c);
      if (f.status === "renamed" && typeof f.previous_filename === "string") {
        b.appendChild(el("span", "rvfrom muted", "was " + clean(f.previous_filename, 400)));
      }
      b.addEventListener("click", function () { openFile(f, f.status === "added" ? "file" : "diff"); });
      li.appendChild(b);
      ul.appendChild(li);
    });
    $("rv-files-n").textContent = String(st.files.length);
  }

  // ---------------------------------------------------------------- packages (install lists, old -> new)
  function packages() {
    var lists = st.files.filter(function (f) { return isList(f.filename) || (f.previous_filename && isList(f.previous_filename)); });
    if (!lists.length) { return; }
    $("rv-pk").hidden = false;
    var box = $("rv-pk-body");
    lists.forEach(function (f) {
      var part = el("div", "rvpk");
      part.appendChild(el("h4", "", clean(f.filename, 400)));
      var wait = el("p", "muted", "Reading both versions from GitHub...");
      part.appendChild(wait);
      box.appendChild(part);
      st.pending++;
      ready();
      var oldPath = f.previous_filename || f.filename;
      var get = function (path, ref, absent) {
        if (absent) { return Promise.resolve({ ok: true, packages: null }); }
        return raw(st.o.repo, path, ref, LIMIT.list).then(function (r) {
          if (!r.bytes) { return { ok: false, error: r.big ? "bigger than " + (LIMIT.list / 1024) + " KB" : "GitHub didn't give it (" + r.status + ")" }; }
          if (ref === st.o.head) { st.heads.push({ path: path, bytes: r.bytes }); }   // signed: its path + SHA-256
          return readList(text(r.bytes));
        });
      };
      Promise.all([get(oldPath, st.o.base, f.status === "added"), get(f.filename, st.o.head, f.status === "removed")])
        .then(function (two) {
          st.pending--;
          part.removeChild(wait);
          if (!two[0].ok || !two[1].ok) {
            part.appendChild(el("p", "err", "This list can't be read (" + (!two[0].ok ? "old: " + two[0].error : "new: " + two[1].error) +
              "). Don't authorize it: an installer refuses such a list."));
            if (!two[1].ok) { st.ok = false; }
            ready();
            return;
          }
          table(part, diffLists(two[0].packages, two[1].packages));
          // T-033: the PLATFORM list's package keys at head go back with the authorization (not signed: only for
          // your hub's "not on your list" mark; the computer reads the list itself)
          if (f.filename === "platform/install-list.json") {
            st.pk = (two[1].packages || []).map(function (p) { return p.key; });
          }
          ready();
        }).catch(function () { wait.textContent = "GitHub couldn't be reached for this list. Reload to try again."; });
    });
  }
  var CH = { added: "+ new", removed: "- removed", changed: "~ changed", same: "same" };
  function table(part, rows) {
    var n = function (c) { return rows.filter(function (r) { return r.change === c; }).length; };
    var kept = rows.length - n("removed");
    part.appendChild(el("p", "", "The new list in full: " + kept + " package" + (kept === 1 ? "" : "s") + " (" + n("added") +
      " new, " + n("changed") + " changed, " + n("same") + " the same), " + n("removed") + " removed."));
    var ul = el("ul", "rvpkl");
    rows.forEach(function (r) {   // every package, the changed ones marked (added, changed, removed, then the same)
      var p = r["new"] || r.old, li = el("li", "rvpk-" + r.change);
      li.appendChild(el("span", "rvst", CH[r.change]));
      li.appendChild(el("b", "", " " + clean(p.id, 100)));
      li.appendChild(el("span", "muted", " (" + p.source + ")"));
      var v = el("div", "rvver");
      if (r.old && r["new"] && r.old.version !== r["new"].version) {
        v.appendChild(el("span", "rvold", clean(r.old.version, 40)));
        v.appendChild(el("span", "", " -> "));
        v.appendChild(el("span", "rvnew", clean(r["new"].version, 40)));
      } else {
        v.appendChild(el("span", r.change === "added" ? "rvnew" : r.change === "removed" ? "rvold" : "", clean(p.version, 40)));
      }
      li.appendChild(v);
      if (r["new"] && r["new"].admin) {
        li.appendChild(el("div", "warn", (r.old && !r.old.admin ? "NOW needs admin" : "Needs admin") + " (installed only after your approval over SSH)"));
      }
      var u = el("div", "rvurl");
      if (r.old && r["new"] && r.old.url !== r["new"].url) {
        u.appendChild(el("span", "warn", "Its official address changed: "));
        u.appendChild(a(r.old.url, r.old.url));
        u.appendChild(el("span", "", " -> "));
      }
      u.appendChild(a(p.url, p.url));
      li.appendChild(u);
      ul.appendChild(li);
    });
    part.appendChild(ul);
    part.appendChild(el("p", "muted small", "The addresses come from the list in the repository: check they are the " +
      "makers' own websites before you authorize."));
  }

  // ---------------------------------------------------------------- one file: diff or whole file, jumps
  function closeView() {
    $("rv-view").hidden = true;
    $("rv-list").hidden = false;
    if (st.view && st.view.btn) { st.view.btn.focus(); }
  }
  function openFile(f, mode) {
    st.view = { f: f, mode: mode, rows: [], at: -1, starts: [] };
    $("rv-list").hidden = true;
    $("rv-view").hidden = false;
    $("rv-v-name").textContent = clean(f.filename, 400);
    var gh = $("rv-v-gh");
    gh.textContent = "";
    if (encPath(f.filename)) {
      gh.appendChild(a("https://github.com/" + st.o.repo + "/blob/" + st.o.head + "/" + encPath(f.filename), "Open this file on github.com"));
    }
    $("rv-mode-diff").setAttribute("aria-pressed", String(mode === "diff"));
    $("rv-mode-file").setAttribute("aria-pressed", String(mode === "file"));
    $("rv-mode-file").disabled = f.status === "removed";
    var body = $("rv-code");
    body.textContent = "";
    say($("rv-v-note"), "");
    if (mode === "diff") {
      var p = typeof f.patch === "string" ? f.patch : "";
      if (!p) {
        say($("rv-v-note"), "GitHub gives no line-by-line diff for this file (too big, or not text). Open it on github.com.");
      } else if (p.length > LIMIT.patch || p.split("\n").length > LIMIT.patchLines) {
        say($("rv-v-note"), "This file's diff is too big to show here. Open it on github.com.");
      } else {
        render(parsePatch(p), "diff");
      }
      $("rv-view").scrollIntoView();
      return;
    }
    say($("rv-v-note"), "Reading the file at the new version from GitHub...");
    raw(st.o.repo, f.filename, st.o.head, LIMIT.file).then(function (r) {
      if (!st.view || st.view.f !== f || st.view.mode !== "file") { return; }
      if (!r.bytes) { say($("rv-v-note"), r.big ? "This file is too big to show here. Open it on github.com." : "GitHub didn't give this file (" + r.status + "). Open it on github.com."); return; }
      if (r.bytes.indexOf(0) >= 0) { say($("rv-v-note"), "This isn't a text file: not shown. Open it on github.com."); return; }
      var lines = text(r.bytes).split("\n");
      if (lines.length > LIMIT.fileLines) { say($("rv-v-note"), "This file is too long to show here. Open it on github.com."); return; }
      if (lines.length && lines[lines.length - 1] === "") { lines.pop(); }
      var added = addedLines(parsePatch(typeof f.patch === "string" ? f.patch : ""));
      say($("rv-v-note"), "Marked: lines this change added or edited. Removed lines show only in the diff.");
      render(lines.map(function (s, i) { return { t: added[i + 1] ? "add" : "ctx", s: s, n: i + 1 }; }), "file");
    }).catch(function () { say($("rv-v-note"), "GitHub couldn't be reached. Open it on github.com."); });
    $("rv-view").scrollIntoView();
  }
  function render(lines, mode) {
    var body = $("rv-code"), frag = document.createDocumentFragment(), rows = [], hidden = 0;
    lines.forEach(function (x) {
      var r = el("div", "ln ln-" + x.t);
      if (x.t !== "hunk" && x.t !== "note") {
        r.appendChild(el("span", "no", mode === "diff" ? (x.t === "del" ? String(x.o) : String(x.n)) : String(x.n)));
        r.appendChild(el("span", "mk", x.t === "add" ? "+" : x.t === "del" ? "-" : " "));
      }
      var v = visible(x.s);
      r.appendChild(el("span", "tx", v.s));
      if (v.hid) { r.classList.add("hid"); hidden++; }
      frag.appendChild(r);
      rows.push(r);
    });
    body.appendChild(frag);
    say($("rv-v-hid"), hidden ? hidden + " line" + (hidden === 1 ? " has" : "s have") + " hidden or direction-changing " +
        "characters (shown as \u27ea U+.... \u27eb). Code can look different from what it does: ask the PM why." : "");
    st.view.rows = rows;
    st.view.starts = changeStarts(lines, function (x) { return x.t === "add" || x.t === "del"; });
    st.view.at = -1;
    counter();
  }
  function counter() {
    var v = st.view, n = v.starts.length;
    $("rv-pos").textContent = n ? (v.at < 0 ? n + " change" + (n === 1 ? "" : "s") : "Change " + (v.at + 1) + " of " + n) : "No changes marked";
    $("rv-prev").disabled = !n || v.at <= 0;
    $("rv-next").disabled = !n || v.at >= n - 1;
  }
  function jump(step) {
    var v = st.view;
    if (!v || !v.starts.length) { return; }
    if (v.at >= 0) { v.rows[v.starts[v.at]].classList.remove("cur"); }
    v.at = Math.max(0, Math.min(v.starts.length - 1, v.at + step));
    var row = v.rows[v.starts[v.at]];
    row.classList.add("cur");
    row.scrollIntoView({ block: "center" });
    counter();
  }

  // ---------------------------------------------------------------- authorize
  function reviewChallenge(o, t, n, path, sha) {
    var cx = st.cx;
    var body = cx.canonical({ base: o.base, head: o.head, kind: o.kind, list: sha, n: n, path: path, repo: o.repo, t: t });
    return cx.sha256(cx.enc.encode(RCTX + "\n" + body));
  }
  function failed(e) {
    ready();
    say($("rv-bad"), e && e.message && /^(That|This|GitHub)/.test(e.message) ? e.message :
        "Not authorized (the passkey was cancelled or didn't answer). Nothing was sent.");
  }
  function authorize() {
    var o = st.o, cx = st.cx, go = $("rv-go");
    go.disabled = true;
    say($("rv-bad"), "");
    if (o.kind === "helper") { authorizeHelper(); return; }
    var n = Date.now(), t = Math.floor(n / 1000);
    // exactly ONE install list (as read at head) per authorization: its bytes are what the computer installs
    if (st.heads.length !== 1) {
      failed(new Error("This change touches " + st.heads.length + " install lists at the new version: authorize one list per change (tell the PM)."));
      return;
    }
    var one = st.heads[0], sha = "";
    cx.sha256(one.bytes).then(function (d) {
      sha = cx.hex(d);
      return reviewChallenge(o, t, n, one.path, sha);
    }).then(function (ch) { return cx.assertWith(cx.keys, ch); }).then(function (ans) {
      var answer = { r: 1, repo: o.repo, base: o.base, head: o.head, kind: o.kind, n: n, t: t, path: one.path, list: sha, a: ans };
      if (st.pk) { answer.p = st.pk; }
      cx.back("#r=" + cx.b64u(cx.enc.encode(JSON.stringify(answer))));
    }).catch(failed);
  }
  // a helper update: this repository only; the head must be the newest helper commit here, and the helper file AT
  // that commit (from GitHub) must be byte for byte this site's copy - then the T-028 helper signature over its sha
  function authorizeHelper() {
    var o = st.o, cx = st.cx, h = cx.helper;
    if (o.repo.toLowerCase() !== cx.SRC.toLowerCase()) { failed(new Error("That helper isn't in this approval repository: a helper update is reviewed only here.")); return; }
    if (!h) { failed(new Error("This site has no helper (homehub_helper.py) to compare with.")); return; }
    getCapped(API + "/repos/" + cx.SRC + "/commits?path=" + cx.HELPER + "&per_page=1", 256 * 1024).then(function (r) {
      var rows = null;
      try { rows = r.bytes ? JSON.parse(text(r.bytes)) : null; } catch (e) { rows = null; }
      if (!Array.isArray(rows) || !rows.length || !rows[0] || rows[0].sha !== o.head) {
        throw new Error("That isn't the newest version in this repository (GitHub didn't confirm it). Start again from \"Update this computer\" on your hub.");
      }
      return raw(cx.SRC, cx.HELPER, o.head, 2 * 1024 * 1024);
    }).then(function (r) {
      if (!r.bytes) { throw new Error("GitHub didn't give the helper at that version. Try again later."); }
      return cx.sha256(r.bytes);
    }).then(function (d) {
      if (cx.hex(d) !== h.sha) {
        throw new Error("This site's helper isn't yet the one at that version (GitHub Pages may still be publishing): wait a minute and reload.");
      }
      return cx.signUpdate(h);
    }).catch(failed);
  }

  window.HHReview = { parseLink: parseLink, isReview: isReview, link: link, parsePatch: parsePatch,
                      changeStarts: changeStarts, addedLines: addedLines, readList: readList, diffLists: diffLists,
                      safeUrl: safeUrl, encPath: encPath, clean: clean, visible: visible, isList: isList, start: start, RCTX: RCTX,
                      LIMIT: LIMIT };
})();
