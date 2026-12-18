#!/usr/bin/env python3
"""HomeHub machine helper, stages S5a + S5b (registration, environment check, the machine's OWN list of approved
projects; homehub/machines.py is the hub side).

The owner runs this on one of his own computers, as the user that will later run his projects there (never an admin).
Standard library only. It never listens on a port: it DIALS OUT to the hub over https, and only when he runs it.

  enrol  - (the set-up line from the owner's APPROVAL PAGE on GitHub, T-028 redesign: never from the hub) asks for the
           projects folder (default ~/projects; never the home folder itself), makes its OWN ed25519 key pair with the
           system's ssh-keygen (the private key never leaves this computer), copies itself + its launcher (homehub.py)
           into its own config folder, checks the environment and sends the hub: machine id, public key, the folder's
           NAME, this file's SHA-256 and the report. The hub's single-use enrol token comes in the environment
           variable HOMEHUB_SETUP_TOKEN (never an argument: `ps` shows those); it works once, for 15 minutes. Then it
           pins the approval keys: --approver <org>/<repo> + --keys <fp>,<fp> (both printed by the approval page, which
           computed them itself) = the keys in approver-key.json on GitHub must be exactly those (at least two), and
           a first pin also needs the approval org's NAME typed here (a lookalike page would name another org).
  check  - the same environment report again, signed with the machine's key; then the approved-projects round.
  approver - (re)pin at this machine: shows approver-key.json from GitHub and pins NEW keys only on a typed "yes"
           (adding a key needs the owner here; dropping one never does).
  reset-counter - (typed yes) the approval counter starts again at 0 when the page refuses a number above 10^12.
  --selftest - the helper checks itself, with a dry round (a signed update runs it before it replaces this file; the
           launcher before every start). The hub never hands out this file: it comes from the approval repo on GitHub.

S5b - the machine's own list of projects that may run here (projects.json in the config folder; the hub can't write
it). The owner approves a project on HIS approval page on GitHub Pages, in a GitHub ORGANIZATION of his that holds only
that page (https://<org>.github.io/<repo>/; the hub's write token can never reach another account's repositories),
with an approval passkey ("HomeHub approvals") that exists only for that website. This file trusts the passkeys PINNED
at first set-up (two: phone + a backup), never the page's files. When GitHub answers, a pinned key no longer listed in
approver-key.json is DROPPED (that is how the owner revokes a lost passkey); a key added there is NOT taken until he
runs `approver` here. A 404 of the file or the repo = hold (no new project, no update); a network error, a 5xx or a
rate limit = the pins keep counting (day-to-day needs no GitHub).
On `check` the helper asks the hub for offers: each one is a project id + its GitHub repo + a counter + when it was
made, with the approval passkey's answer (WebAuthn assertion, user verified) over a challenge = SHA-256 of exactly
(this machine's id, THIS machine key's fingerprint, project id, repo, counter, issued-at). The hub only RELAYS that
answer; the helper checks it ITSELF: a pinned key (ES256 / Ed25519 / RS256, standard library only), the RP ID
<org>.github.io and its https origin, user verification, the challenge, a counter newer than any it took (replay), a
repo on the GitHub account this computer is signed in with, a project id that is a plain slug; the folder is
<projects folder>/<project id>, which it derives itself (no link, nothing outside). Only then the entry is added. The
hub's "off" list only REMOVES entries. Nothing is cloned, started or installed in S5b; the hub never sends a path or a
command. Approvals made on the hub's own website (T-027) are no longer taken.

Helper updates (one passkey tap on the approval page): the page signs sha256("homehub-helper-v1\n" + canonical
{n, sha, t, version}); the hub relays it. This file fetches the new helper from the approval repo on GitHub, installs it
only if its SHA-256 is the signed one, its version is higher (no downgrade) and n is higher than any update it took
(replay); it writes homehub_helper.py.new, runs its --selftest, then os.replace, keeping homehub_helper.py.prev. The
launcher (homehub.py, which the owner runs) puts .prev back when the helper no longer passes its selftest twice in a
row, and the helper then tells the hub "update failed".

What it checks (each OK / missing, plus a short version word): python, git, a git login to GitHub, Claude Code
installed, Claude Code signed in, the projects folder. It never reads or sends a password, token or key value: the
GitHub login check only asks `gh` for the login NAME, or SSH for GitHub's greeting; the Claude check only looks
whether a signed-in account is recorded.

The hub answers only "ok" + ids, or a fixed error word this file maps to its own text. The hub never sends a command,
a package name or a path, and this file never runs anything the hub sends.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = 1              # the signed message format (homehub/machines.py)
HELPER_VERSION = 2       # this file's own version: a signed update must name a HIGHER one (no downgrade)
HELPER_DATE = "2026-12-18"
MAX_ANSWER = 256 * 1024   # the hub caps its answers below this (homehub/machines.py MAX_ANSWER)
NAMESPACE = "homehub-machine"
REPORT_KEYS = ("python", "git", "github_login", "claude_installed", "claude_signed_in", "projects_folder")
WORDS = {"python": "Python 3.9 or newer", "git": "Git", "github_login": "A Git login to GitHub",
         "claude_installed": "Claude Code installed", "claude_signed_in": "Claude Code signed in",
         "projects_folder": "The projects folder"}
HINTS = {"python": "Install Python 3.9 or newer.",
         "git": "Install Git.",
         "github_login": "Sign in to GitHub on this computer: `gh auth login`, or add an SSH key to your GitHub "
                         "account (`ssh -T git@github.com` must greet you).",
         "claude_installed": "Install Claude Code for this user (see Anthropic's install page).",
         "claude_signed_in": "Run `claude` once and sign in.",
         "projects_folder": "Make the projects folder, or set the machine up again and pick another one."}
ERRORS = {"token": "The set-up code has ended or was already used. Get a new one on My Stuff -> Projects (the machine's "
                   "row), then make the line again on your approval page.",
          "slow": "Too many wrong tries from this connection. Wait 15 minutes and try again.",
          "paused": "The hub is locked down right now. Nothing was changed.",
          "off": "This machine is switched Off on the hub. Switch it On on My Stuff -> Projects first.",
          "unknown": "The hub doesn't know this machine (removed, or not set up yet). Set it up again.",
          "signature": "The hub refused this machine's signature. Set it up again.",
          "time": "This computer's clock is too far off. Fix the time and try again.",
          "bad": "The hub refused the message. Make sure you run the newest helper (from your approval page)."}
_SAFE = re.compile(r"[^A-Za-z0-9 ._+()/:@-]")
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,100}")


class HelperError(Exception):
    pass


# ---------------------------------------------------------------- places
def config_dir() -> str:
    over = os.environ.get("HOMEHUB_HELPER_CONFIG")
    if over:
        return os.path.abspath(over)
    if os.name == "nt":
        return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "homehub-helper")
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "homehub-helper")


def _paths() -> dict:
    d = config_dir()
    return {"dir": d, "key": os.path.join(d, "machine_key"), "pub": os.path.join(d, "machine_key.pub"),
            "conf": os.path.join(d, "config.json"), "self": os.path.join(d, "homehub_helper.py"),
            "trust": os.path.join(d, "trust.json"), "list": os.path.join(d, "projects.json"),
            "log": os.path.join(d, "accepted.log"), "launch": os.path.join(d, LAUNCHER_NAME),
            "upd": os.path.join(d, "update.json"), "failed": os.path.join(d, "update_failed"),
            "tries": os.path.join(d, "selftest_tries")}


def self_sha() -> str:
    with open(os.path.abspath(__file__), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _short(s: object, n: int = 40) -> str:
    return _SAFE.sub("", str(s or "")).strip()[:n]


def _run(cmd: list, timeout: int = 20, env: dict | None = None, stdin: bytes | None = None) -> tuple[int, str, str]:
    """A FIXED command of this file (never one from the hub). (exit code, stdout, stderr); 127 = not found."""
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout,
                           env={**os.environ, **(env or {})}, check=False)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return 127, "", ""


def _which(name: str, extra: tuple = ()) -> str:
    hit = shutil.which(name)
    if hit:
        return hit
    for p in extra:
        p = os.path.expanduser(p)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return ""


# ---------------------------------------------------------------- the environment report
def check_folder(path: str) -> str:
    """The projects folder, made absolute; HelperError when it may not be used."""
    p = os.path.abspath(os.path.expanduser(path.strip() or "~/projects"))
    home = os.path.abspath(os.path.expanduser("~"))
    if p in (home, os.path.abspath(os.sep)) or os.path.dirname(p) == p:
        raise HelperError("The projects folder can't be your home folder itself or the top of the disk.")
    if os.path.islink(p):
        raise HelperError("The projects folder can't be a link; pick the real folder.")
    name = os.path.basename(p)
    if not name or name in (".", "..") or len(name) > 60 or not re.fullmatch(r"[A-Za-z0-9._ -]+", name):
        raise HelperError("Pick a projects folder whose name has only letters, digits, spaces, . _ or -.")
    return p


def report(folder: str) -> dict:
    out = {}
    v = platform.python_version()
    out["python"] = {"ok": sys.version_info >= (3, 9), "v": _short(v)}
    code, so, _ = _run(["git", "--version"])
    gv = so.strip().replace("git version", "").strip().split(" ")[0] if code == 0 else ""
    out["git"] = {"ok": code == 0, "v": _short(gv)}
    out["github_login"] = github_login() if code == 0 else {"ok": False, "v": ""}
    claude = _which("claude", ("~/.local/bin/claude", "~/.claude/local/claude"))
    cv = ""
    if claude:
        c, so, _ = _run([claude, "--version"], timeout=30)
        cv = so.strip().split(" ")[0] if c == 0 and so.strip() else ""
    out["claude_installed"] = {"ok": bool(claude and cv), "v": _short(cv)}
    out["claude_signed_in"] = claude_signed_in()
    ok = os.path.isdir(folder) and not os.path.islink(folder) and os.access(folder, os.W_OK)
    out["projects_folder"] = {"ok": ok, "v": _short(os.path.basename(folder))}
    return out


def github_login() -> dict:
    """OK when this user can use GitHub with git: `gh` signed in (login NAME only), else SSH's greeting. Never reads
    a token or password."""
    gh = _which("gh")
    if gh:
        c, so, _ = _run([gh, "api", "user", "--jq", ".login"], timeout=30, env={"GH_PROMPT_DISABLED": "1"})
        login = so.strip()
        if c == 0 and _LOGIN.fullmatch(login):
            return {"ok": True, "v": _short("gh: " + login)}
    if _which("ssh"):
        c, so, se = _run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "git@github.com"],
                         timeout=30)
        m = re.search(r"Hi ([A-Za-z0-9-]{1,39})! You've successfully authenticated", so + se)
        if m:
            return {"ok": True, "v": _short("ssh: " + m.group(1))}
    return {"ok": False, "v": ""}


def claude_signed_in() -> dict:
    """Signed in = Claude Code recorded an account (~/.claude.json "oauthAccount"; only whether it is there is read)."""
    try:
        with open(os.path.expanduser("~/.claude.json"), encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and d.get("oauthAccount"):
            return {"ok": True, "v": "signed in"}
    except (OSError, ValueError):
        pass
    return {"ok": False, "v": ""}


# ---------------------------------------------------------------- keys + signing (the system's ssh-keygen)
def _keygen() -> str:
    k = _which("ssh-keygen")
    if not k:
        raise HelperError("This computer has no ssh-keygen (OpenSSH). Install OpenSSH and run the line again.")
    return k


def make_key(p: dict, mid: str) -> str:
    """A NEW ed25519 key pair in the helper's folder (private file 600). Returns the public key line."""
    for f in (p["key"], p["pub"]):
        if os.path.exists(f):
            os.remove(f)
    c, _, se = _run([_keygen(), "-q", "-t", "ed25519", "-N", "", "-C", f"homehub-machine-{mid}", "-f", p["key"]])
    if c != 0 or not os.path.isfile(p["pub"]):
        raise HelperError("ssh-keygen couldn't make the machine's key.")
    if os.name != "nt":
        os.chmod(p["key"], stat.S_IRUSR | stat.S_IWUSR)
    with open(p["pub"], encoding="utf-8") as f:
        return " ".join(f.read().split()[:2])


def sign(p: dict, msg: bytes) -> str:
    c, so, _ = _run([_keygen(), "-Y", "sign", "-f", p["key"], "-n", NAMESPACE], stdin=msg)
    if c != 0 or "BEGIN SSH SIGNATURE" not in so:
        raise HelperError("ssh-keygen couldn't sign the message (needs OpenSSH 8.1 or newer).")
    return so


def _hub_url(hub: str) -> str:
    u = urllib.parse.urlparse(hub.strip().rstrip("/"))
    local = u.hostname in ("127.0.0.1", "localhost")
    if u.scheme != "https" and not (u.scheme == "http" and local):
        raise HelperError("The hub's address must start with https://.")
    if not u.hostname or u.path not in ("", "/") or u.query or u.fragment:
        raise HelperError("That isn't the hub's address.")
    return f"{u.scheme}://{u.netloc}"


def send(hub: str, path: str, p: dict, fields: dict) -> dict:
    msg = json.dumps({"v": VERSION, "time": int(time.time()), "nonce": secrets.token_hex(16), **fields},
                     separators=(",", ":"), sort_keys=True).encode()
    body = json.dumps({"msg": base64.b64encode(msg).decode(), "sig": sign(p, msg)}).encode()
    req = urllib.request.Request(_hub_url(hub) + path, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "homehub-helper/1"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            ans = json.loads(r.read(MAX_ANSWER + 1)[:MAX_ANSWER + 1] or b"{}")
    except urllib.error.HTTPError as e:
        try:
            ans = json.loads(e.read(MAX_ANSWER + 1) or b"{}")
        except ValueError:
            ans = {}
        if not isinstance(ans, dict) or "error" not in ans:
            ans = {"ok": False, "error": "token" if e.code == 404 else "slow" if e.code == 429 else "bad"}
    except (urllib.error.URLError, OSError, ValueError):
        raise HelperError("Couldn't reach the hub. Check the internet connection and try again.") from None
    if not isinstance(ans, dict):
        raise HelperError(ERRORS["bad"])
    if not ans.get("ok"):
        raise HelperError(ERRORS.get(str(ans.get("error")), ERRORS["bad"]))
    return ans


# ---------------------------------------------------------------- S5b: signature checks, standard library only
# The owner's passkeys use ES256 (P-256 ECDSA, SHA-256), EdDSA (Ed25519) or RS256 (RSA PKCS#1 v1.5, SHA-256) -
# exactly the three the hub offers (homehub/webauthn_min.py ALGS). Plain integer arithmetic; verification only (no
# secret is ever handled here, so timing does not matter).
ES256, EDDSA, RS256 = -7, -8, -257
# the challenge's domain word (homehub/machines.py approve_challenge and assets/approve-page/approve.js: the same
# bytes). v2 = made on the owner's approval page on GitHub Pages (T-028); T-027's "homehub-offer-v1" is never taken.
APPROVE_CTX = "homehub-approve-v2"

_P256_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
           0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _p256_on(pt) -> bool:
    x, y = pt
    p = _P256_P
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x - 3 * x + _P256_B)) % p == 0


def _p256_add(a, b):
    p = _P256_P
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % p == 0:
            return None
        lam = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, p) % p
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, p) % p
    x = (lam * lam - a[0] - b[0]) % p
    return x, (lam * (a[0] - x) - a[1]) % p


def _p256_mul(k: int, pt):
    out = None
    while k:
        if k & 1:
            out = _p256_add(out, pt)
        pt = _p256_add(pt, pt)
        k >>= 1
    return out


def _der_ints(sig: bytes) -> tuple:
    """An ECDSA signature in DER: SEQUENCE { INTEGER r, INTEGER s }, nothing else (short lengths only)."""
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("der")
    i, out = 2, []
    for _ in range(2):
        if i + 2 > len(sig) or sig[i] != 0x02:
            raise ValueError("der")
        n = sig[i + 1]
        v = sig[i + 2:i + 2 + n]
        if n == 0 or n > 33 or len(v) != n or v[0] & 0x80 or (n > 1 and v[0] == 0 and not v[1] & 0x80):
            raise ValueError("der")
        out.append(int.from_bytes(v, "big"))
        i += 2 + n
    if i != len(sig):
        raise ValueError("der")
    return out[0], out[1]


def es256_verify(x: bytes, y: bytes, sig: bytes, data: bytes) -> bool:
    try:
        q = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
        if len(x) != 32 or len(y) != 32 or not _p256_on(q):
            return False
        r, s = _der_ints(sig)
    except ValueError:
        return False
    n = _P256_N
    if not (0 < r < n and 0 < s < n):
        return False
    e = int.from_bytes(hashlib.sha256(data).digest(), "big")
    w = pow(s, -1, n)
    pt = _p256_add(_p256_mul(e * w % n, _P256_G), _p256_mul(r * w % n, q))
    return pt is not None and pt[0] % n == r


_ED_P = 2 ** 255 - 19
_ED_D = -121665 * pow(121666, -1, _ED_P) % _ED_P
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_x(y: int, sign: int):
    p = _ED_P
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, -1, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * _ED_I % p
    if (x * x - x2) % p:
        return None
    return p - x if (x & 1) != sign else x


def _ed_add(a, b):
    p = _ED_P
    aa, bb = (a[1] - a[0]) * (b[1] - b[0]) % p, (a[1] + a[0]) * (b[1] + b[0]) % p
    cc, dd = 2 * a[3] * b[3] * _ED_D % p, 2 * a[2] * b[2] % p
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return e * f % p, g * h % p, f * g % p, e * h % p


def _ed_mul(k: int, pt):
    out = (0, 1, 1, 0)
    while k:
        if k & 1:
            out = _ed_add(out, pt)
        pt = _ed_add(pt, pt)
        k >>= 1
    return out


def _ed_point(b: bytes):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    x = _ed_x(y & ((1 << 255) - 1), y >> 255)
    return None if x is None else (x, y & ((1 << 255) - 1), 1, x * (y & ((1 << 255) - 1)) % _ED_P)


_ED_GY = 4 * pow(5, -1, _ED_P) % _ED_P
_ED_G = (_ed_x(_ED_GY, 0), _ED_GY, 1, _ed_x(_ED_GY, 0) * _ED_GY % _ED_P)


def ed25519_verify(pub: bytes, sig: bytes, data: bytes) -> bool:
    """RFC 8032 section 5.1.7 (cofactorless, like OpenSSL)."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    a, r = _ed_point(pub), _ed_point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= _ED_L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + data).digest(), "little") % _ED_L
    lhs, rhs = _ed_mul(s, _ED_G), _ed_add(r, _ed_mul(h, a))
    p = _ED_P
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % p == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % p == 0


_SHA256_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rs256_verify(n_b: bytes, e_b: bytes, sig: bytes, data: bytes) -> bool:
    n, e = int.from_bytes(n_b, "big"), int.from_bytes(e_b, "big")
    k = (n.bit_length() + 7) // 8
    if not 2048 <= n.bit_length() <= 4096 or e < 3 or e % 2 == 0 or len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    t = _SHA256_INFO + hashlib.sha256(data).digest()
    return pow(s, e, n).to_bytes(k, "big") == b"\x00\x01" + b"\xff" * (k - 3 - len(t)) + b"\x00" + t


# ---------------------------------------------------------------- S5b: pinned passkeys + offers
_B64U = re.compile(r"[A-Za-z0-9_-]{1,4096}")
_REPO = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})")
_PINFP = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
KEY_FILE = "approver-key.json"   # in the owner's approval repo on GitHub (assets/approve-page/ makes it)
HELPER_NAME = "homehub_helper.py"   # this file; also in the approval repo (the page hashes it; updates come from there)
LAUNCHER_NAME = "homehub.py"        # what the owner runs: it puts the previous helper back when an update breaks
GITHUB_API = "https://api.github.com"
MAX_KEY_FILE = 64 * 1024
MAX_HELPER = 1024 * 1024
OFFER_TTL = 24 * 3600   # an approval not picked up within a day is refused ("stale"): approve it again
MIN_FIRST_PINS = 2      # the first set-up pins TWO approval passkeys (phone + a backup); no remote key rotation
MAX_PINS, MAX_OFFERS, MAX_LIST = 20, 50, 200
WINDOWS_NAMES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}
REFUSE_WORDS = ("key", "binding", "origin", "uv", "signature", "old", "stale", "login", "repo", "folder", "shape")
# signed helper updates: the challenge's domain word (assets/approve-page/approve.js + homehub/machines.py: the same)
UPDATE_CTX = "homehub-helper-v1"
# why an update was not installed (told to the hub as this word only; "" = fine)
UPDATE_WORDS = ("key", "binding", "origin", "uv", "signature", "shape", "sha", "version", "selftest", "stale", "rollback",
                "untested")
UNTESTED = False        # set by the launcher's --untested: this helper fails its self-test and has no .prev
FRESH = 24 * 3600       # NEW offers + updates only while GitHub confirmed the key file within this long (last_ok)
SELFTEST_TRIES = 2      # the launcher puts .prev back after this many failed self-tests in a row


def pages_site(owner: str) -> str:
    """The approval page's RP ID: <org>.github.io (GitHub serves every Pages site of an account or organization
    there; the approval organization holds ONLY the approval repo, so that website is the page's alone)."""
    return owner.lower() + ".github.io"


def repo_ok(repo: object) -> bool:
    """owner/name on GitHub; the name is never ".", ".." or ends in ".git" (S5c clones it: no odd folder names)."""
    m = _REPO.fullmatch(repo) if isinstance(repo, str) else None
    return bool(m) and m.group(2) not in (".", "..") and not m.group(2).lower().endswith(".git")


class Refused(Exception):
    """An offer this machine will not take; .why = one of REFUSE_WORDS (reported to the hub as that word only)."""

    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: object, limit: int = 4096) -> bytes:
    if not isinstance(s, str) or not _B64U.fullmatch(s) or len(s) > limit:
        raise ValueError("b64")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def pin_fp(pin: dict) -> str:
    """A pinned passkey's fingerprint: SHA256:<base64 of sha256(canonical JSON of the pin)> (page + hub: the same)."""
    raw = json.dumps(pin, sort_keys=True, separators=(",", ":")).encode()
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def clean_pin(pin: object) -> dict:
    """One approval passkey from approver-key.json, exactly: {id, alg, x[, y]} or {id, alg, n, e}."""
    if not isinstance(pin, dict) or not isinstance(pin.get("alg"), int) or isinstance(pin.get("alg"), bool):
        raise ValueError("pin")
    alg = pin["alg"]
    keys = {ES256: {"id", "alg", "x", "y"}, EDDSA: {"id", "alg", "x"}, RS256: {"id", "alg", "n", "e"}}.get(alg)
    if keys is None or set(pin) != keys:
        raise ValueError("pin")
    unb64u(pin["id"], 1400)
    if alg == ES256 and (len(unb64u(pin["x"])) != 32 or len(unb64u(pin["y"])) != 32
                         or not _p256_on((int.from_bytes(unb64u(pin["x"]), "big"),
                                          int.from_bytes(unb64u(pin["y"]), "big")))):
        raise ValueError("pin")
    if alg == EDDSA and (len(unb64u(pin["x"])) != 32 or _ed_point(unb64u(pin["x"])) is None):
        raise ValueError("pin")
    if alg == RS256 and not (2048 <= int.from_bytes(unb64u(pin["n"]), "big").bit_length() <= 4096
                             and 0 < len(unb64u(pin["e"])) <= 8):
        raise ValueError("pin")
    return dict(pin)


def clean_trust(t: object) -> dict:
    """trust.json: {src: "org/repo" of the approval page, rp: <org>.github.io, origins: [https://<rp>], pins}. rp +
    origin are DERIVED from src here, never taken as given; pins may become empty (every key dropped on GitHub = this
    machine trusts nothing until the owner pins again here). ValueError for anything else (T-027's trust from the hub
    has no src: nothing is trusted; the first T-028 build's tree / pages fields are gone)."""
    if not isinstance(t, dict) or set(t) - {"last_ok"} != {"src", "rp", "origins", "pins"} or not repo_ok(t["src"]) \
            or not isinstance(t.get("last_ok", 0), (int, float)) or isinstance(t.get("last_ok", 0), bool) \
            or not isinstance(t["pins"], list) or len(t["pins"]) > MAX_PINS:
        raise ValueError("trust")
    rp = pages_site(t["src"].split("/")[0])
    if t["rp"] != rp or t["origins"] != ["https://" + rp]:
        raise ValueError("trust")
    pins = [clean_pin(p) for p in t["pins"]]
    if len({p["id"] for p in pins}) != len(pins):
        raise ValueError("trust")
    return {"src": t["src"], "rp": rp, "origins": ["https://" + rp], "pins": pins}


_ORIGIN_HUB = re.compile(r"https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?")


def clean_key_file(src: str, d: object) -> dict:
    """approver-key.json from the repo `src` -> what it lists, as a trust; ValueError when it isn't exactly
    {v: 1, rp, origin, keys (at least one)[, hub]} with rp = <src's owner>.github.io and origin = https://<rp>."""
    if not repo_ok(src):
        raise ValueError("src")
    if not isinstance(d, dict) or set(d) - {"hub"} != {"v", "rp", "origin", "keys"} or d["v"] != 1 \
            or isinstance(d["v"], bool):
        raise ValueError("file")
    if "hub" in d and not (isinstance(d["hub"], str) and _ORIGIN_HUB.fullmatch(d["hub"])):
        raise ValueError("file")
    rp = pages_site(src.split("/")[0])
    if d["rp"] != rp or d["origin"] != "https://" + rp or not isinstance(d["keys"], list) or not d["keys"]:
        raise ValueError("site" if d["rp"] != rp or d["origin"] != "https://" + rp else "file")
    return clean_trust({"src": src, "rp": rp, "origins": ["https://" + rp], "pins": d["keys"]})


def _api_base() -> str:
    """api.github.com; tests may point it at this computer (http://127.0.0.1 only) - never anywhere else."""
    over = os.environ.get("HOMEHUB_HELPER_GITHUB_API", "")
    if over and re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", over):
        return over
    return GITHUB_API


class GitHubDown(HelperError):
    """GitHub couldn't answer properly: a network error, a 5xx, its rate limit. The pinned keys keep counting."""


class RateLimited(GitHubDown):
    """GitHub's rate limit for this address is used up (also: the pins keep counting)."""


class GitHubGone(HelperError):
    """A 404: the key file or the whole repo is gone (deleted, made private). A deliberate HOLD."""


def _gh_get(path: str, limit: int) -> bytes:
    """One GET to api.github.com's contents API (raw, no token). GitHubGone for a 404, GitHubDown for a network
    error / 5xx / rate limit, HelperError for any other answer that isn't 200 (a hold too)."""
    req = urllib.request.Request(_api_base() + path, headers={
        "Accept": "application/vnd.github.raw+json", "User-Agent": "homehub-helper/1",
        "X-GitHub-Api-Version": "2022-11-28"})
    what = path.split("/contents/")[-1]
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code == 429 or (e.code == 403 and str(e.headers.get("X-RateLimit-Remaining", "")) == "0"):
            raise RateLimited("GitHub's rate limit is reached for now.") from None
        if e.code >= 500:
            raise GitHubDown(f"GitHub had a problem ({e.code}).") from None
        if e.code == 404:
            raise GitHubGone(f"GitHub answered 404 for {what}") from None
        raise HelperError(f"GitHub answered {e.code} for {what}") from None
    except (urllib.error.URLError, OSError, ValueError):
        raise GitHubDown("GitHub couldn't be reached.") from None
    if len(raw) > limit:
        raise HelperError(f"{what} on GitHub is too big.")
    return raw


def fetch_key(src: str) -> dict:
    """approver-key.json from GitHub (public read, no token) -> what it lists, as a trust. GitHubDown (keep the pins),
    GitHubGone (404: hold) or HelperError (hold) otherwise. The hub plays no part in this."""
    if not repo_ok(src):
        raise HelperError("Give the approval page's repository as org/name (for example tim-approve/approve).")
    try:
        raw = _gh_get(f"/repos/{src}/contents/{KEY_FILE}", MAX_KEY_FILE)
    except GitHubDown:
        raise
    except GitHubGone as e:
        raise GitHubGone(f"{e} - {src} has no {KEY_FILE} any more (deleted, made private or gone).") from None
    except HelperError as e:
        raise HelperError(f"{e} - {src} has no readable {KEY_FILE}.") from None
    try:
        return clean_key_file(src, json.loads(raw.decode("utf-8")))
    except (ValueError, UnicodeDecodeError) as e:
        if str(e) == "site":
            raise HelperError(f"{KEY_FILE} in {src} was made for another website: it must name "
                              f"{pages_site(src.split('/')[0])} (make the passkeys on the page in that repo).") from None
        raise HelperError(f"{KEY_FILE} in {src} isn't a key file this helper can use.") from None


def last_ok(p: dict) -> float:
    """When GitHub last confirmed approver-key.json (trust.json "last_ok"; 0 = never)."""
    v = (_load_json(p["trust"], {}) or {}).get("last_ok", 0)
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0


def save_trust(p: dict, trust: dict, ok_at: float | None = None) -> None:
    """trust.json (600) + last_ok: the given time, else the one already recorded."""
    _save_private(p["trust"], {**{k: trust[k] for k in ("src", "rp", "origins", "pins")},
                               "last_ok": int(ok_at if ok_at is not None else last_ok(p))})


def refresh(p: dict, trust: dict) -> tuple:
    """`check`: look at approver-key.json on GitHub. (trust now in force, hold, lines to print).
    - GitHub answers with a good file: every pinned key it no longer lists is DROPPED here at once (removing is always
      safe: how the owner revokes a lost passkey from his phone); a key it lists that isn't pinned is NOT added
      (adding needs the owner at this machine: `approver`).
    - a 404 (file / repo deleted or made private), another refusal or a broken file: HOLD (no new project, no update).
    - a network error, a 5xx or a rate limit: the pinned keys keep counting (day-to-day needs no GitHub) - but NEW
      offers and helper updates only while GitHub confirmed the key file within FRESH (24 h; trust.json last_ok).
    The page's other files are never looked at: page edits never stop a machine."""
    try:
        now = fetch_key(trust["src"])
    except GitHubDown as e:
        age = time.time() - last_ok(p)
        if age > FRESH:
            return trust, True, [f"GitHub couldn't confirm your approval keys for {int(age // 3600)} hours ({e}). "
                                 "Projects already allowed here stay; NEW approvals and helper updates wait until GitHub "
                                 "answers again (so a passkey you revoked there can't be used meanwhile)."]
        return trust, False, [f"(Couldn't ask GitHub about {trust['src']}: {e} The pinned approval keys keep counting "
                              "for now; a key you dropped there is only seen once GitHub answers.)"]
    except HelperError as e:
        return trust, True, [f"WARNING: {e} No new project and no helper update is taken until it is back (the "
                             "keys pinned here stay)."]
    listed = now["pins"]
    keep = [x for x in trust["pins"] if x in listed]
    added = [x for x in listed if x not in trust["pins"]]
    gone = [pin_fp(x) for x in trust["pins"] if x not in listed]
    out = []
    trust = {**trust, "pins": keep}
    save_trust(p, trust, ok_at=time.time())   # GitHub confirmed the key file just now (last_ok)
    if gone:
        _log(p, f"approval key(s) dropped (no longer in {KEY_FILE} on GitHub): {', '.join(gone)}")
        out.append(f"Dropped {len(gone)} approval key(s) no longer listed in {KEY_FILE} on GitHub: "
                   + ", ".join(gone) + ".")
    if added:
        out.append(f"{len(added)} key(s) in {KEY_FILE} on GitHub are NOT trusted here: adding a key needs you at this "
                   f"machine (python3 \"{p['launch']}\" approver). If you didn't add them, someone may have your "
                   "GitHub account.")
    if not keep:
        out.append("This machine trusts no approval key now, so it takes no new project: pin your keys again here "
                   f"(python3 \"{p['launch']}\" approver).")
    return trust, not keep, out


def _answer_ok(a: object, trust: dict, ch: bytes) -> None:
    """The approval passkey's answer (WebAuthn assertion) over the challenge ch, on the approval page's website,
    user verified, signed by a PINNED key. Refused(why) otherwise."""
    if not isinstance(a, dict) or set(a) != {"id", "cd", "ad", "sig"}:
        raise Refused("shape")
    try:
        cd_raw, ad, sig = unb64u(a["cd"]), unb64u(a["ad"]), unb64u(a["sig"], 1400)
        unb64u(a["id"], 1400)
    except ValueError:
        raise Refused("shape") from None
    pin = next((p for p in trust["pins"] if p["id"] == a["id"]), None)
    if pin is None:
        raise Refused("key")
    try:
        cd = _client(cd_raw)
        got = unb64u(cd.get("challenge"), 256)
    except (ValueError, UnicodeDecodeError):
        raise Refused("binding") from None
    if cd.get("type") != "webauthn.get" or got != ch:
        raise Refused("binding")
    if cd.get("origin") != "https://" + trust["rp"] or cd.get("origin") not in trust["origins"] \
            or cd.get("crossOrigin") not in (None, False) or "topOrigin" in cd:
        raise Refused("origin")
    if len(ad) != 37 or ad[:32] != hashlib.sha256(trust["rp"].encode()).digest():
        raise Refused("origin")   # exactly 37 bytes: no attested data, no extensions in an assertion we accept
    if ad[32] & 0x05 != 0x05:      # UP + UV: the owner unlocked the passkey himself
        raise Refused("uv")
    data = ad + hashlib.sha256(cd_raw).digest()
    alg = pin["alg"]
    good = (es256_verify(unb64u(pin["x"]), unb64u(pin["y"]), sig, data) if alg == ES256 else
            ed25519_verify(unb64u(pin["x"]), sig, data) if alg == EDDSA else
            rs256_verify(unb64u(pin["n"]), unb64u(pin["e"]), sig, data))
    if not good:
        raise Refused("signature")


def approve_challenge(machine: str, key_fp: str, project: str, repo: str, n: int, t: int) -> bytes:
    """The 32 bytes the approval passkey signs for one project on one machine (homehub/machines.py and
    assets/approve-page/approve.js: exactly the same). t = when the hub made the link (unix seconds): the helper
    refuses one older than OFFER_TTL."""
    body = json.dumps({"key": key_fp, "machine": machine, "n": n, "project": project, "repo": repo, "t": t},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((APPROVE_CTX + "\n" + body).encode()).digest()


def update_challenge(sha: str, version: int, t: int, n: int) -> bytes:
    """The 32 bytes the approval passkey signs for a helper update (approve.js + homehub/machines.py: the same)."""
    body = json.dumps({"n": n, "sha": sha, "t": t, "version": version}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((UPDATE_CTX + "\n" + body).encode()).digest()


def project_folder(base: str, pid: str) -> str:
    """<projects folder>/<project id>: the id must be a plain slug; no link anywhere at the end, nothing outside."""
    if not isinstance(pid, str) or not _ID.fullmatch(pid) or pid in WINDOWS_NAMES:
        raise Refused("folder")
    base = os.path.abspath(base)
    if not os.path.isdir(base) or os.path.islink(base):
        raise Refused("folder")
    path = os.path.join(base, pid)
    if os.path.lexists(path) and (os.path.islink(path) or not os.path.isdir(path)):
        raise Refused("folder")
    if os.path.dirname(path) != base or os.path.realpath(path) != os.path.join(os.path.realpath(base), pid):
        raise Refused("folder")
    return path


def _client(raw: bytes) -> dict:
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("dupe")
            d[k] = v
        return d
    cd = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes)
    if not isinstance(cd, dict):
        raise ValueError("client")
    return cd


def _int(v: object, top: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v < top


def verify_offer(offer: object, trust: dict, machine: str, key_fp: str, last: int, login: str, base: str,
                 now: float | None = None, since: int = 0) -> dict:
    """One offer the hub relays -> the local entry {repo, n, folder}, or Refused(why). Checked here, never trusted:
    a pinned approval passkey signed exactly this machine + its current key + project + repo + counter + issued-at,
    with user verification, on the approval page's website (<org>.github.io); the counter is newer than any this
    machine took; the repo is on this computer's own GitHub login; the folder is derived here."""
    if not isinstance(offer, dict) or set(offer) != {"project", "repo", "n", "t", "a"}:
        raise Refused("shape")
    pid, repo, n, t, a = offer["project"], offer["repo"], offer["n"], offer["t"], offer["a"]
    if not isinstance(pid, str) or not _ID.fullmatch(pid):
        raise Refused("folder")
    if not _int(t, 2 ** 40) or not repo_ok(repo) or not _int(n, 2 ** 53):
        raise Refused("shape")
    _answer_ok(a, trust, approve_challenge(machine, key_fp, pid, repo, n, t))
    if n <= last or t < since:   # since = when the counter was reset here: nothing approved before it counts again
        raise Refused("old")
    now = time.time() if now is None else now
    if not now - OFFER_TTL <= t <= now + 600:
        raise Refused("stale")
    if not login:
        raise Refused("login")
    if _REPO.fullmatch(repo).group(1).lower() != login.lower():
        raise Refused("repo")
    return {"repo": repo, "n": n, "folder": project_folder(base, pid)}


def verify_update(upd: object, trust: dict, have: int, last: int, now: float | None = None, since: int = 0) -> dict:
    """A signed helper update the hub relays -> {sha, version, n}, or Refused(why): a pinned approval passkey signed
    exactly (sha, version, t, n) on the approval page's website, user verified; the version is HIGHER than this
    helper's (no downgrade, not the same again), n higher than any update this machine took (replay), and it was
    approved within a day (t, the same window as approvals: else "stale")."""
    if not isinstance(upd, dict) or set(upd) != {"sha", "version", "t", "n", "a"}:
        raise Refused("shape")
    sha, v, t, n = upd["sha"], upd["version"], upd["t"], upd["n"]
    if not isinstance(sha, str) or not _HEX64.fullmatch(sha) or not _int(v, 10 ** 6) or not _int(t, 2 ** 40) \
            or not _int(n, 2 ** 53):
        raise Refused("shape")
    _answer_ok(upd["a"], trust, update_challenge(sha, v, t, n))
    if v <= have or n <= last or t < since:
        raise Refused("old")
    now = time.time() if now is None else now
    if not now - OFFER_TTL <= t <= now + 600:   # the same window as approvals
        raise Refused("stale")
    return {"sha": sha, "version": v, "n": n}


def _log(p: dict, line: str) -> None:
    """The machine's own record of what it accepted / removed (accepted.log, 600; never sent anywhere)."""
    fd = os.open(p["log"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")


def machine_fp(p: dict) -> str:
    """This machine's key fingerprint (OpenSSH's SHA256 form; the hub binds offers to it)."""
    with open(p["pub"], encoding="utf-8") as f:
        parts = f.read().split()
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(parts[1])).digest()).decode().rstrip("=")


def _save_private(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def _load_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else default
    except (OSError, ValueError):
        return default


def load_list(p: dict) -> dict:
    d = _load_json(p["list"], {})
    pr = d.get("projects") if isinstance(d.get("projects"), dict) else {}
    last = d.get("last") if isinstance(d.get("last"), int) and not isinstance(d.get("last"), bool) else 0
    ref = d.get("refused") if isinstance(d.get("refused"), dict) else {}
    since = d.get("since") if isinstance(d.get("since"), int) and not isinstance(d.get("since"), bool) else 0
    return {"last": max(0, last), "projects": pr, "refused": ref, "since": max(0, since)}


def github_owner() -> str:
    """The GitHub login this computer's git uses (gh's login, else SSH's greeting); '' when none."""
    g = github_login()
    if not g["ok"]:
        return ""
    return g["v"].split(": ", 1)[-1]


def _clean_answer(ans: dict) -> tuple:
    offers, off, upd = ans.get("offers"), ans.get("off"), ans.get("update")
    if not isinstance(offers, list) or len(offers) > MAX_OFFERS or not isinstance(off, list) or len(off) > MAX_LIST \
            or not all(isinstance(x, str) and _ID.fullmatch(x) for x in off) \
            or not (upd is None or isinstance(upd, dict)):
        raise HelperError(ERRORS["bad"])
    return offers, off, upd


def _state(lst: dict) -> dict:
    return {"last": lst["last"], "have": [{"project": k, "n": int(v["n"])} for k, v in sorted(lst["projects"].items())],
            "refused": [{"project": k, "n": int(v["n"]), "why": v["why"]} for k, v in sorted(lst["refused"].items())]}


# ---------------------------------------------------------------- signed helper updates + the launcher
LAUNCHER = r'''#!/usr/bin/env python3
"""HomeHub machine helper launcher (written by homehub_helper.py; standard library only). Runs the helper next to it.
When that helper fails its own --selftest %d times in a row, it puts homehub_helper.py.prev back (the helper from
before the last signed update) and leaves "rollback" for the helper to tell the hub ("update failed: rolled back to
version N"). A self-test that only TIMES OUT never counts as a failure, and with no usable .prev the current helper
keeps running (this never stops for good)."""
import os, shutil, subprocess, sys

D = os.path.dirname(os.path.abspath(__file__))
H = os.path.join(D, "homehub_helper.py")
PREV, TRIES, FAILED = H + ".prev", os.path.join(D, "selftest_tries"), os.path.join(D, "update_failed")


def good(path):
    """True / False, or None when it couldn't be told (a timeout: never counted as a failure)."""
    try:
        r = subprocess.run([sys.executable, path, "--selftest"], capture_output=True, timeout=120, check=False)
    except subprocess.TimeoutExpired:
        return None
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and b"selftest ok" in r.stdout


def tries():
    try:
        with open(TRIES, encoding="utf-8") as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def set_tries(n):
    with open(TRIES, "w", encoding="utf-8") as f:
        f.write(str(n))


ok = good(H)
if ok is False:
    n = tries() + 1
    if n >= %d and os.path.isfile(PREV) and good(PREV) is True:
        shutil.copyfile(PREV, H)
        set_tries(0)
        with open(FAILED, "w", encoding="utf-8") as f:
            f.write("rollback")
        print("The last helper update didn't work on this computer: the previous helper is back (the hub is told).")
    elif n >= %d:
        set_tries(n)
        print("The helper doesn't pass its self-test and there is no previous one to go back to: running it anyway, "
              "but it takes no new projects and no updates.", file=sys.stderr)
        sys.exit(subprocess.call([sys.executable, H, "--untested"] + sys.argv[1:]))
    else:
        set_tries(n)
        print("The helper didn't pass its self-test. Run this again; after %d tries the previous helper is put back.",
              file=sys.stderr)
        sys.exit(1)
elif ok and tries():
    set_tries(0)
sys.exit(subprocess.call([sys.executable, H] + sys.argv[1:]))
''' % (SELFTEST_TRIES, SELFTEST_TRIES, SELFTEST_TRIES, SELFTEST_TRIES)


def write_launcher(p: dict) -> None:
    with open(p["launch"], "w", encoding="utf-8") as f:
        f.write(LAUNCHER)
    if os.name != "nt":
        os.chmod(p["launch"], stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)


def update_failed(p: dict) -> str:
    """The word left by a failed update or the launcher's rollback ('' = none)."""
    try:
        with open(p["failed"], encoding="utf-8") as f:
            w = f.read().strip()
    except OSError:
        return ""
    return w if w in UPDATE_WORDS else "rollback"


def _fail(p: dict, why: str) -> str:
    with open(p["failed"], "w", encoding="utf-8") as f:
        f.write(why)
    _log(p, f"helper update NOT installed ({why})")
    return why


def apply_update(p: dict, upd: object, trust: dict) -> str:
    """A signed helper update the hub relayed: '' (nothing newer / try again later), 'installed', or the failure word.
    The new bytes come from the approval repo on GitHub (any source would do: only the signed sha counts)."""
    if not isinstance(upd, dict) or not _int(upd.get("version"), 10 ** 6) or upd["version"] <= HELPER_VERSION:
        return ""   # nothing newer than this file (also: the update this machine already runs)
    st = _load_json(p["upd"], {})
    last = st.get("n") if _int(st.get("n"), 2 ** 53) else 0
    try:
        ent = verify_update(upd, trust, HELPER_VERSION, last, since=load_list(p)["since"])
    except Refused as e:
        return "old" if e.why == "old" else _fail(p, e.why)
    try:
        data = _gh_get(f"/repos/{trust['src']}/contents/{HELPER_NAME}", MAX_HELPER)
    except HelperError:
        return ""   # GitHub didn't give it now: the next check tries again
    if hashlib.sha256(data).hexdigest() != ent["sha"]:
        return _fail(p, "sha")
    m = re.search(rb"^HELPER_VERSION = ([0-9]{1,6})\b", data, re.M)
    if not m or int(m.group(1)) != ent["version"]:
        return _fail(p, "version")
    new = p["self"] + ".new"
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    _save_private(p["upd"], {"n": ent["n"], "version": ent["version"], "at": int(time.time())})   # used up now
    c, so, _ = _run([sys.executable, new, "--selftest"], timeout=120)
    if c != 0 or "selftest ok" not in so:
        os.remove(new)
        return _fail(p, "selftest")
    if os.path.isfile(p["self"]):
        shutil.copyfile(p["self"], p["self"] + ".prev")
    os.replace(new, p["self"])
    for f in (p["failed"], p["tries"]):
        if os.path.exists(f):
            os.remove(f)
    _log(p, f"helper updated to version {ent['version']} (sha {ent['sha'][:16]}..., n={ent['n']})")
    return "installed"


def _dry_round() -> bool:
    """The selftest's dry round, no network, nothing written: this machine's config + trust + list load, a sample
    offer and update go through the verifiers (and are refused as they must be), the commands' arguments parse."""
    p = _paths()
    _load_json(p["conf"], {})
    t = _load_json(p["trust"], None)
    if t is not None:
        try:
            clean_trust(t)
        except ValueError:
            pass   # an unusable trust.json is refused at use, not a broken helper
    load_list(p)
    sample = {"src": "org/approve", "rp": "org.github.io", "origins": ["https://org.github.io"], "pins": []}
    a = {"id": "AAAA", "cd": "e30", "ad": "AAAA", "sig": "AAAA"}
    for fn, args, want in ((verify_offer, ({"project": "p", "repo": "o/r", "n": 1, "t": 1, "a": a}, sample, "m",
                                            "SHA256:x", 0, "o", os.sep), "key"),
                           (verify_update, ({"sha": "0" * 64, "version": 9, "t": 1, "n": 1, "a": a}, sample, 1, 0), "key"),
                           (verify_offer, ("junk", sample, "m", "SHA256:x", 0, "o", os.sep), "shape")):
        try:
            fn(*args)
            return False
        except Refused as e:
            if e.why != want:
                return False
    parser().parse_args(["check"])
    parser().parse_args(["reset-counter"])
    parser().parse_args(["enrol", "--hub=https://x", "--machine=m", "--approver=o/r", "--keys=a,b"])
    return True


def selftest() -> int:
    """--selftest: this file's own checks (the update installs a new helper only when this passes in it; the launcher
    runs it before every start)."""
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46"
                        "bd25bf5f0595bbe24655141438e7a100b")   # RFC 8032 section 7.1, test 1
    try:
        good = ed25519_verify(pub, sig, b"") and not ed25519_verify(pub, sig, b"x") \
            and len(approve_challenge("m", "SHA256:x", "p", "o/r", 1, 1)) == 32 \
            and len(update_challenge("0" * 64, 1, 1, 1)) == 32 and sys.version_info >= (3, 9) and _dry_round()
    except (Exception, SystemExit):   # noqa: BLE001 - any crash in the dry round (argparse exits) = a broken helper
        good = False
    print("selftest ok" if good else "selftest FAILED")
    return 0 if good else 1


# ---------------------------------------------------------------- the approved-projects round
def sync(conf: dict, p: dict, quiet: bool = False, hold: bool = False) -> dict:
    """The approved-projects round: tell the hub what this machine holds, take its offers / off list / signed helper
    update, check each here, save the list, tell the hub the result. Returns {"added", "removed", "refused", "new",
    "update"}. hold (GitHub says the key file is gone, or no key is trusted): the "off" list is still applied (it only
    takes away), but no offer and no update is taken."""
    out = {"added": [], "removed": [], "refused": [], "new": [], "update": ""}
    trust = _load_json(p["trust"], None)
    try:
        trust = clean_trust(trust)
    except ValueError:
        if not quiet:
            print("No approval key is pinned on this machine yet, so it takes no projects. Run:\n"
                  f"  python3 \"{p['launch']}\" approver")
        return out
    hold = hold or not trust["pins"]
    age = time.time() - last_ok(p)
    if age > FRESH:   # every caller (check, approver, reset-counter, enrol): no new offer / update on unconfirmed keys
        hold = True
        if not quiet:
            print("GitHub hasn't confirmed your approval keys for over 24 hours: NEW approvals and helper updates wait "
                  "until it does (run the check again when GitHub answers). Projects already allowed here stay.")
    if UNTESTED:      # the launcher found this helper failing its self-test with nothing to go back to
        hold = True
        if not quiet:
            print("This helper fails its own self-test and there is no previous one: it takes NO new projects and NO "
                  "helper updates until that is fixed (set the machine up again from your approval page).")
    lst = load_list(p)
    mid, hub = conf["machine"], conf["hub"]
    now_runs = {"sha": self_sha(), "v": HELPER_VERSION}   # after an update: the installed file's (next run)

    def fields() -> dict:
        return {"kind": "offers", "machine": mid, "helper": now_runs["sha"], "approver": trust["src"],
                "pins": [{"id": x["id"], "fp": pin_fp(x)} for x in trust["pins"]],   # what THIS machine trusts
                "upd": {"v": now_runs["v"], "failed": "untested" if UNTESTED else update_failed(p)}, **_state(lst)}
    ans = send(hub, "/mx/offers", p, fields())
    offers, off, upd = _clean_answer(ans)
    for pid in off:
        if lst["projects"].pop(pid, None) is not None:
            out["removed"].append(pid)
            _log(p, f"removed {pid} (switched off on the hub)")
        lst["refused"].pop(pid, None)
    login, kfp = None, machine_fp(p)
    for o in [] if hold else sorted(offers, key=lambda o: o.get("n", 0) if isinstance(o, dict) and _int(o.get("n"), 2 ** 53) else 0):
        pid = o.get("project") if isinstance(o, dict) and isinstance(o.get("project"), str) \
            and _ID.fullmatch(o.get("project") or "") else None
        if pid and pid in lst["projects"] and lst["projects"][pid].get("n") == o.get("n"):
            continue   # already held (taken earlier): nothing to do
        if login is None:
            login = github_owner()
        try:
            ent = verify_offer(o, trust, mid, kfp, lst["last"], login, conf["folder"], since=lst["since"])
        except Refused as e:
            if pid and _int(o.get("n"), 2 ** 53):
                lst["refused"][pid] = {"n": o["n"], "why": e.why}
                out["refused"].append(f"{pid} ({e.why})")
            continue
        ent["added"] = int(time.time())
        lst["projects"][pid] = ent
        lst["refused"].pop(pid, None)
        lst["last"] = ent["n"]
        out["added"].append(pid)
        out["new"].append(f"{pid} ({ent['repo']})")
        _log(p, f"accepted {pid} repo={ent['repo']} n={ent['n']} key={o['a']['id'][:12]}")
    lst["refused"] = dict(sorted(lst["refused"].items(), key=lambda kv: -kv[1]["n"])[:MAX_LIST])
    _save_private(p["list"], lst)
    if not hold and upd is not None:
        out["update"] = apply_update(p, upd, trust)
        if out["update"] == "installed":
            now_runs.update(sha=upd["sha"], v=upd["version"])
    if out["added"] or out["removed"] or out["refused"] or out["update"] not in ("", "old"):
        send(hub, "/mx/offers", p, fields())   # the hub's page shows the result at once
    if not quiet:
        if hold and offers:
            print(f"{len(offers)} approval(s) wait on the hub; none taken while the approval keys are on hold.")
        if out["new"]:
            print("NEWLY ACCEPTED on this machine (check you approved each one; the log is "
                  f"{p['log']}):")
            for x in out["new"]:
                print(f"  + {x}")
        for k, words in (("added", "May run here now"), ("removed", "Taken off (switched off on the hub)"),
                         ("refused", "REFUSED by this machine")):
            if out[k]:
                print(f"{words}: " + ", ".join(out[k]))
        if update_failed(p) == "rollback":
            print(f"A helper update was rolled back on this computer: it runs version {now_runs['v']} again.")
        if out["update"] == "installed":
            print(f"The helper was UPDATED (a signed update you approved on your approval page). The previous one is "
                  f"kept as {p['self']}.prev.")
        elif out["update"] == "old":
            print("The hub offered a helper update that is older or was already used here: ignored.")
        elif out["update"]:
            print(f"A helper update was NOT installed ({out['update']}); this helper stays.")
        print(f"Projects that may run on this machine: {len(lst['projects'])}"
              + ("" if not lst["projects"] else " (" + ", ".join(sorted(lst["projects"])) + ")"))
    return out


def show_trust(trust: dict) -> None:
    print(f"\nThe approval key(s) this machine trusts - from {trust['src']} on GitHub, for the website "
          f"https://{trust['rp']} (compare with your approval page and the machine's row on My Stuff -> Projects):")
    for pin in trust["pins"]:
        print(f"  {pin_fp(pin)}")
    print("A key you take out of approver-key.json on GitHub is dropped here at the next check; a key you add there "
          "is only trusted after you run the approver step on this machine.")


def org_rule(trust: dict) -> None:
    org = trust["src"].split("/")[0]
    print(f"Rules: {org} is a GitHub organization of yours that holds only the approval page; the hub's GitHub write "
          "token can only reach your own account's repositories (\"Only select repositories\"), never that "
          "organization. Only run a set-up line you made yourself on your approval page.")


def pin_approver(p: dict, src: str | None, interactive: bool = True, want: list | None = None,
                 suggest: str | None = None) -> dict | None:
    """Pin approval keys from approver-key.json in the repo given HERE (src / asked; default the pinned one).
    want = the fingerprints the approval page printed in the set-up line: then GitHub's file must list exactly those
    and they are pinned without a question (the line itself is the owner at this machine). Otherwise NEW keys are
    pinned only on a typed "yes" (never without a person here); a pinned key no longer listed is just dropped. A first
    pin needs at least MIN_FIRST_PINS keys (phone + a backup). Returns the trust now in force (None = nothing)."""
    try:
        old = clean_trust(_load_json(p["trust"], None))
    except ValueError:
        old = None
    if src is None:
        default = (suggest or "").strip() or (old["src"] if old else "")
        if not interactive:
            src = default
        else:
            try:
                src = input("Your approval page's repository (org/name)"
                            f"{f' [{default}]' if default else ''}: ").strip()
            except EOFError:
                src = ""
            src = src or default
    if not src:
        print("No approval page named: this machine takes no projects until you run the approver step.")
        return old
    src = src.strip()
    if old is not None and src.lower() != old["src"].lower():
        print(f"\nThe approval page's repository would CHANGE: {old['src']} -> {src}. The helper never asks for this "
              "by itself: only go on if YOU started it.")
    new = fetch_key(src)
    fps = [pin_fp(x) for x in new["pins"]]
    if want is not None and sorted(want) != sorted(fps):
        raise HelperError(f"{KEY_FILE} in {src} on GitHub doesn't list exactly the keys your approval page showed in "
                          "the set-up line: nothing pinned. Make the line again on your approval page.")
    first = old is None or old["src"].lower() != new["src"].lower()
    if first and len(new["pins"]) < MIN_FIRST_PINS:
        raise HelperError(f"{KEY_FILE} in {src} lists {len(new['pins'])} approval passkey(s). Make two on your "
                          "approval page first (your phone and a backup: a security key or a second device), commit "
                          "the file, then run this again.")
    if not first:
        listed = new["pins"]
        keep = [x for x in old["pins"] if x in listed]
        added = [x for x in listed if x not in old["pins"]]
        gone = [pin_fp(x) for x in old["pins"] if x not in listed]
        old = {**old, "pins": keep}
        save_trust(p, old, ok_at=time.time())   # GitHub just confirmed the keys that stay (last_ok)
        if gone:   # dropping a key never needs a question
            _log(p, f"approval key(s) dropped (no longer in {KEY_FILE} on GitHub): {', '.join(gone)}")
            print("Dropped (no longer on GitHub): " + ", ".join(gone))
        if not added:
            print(f"The approval keys in {new['src']} are the ones pinned here.")
            return old
    print(f"\n{KEY_FILE} in {new['src']} on GitHub names {len(new['pins'])} approval key(s) for https://{new['rp']}:")
    ofp = {pin_fp(x) for x in old["pins"]} if old and not first else set()
    for f in fps:
        print(f"  {f}" + ("" if first else "  (already trusted)" if f in ofp else "  (NEW)"))
    if old and first:
        print(f"  repository: {old['src']} -> {new['src']}")
    org_rule(new)
    if first:   # a first pin (or another approval repo): the owner types the org's name, also with the line's --keys
        org = new["src"].split("/")[0]
        bar = "=" * 64
        print(f"\n{bar}\n   APPROVAL ORGANIZATION:   {org.upper()}\n   website: https://{new['rp']}\n{bar}")
        print("Check this is YOUR approval organization - the page you opened from your own bookmark. A lookalike "
              "page would name another one.")
        try:
            said = typed(f"Type the organization's name ({org}) to trust its keys, anything else changes nothing: "
                         ) if interactive or want is not None else ""
        except EOFError:
            said = ""
        if said.lower() != org.lower():
            print("Nothing changed." + ("" if old else " This machine takes no projects until you pin its keys."))
            return old
    elif want is not None:
        print("They are the keys your approval page showed in the set-up line.")
    else:
        print("Only say yes if these match the fingerprints your approval page shows.")
        try:
            said = typed('Type "yes" to trust them, anything else changes nothing: ') if interactive else ""
        except EOFError:
            said = ""
        if said != "yes":
            print("Nothing changed." + ("" if old else " This machine takes no projects until you pin its keys."))
            return old
    save_trust(p, new, ok_at=time.time())
    _log(p, f"approval keys pinned from {new['src']}: {len(new['pins'])} key(s)")
    print("Pinned.")
    return new


# ---------------------------------------------------------------- what the owner sees here
def show(rep: dict) -> bool:
    print("\nThis machine:")
    for k in REPORT_KEYS:
        r = rep[k]
        print(f"  {'OK     ' if r['ok'] else 'MISSING'} {WORDS[k]}" + (f" ({r['v']})" if r["v"] else ""))
    miss = [k for k in REPORT_KEYS if not rep[k]["ok"]]
    if miss:
        print("\nWhat to do (then run the check again):")
        for k in miss:
            print("  - " + HINTS[k])
    else:
        print("\nReady.")
    return not miss


def typed(prompt: str) -> str:
    """A confirmation the owner TYPES (an org name, "yes"): read from the terminal itself (/dev/tty; CONIN$ on
    Windows), never from a pipe - a pasted line can't feed it. '' when there is no terminal (= nothing confirmed)."""
    try:
        if os.name == "nt":
            with open("CONIN$", "r", encoding="utf-8") as tin, open("CONOUT$", "w", encoding="utf-8") as tout:
                tout.write(prompt)
                tout.flush()
                return tin.readline().strip()
        with open("/dev/tty", "r", encoding="utf-8") as tin, open("/dev/tty", "w", encoding="utf-8") as tout:
            tout.write(prompt)
            tout.flush()
            return tin.readline().strip()
    except OSError:
        print(f"{prompt}(no terminal here: nothing is confirmed)")
        return ""


def _ask(q: str, default: str, yes: bool) -> str:
    if yes:
        return default
    try:
        a = input(q).strip()
    except EOFError:
        a = ""
    return a or default


def enrol(a) -> int:
    # the one-time token comes in the environment, never the arguments (`ps` shows those to every local user); it is
    # taken out at once so nothing this file runs (git, gh, ssh, claude) inherits it
    a.token = os.environ.pop("HOMEHUB_SETUP_TOKEN", "").strip()
    if not _ID.fullmatch(a.machine or "") or not _TOKEN.fullmatch(a.token or ""):
        raise HelperError("The set-up line looks cut off. Make it again on your approval page.")
    want = None
    if a.keys is not None:
        want = [x for x in a.keys.split(",") if x]
        if not MIN_FIRST_PINS <= len(want) <= MAX_PINS or not all(_PINFP.fullmatch(x) for x in want) \
                or not a.approver or not repo_ok(a.approver):
            raise HelperError("The set-up line looks cut off. Make it again on your approval page.")
    hub = _hub_url(a.hub)
    p = _paths()
    if os.path.exists(p["conf"]):
        print("This computer is already set up for the hub; going on replaces its key.")
    folder = check_folder(a.folder if a.folder is not None else
                          _ask("Projects folder [~/projects]: ", "~/projects", a.yes))
    if not os.path.isdir(folder):
        if _ask(f"{folder} doesn't exist. Make it? [Y/n] ", "y", a.yes).lower() not in ("y", "yes"):
            raise HelperError("Nothing changed: no projects folder.")
        os.makedirs(folder, exist_ok=True)
    os.makedirs(p["dir"], exist_ok=True)
    if os.name != "nt":
        os.chmod(p["dir"], stat.S_IRWXU)
    me = os.path.abspath(__file__)
    if me != os.path.abspath(p["self"]):
        shutil.copyfile(me, p["self"])
    write_launcher(p)
    # the NEW key is made next to the old one and only takes its place once the hub took it: a used or wrong code
    # (e.g. an old line pasted again) never breaks a machine that is already set up
    pn = {**p, "key": p["key"] + ".new", "pub": p["key"] + ".new.pub"}
    pub = make_key(pn, a.machine)
    rep = report(folder)
    osname = {"linux": "linux", "darwin": "mac", "win32": "windows"}.get(sys.platform, "other")
    try:
        send(hub, "/mx/enrol", pn, {"kind": "enrol", "machine": a.machine, "token": a.token, "key": pub,
                                    "folder": os.path.basename(folder), "os": osname, "helper": self_sha(),
                                    "report": rep})
    except HelperError:
        for f in (pn["key"], pn["pub"]):
            if os.path.exists(f):
                os.remove(f)
        raise
    os.replace(pn["key"], p["key"])
    os.replace(pn["pub"], p["pub"])
    with open(p["conf"], "w", encoding="utf-8") as f:
        json.dump({"hub": hub, "machine": a.machine, "folder": folder, "enrolled": int(time.time())}, f)
    # the approval keys come from GitHub, from the repo the approval page's line names (never the hub); T-027's pins
    # (the hub's own website) and the first T-028 build's trust (a pinned page) are dropped
    if os.path.exists(p["trust"]):
        try:
            clean_trust(_load_json(p["trust"], None))
        except ValueError:
            os.remove(p["trust"])
    print(f"Connected to the hub as machine '{a.machine}'.")
    c, so, _ = _run([_keygen(), "-lf", p["pub"]])
    if c == 0 and len(so.split()) > 1:
        print(f"Its key: {so.split()[1]} - compare it with the key shown on the machine's row on My Stuff -> Projects.")
    show(rep)
    try:
        trust = pin_approver(p, a.approver if want is not None else None, interactive=want is None, want=want,
                             suggest=a.approver)
    except HelperError as err:
        trust = None
        print(f"\nNo approval key pinned: {err}")
    if trust is None or not trust["pins"]:
        print("\nThis machine takes no projects until you pin your approval page's keys:\n"
              f"  python3 \"{p['launch']}\" approver")
    else:
        show_trust(trust)
        try:   # tells the hub which keys THIS machine trusts (its page shows them) and picks up approvals
            sync({"hub": hub, "machine": a.machine, "folder": folder}, p)
        except HelperError as err:
            print(f"(Couldn't fetch approvals now: {err})")
    print(f"\nTo check again later (and pick up projects you approved): python3 \"{p['launch']}\" check")
    return 0


def _conf(p: dict) -> dict:
    try:
        with open(p["conf"], encoding="utf-8") as f:
            conf = json.load(f)
        if isinstance(conf, dict) and conf.get("hub") and conf.get("machine"):
            return conf
    except (OSError, ValueError):
        pass
    raise HelperError("This computer isn't set up yet: run the set-up line from your approval page.")


def check(_a) -> int:
    p = _paths()
    conf = _conf(p)
    folder = str(conf.get("folder") or "")
    rep = report(folder)
    send(conf["hub"], "/mx/check", p, {"kind": "check", "machine": conf["machine"], "helper": self_sha(),
                                       "report": rep})
    print("Sent to the hub.")
    show(rep)
    print("")
    hold = False
    try:
        trust = clean_trust(_load_json(p["trust"], None))
    except ValueError:
        trust = None
    if trust is not None:
        trust, hold, lines = refresh(p, trust)
        for x in lines:
            print(x)
    sync(conf, p, hold=hold)
    return 0


def approver(a) -> int:
    p = _paths()
    conf = _conf(p)
    trust = pin_approver(p, a.repo, interactive=True)
    if trust is not None:
        show_trust(trust)
        sync(conf, p)
    return 0


def reset_counter(_a) -> int:
    """`homehub.py reset-counter` (typed yes, at this machine): the approval counter starts again at 0. For when it got
    so high that the approval page refuses the next number (above 10^12). Projects already allowed stay; the hub's
    links start low again at the next check."""
    p = _paths()
    conf = _conf(p)
    lst = load_list(p)
    print(f"The newest approval number this machine took is {lst['last']}. A last resort: after a reset, only "
          "approvals you make from now on count (older ones are refused).")
    try:
        said = typed('Type "yes" to start the counter again at 0: ')
    except EOFError:
        said = ""
    if said != "yes":
        print("Nothing changed.")
        return 0
    lst["last"] = 0
    lst["since"] = int(time.time())   # nothing approved before now counts again (no replay of older approvals)
    _save_private(p["list"], lst)
    _log(p, "approval counter reset to 0 (at this machine)")
    print("Reset.")
    try:
        sync(conf, p)
    except HelperError as err:
        print(f"(Couldn't tell the hub now: {err} It hears it at the next check.)")
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="homehub.py", description="HomeHub machine helper (S5a + S5b).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enrol", help="connect this computer to the hub (the set-up line from your approval page)")
    e.add_argument("--hub", required=True)
    e.add_argument("--machine", required=True)
    e.add_argument("--folder", default=None, help="the projects folder (default: ask; ~/projects)")
    e.add_argument("--approver", default=None, help="your approval page's repository, org/name")
    e.add_argument("--keys", default=None, help="the approval keys' fingerprints your approval page showed (comma)")
    e.add_argument("--yes", action="store_true", help="take the defaults without asking")
    sub.add_parser("check", help="send the environment report again and pick up projects you approved")
    ap_ = sub.add_parser("approver", help="pin your approval page's keys from GitHub (asks a typed yes)")
    ap_.add_argument("--repo", default=None, help="org/name of your approval page's repository (default: ask)")
    sub.add_parser("reset-counter", help="start the approval counter again at 0 (asks a typed yes)")
    return ap


def main(argv: list | None = None) -> int:
    global UNTESTED
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--selftest"]:
        return selftest()
    if argv[:1] == ["--untested"]:   # only ever takes away: no offers, no updates (check + the off list still work)
        UNTESTED, argv = True, argv[1:]
    a = parser().parse_args(argv)
    try:
        return {"enrol": enrol, "check": check, "approver": approver, "reset-counter": reset_counter}[a.cmd](a)
    except HelperError as err:
        print(f"Not done: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
