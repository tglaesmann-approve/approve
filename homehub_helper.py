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
  autostart - (T-031) makes this computer start the helper's heartbeat loop by itself, as THIS user, no admin: a
           systemd user unit (Linux / Pi), a LaunchAgent (Mac), a scheduled task at sign-in (Windows). A step that
           needs admin (systemd linger: start before anyone signs in) is printed as a line to copy, never done here.
           `autostart --off` takes it away again. Enrol offers it at the end.
  loop   - what auto-start runs (through the launcher): every few minutes (default 5, at most once a minute) a
           heartbeat to the hub = the same signed /mx/check, with the boot health check (disk space, Tailscale,
           auto-start; the hub adds the clock and the report has Claude Code + the git login). The hub alerts the
           owner when a machine goes silent and when it comes back or restarted. The loop takes no offers and no
           updates (a `check` the owner runs does), never runs anything the hub sends, and stops for good when the hub
           doesn't know the machine or its key any more (a removed machine must not count wrong tries against his
           address).
  install - (T-033) "check this computer", safe to run again: takes a newer PLATFORM install list the owner authorized
           with his passkey on the approval page (relayed by the hub, every check made HERE: pinned key, chain,
           default branch, the file at exactly that commit in the approval repo), installs what is missing for THIS
           user (Windows: winget --scope user), queues admin items, opens the sign-ins, sends the hub words only.
           T-034: ONE Bitwarden sign-in first can stand in for the Tailscale and GitHub sign-ins (two items in the
           vault folder "Project registry" (T-035), each into its tool's own store; bw locked again; use_vault).
           Claude Code keeps its own /login.
  admin  - (T-033) in an admin session (SSH over Tailscale, or Run as administrator): shows the queued admin items,
           reads the list again from GitHub, and installs them for every user only on a typed "yes".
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
HELPER_VERSION = 6       # this file's own version: a signed update must name a HIGHER one (no downgrade)
HELPER_DATE = "2026-12-19"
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
UNREACHABLE = "Couldn't reach the hub. Check the internet connection and try again."
_SAFE = re.compile(r"[^A-Za-z0-9 ._+()/:@-]")
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,100}")


class HelperError(Exception):
    def __init__(self, text: str = "", word: str = ""):
        super().__init__(text)
        self.word = word   # send(): the hub's fixed error word, or "net" (the hub couldn't be reached)


# ---------------------------------------------------------------- places
def _known_folder(csidl: int) -> str:
    """A Windows known folder from the shell API (never from an environment variable the user can set); '' elsewhere."""
    if os.name != "nt":
        return ""
    try:
        import ctypes  # noqa: PLC0415 - Windows only
        buf = ctypes.create_unicode_buffer(520)
        if ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf) == 0:
            return buf.value
    except (ImportError, AttributeError, OSError):
        pass
    return ""


# T-033 fix round: the ADMIN copy of this file (C:\ProgramData\HomeHub\homehub.py, Administrators + SYSTEM only,
# put there by the elevated SSH set-up with its SHA-256 checked) is the ONLY thing `admin` runs from. In that copy every
# path, the GitHub address and the state come from fixed places, never from the user's environment or files.
ADMIN_DIR = os.path.join(_known_folder(0x23), "HomeHub") if os.name == "nt" else ""   # CSIDL_COMMON_APPDATA
ADMIN_FILE = "homehub.py"
ADMIN_MODE = bool(ADMIN_DIR) and os.path.normcase(os.path.dirname(os.path.abspath(__file__))) == os.path.normcase(ADMIN_DIR)


def program_files() -> str:
    return _known_folder(0x26)   # CSIDL_PROGRAM_FILES


def admin_python() -> str:
    """The all-users Python the admin step runs with (installed by the elevated set-up, under Program Files)."""
    pf = program_files()
    return os.path.join(pf, "Python312", "python.exe") if pf else ""


def admin_line() -> str:
    """What the owner types in an admin session (SSH via Tailscale) to OK admin items."""
    py = admin_python() or r"C:\Program Files\Python312\python.exe"
    copy = (ADMIN_DIR or r"C:\ProgramData\HomeHub") + "\\" + ADMIN_FILE
    return '"' + py + '" -I "' + copy + '" admin'


def config_dir() -> str:
    if ADMIN_MODE:   # the admin copy keeps its own trust + list state next to itself (admin-only)
        return ADMIN_DIR
    over = os.environ.get("HOMEHUB_HELPER_CONFIG")
    if over:
        return os.path.abspath(over)
    if os.name == "nt":
        return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "homehub-helper")
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "homehub-helper")


def _paths() -> dict:
    d = config_dir()
    return {"dir": d, "key": os.path.join(d, "machine_key"), "pub": os.path.join(d, "machine_key.pub"),
            "conf": os.path.join(d, "config.json"),
            "self": os.path.join(d, ADMIN_FILE if ADMIN_MODE else "homehub_helper.py"),
            "trust": os.path.join(d, "trust.json"), "list": os.path.join(d, "projects.json"),
            "log": os.path.join(d, "accepted.log"), "launch": os.path.join(d, LAUNCHER_NAME),
            "upd": os.path.join(d, "update.json"), "failed": os.path.join(d, "update_failed"),
            "tries": os.path.join(d, "selftest_tries"), "platform": os.path.join(d, "platform.json"),
            "admin": os.path.join(d, "admin.json"), "offer_upd": os.path.join(d, "update_offer.json")}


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
    if _which("git"):   # T-033: Git for Windows' credential manager (its account NAMES only; never a token)
        c, so, _ = _run(["git", "credential-manager", "github", "list"], timeout=30, env={"GCM_INTERACTIVE": "never"})
        names = [w.strip() for w in so.splitlines() if _LOGIN.fullmatch(w.strip())] if c == 0 else []
        if names:
            return {"ok": True, "v": _short("gcm: " + names[0])}
    return {"ok": False, "v": ""}


def claude_signed_in() -> dict:
    """Signed in = Claude Code recorded an account (~/.claude.json "oauthAccount"; only whether it is there is read).
    T-034 review: a long-lived token never counts (Claude Code keeps its own /login: Remote Control needs it)."""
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
            if e.code >= 500:   # the hub (or the tunnel in front of it) is down: not the hub's refusal
                raise HelperError(UNREACHABLE, "net") from None
            # no word from the hub itself (a bare 404 / 400, a page from something in front of it): "http" - the
            # loop never stops for good on it (only on the hub's own JSON words), it waits longer
            w = "token" if e.code == 404 else "slow" if e.code == 429 else "bad"
            raise HelperError(ERRORS[w], "slow" if w == "slow" else "http") from None
    except (urllib.error.URLError, OSError, ValueError):
        raise HelperError(UNREACHABLE, "net") from None
    if not isinstance(ans, dict):
        raise HelperError(ERRORS["bad"], "http")
    if not ans.get("ok"):
        w = str(ans.get("error"))
        raise HelperError(ERRORS.get(w, ERRORS["bad"]), w if w in ERRORS else "http")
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
    over = "" if ADMIN_MODE else os.environ.get("HOMEHUB_HELPER_GITHUB_API", "")
    if over and re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", over):
        return over
    return GITHUB_API


def _admin_tls() -> "ssl.SSLContext":
    """The admin copy's TLS: the Windows certificate stores read through the API (ssl.enum_certificates), NOT
    set_default_verify_paths (it would take SSL_CERT_FILE / SSL_CERT_DIR from the user's environment). The standard
    library can't open the LocalMachine store alone: enum_certificates reads the system stores as this account sees
    them (LocalMachine + this account's own); noted in docs/rules/projects.md."""
    import ssl  # noqa: PLC0415
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode, ctx.check_hostname = ssl.CERT_REQUIRED, True
    if hasattr(ssl, "enum_certificates"):
        for store in ("CA", "ROOT"):
            for cert, enc, trust in ssl.enum_certificates(store):
                if enc == "x509_asn" and (trust is True or "1.3.6.1.5.5.7.3.1" in trust):
                    try:
                        ctx.load_verify_locations(cadata=cert)
                    except ssl.SSLError:
                        pass
    else:   # not Windows (tests): the platform's default store
        ctx.load_default_certs()
    return ctx


def _opener() -> urllib.request.OpenerDirector:
    """urllib for GitHub. The admin copy: NO proxy from the environment (ProxyHandler({})) and its own TLS store."""
    if ADMIN_MODE:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                           urllib.request.HTTPSHandler(context=_admin_tls()))
    return urllib.request.build_opener()


class GitHubDown(HelperError):
    """GitHub couldn't answer properly: a network error, a 5xx, its rate limit. The pinned keys keep counting."""


class RateLimited(GitHubDown):
    """GitHub's rate limit for this address is used up (also: the pins keep counting)."""


class GitHubGone(HelperError):
    """A 404: the key file or the whole repo is gone (deleted, made private). A deliberate HOLD."""


def _gh_get(path: str, limit: int, accept: str = "application/vnd.github.raw+json") -> bytes:
    """One GET to api.github.com's contents API (raw, no token). GitHubGone for a 404, GitHubDown for a network
    error / 5xx / rate limit, HelperError for any other answer that isn't 200 (a hold too)."""
    req = urllib.request.Request(_api_base() + path, headers={
        "Accept": accept, "User-Agent": "homehub-helper/1",
        "X-GitHub-Api-Version": "2022-11-28"})
    what = path.split("/contents/")[-1].split("?")[0]
    try:
        with _opener().open(req, timeout=30) as r:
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
import os, shutil, subprocess, sys, time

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


def once(args):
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
            print("The helper doesn't pass its self-test and there is no previous one to go back to: running it "
                  "anyway, but it takes no new projects and no updates.", file=sys.stderr)
            return subprocess.call([sys.executable, H, "--untested"] + args)
        else:
            set_tries(n)
            print("The helper didn't pass its self-test. Run this again; after %d tries the previous helper is put "
                  "back.", file=sys.stderr)
            return 1
    elif ok and tries():
        set_tries(0)
    return subprocess.call([sys.executable, H] + args)


ARGS = sys.argv[1:]
if ARGS[:1] == ["loop"] and "--once" not in ARGS:
    # auto-start's heartbeat (T-031): the helper again after a crash (a minute later) or at once when it changed
    # (exit 75, after a signed update: self-tested first, like every start); 0 = it stopped for good
    while True:
        rc = once(ARGS)
        if rc == 0:
            sys.exit(0)
        time.sleep(5 if rc == 75 else 60)
sys.exit(once(ARGS))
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
    c, so, _ = _run([sys.executable, *(["-I"] if ADMIN_MODE else []), new, "--selftest"], timeout=120)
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
    parser().parse_args(["loop", "--once"])
    parser().parse_args(["autostart", "--every", "5"])
    parser().parse_args(["install", "--no-signin"])
    parser().parse_args(["install", "--vault-dir", "x", "--no-vault"])
    parser().parse_args(["admin", "--list"])
    parser().parse_args(["admin-setup", "--approver=o/r", "--keys=a,b"])
    parser().parse_args(["admin-update"])
    load_platform(p)
    if clean_install_list(b'{"v":1,"packages":[{"id":"Git.Git","source":"winget","version":"2.0","admin":false,'
                          b'"url":"https://git-scm.com/"}]}')["packages"][0]["id"] != "Git.Git":
        return False
    try:
        verify_list_auth({"repo": "org/approve", "base": "0" * 40, "head": "1" * 40, "kind": "list", "n": 1, "t": 1,
                          "path": PLATFORM_PATH, "list": "0" * 64, "a": a}, sample, {})
        return False
    except Refused as e:
        if e.why != "key":
            return False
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
    out = {"added": [], "removed": [], "refused": [], "new": [], "update": "", "lists": []}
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
    out["lists"] = ans.get("lists") if isinstance(ans.get("lists"), list) else []   # T-033: checked in take_lists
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
    if upd is not None and not ADMIN_MODE:
        _save_private(p["offer_upd"], upd)   # T-033: the admin copy takes it in `admin-update` (checks it all itself)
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


# ---------------------------------------------------------------- T-031: boot health check, heartbeat, auto-start
HEALTH_KEYS = ("disk", "tailscale", "autostart")   # the hub adds the clock (homehub/machines.py HEALTH_KEYS)
BEAT_DEFAULT, BEAT_MAX = 5, 60   # heartbeat minutes: at most once a minute, at least once an hour (the hub: the same)
REPORT_EVERY = 3600              # the full report (gh / ssh / claude) at the loop's start, then once an hour
RESTART = 75                     # loop's exit code "start me again" (the helper file changed): the launcher does
STOP_WORDS = ("unknown", "signature", "token")   # the hub's own JSON words it counts against the address: stop
HOLD_WORDS = ("off", "paused", "time")             # refused but not counted: try again in an hour
BACKOFF = (15, 60)                                 # minutes: "bad" / a bare HTTP answer waits 15, doubling to 60
SERVICE = "homehub-helper"       # systemd user unit
AGENT = "com.homehub.helper"     # launchd LaunchAgent
TASK = "HomeHub helper"          # Windows scheduled task
_sleep = time.sleep              # the loop's wait (tests replace it here, never time.sleep itself)
DISK_MIN = 2 * 10 ** 9           # bytes free in the projects folder's disk; and under 95% used


def _gb(n: float) -> str:
    return f"{n / 1e9:.1f} GB free" if n < 10e9 else f"{n / 1e9:.0f} GB free"


def disk_state(folder: str) -> dict:
    where = folder if folder and os.path.isdir(folder) else os.path.expanduser("~")
    try:
        u = shutil.disk_usage(where)
    except OSError:
        return {"ok": False, "v": "unknown"}
    return {"ok": u.free >= DISK_MIN and u.used < 0.95 * u.total, "v": _short(_gb(u.free))}


def tailscale_state() -> dict:
    """Only Tailscale's state word is read (never its addresses or peers)."""
    ts = _which("tailscale", ("/Applications/Tailscale.app/Contents/MacOS/Tailscale",
                              r"C:\Program Files\Tailscale\tailscale.exe"))
    if not ts:
        return {"ok": False, "v": "not installed"}
    c, so, _ = _run([ts, "status", "--json", "--peers=false"], timeout=15)
    try:
        st = json.loads(so).get("BackendState", "") if so.strip() else ""
    except (ValueError, AttributeError):
        st = ""
    words = {"Running": "running", "Stopped": "stopped", "NeedsLogin": "needs sign-in", "NeedsMachineAuth":
             "needs approval", "Starting": "starting"}
    return {"ok": st == "Running", "v": words.get(st, "not running")}


def _system() -> str:
    return "windows" if os.name == "nt" else "mac" if sys.platform == "darwin" else "linux"


def _unit_path() -> str:
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "systemd", "user",
                        SERVICE + ".service")


def _agent_path() -> str:
    return os.path.expanduser(f"~/Library/LaunchAgents/{AGENT}.plist")


def autostart_state() -> dict:
    sysname = _system()
    if sysname == "windows":
        on = _run(["schtasks", "/Query", "/TN", TASK], timeout=20)[0] == 0
    else:
        on = os.path.isfile(_unit_path() if sysname == "linux" else _agent_path())
    return {"ok": on, "v": "on" if on else "off"}


def health(folder: str) -> dict:
    return {"disk": disk_state(folder), "tailscale": tailscale_state(), "autostart": autostart_state()}


def boot_time() -> int:
    """When this computer last started (seconds, to the minute; 0 = unknown): the hub tells "restarted" from it."""
    t = 0.0
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/stat", encoding="ascii") as f:
                t = float(next(x.split()[1] for x in f if x.startswith("btime ")))
        elif sys.platform == "darwin":
            m = re.search(r"sec = ([0-9]+)", _run(["sysctl", "-n", "kern.boottime"], timeout=10)[1])
            t = float(m.group(1)) if m else 0.0
        elif os.name == "nt":
            import ctypes
            k = ctypes.windll.kernel32   # type: ignore[attr-defined]
            k.GetTickCount64.restype = ctypes.c_uint64
            t = time.time() - k.GetTickCount64() / 1000.0
    except (OSError, ValueError, StopIteration, AttributeError):
        t = 0.0
    return max(0, int(t // 60 * 60)) if 0 < t < 2 ** 40 else 0


def _every(v: object) -> int:
    try:
        n = int(str(v).strip()) if v not in (None, "") else BEAT_DEFAULT
    except ValueError:
        raise HelperError(f"The heartbeat must be a whole number of minutes from 1 to {BEAT_MAX}.") from None
    if not 1 <= n <= BEAT_MAX:
        raise HelperError(f"The heartbeat must be a whole number of minutes from 1 to {BEAT_MAX}.")
    return n


def _loop_log(p: dict, line: str) -> None:
    """The loop's own short record (loop.log next to the helper; it runs without a window). Kept under 256 KB."""
    print(line, flush=True)
    path = os.path.join(p["dir"], "loop.log")
    try:
        if os.path.isfile(path) and os.path.getsize(path) > 256 * 1024:
            with open(path, encoding="utf-8", errors="replace") as f:
                keep = f.read()[-64 * 1024:]
            with open(path, "w", encoding="utf-8") as f:
                f.write(keep)
        with open(path, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")
    except OSError:
        pass


def beat_fields(conf: dict, rep: dict, every: int, loop: bool, sha: str | None = None) -> dict:
    folder = str(conf.get("folder") or "")
    return {"kind": "check", "machine": conf["machine"], "helper": sha or self_sha(), "report": rep,
            "health": health(folder), "beat": {"boot": boot_time(), "every": every, "loop": loop}}


def loop(a) -> int:
    """The heartbeat (what auto-start runs, through the launcher). Never takes offers or updates, never runs
    anything the hub sends. 0 = stopped for good (the hub doesn't know this machine / its key), RESTART = the
    helper file changed (the launcher self-tests the new one and starts it)."""
    p = _paths()
    conf = _conf(p)
    every = _every(a.every if a.every is not None else conf.get("every"))
    sha = self_sha()
    rep, rep_at, said, n, back = None, 0.0, None, 0, 0
    while True:
        if self_sha() != sha:
            _loop_log(p, "The helper file changed: starting it again.")
            return RESTART
        if rep is None or time.time() - rep_at > REPORT_EVERY:
            rep, rep_at = report(str(conf.get("folder") or "")), time.time()
        wait = every * 60
        try:
            send(conf["hub"], "/mx/check", p, beat_fields(conf, rep, every, True, sha))
            word = "ok"
        except HelperError as err:
            word = err.word or "net"
            if word in STOP_WORDS:
                _loop_log(p, f"Heartbeat STOPPED: {err} Run the check by hand once it's fixed; auto-start begins "
                             "again at the next start of this computer.")
                return 0
            if word == "slow":
                wait = max(wait, 15 * 60)
            elif word in HOLD_WORDS:
                wait = max(wait, 60 * 60)
            elif word in ("bad", "http"):
                back = min(BACKOFF[1], back * 2 if back else BACKOFF[0])
                wait = max(wait, back * 60)
            if word != said:
                _loop_log(p, f"Heartbeat not taken ({word}): {err} Trying again in {wait // 60} min.")
        if word not in ("bad", "http"):
            back = 0
        if word == "ok" and said != "ok":
            _loop_log(p, f"Heartbeat on: machine '{conf['machine']}' tells the hub every {every} min.")
        said, n = word, n + 1
        if a.once:
            return 0 if word == "ok" else 1
        _sleep(wait)


def _xml(t: str) -> str:
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _service_cmds(cmds: list) -> bool:
    """Runs the service manager's FIXED commands (as this user). HOMEHUB_HELPER_NO_SERVICE (tests only): writes the
    files but runs nothing (prints what it would run)."""
    if os.environ.get("HOMEHUB_HELPER_NO_SERVICE"):
        for c in cmds:
            print("(test: would run) " + " ".join(c))
        return True
    ok = True
    for c in cmds:
        rc = _run(c, timeout=60)[0]
        ok = ok and (rc == 0 or c[:2] == ["launchctl", "bootout"])   # bootout of nothing loaded = fine
    return ok


_WIN_USER = re.compile(r"[A-Za-z0-9._ -]{1,64}(\\[A-Za-z0-9._ $-]{1,64})?")
_WIN_PATH = re.compile(r"[A-Za-z]:\\[^\"%^&|<>!\r\n\t]{1,240}")


def admin_task_line(pyw: str, launcher: str, user: str) -> str:
    """The admin fallback on Windows: one fully explicit schtasks line (no file anyone could have changed). Every
    value checked and quoted; '' when one can't be carried safely (cmd's % ^ & | < > ! or a quote)."""
    if not (_WIN_USER.fullmatch(user) and _WIN_PATH.fullmatch(pyw) and _WIN_PATH.fullmatch(launcher)):
        return ""
    tr = f'\\"{pyw}\\" \\"{launcher}\\" loop'
    if len(tr) > 261:   # schtasks /TR's limit
        return ""
    return f'schtasks /Create /TN "{TASK}" /SC ONLOGON /RU "{user}" /RL LIMITED /TR "{tr}" /F'


def install_autostart(p: dict) -> bool:
    """The heartbeat loop starts by itself, as THIS user (no admin). A step that needs admin is printed, not done."""
    write_launcher(p)   # the launcher with the loop (an older set-up has one without)
    sysname = _system()
    py = sys.executable
    if sysname == "linux":
        path = _unit_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        q = lambda x: '"' + x.replace("%", "%%").replace("$", "$$").replace("\\", "\\\\").replace('"', '\\"') + '"'   # noqa: E731
        with open(path, "w", encoding="utf-8") as f:
            f.write("[Unit]\nDescription=HomeHub machine helper: heartbeat to the hub (dials out only)\n"
                    "Wants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\n"
                    f"Environment={q('HOMEHUB_HELPER_CONFIG=' + p['dir'])}\nEnvironment=PYTHONUNBUFFERED=1\n"
                    f"ExecStart={q(py)} {q(p['launch'])} loop\nRestart=on-failure\nRestartSec=60\n\n"
                    "[Install]\nWantedBy=default.target\n")
        ok = _service_cmds([["systemctl", "--user", "daemon-reload"],
                            ["systemctl", "--user", "enable", SERVICE + ".service"],
                            ["systemctl", "--user", "restart", SERVICE + ".service"]])
        if not ok:
            print("systemd didn't take it for this user. Run (no admin needed):\n"
                  f"  systemctl --user daemon-reload && systemctl --user enable --now {SERVICE}.service")
        import getpass
        me = getpass.getuser()
        linger = _run(["loginctl", "show-user", me, "--property=Linger", "--value"], timeout=10)[1].strip()
        if linger != "yes":
            print("So it also starts after a power cut before anyone signs in, run this ONCE (it needs admin; "
                  f"the helper never does it):\n  sudo loginctl enable-linger {me}")
        where = path
    elif sysname == "mac":
        import plistlib
        path = _agent_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        out = os.path.join(p["dir"], "loop.out")
        with open(path, "wb") as f:
            plistlib.dump({"Label": AGENT, "ProgramArguments": [py, p["launch"], "loop"], "RunAtLoad": True,
                           "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 60, "ProcessType": "Background",
                           "EnvironmentVariables": {"HOMEHUB_HELPER_CONFIG": p["dir"]},
                           "StandardOutPath": out, "StandardErrorPath": out}, f)
        uid = os.getuid()
        ok = _service_cmds([["launchctl", "bootout", f"gui/{uid}/{AGENT}"], ["launchctl", "bootstrap", f"gui/{uid}", path]])
        if not ok:
            print(f"launchd didn't take it. Run (no admin needed):\n  launchctl bootstrap gui/{uid} '{path}'")
        print("It starts when you sign in to this Mac. For a start after a power cut with nobody signing in, turn on "
              "automatic login (System Settings -> Users & Groups; needs admin).")
        where = path
    else:
        pyw = os.path.join(os.path.dirname(py), "pythonw.exe")
        pyw = pyw if os.path.isfile(pyw) else py
        user = (os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "")).lstrip("\\")
        where = os.path.join(p["dir"], "autostart-task.xml")
        xml = ('<?xml version="1.0" encoding="UTF-16"?>\n'
               '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
               "<RegistrationInfo><Description>HomeHub machine helper: heartbeat to the hub (dials out only)"
               "</Description></RegistrationInfo>\n"
               f"<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{_xml(user)}</UserId></LogonTrigger></Triggers>\n"
               f'<Principals><Principal id="Author"><UserId>{_xml(user)}</UserId><LogonType>InteractiveToken'
               "</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n"
               "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
               "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
               "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>"
               "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval>"
               "<Count>999</Count></RestartOnFailure><Enabled>true</Enabled></Settings>\n"
               f'<Actions Context="Author"><Exec><Command>{_xml(pyw)}</Command><Arguments>"{_xml(p["launch"])}" loop'
               f"</Arguments><WorkingDirectory>{_xml(p['dir'])}</WorkingDirectory></Exec></Actions>\n</Task>\n")
        with open(where, "w", encoding="utf-16") as f:
            f.write(xml)
        ok = _service_cmds([["schtasks", "/Create", "/TN", TASK, "/XML", where, "/F"], ["schtasks", "/Run", "/TN", TASK]])
        if not ok:
            line = admin_task_line(pyw, p["launch"], user)
            print("Windows didn't make the task for this user. Open a Command Prompt AS ADMINISTRATOR and paste "
                  "(it names everything itself, no file):\n  " + line if line else
                  "Windows didn't make the task, and this computer's user name or folders have characters a safe "
                  "admin line can't carry. Set up auto-start by hand in Task Scheduler (at log on, this user).")
        print("It starts when you sign in to Windows. For a start after a power cut with nobody signing in, turn on "
              "automatic sign-in (needs admin).")
    if ok:
        print(f"Auto-start is on ({where}): the helper sends the hub a heartbeat every few minutes, and you are "
              "alerted when this computer goes silent or restarts.")
    return ok


def remove_autostart(p: dict) -> bool:
    sysname = _system()
    if sysname == "linux":
        _service_cmds([["systemctl", "--user", "disable", "--now", SERVICE + ".service"]])
        path = _unit_path()
    elif sysname == "mac":
        _service_cmds([["launchctl", "bootout", f"gui/{os.getuid()}/{AGENT}"]])
        path = _agent_path()
    else:
        _service_cmds([["schtasks", "/End", "/TN", TASK], ["schtasks", "/Delete", "/TN", TASK, "/F"]])
        path = os.path.join(p["dir"], "autostart-task.xml")
    if os.path.isfile(path):
        os.remove(path)
    print("Auto-start is off: the helper only runs when you run it (the hub no longer watches this computer).")
    return True


def autostart(a) -> int:
    """`homehub.py autostart [--every N] [--off]`: at the machine, as this user."""
    p = _paths()
    conf = _conf(p)
    if a.off:
        remove_autostart(p)
    else:
        conf["every"] = _every(a.every if a.every is not None else conf.get("every"))
        with open(p["conf"], "w", encoding="utf-8") as f:
            json.dump(conf, f)
        if not install_autostart(p):
            return 1
    try:   # the machine's row shows it at once (a check by hand: no offers, no updates here)
        send(conf["hub"], "/mx/check", p, beat_fields(conf, report(str(conf.get("folder") or "")),
                                                      _every(conf.get("every")), False))
    except HelperError as err:
        print(f"(Couldn't tell the hub now: {err} It hears it at the next heartbeat or check.)")
    return 0


# ---------------------------------------------------------------- what the owner sees here
# ---------------------------------------------------------------- T-033: the platform install list + the installer
# The PLATFORM install list (what every computer needs: Tailscale, Python, Git, Claude Code) lives in the owner's
# APPROVAL repo on GitHub at platform/install-list.json (public, so the review page can show it; the hub's write token
# can never reach that organization). The PM prepares it in HomeHub (assets/approve-page/platform/), the owner uploads
# it, reviews the change on his approval page and authorizes it with his passkey (review.js kind "list"); the hub only
# RELAYS that authorization. This file takes a list only when (1) a PINNED approval key signed exactly
# (repo, base, head, kind, n, t), user verified, on the approval page's website; (2) its base is the head this computer
# last took for that list (a CHAIN: nothing skipped or replayed; the first one sets the start), n is newer and t within
# a day; (3) GitHub says head is on the repository's default branch; (4) the list it installs is the file at exactly
# head. Package names and versions come only from that file, never from the hub; the commands are this file's own.
# No time window for lists (fix round): a computer that holds a list takes the next link of its chain whenever it
# comes; a NEW computer takes the relayed authorization only when its head is the newest commit touching the list on
# the default branch (else: "authorize the current list").
# Per-user installs here; a package marked admin waits until the owner runs the ADMIN COPY of this file
# (C:\ProgramData\HomeHub\homehub.py, admin-only, see ADMIN_MODE) in an admin session (SSH via Tailscale): it keeps
# its OWN pinned keys + list state, re-checks the signed authorization itself, calls winget by its absolute system path,
# shows what waits and runs it only on a typed yes. UAC prompts are the owner's to click; no password is ever asked
# or read.
LIST_NAME = "install-list.json"
PLATFORM_PATH = "platform/" + LIST_NAME
REVIEW_CTX = "homehub-review-v2"   # v2: the list's path + the SHA-256 of its bytes at head are signed too
MAX_INSTALL_LIST = 256 * 1024
MAX_PACKAGES = 500
LIST_SOURCES = ("winget", "pip", "pipx", "npm", "apt", "brew", "scoop", "choco", "other")
SOURCES_HERE = {"windows": ("winget",), "linux": (), "mac": ()}   # what this installer can install on each system
INSTALL_WORDS = ("ok", "newer", "installed", "missing", "old", "admin", "failed", "signin")
GOOD_WORDS = ("ok", "newer", "installed")
LIST_REFUSE = ("shape", "repo", "path", "key", "binding", "origin", "uv", "signature", "old", "chain", "branch",
               "current", "nolist", "list", "content", "github")
MAX_REPORT_ITEMS = 60
INSTALL_TIMEOUT = 1800
_PKG_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@/-]{0,99}")
_PKG_VER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,39}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,100}")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))+")
WINGET_COMMON = ["--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements",
                 "--disable-interactivity", "--source", "winget"]
# the sign-ins this installer opens, by winget id (lower case): (name, how to tell it is signed in, which command)
SIGNINS = {"tailscale.tailscale": "Tailscale", "git.git": "GitHub (for Git)", "anthropic.claudecode": "Claude Code"}


def review_challenge(repo: str, base: str, head: str, kind: str, n: int, t: int, path: str, sha: str) -> bytes:
    """The 32 bytes the approval passkey signs after a review (review.js + homehub/machines.py: exactly the same):
    v2 adds the list file's path and the SHA-256 of its bytes at head (the computer installs exactly those bytes)."""
    body = json.dumps({"base": base, "head": head, "kind": kind, "list": sha, "n": n, "path": path, "repo": repo,
                       "t": t}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((REVIEW_CTX + "\n" + body).encode()).digest()


def _url_ok(u: object) -> bool:
    """An official page: https, plain ASCII host (no xn-- punycode: it could imitate another website), no user:password."""
    if not isinstance(u, str) or not 8 < len(u) <= 300 or not u.isascii() or any(c.isspace() or ord(c) < 32 for c in u):
        return False
    try:
        pr = urllib.parse.urlsplit(u)
        port = pr.port
    except ValueError:
        return False
    host = pr.hostname or ""
    return pr.scheme == "https" and not pr.username and not pr.password and port in (None, 443) \
        and bool(_HOST.fullmatch(host)) and not any(x.startswith("xn--") for x in host.split("."))


def clean_install_list(raw: bytes) -> dict:
    """install-list.json (schema v1, docs/rules/projects.md "Install lists") -> {"v": 1, "packages": [...]};
    ValueError for anything else: exactly these fields, ASCII ids, exact versions (never "latest"), https official
    pages, <= 500 packages, source + id once."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_INSTALL_LIST:
        raise ValueError("size")
    d = _client(bytes(raw))
    if set(d) != {"v", "packages"} or d["v"] != 1 or isinstance(d["v"], bool) or not isinstance(d["packages"], list) \
            or len(d["packages"]) > MAX_PACKAGES:
        raise ValueError("list")
    out, seen = [], set()
    for x in d["packages"]:
        if not isinstance(x, dict) or set(x) != {"id", "source", "version", "admin", "url"}:
            raise ValueError("package")
        pid, src, ver, adm, url = x["id"], x["source"], x["version"], x["admin"], x["url"]
        if not isinstance(pid, str) or not _PKG_ID.fullmatch(pid) or "xn--" in pid.lower() or src not in LIST_SOURCES \
                or not isinstance(ver, str) or not _PKG_VER.fullmatch(ver) or ver.lower() == "latest" \
                or not isinstance(adm, bool) or not _url_ok(url):
            raise ValueError("package")
        k = (src, pid.lower())
        if k in seen:
            raise ValueError("twice")
        seen.add(k)
        out.append({"id": pid, "source": src, "version": ver, "admin": adm, "url": url})
    return {"v": 1, "packages": out}


def verify_list_auth(rv: object, trust: dict, state: dict) -> dict:
    """One list authorization the hub relays -> {repo, base, head, n, t}, or Refused(why). The PLATFORM list only from
    the approval repo this computer pinned; a pinned key signed it (user verified, the approval page's website); n
    newer than the one taken here; and the CHAIN: base == the head this computer took last. No time window (a list is
    not an approval: the chain + n stop a replay). A FIRST list (no state) is checked further in take_lists: its head
    must be the newest commit of the list on the default branch."""
    if not isinstance(rv, dict) or set(rv) != {"repo", "base", "head", "kind", "n", "t", "path", "list", "a"}:
        raise Refused("shape")
    repo, base, head, kind, n, t = rv["repo"], rv["base"], rv["head"], rv["kind"], rv["n"], rv["t"]
    path, sha = rv["path"], rv["list"]
    if kind != "list" or not repo_ok(repo) or not isinstance(base, str) or not _COMMIT.fullmatch(base) \
            or not isinstance(head, str) or not _COMMIT.fullmatch(head) or base == head \
            or not _int(n, 2 ** 53) or not _int(t, 2 ** 40) or not isinstance(path, str) or len(path) > 1100 \
            or not isinstance(sha, str) or not _HEX64.fullmatch(sha):
        raise Refused("shape")
    if repo.lower() != str(trust.get("src", "")).lower():
        raise Refused("repo")
    if path != PLATFORM_PATH:
        raise Refused("path")
    _answer_ok(rv["a"], trust, review_challenge(repo, base, head, kind, n, t, path, sha))
    if state and n <= int(state.get("n", 0)):
        raise Refused("old")
    if state and base != state.get("head"):
        raise Refused("chain")
    return {"repo": repo, "base": base, "head": head, "n": n, "t": t, "list": sha}


def _gh_json(path: str, limit: int) -> object:
    try:
        return json.loads(_gh_get(path, limit, accept="application/vnd.github+json").decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise HelperError("GitHub's answer wasn't readable.") from None


def default_branch(repo: str) -> str:
    try:
        info = _gh_json(f"/repos/{repo}", 512 * 1024)
    except GitHubGone:   # the repo isn't public any more
        raise HelperError("GitHub doesn't show that repository.") from None
    br = info.get("default_branch") if isinstance(info, dict) else None
    if not isinstance(br, str) or not _BRANCH.fullmatch(br) or ".." in br:
        raise HelperError("GitHub didn't name the repository's main branch.")
    return br


def on_default_branch(repo: str, head: str, br: str | None = None) -> bool:
    """The same check as the review page: head must be ON the repository's default branch (compare
    <default branch>...head says behind or identical). GitHubDown / HelperError when GitHub can't say."""
    br = br or default_branch(repo)
    try:
        cmp_ = _gh_json(f"/repos/{repo}/compare/{urllib.parse.quote(br, safe='/')}...{head}?per_page=1",
                        4 * 1024 * 1024)
    except GitHubGone:   # GitHub doesn't know that version (yet)
        raise HelperError("GitHub doesn't show that version of the repository.") from None
    return isinstance(cmp_, dict) and cmp_.get("status") in ("behind", "identical")


def newest_list_commit(repo: str, br: str, path: str = PLATFORM_PATH) -> tuple:
    """(the newest commit touching the list on the default branch, its parent or '') - for a computer's FIRST list."""
    try:
        rows = _gh_json(f"/repos/{repo}/commits?path={urllib.parse.quote(path, safe='/')}"
                        f"&sha={urllib.parse.quote(br, safe='/')}&per_page=1", 512 * 1024)
    except GitHubGone:
        raise HelperError("GitHub doesn't show that repository.") from None
    top = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}
    sha = top.get("sha")
    if not isinstance(sha, str) or not _COMMIT.fullmatch(sha):
        raise GitHubGone(f"no {path} on the main branch")
    par = top.get("parents") if isinstance(top.get("parents"), list) else []
    psha = par[0].get("sha") if par and isinstance(par[0], dict) else ""
    return sha, psha if isinstance(psha, str) and _COMMIT.fullmatch(psha) else ""


def fetch_install_list(repo: str, head: str, path: str = PLATFORM_PATH) -> tuple:
    """(the list, sha256 of its bytes): the file at EXACTLY that commit (contents API, ?ref=head, raw, no token)."""
    raw = _gh_get(f"/repos/{repo}/contents/{path}?ref={head}", MAX_INSTALL_LIST)
    return clean_install_list(raw), hashlib.sha256(raw).hexdigest()


def load_platform(p: dict) -> dict:
    """The platform list this computer took ({} = none yet): {repo, base, head, n, t, sha, list, at}."""
    d = _load_json(p["platform"], {})
    try:
        if not isinstance(d, dict) or not d:
            return {}
        if not repo_ok(d.get("repo")) or not _COMMIT.fullmatch(str(d.get("head"))) or not _int(d.get("n"), 2 ** 53) \
                or not _HEX64.fullmatch(str(d.get("sha"))):
            return {}
        if ADMIN_MODE:   # the admin copy: only state for the approval repo it pinned itself
            src = clean_trust(_load_json(p["trust"], None))["src"]
            if d["repo"].lower() != src.lower():
                return {}
        d["list"] = clean_install_list(json.dumps(d.get("list")).encode())
        if not isinstance(d.get("auths"), list):
            d["auths"] = []
        return d
    except ValueError:
        return {}


def review_url(src: str, base: str, head: str) -> str:
    """The approval page's review link for this list change (the owner opens it; nothing here is from the hub)."""
    org, name = src.split("/", 1)
    site = "https://" + pages_site(org)
    page = site + "/" if name.lower() == pages_site(org) else f"{site}/{name}/"
    return f"{page}#review=1&k=list&r={src}&b={base}&h={head}"


def take_lists(p: dict, trust: dict, lists: object, hold: bool = False, now: float | None = None) -> tuple:
    """The list authorizations the hub relayed -> (the platform state now, [refusal words], [lines to print]). Every
    check is made here (signature, chain, default branch, the file at head); the hub decides nothing."""
    st, why, lines = load_platform(p), [], []
    if hold or not isinstance(lists, list):
        return st, why, lines
    cur, late = {}, []
    cands = [x for x in lists[:MAX_LIST] if isinstance(x, dict) and x.get("kind") == "list"
             and isinstance(x.get("repo"), str) and x["repo"].lower() == trust["src"].lower()]
    for rv in sorted(cands, key=lambda x: x["n"] if _int(x.get("n"), 2 ** 53) else 0):
        if st and rv.get("head") == st.get("head"):
            continue   # what this computer already has
        try:
            a = verify_list_auth(rv, trust, st)
            try:
                br = default_branch(a["repo"])
                if not on_default_branch(a["repo"], a["head"], br):
                    raise Refused("branch")
                if not st:   # a NEW computer: only the CURRENT list (no window, so never an old authorization)
                    cur["sha"], cur["base"] = newest_list_commit(a["repo"], br)
                    if a["head"] != cur["sha"]:
                        raise Refused("current")
                lst, sha = fetch_install_list(a["repo"], a["head"])
                if sha != a["list"]:   # the bytes at head aren't the ones the owner's passkey signed
                    raise Refused("content")
            except GitHubGone:
                raise Refused("nolist") from None
            except ValueError:
                raise Refused("list") from None
            except HelperError:
                raise Refused("github") from None
        except Refused as e:
            why.append(e.why)
            if e.why == "chain":
                lines.append("A newer platform list was authorized, but not from the version this computer has. Review "
                             "and authorize the change from this computer's version:\n  "
                             + review_url(trust["src"], st["head"], str(rv.get("head"))))
            elif e.why == "content":
                lines.append("The list file at the authorized version isn't the one your passkey signed: NOT taken.")
            elif e.why == "branch":
                lines.append("A platform list authorization names a version that isn't on the main branch: NOT taken.")
            elif e.why == "github":
                lines.append("GitHub couldn't confirm the new platform list now: it is taken at the next run.")
            elif e.why == "current":
                late.append("The authorized platform list isn't the current one on GitHub. Authorize the current list"
                             + (":\n  " + review_url(trust["src"], cur["base"], cur["sha"]) if cur.get("base") else
                                " on your approval page.") + "\nthen run this again.")
            else:
                lines.append(f"A platform list authorization was REFUSED by this computer ({e.why}).")
            continue
        # auths: the signed chain so far (the admin copy re-checks every link with its OWN keys + state)
        prev = [x for x in (st.get("auths") or []) if isinstance(x, dict)] if st else []
        st = {**a, "sha": sha, "list": lst, "at": int(time.time()), "auths": (prev + [rv])[-50:]}
        _save_private(p["platform"], st)
        _log(p, f"platform list taken repo={a['repo']} head={a['head']} n={a['n']} key={rv['a']['id'][:12]}")
        lines.append(f"Platform list version {a['head'][:12]} taken (your passkey authorized it).")
    if not st:
        lines += late[-1:]   # "authorize the current list": only when nothing was taken
    return st, why, lines


# ---------------------------------------------------------------- what is installed (fixed commands of this file)
def _ver_key(v: str) -> tuple | None:
    parts = re.split(r"[._+~:-]", v)
    return tuple(int(x) for x in parts) if all(x.isdigit() for x in parts) else None


def compare_versions(have: str, want: str) -> int | None:
    """-1 older, 0 the same, 1 newer; None = can't tell (only exact equality counts then)."""
    if have == want:
        return 0
    a, b = _ver_key(have), _ver_key(want)
    if a is None or b is None:
        return None
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def system_winget() -> str:
    """winget.exe inside its own package folder under Program Files\\WindowsApps (admin-owned), never the per-user
    alias or anything on PATH; the newest version when there are several. '' = not found."""
    pf = program_files()
    if not pf:
        return ""
    best, key = "", ()
    root = os.path.join(pf, "WindowsApps")
    try:
        names = os.listdir(root)
    except OSError:
        return ""
    for n in names:
        m = re.fullmatch(r"Microsoft\.DesktopAppInstaller_([0-9.]{1,40})_(x64|arm64|x86|neutral)__8wekyb3d8bbwe", n)
        exe = os.path.join(root, n, "winget.exe")
        if m and os.path.isfile(exe):
            k = tuple(int(x) for x in m.group(1).split(".") if x.isdigit())
            if k > key:
                best, key = exe, k
    return best


def winget_exe() -> str:
    if ADMIN_MODE:
        return system_winget()
    return _which("winget", (os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps",
                                          "winget.exe"),))


def parse_winget_list(out: str, pid: str) -> str:
    """The installed version from `winget list --id <id> --exact` ('' = not installed): the word after the id."""
    for line in out.splitlines():
        words = line.split("\r")[-1].split()
        for i, w in enumerate(words[:-1]):
            if w.lower() == pid.lower() and _PKG_VER.fullmatch(words[i + 1]) and words[i + 1] != "Version":
                return words[i + 1]
    return ""


def installed_version(pkg: dict) -> str:
    """'' = not installed (or this installer can't tell for that source)."""
    if pkg["source"] == "winget":
        wg = winget_exe()
        if not wg:
            return ""
        c, so, _ = _run([wg, "list", "--id", pkg["id"], "--exact", "--accept-source-agreements",
                         "--disable-interactivity"], timeout=120)
        return parse_winget_list(so, pkg["id"]) if c == 0 else ""
    return ""


def install_cmd(pkg: dict, scope: str) -> list:
    """The ONE command this file runs for a package (no shell; id + version come from the authorized list)."""
    if pkg["source"] != "winget" or scope not in ("user", "machine"):
        raise HelperError("Not a package this installer handles.")
    wg = winget_exe()
    if not wg:
        raise HelperError("winget wasn't found" + (" in its system folder." if ADMIN_MODE else "."))
    return [wg, "install", "--id", pkg["id"], "--version", pkg["version"], "--scope", scope, *WINGET_COMMON]


def _run_shown(cmd: list, timeout: int = INSTALL_TIMEOUT) -> int:
    """A fixed command with its output on the owner's screen (winget's progress; UAC prompts are his)."""
    try:
        return subprocess.run(cmd, timeout=timeout, check=False).returncode
    except (OSError, subprocess.SubprocessError):
        return 127


def refresh_path() -> None:
    """Windows: take the PATH a new terminal would get (an install just changed it), keeping this run's own."""
    if os.name != "nt":
        return
    try:
        import winreg  # noqa: PLC0415 - Windows only
        got = []
        for root, sub in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                          (winreg.HKEY_CURRENT_USER, "Environment")):
            try:
                with winreg.OpenKey(root, sub) as k:
                    got.append(os.path.expandvars(str(winreg.QueryValueEx(k, "Path")[0])))
            except OSError:
                pass
        parts = []
        for x in ";".join(got + [os.environ.get("PATH", "")]).split(";"):
            if x and x not in parts:
                parts.append(x)
        os.environ["PATH"] = ";".join(parts)
    except ImportError:
        pass


def is_admin() -> bool:
    """This session can install for every user (Windows: an elevated token, e.g. an SSH session of an admin)."""
    if os.name == "nt":
        try:
            import ctypes  # noqa: PLC0415
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (ImportError, AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def mine(lst: dict, system: str | None = None) -> list:
    """The list's packages this installer handles on this computer (by source)."""
    here = SOURCES_HERE.get(system or _system(), ())
    return [x for x in lst["packages"] if x["source"] in here]


def word_for(pkg: dict, have: str) -> str:
    if not have:
        return "missing"
    c = compare_versions(have, pkg["version"])
    return "ok" if c == 0 else "newer" if c == 1 else "old"


def signed_in(pid: str) -> bool | None:
    """None = no sign-in for this package; else whether it is signed in (only names / states are read)."""
    k = pid.lower()
    if k == "tailscale.tailscale":
        return tailscale_state()["ok"]
    if k == "git.git":
        return github_login()["ok"]
    if k == "anthropic.claudecode":
        return claude_signed_in()["ok"]
    return None


def signin_cmd(pid: str) -> list:
    """The fixed command that opens a package's sign-in ([] = none found)."""
    k = pid.lower()
    if k == "tailscale.tailscale":
        ts = _which("tailscale", (r"C:\Program Files\Tailscale\tailscale.exe",))
        return [ts, "login"] if ts else []
    if k == "git.git":
        g = _which("git")
        return [g, "credential-manager", "github", "login"] if g else []
    if k == "anthropic.claudecode":
        c = _which("claude", ("~/.local/bin/claude",))
        return [c] if c else []
    return []


# ---------------------------------------------------------------- T-034: ONE Bitwarden sign-in for two sign-ins
# The owner signs in to Bitwarden once (his master password + Bitwarden's own two-step login, typed into `bw` itself,
# never into this file). Two Login items in his vault folder "Project registry" hold the secrets in their Password field; each
# goes into the tool's OWN store: GitHub -> Git Credential Manager (`git credential-manager store`, stdin; skipped
# without GCM); Tailscale -> a file in the folder onboard.ps1 made, which the ELEVATED step opens once (no links),
# checks, moves into the admin-only folder and hands to `tailscale up --auth-key=file:<path>`. Then `bw lock`. A
# secret is never printed, logged, sent to the hub or put on a command line; BW_SESSION lives only in the environment
# of the `bw` calls (never os.environ). A missing (or odd-looking) item = that tool's normal sign-in. Claude Code is
# NOT taken from the vault (review HOLD on 398b71e): it keeps its own /login (Remote Control needs that sign-in).
VAULT_FOLDER = "Project registry"   # T-035: owner 2026-12-19 (he already has a folder "homehub")
VAULT_ITEMS = {"tailscale": "Project registry Tailscale", "github": "Project registry GitHub"}
VAULT_SHAPES = {"tailscale": re.compile(r"tskey-[A-Za-z0-9-]{10,200}"),
                "github": re.compile(r"ghp_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{20,251}")}
VAULT_KEY_FILE = "tailscale.key"   # in the folder onboard.ps1 passes as --vault-dir (Administrators + SYSTEM; he may add / delete)
_BW_SESSION = re.compile(r"[A-Za-z0-9+/=_-]{20,400}")
VAULT_STEPS = """Make these ONCE in Bitwarden (web vault or app), in a folder named exactly Project registry - each a LOGIN
item; every computer reuses the same two (nothing new per computer):
  1. "Project registry Tailscale": Password = ONE reusable Tailscale auth key (admin console -> Settings -> Keys ->
     Generate auth key: Reusable, expiry 90 days, Pre-approved, Tags = your computers' tag, e.g. tag:homehub; it
     starts with tskey-auth-). Make a new one only when it expires.
  2. "Project registry GitHub": Username = your GitHub login, Password = ONE shared GitHub fine-grained token
     (GitHub -> Settings -> Developer settings -> Personal access tokens -> Fine-grained: Repository access = All
     repositories, Permissions -> Contents = Read and write, an expiry under a year).
A missing item only means that tool asks you to sign in the normal way. Claude Code: sign in there yourself (/login).
(Next: just-in-time access replaces the shared GitHub token.)"""


def bw_exe() -> str:
    """The Bitwarden CLI for this user (winget's per-user link folder when PATH doesn't have it yet)."""
    return _which("bw", (os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WinGet", "Links", "bw.exe"),))


def _bw(bw: str, args: list, session: str = "", prompt: bool = False, timeout: int = 120) -> tuple:
    """A FIXED bw command. The session key goes ONLY into this call's environment (an inherited BW_SESSION is
    dropped). prompt = bw asks the owner itself (email, master password, two-step code on HIS console: stdin + stderr
    are the terminal's); stdout (the session key with --raw / the vault's JSON) comes back here and is never printed."""
    env = {k: v for k, v in os.environ.items() if k.upper() != "BW_SESSION"}
    if session:
        env["BW_SESSION"] = session
    cmd = [bw, *args] if prompt else [bw, *args, "--nointeraction"]
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=None if prompt else subprocess.DEVNULL,
                           stdin=None if prompt else subprocess.DEVNULL, env=env, timeout=timeout, check=False)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def vault_open(bw: str) -> str:
    """Sign in (first time) or unlock: bw asks for everything itself. -> the session key, '' = not opened."""
    c, out = _bw(bw, ["status"])
    try:
        status = json.loads(out).get("status", "") if c == 0 else ""
    except (ValueError, AttributeError):
        status = ""
    if status == "unauthenticated":
        print("Bitwarden asks for your email, master password and its two-step code (typed into Bitwarden, not here).")
        c, out = _bw(bw, ["login", "--raw"], prompt=True, timeout=600)
    elif status in ("locked", "unlocked"):
        print("Bitwarden asks for your master password (typed into Bitwarden, not here).")
        c, out = _bw(bw, ["unlock", "--raw"], prompt=True, timeout=600)
    else:
        return ""
    key = out.strip()
    return key if c == 0 and _BW_SESSION.fullmatch(key) else ""


def vault_read(bw: str, session: str) -> dict:
    """{"tailscale"|"github"|"claude": {"secret", "user"}} for each item found ONCE in the folder, in its shape."""
    _bw(bw, ["sync"], session)   # fresh items; an offline vault still answers from its cache
    c, out = _bw(bw, ["list", "folders"], session)
    try:
        folders = json.loads(out) if c == 0 else []
        fid = [f["id"] for f in folders if isinstance(f, dict) and f.get("name") == VAULT_FOLDER and isinstance(f.get("id"), str)]
    except (ValueError, TypeError, KeyError):
        fid = []
    if len(fid) != 1:
        return {}
    c, out = _bw(bw, ["list", "items", "--folderid", fid[0]], session)
    try:
        items = json.loads(out) if c == 0 else []
    except ValueError:
        items = []
    got = {}
    for k, name in VAULT_ITEMS.items():
        hits = [x for x in items if isinstance(x, dict) and x.get("name") == name and x.get("type") == 1
                and isinstance(x.get("login"), dict)]
        if len(hits) != 1:
            continue
        secret, user = str(hits[0]["login"].get("password") or "").strip(), str(hits[0]["login"].get("username") or "").strip()
        if not VAULT_SHAPES[k].fullmatch(secret) or (k == "github" and not _LOGIN.fullmatch(user)):
            continue
        got[k] = {"secret": secret, "user": user if k == "github" else ""}
    return got


def gcm_present() -> bool:
    """Git Credential Manager is here (Git for Windows brings it)."""
    c, _, _ = _run(["git", "credential-manager", "--version"], timeout=30, env={"GCM_INTERACTIVE": "never"})
    return c == 0


def apply_github(token: str, login: str) -> bool:
    """The token straight into Git Credential Manager's own store for https://github.com: `git credential-manager
    store` with the credential on STDIN (never an argument; no other credential helper - a plain-text `store`, a
    URL-scoped one - ever sees it). No GCM = not used (GitHub's normal sign-in follows)."""
    if not gcm_present():
        print("GitHub: Git Credential Manager isn't here, so the token wasn't used.")
        return False
    data = f"protocol=https\nhost=github.com\nusername={login}\npassword={token}\n\n".encode()
    c, _, _ = _run(["git", "credential-manager", "store"], timeout=60, stdin=data,
                   env={"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    del data
    return c == 0 and bool(github_login()["ok"])


def hand_tailscale(key: str, vault_dir: str) -> bool:
    """The Tailscale auth key into a NEW file in the folder onboard.ps1 made for it (Administrators + SYSTEM; he may
    only add and delete there): the elevated step opens it once (no links), checks it, deletes it, and gives Tailscale
    a copy in the admin-only folder (--auth-key=file:), deleted after."""
    d = os.path.abspath(vault_dir or "")
    if not vault_dir or not os.path.isdir(d) or os.path.islink(d):
        return False
    try:
        fd = os.open(os.path.join(d, VAULT_KEY_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except OSError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(key.encode("ascii"))
    return True


def use_vault(items: list, interactive: bool, vault_dir: str = "") -> dict:
    """Two sign-ins from ONE Bitwarden sign-in. -> {"Tailscale"|"GitHub": "from Bitwarden" |
    "missing"} for each that needed one (words only: the screen; nothing goes to the hub)."""
    ids = {it["id"].lower(): it for it in items}
    need = {}
    ts = ids.get("tailscale.tailscale")
    if vault_dir and ts and (ts["v"] == "admin" or ts["ok"]) and signed_in(ts["id"]) is not True:
        need["tailscale"] = "Tailscale"
    if "git.git" in ids and ids["git.git"]["ok"] and signed_in(ids["git.git"]["id"]) is False:
        need["github"] = "GitHub"
    if not need or not interactive:
        return {}
    bw = bw_exe()
    if not bw:
        print("The Bitwarden CLI isn't installed here, so the sign-ins are the normal ones.")
        return {}
    if not _ask(f"Sign in to Bitwarden once for {', '.join(need.values())}? [Y/n] ", "y", False).lower().startswith("y"):
        return {}
    session = vault_open(bw)
    if not session:
        print("Bitwarden didn't open, so the sign-ins are the normal ones.")
        return {}
    try:
        got = vault_read(bw, session)
    finally:
        _bw(bw, ["lock"], session)
        session = ""
    words = {}
    for k, name in need.items():
        g = got.pop(k, None)
        done = bool(g) and (hand_tailscale(g["secret"], vault_dir) if k == "tailscale" else
                            apply_github(g["secret"], g["user"]))
        words[name] = "from Bitwarden" if done else "missing"
        g = None
    got.clear()
    for name, w in words.items():
        print(f"  {name}: {w}" + (" (it signs in during the admin step below)" if name == "Tailscale" and w != "missing" else ""))
    if "missing" in words.values():
        print(VAULT_STEPS)
    print("Bitwarden is locked again.")
    return words


def run_install(p: dict, st: dict, interactive: bool, signin: bool = True, system: str | None = None,
                vault_dir: str = "", vault: bool = True) -> list:
    """Make this computer match the platform list (per user). -> report items [{id, ok, v}]. Admin items are only
    QUEUED (admin.json); `homehub.py admin` runs them. T-034: before the sign-ins, ONE Bitwarden sign-in can stand in
    for them (use_vault); whatever it doesn't cover gets the normal sign-in."""
    items, queue = [], []
    for pkg in mine(st["list"], system)[:MAX_REPORT_ITEMS]:
        w = word_for(pkg, installed_version(pkg))
        if w in ("missing", "old"):
            if pkg["admin"]:
                w = "admin"
                queue.append({k: pkg[k] for k in ("id", "source", "version", "url")})
            else:
                print(f"Installing {pkg['id']} {pkg['version']} for this user ({pkg['url']}) ...")
                _run_shown(install_cmd(pkg, "user"))
                refresh_path()
                w = word_for(pkg, installed_version(pkg))
                w = "installed" if w in ("ok", "newer") else "failed"
        items.append({"id": pkg["id"], "ok": w in GOOD_WORDS, "v": w})
    _save_private(p["admin"], {"repo": st["repo"], "head": st["head"], "items": queue, "at": int(time.time())})
    words = use_vault(items, signin and interactive and vault, vault_dir) if signin and interactive and vault else {}
    for it in items:
        if it["id"].lower() == "tailscale.tailscale" and words.get("Tailscale") == "from Bitwarden":
            if it["ok"]:   # installed, not signed in yet: the admin step signs it in with the key (no `tailscale login`)
                it.update(ok=False, v="signin")
            continue
        if it["ok"] and signed_in(it["id"]) is False:
            name = SIGNINS[it["id"].lower()]
            cmd = signin_cmd(it["id"]) if signin and interactive else []
            if cmd and _ask(f"Open the {name} sign-in now? [Y/n] ", "y", False).lower().startswith("y"):
                if it["id"].lower() == "anthropic.claudecode":
                    print("Claude Code starts: sign in there, then type /exit to come back here.")
                _run_shown(cmd, timeout=900)
                refresh_path()
            if not signed_in(it["id"]):
                it.update(ok=False, v="signin")
    return items


def show_install(items: list, queue: int) -> None:
    for it in items:
        print(("  OK   " if it["ok"] else "  ---  ") + f"{it['id']}: " + {
            "ok": "the listed version", "newer": "a newer version than listed", "installed": "installed now",
            "missing": "not installed", "old": "older than listed", "admin": "waits for your admin OK (see below)",
            "failed": "the install didn't work (see winget's words above)", "signin": "installed, not signed in"}[it["v"]])
    if queue:
        print(f"\n{queue} item(s) need admin rights. They run only when you say so, from the admin-only copy of the "
              "helper, in an admin session (from your phone over SSH via Tailscale):\n  " + admin_line())


def install(a) -> int:
    """`homehub.py install` = "check this computer": take a newer platform list your passkey authorized (relayed by
    the hub, checked here), install what is missing for this user, queue admin items, open the sign-ins, and send the
    hub the result (words only). Safe to run again at any time."""
    p = _paths()
    conf = _conf(p)
    if UNTESTED:
        print("This helper fails its own self-test: it installs nothing (set the computer up again from your approval page).")
        return 1
    try:
        trust = clean_trust(_load_json(p["trust"], None))
    except ValueError:
        raise HelperError("No approval key is pinned on this computer yet: run the approver step first.") from None
    trust, hold, lines = refresh(p, trust)
    for x in lines:
        print(x)
    hold = hold or not trust["pins"] or time.time() - last_ok(p) > FRESH
    out = sync(conf, p, quiet=True, hold=hold)
    st, _, lines = take_lists(p, trust, out.get("lists"), hold=hold)
    for x in lines:
        print(x)
    if not st:
        print("No platform install list is authorized on this computer yet. Upload platform/install-list.json to your "
              f"approval repository ({trust['src']}), review and authorize it on your approval page, then run this again.")
        items = []
    else:
        print(f"Platform list version {st['head'][:12]} ({len(mine(st['list']))} item(s) for this computer):")
        items = run_install(p, st, interactive=sys.stdin.isatty() and not a.no_signin, signin=not a.no_signin,
                            vault_dir=getattr(a, "vault_dir", None) or "", vault=not getattr(a, "no_vault", False))
        show_install(items, sum(1 for x in items if x["v"] == "admin"))
    f = beat_fields(conf, report(str(conf.get("folder") or "")), _every(conf.get("every")), False)
    f["install"] = {"list": st["head"][:12] if st else "", "items": items}
    try:
        send(conf["hub"], "/mx/check", p, f)
    except HelperError as err:
        if str(err) != ERRORS["bad"]:
            raise
        f.pop("install")   # a hub from before T-033: the rest of the check still goes
        send(conf["hub"], "/mx/check", p, f)
    print("Sent to the hub (words only).")
    return 0 if all(x["ok"] for x in items) else 2


def user_platform_file() -> str:
    """The USER helper's platform.json: only a carrier of the signed authorization for the admin copy (untrusted: every
    check is made again with the admin copy's own keys + state)."""
    return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "homehub-helper", "platform.json")


def _admin_ready() -> str:
    """'' when this is the admin copy, in an admin session, run by the all-users Python; else why not."""
    if not ADMIN_MODE:
        return ("admin items run only from the admin-only copy of the helper, in an admin session:\n  " + admin_line()
                + "\n(it is put there by the SSH set-up of your onboarding package).")
    if not is_admin():
        return ("this session can't install for every user. Run it over SSH (from your phone via Tailscale) as your "
                "admin account, or in a terminal opened with 'Run as administrator'.")
    pf = program_files()
    if not pf or not os.path.normcase(os.path.abspath(sys.executable)).startswith(os.path.normcase(pf) + os.sep):
        return "run it with the all-users Python under Program Files (never a per-user one):\n  " + admin_line()
    return ""


def admin(a) -> int:
    """`homehub.py admin` - ONLY the admin copy (C:\\ProgramData\\HomeHub\\homehub.py, admin-only), in an admin
    session (SSH via Tailscale as his admin account). It takes the signed list authorization the user's helper carries
    and checks it ALL again with its own pinned keys and its own list state (chain / first = the current list, default
    branch, the file at exactly head), shows the admin items still missing or older, and runs winget (its absolute
    system path, scope machine) only on a typed "yes"."""
    why = _admin_ready()
    if why:
        print("Not done: " + why)
        return 1
    p = _paths()
    try:
        trust = clean_trust(_load_json(p["trust"], None))
    except ValueError:
        print("The admin copy has no pinned approval keys: run the SSH set-up of your onboarding package again.")
        return 1
    trust, hold, lines = refresh(p, trust)
    for x in lines:
        print(x)
    hold = hold or not trust["pins"] or time.time() - last_ok(p) > FRESH
    carried = _load_json(user_platform_file(), {})
    auths = carried.get("auths") if isinstance(carried, dict) and isinstance(carried.get("auths"), list) else []
    st, _, lines = take_lists(p, trust, auths, hold=hold)
    for x in lines:
        print(x)
    if not st:
        print("No platform list is authorized for the admin copy: nothing waits. (Run the check as yourself first.)")
        return 0
    try:
        lst, sha = fetch_install_list(st["repo"], st["head"])
    except (HelperError, ValueError):
        print("GitHub couldn't give the authorized list again now: nothing was run. Try again later.")
        return 1
    if sha != st["sha"] or lst != st["list"]:
        print("The list on GitHub at the authorized version isn't the one taken: nothing was run.")
        return 1
    todo = [x for x in mine(lst) if x["admin"] and word_for(x, installed_version(x)) in ("missing", "old")]
    if not todo:
        print("Nothing waits for an admin OK on this computer.")
        return 0
    print(f"Waiting for your admin OK (platform list {st['head'][:12]}, authorized with your passkey, checked here):")
    for x in todo:
        print(f"  {x['id']} {x['version']} ({x['source']}; {x['url']})")
    if a.list:
        return 0
    if typed('Type "yes" to install these for every user of this computer: ') != "yes":
        print("Nothing was run.")
        return 0
    for x in todo:
        print(f"Installing {x['id']} {x['version']} for every user ...")
        _run_shown(install_cmd(x, "machine"))
    left = [x for x in todo if word_for(x, installed_version(x)) in ("missing", "old")]
    _log(p, f"admin run: {len(todo) - len(left)} of {len(todo)} installed (list {st['head'][:12]})")
    for x in todo:
        print(("  OK   " if x not in left else "  ---  ") + x["id"])
    print("Run the check again as yourself (not admin) to send the hub the result (the onboarding check line, or "
          "python \"%APPDATA%\\homehub-helper\\homehub.py\" install).")
    return 0 if not left else 2


def admin_setup(a) -> int:
    """`homehub.py admin-setup --approver org/repo --keys fp,fp` - run ONCE by the elevated SSH set-up, from the admin
    copy: pins the approval keys for the admin copy itself (GitHub's approver-key.json must list exactly the keys the
    approval page printed; the org's name typed here)."""
    why = _admin_ready()
    if why:
        print("Not done: " + why)
        return 1
    want = [x for x in str(a.keys or "").split(",") if x]
    if not repo_ok(a.approver) or len(want) < MIN_FIRST_PINS or not all(_PINFP.fullmatch(x) for x in want):
        print("Not done: give --approver=<org>/<repo> and the --keys your approval page printed.")
        return 1
    try:
        trust = pin_approver(_paths(), a.approver, interactive=False, want=want)
    except HelperError as err:
        print(f"Not done: {err}")
        return 1
    return 0 if trust is not None and trust.get("pins") else 1


def admin_update(_a) -> int:
    """`homehub.py admin-update` (the admin copy, admin session): a signed helper update the user's helper received
    (carried in update_offer.json, untrusted) is checked with the ADMIN copy's own keys and installed into the admin
    copy (the same rules as for the user's helper: version higher, n newer, a day, the bytes from the approval repo,
    their SHA-256, its self-test with the all-users Python) - on a typed yes."""
    why = _admin_ready()
    if why:
        print("Not done: " + why)
        return 1
    p = _paths()
    try:
        trust = clean_trust(_load_json(p["trust"], None))
    except ValueError:
        print("The admin copy has no pinned approval keys: run the SSH set-up again.")
        return 1
    trust, hold, _ = refresh(p, trust)
    upd = _load_json(os.path.join(os.path.dirname(user_platform_file()), "update_offer.json"), None)
    if hold or not isinstance(upd, dict) or not _int(upd.get("version"), 10 ** 6) or upd["version"] <= HELPER_VERSION:
        print(f"No newer signed helper update for the admin copy (it runs version {HELPER_VERSION}).")
        return 0
    if typed(f'Type "yes" to update the admin copy to version {upd["version"]} (checked with your pinned keys): ') != "yes":
        print("Nothing changed.")
        return 0
    got = apply_update(p, upd, trust)
    print("The admin copy was updated." if got == "installed" else f"The admin copy was NOT updated ({got or 'try later'}).")
    return 0 if got == "installed" else 1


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


def show_health(h: dict) -> None:
    words = {"disk": "Disk space", "tailscale": "Tailscale", "autostart": "Starts by itself"}
    print("\nHealth check:")
    for k in HEALTH_KEYS:
        print(f"  {'OK     ' if h[k]['ok'] else 'LOOK   '} {words[k]}" + (f" ({h[k]['v']})" if h[k]["v"] else ""))
    if not h["autostart"]["ok"]:
        print(f"  Turn auto-start on: python3 \"{_paths()['launch']}\" autostart")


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
    if not getattr(a, "no_autostart", False) and _ask("\nStart the helper by itself when this computer starts, so the hub notices "
                                   "when it goes silent or restarts? [Y/n] ", "y", a.yes).lower() in ("y", "yes"):
        try:
            install_autostart(p)
        except (HelperError, OSError) as err:
            print(f"Auto-start not set up ({err}). Later: python3 \"{p['launch']}\" autostart")
    else:
        print(f"\nNo auto-start. Later: python3 \"{p['launch']}\" autostart")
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
    f = beat_fields(conf, rep, _every(conf.get("every")), False)
    send(conf["hub"], "/mx/check", p, f)
    print("Sent to the hub.")
    show(rep)
    show_health(f["health"])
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
    ap = argparse.ArgumentParser(prog="homehub.py", description="HomeHub machine helper (S5a + S5b + T-031).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enrol", help="connect this computer to the hub (the set-up line from your approval page)")
    e.add_argument("--hub", required=True)
    e.add_argument("--machine", required=True)
    e.add_argument("--folder", default=None, help="the projects folder (default: ask; ~/projects)")
    e.add_argument("--approver", default=None, help="your approval page's repository, org/name")
    e.add_argument("--keys", default=None, help="the approval keys' fingerprints your approval page showed (comma)")
    e.add_argument("--yes", action="store_true", help="take the defaults without asking")
    e.add_argument("--no-autostart", action="store_true", help="don't start the helper by itself")
    sub.add_parser("check", help="send the environment report again and pick up projects you approved")
    ap_ = sub.add_parser("approver", help="pin your approval page's keys from GitHub (asks a typed yes)")
    ap_.add_argument("--repo", default=None, help="org/name of your approval page's repository (default: ask)")
    sub.add_parser("reset-counter", help="start the approval counter again at 0 (asks a typed yes)")
    au = sub.add_parser("autostart", help="start the heartbeat by itself when this computer starts (this user, no admin)")
    au.add_argument("--every", default=None, help=f"heartbeat minutes, 1 to {BEAT_MAX} (default {BEAT_DEFAULT})")
    au.add_argument("--off", action="store_true", help="take auto-start away again")
    lo = sub.add_parser("loop", help="the heartbeat loop (what auto-start runs)")
    lo.add_argument("--every", default=None, help=f"heartbeat minutes, 1 to {BEAT_MAX}")
    lo.add_argument("--once", action="store_true", help="one heartbeat, then stop")
    ins = sub.add_parser("install", help="check this computer: take the platform list you authorized, install what is "
                                         "missing for this user, open the sign-ins, tell the hub (safe to run again)")
    ins.add_argument("--no-signin", action="store_true", help="don't open any sign-in")
    ins.add_argument("--no-vault", action="store_true", help="don't offer the one Bitwarden sign-in")
    ins.add_argument("--vault-dir", default=None, help="(onboard.ps1) the admin-only folder for the Tailscale key")
    ad = sub.add_parser("admin", help="run the admin items that wait (an admin session: SSH via Tailscale; typed yes)")
    ad.add_argument("--list", action="store_true", help="only show what waits")
    asu = sub.add_parser("admin-setup", help="(the admin copy, run by the elevated SSH set-up) pin the approval keys")
    asu.add_argument("--approver", required=True)
    asu.add_argument("--keys", required=True)
    sub.add_parser("admin-update", help="(the admin copy) take a signed helper update you approved (typed yes)")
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
        return {"enrol": enrol, "check": check, "approver": approver, "reset-counter": reset_counter,
                "autostart": autostart, "loop": loop, "install": install, "admin": admin,
                "admin-setup": admin_setup, "admin-update": admin_update}[a.cmd](a)
    except HelperError as err:
        print(f"Not done: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
