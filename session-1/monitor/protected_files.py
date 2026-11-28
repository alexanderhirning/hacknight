#!/usr/bin/env python3
# Protected Files v0.4 — audit-attributed file-change monitor with inode re-watch
#
# Creates a log of every time someone modifies the files we don't want them
# modifying, and ties each modification to a login session (ses).
# This script must be run as root.
#
# Changes vs v0.3:
#   * Inode-change detection and re-watch: every watched file/directory is
#     stat'd on each event for watched paths (cheap) and on a periodic timer
#     (every SYNC_INTERVAL seconds) as a backstop. If a file is atomically
#     replaced (temp file + rename), the inotify watch and the audit rule
#     both die (they are inode-tied), so the script:
#       1. logs the inode change (old inode -> new inode),
#       2. removes the stale audit rule (exact-match delete),
#       3. installs fresh audit rules for the new inode,
#       4. re-adds the inotify watch for the new inode.
#   * Files/directories missing at startup are still tracked, so a file
#     created later is watched and audited automatically.
#   * The event log / debounce / attribution are unchanged.
#
# Changes vs v0.4:
#   * JSON change log: every detected change is appended as one JSON record
#     (JSON Lines) to JSON_LOG_FILE, with its timestamp, path, inotify event,
#     and the session ID (ses) of the acting process plus the audit record's
#     key fields. Unattributed changes are logged too (ses=null), so the log
#     covers every detected change, not just the attributed ones.
#
# Known limitations (unchanged from v0.2/v0.3, tracked separately):
#   * The three /etc files are watched as paths only. A rename-away of a
#     watched file (e.g. /etc/sudoers -> /etc/sudoers.bak) leaves the file
#     invisible to us — neither the path nor the new name is watched. The
#     parent-directory watch (the deferred #1 fix) would close this.
#   * A file deleted and never recreated is invisible to the event log; the
#     delete itself still fires IN_DELETE_SELF and is logged, and the
#     audit rule is removed, so the file is not silently replaced either.
#
# This script was generated, in whole or in part, by Claude (Sonnet 5.5)
# This script was generated, in whole or in part, by Frank (inkling-2-mini)

"""Watch files/directories with pyinotify and attribute each change to a
login session (ses) via the audit subsystem.

inotify itself cannot say who made a change. This script:
  1. installs audit rules (auditctl -a always,exit -F ... -k KEY) for the
     same paths,
  2. on each inotify event, waits briefly, then searches the audit log for
     the matching syscall record, which carries ses/auid/uid/pid/comm/exe,
  3. maps the session id to its login record (source address, terminal).

Every detected change is additionally appended to a JSON Lines log
(JSON_LOG_FILE, one record per change) recording the time, path, inotify
event, and the session ID of the actor — including changes whose audit
attribution is missing (logged with ses=null).

Run as root:
    sudo python3 protectedfiles_v4.py
"""

import errno
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import platform
from datetime import datetime

try:
    import pyinotify
except ImportError:
    print("Error: pyinotify not found. Install python3-pyinotify.",
          file=sys.stderr)
    sys.exit(1)

# ---------------------------------------------------------------------------
# Global configuration: edit these.
# ---------------------------------------------------------------------------

WATCH_FILES = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers"
]

WATCH_DIRS = [
    "/etc/sudoers.d",
]

RECURSIVE = True

# Audit key attached to the rules this script installs.
AUDIT_KEY = "pyinotify_watch"

# Install the audit rules at startup (needs root). Rules are not persistent
# across reboots; put them in /etc/audit/rules.d/ for that (and set
# CLEANUP_RULES = False, since boot-time rules from rules.d should not be
# removed by this script — the boot loader re-installs them).
INSTALL_AUDIT_RULES = True

# Remove the rules this script installed on exit (SIGTERM/SIGINT/normal).
CLEANUP_RULES = True

# Seconds to wait after an event before searching the audit log, so the audit
# record has time to be written. Raise this if attribution is often missing.
LOOKUP_DELAY = 1.0

# Seconds before the first inotify event to include when matching audit records.
WINDOW_BEFORE = 2.0

# Seconds between periodic inode re-checks. The periodic pass is the
# backstop: it notices a file recreated after deletion (no event fires for
# that without a parent-directory watch), and re-checks inode changes that
# inotify itself may have missed (queue overflow).
SYNC_INTERVAL = 15.0

# JSON change log (JSON Lines — one record per detected change). Set to ""
# or None to disable. Defaults to protected_files_changes.jsonl next to
# this script; the log is intentionally append-only and unrotated.
JSON_LOG_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "protected_files_changes.jsonl"
)

WATCH_MASK = (
    pyinotify.IN_CREATE
    | pyinotify.IN_DELETE
    | pyinotify.IN_MODIFY
    | pyinotify.IN_CLOSE_WRITE
    | pyinotify.IN_ATTRIB
    | pyinotify.IN_MOVED_FROM
    | pyinotify.IN_MOVED_TO
    | pyinotify.IN_MOVE_SELF
    | pyinotify.IN_DELETE_SELF
)

# Common x86_64 syscall numbers, for readable output. Other arches show numbers.
X86_64_SYSCALLS = {
    "2": "open", "257": "openat", "437": "openat2", "85": "creat",
    "82": "rename", "264": "renameat", "316": "renameat2",
    "87": "unlink", "263": "unlinkat", "84": "rmdir", "83": "mkdir",
    "76": "truncate", "77": "ftruncate",
    "90": "chmod", "91": "fchmod", "268": "fchmodat",
    "92": "chown", "93": "fchown", "94": "lchown", "260": "fchownat",
    "188": "setxattr", "189": "lsetxattr", "190": "fsetxattr",
    "88": "symlink", "86": "link", "265": "linkat", "266": "symlinkat",
}
X86_64_ARCH = "c000003e"

# Audit's "unattributed" session id. Verify against real `ausearch --raw`
# output on your platform — the unset value may differ by audit version.
UNSET_SESSION = "4294967295"

# ---------------------------------------------------------------------------
# Audit log parsing
# ---------------------------------------------------------------------------

KV_RE = re.compile(r'(\w+)=("[^"]*"|\S*)')
HDR_RE = re.compile(r"type=(\w+) msg=audit\((\d+\.\d+):(\d+)\)")
HEX_KEYS = {"name", "cwd", "comm", "exe", "proctitle"}

# Keys in a raw record that are structural (header), not record fields.
STRUCTURAL_KEYS = {"type", "msg"}

_print_lock = threading.Lock()


def log(msg):
    with _print_lock:
        print(msg, flush=True)




# ---------------------------------------------------------------------------
# JSON change log
# ---------------------------------------------------------------------------

_json_log_lock = threading.Lock()


def _iso_from_epoch(epoch):
    """Format an epoch timestamp (local time) the JSON log records it in."""
    return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")


def _normalize_ses(ses):
    """Session id as a clean JSON value: int, or None when unset/not a session."""
    if ses in (None, "", UNSET_SESSION, "unset"):
        return None
    try:
        return int(ses)
    except (ValueError, TypeError):
        return ses


def _change_entry(path, event_mask, actor, session, when_epoch=None):
    """Build one JSON record for a detected change.

    actor is an audit record (dict from find_actors) or None when the change
    could not be attributed.
    """
    if actor is not None:
        epoch = actor.get("ts")
        ses_raw = actor.get("ses")
        syscall = actor.get("syscall", "?")
        if actor.get("arch") == X86_64_ARCH:
            syscall = X86_64_SYSCALLS.get(syscall, syscall)
        return {
            "ts": _iso_from_epoch(epoch) if epoch is not None else None,
            "epoch": epoch,
            "path": path,
            "event": event_mask,
            "attribution": "attributed",
            "ses": _normalize_ses(ses_raw),
            "serial": actor.get("serial"),
            "syscall": syscall,
            "auid": actor.get("auid"),
            "uid": actor.get("uid"),
            "euid": actor.get("euid"),
            "pid": actor.get("pid"),
            "comm": actor.get("comm"),
            "exe": actor.get("exe"),
            "success": actor.get("success"),
            "tty": actor.get("tty"),
            "session": session,
        }
    epoch = when_epoch if when_epoch is not None else time.time()
    return {
        "ts": _iso_from_epoch(epoch),
        "epoch": epoch,
        "path": path,
        "event": event_mask,
        "attribution": "unattributed",
        "ses": None,
        "reason": "no audit record found",
    }


def _write_json_log(entry):
    """Append one record to the JSON change log (JSON Lines, one per line).

    A logging failure must never crash the monitor — it warns and moves on.
    """
    if not JSON_LOG_FILE:
        return
    try:
        parent = os.path.dirname(JSON_LOG_FILE)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with _json_log_lock:
            with open(JSON_LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
    except Exception as exc:
        log(f"Warning: cannot write JSON change log: {exc}")

def clean(value):
    return value.strip("'\"")


def unhex(key, value):
    """Audit hex-encodes values with special characters (unquoted in raw output).

    Only decode when the result is clean, printable UTF-8 — a plain name
    that merely looks like hex (e.g. comm="DEADBEEF") must not be decoded.
    """
    if key not in HEX_KEYS:
        return value
    if len(value) % 2 != 0 or not re.fullmatch(r"[0-9A-F]+", value):
        return value
    try:
        decoded = bytes.fromhex(value).decode("utf-8", "strict")
    except (ValueError, UnicodeDecodeError):
        return value
    if decoded and all(c.isprintable() for c in decoded):
        return decoded
    return value


def parse_record(line):
    m = HDR_RE.match(line)
    if not m:
        return None
    rtype, ts, serial = m.group(1), float(m.group(2)), m.group(3)
    fields = {}
    for key, raw in KV_RE.findall(line):
        if key in STRUCTURAL_KEYS:
            continue
        quoted = raw.startswith('"')
        value = clean(raw)
        fields[key] = value if quoted else unhex(key, value)
    return rtype, ts, serial, fields


_ausearch_warned = False


def run_ausearch(args):
    """Run ausearch in raw mode and return its output lines."""
    global _ausearch_warned
    try:
        cp = subprocess.run(["ausearch", "--raw"] + args,
                            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if not _ausearch_warned:
            log(f"Warning: ausearch failed: {exc}")
            _ausearch_warned = True
        return []
    # rc 1 just means "no matches"; anything else with stderr is a real problem.
    if cp.returncode not in (0, 1) and not _ausearch_warned:
        log(f"Warning: ausearch error: {cp.stderr.strip()}")
        _ausearch_warned = True
    return cp.stdout.splitlines()


def find_actors(path, since):
    """Return audit syscall records touching `path` at or after `since`."""
    events = {}
    for line in run_ausearch(["-k", AUDIT_KEY, "-ts", "recent"]):
        rec = parse_record(line)
        if rec is None:
            continue
        rtype, ts, serial, f = rec
        if ts < since:
            continue
        ev = events.setdefault(serial, {"ts": ts, "serial": serial,
                                        "paths": [], "cwd": None,
                                        "sys": None})
        if rtype == "SYSCALL":
            ev["sys"] = f
        elif rtype == "CWD":
            ev["cwd"] = f.get("cwd")
        elif rtype == "PATH":
            ev["paths"].append(f.get("name"))

    target = os.path.normpath(path)
    actors = []
    for ev in sorted(events.values(), key=lambda e: e["ts"]):
        if ev["sys"] is None:
            continue
        for name in ev["paths"]:
            if not name:
                continue
            full = name if os.path.isabs(name) else os.path.join(ev["cwd"] or "/", name)
            if os.path.normpath(full) == target:
                actors.append({"ts": ev["ts"], "serial": ev["serial"], **ev["sys"]})
                break
    return actors


_session_cache = {}


def session_info(ses):
    """Look up the login record(s) for a session id: source address, terminal."""
    if ses in (None, "", UNSET_SESSION, "unset"):
        return None
    if ses in _session_cache:
        return _session_cache[ses]

    info = {}
    earliest = None
    lines = run_ausearch(["-m", "USER_LOGIN,USER_START", "--session", ses])
    for line in lines:
        rec = parse_record(line)
        if rec is None:
            continue
        _, ts, _, f = rec
        earliest = ts if earliest is None else min(earliest, ts)
        for key in ("addr", "hostname", "terminal", "exe", "acct"):
            val = f.get(key)
            if val and val not in ("?", "(none)") and key not in info:
                info[key] = val
    if not info:
        return None  # not cached, so a later event can retry
    if earliest:
        info["login_time"] = time.strftime("%Y-%m-%d %H:%M:%S",
                                           time.localtime(earliest))
    _session_cache[ses] = info
    return info


def user_name(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return str(uid)


def format_actor(a):
    ses = a.get("ses", "?")
    ses_txt = "unset (not from a login session)" if ses == UNSET_SESSION else ses
    syscall = a.get("syscall", "?")
    if a.get("arch") == X86_64_ARCH:
        syscall = X86_64_SYSCALLS.get(syscall, syscall)
    lines = [
        f"    ses={ses_txt}  auid={user_name(a.get('auid'))}({a.get('auid')})  "
        f"uid={user_name(a.get('uid'))}({a.get('uid')})  "
        f"euid={user_name(a.get('euid'))}({a.get('euid')})",
        f"    pid={a.get('pid')}  ppid={a.get('ppid')}  comm={a.get('comm')}  "
        f"exe={a.get('exe')}  syscall={syscall}  serial={a.get('serial')}  "
        f"success={a.get('success')}  tty={a.get('tty')}",
    ]
    info = session_info(ses)
    if info:
        origin = info.get("addr") or info.get("hostname") or "unknown"
        host = info.get("hostname")
        host_txt = f" ({host})" if host and host != origin else ""
        via = os.path.basename(info.get("exe", "")) or "?"
        lines.append(
            f"    session {ses}: from {origin}{host_txt} via {via}, "
            f"terminal={info.get('terminal', '?')}, "
            f"login at {info.get('login_time', '?')}")
    elif ses != UNSET_SESSION:
        lines.append(f"    session {ses}: no login record found "
                     "(auditd started after this login?)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Audit rule setup
# ---------------------------------------------------------------------------

def arch_list():
    """Audit rule architectures to install for this host.

    Bi-arch x86_64 gets one rule per syscall table (b64 + b32) per the
    auditctl(8) guidance; other 64-bit systems get a single b64 rule.
    """
    machine = platform.machine()
    if machine in ("x86_64", "amd64"):
        return ["b64", "b32"]
    return ["b64"]


def audit_status():
    """Return (pid, enabled) from `auditctl -s`, or (None, None) if unknown."""
    try:
        cp = subprocess.run(["auditctl", "-s"],
                            capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    if cp.returncode != 0:
        return None, None
    out = cp.stdout
    pid_m = re.search(r"(?:pid=|pid\s)(\d+)", out)
    enabled_m = re.search(r"\benabled\s*[= ]\s*(\d+)", out)
    pid = int(pid_m.group(1)) if pid_m else None
    enabled = int(enabled_m.group(1)) if enabled_m else None
    return pid, enabled


def check_audit_health():
    """Return a reason string if audit is known-down, else None."""
    pid, enabled = audit_status()
    if enabled is not None and enabled == 0:
        return ("auditing is disabled (kernel reports enabled=0). "
                "Start the audit daemon (e.g. `auditctl -e 1`) and retry.")
    if pid is not None and pid == 0:
        return ("the audit daemon is not running (kernel reports pid=0). "
                "Start auditd and retry.")
    return None


def install_audit_rules(paths):
    """Install syscall-based audit rules for the given paths.

    Returns the list of rules installed (as strings from `auditctl -l`),
    or [] if none could be installed.
    """
    for path in paths:
        is_dir = os.path.isdir(path)
        field = "dir" if is_dir else "path"
        for arch in arch_list():
            cmd = ["auditctl", "-a", "always,exit",
                   "-F", f"arch={arch}",
                   "-F", f"{field}={path}",
                   "-F", "perm=wa",
                   "-k", AUDIT_KEY]
            cp = subprocess.run(cmd, capture_output=True, text=True)
            if cp.returncode != 0:
                log(f"Warning: could not install audit rule for {path} "
                    f"({field}, arch={arch}): "
                    f"{(cp.stderr or cp.stdout).strip()}")

    # Verify whatever we did is visible in the kernel rule list.
    cp = subprocess.run(["auditctl", "-l", "-k", AUDIT_KEY],
                        capture_output=True, text=True)
    rules = [line for line in cp.stdout.splitlines() if line.strip()]
    return rules


def remove_audit_rule(path, is_dir):
    """Remove only the rules we installed for one path (exact-match delete).

    Best-effort: a rule that the kernel has already ejected (e.g. after an
    inode disappeared) simply does not match, so failures are silent.
    """
    field = "dir" if is_dir else "path"
    for arch in arch_list():
        subprocess.run(["auditctl", "-d", "exit,always",
                        "-F", f"arch={arch}",
                        "-F", f"{field}={path}",
                        "-F", "perm=wa",
                        "-k", AUDIT_KEY],
                       capture_output=True)


def remove_audit_rules():
    """Remove every rule with our key (safe to call on exit if we installed them)."""
    cp = subprocess.run(["auditctl", "-D", "-k", AUDIT_KEY],
                        capture_output=True, text=True)
    if cp.returncode != 0:
        log(f"Warning: could not remove audit rules (key {AUDIT_KEY!r}): "
            f"{(cp.stderr or cp.stdout).strip()}")


# ---------------------------------------------------------------------------
# Event handling
# ---------------------------------------------------------------------------

_reported_serials = set()


class ChangeHandler(pyinotify.ProcessEvent):
    def __init__(self, wm):
        super().__init__()
        self._wm = wm
        self._lock = threading.Lock()      # debounce state
        self._sync_lock = threading.Lock()  # inode re-watch serialization
        self._pending = {}  # path -> time of first unresolved event
        # path -> {"inode": int|None, "is_dir": bool, "wd": int|None,
        #          "failed": bool (present but watch failed)}
        self._watched = {}

    # -- state/tracking ----------------------------------------------------
    def track_path(self, path):
        try:
            st = os.stat(path)
            inode = st.st_ino
        except OSError:
            inode = None
        is_dir = os.path.isdir(path)
        self._watched[path] = {"inode": inode, "is_dir": is_dir,
                              "wd": None, "failed": False}

    def watched_path(self, path):
        return path in self._watched

    # -- prompt path (called from the event loop) ---------------------------
    def process_default(self, event):
        now = time.time()
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        path = getattr(event, "pathname", None)
        if not path:
            log(f"[{stamp}] {getattr(event, 'maskname', '?'):<22} "
                "(event without pathname — skipped)")
            return

        # Prompt inode check: cheap stat, only for our tracked paths. This
        # is both the detection mechanism and the prompt re-watch path.
        if self.watched_path(path):
            self._sync_one(path)

        is_dir = getattr(event, "dir", False)
        kind = "DIR " if is_dir else "FILE"
        log(f"[{stamp}] {getattr(event, 'maskname', '?'):<22} {kind} {path}")

        # Debounce: one audit lookup per path covers a burst of events.
        with self._lock:
            if path in self._pending:
                return
            self._pending[path] = now
        timer = threading.Timer(LOOKUP_DELAY, self._resolve,
                                args=(path, getattr(event, "maskname", None)))
        timer.daemon = True
        timer.start()

    # -- inode sync ----------------------------------------------------------
    def sync_all(self):
        for path in list(self._watched.keys()):
            try:
                self._sync_one(path)
            except Exception as exc:
                log(f"Warning: inode sync failed for {path}: {exc}")

    def _sync_loop(self):
        """Periodic backstop: re-stat every tracked path and re-watch if needed."""
        while True:
            time.sleep(SYNC_INTERVAL)
            try:
                self.sync_all()
            except Exception as exc:
                log(f"Warning: inode sync failed: {exc}")

    def _sync_one(self, path):
        """Re-check one path. Runs on each event for a watched path (cheap)
        and periodically (backstop). Logs and re-watches only on real
        state transitions — steady-state paths cost one stat and nothing else.

        State machine per path (tracked in self._watched):
          watched:  wd set, inode = the inode currently watched
          missing:  inode None, wd None — file truly gone (ENOENT)
          failed:   inode None, wd None, failed=True — file present but the
                    inotify watch failed (e.g. unreadable as non-root)
        """
        with self._sync_lock:
            tracked = self._watched.get(path)
            if tracked is None:
                return

            try:
                st = os.stat(path)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    if tracked["inode"] is None and not tracked.get("failed"):
                        return  # already gone — nothing to do
                    if tracked["inode"] is not None:
                        log(f"  [inode] {path}: GONE "
                            f"(inode {tracked['inode']} disappeared)")
                    else:
                        log(f"  [inode] {path}: GONE (previously unwatched)")
                    tracked["inode"] = None
                    self._unwatch(path, tracked)
                    tracked.pop("failed", None)
                    remove_audit_rule(path, tracked["is_dir"])
                    return
                # Any other error (e.g. permission denied): leave the watch
                # and audit rules alone — nothing is known to have changed.
                return

            ino = st.st_ino
            tracked["is_dir"] = os.path.isdir(path)

            if tracked["wd"] is not None and tracked["inode"] == ino:
                return  # watching the right inode — nothing to do

            old_ino = tracked["inode"]
            wd = tracked["wd"]
            was_failed = tracked.pop("failed", False)

            # Steady state: present but unwatchable. Retry the watch only —
            # no audit rule churn, no log noise (the "already known" print
            # happened on the transition into this state).
            if wd is None and old_ino is None and was_failed:
                new_wd = self._add_watch(path, tracked)
                if new_wd is not None:
                    tracked["inode"] = ino
                    tracked["wd"] = new_wd
                    install_audit_rules([path])
                    log(f"  [inode] {path}: re-watched "
                        f"(inode {ino}, was previously failing)")
                else:
                    tracked["failed"] = True
                return

            # Real state change (inode changed / appeared / recovered): the
            # inotify watch and audit rules both die with the inode, so the
            # stale rule must go before fresh ones are installed (the exact
            # match is harmless when nothing matches, e.g. an inode the
            # kernel already ejected).
            remove_audit_rule(path, tracked["is_dir"])

            # Re-watch. Audit rules are installed regardless of whether the
            # inotify watch succeeds — attribution should not depend on the watch.
            new_wd = self._add_watch(path, tracked)
            install_audit_rules([path])

            if new_wd is not None:
                tracked["inode"] = ino
                tracked["wd"] = new_wd
                if was_failed:
                    log(f"  [inode] {path}: re-watched "
                        f"(inode {ino}, was previously failing)")
                elif old_ino is None:
                    log(f"  [inode] {path}: APPEARED (inode {ino})")
                else:
                    log(f"  [inode] {path}: inode changed "
                        f"{old_ino} -> {ino}")
            else:
                tracked["wd"] = None
                tracked["inode"] = None
                tracked["failed"] = True
                if not was_failed:
                    print(f"Error: cannot watch {path} — will retry periodically",
                          file=sys.stderr)

    def _add_watch(self, path, tracked):
        try:
            if tracked["is_dir"]:
                ret = self._wm.add_watch(path, WATCH_MASK,
                                         rec=RECURSIVE, auto_add=RECURSIVE,
                                         quiet=False)
            else:
                ret = self._wm.add_watch(path, WATCH_MASK, quiet=False)
        except Exception:
            return None  # caller logs once per transition
        wd = ret.get(path)
        return wd if (isinstance(wd, int) and wd > 0) else None

    def _unwatch(self, path, tracked):
        """Remove the file's watch(es) (best effort; quiet on dead wds)."""
        wd = tracked.get("wd")
        tracked["wd"] = None
        if wd is None:
            return
        try:
            self._wm.rm_watch(wd, rec=tracked["is_dir"], quiet=False)
        except Exception:
            pass  # watch already dead — kernel cleaned it up

    # -- debounced audit attribution ----------------------------------------
    def _resolve(self, path, event_mask=None):
        with self._lock:
            first = self._pending.pop(path, time.time())
        actors = find_actors(path, first - WINDOW_BEFORE)
        if not actors:
            log(f"  -> {path}: no audit record found "
                "(is auditd running and the rule installed?)")
            _write_json_log(_change_entry(path, event_mask, None, None, first))
            return

        # Never print the same audit record twice, even if a later burst
        # re-finds it.
        fresh = []
        for a in actors:
            serial = a.get("serial")
            if serial in _reported_serials:
                continue
            _reported_serials.add(serial)
            fresh.append(a)
        if not fresh:
            log(f"  -> {path}: no NEW audit record (already reported)")
            return

        out = [f"  -> {path}: {len(fresh)} audit record(s)"]
        seen = set()
        for a in fresh:
            sig = (a.get("ses"), a.get("pid"), a.get("syscall"))
            if sig in seen:
                continue
            seen.add(sig)
            out.append(format_actor(a))
        log("\n".join(out))

        # JSON log: one record per distinct audit record, so the log covers
        # every change time the operator will see. Unattributed changes are
        # logged above with ses=null.
        for a in fresh:
            ses_raw = a.get("ses")
            session = session_info(ses_raw) if ses_raw else None
            _write_json_log(_change_entry(path, event_mask, a, session))

        self.on_change(path, fresh)

    def on_change(self, path, actors):
        """Hook for custom actions (alerts, forwarding to a SIEM, etc.)."""
        pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _existing_paths():
    """Configured paths in order, deduplicated (files and dirs mixed)."""
    seen = set()
    result = []
    for path in WATCH_FILES + WATCH_DIRS:
        if path not in seen:
            seen.add(path)
            result.append(path)
    return result


def main():
    for tool in ("ausearch", "auditctl"):
        if shutil.which(tool) is None:
            print(f"Error: {tool} not found. Install auditd.", file=sys.stderr)
            sys.exit(1)

    if os.geteuid() != 0:
        print("Warning: not running as root; audit lookups will likely fail.",
              file=sys.stderr)

    # Fail fast if the kernel is known not to be producing records.
    reason = check_audit_health()
    if reason:
        print(f"Error: {reason}", file=sys.stderr)
        sys.exit(1)

    wm = pyinotify.WatchManager()
    handler = ChangeHandler(wm)
    notifier = pyinotify.Notifier(wm, handler)

    # Track every configured path up front — including ones not present at
    # startup, so a file created later is detected and watched automatically.
    existing = []
    missing_at_start = []
    for path in _existing_paths():
        handler.track_path(path)
        if os.path.exists(path):
            existing.append(path)
        else:
            missing_at_start.append(path)

    watched = []
    for path in existing:
        is_dir = os.path.isdir(path)
        ret = wm.add_watch(
            path, WATCH_MASK,
            rec=(is_dir and RECURSIVE),
            auto_add=(is_dir and RECURSIVE)
        )
        wd = ret.get(path)
        if wd is None or wd <= 0:
            print(f"Error: failed to watch {path} (wd={wd})", file=sys.stderr)
            continue
        handler._watched[path]["wd"] = wd
        watched.append(path)

    for path in missing_at_start:
        print(f"Warning: {path} does not exist yet — will watch when it appears",
              file=sys.stderr)

    if not watched:
        if existing:
            print("Warning: no inotify watches could be installed "
                  "(permissions?). Audit rules will still be installed.",
                  file=sys.stderr)
        else:
            print("Nothing to watch. Check WATCH_FILES and WATCH_DIRS.",
                  file=sys.stderr)
            sys.exit(1)

    audit_installed = False
    if INSTALL_AUDIT_RULES:
        rules = install_audit_rules(existing)
        if not rules:
            print("Error: no audit rules installed with key "
                  f"{AUDIT_KEY!r} — attribution will not work.",
                  file=sys.stderr)
            sys.exit(1)
        audit_installed = True
        log(f"Installed {len(rules)} audit rule(s) with key "
            f"{AUDIT_KEY!r}.")

    # Periodic inode backstop (daemon thread, killed at exit).
    sync_thread = threading.Thread(target=handler._sync_loop,
                                   name="inode-sync", daemon=True)
    sync_thread.start()

    print(f"Watching {len(watched)} path(s) "
          f"({len(existing)} existing, {len(missing_at_start)} missing at startup)."
          f" Press Ctrl+C to stop.", flush=True)

    # SIGTERM (e.g. systemd `systemctl stop`) and SIGINT (Ctrl+C) both leave
    # through the same clean path: loop() breaks out of its poll loop and
    # falls into the finally below, which removes the audit rules.
    def _handle_signal(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        notifier.loop()
    finally:
        try:
            notifier.stop()
        except Exception:
            pass
        if CLEANUP_RULES and audit_installed:
            remove_audit_rules()


if __name__ == "__main__":
    main()
