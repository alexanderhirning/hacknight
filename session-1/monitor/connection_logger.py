#!/usr/bin/env python3
"""connection-logger.py — watch telnet / SSH / SMTP (postfix) / FTP (vsftpd).

Tracks every ESTABLISHED connection to one of the tracked services, recording:
  - the source IP address of the connection
  - the session ID of the process holding that connection (/proc/<pid>/sessionid)

When a source IP is first detected, the script runs `nmap -A <source_ip>` against it
and saves the full scan report, plus any detected hostname, in the "scan" object
of the config (profiles.json). Scans happen once per source — a source already
in "scan" is never re-scanned. Pass --no-scan to disable scanning.

The state is written to profiles.json next to this script (created if missing,
rewritten on every poll cycle). A per-service boolean is kept to say whether
that service is currently actively connected. New connections and disconnects
are printed to the console.

Run it in the foreground (Ctrl-C stops it), or pass --once for a single pass
(cron/testing).

Schema of profiles.json:
{
  "updated_at": "<ISO-8601 local time>",
  "services": {
    "telnet": {
      "port": 23,
      "source_ips": ["192.168.1.10", "192.168.1.20"],
      "session_ids": [9812, 10834],
      "active": true
    },
    "ssh":   { "port": 22, "source_ips": [], "session_ids": [], "active": false },
    "smtp":  { "port": 25, "source_ips": [], "session_ids": [], "active": false },
    "ftp":   { "port": 21, "source_ips": [], "session_ids": [], "active": false }
  },
  "scan": {
    "192.168.1.10": {
      "hostname": "host.example.com",
      "scanned_at": "<ISO-8601 local time>",
      "command": "nmap -A 192.168.1.10",
      "exit_code": 0,
      "output": "<full nmap -A report>",
      "error": null,
      "failed": false
    }
  }
}

Notes:
- source_ips / session_ids are "known": once seen, they are kept forever
  (they are only added, never removed), while "active" flips with reality.
- session_id is the session of the process holding the socket; it is read from
  /proc/<pid>/sessionid. If the owning process belongs to another account you
  will see "?" instead of a number (that is not an error — the service user
  owns the socket, not you). Running as root or sharing the service user makes
  the session id readable.
- "scan" is keyed by source IP. Every detected source gets a record at first
  detection, carrying a "failed": false flag — that field belongs to the
  downstream script that maintains the log, so this monitor never overwrites
  it (it only fills it in when absent). The scan report itself is recorded
  once per source, including failed attempts (with exit_code/error); a source
  with a recorded report is never re-scanned on later polls or after a
  restart. Scanning requires nmap on PATH; a missing or failing nmap is
  logged once and the entry still records what is known.
- Only sources seen during this monitor actually get scanned, and the raw
  `nmap -A` output (OS detection, service versions, etc.) is stored in the
  script's own config — treat profiles.json as machine-sensitive data and do
  not publish it.
"""

# This script was generated, in whole or in part, by Frank (inkling-2-mini)

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psutil  # required; stdlib-only fallback is not viable for /proc/net/tcp parsing

SERVICES = {
    "telnet": 23,
    "ssh": 22,
    "smtp": 25,   # postfix
    "ftp": 21,    # vsftpd
}
PORT_TO_SERVICE = {port: name for name, port in SERVICES.items()}

NMAP_TIMEOUT = 120.0  # seconds; one hard bound per aggressive scan
NMAP_COMMAND = ["nmap", "-A"]

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = SCRIPT_DIR / "profiles.json"


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log(msg):
    print(f"[{now_iso()}] {msg}", flush=True)


def get_session_id(pid):
    try:
        with open(f"/proc/{pid}/sessionid", "rb") as f:
            raw = f.read().strip()
        return int(raw) if raw else None
    except (OSError, ValueError):
        return None


def scan_connections():
    """Return a list of connection dicts for currently-ESTABLISHED tracked ports."""
    conns = []
    for c in psutil.net_connections("tcp"):
        if c.status != "ESTABLISHED":
            continue
        if not c.laddr:
            continue
        service = PORT_TO_SERVICE.get(c.laddr.port)
        if service is None:
            continue
        pid = c.pid
        session_id = get_session_id(pid) if pid is not None else None
        conns.append({
            "service": service,
            "port": c.laddr.port,
            "source_ip": c.raddr.ip if c.raddr else None,
            "session_id": session_id,
            "pid": pid,
            "raddr_port": c.raddr.port if c.raddr else None,
        })
    return conns


def extract_hostname(output):
    """Pull the hostname out of an `nmap -A` report, or None if undetectable."""
    if not output:
        return None
    # "Nmap scan report for host.example.com (203.0.113.7)" — hostname before the " ("
    m = re.search(r"Nmap scan report for\s+(.+?)\s+\(", output)
    if m:
        host = m.group(1).strip()
        if host:
            return host
    # "Hostname: host.example.com (real)" / "Reverse hostname: host.example.com"
    m = re.search(r"(?:Hostname|Reverse hostname|hostname):\s*([^\s(]+)", output)
    if m:
        return m.group(1).strip()
    return None


def scan_source(profiles, source_ip, state, scan_enabled):
    """Run `nmap -A <source_ip>` once and record the full report into profiles["scan"].

    Fills the per-source record (created at first detection, carrying failed: false)
    with the scan findings. Failures are recorded (with exit_code/error) rather
    than raised — a monitor must never crash because a scan failed. The "failed"
    flag is never touched here — it belongs to the downstream script.
    """
    if not scan_enabled:
        return
    entry = profiles["scan"][source_ip]
    log(f"scanning {source_ip} with nmap -A ...")
    entry["scanned_at"] = now_iso()
    entry["command"] = f"{' '.join(NMAP_COMMAND)} {source_ip}"
    entry["exit_code"] = None
    entry["output"] = None
    entry["error"] = None
    try:
        proc = subprocess.run(
            NMAP_COMMAND + [source_ip],
            capture_output=True,
            timeout=NMAP_TIMEOUT,
        )
        entry["exit_code"] = proc.returncode
        # Decode with replace so odd bytes can never crash the monitor.
        entry["output"] = (proc.stdout or b"").decode("utf-8", errors="replace")
        err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        if err:
            entry["error"] = err
    except FileNotFoundError:
        entry["error"] = "nmap not found on PATH — scan skipped"
        log("WARN: nmap is not installed or not on PATH — scan of this source skipped")
    except subprocess.TimeoutExpired as e:
        entry["error"] = f"nmap timed out after {NMAP_TIMEOUT:.0f}s"
        partial = e.stdout or b""
        if isinstance(partial, str):
            partial = partial.encode("utf-8")
        partial = partial.decode("utf-8", errors="replace")
        entry["output"] = partial if partial.strip() else None
        if entry["output"] is None:
            entry["error"] = f"{entry['error']} (no output captured)"
        log(f"WARN: nmap timed out for {source_ip} — recorded partial/timeout state")
    except OSError as e:
        entry["error"] = f"nmap failed to start: {e}"
        log(f"WARN: could not run nmap for {source_ip}: {e}")
    entry["hostname"] = extract_hostname(entry["output"])
    if entry["error"]:
        log(f"scan of {source_ip} finished with error: {entry['error']}")
    else:
        host = entry["hostname"] or "?"
        log(f"scan of {source_ip} done — hostname={host}, exit={entry['exit_code']}")


def fresh_service(name, port):
    return {
        "port": port,
        "source_ips": [],
        "session_ids": [],
        "active": False,
    }


def fresh_profiles():
    return {
        "updated_at": None,
        "services": {name: fresh_service(name, port) for name, port in SERVICES.items()},
        "scan": {},
    }


def load_profiles(path):
    """Load profiles.json, or return a fresh structure if it is missing/corrupt.

    A corrupt file is backed up next to it as <name>.corrupt.bak rather than
    silently overwritten.
    """
    if not path.exists():
        return fresh_profiles()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("profiles.json is not a JSON object")
        services = data.get("services")
        if not isinstance(services, dict):
            raise ValueError("profiles.json is missing a 'services' object")
        for name, port in SERVICES.items():
            existing = services.get(name)
            if not isinstance(existing, dict):
                services[name] = fresh_service(name, port)
                continue
            existing.setdefault("port", port)
            for key in ("source_ips", "session_ids"):
                if not isinstance(existing.get(key), list):
                    existing[key] = []
            existing.setdefault("active", False)
        data["services"] = services
        scan = data.get("scan")
        if not isinstance(scan, dict):
            scan = {}
        # Keep only well-formed per-source entries; drop anything malformed.
        data["scan"] = {
            ip: entry for ip, entry in scan.items() if isinstance(ip, str) and isinstance(entry, dict)
        }
        return data
    except (OSError, ValueError, json.JSONDecodeError) as e:
        backup = path.with_suffix(".corrupt.bak")
        try:
            shutil.copy2(path, backup)  # keep a copy rather than rename (user may want both)
        except OSError:
            pass
        print(
            f"[{now_iso()}] WARN: profiles.json was unreadable ({e}); "
            f"backed up to {backup.name} and starting fresh",
            file=sys.stderr,
        )
        return fresh_profiles()


def save_profiles(path, data):
    """Write profiles.json atomically (temp file + rename)."""
    data["updated_at"] = now_iso()
    tmp = path.parent / (path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def fmt_session(session_id, pid, warned):
    if session_id is not None:
        return str(session_id)
    if pid is not None and pid not in warned:
        warned.add(pid)
        log(
            f"WARN: could not read /proc/{pid}/sessionid — showing '?'. "
            "The owning process belongs to another account; run this script as that "
            "user (or as root) to see session IDs."
        )
    return "?"


def conn_key(c):
    return (c["service"], c["port"], c["source_ip"], c["session_id"], c["pid"], c["raddr_port"])


def pass_once(profiles, state, scan_enabled=True):
    """One poll cycle: log events, update the profiles data, return it."""
    conns = scan_connections()
    active_now = {conn_key(c): c for c in conns}

    if state["first_pass"]:
        if active_now:
            log(f"start: {len(active_now)} pre-existing connection(s) already established — not logged as new")
        for key in active_now:
            state["seen_keys"].add(key)
        state["first_pass"] = False
    else:
        for key, c in active_now.items():
            if key not in state["seen_keys"]:
                state["seen_keys"].add(key)
                warned = state["warned"]
                log(
                    f"NEW {c['service']} source={c['source_ip']} session={fmt_session(c['session_id'], c['pid'], warned)} port={c['port']}"
                )
        for key, c in state["prev"].items():
            if key not in active_now:
                log(
                    f"DISCONNECTED {c['service']} source={c['source_ip']} session={fmt_session(c['session_id'], c['pid'], state['warned'])} port={c['port']}"
                )

    # Update known arrays and per-service boolean; never remove anything.
    for name, port in SERVICES.items():
        svc = profiles["services"][name]
        svc_conns = [c for c in conns if c["service"] == name]
        svc["active"] = bool(svc_conns)
        for c in svc_conns:
            if c["source_ip"] and c["source_ip"] not in svc["source_ips"]:
                svc["source_ips"].append(c["source_ip"])
            if c["session_id"] is not None and c["session_id"] not in svc["session_ids"]:
                svc["session_ids"].append(c["session_id"])

    # Ensure every detected source has a per-source host record (with failed: false).
    # Existing records are left intact — "failed" belongs to the downstream script.
    new_sources = sorted({c["source_ip"] for c in conns if c["source_ip"]})
    for source_ip in new_sources:
        entry = profiles["scan"].get(source_ip)
        if entry is None:
            profiles["scan"][source_ip] = {
                "hostname": None,
                "scanned_at": None,
                "command": None,
                "exit_code": None,
                "output": None,
                "error": "scanning disabled (--no-scan)" if not scan_enabled else None,
                "failed": False,
            }
        else:
            entry.setdefault("failed", False)

    # Scan each newly-detected source exactly once (persisted in profiles["scan"],
    # so later polls and restarts never re-scan).
    if scan_enabled:
        for source_ip in new_sources:
            entry = profiles["scan"][source_ip]
            if entry.get("scanned_at"):
                continue
            scan_source(profiles, source_ip, state, scan_enabled)

    state["prev"] = active_now
    return profiles


def main():
    parser = argparse.ArgumentParser(
        description="Watch telnet / SSH / SMTP (postfix) / FTP (vsftpd) connections and write profiles.json."
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT,
                        help=f"profiles.json path (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--interval", type=float, default=2.0, metavar="SECONDS",
                        help="poll interval in seconds (default: 2.0)")
    parser.add_argument("--once", action="store_true",
                        help="run a single poll pass and exit")
    parser.add_argument("--no-scan", action="store_true",
                        help="do not run nmap -A on new sources")
    args = parser.parse_args()

    profiles = load_profiles(args.output)

    if args.output.parent.exists() is False:
        args.output.parent.mkdir(parents=True, exist_ok=True)

    log(f"watching telnet(23), ssh(22), smtp(25), ftp(21) -> {args.output}")
    log("Ctrl-C stops. Per-service arrays are 'known' and accumulate; 'active' flips with reality.")

    state = {
        "first_pass": True,
        "seen_keys": set(),
        "prev": {},
        "warned": set(),
    }

    scan_enabled = not args.no_scan
    if not scan_enabled:
        log("scanning disabled (--no-scan) — new sources will be tracked but not probed")

    stop = False

    def _sigint(signum, frame):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, _sigint)
    signal.signal(signal.SIGTERM, _sigint)

    try:
        if args.once:
            pass_once(profiles, state, scan_enabled)
        else:
            while not stop:
                pass_once(profiles, state, scan_enabled)
                save_profiles(args.output, profiles)
                time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    finally:
        save_profiles(args.output, profiles)
        if not args.once:
            log("stopped")

    if args.once:
        print(json.dumps(profiles, indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
