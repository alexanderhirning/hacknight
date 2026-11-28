#!/usr/bin/env python3
"""id_finder.py — look up the source IP(s), service(s) and hostname(s) for a login session id.

Given a session id, this helper reports which tracked service(s) have recorded
that session in profiles.json, together with the service's known source IPs and
the hostname each source IP was recorded as (from the file's "scan" section).
profiles.json stores source_ips and session_ids as independent lists, so the
file can say which services hold the session and which source IPs were seen
for those services — it cannot map a session to one exact IP. Where more than
one IP is recorded for a match, the result is marked ambiguous and no single
answer is invented.

The hostname is read from the file's "scan" object (keyed by source IP, written
by connection-logger.py after each nmap scan). It is reported per source IP —
in an ambiguous match, each IP carries its own hostname, or null when the file
has none recorded for it. --live also reads the file best-effort for hostnames;
a missing or unreadable file there never fails the live scan, it just yields no
hostnames.

For an exact current answer (while the connection is established), use --live,
which scans the host live with the same technique connection-logger.py uses
(psutil + /proc/<pid>/sessionid). --live needs the reader to see the owning
process's sessionid (root or the service user); connections whose session id
cannot be read are skipped with a stderr warning.

Usage:
    python3 id_finder.py SESSION_ID [--profiles PATH] [--live] [--text]

Output: JSON on stdout (human-readable summary after the JSON with --text).
Each match carries the hostname recorded in the file's "scan" section for its
source IP ("hostnames", aligned with "source_ips"; null when none is recorded).
Exit codes: 0 = found, 1 = session not found, 2 = error (bad arguments,
unreadable/corrupt profiles.json, live scan unavailable).
"""
# This script was generated, in whole or in part, by Frank (inkling-2-mini)

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PROFILES = SCRIPT_DIR / "profiles.json"

# Tracked services, mirroring connection-logger.py. Used by --live mode to map
# a port back to a service name; file mode reports whatever the profiles file
# actually contains, so no hardcoded list is used there.
SERVICES = {
    "telnet": 23,
    "ssh": 22,
    "smtp": 25,
    "ftp": 21,
}
PORT_TO_SERVICE = {port: name for name, port in SERVICES.items()}


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def emit(payload, args):
    """Print the JSON payload, then (with --text) the human summary."""
    print(json.dumps(payload, indent=2))
    if args.text:
        print(format_text(payload))


def fail(session_id, mode, message):
    """Emit a minimal JSON error payload to stdout and the error to stderr."""
    payload = {
        "session_id": session_id,
        "found": False,
        "mode": mode,
        "matches": [],
        "error": message,
    }
    print(json.dumps(payload, indent=2))
    print(f"id_finder: error: {message}", file=sys.stderr)
    return 2


def parse_session_id(raw):
    """Return (session_id, error). Session ids are positive ints."""
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None, f"invalid session id {raw!r}: expected a positive integer (e.g. 9812)"
    if value < 1:
        return None, f"invalid session id {raw!r}: expected a positive integer"
    return value, None


def load_profiles(path):
    """Load and validate profiles.json. Returns (data, error).

    A missing file is not an error: it returns (None, None), meaning "no data
    yet". A corrupt or malformed file returns (None, message).
    """
    if not path.exists():
        return None, None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        return None, f"could not read {path}: {e}"
    if not isinstance(data, dict):
        return None, f"{path} is not a JSON object"
    services = data.get("services")
    if not isinstance(services, dict):
        return None, f"{path} is missing a 'services' object"
    for name, svc in services.items():
        if not isinstance(svc, dict):
            return None, f"{path}: services.{name} is not an object"
        if not isinstance(svc.get("port"), int) or isinstance(svc.get("port"), bool):
            return None, f"{path}: services.{name}.port is not an integer"
        for key in ("source_ips", "session_ids"):
            if not isinstance(svc.get(key), list):
                return None, f"{path}: services.{name}.{key} is not a list"
        if not isinstance(svc.get("active"), bool):
            return None, f"{path}: services.{name}.active is not a boolean"
    return data, None


def hostname_for(data, source_ip):
    """Look up the hostname recorded for source_ip in profiles["scan"].

    Returns the hostname string, or None when the file has no usable record
    for that IP (not scanned, scan entry malformed, or hostname missing).
    """
    if not isinstance(data, dict):
        return None
    scan = data.get("scan")
    if not isinstance(scan, dict):
        return None
    entry = scan.get(source_ip)
    if not isinstance(entry, dict):
        return None
    hostname = entry.get("hostname")
    if isinstance(hostname, str) and hostname.strip():
        return hostname.strip()
    return None


def services_matching_file(data, session_id):
    """File mode: services whose recorded session_ids include session_id."""
    matches = []
    for name, svc in data["services"].items():
        known_ids = [v for v in svc["session_ids"]
                     if isinstance(v, int) and not isinstance(v, bool)]
        if session_id not in known_ids:
            continue
        source_ips = [ip for ip in svc["source_ips"] if ip]
        matches.append({
            "service": name,
            "port": svc["port"],
            "active": svc["active"],
            "source_ips": source_ips,
            "hostnames": [hostname_for(data, ip) for ip in source_ips],
            "ambiguous": len(source_ips) > 1,
        })
    return matches


def get_session_id(pid):
    try:
        with open(f"/proc/{pid}/sessionid", "rb") as f:
            raw = f.read().strip()
        return int(raw) if raw else None
    except (OSError, ValueError):
        return None


def services_matching_live(session_id, profiles_data=None):
    """Live mode: currently-ESTABLISHED connections attributed to session_id.

    profiles_data is the best-effort profiles.json content used to resolve
    each source IP's recorded hostname (None when the file is missing or
    unreadable — hostnames are left null, never fatal).

    Returns (matches, skipped, error): matches is a list on success, or None
    on error; skipped is the number of connections whose sessionid could not
    be read (permissions); error is set when the scan cannot run at all.
    """
    try:
        import psutil
    except ImportError:
        return None, 0, "psutil is not installed; --live mode requires it " \
                       "(same dependency connection-logger.py uses)"

    matches = []
    skipped = 0
    for c in psutil.net_connections("tcp"):
        if c.status != "ESTABLISHED":
            continue
        if not c.laddr:
            continue
        service = PORT_TO_SERVICE.get(c.laddr.port)
        if service is None:
            continue
        pid = c.pid
        sid = get_session_id(pid) if pid is not None else None
        if sid is None:
            skipped += 1
            continue
        if sid != session_id:
            continue
        source_ip = c.raddr.ip if c.raddr else None
        matches.append({
            "service": service,
            "port": c.laddr.port,
            "active": True,
            "source_ips": [source_ip] if source_ip else [],
            "hostnames": [hostname_for(profiles_data, source_ip)] if source_ip else [],
            "ambiguous": False,
            "raddr_port": c.raddr.port if c.raddr else None,
            "pid": pid,
        })
    return matches, skipped, None


def file_lookup(args, session_id):
    data, error = load_profiles(args.profiles)
    if error:
        return fail(session_id, "file", error)

    if data is None:
        payload = {
            "session_id": session_id,
            "found": False,
            "mode": "file",
            "note": f"profiles file not found: {args.profiles}",
            "matches": [],
        }
        emit(payload, args)
        print(f"id_finder: session {session_id} not found ({payload['note']})",
              file=sys.stderr)
        return 1

    matches = services_matching_file(data, session_id)
    payload = {
        "session_id": session_id,
        "found": bool(matches),
        "mode": "file",
        "profiles_updated_at": data.get("updated_at"),
        "matches": matches,
    }
    emit(payload, args)
    if not matches:
        print(f"id_finder: session {session_id} not found in {args.profiles}",
              file=sys.stderr)
        return 1
    return 0


def live_lookup(args, session_id):
    profiles_data, profiles_error = load_profiles(args.profiles)
    if profiles_error:
        print(f"id_finder: WARN: {profiles_error} — no hostnames resolved",
              file=sys.stderr)
    matches, skipped, error = services_matching_live(session_id, profiles_data)
    if error:
        return fail(session_id, "live", error)

    if skipped:
        print(f"id_finder: WARN: could not read sessionid for {skipped} "
              "established connection(s) — skipped (need root or the service user)",
              file=sys.stderr)

    payload = {
        "session_id": session_id,
        "found": bool(matches),
        "mode": "live",
        "scanned_at": now_iso(),
        "matches": matches,
    }
    emit(payload, args)
    if not matches:
        print(f"id_finder: session {session_id} not found live (no established "
              "tracked connection attributed to it)", file=sys.stderr)
        return 1
    return 0


def format_text(payload):
    if not payload.get("found"):
        note = payload.get("note") or f"no matches in {payload.get('mode')}"
        return f"session {payload['session_id']}: NOT FOUND ({note})"
    lines = [f"session {payload['session_id']}: FOUND ({payload['mode']})"]
    for m in payload["matches"]:
        ips = m.get("source_ips") or []
        ips_txt = ",".join(ips) if ips else "?"
        if m.get("ambiguous"):
            ips_txt += " (AMBIGUOUS — file records several source IPs)"
        parts = [f"  service={m['service']}",
                 f"port={m['port']}",
                 f"active={str(m.get('active')).lower()}",
                 f"source_ips={ips_txt}"]
        hostnames = m.get("hostnames") or []
        if hostnames:
            if len(hostnames) == 1:
                parts.append(f"hostname={hostnames[0] or '?'}")
            else:
                joined = ",".join(f"{ip}->{h or '?'}"
                                  for ip, h in zip(ips, hostnames))
                parts.append(f"hostnames={joined}")
        if m.get("raddr_port") is not None:
            parts.append(f"raddr_port={m['raddr_port']}")
        if m.get("pid") is not None:
            parts.append(f"pid={m['pid']}")
        lines.append(" ".join(parts))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Look up the source IP(s), service(s) and hostname(s) for a login session id.")
    parser.add_argument("session_id", help="login session id (e.g. 9812)")
    parser.add_argument("--profiles", type=Path, default=DEFAULT_PROFILES,
                        help=f"profiles.json path (default: {DEFAULT_PROFILES})")
    parser.add_argument("--live", action="store_true",
                        help="scan live connections for the exact current source IP "
                             "(profiles.json is still read best-effort for hostnames)")
    parser.add_argument("--text", action="store_true",
                        help="print a human-readable summary after the JSON output")
    args = parser.parse_args()

    session_id, error = parse_session_id(args.session_id)
    if error:
        return fail(None, "live" if args.live else "file", error)

    if args.live:
        return live_lookup(args, session_id)
    return file_lookup(args, session_id)


if __name__ == "__main__":
    sys.exit(main())
