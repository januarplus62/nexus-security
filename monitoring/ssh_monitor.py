#!/usr/bin/env python3
"""NEXUS SSH Security Monitor (runs as root every minute via nexus-ssh-monitor.timer).

Watches:
  * sshd journal: successful / failed logins, invalid users, root attempts, password logins,
    logins with an unknown key fingerprint, logins from a non-tailnet source, brute-force bursts
  * integrity: sshd_config(+.d), authorized_keys, UFW rules/state, sudoers, fail2ban jail files
  * privileged groups (sudo/admin) membership
  * services: ssh, fail2ban, ufw, nexus-tailscaled; Fail2ban new bans
  * NEXUS Tailscale instance: online/offline, new devices in the tailnet
Writes: logs/events.jsonl (all events), reports/status.json (summary for dashboards, no secrets),
        monitoring/state.json (private state). Alerts go through alerts/telegram_alert.py.

Usage: ssh_monitor.py            one cycle
       ssh_monitor.py --rebaseline   accept current hashes/peers/groups as known-good (no alerts)
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(os.environ.get("NEXUS_SECURITY_ROOT", "/opt/nexus-security"))
sys.path.insert(0, str(ROOT / "alerts"))
from telegram_alert import flush_queue, read_kv, send  # noqa: E402

CONF = read_kv(ROOT / "config" / "nexus-security.conf")
STATE_FILE = ROOT / "monitoring" / "state.json"
EVENTS = ROOT / "logs" / "events.jsonl"
STATUS = ROOT / "reports" / "status.json"
SSH_USER = CONF.get("SSH_USER", "")
TS_SOCKET = CONF.get("NEXUS_TS_SOCKET", "")
FAIL_WINDOW = int(CONF.get("FAIL_WINDOW", "600") or 600)
FAIL_THRESHOLD = int(CONF.get("FAIL_THRESHOLD", "5") or 5)
LOOPBACK = {"127.0.0.1", "::1"}
AUDIT_PROBE = ROOT / "monitoring" / "audit_probe.json"   # written by scripts/security_audit.py (test T4)
AUDIT_PROBE_WINDOW = 25   # seconds; the probe itself times out after 20

RX = {
    "accepted": re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+ \w+(?:: (\S+) (SHA256:\S+))?"),
    "failed": re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port"),
    "invalid": re.compile(r"Invalid user (\S*) from (\S+)"),
    "notallowed": re.compile(r"User (\S+) from (\S+) not allowed because"),
    "maxauth": re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+)"),
    "closed_auth": re.compile(r"(?:Connection closed|Disconnected) by (?:authenticating|invalid) user (\S+) (\S+) port \d+ \[preauth\]"),
    "rootrefused": re.compile(r"ROOT LOGIN REFUSED FROM (\S+)"),
    "badbanner": re.compile(r"banner exchange: Connection from (\S+) port \d+: invalid format"),
}


def run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def home_of(user: str) -> str:
    rc, out = run(["getent", "passwd", user])
    return out.split(":")[5] if rc == 0 and out.count(":") >= 6 else f"/home/{user}"


def watched_files() -> list[str]:
    files = ["/etc/ssh/sshd_config", "/etc/default/ufw", "/etc/ufw/ufw.conf", "/etc/ufw/user.rules",
             "/etc/ufw/user6.rules", "/etc/sudoers"]
    files += sorted(glob.glob("/etc/ssh/sshd_config.d/*")) + sorted(glob.glob("/etc/sudoers.d/*"))
    files += sorted(glob.glob("/etc/fail2ban/jail.d/*")) + ["/etc/fail2ban/jail.local"]
    if SSH_USER:
        files.append(f"{home_of(SSH_USER)}/.ssh/authorized_keys")
    files.append("/root/.ssh/authorized_keys")
    return files


def file_hashes() -> dict[str, str]:
    out = {}
    for f in watched_files():
        try:
            out[f] = sha(Path(f).read_bytes())
        except FileNotFoundError:
            out[f] = "absent"
        except OSError as e:
            out[f] = f"error:{type(e).__name__}"
    rc, ufw = run(["ufw", "status", "verbose"])
    out["ufw:status"] = sha(ufw.encode()) if rc == 0 else "error"
    return out


def priv_groups() -> dict[str, list[str]]:
    res = {}
    for g in ("sudo", "admin", "wheel"):
        rc, out = run(["getent", "group", g])
        if rc == 0 and out.strip():
            res[g] = sorted(filter(None, out.strip().split(":")[3].split(",")))
    return res


def known_fingerprints() -> dict[str, str]:
    fps = {}
    if not SSH_USER:
        return fps
    rc, out = run(["ssh-keygen", "-lf", f"{home_of(SSH_USER)}/.ssh/authorized_keys"])
    for line in out.splitlines() if rc == 0 else []:
        parts = line.split()
        if len(parts) >= 3:
            fps[parts[1]] = " ".join(parts[2:-1]) or "(no comment)"
    return fps


def service_states() -> dict[str, str]:
    st = {}
    for u in ("ssh.socket", "ssh.service", "fail2ban.service", "ufw.service", "nexus-tailscaled.service"):
        st[u] = run(["systemctl", "is-active", u])[1].strip() or "unknown"
    rc, out = run(["ufw", "status"])
    st["ufw"] = "active" if "Status: active" in out else "inactive"
    return st


def f2b_banned() -> list[str] | None:
    rc, out = run(["fail2ban-client", "status", "sshd"])
    if rc != 0:
        return None
    m = re.search(r"Banned IP list:\s*(.*)", out)
    return sorted(m.group(1).split()) if m else []


def tailscale_state() -> dict | None:
    if not TS_SOCKET or not os.path.exists(TS_SOCKET):
        return None
    rc, out = run(["tailscale", f"--socket={TS_SOCKET}", "status", "--json"])
    if rc != 0:
        return {"online": False, "backend": "error", "peers": {}}
    try:
        d = json.loads(out)
    except ValueError:
        return {"online": False, "backend": "bad-json", "peers": {}}
    s = d.get("Self") or {}
    peers = {p.get("ID") or k: {"host": p.get("HostName"), "os": p.get("OS"), "ips": p.get("TailscaleIPs") or [],
                                "online": bool(p.get("Online"))} for k, p in (d.get("Peer") or {}).items()}
    return {"online": d.get("BackendState") == "Running" and bool(s.get("Online")), "backend": d.get("BackendState"),
            "self_ips": s.get("TailscaleIPs") or [], "peers": peers}


def journal(cursor: str | None) -> tuple[list[dict], str | None]:
    cmd = ["journalctl", "-u", "ssh.service", "-o", "json", "--no-pager"]
    cmd += [f"--after-cursor={cursor}"] if cursor else ["--since", "-2min"]
    rc, out = run(cmd, timeout=60)
    entries = []
    for line in out.splitlines():
        try:
            entries.append(json.loads(line))
        except ValueError:
            continue
    return entries, (entries[-1]["__CURSOR"] if entries else cursor)


class Monitor:
    def __init__(self) -> None:
        try:
            self.state = json.loads(STATE_FILE.read_text())
        except (FileNotFoundError, ValueError):
            self.state = {}
        self.now = time.time()
        self.alerts: list[tuple[str, str, str, str]] = []
        self.profile = (ROOT / "config" / "active_ssh_profile").read_text().strip() \
            if (ROOT / "config" / "active_ssh_profile").exists() else "none"

    def event(self, kind: str, severity: str, text: str, key: str | None = None, alert: bool = True, **data) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": kind, "severity": severity, "text": text, **data}
        with EVENTS.open("a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.state.setdefault("recent", []).append({"t": self.now, "event": kind, "severity": severity})
        if alert:
            self.alerts.append((kind, severity, text, key or f"{kind}:{text}"))

    def is_audit_probe(self, entry: dict, user: str | None, src: str) -> bool:
        """True for the single root connection made by security_audit.py. One marker covers one sshd PID only,
        so any other root attempt, even in the same seconds, is still reported."""
        if user != "root" or src not in LOOPBACK or not entry.get("_PID"):
            return False
        try:
            start = float(json.loads(AUDIT_PROBE.read_text())["start"])
            ts = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
        except (OSError, ValueError, KeyError, TypeError):
            return False
        if not start <= ts <= start + AUDIT_PROBE_WINDOW:
            return False
        seen = self.state.get("audit_probe") or {}
        if seen.get("start") != start:
            seen = self.state["audit_probe"] = {"start": start, "pid": entry["_PID"]}
        return seen["pid"] == entry["_PID"]

    # -- sshd journal ---------------------------------------------------------
    def scan_journal(self) -> None:
        entries, self.state["cursor"] = journal(self.state.get("cursor"))
        fps = known_fingerprints()
        fails = self.state.setdefault("fails", {})
        # Connections (sshd PID) already counted through "Invalid user"/"not allowed"; the "Failed ..." line that
        # follows describes the same attempt and must not be counted again.
        announced = {k: t for k, t in self.state.get("announced", {}).items() if self.now - t < FAIL_WINDOW}
        self.state["announced"] = announced
        for e in entries:
            msg = e.get("MESSAGE")
            if not isinstance(msg, str):
                continue
            m = RX["accepted"].search(msg)
            if m:
                method, user, src, ktype, fp = m.groups()
                known = fp in fps if fp else False
                rec = {"user": user, "src": src, "method": method, "key_type": ktype, "fingerprint": fp,
                       "key_comment": fps.get(fp) if fp else None, "via": "nexus-tailnet" if src in LOOPBACK else "direct"}
                self.state.setdefault("logins", []).append({"t": self.now, **rec})
                self.event("login_success", "info", f"SSH login: {user} from {src} ({rec['via']}) using {method}"
                           + (f" {ktype} {fp} [{fps.get(fp, 'UNKNOWN KEY')}]" if fp else ""), **rec)
                if method == "password":
                    self.event("password_login", "warning", f"Password login used by {user} from {src}", **rec)
                if fp and not known:
                    self.event("unknown_key_login", "critical", f"Login with a key NOT in authorized_keys baseline: {fp}", **rec)
                if src not in LOOPBACK and self.profile == "final":
                    self.event("login_unexpected_source", "critical", f"Login from {src} outside the NEXUS tailnet path", **rec)
                continue
            src = user = kind = None
            for kind in ("failed", "maxauth", "closed_auth", "invalid", "notallowed"):
                m = RX[kind].search(msg)
                if m:
                    g = m.groups()
                    user, src = (g[-2], g[-1]) if len(g) >= 2 else (None, g[-1])
                    if kind == "failed":
                        user, src = g[1], g[2]
                    break
            m_root = RX["rootrefused"].search(msg)
            if m_root:
                kind, user, src = "rootrefused", "root", m_root.group(1)
            if RX["badbanner"].search(msg):
                self.event("scanner_probe", "warning", f"Non-SSH probe on port 22: {msg[:160]}", alert=False)
                continue
            if not src:
                continue
            if kind in ("closed_auth", "maxauth") and not m_root:
                # follow-up lines of an attempt already counted: log only
                self.event("auth_detail", "info", f"{src}: {msg[:160]}", alert=False, user=user, src=src)
                continue
            if self.is_audit_probe(e, user, src):
                self.event("audit_probe", "info", f"Root login probe by security_audit.py: {msg[:160]}", alert=False, user=user, src=src)
                continue
            conn = str(e.get("_PID") or f"{src}:{user}")
            if kind == "failed" and announced.pop(conn, None) is not None:
                self.event("auth_detail", "info", f"{src}: {msg[:160]}", alert=False, user=user, src=src)
                continue
            if kind in ("invalid", "notallowed"):
                announced[conn] = self.now
            self.event("login_failed", "warning", f"Failed SSH auth: user={user} src={src}: {msg[:160]}",
                       alert=False, user=user, src=src)
            if user == "root":
                self.event("root_attempt", "warning", f"Root SSH login attempt from {src}", key=f"root:{src}")
            lst = [t for t in fails.get(src, []) if self.now - t < FAIL_WINDOW] + [self.now]
            fails[src] = lst
            if len(lst) >= FAIL_THRESHOLD:
                self.event("bruteforce", "critical",
                           f"{len(lst)} failed SSH authentications from {src} in {FAIL_WINDOW // 60} min (user {user})",
                           key=f"bruteforce:{src}", src=src)
        self.state["fails"] = {k: v for k, v in fails.items() if v and self.now - v[-1] < FAIL_WINDOW}
        self.state["logins"] = [x for x in self.state.get("logins", []) if self.now - x["t"] < 30 * 86400][-50:]

    # -- integrity / state ----------------------------------------------------
    def compare(self, baseline: bool) -> None:
        hashes, groups = file_hashes(), priv_groups()
        old_h, old_g = self.state.get("hashes"), self.state.get("groups")
        if not baseline and old_h is not None:
            for f in sorted(old_h.keys() | hashes.keys()):   # old_h too: a deleted drop-in is no longer globbed
                h = hashes.get(f, "absent")
                if old_h.get(f) != h:
                    kind, sev = "config_changed", "warning"
                    if "authorized_keys" in f:
                        kind, sev = "authorized_keys_changed", "critical"
                    elif "sshd_config" in f:
                        kind = "ssh_config_changed"
                    elif "ufw" in f:
                        kind = "firewall_changed"
                    elif "sudoers" in f:
                        kind, sev = "sudoers_changed", "critical"
                    self.event(kind, sev, f"{f} changed ({(old_h.get(f) or 'new')[:12]} -> {h[:12]})", file=f)
        if not baseline and old_g is not None and old_g != groups:
            self.event("privileged_group_changed", "critical", f"sudo/admin membership changed: {old_g} -> {groups}")
        self.state["hashes"], self.state["groups"] = hashes, groups

        svc = service_states()
        old_s = self.state.get("services", {})
        for u, s in svc.items():
            if not baseline and old_s.get(u) and old_s.get(u) != s and u != "ssh.service":
                sev = "critical" if s != "active" else "info"
                self.event("service_state", sev, f"{u}: {old_s.get(u)} -> {s}", key=f"svc:{u}:{s}")
        self.state["services"] = svc

        bans = f2b_banned()
        if bans is not None:
            new = set(bans) - set(self.state.get("bans", []))
            if not baseline:
                for ip in sorted(new):
                    self.event("fail2ban_ban", "warning", f"Fail2ban banned {ip} (jail sshd)", key=f"ban:{ip}", src=ip)
            self.state["bans"] = bans

        ts = tailscale_state()
        self.state["tailscale"] = ts and {k: v for k, v in ts.items() if k != "peers"}
        if ts is not None:
            was = self.state.get("ts_online")
            if not baseline and was is not None and was != ts["online"]:
                self.event("tailscale_state", "critical" if not ts["online"] else "info",
                           f"NEXUS Tailscale {'ONLINE' if ts['online'] else 'DISCONNECTED'} (backend {ts['backend']})",
                           key=f"ts:{ts['online']}")
            self.state["ts_online"] = ts["online"]
            known = self.state.get("peers")
            if not baseline and known is not None:
                for pid, p in ts["peers"].items():
                    if pid not in known:
                        self.event("tailscale_new_device", "critical",
                                   f"New device in NEXUS tailnet: {p['host']} ({p['os']}) {', '.join(p['ips'])}", key=f"peer:{pid}")
            if baseline or known is None:
                self.state["peers"] = ts["peers"]
            else:
                known.update(ts["peers"])
                self.state["peers"] = known

    def write_status(self) -> None:
        recent = [r for r in self.state.get("recent", []) if self.now - r["t"] < 86400]
        self.state["recent"] = recent
        count = lambda k: sum(1 for r in recent if r["event"] == k)  # noqa: E731
        st = {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ssh_profile": self.profile,
            "last24h": {k: count(k) for k in ("login_success", "login_failed", "bruteforce", "fail2ban_ban",
                                              "unknown_key_login", "password_login", "root_attempt")},
            "last_logins": [{k: v for k, v in x.items() if k != "t"} | {"time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(x["t"]))}
                            for x in self.state.get("logins", [])[-10:]],
            "services": self.state.get("services"), "fail2ban_banned": self.state.get("bans"),
            "tailscale": self.state.get("tailscale"),
            "alerts_24h": sum(1 for r in recent if r["severity"] in ("warning", "critical")),
        }
        STATUS.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATUS.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=2, ensure_ascii=False))
        os.chmod(tmp, 0o644)
        tmp.replace(STATUS)

    def save(self) -> None:
        tmp = STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state))
        os.chmod(tmp, 0o600)
        tmp.replace(STATE_FILE)


def main() -> int:
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 1
    for d in (STATE_FILE.parent, EVENTS.parent):
        d.mkdir(parents=True, exist_ok=True)
    rebaseline = "--rebaseline" in sys.argv
    mon = Monitor()
    first = "hashes" not in mon.state
    mon.scan_journal()
    mon.compare(baseline=rebaseline or first)
    if first or rebaseline:
        mon.event("baseline", "info", "Monitor baseline (re)established", alert=False)
    mon.write_status()
    mon.save()
    online = flush_queue()   # alerts that could not be delivered earlier
    for kind, sev, text, key in mon.alerts:
        # after one failure queue the rest directly instead of waiting for a timeout per alert
        ok, detail = send(kind, sev, text, key, defer=not online)
        online = online and not (not ok and detail.startswith("queued"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
