#!/usr/bin/env python3
"""NEXUS Security audit: runs the 12 required tests and writes reports/audit-<timestamp>.md.

Status values: PASS / FAILED / WARNING / NOT TESTED. A test is only PASS when there is real evidence
(server checks, live probes, journal records, or a result recorded by the administrator with
scripts/record_test.sh for checks that can only be done from the Windows laptop).
The report never declares the system secure unless every test is PASS.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(os.environ.get("NEXUS_SECURITY_ROOT", "/opt/nexus-security"))
sys.path.insert(0, str(ROOT / "alerts"))
from telegram_alert import read_kv  # noqa: E402

C = read_kv(ROOT / "config" / "nexus-security.conf")
USER, SOCK = C.get("SSH_USER", ""), C.get("NEXUS_TS_SOCKET", "")
WIN_IP = C.get("WINDOWS_TS_IP", "")
MANUAL = {}
try:
    MANUAL = json.loads((ROOT / "reports" / "manual_results.json").read_text())
except (FileNotFoundError, ValueError):
    pass
results: list[tuple[str, str, str, str]] = []


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def add(tid, name, status, evidence):
    m = MANUAL.get(tid)
    if m and status in ("NOT TESTED", "WARNING"):
        status, evidence = m["result"], f"{evidence}; MANUAL ({m['by']}, {m['time']}): {m['note']}"
    results.append((tid, name, status, evidence))


eff = run(["sshd", "-T", "-C", f"user={USER},host=localhost,addr=127.0.0.1"])[1]
setting = lambda k: (re.search(rf"^{k} (.*)$", eff, re.M) or [None, "?"])[1]  # noqa: E731
journal = run(["journalctl", "-u", "ssh.service", "--since", "-30 days", "--no-pager", "-o", "short-iso"], 90)[1]
boot = run(["journalctl", "-u", "ssh.service", "-b", "0", "--no-pager", "-o", "cat"], 60)[1]
acc_ts = re.findall(rf"Accepted publickey for {re.escape(USER)} from (?:127\.0\.0\.1|::1) port \d+ ssh2: ED25519 (SHA256:\S+)", journal)
ts_json = {}
if SOCK and os.path.exists(SOCK):
    rc, out = run(["tailscale", f"--socket={SOCK}", "status", "--json"])
    try:
        ts_json = json.loads(out) if rc == 0 else {}
    except ValueError:
        pass
win_peer = next((p for p in (ts_json.get("Peer") or {}).values() if WIN_IP and WIN_IP in (p.get("TailscaleIPs") or [])), None)


def probe(user, extra):
    """Live SSH probe to the loopback path (= what tailnet clients reach). Returns offered methods."""
    rc, out = run(["ssh", "-v", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                   "-o", "ConnectTimeout=5", *extra, f"{user}@127.0.0.1", "true"], 20)
    m = re.findall(r"Authentications that can continue: (\S+)", out)
    return rc, (m[-1] if m else ""), out


# T1 -----------------------------------------------------------------------------------------
if acc_ts and (win_peer or not WIN_IP):
    add("T1", "Windows terhubung ke Ubuntu via Tailscale", "PASS",
        f"{len(acc_ts)} login Ed25519 via jalur tailnet NEXUS (127.0.0.1) dalam 30 hari; peer Windows: "
        f"{(win_peer or {}).get('HostName', 'WINDOWS_TS_IP belum diisi')}")
else:
    add("T1", "Windows terhubung ke Ubuntu via Tailscale", "NOT TESTED", "belum ada login lewat tailnet NEXUS di journal")
# T2
add("T2", "Login SSH Ed25519 berhasil", "PASS" if acc_ts else "NOT TESTED",
    f"fingerprint: {', '.join(sorted(set(acc_ts)))}" if acc_ts else "belum ada 'Accepted publickey ... ED25519'")
# T3
rc, methods, _ = probe(USER, ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive"])
pa = setting("passwordauthentication")
if pa == "no" and methods and "password" not in methods and "keyboard-interactive" not in methods:
    add("T3", "Password authentication ditolak", "PASS", f"sshd -T passwordauthentication no; server hanya menawarkan: {methods}")
else:
    add("T3", "Password authentication ditolak", "FAILED" if pa == "yes" else "WARNING",
        f"passwordauthentication={pa}; metode ditawarkan: {methods or '?'}")
# T4
# Tell the monitor that the next root attempt from loopback is ours, so it does not raise a false alarm.
try:
    marker = ROOT / "monitoring" / "audit_probe.json"
    marker.write_text(json.dumps({"start": time.time()}))
except OSError:
    pass
rc, methods, out = probe("root", [])
root_ok = setting("permitrootlogin") == "no" and rc != 0
add("T4", "Root login ditolak", "PASS" if root_ok else "FAILED",
    f"permitrootlogin={setting('permitrootlogin')}; probe root@127.0.0.1 exit={rc} ({methods or 'ditolak'})")
# T5
rc, nm = run(["tailscale", f"--socket={SOCK}", "debug", "netmap"], 30) if SOCK else (1, "")
srcs, parsed = set(), False
try:
    netmap = json.loads(nm)
    for rule in netmap.get("PacketFilterRules") or []:
        parsed = True
        for d in rule.get("DstPorts") or []:
            p = d.get("Ports") or {}
            if p.get("First", 0) <= 22 <= p.get("Last", 65535):
                srcs.update(rule.get("SrcIPs") or [])
except ValueError:
    pass
if not parsed:
    add("T5", "Perangkat tidak diotorisasi tidak bisa SSH", "WARNING", "filter paket tailnet tidak dapat dibaca; uji manual dari perangkat lain")
elif not srcs:
    add("T5", "Perangkat tidak diotorisasi tidak bisa SSH", "WARNING", "ACL belum mengizinkan tcp:22 sama sekali (Windows juga belum bisa)")
elif "*" in srcs or any(s.endswith("/0") or s.startswith("100.64.0.0/10") for s in srcs):
    add("T5", "Perangkat tidak diotorisasi tidak bisa SSH", "FAILED", f"ACL mengizinkan tcp:22 dari sumber luas: {sorted(srcs)}")
else:
    exp = {WIN_IP, f"{WIN_IP}/32"} if WIN_IP else set()
    extra = [s for s in srcs if s not in exp and not s.startswith("fd7a:")]
    add("T5", "Perangkat tidak diotorisasi tidak bisa SSH", "WARNING" if extra or not WIN_IP else "PASS",
        f"sumber tcp:22 di ACL tailnet: {sorted(srcs)}" + (f"; tidak dikenal: {extra}" if extra else "")
        + "; disarankan uji manual dari HP (harus timeout)")
# T6
ufw = run(["ufw", "status", "verbose"])[1]
allows = [l for l in ufw.splitlines() if re.match(r"^(22|22/tcp|OpenSSH)\b", l) and "ALLOW" in l]
au_list = re.findall(r"^allowusers (\S+)$", eff, re.M)
au = " ".join(au_list) or "?"
loop_only = bool(au_list) and all(re.search(r"@(127\.0\.0\.1|::1)$", x) for x in au_list)
if not allows and loop_only and "Status: active" in ufw:
    add("T6", "Port SSH tidak terbuka ke internet publik", "PASS",
        f"UFW: tidak ada ALLOW untuk 22; AllowUsers={au}. (Port-forward router tidak dapat dicek dari server: pastikan tidak ada.)")
else:
    add("T6", "Port SSH tidak terbuka ke internet publik", "WARNING" if allows and all("192.168." in l for l in allows) else "FAILED",
        f"ALLOW 22: {allows or 'tidak ada'}; AllowUsers={au}; UFW {'aktif' if 'Status: active' in ufw else 'TIDAK aktif'}")
# T7
rc, f2b = run(["fail2ban-client", "status", "sshd"])
sample = "/tmp/.nexus-f2b-sample"
Path(sample).write_text("\n".join(f"Dec 17 10:00:0{i} host sshd-session[1{i}]: Failed password for invalid user test from 203.0.113.7 port 4{i}000 ssh2" for i in range(3)) + "\n")
rc2, rx = run(["fail2ban-regex", sample, "sshd"], 60)
os.unlink(sample)
hits = re.search(r"Failregex: (\d+) total", rx)
if rc == 0 and hits and int(hits.group(1)) >= 3:
    add("T7", "Fail2ban mendeteksi kegagalan berulang", "PASS",
        f"jail sshd aktif; fail2ban-regex cocok {hits.group(1)}/3 baris uji; {re.sub(r'\s+', ' ', f2b.split('Actions')[-1]).strip()[:120]}")
else:
    add("T7", "Fail2ban mendeteksi kegagalan berulang", "FAILED", f"jail rc={rc}; regex hits={hits.group(1) if hits else '?'}")
# T8
pol_ok = all(x in ufw for x in ("deny (incoming)", "allow (outgoing)")) and re.search(r"(deny|disabled) \(routed\)", ufw)
add("T8", "Firewall sesuai kebijakan", "PASS" if pol_ok and "Status: active" in ufw and not [a for a in allows if "192.168." not in a] else "FAILED",
    re.search(r"Default: .*", ufw).group(0) if "Default:" in ufw else "UFW status tidak terbaca")
# T9
inst = ROOT / "config" / "installed_at"
boot_ts = float(run(["cat", "/proc/stat"])[1].split("btime ")[1].split()[0])
if inst.exists() and boot_ts > inst.stat().st_mtime and re.search(rf"Accepted publickey for {re.escape(USER)} from (127\.0\.0\.1|::1)", boot):
    add("T9", "SSH tetap berfungsi setelah reboot", "PASS", "login via tailnet berhasil pada boot saat ini (boot setelah instalasi)")
else:
    en = [u for u in ("ssh.socket", "fail2ban", "nexus-tailscaled", "nexus-ssh-monitor.timer") if run(["systemctl", "is-enabled", u])[0] != 0]
    add("T9", "SSH tetap berfungsi setelah reboot", "NOT TESTED",
        "belum ada reboot+login setelah instalasi" + (f"; TIDAK enabled: {en}" if en else "; semua service enabled saat boot"))
# T10
cur = (win_peer or {}).get("CurAddr") or (win_peer or {}).get("Relay") or ""
add("T10", "Koneksi dari jaringan internet berbeda", "NOT TESTED",
    f"perlu uji dari jaringan lain (mis. hotspot HP); endpoint Windows saat ini: {cur or '-'}")
# T11
hk = run(["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub"])[1].split()
add("T11", "Host key verification berfungsi", "NOT TESTED",
    f"host key server {hk[1] if len(hk) > 1 else '?'}; uji di Windows: ubah 1 karakter known_hosts -> ssh harus menolak")
# T12
ev = ROOT / "logs" / "events.jsonl"
n = sum(1 for l in ev.read_text().splitlines() if '"login_success"' in l) if ev.exists() else 0
add("T12", "Security monitoring mencatat login", "PASS" if n else "NOT TESTED", f"{n} event login_success di {ev}")

# ---------------------------------------------------------------------------------------------
stamp = time.strftime("%Y%m%d-%H%M%S")
cnt = {s: sum(1 for r in results if r[2] == s) for s in ("PASS", "FAILED", "WARNING", "NOT TESTED")}
verdict = ("Semua pengujian PASS." if cnt["PASS"] == len(results)
           else "BELUM dapat dinyatakan aman: masih ada pengujian yang belum PASS.")
lines = [f"# NEXUS SSH Security Audit — {time.strftime('%Y-%m-%d %H:%M:%S')}", "",
         f"Host: `{os.uname().nodename}` · Profil SSH: `{(ROOT / 'config' / 'active_ssh_profile').read_text().strip() if (ROOT / 'config' / 'active_ssh_profile').exists() else 'none'}`",
         "", f"**Ringkasan:** PASS {cnt['PASS']} · FAILED {cnt['FAILED']} · WARNING {cnt['WARNING']} · NOT TESTED {cnt['NOT TESTED']}",
         "", f"**Kesimpulan:** {verdict}", "", "| Test | Uji | Status | Bukti |", "|---|---|---|---|"]
lines += [f"| {t} | {n_} | **{s}** | {e.replace('|', '/')} |" for t, n_, s, e in results]
report = "\n".join(lines) + "\n"
out = ROOT / "reports" / f"audit-{stamp}.md"
out.write_text(report)
(ROOT / "reports" / "audit-latest.md").write_text(report)
print(report)
print(f"saved: {out}")
