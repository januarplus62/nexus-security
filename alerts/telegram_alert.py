#!/usr/bin/env python3
"""NEXUS Security — Telegram alert sender (stdlib only).

Credentials come from /opt/nexus-security/config/alerts.env (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID) or the
environment. The file is refused unless it is owned by root and not accessible to group/others.
Every alert is also appended to logs/alerts.jsonl, so nothing is lost when Telegram is not configured.
Alerts that cannot be delivered (network down, Telegram error) are queued in monitoring/alert_queue.json and
retried by the monitor every minute for up to 24 hours.
Identical alerts (same --key) are suppressed for ALERT_COOLDOWN seconds.

CLI:  telegram_alert.py --event NAME --severity info|warning|critical --text "..." [--key DEDUP_KEY]
      telegram_alert.py --test
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import socket
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(os.environ.get("NEXUS_SECURITY_ROOT", "/opt/nexus-security"))
ENV_FILE = ROOT / "config" / "alerts.env"
CONF_FILE = ROOT / "config" / "nexus-security.conf"
ALERT_LOG = ROOT / "logs" / "alerts.jsonl"
DEDUP_FILE = ROOT / "monitoring" / "alert_dedup.json"
QUEUE_FILE = ROOT / "monitoring" / "alert_queue.json"
QUEUE_MAX_AGE = 86400
QUEUE_MAX_LEN = 200
FLUSH_PER_RUN = 20
ICON = {"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}


def read_kv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    return out


def credentials() -> tuple[str | None, str | None, str | None]:
    """Return (token, chat_id, problem)."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    if token and chat:
        return token, chat, None
    if not ENV_FILE.exists():
        return None, None, f"{ENV_FILE} not found (Telegram not configured)"
    st = ENV_FILE.stat()
    if st.st_uid != 0 or st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        return None, None, f"{ENV_FILE} must be root-owned with mode 0600 - refusing to read it"
    kv = read_kv(ENV_FILE)
    token, chat = kv.get("TELEGRAM_BOT_TOKEN"), kv.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return None, None, "TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID empty"
    return token, chat, None


def _dedup_ok(key: str, cooldown: int) -> bool:
    now = time.time()
    try:
        data = json.loads(DEDUP_FILE.read_text())
    except (FileNotFoundError, ValueError):
        data = {}
    data = {k: v for k, v in data.items() if now - v < 86400}
    if now - data.get(key, 0) < cooldown:
        return False
    data[key] = now
    try:
        DEDUP_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = DEDUP_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        tmp.replace(DEDUP_FILE)
    except OSError:
        pass
    return True


def _queue_update(change) -> list[dict]:
    """Apply change(list) -> list to the queue file under a lock and return the result."""
    QUEUE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(QUEUE_FILE.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            items = json.loads(QUEUE_FILE.read_text())
        except (FileNotFoundError, ValueError):
            items = []
        new = change(items)
        if new != items:
            tmp = QUEUE_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(new, ensure_ascii=False))
            os.chmod(tmp, 0o600)
            tmp.replace(QUEUE_FILE)
        return new


def _enqueue(event: str, severity: str, msg: str) -> bool:
    item = {"id": f"{time.time_ns()}-{os.getpid()}", "t": time.time(), "event": event, "severity": severity, "msg": msg}
    try:
        _queue_update(lambda q: (q + [item])[-QUEUE_MAX_LEN:])
        return True
    except OSError:
        return False


def _deliver(token: str, chat: str, msg: str) -> tuple[bool, bool, str]:
    """Return (ok, worth_retrying, detail)."""
    body = urllib.parse.urlencode({"chat_id": chat, "text": msg[:4000], "disable_web_page_preview": "true"}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            ok = json.loads(r.read().decode()).get("ok", False)
        return ok, False, "telegram ok" if ok else "telegram rejected"
    except urllib.error.HTTPError as e:  # 400 = this message is refused for good; others (401, 429, 5xx) may recover
        return False, e.code != 400, f"telegram error: HTTP {e.code}"
    except Exception as e:  # never leak the token: report only the exception type
        return False, True, f"telegram error: {type(e).__name__}"


def flush_queue() -> bool:
    """Retry queued alerts, oldest first. Returns False when Telegram is still unreachable."""
    try:
        items = _queue_update(lambda q: [i for i in q if time.time() - i["t"] < QUEUE_MAX_AGE])
    except OSError:
        return True
    if not items:
        return True
    token, chat, problem = credentials()
    if problem:
        return True   # send() reports the configuration problem itself
    for item in items[:FLUSH_PER_RUN]:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(item["t"]))
        ok, retry, detail = _deliver(token, chat, f"{item['msg'][:3900]}\n\n(delayed, original time: {when})")
        if not ok and retry:
            return False
        _queue_update(lambda q: [i for i in q if i["id"] != item["id"]])
        _log({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": item["event"], "severity": item["severity"],
              "text": f"queued alert from {when}", "delivery": f"{detail} (retry)"})
    return True


def send(event: str, severity: str, text: str, key: str | None = None, *, queue: bool = True,
         defer: bool = False) -> tuple[bool, str]:
    """Send one alert. queue=False: do not keep it for a retry. defer=True: queue it without trying now."""
    cooldown = int(read_kv(CONF_FILE).get("ALERT_COOLDOWN", "900") or 900)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, "severity": severity, "text": text}
    if key and not _dedup_ok(key, cooldown):
        rec["delivery"] = "suppressed (cooldown)"
        _log(rec)
        return True, "suppressed"
    token, chat, problem = credentials()
    if problem:
        rec["delivery"] = f"not sent: {problem}"
        _log(rec)
        return False, problem
    msg = f"{ICON.get(severity, '')} NEXUS SECURITY [{severity.upper()}]\nHost: {socket.gethostname()}\nEvent: {event}\n\n{text}"
    ok, retry, rec["delivery"] = (False, True, "telegram unreachable") if defer else _deliver(token, chat, msg)
    if not ok and retry and queue and _enqueue(event, severity, msg):
        rec["delivery"] = f"queued for retry ({rec['delivery']})"
    _log(rec)
    return ok, rec["delivery"]


def _log(rec: dict) -> None:
    try:
        ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ALERT_LOG.open("a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--event", default="manual")
    ap.add_argument("--severity", default="info", choices=["info", "warning", "critical"])
    ap.add_argument("--text", default="")
    ap.add_argument("--key")
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    if a.test:
        ok, detail = send("test", "info", "Test alert from NEXUS Security Monitor.", queue=False)
    else:
        ok, detail = send(a.event, a.severity, a.text, a.key)
    print(detail)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
