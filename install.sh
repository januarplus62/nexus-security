#!/usr/bin/env bash
# NEXUS Secure Remote SSH Access — installer. Phased; each phase is explicit and safe to re-run.
#
#   sudo ./install.sh preflight   read-only root audit (changes nothing)
#   sudo ./install.sh base        /opt/nexus-security, Fail2ban, monitor/health/daily timers, alerts,
#                                 auto-update check. Does NOT touch sshd or UFW.
# Then (see README "Langkah implementasi"):
#   sudo /opt/nexus-security/scripts/apply_ssh.sh transition     + confirm.sh
#   sudo /opt/nexus-security/scripts/apply_firewall.sh transition + confirm.sh
#   (Windows key + Tailscale ACL + test login)
#   sudo /opt/nexus-security/scripts/apply_ssh.sh final          + confirm.sh
#   sudo /opt/nexus-security/scripts/apply_firewall.sh final     + confirm.sh
# No pipefail: "cmd | grep -q" would randomly fail with SIGPIPE when grep exits early.
set -o errexit -o nounset
SRC=$(dirname "$(readlink -f "$0")")
DST=/opt/nexus-security
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
# shellcheck disable=SC1091
. "$SRC/config/nexus-security.conf"

preflight() {
  echo "### OS";            . /etc/os-release; echo "$PRETTY_NAME $(uname -m)"; ssh -V 2>&1
  echo "### Sessions";      who; ss -Htnp state established '( sport = :22 )' 2>/dev/null || true
  echo "### sshd effective (selected)"
  sshd -T 2>/dev/null | grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractive|pubkeyauth|x11forwarding|allowusers|allowtcpforwarding|maxauthtries|authenticationmethods) '
  echo "### sshd drop-ins"; ls -la /etc/ssh/sshd_config.d/
  echo "### UFW";           ufw status verbose; ufw status numbered
  echo "### nftables tables"; nft list tables 2>/dev/null || true
  echo "### Listening TCP"; ss -Htlnp | awk '{print $4, $6}'
  echo "### IP forwarding"; sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
  echo "### NEXUS Tailscale (userspace)"
  if [[ -S $NEXUS_TS_SOCKET ]]; then
    tailscale --socket="$NEXUS_TS_SOCKET" status || true
    tailscale --socket="$NEXUS_TS_SOCKET" ip -4 || true
    echo "--- tailnet packet filter (who may reach this server, which ports)"
    tailscale --socket="$NEXUS_TS_SOCKET" debug netmap 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin)
for r in d.get("PacketFilterRules") or []:
    print("  src", r.get("SrcIPs"), "-> dst", [(p.get("IP"), p.get("Ports")) for p in r.get("DstPorts") or []])' || echo "  (netmap not readable)"
  else echo "socket $NEXUS_TS_SOCKET missing"; fi
  echo "### System Tailscale (other tailnet - informational only, never modified)"
  tailscale status --self=true --peers=false 2>/dev/null | head -2 || true
  echo "### Fail2ban / updates"
  dpkg -l fail2ban 2>/dev/null | tail -1 || echo "fail2ban not installed"
  apt-config dump | grep -E 'APT::Periodic::(Unattended-Upgrade|Update-Package-Lists)'
  systemctl is-enabled unattended-upgrades || true
  echo "### Monitored services (must stay untouched)"
  systemctl list-units --type=service --state=running --no-pager --plain | grep -iE 'nexus' || true
}

base() {
  echo "== creating $DST"
  install -d -m 0750 -o root -g root "$DST"
  for d in config scripts monitoring alerts backups logs reports docs windows; do install -d -m 0750 "$DST/$d"; done
  chmod 0700 "$DST/backups" "$DST/monitoring"
  chmod 0755 "$DST" "$DST/reports"            # status.json readable for dashboards; nothing secret there
  cp -r "$SRC/scripts/." "$DST/scripts/"; cp -r "$SRC/monitoring/." "$DST/monitoring/"
  cp -r "$SRC/alerts/." "$DST/alerts/";   cp -r "$SRC/docs/." "$DST/docs/"; cp -r "$SRC/windows/." "$DST/windows/"
  cp "$SRC/README.md" "$DST/"
  # Never overwrite a configuration edited on the server (e.g. WINDOWS_TS_IP) when base is re-run.
  if [[ ! -f $DST/config/nexus-security.conf ]]; then cp "$SRC/config/nexus-security.conf" "$DST/config/"
  elif ! cmp -s "$SRC/config/nexus-security.conf" "$DST/config/nexus-security.conf"; then
    cp "$SRC/config/nexus-security.conf" "$DST/config/nexus-security.conf.new"
    echo "   NOTE: existing nexus-security.conf kept; packaged version saved as nexus-security.conf.new (compare manually)"
  fi
  for f in alerts.env.example tailscale-acl.hujson; do cp "$SRC/config/$f" "$DST/config/"; done
  cp -r "$SRC/config/sshd" "$SRC/config/fail2ban" "$SRC/config/systemd" "$DST/config/"
  chown -R root:root "$DST"
  find "$DST" -type f -exec chmod 0640 {} +
  chmod 0750 "$DST"/scripts/*.sh "$DST"/scripts/*.py "$DST"/monitoring/*.py "$DST"/alerts/*.py
  chmod 0755 "$DST/scripts/add_authorized_key.sh"; chmod 0755 "$DST/scripts"
  chmod 0644 "$DST/README.md"; chmod -R a+rX "$DST/docs" "$DST/windows"
  if [[ ! -f $DST/config/alerts.env ]]; then install -m 0600 -o root -g root "$SRC/config/alerts.env.example" "$DST/config/alerts.env"; fi
  chmod 0600 "$DST/config/alerts.env"
  [[ -f $DST/config/installed_at ]] || date -Is >"$DST/config/installed_at"

  echo "== backup before changes"
  # shellcheck disable=SC1091
  . "$DST/scripts/lib.sh"; b=$(backup_config); echo "   $b"

  echo "== Fail2ban (only new package: fail2ban)"
  dpkg -s fail2ban >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends fail2ban python3-systemd
  install -m 0644 "$SRC/config/fail2ban/nexus-sshd.local" /etc/fail2ban/jail.d/nexus-sshd.local
  install -m 0644 "$SRC/config/fail2ban/sshd-filter.local" /etc/fail2ban/filter.d/sshd.local
  # Debian ships jail.d/defaults-debian.conf enabling [sshd]; our .local overrides it.
  fail2ban-client -t >/dev/null || { echo "fail2ban config test failed"; rm -f /etc/fail2ban/jail.d/nexus-sshd.local /etc/fail2ban/filter.d/sshd.local; exit 1; }
  systemctl enable --now fail2ban; systemctl restart fail2ban; sleep 2
  fail2ban-client status sshd || echo "WARNING: sshd jail not up yet - check: sudo fail2ban-client status sshd"

  echo "== automatic security updates"
  if ! apt-config dump | grep -q 'APT::Periodic::Unattended-Upgrade "1"'; then
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >/etc/apt/apt.conf.d/20auto-upgrades
  fi
  systemctl enable --now unattended-upgrades >/dev/null
  apt-config dump | grep -E 'APT::Periodic::(Unattended-Upgrade|Update-Package-Lists)'

  echo "== systemd timers"
  install -m 0644 "$SRC"/config/systemd/*.service "$SRC"/config/systemd/*.timer /etc/systemd/system/
  systemctl daemon-reload
  "$DST/monitoring/ssh_monitor.py" --rebaseline
  systemctl enable --now nexus-ssh-monitor.timer nexus-security-health.timer nexus-security-daily.timer
  # A pending file without an armed timer is a leftover of an older version; it must not trigger a rollback at boot.
  systemctl is-active --quiet "$ROLLBACK_UNIT.timer" || rm -f "$DST/config/pending_rollback"
  systemctl enable nexus-security-rollback-boot.service   # not --now: only acts at boot, on an unconfirmed change
  systemctl list-timers --no-pager 'nexus-s*'
  echo; echo "Base installed. sshd and UFW were NOT changed. Next: README section 'Langkah implementasi', step 2."
}

case ${1:-} in
  preflight) preflight ;;
  base) base ;;
  *) echo "usage: sudo $0 preflight|base"; exit 1 ;;
esac
