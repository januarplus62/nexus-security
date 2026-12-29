#!/usr/bin/env bash
# Install a Windows Ed25519 PUBLIC key for SSH_USER (run as that user, or as root).
# Usage: add_authorized_key.sh "ssh-ed25519 AAAA... comment"     or   add_authorized_key.sh /path/id_ed25519.pub
# Rejects anything that is not a single valid Ed25519 public key (private keys are refused outright).
set -o errexit -o nounset -o pipefail
CONF=/opt/nexus-security/config/nexus-security.conf
[[ -r $CONF ]] && . "$CONF"
user=${SSH_USER:-$(id -un)}
in=${1:?usage: $0 'ssh-ed25519 AAAA... comment' | file.pub}
[[ -f $in ]] && key=$(cat "$in") || key=$in
key=$(printf '%s' "$key" | tr -d '\r' | sed '/^\s*$/d')

grep -q 'PRIVATE KEY' <<<"$key" && { echo "REFUSED: this is a PRIVATE key. Never copy it off the Windows laptop."; exit 1; }
[[ $(wc -l <<<"$key") -eq 1 ]] || { echo "REFUSED: expected exactly one key line"; exit 1; }
[[ $key =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com)\ [A-Za-z0-9+/=]+(\ .*)?$ ]] || { echo "REFUSED: not an Ed25519 public key"; exit 1; }
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT; printf '%s\n' "$key" >"$tmp"
fp=$(ssh-keygen -lf "$tmp") || { echo "REFUSED: ssh-keygen cannot parse the key"; exit 1; }

home=$(getent passwd "$user" | cut -d: -f6)
[[ $(id -un) == "$user" || $EUID -eq 0 ]] || { echo "run as $user or root"; exit 1; }
install -d -m 700 -o "$user" -g "$(id -gn "$user")" "$home/.ssh"
ak="$home/.ssh/authorized_keys"; touch "$ak"
if grep -qF "$(awk '{print $2}' <<<"$key")" "$ak"; then echo "key already present: $fp"; else
  [[ -s $ak ]] && cp -p "$ak" "$ak.bak.$(date +%Y%m%d%H%M%S)"
  # last line without newline: the new key would be glued to the old one and break both
  [[ -s $ak && -n $(tail -c1 "$ak") ]] && echo >>"$ak"
  printf '%s\n' "$key" >>"$ak"; echo "installed: $fp"; fi
chmod 600 "$ak"; chmod 700 "$home/.ssh"; [[ $EUID -eq 0 ]] && chown "$user:" "$ak" "$home/.ssh"
ls -ld "$home/.ssh" "$ak"
echo "Compare this fingerprint with the one shown on Windows: $fp"
