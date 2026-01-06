#!/usr/bin/env bash
set -euo pipefail

# === ASL3 (AllStarLink 3 / Debian-based) WireGuard Auto-Setup (IPv4-only + optional UFW firewall lockdown) ===
#
# Full refactor for ASL3:
# - apt-based installs (wireguard-tools, ufw)
# - IPv4-only enforcement for Address= and AllowedIPs=
# - Ensures MTU=1380 exists in [Interface]
# - Brings up wg-quick and optionally enables at boot
# - Optional firewall lockdown via UFW:
#     * default deny inbound
#     * SSH allowed ONLY from RFC1918 (10/8, 172.16/12, 192.168/16)
#     * HTTP/80 allowed ONLY from RFC1918
#     * WireGuard ListenPort UDP allowed from anywhere
#     * Optional AllStar/EchoLink + extra ports/ranges
#
# ASL3 QUIRK HANDLED:
# - If an iptables systemd unit exists, we ENABLE + START it (enable --now)
#   because you observed you had to run: sudo systemctl start iptables
#
# WARNING:
# - If you're connected over SSH from a PUBLIC IP and enable the firewall, you will lock yourself out.

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "Elevating with sudo..."
    exec sudo -E bash "$0" "$@"
  fi
}

ask_yes_no() {
  local prompt="$1" default="${2:-Y}" reply hint="[Y/n]"
  [[ "$default" =~ ^[Nn]$ ]] && hint="[y/N]"
  read -rp "$prompt $hint " reply || true
  reply="${reply:-$default}"
  [[ "$reply" =~ ^[Yy]$ ]]
}

msg() { echo -e "\n==== $* ====\n"; }

need_cmd() { command -v "$1" >/dev/null 2>&1 || { echo "ERROR: missing: $1"; exit 1; }; }

is_debian_like() {
  [[ -f /etc/os-release ]] || return 1
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ "${ID_LIKE:-}" == *debian* || "${ID:-}" == "debian" || "${ID:-}" == "raspbian" || "${NAME:-}" == *"Debian"* || "${NAME:-}" == *"AllStar"* ]]
}

running_kernel() { uname -r; }
kernel_modules_ok() { [[ -d "/lib/modules/$(running_kernel)" ]]; }

show_kernel_summary() {
  echo "Running kernel:  $(running_kernel)"
  echo "Modules present for running kernel? $([[ -d /lib/modules/$(running_kernel) ]] && echo YES || echo NO)"
}

apt_update()  { msg "Refreshing package databases (apt-get update)"; apt-get update -y; }
apt_upgrade() { msg "Upgrading packages (apt-get upgrade)"; DEBIAN_FRONTEND=noninteractive apt-get upgrade -y; }

ensure_wireguard_packages() {
  msg "Installing WireGuard tools"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends wireguard-tools iproute2
  # Some wg-quick configs rely on resolvconf/openresolv for DNS handling; install if available.
  if ! command -v resolvconf >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openresolv 2>/dev/null || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends resolvconf 2>/dev/null || true
  fi
}

ensure_ufw() {
  if ! command -v ufw >/dev/null 2>&1; then
    msg "Installing UFW"
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ufw
  fi
  command -v ufw >/dev/null 2>&1 || { echo "ERROR: ufw not found even after install attempt."; return 1; }
  return 0
}

# IPv4-only sanitize Address/AllowedIPs
sanitize_ipv4_only() {
  local in="$1" out="$2"
  awk '
    function trim(s){ sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); return s }
    function is_ipv4(tok){ return (tok ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) }
    function join_ipv4(rhs,    n,i,t,acc,sep){
      gsub(/,/," ",rhs); n=split(rhs,t,/[\t ]+/)
      acc=""; sep=""
      for(i=1;i<=n;i++){ if(t[i]!="" && is_ipv4(t[i])){ acc=acc sep t[i]; sep=", " } }
      return acc
    }
    {
      line=$0
      if(line ~ /^[ \t]*\[/ || line ~ /^[ \t]*#/ || line ~ /^[ \t]*;/ || line ~ /^[ \t]*$/){ print line; next }
      split(line, parts, "="); if(length(parts)<2){ print line; next }
      key=trim(parts[1])
      rhs=line; sub(/^[^=]*=/,"",rhs); rhs=trim(rhs)
      if(key=="Address"){ v=join_ipv4(rhs); if(v!="") print "Address = " v; next }
      if(key=="AllowedIPs"){ v=join_ipv4(rhs); if(v=="") v="0.0.0.0/0"; print "AllowedIPs = " v; next }
      print line
    }
  ' "$in" > "$out"
}

detect_ssh_port() {
  awk 'BEGIN{p=22} /^[ \t]*Port[ \t]+[0-9]+/ && $1=="Port" {p=$2} END{print p}' /etc/ssh/sshd_config 2>/dev/null || echo 22
}

# ---- nounset-safe array helpers (bash compatible) ----
array_len() {
  local name="$1"
  if ! declare -p "$name" 2>/dev/null | grep -q 'declare \-a'; then
    echo 0; return 0
  fi
  set +u
  eval "echo \${#${name}[@]}"
  set -u
}

array_join() {
  local name="$1"
  if ! declare -p "$name" 2>/dev/null | grep -q 'declare \-a'; then
    return 0
  fi
  set +u
  eval "printf '%s ' \"\${${name}[@]}\""
  set -u
}

declare -a EXTRA_TCP EXTRA_UDP
EXTRA_TCP=()
EXTRA_UDP=()

print_port_suggestions() {
  cat <<'EOF'
Suggested port sets you might want to allow (in addition to HTTP/SSH-from-LAN):
  1) AllStar (IAX2):                  UDP 4569
  2) EchoLink:                        UDP 5198-5199, TCP 5200
  3) Web (HTTP/HTTPS):                TCP 80, TCP 443
  4) Node-RED Dashboard (common):     TCP 1880 (Node-RED), TCP 3000 (Grafana), TCP 8086 (InfluxDB)
  5) Asterisk/SIP (if you use it):    UDP 5060-5061, TCP 5060-5061 (optional)
EOF
}

valid_port_token() {
  [[ "$1" =~ ^[0-9]{1,5}(-[0-9]{1,5})?$ ]] || return 1
  local a b
  a="${1%-*}"
  b="${1#*-}"
  [[ -n "$a" ]] || return 1
  if [[ "$1" == *"-"* ]]; then
    [[ "$a" -ge 1 && "$a" -le 65535 && "$b" -ge 1 && "$b" -le 65535 && "$a" -le "$b" ]] || return 1
  else
    [[ "$a" -ge 1 && "$a" -le 65535 ]] || return 1
  fi
  return 0
}

collect_extra_ports() {
  EXTRA_TCP=()
  EXTRA_UDP=()

  echo
  print_port_suggestions
  echo

  if ! ask_yes_no "Do you want to add custom extra inbound ports beyond the defaults?" "N"; then
    return 0
  fi

  echo
  echo "Enter extra ports as a comma/space-separated list."
  echo "You can use single ports or ranges:"
  echo "  Examples: 80,443,8080 or 10000-10010"
  echo "Press Enter for none."
  echo

  local tcp_in udp_in tok
  read -rp "Extra TCP ports/ranges to ALLOW inbound (optional): " tcp_in || true
  read -rp "Extra UDP ports/ranges to ALLOW inbound (optional): " udp_in || true

  for tok in ${tcp_in//,/ }; do
    [[ -z "$tok" ]] && continue
    if valid_port_token "$tok"; then
      EXTRA_TCP+=("$tok")
    else
      echo "WARNING: ignoring invalid TCP port token: '$tok'"
    fi
  done

  for tok in ${udp_in//,/ }; do
    [[ -z "$tok" ]] && continue
    if valid_port_token "$tok"; then
      EXTRA_UDP+=("$tok")
    else
      echo "WARNING: ignoring invalid UDP port token: '$tok'"
    fi
  done
}

print_effective_port_plan() {
  local listen_port="$1"
  echo
  echo "Inbound ports that will be allowed:"
  echo "  - SSH from LAN only (tcp/${SSH_PORT})"
  echo "  - HTTP 80 from LAN only (tcp/80)"
  [[ "${ALLOW_ALLSTAR:-false}" == "true" ]] && echo "  - AllStar:  udp/4569"
  [[ "${ALLOW_ECHOLINK:-false}" == "true" ]] && echo "  - EchoLink: udp/5198-5199, tcp/5200"
  [[ -n "${listen_port:-}" ]] && echo "  - WireGuard ListenPort: udp/${listen_port}"
  if [[ "$(array_len EXTRA_TCP)" -gt 0 ]]; then echo "  - Extra TCP: $(array_join EXTRA_TCP)"; fi
  if [[ "$(array_len EXTRA_UDP)" -gt 0 ]]; then echo "  - Extra UDP: $(array_join EXTRA_UDP)"; fi
  echo
  echo "Everything else inbound will be BLOCKED."
}

enable_and_start_iptables_service_if_present() {
  # ASL3-specific: some builds require iptables.service started to activate/restore firewall state.
  if systemctl list-unit-files 2>/dev/null | grep -q '^iptables\.service'; then
    systemctl enable --now iptables >/dev/null 2>&1 || true
  fi
}

apply_firewall_lockdown_ufw() {
  local cfg="$1"
  local listen_port
  SSH_PORT="$(detect_ssh_port)"
  listen_port="$(awk -F'=' '/^\s*ListenPort\s*=/ {gsub(/ /,"",$2); print $2}' "$cfg" | tr -d '[:space:]' || true)"

  msg "Firewall lockdown options (UFW)"
  echo "This is a DEFAULT-DENY inbound firewall."
  echo "SSH and HTTP/80 will be allowed ONLY from private LAN ranges (10/8, 172.16/12, 192.168/16)."
  echo "WireGuard ListenPort (udp) will be allowed from ANYWHERE so the tunnel can connect."
  echo

  ALLOW_ALLSTAR="false"
  ALLOW_ECHOLINK="false"

  if ask_yes_no "Allow AllStar ports (recommended for AllStar nodes)? (udp/4569)" "Y"; then
    ALLOW_ALLSTAR="true"
  fi
  if ask_yes_no "Allow EchoLink ports (recommended if you run EchoLink)? (udp/5198-5199, tcp/5200)" "Y"; then
    ALLOW_ECHOLINK="true"
  fi

  collect_extra_ports
  print_effective_port_plan "$listen_port"

  echo
  echo "WARNING: If you are SSH'd in from a PUBLIC IP, enabling this will lock you out."
  echo "Make sure you have console access or you are on a private LAN before continuing."
  echo
  if ! ask_yes_no "Apply this firewall now?" "N"; then
    echo "Skipping firewall."
    return 0
  fi

  # Reset and apply clean rules
  ufw --force reset
  ufw default deny incoming
  ufw default allow outgoing

  # Allow loopback
  ufw allow in on lo

  # SSH from RFC1918 only
  ufw allow from 10.0.0.0/8 to any port "${SSH_PORT}" proto tcp
  ufw allow from 172.16.0.0/12 to any port "${SSH_PORT}" proto tcp
  ufw allow from 192.168.0.0/16 to any port "${SSH_PORT}" proto tcp

  # HTTP 80 from RFC1918 only
  ufw allow from 10.0.0.0/8 to any port 80 proto tcp
  ufw allow from 172.16.0.0/12 to any port 80 proto tcp
  ufw allow from 192.168.0.0/16 to any port 80 proto tcp

  # WireGuard ListenPort from anywhere (required)
  if [[ -n "${listen_port:-}" ]]; then
    ufw allow "${listen_port}/udp"
  else
    echo "WARNING: No ListenPort found in config; WireGuard inbound port will NOT be opened by UFW."
    echo "If your peer expects inbound to your node, add ListenPort= to the config."
  fi

  # Optional ports from anywhere
  if [[ "$ALLOW_ALLSTAR" == "true" ]]; then
    ufw allow 4569/udp
  fi
  if [[ "$ALLOW_ECHOLINK" == "true" ]]; then
    ufw allow 5198:5199/udp
    ufw allow 5200/tcp
  fi

  # Extra ports (UFW uses ":" for ranges)
  local p
  if [[ "$(array_len EXTRA_TCP)" -gt 0 ]]; then
    for p in "${EXTRA_TCP[@]}"; do
      if [[ "$p" == *"-"* ]]; then
        ufw allow "${p/-/:}/tcp"
      else
        ufw allow "${p}/tcp"
      fi
    done
  fi

  if [[ "$(array_len EXTRA_UDP)" -gt 0 ]]; then
    for p in "${EXTRA_UDP[@]}"; do
      if [[ "$p" == *"-"* ]]; then
        ufw allow "${p/-/:}/udp"
      else
        ufw allow "${p}/udp"
      fi
    done
  fi

  # Enable and show
  ufw --force enable
  ufw status verbose || true

  # ASL3 quirk: enable + start iptables service if present
  enable_and_start_iptables_service_if_present

  echo
  echo "Firewall enabled and will persist across reboots."
  echo "Recovery (console):"
  echo "  sudo ufw disable"
  echo "  sudo ufw reset"
}

# ---------------- Main ----------------
require_root "$@"

need_cmd apt-get
need_cmd awk
need_cmd sed
need_cmd ip

if ! is_debian_like; then
  echo "ERROR: This refactor is intended for ASL3 / Debian-based systems (apt)."
  exit 1
fi

trap 'echo; echo "Exiting."; rm -f /tmp/wg_input.$$ /tmp/wg_final.$$ /tmp/wg_sanitized.$$ 2>/dev/null || true' EXIT

msg "0) System and kernel sanity check"
show_kernel_summary
if ! kernel_modules_ok; then
  echo "WARNING: /lib/modules/$(running_kernel) is missing."
fi

msg "1) Optional OS updates (apt)"
apt_update
if ask_yes_no "Install available upgrades now? (apt-get upgrade)" "Y"; then
  apt_upgrade
else
  echo "Skipping upgrades."
fi

msg "2) Install WireGuard packages"
ensure_wireguard_packages

need_cmd wg
need_cmd wg-quick

msg "3) Verify WireGuard kernel support"
modprobe wireguard 2>/dev/null || true
if ip link add wg0 type wireguard 2>/dev/null; then
  ip link del wg0 2>/dev/null || true
  echo "WireGuard kernel support OK"
else
  echo "WARNING: Could not create a WireGuard interface."
  echo "Diagnostics:"
  echo "  - Running kernel: $(uname -r)"
  echo "  - Module file(s):"
  find "/lib/modules/$(uname -r)" -iname 'wireguard.ko*' 2>/dev/null || true
  echo
  ask_yes_no "Continue anyway?" "N" || exit 1
fi

msg "4) Generating WireGuard keypair"
install -d -m 0700 /etc/wireguard
if [[ -f /etc/wireguard/privatekey || -f /etc/wireguard/publickey ]]; then
  echo "Existing keys detected in /etc/wireguard. Backing up."
  ts="$(date +%Y%m%d-%H%M%S)"
  cp -a /etc/wireguard/privatekey "/etc/wireguard/privatekey.bak.$ts" 2>/dev/null || true
  cp -a /etc/wireguard/publickey  "/etc/wireguard/publickey.bak.$ts" 2>/dev/null || true
fi
umask 077
wg genkey | tee /etc/wireguard/privatekey | wg pubkey > /etc/wireguard/publickey
PRIVKEY="$(cat /etc/wireguard/privatekey)"
PUBKEY="$(cat /etc/wireguard/publickey)"

echo "Your new WireGuard keys (save these securely):"
echo "  Private key: $PRIVKEY"
echo "  Public  key: $PUBKEY"
echo
echo ">> Copy the PUBLIC key and paste it into the tunnel setup prompt on your 44Net Cloud endpoint."
read -rp "Press Enter to continue..."

msg "5) Choose interface name"
read -rp "Enter interface name to create (default: wg0): " IFACE
IFACE="${IFACE:-wg0}"
CFG_TARGET="/etc/wireguard/${IFACE}.conf"

if [[ -f "$CFG_TARGET" ]]; then
  echo "An existing config $CFG_TARGET was found."
  if ask_yes_no "Backup and overwrite it?" "Y"; then
    cp -a "$CFG_TARGET" "${CFG_TARGET}.bak.$(date +%Y%m%d-%H%M%S)"
  else
    echo "Aborting to avoid overwriting."
    exit 1
  fi
fi

msg "6) Paste your WireGuard config below (IPv4 ONLY)"
cat <<'INSTR'
Paste your config (including [Interface] and [Peer] sections).
When finished, type a single line with:  EOF  then hit return.

IMPORTANT: This script enforces IPv4-only by keeping only IPv4 entries in:
  - Address =
  - AllowedIPs =
Any IPv6 items (fe80::..., ::/0, etc.) will be removed automatically.

Example (IPv4-only):
[Interface]
PrivateKey = REPLACE_ME
Address = 44.xx.xx.xx/24
DNS = 1.1.1.1,1.0.0.1
MTU = 1380

[Peer]
PublicKey = ProvidedByServer
Endpoint = x.x.x.x:xxxxx
PersistentKeepalive = 20
AllowedIPs = 0.0.0.0/0
INSTR
echo

: > /tmp/wg_input.$$
while IFS= read -r line; do
  [[ "$line" == "EOF" ]] && break
  printf "%s\n" "$line" >> /tmp/wg_input.$$
done

grep -q '^\s*\[Interface\]\s*$' /tmp/wg_input.$$ || { echo "Error: No [Interface] section detected. Aborting."; exit 1; }

cp /tmp/wg_input.$$ /tmp/wg_final.$$

# Inject/replace PrivateKey
if grep -q 'REPLACE_ME' /tmp/wg_final.$$; then
  sed -i -E "s|REPLACE_ME|$PRIVKEY|g" /tmp/wg_final.$$
elif grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=' /tmp/wg_final.$$; then
  sed -i -E "s|^[[:space:]]*PrivateKey[[:space:]]*=.*$|PrivateKey = $PRIVKEY|" /tmp/wg_final.$$
else
  awk -v pk="$PRIVKEY" '
    BEGIN{done=0}
    /^\s*\[Interface\]\s*$/ && !done { print; print "PrivateKey = " pk; done=1; next }
    { print }
  ' /tmp/wg_final.$$ > /tmp/wg_final.$$.new && mv /tmp/wg_final.$$.new /tmp/wg_final.$$
fi

# Ensure MTU=1380 present in [Interface]
if ! grep -Eq '^[[:space:]]*MTU[[:space:]]*=' /tmp/wg_final.$$; then
  awk '
    BEGIN{in_iface=0; done=0}
    /^\s*\[Interface\]\s*$/ {in_iface=1; print; next}
    /^\s*\[/ && $0 !~ /^\s*\[Interface\]\s*$/ {
      if(in_iface && !done){ print "MTU = 1380"; done=1 }
      in_iface=0
      print
      next
    }
    {
      if(in_iface && !done && $0 ~ /^[[:space:]]*PrivateKey[[:space:]]*=/){ print; print "MTU = 1380"; done=1; next }
      print
    }
    END{ if(in_iface && !done){ print "MTU = 1380" } }
  ' /tmp/wg_final.$$ > /tmp/wg_final.$$.new && mv /tmp/wg_final.$$.new /tmp/wg_final.$$
fi

# Clean CRLF + trailing spaces
sed -i 's/\r$//' /tmp/wg_final.$$
sed -i -E 's/[[:space:]]+$//' /tmp/wg_final.$$

# Enforce IPv4-only Address/AllowedIPs
sanitize_ipv4_only /tmp/wg_final.$$ /tmp/wg_sanitized.$$
mv /tmp/wg_sanitized.$$ /tmp/wg_final.$$

# Verify we still have an IPv4 Address
awk 'BEGIN{ok=0} /^\s*Address\s*=/ { if($0 ~ /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/) ok=1 } END{exit(ok?0:1)}' /tmp/wg_final.$$ \
  || { echo "ERROR: After sanitization, no IPv4 Address remained. Fix Address= and rerun."; exit 1; }

msg "7) Final config preview (${IFACE}.conf) (IPv4-only)"
echo "------------------------------------------------------------"
cat /tmp/wg_final.$$
echo "------------------------------------------------------------"
ask_yes_no "Accept and install to $CFG_TARGET?" "Y" || { echo "Aborted by user."; exit 1; }

install -m 600 /tmp/wg_final.$$ "$CFG_TARGET"

LISTEN_PORT="$(awk -F'=' '/^\s*ListenPort\s*=/ {gsub(/ /,"",$2); print $2}' "$CFG_TARGET" | tr -d '[:space:]' || true)"
[[ -n "${LISTEN_PORT:-}" ]] && echo "Detected WireGuard ListenPort: $LISTEN_PORT/udp"

msg "8) Bringing interface up: wg-quick up ${IFACE}"
wg-quick down "$IFACE" >/dev/null 2>&1 || true
if wg-quick up "$IFACE"; then
  echo
  echo "Interface ${IFACE} is up. Current status:"
  wg show "$IFACE" || true
else
  echo "Failed to bring ${IFACE} up."
  echo "Hints (last 80 lines):"
  journalctl -u "wg-quick@${IFACE}.service" --no-pager -n 80 2>/dev/null || true
  exit 1
fi

echo
if ask_yes_no "Enable auto-start at boot for ${IFACE}?" "Y"; then
  systemctl enable "wg-quick@${IFACE}.service" >/dev/null 2>&1 || true
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo "Enabled: wg-quick@${IFACE}.service"
else
  echo "Skipping enable at boot."
fi

msg "9) Optional firewall lockdown (UFW)"
echo "This step is OPTIONAL and will:"
echo "  - Default deny inbound"
echo "  - Allow SSH + HTTP/80 only from private LANs (RFC1918)"
echo "  - Allow WireGuard ListenPort (udp) from anywhere"
echo "  - Optionally allow AllStar/EchoLink and any extra ports you specify"
echo
if ensure_ufw; then
  apply_firewall_lockdown_ufw "$CFG_TARGET"
else
  echo "Skipping firewall (ufw not available)."
fi

msg "All done!"
echo "Config file: $CFG_TARGET"
echo
echo "Tips:"
echo "  - View status:      wg show $IFACE"
echo "  - Bring down/up:    wg-quick down $IFACE && wg-quick up $IFACE"
echo "  - Show UFW:         ufw status verbose"
echo "  - iptables service: systemctl status iptables 2>/dev/null || true"
