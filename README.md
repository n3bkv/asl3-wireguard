# ASL3 WireGuard + UFW Setup (for use with 44Net Connect)

This repo contains a single Bash script that sets up **WireGuard** on **AllStarLink 3 (ASL3)** (Debian-based), enforces **IPv4-only** configuration, and optionally applies a **UFW firewall lockdown** that’s friendly to **44Net Connect** style deployments.

It’s designed to be a practical, interactive “run it on the node” installer to get you on 44Net Connect.

---

## What this script does

### WireGuard setup
- Installs required packages (Debian/ASL3): `wireguard-tools`, `iproute2` (and `openresolv/resolvconf` if available)
- Generates a WireGuard keypair:
  - `/etc/wireguard/privatekey`
  - `/etc/wireguard/publickey`
- Prompts you to paste a WireGuard config and then:
  - Injects your generated `PrivateKey`
  - **Sanitizes config to IPv4-only** by removing IPv6 entries from:
    - `Address =`
    - `AllowedIPs =`
- Brings the interface up using `wg-quick up <iface>`
- Optionally enables autostart at boot:
  - `systemctl enable wg-quick@<iface>.service`

### Optional firewall lockdown (UFW)
If you choose to enable the firewall step, it will:

- `ufw --force reset`
- Set defaults:
  - `deny incoming`
  - `allow outgoing`
- Allow **SSH only from RFC1918 LAN ranges**:
  - `10.0.0.0/8`
  - `172.16.0.0/12`
  - `192.168.0.0/16`
- Allow **HTTP/80 only from RFC1918 LAN ranges**
- Allow **WireGuard ListenPort (UDP) from anywhere** (so the tunnel can connect)
- Optionally allow:
  - **AllStar**: UDP `4569`
  - **EchoLink**: UDP `5198-5199`, TCP `5200`
- Optionally allow extra TCP/UDP ports (single ports or ranges)

**ASL3 quirk handled:**  
If an `iptables.service` exists on your system, the script runs:

- `systemctl enable --now iptables`

Some ASL3 installs require this to make firewall state “stick” in practice.

---

## Requirements

- An ASL3 / Debian-based node with `sudo` access
- Internet connectivity (for `apt-get`)
- Console access strongly recommended if you plan to enable the firewall step
- 44Net Connect Login

---

## Install / Usage

1) Copy the script onto your ASL3 node (or clone this repo).
```bash
curl -O https://raw.githubusercontent.com/n3bkv/asl3-wireguard/main/asl3-wg-setup.sh
```

2) Make it executable:
```bash
chmod +x asl3-wg-setup.sh
```

3) Run it:
```bash
sudo ./asl3-wg-setup.sh
```

---

## WireGuard config paste format

When prompted, paste your `[Interface]` / `[Peer]` config.  
Finish by typing a line containing only:

```
EOF
```

Example (IPv4-only):
```ini
[Interface]
PrivateKey = REPLACE_ME
Address = 44.xx.xx.xx/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1380

[Peer]
PublicKey = PROVIDED_BY_SERVER
Endpoint = x.x.x.x:44000
PersistentKeepalive = 20
AllowedIPs = 0.0.0.0/0
```

---

## Files created / modified

### WireGuard
- `/etc/wireguard/privatekey`
- `/etc/wireguard/publickey`
- `/etc/wireguard/<iface>.conf`

Backups:
- If keys exist, they are backed up with a timestamp suffix.
- If `<iface>.conf` exists, it is backed up before overwriting.

### Firewall (if enabled)
- UFW rules are applied and **persist across reboot** automatically when UFW is enabled.

---

## Common commands

### WireGuard
View status:
```bash
sudo wg show
sudo wg show wg0
```

Bring interface down/up:
```bash
sudo wg-quick down wg0
sudo wg-quick up wg0
```

### UFW
Status:
```bash
sudo ufw status verbose
```

Disable firewall:
```bash
sudo ufw disable
```

---

## Safety / Lockout warning

If you enable the firewall lockdown:
- **SSH will only be allowed from private LAN ranges** (RFC1918).
- If you are connected from a **public IP**, you will lock yourself out.

---

## License

MIT

---

## Disclaimer

This script makes system changes (packages, network interface config, firewall rules).
Review it before running in production, and ensure you have a recovery path (console access) and a backup in case you run into issues.

---

## Support This Project
If you find this useful, star ⭐ the repo! It helps others discover it.

73, Dave N3BKV

https://hamradiohacks.blogspot.com

https://hamradiohacks.n3bkv.com
