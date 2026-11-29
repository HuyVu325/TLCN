#!/usr/bin/env bash
# Smoke test: generate attack traffic so you can verify Snort alerts fire.
# Requires: hping3, nmap (sudo apt-get install -y hping3 nmap)
# Usage: sudo ./test_attacks.sh <target-ip>   (default: 192.168.189.161 = victim)
# Chạy script này TRÊN MÁY HACKER (192.168.189.139).
set -euo pipefail

TARGET="${1:-192.168.189.161}"
count="${2:-150}"

command -v hping3 >/dev/null || { echo "hping3 not found (sudo apt-get install hping3)"; exit 1; }
command -v nmap   >/dev/null || { echo "nmap not found (sudo apt-get install nmap)"; exit 1; }

echo "Target: $TARGET"

echo "[1/3] SYN flood ($count packets)"
sudo hping3 -S --flood -p 80 -c "$count" "$TARGET"

echo "[2/3] UDP flood ($count packets)"
sudo hping3 --udp --flood -p 53 -c "$count" "$TARGET"

echo "[3/3] Port scans (SYN / FIN / XMAS / NULL)"
sudo nmap -sS -p 1-1024 "$TARGET"
sudo nmap -sF -p 1-1024 "$TARGET"
sudo nmap -sX -p 1-1024 "$TARGET"
sudo nmap -sN -p 1-1024 "$TARGET"

echo "Done. Check: /var/log/snort/alert_fast.txt  and  /var/log/snort/alert_json.txt"
