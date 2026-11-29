#!/usr/bin/env bash
# Kiểm chứng nhánh Snort: nạp config + rules, chạy trên pcap tấn công tự sinh
# và báo cáo rule nào đã bắn (PASS/FAIL).
#
# Dùng: ./verify_snort.sh [snort.lua]
set -euo pipefail

CONF="${1:-/usr/local/etc/snort/snort.lua}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if ! command -v snort >/dev/null 2>&1; then
    echo "LỖI: chưa cài snort"; exit 1
fi

echo "==> Snort: $(snort -V 2>/dev/null | grep -oE 'Version [0-9.]+')"
echo "==> Config: $CONF"
echo "==> Sinh pcap kiểm thử..."
python3 "$SCRIPT_DIR/gen_test_pcap.py" "$WORK/test.pcap"

echo "==> Chạy Snort trên pcap..."
if snort -c "$CONF" -r "$WORK/test.pcap" -A alert_fast -l "$WORK" >/dev/null 2>"$WORK/snort.err"; then
    echo "    Nạp config + rules: OK"
else
    echo "    LỖI nạp config:"; head -20 "$WORK/snort.err"; exit 1
fi

# SID kỳ vọng: tên rule
declare -A EXPECT=(
  [1000001]="DDoS SYN flood"
  [1000002]="DDoS RST flood"
  [1000003]="DDoS ICMP flood"
  [1000004]="DDoS UDP flood"
  [1000005]="DDoS DNS amplification"
  [1000006]="DDoS HTTP GET flood"
  [1001001]="PortScan FIN scan"
  [1001003]="PortScan NULL scan"
  [1002001]="BruteForce SSH connection flood"
  [1002002]="BruteForce SSH SYN"
  [1002003]="BruteForce FTP 530"
  [1002004]="BruteForce HTTP POST login"
  [1002005]="BruteForce HTTP 401"
  [1002006]="BruteForce Telnet login"
  [1002007]="BruteForce RDP connection flood"
)

echo
echo "==> Kết quả (SID đã bắn):"
pass=0; fail=0
for sid in $(printf '%s\n' "${!EXPECT[@]}" | sort); do
    if grep -q "\[1:$sid:" "$WORK/alert_fast.txt" 2>/dev/null; then
        printf "  [PASS] %-7s %s\n" "$sid" "${EXPECT[$sid]}"; pass=$((pass+1))
    else
        printf "  [FAIL] %-7s %s\n" "$sid" "${EXPECT[$sid]}"; fail=$((fail+1))
    fi
done

echo
echo "==> Tổng: $pass PASS / $fail FAIL (trên $((pass+fail)) rule custom)"
echo "==> Ghi chú: XMAS scan + ACK scan do built-in/port_scan inspector đảm nhiệm,"
echo "    không nằm trong danh sách rule custom ở trên."
[ "$fail" -eq 0 ] && exit 0 || exit 2
