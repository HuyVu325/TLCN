#!/usr/bin/env bash
# Chạy Snort 3 ở chế độ live trên cổng SPAN/mirror.
#
# Sơ đồ: switch có
#     monitor session 1 source interface Et0/2       (cổng bị giám sát)
#     monitor session 1 destination interface Et0/3  (cổng cắm máy IDS)
# => Máy IDS cắm vào Et0/3; Snort phải nghe card mạng nối tới Et0/3.
#
# Dùng: sudo ./run_snort_live.sh <iface_capture>
#   <iface_capture> = tên card mạng trên IDS nối tới Et0/3 (vd: eth1, ens33...)
#   Xem tên card: ip -br link
set -euo pipefail

IFACE="${1:-eth0}"
SNORT_CONF="/usr/local/etc/snort/snort.lua"
LOG_DIR="/var/log/snort"

sudo mkdir -p "$LOG_DIR"
sudo chown snort:snort "$LOG_DIR"

# Bật card + chế độ promiscuous để nhận toàn bộ frame mirror
sudo ip link set "$IFACE" up promisc on 2>/dev/null || true

echo "Snort 3 (SPAN mode) trên interface capture: $IFACE"
echo "  config : $SNORT_CONF"
echo "  logdir : $LOG_DIR"
echo "  alerts : $LOG_DIR/alert_fast.txt  /  $LOG_DIR/alert_json.txt"
echo ""
echo "Gợi ý kiểm tra traffic mirror trước khi tin tưởng kết quả:"
echo "  sudo tcpdump -ni $IFACE -c 20        # có thấy gói .139 <-> .161 không?"
echo ""

# --daq afpacket: bắt gói trên interface (dùng cho SPAN/tap)
# -k none       : bỏ kiểm tra checksum (SPAN hay bị offload làm sai checksum)
# -D            : chạy nền (daemon)
sudo snort -c "$SNORT_CONF" --daq afpacket -i "$IFACE" -l "$LOG_DIR" -D -k none

echo "Đã chạy. PID ghi ở /var/run/snort_${IFACE}.pid"
echo "Dừng: sudo snort -c \"$SNORT_CONF\" --dirty-pig"
