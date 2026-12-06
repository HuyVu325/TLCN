#!/usr/bin/env bash
# Chỉ DỌN dữ liệu cũ trước demo + đảm bảo shipper đang chạy để tự đẩy lên ES.
# KHÔNG chạy Snort — bạn tự chạy, ví dụ:
#   sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none
# shipper (service ids-shipper) tail /var/log/snort/alert_json.txt sẽ tự đẩy lên ES.
#
# Dùng: sudo ./reset_demo.sh
set -uo pipefail

ES="http://localhost:9200"
LOGDIR="/var/log/snort"
FILES=("$LOGDIR/alert_json.txt" "$LOGDIR/alert_fast.txt")

echo "[1/4] Dừng Snort live cũ (nếu có)"
# --dirty-pig KHÔNG phải lệnh dừng; gửi SIGINT cho tiến trình snort
sudo pkill -INT -x snort 2>/dev/null || true
sleep 1

echo "[2/4] Xoá dữ liệu Elasticsearch"
if curl -s "$ES" >/dev/null 2>&1; then
    names=$(curl -s "$ES/_cat/indices/ids-alerts-*?h=index" | tr '\n' ',' | sed 's/,$//')
    if [ -n "$names" ]; then
        curl -s -X DELETE "$ES/$names" >/dev/null 2>&1 && echo "     đã xoá index: $names"
    else
        echo "     không có index ids-alerts-* để xoá"
    fi
else
    echo "     (!) Elasticsearch không phản hồi ở $ES"
fi

echo "[3/4] Xoá log alert cũ"
sudo mkdir -p "$LOGDIR"
sudo rm -f "${FILES[@]}"
echo "     đã xoá alert_fast.txt / alert_json.txt (cũ)"

echo "[4/4] Đảm bảo shipper đang chạy (để tự đẩy)"
if [ -f /etc/systemd/system/ids-shipper.service ]; then
    sudo systemctl start ids-shipper 2>/dev/null || true
    echo "     ids-shipper: $(systemctl is-active ids-shipper 2>/dev/null)"
else
    echo "     (!) chưa cài ids-shipper — chạy 'sudo ./scripts/setup.sh --runtime' trước"
fi

echo
echo "Đã dọn xong. Giờ chạy Snort LIVE trên IDS để bắt traffic từ máy Hacker:"
echo "  sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none"
echo "Rồi trên máy Hacker tấn công:"
echo "  sudo ./scripts/test_attacks.sh 192.168.189.161"
echo "Theo dõi:"
echo "  sudo journalctl -u ids-shipper -f"
echo "  sudo tail -f /var/log/snort/alert_fast.txt"
