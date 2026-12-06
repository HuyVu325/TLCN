#!/usr/bin/env bash
# Cài phần RUNTIME (shipper) ra khỏi thư mục source, vào /opt/hybrid-ids.
# Thư mục tlcn/snort chỉ để chứa source (push GitHub), không phải nơi chạy.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="/opt/hybrid-ids"

echo "==> Cài runtime từ $SRC -> $DEST"
sudo mkdir -p "$DEST/scripts" "$DEST/config"
sudo cp "$SRC/scripts/ship_to_es.py" "$DEST/scripts/"
sudo cp "$SRC/config/category_map.json" "$SRC/config/es_index_template.json" "$DEST/config/"
sudo chmod +x "$DEST/scripts/ship_to_es.py"

echo "==> Cài systemd unit"
sudo cp "$SRC/scripts/ids-shipper.service" /etc/systemd/system/ids-shipper.service
sudo systemctl daemon-reload

echo ""
echo "Xong. Runtime ở: $DEST (source repo không bị dùng để chạy)."
echo "Bật service:   sudo systemctl enable --now ids-shipper"
echo "Xem log:       sudo journalctl -u ids-shipper -f"
