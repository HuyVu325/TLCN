#!/usr/bin/env bash
# Build & cài Snort 3 từ source trên Ubuntu 22.04.
# Cài vào prefix mặc định /usr/local:
#   binary : /usr/local/bin/snort
#   config : /usr/local/etc/snort/snort.lua
#   rules  : /usr/local/etc/snort/rules/
#
# Chạy:  bash scripts/install_snort3.sh
set -euo pipefail

PREFIX="/usr/local"
BUILD_DIR="/tmp/snort3-build"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SNORT_CONF_SRC="$SCRIPT_DIR/../config"
SNORT_RULES_SRC="$SCRIPT_DIR/../rules"

export DEBIAN_FRONTEND=noninteractive

echo "==> [0/7] Tắt unattended-upgrades & chờ nhả khóa apt"
sudo systemctl stop unattended-upgrades.service 2>/dev/null || true
sudo systemctl disable unattended-upgrades.service 2>/dev/null || true
while sudo fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do
    echo "    đang chờ dpkg lock..."; sleep 5
done

echo "==> [1/7] Cài dependencies"
sudo apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=20 || true
sudo apt-get install -y --no-install-recommends \
    build-essential autotools-dev autoconf automake libtool \
    libdumbnet-dev libluajit-5.1-dev libpcap-dev zlib1g-dev \
    pkg-config libnetfilter-queue-dev libmnl-dev libssl-dev \
    cmake libhwloc-dev libpcre2-dev bison flex libfl-dev libunwind-dev \
    liblzma-dev libcurl4-openssl-dev git

echo "==> [2/7] Build & cài libdaq"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
rm -rf libdaq
git clone --depth 1 https://github.com/snort3/libdaq.git
cd libdaq
./bootstrap
./configure
make -j"$(nproc)"
sudo make install
sudo ldconfig

echo "==> [3/7] Clone Snort 3"
cd "$BUILD_DIR"
rm -rf snort3
git clone --depth 1 https://github.com/snort3/snort3.git
cd snort3

echo "==> [4/7] Configure & build Snort 3"
./configure_cmake.sh --prefix="$PREFIX" || {
    echo "!! configure thất bại. Nếu thiếu FlexLexer.h hãy cài: sudo apt-get install -y libfl-dev"; exit 1;
}
cd build
make -j"$(nproc)"

echo "==> [5/7] Cài Snort 3"
sudo make install
sudo ldconfig

echo "==> [6/7] Tạo user & thư mục"
sudo groupadd -f snort
getent passwd snort >/dev/null || sudo useradd -r -s /usr/sbin/nologin -g snort snort
sudo mkdir -p /usr/local/etc/snort/rules /var/log/snort /var/log/snort/archive
sudo touch /var/log/snort/alert_fast.txt /var/log/snort/alert_json.txt
sudo chown -R snort:snort /var/log/snort

echo "==> [7/7] Cài cấu hình & rules của đồ án"
sudo cp "$SNORT_CONF_SRC/snort.lua" /usr/local/etc/snort/snort.lua
sudo cp "$SNORT_RULES_SRC"/*.rules /usr/local/etc/snort/rules/
sudo chown -R snort:snort /usr/local/etc/snort

echo ""
echo "==> Kiểm tra phiên bản:"
snort --version

echo ""
echo "XONG. Snort 3 đã cài tại $PREFIX"
echo "Tiếp theo: sửa HOME_NET trong /usr/local/etc/snort/snort.lua, rồi chạy:"
echo "  sudo ./scripts/run_snort_live.sh <interface>"
