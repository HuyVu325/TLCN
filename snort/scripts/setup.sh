#!/usr/bin/env bash
# setup.sh — cài trọn gói (Ubuntu 22.04). Một file lo tất cả.
#
#   sudo ./scripts/setup.sh              # cài hết: deps + Snort + Elasticsearch + shipper
#   sudo ./scripts/setup.sh --snort      # chỉ cài Snort (đã có ES riêng)
#   sudo ./scripts/setup.sh --es         # chỉ cài Elasticsearch
#   sudo ./scripts/setup.sh --runtime    # chỉ (cài lại) shipper service + enable
#
# Cần ~2GB RAM; tải ES ~700MB; tổng có thể 20-40 phút.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
PREFIX="/usr/local"
BUILD_DIR="/tmp/snort3-build"
RUNTIME_DIR="/opt/hybrid-ids"
ES_URL="http://localhost:9200"
SNORT_TAG="3.13.2.0"
LIBDAQ_TAG="v3.0.29"

if [ "$(id -u)" -ne 0 ]; then
    echo "Hãy chạy bằng sudo: sudo ./scripts/setup.sh ${1:-}"
    exit 1
fi
export DEBIAN_FRONTEND=noninteractive

install_deps() {
    echo "===== Dependencies ====="
    systemctl stop unattended-upgrades.service 2>/dev/null || true
    while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do echo "  chờ dpkg lock..."; sleep 5; done
    apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=20 || true
    apt-get install -y --no-install-recommends \
        build-essential autotools-dev autoconf automake libtool \
        libdumbnet-dev libluajit-5.1-dev libpcap-dev zlib1g-dev \
        pkg-config libnetfilter-queue-dev libmnl-dev libssl-dev \
        cmake libhwloc-dev libpcre2-dev bison flex libfl-dev libunwind-dev \
        liblzma-dev libcurl4-openssl-dev git \
        apt-transport-https ca-certificates curl gnupg \
        hping3 nmap hydra
}

install_snort() {
    echo "===== Snort 3 ====="
    mkdir -p "$BUILD_DIR"
    cd "$BUILD_DIR"
    rm -rf libdaq snort3
    echo "  [1/3] libdaq $LIBDAQ_TAG..."
    git clone --depth 1 --branch "$LIBDAQ_TAG" https://github.com/snort3/libdaq.git
    ( cd libdaq && ./bootstrap && ./configure && make -j"$(nproc)" && make install )
    ldconfig
    echo "  [2/3] snort3 $SNORT_TAG..."
    git clone --depth 1 --branch "$SNORT_TAG" https://github.com/snort3/snort3.git
    ( cd snort3 && ./configure_cmake.sh --prefix="$PREFIX" && cd build && make -j"$(nproc)" && make install )
    ldconfig
    echo "  [3/3] user + config + rules..."
    groupadd -f snort
    getent passwd snort >/dev/null || useradd -r -s /usr/sbin/nologin -g snort snort
    mkdir -p /usr/local/etc/snort/rules /var/log/snort /var/log/snort/archive
    touch /var/log/snort/alert_fast.txt /var/log/snort/alert_json.txt
    chown -R snort:snort /var/log/snort
    cp "$REPO/config/snort.lua" /usr/local/etc/snort/snort.lua
    cp "$REPO"/rules/*.rules /usr/local/etc/snort/rules/
    chown -R snort:snort /usr/local/etc/snort
    snort --version || true
}

install_es() {
    echo "===== Elasticsearch ====="
    curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch \
        | gpg --dearmor --yes -o /usr/share/keyrings/elastic.gpg
    echo "deb [signed-by=/usr/share/keyrings/elastic.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" \
        | tee /etc/apt/sources.list.d/elastic-8.x.list >/dev/null
    apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=20 || true
    apt-get install -y elasticsearch

    sysctl -w vm.max_map_count=262144
    echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-elasticsearch.conf

    cat > /etc/elasticsearch/elasticsearch.yml <<'EOF'
cluster.name: hybrid-ids
node.name: ids-es
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
network.host: 0.0.0.0
http.port: 9200
discovery.type: single-node
xpack.security.enabled: false
xpack.security.http.ssl.enabled: false
xpack.security.transport.ssl.enabled: false
EOF
    mkdir -p /etc/elasticsearch/jvm.options.d
    printf -- "-Xms1g\n-Xmx1g\n" > /etc/elasticsearch/jvm.options.d/heap.options

    mkdir -p /var/lib/elasticsearch /var/log/elasticsearch
    chown -R elasticsearch:elasticsearch /var/lib/elasticsearch /var/log/elasticsearch
    systemctl daemon-reload
    systemctl enable --now elasticsearch
    echo "  chờ Elasticsearch khởi động..."
    for _ in $(seq 1 60); do curl -s "$ES_URL" >/dev/null 2>&1 && break; sleep 2; done
    curl -s "$ES_URL" >/dev/null 2>&1 && echo "  ES OK" || echo "  (!) ES chưa phản hồi — xem: journalctl -u elasticsearch"
}

install_runtime() {
    echo "===== Shipper service ====="
    mkdir -p "$RUNTIME_DIR/scripts" "$RUNTIME_DIR/config"
    cp "$REPO/scripts/ship_to_es.py" "$RUNTIME_DIR/scripts/"
    cp "$REPO/config/category_map.json" "$REPO/config/es_index_template.json" "$RUNTIME_DIR/config/"
    chmod +x "$RUNTIME_DIR/scripts/ship_to_es.py"
    cp "$REPO/scripts/ids-shipper.service" /etc/systemd/system/ids-shipper.service
    systemctl daemon-reload
    python3 "$RUNTIME_DIR/scripts/ship_to_es.py" --setup --es-url "$ES_URL" || true
    systemctl enable --now ids-shipper || true
    echo "  ids-shipper: $(systemctl is-active ids-shipper 2>/dev/null)"
}

case "${1:-}" in
    "")         install_deps; install_snort; install_es; install_runtime ;;
    --snort)    install_deps; install_snort ;;
    --es)       install_es ;;
    --runtime)  install_runtime ;;
    *)          echo "Dùng: sudo ./scripts/setup.sh [--snort|--es|--runtime]"; exit 1 ;;
esac

echo
echo "================= XONG ================="
echo "Việc cần làm tiếp:"
echo "1) Sửa HOME_NET trong /usr/local/etc/snort/snort.lua cho khớp mạng máy này."
echo "2) Xem tên card capture: ip -br link"
echo "3) Chạy Snort live: sudo snort -c /usr/local/etc/snort/snort.lua -i <iface> -l /var/log/snort -k none"
echo "4) Theo dõi shipper: sudo journalctl -u ids-shipper -f"
