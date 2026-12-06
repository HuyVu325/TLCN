#!/usr/bin/env bash
# setup_victim.sh — bật các dịch vụ trên MÁY VICTIM (.161) để kiểm chứng các rule
# brute force / HTTP còn lại: FTP(1002003), HTTP 401(1002005), Telnet(1002006),
# RDP(1002007), HTTP GET flood(1000006). Ubuntu 22.04.
#
#   sudo ./setup_victim.sh            # bật dịch vụ + tạo user mồi
#   sudo ./setup_victim.sh --down     # TẮT lại toàn bộ dịch vụ sau khi demo xong
#
# LƯU Ý: chỉ dùng trong lab/testbed. Các dịch vụ này là bề mặt tấn công thật —
# nhớ chạy '--down' khi demo xong.
set -uo pipefail

# Mật khẩu mồi: KHÔNG nằm trong wordlists/small.txt -> hydra luôn thất bại (chỉ sinh alert)
BAIT_USER="test"
BAIT_PASS="Kh0ngDoan@Duoc"

[ "$(id -u)" -eq 0 ] || { echo "Chạy bằng sudo: sudo $0 ${1:-}"; exit 1; }
export DEBIAN_FRONTEND=noninteractive

SERVICES="ssh vsftpd apache2 inetd xrdp"

if [ "${1:-}" = "--down" ]; then
    echo "== Tắt dịch vụ =="
    systemctl disable --now $SERVICES 2>/dev/null || true
    echo "Đã tắt: $SERVICES"
    exit 0
fi

echo "== Cài gói =="
apt-get update || true
apt-get install -y --no-install-recommends \
    openssh-server vsftpd apache2 apache2-utils telnetd openbsd-inetd xrdp

echo "== Tạo user mồi ($BAIT_USER) =="
id "$BAIT_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash "$BAIT_USER"
echo "$BAIT_USER:$BAIT_PASS" | chpasswd

echo "== SSH (22) -> rule 1002001/1002002 =="
systemctl enable --now ssh

echo "== FTP (21) -> rule 1002003 (530 Login incorrect) =="
systemctl enable --now vsftpd

echo "== HTTP (80) -> rule 1002005 (401) + 1000006 (GET flood) =="
mkdir -p /var/www/html/protected
echo 'secret' > /var/www/html/protected/index.html
htpasswd -cb /etc/apache2/.htpasswd admin "$BAIT_PASS"
cat > /etc/apache2/conf-available/protected.conf <<'EOF'
<Directory /var/www/html/protected>
    AuthType Basic
    AuthName "Restricted"
    AuthUserFile /etc/apache2/.htpasswd
    Require valid-user
</Directory>
EOF
a2enconf protected >/dev/null
systemctl enable --now apache2
systemctl reload apache2

echo "== Telnet (23) -> rule 1002006 (Login incorrect) =="
systemctl enable --now inetd 2>/dev/null || systemctl enable --now openbsd-inetd 2>/dev/null || true

echo "== RDP (3389) -> rule 1002007 =="
systemctl enable --now xrdp

echo
echo "== Cổng đang mở =="
ss -tlnp | grep -E ':(22|21|23|80|3389)\b' || echo "(!) chưa thấy cổng nào mở — kiểm tra lại dịch vụ"
echo
echo "Xong. Trên máy Hacker chạy:  sudo ./test_attacks_services.sh $(hostname -I | awk '{print $1}')"
echo "Demo xong nhớ tắt:          sudo ./setup_victim.sh --down"
