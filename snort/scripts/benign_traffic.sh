#!/usr/bin/env bash
# benign_traffic.sh — sinh traffic BÌNH THƯỜNG (benign) tới máy Victim để đo báo động giả
# (FPR) của Snort và nhánh ML. Chạy trên MÁY CLIENT riêng (không phải Hacker, không phải IDS).
#
# Mô phỏng một người dùng hợp lệ: duyệt web, đăng nhập SSH/FTP/HTTP bằng mật khẩu ĐÚNG,
# thỉnh thoảng gõ sai mật khẩu 1 lần (như người thật), nghỉ ngẫu nhiên giữa các thao tác.
# Mọi thao tác được ghi vào file ground-truth CSV (thời gian UTC) để tính FP/TN sau này.
#
# Cần cài: sudo apt-get install -y curl sshpass openssh-client iputils-ping
# Dùng:    bash scripts/benign_traffic.sh <victim-ip> [số-phút] [low|high]
#   low  (mặc định): nhịp người dùng bình thường, nghỉ 5–20 s giữa các thao tác
#   high           : nhịp người dùng bận (admin chạy lệnh liên tục), nghỉ 1–5 s
#                    -> dùng để kiểm tra ngưỡng rule có báo nhầm khi traffic hợp lệ dày hơn
#
# Tài khoản lấy theo setup_victim.sh (user mồi test / admin HTTP Basic).
set -uo pipefail

TARGET="${1:-192.168.189.138}"
MINUTES="${2:-30}"
MODE="${3:-low}"

USER_NAME="test"
USER_PASS="Kh0ngDoan@Duoc"
HTTP_USER="admin"
HTTP_PASS="Kh0ngDoan@Duoc"

case "$MODE" in
    low)  MIN_SLEEP=5; MAX_SLEEP=20 ;;
    high) MIN_SLEEP=1; MAX_SLEEP=5 ;;
    *) echo "Mode phải là low hoặc high"; exit 1 ;;
esac

command -v curl    >/dev/null || { echo "Thiếu curl: sudo apt-get install -y curl"; exit 1; }
command -v sshpass >/dev/null || { echo "Thiếu sshpass: sudo apt-get install -y sshpass"; exit 1; }
command -v ssh     >/dev/null || { echo "Thiếu ssh: sudo apt-get install -y openssh-client"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$SCRIPT_DIR/benign_logs"
mkdir -p "$LOG_DIR"
CLIENT_IP="$(ip -4 route get "$TARGET" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
GT_FILE="$LOG_DIR/benign_$(date -u +%Y%m%dT%H%M%SZ).csv"
echo "start_utc,end_utc,label,client_ip,target_ip,activity,result" > "$GT_FILE"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)

now() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# Ghi một dòng ground-truth: record <activity> <lệnh...>
record() {
    local activity="$1"; shift
    local start end result
    start="$(now)"
    if "$@" >/dev/null 2>&1; then result="ok"; else result="fail"; fi
    end="$(now)"
    echo "$start,$end,benign,$CLIENT_IP,$TARGET,$activity,$result" >> "$GT_FILE"
    printf '%s  %-22s %s\n' "$start" "$activity" "$result"
}

# --- Các hành vi bình thường ---

# Mở một trang web: tải trang chính rồi vài tài nguyên (như trình duyệt)
browse() {
    curl -s -o /dev/null -m 5 "http://$TARGET/" || return 1
    for _ in $(seq $((RANDOM % 4 + 1))); do
        curl -s -o /dev/null -m 5 "http://$TARGET/?r=$RANDOM"
        sleep 0.$((RANDOM % 9 + 1))
    done
}
http_404()       { curl -s -o /dev/null -m 5 "http://$TARGET/khong-ton-tai-$RANDOM.html"; }
http_auth_ok()   { curl -sf -o /dev/null -m 5 -u "$HTTP_USER:$HTTP_PASS" "http://$TARGET/protected/"; }
# Người dùng gõ sai mật khẩu 1 lần rồi gõ lại đúng
http_auth_typo() {
    curl -s -o /dev/null -m 5 -u "$HTTP_USER:saimatkhau" "http://$TARGET/protected/"
    sleep 2
    http_auth_ok
}
ssh_cmd() {
    local cmds=("uptime" "ls -la" "df -h" "whoami" "cat /etc/os-release" "free -m")
    sshpass -p "$USER_PASS" ssh "${SSH_OPTS[@]}" "$USER_NAME@$TARGET" "${cmds[$((RANDOM % ${#cmds[@]}))]}"
}
ftp_list()  { curl -sf -m 10 --user "$USER_NAME:$USER_PASS" "ftp://$TARGET/"; }
ftp_typo() {
    curl -s -m 10 --user "$USER_NAME:saimatkhau" "ftp://$TARGET/"
    sleep 3
    ftp_list
}
ping_check() { ping -c 3 -W 2 "$TARGET"; }

# Trọng số: duyệt web nhiều nhất, gõ sai mật khẩu hiếm
ACTIONS=(browse browse browse browse http_404 http_auth_ok http_auth_ok ssh_cmd ssh_cmd ftp_list ping_check http_auth_typo ftp_typo)

echo "== Traffic benign -> $TARGET trong $MINUTES phút (mode=$MODE), client=$CLIENT_IP =="
echo "== Ground-truth: $GT_FILE =="

END_TS=$(( $(date +%s) + MINUTES * 60 ))
while [ "$(date +%s)" -lt "$END_TS" ]; do
    action="${ACTIONS[$((RANDOM % ${#ACTIONS[@]}))]}"
    record "$action" "$action"
    sleep $(( MIN_SLEEP + RANDOM % (MAX_SLEEP - MIN_SLEEP + 1) ))
done

echo
echo "Xong. Số thao tác: $(( $(wc -l < "$GT_FILE") - 1 )), ground-truth: $GT_FILE"
echo "Kiểm tra trên IDS: mọi alert có attacker_ip = $CLIENT_IP trong khoảng thời gian này là BÁO ĐỘNG GIẢ."
