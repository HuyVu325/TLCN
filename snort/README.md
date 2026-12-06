# Snort 3 — Nhánh Signature-based của Hybrid IDS

Đây là nhánh phát hiện theo dấu hiệu (signature-based) của đồ án, dùng **Snort 3** để
bắt 3 nhóm tấn công: **DDoS/DoS**, **Port Scanning**, **Brute Force**. Snort ghi cảnh
báo ra JSON, một shipper đẩy cảnh báo lên **Elasticsearch** để module Alert Correlation
đối chiếu với nhánh Machine Learning.

Trạng thái hiện tại: đã chạy thật và kiểm chứng end-to-end — Snort → `alert_json.txt`
→ shipper → Elasticsearch (index `ids-alerts-YYYY.MM.DD`).
Môi trường kiểm chứng: **Snort 3.13.2.0**, **Elasticsearch 8.19.26**, Ubuntu 22.04.

## Cấu trúc thư mục

```
snort/
├── config/
│   ├── snort.lua               # cấu hình Snort 3 (inspectors + output JSON)
│   ├── category_map.json       # ánh xạ SID/classtype -> category (cho Correlation)
│   └── es_index_template.json  # index template/mapping cho Elasticsearch
├── rules/
│   ├── local.rules             # entry point, include 3 file rules bên dưới
│   ├── ddos.rules              # SID 1000001 - 1000006 (6 rule)
│   ├── portscan.rules          # SID 1001001, 1001003 (2 rule bổ trợ)
│   └── brute_force.rules       # SID 1002001 - 1002007 (7 rule)
└── scripts/
    ├── setup.sh                # cài trọn gói trên IDS (Snort + Elasticsearch + shipper)
    ├── setup_victim.sh         # bật dịch vụ FTP/HTTP/Telnet/RDP trên máy VICTIM
    ├── test_attacks.sh         # sinh traffic tấn công thật trên máy HACKER (hping3/nmap/hydra)
    ├── reset_demo.sh           # dọn dữ liệu ES + log cũ trước demo
    ├── wordlists/
    │   └── small.txt           # wordlist cho hydra (brute force demo)
    ├── ship_to_es.py           # đẩy alert_json.txt lên Elasticsearch
    └── ids-shipper.service     # systemd unit mẫu cho shipper
```

Mỗi script chạy trên một máy khác nhau: `setup.sh` (IDS), `setup_victim.sh` (Victim),
`test_attacks.sh` (Hacker).

## 1. Cài đặt Snort

**Cài đặt** một lệnh cài hết Snort + Elasticsearch + shipper:
```bash
cd snort
sudo bash scripts/setup.sh
```
Lưu ý: tổng có thể 20–40 phút.

**Hoặc chỉ cài Snort** (nếu đã có Elasticsearch riêng):
```bash
cd snort
sudo bash scripts/setup.sh --snort
```

Script build **libdaq** + **Snort 3** từ source, tạo user `snort`, copy config/rules vào
`/usr/local/etc/snort/`, tạo thư mục log `/var/log/snort/`. Build mất khoảng 15–30 phút.

Vị trí sau khi cài:

- Binary: `/usr/local/bin/snort`
- Config: `/usr/local/etc/snort/snort.lua`
- Rules:  `/usr/local/etc/snort/rules/`
- Logs:   `/var/log/snort/`

Kiểm tra: `snort -V`.

## 2. Cấu hình (`config/snort.lua`)

| Phần | Vai trò |
|------|---------|
| `HOME_NET` / `EXTERNAL_NET` | Mạng nội bộ / bên ngoài (theo sơ đồ testbed) |
| `ips` | Bật `enable_builtin_rules` + include `local.rules` |
| `stream` / `stream_tcp` | Tái hợp luồng TCP (`require_3whs=-1` để bắt midstream) |
| `normalizer.tcp` / `normalizer.ip4` | Chuẩn hóa gói tin (Snort 3.13 gộp chung module `normalizer`) |
| `http_inspect` | Chuẩn hóa & giải mã HTTP (cho sticky buffer `http_*`) |
| `appid` | Nhận diện dịch vụ/ứng dụng |
| `port_scan` | Inspector phát hiện quét cổng (cơ chế chính cho Port Scan) |
| `alert_fast` | Log cảnh báo dạng text dễ đọc |
| `alert_json` | Log cảnh báo JSON → nguồn cho shipper/Elasticsearch |

Config theo đúng khung chính thức của Snort 3: `include 'snort_defaults.lua'`,
`references`/`classifications = default_*`, `wizard = default_wizard`; riêng
`RULE_PATH` override thành đường dẫn tuyệt đối.

Phần cần chỉnh theo testbed là biến mạng:

```lua
HOME_NET = '192.168.189.0/24'
EXTERNAL_NET = 'any'
```

Trong testbed hiện tại hacker và victim cùng dải /24 nên để `EXTERNAL_NET = 'any'`
(nếu dùng `!$HOME_NET` sẽ loại luôn hacker và rule không khớp). Khi triển khai mạng
phân đoạn thật thì đổi thành `EXTERNAL_NET = '!$HOME_NET'`.

## 3. Testbed và SPAN

```
                       +----------------+
                       |  Hacker        |  192.168.189.139
                       |  (.139)        |
                       +-------+--------+
                               | e0
                          +----+----+
                          |  Net    |  (cloud)
                          +----+----+
                               | e1/1
                          +----+----+
                          | Switch  |
                          |   R3    |
                          +--+---+--+
                    e0/0     |   |    e0/2
                  +----------+   +----------+
                  |                          |
            +-----+------+            +------+------+
            |  IDS       |  .138      |  Victim     |  .161
            | Snort + AI |            |(bị tấn công)|
            +------------+            +-------------+
                  Mạng: 192.168.189.0/24
```

| Máy | IP | Vai trò |
|-----|----|---------|
| Hacker | 192.168.189.139 | Sinh traffic tấn công |
| IDS | 192.168.189.138 | Chạy Snort + mô hình AI |
| Victim | 192.168.189.161 | Máy nạn nhân, tài sản cần bảo vệ |

Switch cấu hình port mirroring để nhân bản traffic cho IDS:

```
monitor session 1 source interface Et0/2        ! cổng bị giám sát (nhân bản)
monitor session 1 destination interface Et0/3   ! cổng cắm máy IDS (nhận bản sao)
```

- Máy IDS cắm vào Et0/3 → trên IDS, Snort nghe card mạng nối tới Et0/3.
- Mirror mặc định cả 2 chiều (rx+tx) → IDS thấy đủ request/response.
- Cổng Et0/3 thường không gán IP; máy IDS nên có card quản trị riêng (SSH) tách khỏi card capture.
- Kiểm tra trước khi chạy: `sudo tcpdump -ni <iface> -c 20` xem có thấy `.139 <-> .161`.
- Nhánh ML dùng cùng card capture đó cho `tcpdump -w` ghi pcap xoay vòng; Snort và tcpdump đọc song song được.

## 4. Rules và phân loại (category)

Mỗi rule custom được gắn `classtype` và `metadata:category <loại>` để alert mang theo
loại tấn công rõ ràng, phục vụ đối chiếu ở module Alert Correlation.

| Nhóm | `metadata:category` | `classtype` | Dải SID |
|------|---------------------|-------------|---------|
| DDoS/DoS | `ddos` | `attempted-dos` | 1000001 - 1000006 |
| Port Scan | `port-scan` | `attempted-recon` | 1001001, 1001003 |
| Brute Force | `brute-force` | `attempted-admin` | 1002001 - 1002007 |

**DDoS/DoS (6 rule):** SYN flood, RST flood, ICMP echo flood, UDP flood, DNS
amplification, HTTP GET flood. Dùng `detection_filter` để phát hiện theo tốc độ.

**Port Scan (2 rule custom + inspector + built-in):**
- Rule custom: FIN scan (`flags:F`), NULL scan (`flags:0`).
- Inspector `port_scan`: quét SYN/connect/ACK, quét nhiều cổng/nhiều host.
- XMAS scan: dùng built-in `(tcp) Nmap XMAS attack detected` (gid 116, sid 401).
- Không viết rule ACK scan riêng vì `flags:A` khớp mọi gói ACK thường → báo động giả cao; để inspector xử lý.

**Brute Force (7 rule):** SSH/RDP dùng rate-based (payload mã hóa); FTP/HTTP/Telnet
match trực tiếp dấu hiệu login failure/attempt.

Hiện mới `include $RULE_PATH/local.rules` (15 rule custom + built-in). Có thể tải thêm
**Snort Community / ET Open** rules để tăng độ phủ (không bắt buộc cho phạm vi 3 nhóm).

**Giới hạn log built-in (gid 116).** Khi flood/scan, các alert decoder built-in của
Snort (ICMP ping Nmap 116:434, XMAS 116:401, TCP no-flag 116:423, PDU missing-ack
116:422) sinh ra *mỗi gói một alert* → ngập dữ liệu (demo đầu tiên: ~90k/91k alert là
loại này). Đã xử lý trong `snort.lua`:
- `event_filter` (type `limit`): mỗi sid chỉ 1 alert/60s — áp cho cả rule custom (ddos,
  port-scan) và các built-in 116:434 / 116:401 / 116:423.
- `suppress`: tắt hẳn 116:422 (không đặc trưng tấn công nào, đã có rule riêng bao phủ).
- `category_map.json` map 116:434 và 116:401 → `port-scan`; gid 122 (inspector
  `port_scan`) → `port-scan`.

**Hạn chế đã biết (nêu trong báo cáo):**
- SYN flood đặt ngưỡng 2000/5s để không lẫn với `nmap -sS` (~1024 gói). Nếu quét nhiều
  cổng hơn (`nmap -p-`, `-T5`) hoặc Victim bật firewall (nmap gửi lại gói) thì vẫn có
  thể lẫn — xử lý ở Correlation (có alert gid 122 cùng cặp src→dst thì gán lại
  category `port-scan`).
- Rule SSH SYN (5 lần/60s) có thể báo nhầm với Ansible / git-over-SSH / scp.
- `detection_filter` chỉ để bắt đầu báo; chống ngập log dùng `event_filter` / `suppress`.

## 5. Chạy

### Kiểm tra cấu hình

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -T
```
Kỳ vọng: `Snort successfully validated the configuration (with 0 warnings)`.

### Chạy live trên cổng SPAN
```bash
sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none
```
Nên có `-k none` (bỏ kiểm tra checksum) vì traffic qua mirror hay bị lỗi checksum do
offload → tránh bị bỏ gói. Muốn chạy nền thì thêm `-D`; dừng bằng
`sudo pkill -INT -x snort`.

### Xem cảnh báo
```bash
sudo tail -f /var/log/snort/alert_fast.txt     # dạng dễ đọc
sudo tail -f /var/log/snort/alert_json.txt     # dạng JSON
```

### Sinh tấn công thật để test

Để phủ **đủ 15 rule**, bật dịch vụ trên Victim trước, rồi tấn công từ Hacker:

```bash
# Trên VICTIM (.161): bật FTP/HTTP/Telnet/RDP + tạo user mồi
sudo bash scripts/setup_victim.sh

# Trên HACKER (.139): tấn công toàn bộ (flood + quét cổng + brute force dịch vụ)
sudo apt-get install -y hping3 nmap hydra apache2-utils
sudo bash scripts/test_attacks.sh 192.168.189.161

# Demo xong, tắt dịch vụ trên Victim (chúng là bề mặt tấn công thật)
sudo bash scripts/setup_victim.sh --down
```

`test_attacks.sh` chạy 13 bước: SYN/RST/ICMP/UDP/DNS/HTTP-GET flood → quét cổng
(SYN/FIN/XMAS/NULL) → brute force SSH/FTP/HTTP(401+POST)/Telnet/RDP. User mồi `test`
có mật khẩu **không nằm trong wordlist** nên hydra luôn thất bại (chỉ sinh alert).

## 6. Elasticsearch

### 6.1 Cài Elasticsearch

```bash
sudo bash scripts/setup.sh --es
```

Script (hàm `install_es`) sẽ: thêm repo Elastic 8.x, cài `elasticsearch`, đặt
`vm.max_map_count=262144`, ghi `/etc/elasticsearch/elasticsearch.yml` cho lab
(single-node, `cluster.name: hybrid-ids`, tắt security, port 9200), đặt heap 1GB
(`/etc/elasticsearch/jvm.options.d/heap.options` — giảm nếu VM ít RAM), rồi bật service.

Kiểm tra:
```bash
curl -s http://localhost:9200     # kỳ vọng có "You Know, for Search"
```

Lỗi hay gặp: `max virtual memory areas ... too low` (chạy lại `sudo sysctl -w vm.max_map_count=262144`);
`Duplicate field 'xpack.security.enabled'` (`elasticsearch.yml` có key trùng — chạy lại `setup.sh --es` để ghi đè);
`Unable to create logs dir` (thiếu `path.data`/`path.logs`).

> **Bảo mật:** cấu hình do `setup.sh` ghi ra tắt security và `network.host: 0.0.0.0` — chỉ dùng trong
> lab. Với mạng thật, nên bind ES vào `localhost` (hoặc card quản trị) để máy Hacker
> không thể gọi `DELETE` xoá dấu vết, hoặc bật security + auth.

### 6.2 Định dạng alert và shipper

Mỗi dòng trong `alert_json.txt` là 1 document. Shipper làm giàu thêm `@timestamp`
(lấy từ trường `seconds` = thời điểm sự kiện, đúng cho đối chiếu theo thời gian),
`source=snort`, `host`, `category`
(tra `config/category_map.json`), 5-tuple phẳng, rồi ghi vào index
`ids-alerts-YYYY.MM.DD`.

`scripts/ship_to_es.py` chỉ dùng thư viện chuẩn Python (không cần `requests`). Chỉ cần
tạo mapping **một lần**:

```bash
python3 scripts/ship_to_es.py --setup --es-url http://localhost:9200
```

Việc đẩy alert tự động do service `ids-shipper`.

Kiểm tra dữ liệu:
```bash
curl -s "http://localhost:9200/_cat/indices?v"
curl -s "http://localhost:9200/ids-alerts-*/_count?pretty"
curl -s "http://localhost:9200/ids-alerts-*/_search?pretty&size=1"
```

### 6.3 Chạy shipper như service

```bash
sudo bash scripts/setup.sh --runtime         # cài shipper thành systemd service
sudo systemctl enable --now ids-shipper
systemctl status ids-shipper --no-pager
sudo journalctl -u ids-shipper -f
```

Service tail `/var/log/snort/alert_json.txt` và tự đẩy alert mới lên Elasticsearch.
File này thuộc user `snort` quyền 600 nên service chạy `root` để đọc được.

## 7. Demo

### 7.1 Dọn dữ liệu cũ (trên IDS)

```bash
cd ~/tlcn/snort
sudo bash scripts/reset_demo.sh
```

Script **chỉ dọn**: dừng Snort live cũ (nếu có), xoá index `ids-alerts-*`, xoá
log alert cũ, và đảm bảo `ids-shipper` đang chạy. Snort do bạn tự chạy ở bước sau.

### 7.2 Chạy Snort live + tấn công từ máy Hacker

Trên **IDS (.138)** — chạy Snort LIVE để bắt traffic từ cổng SPAN, ghi alert vào
`/var/log/snort`:

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none
```

- `-i ens4`: card capture nối Et0/3 (xem tên bằng `ip -br link`).
- `-l /var/log/snort`: thư mục ghi alert — **đúng thư mục shipper đang tail**.
- `-k none`: bỏ kiểm tra checksum.
- Muốn chạy nền thêm `-D`.

Trên **Victim (.161)** — bật dịch vụ để phủ các rule FTP/HTTP/Telnet/RDP (1 lần):

```bash
sudo bash scripts/setup_victim.sh
```

Trên **Hacker (.139)** — sinh tấn công thật (flood → quét cổng → brute force dịch vụ):

```bash
sudo bash scripts/test_attacks.sh 192.168.189.161
```

Alert ghi vào `/var/log/snort/alert_json.txt`, shipper tự đẩy lên ES. Xem alert thô:
```bash
sudo tail -f /var/log/snort/alert_fast.txt
```

Demo xong, tắt dịch vụ trên Victim: `sudo bash scripts/setup_victim.sh --down`.

### 7.3 Đẩy alert lên Elasticsearch (tự động)

`ids-shipper` đẩy alert lên ES tự động; chỉ cần tạo mapping một lần:
```bash
python3 scripts/ship_to_es.py --setup --es-url http://localhost:9200
```
Theo dõi nó đẩy realtime:
```bash
sudo journalctl -u ids-shipper -f        # thấy các dòng [ok] index N document
```

### 7.4 Kiểm tra kết quả trên Elasticsearch

```bash
curl -s "http://localhost:9200/ids-alerts-*/_count?pretty"
curl -s "http://localhost:9200/ids-alerts-*/_search?pretty&size=3"
curl -s "http://localhost:9200/ids-alerts-*/_search" -H 'Content-Type: application/json' -d '
{"size":0,"aggs":{"theo_nhom":{"terms":{"field":"category"}}}}' | python3 -m json.tool

# đếm theo từng rule (sid) — kiểm tra đủ 15 rule đã báo
curl -s "http://localhost:9200/ids-alerts-*/_search" -H 'Content-Type: application/json' -d '
{"size":0,"aggs":{"theo_sid":{"terms":{"field":"sid","size":30}}}}' | python3 -m json.tool
```

Kết quả mong đợi: thấy 3 nhóm `ddos` / `port-scan` / `brute-force`, hầu như không còn
`unknown` (chỉ vài alert nền), mỗi document có đủ 5-tuple + `category`. Nếu có Kibana,
mở `http://<ip-ids>:5601` xem dashboard.

## 8. Luồng tổng thể

```
switch mirror (Et0/3) -> máy IDS
  Snort 3            -> /var/log/snort/alert_json.txt -> ship_to_es.py (ids-shipper) -> Elasticsearch
  tcpdump + CICFlowMeter + model ML -> alert ML -> Elasticsearch
  Elasticsearch -> worker đối chiếu (5-tuple + thời gian) -> Kibana
```
