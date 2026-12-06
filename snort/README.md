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
    ├── install_snort3.sh       # build & cài Snort 3 từ source (Ubuntu 22.04)
    ├── run_snort_live.sh       # chạy live trên interface (SPAN/mirror)
    ├── run_snort_pcap.sh       # chạy offline trên file pcap
    ├── gen_test_pcap.py        # sinh pcap tấn công để test (không cần scapy)
    ├── verify_snort.sh         # kiểm chứng config + rule, báo PASS/FAIL từng SID
    ├── test_attacks.sh         # sinh traffic tấn công thật (hping3/nmap) trên testbed
    ├── ship_to_es.py           # đẩy alert_json.txt lên Elasticsearch
    ├── install_runtime.sh      # cài shipper ra /opt/hybrid-ids (tách khỏi source)
    └── ids-shipper.service     # systemd unit mẫu cho shipper
```

## Nguyên tắc source và runtime

Thư mục `tlcn/snort/` chỉ chứa source (để push GitHub). Khi chạy:

- Snort dùng config/rules ở `/usr/local/etc/snort/`, ghi log ở `/var/log/snort/`.
- Shipper được cài sang `/opt/hybrid-ids/`, chạy dưới systemd (`ids-shipper`).
- Elasticsearch dữ liệu ở `/var/lib/elasticsearch`.

Vì runtime là **bản copy**, sửa code trong repo không tự cập nhật. Khi cập nhật:

```bash
sudo bash scripts/install_runtime.sh   # copy lại sang /opt
sudo systemctl restart ids-shipper
```

## 1. Cài đặt Snort

```bash
cd snort
./scripts/install_snort3.sh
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
                          | Router  |
                          |   R3    |
                          +--+---+--+
                    e0/0     |   |    e0/2
                  +----------+   +----------+
                  |                          |
            +-----+------+            +------+------+
            |  IDS       |  .138      |  Victim     |  .161
            | Snort + AI |            | (bị tấn công)|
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

Một số điểm khác Snort 2 cần lưu ý khi viết rule:
- `threshold` bị bỏ → dùng `detection_filter:track by_src|by_dst,count N,seconds M;`
- `flags`: `flags:S` = chỉ SYN; NULL scan = `flags:0`; modifier `*`/`+`/`!` đứng đầu.
- `nocase` phải gắn bằng dấu phẩy vào content: `content:"530", nocase;`
- Sticky buffer đứng trước content: `http_method; content:"POST";`
- `port_scan`: dùng `protos`, `scan_types`, `alert_all` (không có `sense_level`).

## 5. Chạy và kiểm chứng

### Kiểm chứng tự động
```bash
./scripts/verify_snort.sh
```
Sinh pcap tấn công (DDoS/scan/brute force, có cả phiên TCP đầy đủ), nạp config, chạy
Snort, báo PASS/FAIL từng SID. Kết quả: **15/15 rule PASS**.

### Chạy live trên cổng SPAN
```bash
ip -br link                          # tìm tên card nối Et0/3, ví dụ ens4
sudo tcpdump -ni ens4 -c 20          # xác nhận có traffic .139 <-> .161
sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none
```
Nên có `-k none` (bỏ kiểm tra checksum) vì traffic qua mirror hay bị lỗi checksum do
offload → tránh bị bỏ gói. Muốn chạy nền thì thêm `-D`; dừng bằng
`sudo snort -c /usr/local/etc/snort/snort.lua --dirty-pig`.

### Replay pcap
```bash
./scripts/run_snort_pcap.sh capture.pcap
# hoặc
snort -c /usr/local/etc/snort/snort.lua -r file.pcap -l /tmp/snortlog -k none
```

### Xem cảnh báo
```bash
tail -f /var/log/snort/alert_fast.txt     # dạng dễ đọc
tail -f /var/log/snort/alert_json.txt     # dạng JSON
```

### Sinh tấn công thật để test (tuỳ chọn)
```bash
sudo apt-get install -y hping3 nmap hydra
sudo ./scripts/test_attacks.sh 192.168.189.161   # chạy trên máy Hacker
```

## 6. Tuning (giảm báo động giả)

Các ngưỡng `detection_filter` (count/seconds) trong rules là giá trị khởi tạo, phải
hiệu chỉnh dựa trên traffic bình thường (Nội dung 1):
1. Thu traffic benign trong testbed.
2. Replay qua Snort, xem `alert_fast.txt`.
3. Tăng `count`/`seconds` cho rule gây false positive tới khi hết alert trên benign.

Suppress tạm trong `snort.lua` nếu cần:
```lua
suppress = { { gid = 1, sid = 1000004 } }  -- ví dụ tắt 1 rule
```

## 7. Elasticsearch

### 7.1 Cài Elasticsearch (Ubuntu 22.04)

```bash
# thêm repo chính thức
sudo apt-get install -y apt-transport-https ca-certificates curl gnupg
curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch \
  | sudo gpg --dearmor -o /usr/share/keyrings/elastic.gpg
echo "deb [signed-by=/usr/share/keyrings/elastic.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt-get update
sudo apt-get install -y elasticsearch

# bắt buộc khi chạy single-node với network.host khác localhost
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf

# config cho lab (tắt security; giữ path.data/path.logs)
sudo tee /etc/elasticsearch/elasticsearch.yml >/dev/null <<'EOF'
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

# heap 1GB (giảm nếu VM ít RAM)
echo -e "-Xms1g\n-Xmx1g" | sudo tee /etc/elasticsearch/jvm.options.d/heap.options

sudo mkdir -p /var/lib/elasticsearch /var/log/elasticsearch
sudo chown -R elasticsearch:elasticsearch /var/lib/elasticsearch /var/log/elasticsearch
sudo systemctl daemon-reload
sudo systemctl enable --now elasticsearch

curl -s http://localhost:9200     # kỳ vọng có "You Know, for Search"
```

Lỗi hay gặp: `max virtual memory areas ... too low` (chạy bước `sysctl`);
`Duplicate field 'xpack.security.enabled'` (config có key trùng, ghi đè lại);
`Unable to create logs dir` (thiếu `path.data`/`path.logs`).

### 7.2 Định dạng alert và shipper

Mỗi dòng trong `alert_json.txt` là 1 document. Shipper làm giàu thêm `@timestamp`
(lúc ingest, vì timestamp Snort thiếu năm), `source=snort`, `host`, `category`
(tra `config/category_map.json`), 5-tuple phẳng, rồi ghi vào index
`ids-alerts-YYYY.MM.DD`.

`scripts/ship_to_es.py` chỉ dùng thư viện chuẩn Python (không cần `requests`):

```bash
# cài index template (1 lần)
python3 scripts/ship_to_es.py --setup --es-url http://localhost:9200

# đẩy toàn bộ file hiện có (backfill/test)
python3 scripts/ship_to_es.py --file /var/log/snort/alert_json.txt --es-url http://localhost:9200

# tail liên tục (alert mới tự đẩy)
python3 scripts/ship_to_es.py --follow --es-url http://localhost:9200

# tuỳ chọn: đọc từ đầu rồi theo dõi, dedupe 30s, ES có auth/TLS
python3 scripts/ship_to_es.py --follow --from-start --dedupe-window 30 \
        --es-url https://localhost:9200 --username elastic --password '***' --insecure

# xem trước document (không gửi)
python3 scripts/ship_to_es.py --file /var/log/snort/alert_json.txt --dry-run
```

Kiểm tra dữ liệu:
```bash
curl -s "http://localhost:9200/_cat/indices?v"
curl -s "http://localhost:9200/ids-alerts-*/_count?pretty"
curl -s "http://localhost:9200/ids-alerts-*/_search?pretty&size=1"
```

### 7.3 Chạy shipper như service (tự đẩy, không gõ lệnh lại)

```bash
sudo bash scripts/install_runtime.sh      # copy shipper sang /opt/hybrid-ids + cài unit
sudo systemctl enable --now ids-shipper
systemctl status ids-shipper --no-pager
sudo journalctl -u ids-shipper -f
```

Service tail `/var/log/snort/alert_json.txt` bằng bản `/opt/hybrid-ids/scripts/ship_to_es.py`.
`--follow` bắt đầu từ cuối file (chỉ alert mới); alert cũ đẩy 1 lần bằng `--file`.
File `/var/log/snort/alert_json.txt` thuộc user `snort` quyền 600 nên service chạy
`root` để đọc được.

### 7.4 Kết quả đã kiểm chứng

- Snort nạp **687 rule** (15 custom + 672 built-in), bắt **475 alert** trên pcap test.
- Shipper đẩy **475/475 document** vào `ids-alerts-2026.12.06`, lỗi 0.
- Verify service: append 1 alert mới → `_count` tăng tức thì, document có đủ 5-tuple +
  `category` → service tự đẩy hoạt động đúng.

## 8. Luồng tổng thể

```
switch mirror (Et0/3) -> máy IDS
  Snort 3            -> /var/log/snort/alert_json.txt -> ship_to_es.py -> Elasticsearch
  tcpdump + CICFlowMeter + model ML -> alert ML -> Elasticsearch
  Elasticsearch -> worker đối chiếu (5-tuple + thời gian) -> Kibana
```
