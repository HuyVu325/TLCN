# Snort 3 — Nhánh Signature-based của Hybrid IDS

Phần này cài đặt, cấu hình và vận hành nhánh phát hiện theo dấu hiệu (signature-based)
dùng **Snort 3**, tập trung vào 3 nhóm tấn công: **DDoS/DoS**, **Port Scanning**,
**Brute Force**. Alert được xuất ra JSON để module Alert Correlation đẩy vào Elasticsearch.

## Cấu trúc thư mục

```
snort/
├── config/
│   ├── snort.lua              # cấu hình Snort 3 (inspectors + output JSON)
│   └── category_map.json      # ánh xạ SID/classtype -> category (cho Correlation)
├── rules/
│   ├── local.rules            # entry point, include 3 file rules bên dưới
│   ├── ddos.rules             # SID 1000001 - 1000999 (6 rule)
│   ├── portscan.rules         # SID 1001001 - 1001999 (2 rule bổ trợ)
│   └── brute_force.rules      # SID 1002001 - 1002999 (7 rule)
├── scripts/
│   ├── install_snort3.sh      # build & cài Snort 3 từ source (Ubuntu 22.04)
│   ├── run_snort_live.sh      # chạy live trên interface (SPAN/mirror)
│   ├── run_snort_pcap.sh      # chạy offline trên file pcap
│   ├── gen_test_pcap.py       # sinh pcap tấn công để test (không cần scapy)
│   ├── verify_snort.sh        # kiểm chứng: nạp config + chạy thử + báo PASS/FAIL
│   └── test_attacks.sh        # sinh traffic tấn công thật (hping3/nmap) trên testbed
└── logs/                      # (rỗng, dành cho log phát triển)
```

## 1. Cài đặt

```bash
cd snort
./scripts/install_snort3.sh
```

Script build **libdaq** và **Snort 3** từ source, tạo user `snort`, cài cấu hình vào
`/usr/local/etc/snort/` và tạo thư mục log `/var/log/snort/`.

Vị trí sau khi cài:
- Binary: `/usr/local/bin/snort`
- Config: `/usr/local/etc/snort/snort.lua`
- Rules:  `/usr/local/etc/snort/rules/`
- Logs:   `/var/log/snort/`

Đã kiểm chứng trên **Snort 3.13.2.0** (Ubuntu 22.04).

## 2. Cấu hình (`config/snort.lua`)

| Phần | Vai trò |
|------|---------|
| `HOME_NET` / `EXTERNAL_NET` | Mạng nội bộ / bên ngoài (theo sơ đồ testbed) |
| `ips` | Bật `enable_builtin_rules` + include `local.rules` |
| `stream` / `stream_tcp` | Tái hợp luồng TCP (đặt `require_3whs=-1` để bắt midstream) |
| `normalizer.tcp` / `normalizer.ip4` | Chuẩn hóa gói tin (Snort 3.13 gộp chung module `normalizer`) |
| `http_inspect` | Chuẩn hóa & giải mã HTTP (cho sticky buffer `http_*`) |
| `appid` | Nhận diện dịch vụ/ứng dụng |
| `port_scan` | Inspector phát hiện quét cổng (cơ chế chính cho Port Scan) |
| `alert_fast` | Log cảnh báo dạng text dễ đọc |
| `alert_json` | Log cảnh báo JSON → nguồn cho Alert Correlation / Elasticsearch |

Cấu hình theo đúng khung chính thức: `include 'snort_defaults.lua'`,
`references`/`classifications = default_*`, `wizard = default_wizard`.
Riêng `RULE_PATH` được override thành đường dẫn tuyệt đối.

Lưu ý: `HOME_NET = '192.168.189.0/24'`, `EXTERNAL_NET = 'any'` (vì hacker cùng dải
/24 với victim — dùng `!$HOME_NET` sẽ loại luôn hacker). Khi mạng phân đoạn thật thì
đổi `EXTERNAL_NET = '!$HOME_NET'`.

## 2b. Sơ đồ testbed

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

### SPAN / mirror trên switch

Switch trong testbed cấu hình port mirroring để nhân bản traffic cho IDS:

```
monitor session 1 source interface Et0/2        ! cổng bị giám sát (nhân bản)
monitor session 1 destination interface Et0/3   ! cổng cắm máy IDS (nhận bản sao)
```

- Máy **IDS cắm vào Et0/3** → trên IDS, Snort nghe **card mạng nối tới Et0/3**.
- Mặc định mirror **cả 2 chiều** (rx+tx) → IDS thấy đủ request/response.
- Cổng Et0/3 thường **không gán IP**; máy IDS nên có card quản trị riêng (SSH) tách khỏi card capture.
- Nếu Et0/2 là cổng access của Victim → IDS thấy traffic ra/vào Victim (đủ để bắt tấn công nhắm Victim). Nếu Et0/2 là uplink → IDS thấy toàn bộ traffic qua link đó.
- Kiểm tra trước khi chạy Snort: `sudo tcpdump -ni <iface> -c 20` xem có thấy `.139 <-> .161` không.
- Nhánh ML dùng **cùng card capture** đó cho `tcpdump -w` ghi pcap xoay vòng; Snort và tcpdump có thể đọc song song cùng một interface mirror.

## 3. Rules và phân loại (category)

Mỗi rule custom được gắn `classtype` và `metadata:category <loại>` để alert mang
theo loại tấn công rõ ràng, phục vụ đối chiếu ở module Alert Correlation.

| Nhóm | `metadata:category` | `classtype` | Dải SID |
|------|---------------------|-------------|---------|
| DDoS/DoS | `ddos` | `attempted-dos` | 1000001 - 1000006 |
| Port Scan | `port-scan` | `attempted-recon` | 1001001, 1001003 |
| Brute Force | `brute-force` | `attempted-admin` | 1002001 - 1002007 |

### DDoS/DoS (6 rule)
SYN flood, RST flood, ICMP echo flood, UDP flood, DNS amplification, HTTP GET flood
(dùng `detection_filter` để phát hiện theo tốc độ).

### Port Scan (2 rule custom + inspector + built-in)
- Rule custom: FIN scan (`flags:F`), NULL scan (`flags:0`).
- Inspector `port_scan`: quét SYN/connect/ACK, quét nhiều cổng/nhiều host.
- XMAS scan: dùng built-in `(tcp) Nmap XMAS attack detected` (gid 116, sid 401).
- **Không** viết rule ACK scan riêng vì `flags:A` khớp mọi gói ACK thường → rất nhiều
  báo động giả; để `port_scan` inspector xử lý.

### Brute Force (7 rule)
SSH/RDP: rate-based (payload mã hóa). FTP/HTTP/Telnet: match trực tiếp dấu hiệu
login failure/attempt.

### Ghi chú cú pháp Snort 3 (khác Snort 2)
- `threshold` **bị bỏ** → dùng `detection_filter:track by_src|by_dst,count N,seconds M;`
- `flags`: `flags:S` = chỉ SYN; NULL scan = `flags:0`; modifier `*`/`+`/`!` đứng đầu.
- `nocase` phải gắn bằng dấu phẩy vào content: `content:"530", nocase;`
- Sticky buffer đứng **trước** content: `http_method; content:"POST";`
- `port_scan`: dùng `protos`, `scan_types`, `alert_all` (không có `sense_level`).

## 4. Kiểm chứng (đã chạy thật)

```bash
./scripts/verify_snort.sh
```

Script sinh pcap tấn công (DDoS/scan/brute force có cả phiên TCP đầy đủ), nạp config,
chạy Snort và báo PASS/FAIL từng SID. Kết quả trên Snort 3.13.2: **15/15 rule PASS**.

Ngoài ra chạy tay:

```bash
# chạy live trên card capture nối tới cổng SPAN Et0/3 (xem tên: ip -br link)
sudo ./scripts/run_snort_live.sh eth1

# hoặc replay pcap
./scripts/run_snort_pcap.sh capture.pcap

# xem alert
tail -f /var/log/snort/alert_fast.txt
tail -f /var/log/snort/alert_json.txt
```

## 5. Testbed thật (tuỳ chọn)

```bash
sudo apt-get install -y hping3 nmap hydra
# chạy TRÊN máy Hacker (.139), tấn công Victim (.161)
sudo ./scripts/test_attacks.sh 192.168.189.161
```

## 6. Tuning (giảm báo động giả)

Các ngưỡng `detection_filter` (count/seconds) trong rules là giá trị khởi tạo,
**phải hiệu chỉnh** dựa trên traffic bình thường (Nội dung 1):
1. Thu traffic benign trong testbed.
2. Replay qua Snort, xem `alert_fast.txt`.
3. Tăng `count`/`seconds` cho rule gây false positive tới khi hết alert trên benign.

Có thể suppress tạm trong `snort.lua`:
```lua
suppress = { { gid = 1, sid = 1000004 } }  -- ví dụ tắt 1 rule
```

## 7. Kết nối với Elasticsearch

`alert_json` ghi ra `/var/log/snort/alert_json.txt` (mỗi dòng 1 document JSON) với
các trường phục vụ đối chiếu:

```json
{"timestamp":"11/15-00:13:20.000000","proto":"TCP","src_addr":"192.168.189.139",
 "src_port":40100,"dst_addr":"192.168.189.161","dst_port":80,
 "src_ap":"192.168.189.139:40100","dst_ap":"192.168.189.161:80",
 "rule":"1:1000001:1","action":"allow","class":"Attempted Denial of Service",
 "sid":1000001,"gid":1,"rev":1,"priority":2,"msg":"[DDoS] TCP SYN flood","service":"unknown"}
```

Module Alert Correlation (Filebeat/Logstash hoặc forwarder Python) đọc file này, ánh xạ
`sid`/`class` → `category` bằng `config/category_map.json`, chuẩn hóa thành document
thống nhất với alert ML rồi ghi vào Elasticsearch. Khóa đối chiếu là 5-tuple
(`src_addr`, `src_port`, `dst_addr`, `dst_port`, `proto`) + cửa sổ thời gian.
