---------------------------------------------------------------------------
-- Snort 3 configuration - Hệ thống phát hiện xâm nhập Hybrid
-- Nhánh Signature-based: Snort 3 (DDoS/DoS, Port Scan, Brute Force)
--
-- Dựa trên khung snort.lua chính thức của snort3. Chỉ thay đổi phần
-- liên quan tới đồ án: biến mạng, vài inspector, rules và output JSON.
---------------------------------------------------------------------------

---------------------------------------------------------------------------
-- 1. Biến mạng (phải đặt TRƯỚC khi include snort_defaults.lua)
---------------------------------------------------------------------------
-- Sơ đồ testbed (theo ảnh kiến trúc):
--   Mạng   : 192.168.189.0/24   (router R3 ở giữa)
--   Hacker : 192.168.189.139    (qua Net cloud)
--   IDS    : 192.168.189.138    (máy chạy Snort + AI)
--   Victim : 192.168.189.161    (máy nạn nhân, tài sản cần bảo vệ)
--
-- LƯU Ý: hacker (.139) và victim (.161) CÙNG dải /24, nên đặt
-- EXTERNAL_NET = 'any' để rule "EXTERNAL_NET -> HOME_NET" vẫn bắt được
-- traffic tấn công. Khi mạng phân đoạn thật thì đổi về '!$HOME_NET'.
HOME_NET = '192.168.189.0/24'
EXTERNAL_NET = 'any'

-- Nạp các giá trị mặc định chính thức (biến, phân loại, wizard, ...)
include 'snort_defaults.lua'

-- Ghi đè đường dẫn rules tuyệt đối (mặc định '../rules' không phù hợp)
RULE_PATH = '/usr/local/etc/snort/rules'
default_variables.paths.RULE_PATH = RULE_PATH

---------------------------------------------------------------------------
-- 2. Inspectors
---------------------------------------------------------------------------
-- stream: tái hợp luồng TCP/IP/UDP/ICMP.
-- require_3whs = -1: theo dõi cả phiên TCP midstream (cần để bắt scan).
stream = { require_3whs = -1 }
stream_ip = {}
stream_icmp = {}
stream_tcp =
{
    policy = 'bsd',
    max_pdu = 16384,
    reassemble_async = true
}
stream_udp = {}
stream_user = {}
stream_file = {}

-- Chuẩn hóa gói tin (Snort 3.13: normalizer.tcp / normalizer.ip4)
normalizer =
{
    tcp = { ips = true },
    ip4 = {}
}

-- Bộ giải mã / chuẩn hóa giao thức ứng dụng
http_inspect =
{
    request_depth = -1,
    response_depth = -1,
    unzip = true
}
http2_inspect = {}

dns = {}
ssl = {}
ssh = {}
ftp_server = default_ftp_server
ftp_client = {}
ftp_data = {}
telnet = {}
sip = {}
rpc_decode = {}

-- Nhận diện dịch vụ/ứng dụng (nuôi trường "service"/"app_id" trong alert)
appid = {}

-- Phát hiện quét cổng (cơ chế chính cho nhóm Port Scan)
port_scan =
{
    watch_ip = '192.168.189.0/24',
    protos = 'all',
    scan_types = 'all',
    include_midstream = false,
    alert_all = false,
    memcap = 10485760
}

---------------------------------------------------------------------------
-- 3. Bindings (gán inspector theo service)
---------------------------------------------------------------------------
wizard = default_wizard

binder =
{
    { when = { proto = 'udp', ports = '53', role = 'server' }, use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '53', role = 'server' }, use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '111', role = 'server' }, use = { type = 'rpc_decode' } },
    { when = { service = 'dns' },       use = { type = 'dns' } },
    { when = { service = 'ftp' },       use = { type = 'ftp_server' } },
    { when = { service = 'ftp-data' },  use = { type = 'ftp_data' } },
    { when = { service = 'http' },      use = { type = 'http_inspect' } },
    { when = { service = 'http2' },     use = { type = 'http2_inspect' } },
    { when = { service = 'ssh' },       use = { type = 'ssh' } },
    { when = { service = 'sip' },       use = { type = 'sip' } },
    { when = { service = 'ssl' },       use = { type = 'ssl' } },
    { when = { service = 'sunrpc' },    use = { type = 'rpc_decode' } },
    { when = { service = 'telnet' },    use = { type = 'telnet' } },
    { use = { type = 'wizard' } }
}

---------------------------------------------------------------------------
-- 4. Detection engine
---------------------------------------------------------------------------
references = default_references
classifications = default_classifications

ips =
{
    -- bật alert của decoder/inspector (gói tin lỗi, ...)
    enable_builtin_rules = true,

    variables = default_variables,
    rules = [[
        include $RULE_PATH/local.rules
    ]]
}

---------------------------------------------------------------------------
-- 5. Event queue
---------------------------------------------------------------------------
event_queue =
{
    max_queue = 8
}

---------------------------------------------------------------------------
-- 5b. Giới hạn số cảnh báo (chống ngập log khi flood/quét cổng)
-- detection_filter chỉ để bắt đầu báo; event_filter mới là cái giới hạn log.
-- Mỗi sid: tối đa 1 cảnh báo / 60s cho mỗi đích (theo dõi by_dst).
---------------------------------------------------------------------------
event_filter =
{
    -- rule custom (gid 1): mỗi loại tối đa 1 cảnh báo / 60s
    { gid = 1, sid = 1000001, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1000002, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1000003, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1000004, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1000005, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1000006, type = 'limit', track = 'by_src', count = 1, seconds = 60 },
    { gid = 1, sid = 1001001, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1001003, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    -- built-in GIỮ LẠI: XMAS (bộ bắt XMAS duy nhất) + inspector port_scan
    { gid = 116, sid = 401, type = 'limit', track = 'by_src', count = 1, seconds = 60 },  -- Nmap XMAS -> port-scan
    { gid = 122, sid = 1,   type = 'limit', track = 'by_src', count = 1, seconds = 60 },  -- port_scan inspector
}

-- Chặn các alert decoder/preprocessor (gid 116/119/129) chỉ là "tạp" do công cụ tấn
-- công tạo gói dị thường, KHÔNG phải chữ ký tấn công. 3 nhóm đã được bắt đủ bởi rule
-- custom (gid 1) + XMAS (116:401) + inspector port_scan (gid 122).
suppress =
{
    { gid = 116, sid = 6 },    -- IPv4 datagram length > captured length
    { gid = 116, sid = 180 },  -- geneve: insufficient room
    { gid = 116, sid = 408 },  -- IPv4 from 'current net' source
    { gid = 116, sid = 414 },  -- IPv4 to broadcast dest
    { gid = 116, sid = 422 },  -- TCP PDU missing ack
    { gid = 116, sid = 423 },  -- TCP no SYN/ACK/RST (đã có FIN/NULL/XMAS)
    { gid = 116, sid = 434 },  -- ICMP ping Nmap (ICMP flood đã có rule 1000003)
    { gid = 116, sid = 446 },  -- TCP port 0 traffic
    { gid = 116, sid = 447 },  -- UDP port 0 traffic
    { gid = 119, sid = 260 },  -- http_inspect: body truncated
    { gid = 129, sid = 1 },    -- stream_tcp: SYN on established
    { gid = 129, sid = 3 },    -- stream_tcp: data on stream not accepting
    { gid = 129, sid = 15 },   -- stream_tcp: reset outside window
}

---------------------------------------------------------------------------
-- 6. Outputs / alerting
---------------------------------------------------------------------------
-- Log cảnh báo dạng text dễ đọc
alert_fast =
{
    file = true
}

-- Log cảnh báo dạng JSON -> nguồn cho Alert Correlation / Elasticsearch.
-- 'seconds' = epoch (dùng làm @timestamp cho đối chiếu theo thời gian);
-- 'class' = classtype.
alert_json =
{
    file = true,
    limit = 0,
    fields = 'timestamp seconds flowstart_time pkt_num proto pkt_gen pkt_len dir src_addr src_port dst_addr dst_port src_ap dst_ap rule action class sid gid rev priority msg service app_id'
}
