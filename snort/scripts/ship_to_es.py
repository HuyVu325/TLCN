#!/usr/bin/env python3
"""Đẩy alert Snort (alert_json.txt) lên Elasticsearch.

Chức năng:
  - Đọc 1 lần (--file) hoặc tail liên tục (--follow [--from-start]).
  - Làm giàu mỗi alert: @timestamp lấy từ trường `seconds` (thời điểm sự kiện, kèm
    micro giây), source=snort, host, category (tra theo sid / gid:sid / gid / class).
  - Bulk index vào index ids-alerts-YYYY.MM.DD qua Elasticsearch _bulk API.
  - --setup: cài index template (mapping) rồi thoát.
  - --dry-run: chỉ in document đã làm giàu, KHÔNG gửi.

Chỉ dùng thư viện chuẩn (urllib) — không cần cài requests.

Ví dụ:
  # cài template (1 lần)
  python3 ship_to_es.py --setup --es-url http://localhost:9200
  # đẩy toàn bộ file hiện có
  python3 ship_to_es.py --file /var/log/snort/alert_json.txt
  # tail liên tục (bắt đầu từ cuối file)
  python3 ship_to_es.py --follow
  # tail từ đầu file rồi theo dõi tiếp
  python3 ship_to_es.py --follow --from-start
"""
import argparse
import json
import os
import signal
import socket
import ssl
import sys
import time
import base64
import urllib.request
import urllib.error
from datetime import datetime, timezone

DEFAULT_FILE = "/var/log/snort/alert_json.txt"
DEFAULT_ES = "http://localhost:9200"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# Trong repo thư mục tên "Config"; khi cài (setup.sh) là /opt/hybrid-ids/config.
_CONFIG_DIR = next(
    (os.path.normpath(os.path.join(SCRIPT_DIR, "..", d)) for d in ("Config", "config")
     if os.path.isdir(os.path.join(SCRIPT_DIR, "..", d))),
    os.path.normpath(os.path.join(SCRIPT_DIR, "..", "config")),
)
DEFAULT_CATEGORY_MAP = os.path.join(_CONFIG_DIR, "category_map.json")
DEFAULT_TEMPLATE = os.path.join(_CONFIG_DIR, "es_index_template.json")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def http(method, url, body=None, headers=None, auth=None, insecure=False, timeout=10):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    if auth:
        tok = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        hdrs["Authorization"] = "Basic " + tok
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = None
    if insecure and url.startswith("https"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", "replace")


class CategoryMap:
    def __init__(self, path):
        self.sid = {}
        self.gid_sid = {}
        self.gid = {}
        self.classtype = {}
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self.sid = {str(k): v for k, v in data.get("custom_sid_category", {}).items()}
            self.gid_sid = {str(k): v for k, v in data.get("builtin_gid_sid_category", {}).items()}
            self.gid = {str(k): v for k, v in data.get("builtin_gid_category", {}).items()}
            self.classtype = data.get("classtype_category", {})
        except FileNotFoundError:
            print(f"[warn] không thấy category map: {path}", file=sys.stderr)

    def lookup(self, rec):
        sid = rec.get("sid")
        gid = rec.get("gid", 1)
        if sid is not None and str(sid) in self.sid:
            return self.sid[str(sid)]
        key = f"{gid}:{sid}"
        if key in self.gid_sid:
            return self.gid_sid[key]
        if str(gid) in self.gid:          # theo gid (vd: gid 122 = port_scan inspector)
            return self.gid[str(gid)]
        cls = rec.get("class")
        if cls in self.classtype:
            return self.classtype[cls]
        return "unknown"


def event_datetime(rec):
    """Thời điểm sự kiện: 'seconds' (epoch) + micro giây lấy từ 'timestamp' nếu có."""
    try:
        base = int(rec.get("seconds"))
    except (TypeError, ValueError):
        return None
    micro = 0
    ts = rec.get("timestamp") or ""
    if "." in ts:
        frac = "".join(ch for ch in ts.rsplit(".", 1)[1] if ch.isdigit())[:6]
        if frac:
            micro = int(frac.ljust(6, "0"))
    return datetime.fromtimestamp(base, tz=timezone.utc).replace(microsecond=micro)


def attacker_target(rec):
    """Xác định (attacker, target) theo chiều luồng.

    Kẻ tấn công = client (bên mở kết nối). Rule bắt ở phản hồi server
    (FTP 530, HTTP 401, Telnet, port_scan) có dir == "S2C" -> đảo src/dst.
    C2S / UNK / không có dir -> giữ nguyên src/dst.
    """
    src = (rec.get("src_addr"), rec.get("src_port"))
    dst = (rec.get("dst_addr"), rec.get("dst_port"))
    if rec.get("dir") == "S2C":
        return dst, src
    return src, dst


def enrich(rec, cmap, host):
    """Biến 1 record Snort thành document ES thống nhất."""
    ev = event_datetime(rec)
    (attacker_ip, attacker_port), (target_ip, target_port) = attacker_target(rec)
    ts = ev.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if ev else now_iso()
    return {
        "@timestamp": ts,
        "source": "snort",
        "host": host,
        "category": cmap.lookup(rec),
        "proto": rec.get("proto"),
        "src_ip": rec.get("src_addr"),
        "src_port": rec.get("src_port"),
        "dst_ip": rec.get("dst_addr"),
        "dst_port": rec.get("dst_port"),
        "attacker_ip": attacker_ip,
        "attacker_port": attacker_port,
        "target_ip": target_ip,
        "target_port": target_port,
        "direction": rec.get("dir"),
        "sid": rec.get("sid"),
        "gid": rec.get("gid", 1),
        "rev": rec.get("rev"),
        "priority": rec.get("priority"),
        "classtype": rec.get("class"),
        "msg": rec.get("msg"),
        "action": rec.get("action"),
        "service": rec.get("service"),
        "event_seconds": int(rec["seconds"]) if rec.get("seconds") not in (None, "") else None,
        "flowstart_time": rec.get("flowstart_time"),
        "snort_timestamp": rec.get("timestamp"),
        "raw": rec,
    }


class Shipper:
    def __init__(self, es_url, index_prefix, cmap, host, auth=None, insecure=False,
                 dry_run=False, dedupe_window=0, batch_size=500):
        self.es_url = es_url.rstrip("/")
        self.index_prefix = index_prefix
        self.cmap = cmap
        self.host = host
        self.auth = auth
        self.insecure = insecure
        self.dry_run = dry_run
        self.dedupe_window = dedupe_window
        self.batch_size = batch_size
        self.buffer = []          # list of (index_name, doc)
        self.seen = {}            # dedupe key -> last ts
        self.sent = 0
        self.skipped = 0
        self.committed = 0        # offset đã flush thành công (để resume an toàn)

    def _index_name(self, rec):
        ev = event_datetime(rec)
        d = (ev or datetime.now(timezone.utc)).strftime("%Y.%m.%d")
        return f"{self.index_prefix}-{d}"

    def _dedupe_ok(self, rec):
        if self.dedupe_window <= 0:
            return True
        key = (rec.get("sid"), rec.get("src_addr"), rec.get("dst_addr"), rec.get("dst_port"))
        t = time.time()
        last = self.seen.get(key)
        if last is not None and (t - last) < self.dedupe_window:
            self.seen[key] = t
            return False
        self.seen[key] = t
        return True

    def handle_line(self, line):
        line = line.strip()
        if not line:
            return
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            print(f"[warn] bỏ dòng không phải JSON: {line[:80]}", file=sys.stderr)
            return
        if not self._dedupe_ok(rec):
            self.skipped += 1
            return
        doc = enrich(rec, self.cmap, self.host)
        if self.dry_run:
            print(json.dumps(doc, ensure_ascii=False))
            self.sent += 1
            return
        self.buffer.append((self._index_name(rec), doc))

    def full(self):
        return len(self.buffer) >= self.batch_size

    def flush(self):
        """Gửi buffer lên ES. Trả True nếu gửi xong (hoặc không có gì), False nếu lỗi."""
        if not self.buffer or self.dry_run:
            return True
        lines = []
        for idx, doc in self.buffer:
            lines.append(json.dumps({"index": {"_index": idx}}))
            lines.append(json.dumps(doc, ensure_ascii=False))
        body = "\n".join(lines) + "\n"
        url = f"{self.es_url}/_bulk"
        try:
            status, resp = http("POST", url, body,
                                headers={"Content-Type": "application/x-ndjson"},
                                auth=self.auth, insecure=self.insecure)
        except (urllib.error.URLError, socket.error) as e:
            print(f"[error] gửi bulk thất bại: {e}", file=sys.stderr)
            return False
        n = len(self.buffer)
        self.sent += n
        self.buffer = []
        errors = 0
        try:
            j = json.loads(resp)
            if j.get("errors"):
                errors = sum(1 for it in j.get("items", []) if it.get("index", {}).get("error"))
        except json.JSONDecodeError:
            pass
        print(f"[ok] index {n} document -> /_bulk (HTTP {status}, lỗi item: {errors})")
        return True


def setup_template(args):
    with open(args.template, encoding="utf-8") as f:
        tmpl = json.load(f)
    name = tmpl.get("_name", "ids-alerts-template")
    tmpl.pop("_name", None)
    url = f"{args.es_url.rstrip('/')}/_index_template/{name}"
    status, resp = http("PUT", url, json.dumps(tmpl, ensure_ascii=False),
                        auth=args.auth_tuple, insecure=args.insecure)
    print(f"[setup] PUT {url} -> HTTP {status}\n{resp}")


def main():
    ap = argparse.ArgumentParser(description="Đẩy alert Snort lên Elasticsearch")
    ap.add_argument("--file", default=DEFAULT_FILE)
    ap.add_argument("--follow", action="store_true", help="tail liên tục")
    ap.add_argument("--from-start", action="store_true", help="với --follow: đọc từ đầu file")
    ap.add_argument("--es-url", default=DEFAULT_ES)
    ap.add_argument("--index", default="ids-alerts", help="tiền tố index (ngày tự thêm)")
    ap.add_argument("--category-map", default=DEFAULT_CATEGORY_MAP)
    ap.add_argument("--template", default=DEFAULT_TEMPLATE)
    ap.add_argument("--host", default=socket.gethostname())
    ap.add_argument("--username", default=None)
    ap.add_argument("--password", default=None)
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--dedupe-window", type=int, default=0, help="giây; 0 = tắt dedupe")
    ap.add_argument("--batch-size", type=int, default=500)
    ap.add_argument("--setup", action="store_true", help="cài index template rồi thoát")
    args = ap.parse_args()

    args.auth_tuple = (args.username, args.password) if args.username else None

    if args.setup:
        setup_template(args)
        return

    cmap = CategoryMap(args.category_map)
    shipper = Shipper(args.es_url, args.index, cmap, args.host,
                      auth=args.auth_tuple, insecure=args.insecure,
                      dry_run=args.dry_run, dedupe_window=args.dedupe_window,
                      batch_size=args.batch_size)

    if not args.follow:
        try:
            f = open(args.file, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            print(f"[error] không thấy file: {args.file}", file=sys.stderr)
            sys.exit(1)
        try:
            for line in f:
                shipper.handle_line(line)
            shipper.flush()
        finally:
            f.close()
        print(f"[done] sent={shipper.sent} skipped={shipper.skipped}")
        return

    # ---- follow mode ----
    # committed = offset đã flush thành công; chỉ lưu sau khi gửi xong để không mất alert.
    state_path = "/var/lib/ids-shipper.state"
    state = {}
    try:
        with open(state_path, encoding="utf-8") as sf:
            state = json.load(sf)
    except (OSError, ValueError):
        state = {}

    stop = {"flag": False}

    def _on_term(signum, frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _on_term)   # systemctl restart gửi SIGTERM

    f = None
    inode = None
    read_pos = 0        # vị trí đọc hiện tại (phát hiện truncate)
    complete_off = 0    # offset cuối dòng hoàn chỉnh đã xử lý
    pending = ""
    shipper.committed = 0

    def save_state():
        try:
            os.makedirs(os.path.dirname(state_path), exist_ok=True)
            with open(state_path, "w", encoding="utf-8") as sf:
                json.dump({"inode": inode, "offset": shipper.committed}, sf)
        except OSError:
            pass

    def open_at(path, offset):
        nonlocal f, inode, read_pos, complete_off, pending
        f = open(path, encoding="utf-8", errors="replace")
        f.seek(offset)
        inode = os.stat(path).st_ino
        read_pos = offset
        complete_off = offset
        pending = ""

    def flush_and_commit():
        # chỉ tiến committed khi gửi hết buffer thành công
        if shipper.flush():
            shipper.committed = complete_off
            save_state()

    if os.path.exists(args.file):
        st = os.stat(args.file)
        if (not args.from_start) and state.get("inode") == st.st_ino and state.get("offset", 0) <= st.st_size:
            open_at(args.file, state["offset"])
            shipper.committed = state["offset"]
            print(f"[follow] resume offset {state['offset']}: {args.file}")
        elif args.from_start:
            open_at(args.file, 0)
            print(f"[follow] đọc từ đầu: {args.file}")
        else:
            f = open(args.file, encoding="utf-8", errors="replace")
            f.seek(0, os.SEEK_END)
            inode = st.st_ino
            read_pos = f.tell()
            complete_off = read_pos
            shipper.committed = complete_off
            print(f"[follow] file đã có, đọc phần mới: {args.file}")
    else:
        print(f"[follow] chờ file xuất hiện: {args.file} (Ctrl+C để dừng)")

    try:
        while not stop["flag"]:
            if not os.path.exists(args.file):
                if f:
                    f.close()
                    f = None
                inode = None
                read_pos = 0
                complete_off = 0
                pending = ""
                shipper.committed = 0
                time.sleep(0.5)
                continue
            st = os.stat(args.file)
            if f is None:
                shipper.committed = 0
                open_at(args.file, 0)
            elif st.st_ino != inode or st.st_size < read_pos:
                # file bị xoá/tạo lại/truncate -> đọc lại từ đầu file mới
                f.close()
                shipper.committed = 0
                open_at(args.file, 0)
            chunk = f.readline()
            read_pos = f.tell()
            if chunk:
                pending += chunk
                if pending.endswith("\n"):
                    shipper.handle_line(pending)   # chỉ xử lý dòng hoàn chỉnh
                    pending = ""
                    complete_off = read_pos
                    if shipper.full():
                        flush_and_commit()
            else:
                # hết dữ liệu hiện có: gửi nốt + lưu offset
                flush_and_commit()
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if f:
            f.close()
        if shipper.flush():
            shipper.committed = complete_off
        save_state()
        print(f"\n[done] sent={shipper.sent} skipped={shipper.skipped}")


if __name__ == "__main__":
    main()
