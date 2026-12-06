#!/usr/bin/env python3
"""Đẩy alert Snort (alert_json.txt) lên Elasticsearch.

Chức năng:
  - Đọc 1 lần (--file) hoặc tail liên tục (--follow [--from-start]).
  - Làm giàu mỗi alert: @timestamp (lúc ingest), source=snort, host, category
    (tra từ config/category_map.json theo sid / gid:sid / class), 5-tuple phẳng.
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
DEFAULT_CATEGORY_MAP = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "config", "category_map.json"))
DEFAULT_TEMPLATE = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "config", "es_index_template.json"))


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
        self.classtype = {}
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self.sid = {str(k): v for k, v in data.get("custom_sid_category", {}).items()}
            self.gid_sid = {str(k): v for k, v in data.get("builtin_gid_sid_category", {}).items()}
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
        cls = rec.get("class")
        if cls in self.classtype:
            return self.classtype[cls]
        return "unknown"


def enrich(rec, cmap, host):
    """Biến 1 record Snort thành document ES thống nhất."""
    return {
        "@timestamp": now_iso(),
        "source": "snort",
        "host": host,
        "category": cmap.lookup(rec),
        "proto": rec.get("proto"),
        "src_ip": rec.get("src_addr"),
        "src_port": rec.get("src_port"),
        "dst_ip": rec.get("dst_addr"),
        "dst_port": rec.get("dst_port"),
        "sid": rec.get("sid"),
        "gid": rec.get("gid", 1),
        "rev": rec.get("rev"),
        "priority": rec.get("priority"),
        "classtype": rec.get("class"),
        "msg": rec.get("msg"),
        "action": rec.get("action"),
        "service": rec.get("service"),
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

    def _index_name(self):
        return f"{self.index_prefix}-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"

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
        self.buffer.append((self._index_name(), doc))
        if len(self.buffer) >= self.batch_size:
            self.flush()

    def flush(self):
        if not self.buffer or self.dry_run:
            return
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
            return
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

    try:
        f = open(args.file, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print(f"[error] không thấy file: {args.file}", file=sys.stderr)
        sys.exit(1)

    try:
        if not args.follow:
            for line in f:
                shipper.handle_line(line)
            shipper.flush()
            print(f"[done] sent={shipper.sent} skipped={shipper.skipped}")
            return
        # follow mode
        if args.from_start:
            for line in f:
                shipper.handle_line(line)
            shipper.flush()
        f.seek(0, os.SEEK_END)
        print(f"[follow] theo dõi {args.file} ... (Ctrl+C để dừng)")
        while True:
            line = f.readline()
            if line:
                shipper.handle_line(line)
                shipper.flush()
            else:
                time.sleep(0.5)
                shipper.flush()
    except KeyboardInterrupt:
        shipper.flush()
        print(f"\n[done] sent={shipper.sent} skipped={shipper.skipped}")


if __name__ == "__main__":
    main()
