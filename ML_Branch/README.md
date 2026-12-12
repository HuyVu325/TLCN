# Hybrid IDS — nhánh ML (Isolation Forest)

Nhánh phát hiện bất thường của hệ thống Hybrid IDS (Snort 3 + Isolation Forest)
cho đồ án an toàn thông tin. Luồng dữ liệu:

```
tcpdump → pcap xoay vòng ~60 s → CICFlowMeter → CSV flow
        → tiền xử lý dùng chung → Isolation Forest → anomaly_score/threshold
        → Elasticsearch (hoặc spool JSONL khi ES chưa có; alert + optional all-scores)
```

Repo này **chỉ** làm phần ML: trích xuất flow, tiền xử lý, train, evaluate,
calibrate, detect runtime, ghi Elasticsearch. Script `idsctl` hỗ trợ bật
`tcpdump` + `flow_extractor` + `detect` trên máy runtime, nhưng cấu hình
SPAN/switch vẫn nằm ngoài repo. Không cấu hình Snort, worker Alert Correlation
hay dashboard Kibana.

## Trạng thái

Đã triển khai đầy đủ các module:

| Module | Chức năng |
|---|---|
| `src/features.py` | schema 76 feature nền, làm sạch, median-impute, log1p, timestamp |
| `src/context_features.py` | 20 context feature hành vi theo cửa sổ 60s, group theo source IP |
| `src/window_model.py` | 2 window IF (volume + service) cho DoS/PortScan/BruteForce |
| `src/evaluate_windows.py` | đánh giá window-level (Src IP × 60s) |
| `src/train.py` | train Monday benign, flow model + window model, metadata |
| `src/evaluate.py` | evaluate CICIDS Tue–Fri + sensitivity curve + REPORT_NOTES |
| `src/evaluate_testbed.py` | label ground truth, ambiguous, FPR held-out |
| `src/audit.py` | audit read-only: model/artifact/split/threshold/report consistency |
| `src/calibrate.py` | split benign testbed theo thời gian, recalibrate threshold |
| `src/flow_extractor.py` | wrapper pcap → CICFlowMeter, state, skip file đang ghi |
| `src/detect.py` | watch CSV, score, state, timings, ES documents |
| `src/es_writer.py` | index template tường minh, ILM, bulk retry, spool |
| `src/prepare_training.py` | mode A / B cho training flows |
| `src/survey.py` | khảo sát cột + toàn bộ Label trước khi train |
| `idsctl` | script start/stop/restart/status/logs cho `tcpdump` + `flow_extractor` + `detect` |

Dữ liệu thật đã có trong `data/cicids2017_relabel/raw/` (5 file, 2.100.814
flow, 25 giá trị Label). `day_map.yaml` và `MANIFEST.sha256` đã tạo; model
hiện tại đã train trên dữ liệu thật. Không có dữ liệu **testbed thật** trong
phiên này, nên phần testbed đã được triển khai + test bằng dữ liệu tổng hợp
nhưng chưa chạy trên testbed thật.

**Runtime đã chạy thật trên Ubuntu 22.04.5 trong EVE-NG:**

- CICFlowMeter **bản Engelen (GintsEngelen 4.0)** đã build bằng
  `./gradlew installDist`, chạy qua wrapper `/usr/local/bin/cfm-run`;
- `flow_extractor` + `detect` chạy live trên interface SPAN (`ens4`), pcap
  xoay vòng 60 s; đã quan sát được **window alert** cho hping3 SYN flood
  (`10.120.170.39 -> 10.120.170.41`, score ~`0.5153` > threshold `0.50039`,
  `detector=isolation_forest_window_volume`, `window_flow_count=1`);
- **Elasticsearch vẫn chưa cài** trong môi trường lab; `detect` ghi document
  vào spool JSONL (`data/runtime/spool/`) và sẽ đẩy lại khi ES có mặt;
- Cấu hình runtime tách hai file: `config.yaml` giữ nguyên cho `detect` (để
  khớp `config_hash` của model), `config.extract.yaml` chứa thiết lập
  extractor cho `flow_extractor`.

## Cài đặt

Phát triển trên Windows hoặc chạy runtime trên Ubuntu 22.04.5 đều được.
Yêu cầu Python 3.10+ (đã kiểm thử 3.12 trên Windows và 3.10 trên Ubuntu).

Windows:

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m pytest -q
```

Ubuntu 22.04.5:

```bash
sudo apt install -y python3 python3-venv python3-pip git tcpdump curl unzip tmux
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

> Các lệnh ở mục 0–3 ghi theo Windows; trên Ubuntu thay
> `.venv/Scripts/python.exe` bằng `.venv/bin/python`. Mục 4 (runtime) dùng
> lệnh Ubuntu.
> Trên Windows, không dùng Python toàn cục (từng lẫn Python 3.14 gây lỗi
> `python314.dll`); luôn dùng `.venv` của dự án.

## Quy trình đầy đủ

### 0. Khảo sát dữ liệu (bắt buộc)

```bash
# 1) copy CSV relabel vào data/cicids2017_relabel/raw/
# 2) điền tên file thật vào data/cicids2017_relabel/day_map.yaml
bash scripts/make_manifest.sh
.venv/Scripts/python.exe scripts/survey_data.py
```

`reports/data_survey.json` liệt kê: cột thô + ánh xạ schema, 5 dòng đầu, **mọi
giá trị `Label` kèm số lượng**, số dòng, khoảng thời gian, thứ xuất hiện và
cảnh báo. Không tự đoán nhãn: sau survey mới điền
`dataset.attack_mapping`; `strict_labels: true` khiến train/evaluate báo lỗi
nếu gặp nhãn chưa khai báo.

Kết quả thật đã khảo sát: 25 Label, không thiếu cột/warning; mapping đã chốt
(Attempted gộp về loại gốc; DoS family → `DoS`; Web Attack → `Web Attack`;
FTP-/SSH-Patator riêng). Header thật 84 cột đã khớp 76/76 feature nền; bật
`context.enabled` sẽ thêm 20 context feature (tổng 96).

### 1. Train

```bash
.venv/Scripts/python.exe src/train.py --config config.yaml
```

Chỉ đọc **Monday**, chỉ **BENIGN**, xác minh SHA-256 từng file với manifest.
Time split 80/20, biên nằm giữa hai timestamp khác nhau nên
`max(train) < min(val)`. Fit:

```text
IsolationForest(n_estimators=200, max_samples=256, random_state=42, n_jobs=-1)
anomaly_score = -score_samples(X)                 # cao = bất thường
threshold     = np.percentile(validation_scores, P)  # P=99.0
is_anomaly    = anomaly_score > threshold          # strict, không dùng predict()
```

Output: `models/model.joblib` + `models/metadata.json` (feature list, medians,
P/threshold, score stats, data/manifest/dataset hash, phiên bản thư viện,
`train_mode`, `extractor_version`, `model_version`, `git_commit`, warnings).

Kiểm tra model/artifact/report có nhất quán về quy trình hay không:

```bash
.venv/Scripts/python.exe scripts/verify_model.py --config config.yaml
```

Lệnh read-only, kiểm tra 22 điểm: feature list + medians, context settings,
hash dữ liệu/manifest, train chỉ Monday, split tái tạo được, threshold =
percentile(P), score stats, score sign, threshold_history, evaluation/testbed
report có đúng model/config hay không. Kết quả hiện tại: **26/26 PASS**.

Kết quả hiện tại (context enabled): 371.749 flow Monday (toàn bộ BENIGN),
297.387 train / 74.362 validation, **96 feature = 76 base + 20 context**,
threshold `0.5758672689`, validation anomaly rate `1.0005%`, model version
`if-20261125T170931Z-dacbb0a0`. Cùng lần train còn tạo **window model**
`win-20261125T170931Z-dacbb0a0` (volume + service), lưu
`models/window_model.joblib` + `models/window_metadata.json`.

`train_mode`:
- **A** (mặc định): dùng CSV relabel.
- **B**: pcap Monday → pcapfix/reordercap (optional) → `editcap -i 60` →
  CICFlowMeter runtime. Cần dữ liệu pcap + extractor:
  ```bash
  bash scripts/prepare_training_flows.sh --mode B --pcap /path/to/monday.pcap
  # đặt train.mode: B trong config.yaml rồi train
  ```

### 2. Evaluate CICIDS2017 (Tue–Fri)

```bash
.venv/Scripts/python.exe src/evaluate.py --dataset cicids --config config.yaml
```

Không dùng Tue–Fri cho bất kỳ quyết định nào. Kết quả gồm:
- Precision/Recall/F1/FPR tổng thể; FPR benign riêng Tue/Wed/Thu/Fri, cạnh
  mức kỳ vọng `(100−P)%` và FPR validation Monday;
- Recall + precision/F1/AUC one-vs-benign theo từng category (DoS, DDoS,
  PortScan, FTP-/SSH-Patator, Web Attack, Bot, Heartbleed, Infiltration);
- ROC-AUC, PR-AUC tổng thể và theo category;
- đường FPR–Recall theo P = 90…99.9 → `reports/fpr_recall_curve.csv/.png`,
  ghi rõ **chỉ phân tích độ nhạy, không dùng để chọn ngưỡng**;
- WARNING khi FPR vượt 2× mục tiêu hoặc recall category thấp bất thường;
- JSON timestamped + `reports/evaluation_cicids_latest.json`;
- tự cập nhật block `<!-- AUTO:CICIDS -->` trong `REPORT_NOTES.md`.

Kết quả thật hiện tại (P=99, threshold 0.5758672689, context enabled):
- CICIDS Tue–Fri: 1.729.065 flow (443.121 attack / 1.285.944 benign)
- Precision 27.05%, Recall 1.35%, F1 0.0257, FPR **1.253%**
- ROC-AUC 0.9149, PR-AUC 0.6762
- FPR benign: Tue 1.246%, Wed 1.346%, Thu 1.023%, Fri 1.443%; Monday validation 1.001%
- Recall: DoS 3.26%, DDoS 0.079%, PortScan 0.001%, FTP-Patator 0%,
  SSH-Patator 0.067%, Heartbleed 100% (11 flow), Infiltration 58.3%.
- Context feature cải thiện rõ AUC/PR-AUC và precision so với baseline 76 feature
  (AUC 0.842→0.915), nhưng threshold global P=99 vẫn bỏ sót phần lớn
  PortScan/BruteForce/DoS. Đây là kết quả **trung thực**, không điều chỉnh
  P/threshold sau khi xem test.
- Sensitivity (chỉ phân tích): P=90 cho DoS 97.9%, DDoS 99.98%, PortScan
  52.1%, FTP 0%, SSH 13.8% nhưng FPR 16.1%. Không dùng để chọn lại P.
- Flow-level vẫn chưa phù hợp để vận hành cho 3 loại này.

### 2b. Window-level detector (đã tích hợp vận hành)

```bash
.venv/Scripts/python.exe src/evaluate_windows.py --config config.yaml
# hoặc: python src/evaluate.py --dataset windows --config config.yaml
```

Đơn vị: **window (Src IP × 60s)**, không phải flow. Window model gồm 2 IF:
- **volume**: flow rate, bytes/packets/duration, SYN/RST/short-flow;
- **service**: port 21/22/23/3389 counts/ratios, unique dst ports, failed ratio.

Threshold: volume P=99.0, service P=99.5, hiệu lực khi **một trong hai** vượt
ngưỡng. Kết quả thật:

| Nhóm | Window recall | Window FPR |
|---|---:|---:|
| DoS | **77.46%** | 1.684% |
| DDoS | **100%** | 1.684% |
| PortScan | **71.43%** | 1.684% |
| FTP-Patator | **100%** | 1.684% |
| SSH-Patator | **95.31%** | 1.684% |
| Bot | 0.68% | 1.684% |
| Web Attack | 0% | 1.684% |

Đây là kết quả vận hành cho đúng 3 nhóm mục tiêu (DoS/PortScan/BruteForce).
**Window FPR không phải flow FPR**; alert window được ghi riêng với
`detection_unit="window"`. Không dùng window-level để thay thế flow-level FPR.

### 3. Testbed thật

Đặt dữ liệu:

```
data/testbed/raw/flows.csv          # CSV flow runtime (metadata + 76 feature nền)
data/testbed/raw/ground_truth.csv   # start_time,end_time,attack_type,attacker_ip,target_ip
```

Thời gian ground truth có thể là giờ local theo `dataset.source_timezone` hoặc
ISO-8601 có `Z`/offset. Quy trình:

```bash
# 1) Chia một capture benign theo thời gian (calibrate / held-out)
.venv/Scripts/python.exe src/calibrate.py --config config.yaml \
    split-testbed --input data/testbed/raw/benign.csv

# 2) Tính lại threshold từ phần calibrate, KHÔNG retrain model
.venv/Scripts/python.exe src/calibrate.py --config config.yaml threshold

# 3) Evaluate testbed
.venv/Scripts/python.exe src/evaluate.py --dataset testbed --config config.yaml
```

- `split-testbed` lưu `benign_split.json` + 2 CSV, kèm row counts, hash và
  khoảng UTC; kiểm tra hai phần không giao nhau.
- `threshold` cập nhật `model.joblib` + `metadata.json` (threshold,
  `threshold_history`, score stats), giữ nguyên model/feature/preprocessor.
- Evaluate gán nhãn flow theo interval + IP (khớp cả hai chiều);
  flow sát biên (`evaluation.ambiguous_margin_seconds`) hoặc tràn interval bị
  đánh dấu **ambiguous** và loại khỏi mọi chỉ số; flow thuộc giai đoạn
  calibrate cũng bị loại. FPR chỉ đo trên benign held-out.
- Output: `reports/evaluation_testbed_*.json`,
  `reports/evaluation_testbed_latest.json`, block `<!-- AUTO:TESTBED -->`
  trong `REPORT_NOTES.md`.

Chưa có dữ liệu testbed thật trong phiên này; toàn bộ luồng đã được test bằng
fixture tổng hợp.

### 4. Runtime trên Ubuntu 22.04.5 / EVE-NG

Môi trường lab đã dùng: node Ubuntu 22.04.5 (4 vCPU, 8 GB RAM), interface
`ens4` nhận SPAN từ switch L2; interface quản trị đi Cloud/NAT. Repo không
cấu hình SPAN — switch phải mirror chiều `both` về cổng nối Ubuntu.

#### 4.1. CICFlowMeter Engelen (GintsEngelen 4.0)

```bash
sudo apt install -y openjdk-8-jdk-headless git unzip libpcap0.8 libpcap-dev
git clone https://github.com/GintsEngelen/CICFlowMeter.git /opt/cicflowmeter/CICFlowMeter
cd /opt/cicflowmeter/CICFlowMeter
export JAVA_HOME=/usr/lib/jvm/java-8-openjdk-amd64
./gradlew installDist
```

Tạo wrapper `/usr/local/bin/cfm-run` (launcher dùng đường dẫn tương đối
`../lib/native`, nên phải `cd` vào `bin`):

```bash
sudo tee /usr/local/bin/cfm-run >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
BIN_DIR=$(ls -d /opt/cicflowmeter/CICFlowMeter/build/install/CICFlowMeter/bin | head -n1)
cd "$BIN_DIR"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-8-openjdk-amd64}"
exec ./cfm "$1" "$2"
EOF
sudo chmod +x /usr/local/bin/cfm-run
```

Test: `cfm-run /tmp/test.pcap /tmp/cfm-out`.

> Bản zip `distZip` của CICFlowMeter 4.0 có thể bị `unzip` hoặc Python
> `zipfile` báo "overlapped components"; dùng `./gradlew installDist` để
> tránh phải giải nén zip.

#### 4.2. Hai file cấu hình runtime

`detect.py` kiểm tra `window_metadata.config_hash == config.hash()`; vì vậy
**không sửa `config.yaml`** sau khi train. Tạo `config.extract.yaml` bằng cách
copy `config.yaml` và chỉ sửa block `extractor`:

```yaml
extractor:
  path: "/usr/local/bin/cfm-run"
  command: '"{extractor}" "{pcap}" "{output_dir}"'
  version: "engelen-2021"
  state_file: data/runtime/state/processed_pcaps.json
  min_stable_seconds: 2
  output_glob: "*.csv"
```

- `flow_extractor.py` dùng `config.extract.yaml`
- `detect.py`, `evaluate_windows.py`, `audit.py` dùng `config.yaml` gốc.

**Timezone runtime tách khỏi timezone dataset.** `dataset.source_timezone:
America/Moncton` chỉ mô tả CICIDS2017 (dùng cho train/evaluate/audit). Dữ liệu
CICFlowMeter runtime và testbed được parse theo biến môi trường
`IDS_RUNTIME_TIMEZONE` (mặc định `UTC`; `idsctl` tự export). CICFlowMeter
Engelen 4.0 ghi timestamp UTC, nên để mặc định; nếu dùng build ghi giờ local thì
đặt `IDS_RUNTIME_TIMEZONE=Asia/Ho_Chi_Minh` (hoặc IANA zone của máy). Khi chạy
tay `detect.py`/`calibrate.py`/`evaluate.py --dataset testbed`, export biến này
trước. Ground truth testbed ghi giờ local khác với flow thì đặt thêm
`IDS_TESTBED_GROUND_TRUTH_TIMEZONE`; thời gian ISO-8601 có `Z`/offset luôn được
hiểu là tuyệt đối.

Document ML đã ghi trước khi cấu hình timezone đúng vẫn mang `flow_start_time`
lệch; muốn sửa dữ liệu cũ phải xóa index `ids-ml-*` + reset state
`data/runtime/state/processed_csv.json` rồi chạy lại (vì `_id` phụ thuộc
`flow_start_time`, ghi lại sẽ tạo document mới chứ không ghi đè).

Nếu muốn dùng một file duy nhất, sửa `config.yaml` rồi **train lại** để
metadata/window metadata có `config_hash` mới.

#### 4.3. Bật pipeline bằng `idsctl`

`idsctl` bật 3 tiến trình nền (`tcpdump` + `flow_extractor` + `detect`),
tự tạo thư mục runtime, ghi log, lưu PID và chown/chmod thư mục pcap.

```bash
cd ~/Desktop/ML_Branch
IFACE=ens4 ./idsctl start
./idsctl status
./idsctl logs       # Ctrl-C chỉ dừng xem, pipeline vẫn chạy
./idsctl stop
./idsctl restart
```

`tcpdump` chạy với `-Z "$USER"` để file pcap thuộc đúng user, tránh
`Permission denied` khi xoay file 60 s. Nếu không truyền `IFACE`, script mặc
định `eth1`.

#### 4.4. Chạy thủ công (nếu không dùng idsctl)

```bash
sudo tcpdump -i ens4 -Z "$USER" -n -s 0 -U \
  -w "$PWD/data/runtime/pcaps/cap_%Y%m%d_%H%M%S.pcap" -G 60

.venv/bin/python src/flow_extractor.py --config config.extract.yaml
.venv/bin/python src/detect.py --config config.yaml
```

`flow_extractor`:
- pcapfix/reordercap optional, `editcap`/CICFlowMeter command template;
- skip file mới nhất + file sửa gần đây; state `extractor.state_file`;
- lỗi 1 pcap không dừng loop; ghi `cfm_ms`, `grace_ms`, output vào
  `paths.runtime_flows_dir`.

`detect`:
- skip CSV đang ghi (`runtime.stable_file_seconds`), mỗi file 1 lần
  (`runtime.state_file`), idempotent nhờ `_id` hash;
- file rỗng/sai cột → log + state failed, loop tiếp tục;
- check feature list + `extractor_version` với `metadata.json`;
- **flow alerts** → `ids-ml-alerts-*`; nếu `write_all_scores: true` thì mọi flow →
  `ids-ml-flows-*`;
- **window alerts** (nếu `window_model.enabled`) cũng ghi vào
  `ids-ml-alerts-*` với `detection_unit="window"`, `detector=
  isolation_forest_window_volume` hoặc `..._service`, `window_seconds`,
  `window_flow_count`, `window_unique_dst_ips/ports`, `src_ip`, `dst_ip`
  (dominant), `dst_port` (dominant). `flow_id` dạng
  `window:<src>:<start>:<detector>`, `_id` vẫn là hash xác định;
- ES lỗi → spool JSONL, tự đẩy lại batch sau. Worker correlation cần xử lý
  riêng alert window (không phải 5-tuple của một flow).

#### 4.5. Kết quả khi chưa có Elasticsearch

Khi ES không có mặt, `detect` vẫn chạy và ghi mỗi document thành một dòng
JSONL trong `data/runtime/spool/`:

```json
{"_index": "ids-ml-alerts-...", "document": {"_id": "...", "src_ip": "...", ...}}
```

Xem nhanh:

```bash
ls -lh data/runtime/spool
SPOOL=$(ls -t data/runtime/spool/spool_*.jsonl | head -n1)
head -n 1 "$SPOOL" | .venv/bin/python -m json.tool
```

Khi ES chạy, restart `detect` (hoặc `./idsctl restart`) để `resend_spool()`
đẩy toàn bộ spool lên. Không xoá spool nếu muốn giữ alert.

#### 4.6. Elasticsearch 8.x

Elasticsearch 8.x, cấu hình host/index trong `config.yaml`; credentials lấy
từ env (không hard-code):

```bash
export ELASTICSEARCH_HOSTS="https://es:9200"
export ELASTICSEARCH_USERNAME="..."
export ELASTICSEARCH_PASSWORD="..."
# hoặc ELASTICSEARCH_API_KEY
```

`es_writer` tạo ILM policy + index template **tường minh** (`dynamic: false`)
cho các index `ids-ml-alerts-YYYY.MM.DD` / `ids-ml-flows-YYYY.MM.DD`; `_id` =
SHA-256(`flow_id|flow_start_time|model_version`). Document có `@timestamp`,
`flow_start_time`, `flow_end_time`, `src_ip/dst_ip` (ip), port/protocol
(integer), `flow_id`, `source=ml`, `detector=isolation_forest`,
`model_version`, `extractor_version`, `batch_file`, `anomaly_score`,
`threshold`, `is_anomaly`, `score_margin`, `category=null`, `attack_type=null`,
`inference_ms`.

#### 4.7. Kiểm thử vận hành đã chạy

- hping3 SYN flood từ attacker `10.120.170.39` đến VPC `10.120.170.41`,
  chạy qua nhiều cửa sổ 60 s;
- **flow-level**: không alert (score ~0.47 < threshold 0.5759) — đúng thiết
  kế, flow detector yếu với DoS;
- **window-level**: alert `isolation_forest_window_volume`, score ~`0.5153`
  > threshold `0.50039`, `window_flow_count=1`, `dst_port=0` (hping3 không
  chỉ định `-p`);
- false positive lẻ tẻ với mDNS/DHCP window (score sát ngưỡng), phù hợp
  window FPR ~1.684%.

### 5. Report

- `REPORT_NOTES.md`: block CICIDS + Testbed được thay tự động mỗi lần evaluate;
  phần hạn chế tĩnh ở cuối.
- `reports/evaluation_cicids_latest.json`, `reports/fpr_recall_curve.*`,
  `reports/evaluation_testbed_latest.json`, `reports/data_survey.json`,
  `reports/calibration_latest.json`.

## Quyết định đã chốt

| Hạng mục | Giá trị |
|---|---|
| Timezone nguồn | `America/Moncton` (IANA; 7/2017 = UTC-3, tự xử lý DST) |
| Elasticsearch | 8.x, index template tường minh, ILM |
| CICFlowMeter | GintsEngelen 4.0 (Engelen et al.); `installDist` + wrapper `cfm-run`; `tcpdump -Z "$USER"` |
| `train_mode` | A (CSV relabel) / B (pcap → 60 s → runtime extractor) |
| P | `99.0`, cố định trước evaluate |
| `write_all_scores` | `true` |
| `log1p` | `false` |
| Context feature | bật, cửa sổ 60s, group theo `Src IP`, 20 feature |
| Window model | bật: volume P=99.0, service P=99.5, alert window 60s |
| Threshold khi runtime | flow threshold đọc từ `model.joblib`; calibrate cập nhật model + metadata; window thresholds trong `window_model.joblib` |
| Window FPR | 1.684% trên benign windows; không dùng thay flow FPR |
| Cấu hình runtime | `config.extract.yaml` cho extractor; `config.yaml` cho detect (giữ `config_hash`) |
| Timezone runtime | `IDS_RUNTIME_TIMEZONE` (mặc định `UTC`); `dataset.source_timezone` chỉ cho CICIDS2017 |
| Môi trường lab | Ubuntu 22.04.5 trên EVE-NG; `idsctl`; interface `ens4` |
| Elasticsearch ở lab | chưa cài; spool JSONL; `resend_spool()` khi có ES |

## Schema và tiền xử lý

- 76 feature CICFlowMeter (`src/schema.py`), thứ tự bất biến; metadata/ID/
  timestamp/label không phải model input trực tiếp.
- Khi `context.enabled=true`, thêm 20 feature hành vi (`src/context_features.py`):
  số flow/60s, unique dst IP/port, tỷ lệ SYN/RST/FIN, flow ngắn/1 gói, failed
  ratio, bytes/packets/flow, bytes/s, đếm port 21/22/23/3389 — group theo
  `Src IP` trong cửa sổ 60s. IP/port chỉ dùng để nhóm, model chỉ nhận số tổng hợp.
  Tổng model input = **96 feature**. Context giúp tăng AUC nhưng threshold global
  vẫn là nút thắt; xem REPORT_NOTES.
- Bỏ `Fwd Header Length.1`; alias cho tên thật của relabel (`Total Fwd Packet`,
  `Packet Length Min/Max`, `FWD Init Win Bytes`, `Fwd Act Data Pkts`,
  `CWR Flag Count` → `CWE Flag Count`, ...).
- CICFlowMeter 4.0 sinh thêm 10 cột (`Fwd/Bwd RST Flags`, `Bwd Act Data Pkts`,
  `Bwd Seg Size Min`, `ICMP Code/Type`, `Fwd/Bwd/Total TCP Retrans. Count`,
  `Total Connection Flow Time`). Các cột này **bị bỏ qua** qua
  `RUNTIME_IGNORED_COLUMNS` (`src/schema.py`) nên vector 96 feature không đổi.
- `day_map.yaml` kiểm tra path bằng cả `Path` (OS hiện tại) và
  `PureWindowsPath` → đường dẫn tuyệt đối kiểu Windows bị chặn cả trên Linux.
- inf → NaN; âm bất hợp lệ → NaN (giữ `-1` ở `Init_Win_bytes_*`); impute median
  **từ train** hoặc drop; không điền 0 âm thầm.
- Một `FlowPreprocessor` dùng chung train/evaluate/calibrate/detect; artifact
  lưu feature list + medians + log1p/nan policy.
- Timestamp AM/PM của CICIDS parse đúng; `flow_end_time = start + Duration µs`.

## Test

```bash
# Windows
.venv/Scripts/python.exe -m pytest -q

# Ubuntu
.venv/bin/python -m pytest -q
```

Bộ test hiện có **141 test**, gồm: schema thật 84 cột, alias/duplicate, inf/NaN/median,
negative/drop policy, log1p, timestamps/timezone/epoch/AM-PM, protocol,
config/day_map, label taxonomy, survey, dấu anomaly score, threshold
percentile, chronological split (kể cả timestamp trùng), manifest hash, model
artifact, train chỉ Monday + loại non-benign, feature list khớp metadata,
detect idempotent/trùng file, file đang ghi, empty/malformed, ES explicit
mapping/retry/spool/resend, calibrate split không overlap, threshold update
không retrain, testbed ambiguous/held-out, flow extractor skip newest/state/
failure, prepare mode A/B cơ bản, context feature aggregation/window split,
context-enabled train/evaluate/detect/audit, window model training/scoring,
window document schema, window-level evaluation, audit model/artifact/report
consistency.

## Hạn chế / lưu ý

1. **Lệch phân phối** CICIDS2017 ↔ runtime/testbed; FPR ~1,1% và recall thấp
   trên Tue–Fri là kết quả thật, không phải lỗi code. Xem `REPORT_NOTES.md`.
2. **Flow bị cắt ở biên pcap ~60 s**: runtime flow khác flow trọn vẹn trong
   CSV; mode A đặc biệt bị ảnh hưởng.
3. **Detector theo từng flow** yếu với PortScan/Brute Force/DoS volume vì mỗi
   flow riêng lẻ ít bất thường; cần Snort/correlation để bổ khuyết.
4. **Ngưỡng percentile luôn cho FPR khác 0** theo thiết kế (~`100−P`%), nên
   một phần alert là nhiễu.
5. Testbed thật và Elasticsearch thật chưa chạy trong môi trường lab; runtime
   đã kiểm thử end-to-end ở chế độ spool JSONL. CICFlowMeter Engelen 4.0 đã
   chạy thật. `extractor_version` trong document của `detect` vẫn null vì
   detect dùng `config.yaml` gốc (không sửa để giữ `config_hash`);
   `git_commit` null (chưa init git).
6. `train_mode=B` cần pcapfix/reordercap/editcap + extractor; chưa chạy thật.
7. Window model đạt 3 nhóm mục tiêu ở **window-level** (FPR 1.684% windows):
   DoS 77.5%, PortScan 71.4%, FTP/SSH BruteForce 100%/95.3%. Bot/Web Attack
   vẫn kém; window alerts cần worker correlation riêng và chưa calibrate
   threshold window trên testbed thật.
8. Window là cửa sổ 60s theo wall-clock trong từng CSV; window bị cắt ở biên
   file có thể under-count. Runtime hiện xử lý từng CSV độc lập.
9. CICFlowMeter 4.0 sinh thêm 10 cột ngoài schema 76 feature; chúng bị bỏ qua
   (`RUNTIME_IGNORED_COLUMNS`) và không ảnh hưởng vector 96 feature.
10. Pcap quá ít/không có flow hoàn chỉnh → CICFlowMeter chỉ sinh CSV header;
    `detect` đánh dấu `EmptyFlowFileError` và tiếp tục xử lý file khác. Đây là
    nhiễu vận hành, không phải lỗi model.
11. Nếu `tcpdump` dừng, pcap cuối cùng vẫn là file "newest" và bị
    `flow_extractor` bỏ qua; cần tcpdump chạy tiếp để có file mới, hoặc xử lý
    thủ công với `--include-newest`.

## Tài liệu tham khảo

- Engelen, G., Rimmer, V., & Joosen, W. (2021). *Troubleshooting an Intrusion
  Detection Dataset: the CICIDS2017 Case Study.* 2021 IEEE Security and Privacy
  Workshops (SPW), 7–12. https://doi.org/10.1109/SPW53761.2021.00009
- CICFlowMeter fixed build (GintsEngelen):
  https://github.com/GintsEngelen/CICFlowMeter
- CICIDS2017 (Canadian Institute for Cybersecurity, UNB).
- EVE-NG documentation: https://www.eve-ng.net/
