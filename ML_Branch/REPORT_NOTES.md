# REPORT_NOTES — Hybrid IDS (ML branch)

Tài liệu này phục vụ phần báo cáo đồ án. Sau khi hoàn thiện pipeline, mỗi lần
chạy `evaluate.py` sẽ **tự động cập nhật** các mục có đánh dấu `[auto]` (nguồn
dữ liệu, train_mode, FPR từng tập, recall từng loại tấn công, WARNING, cấu
hình P/threshold, hash dữ liệu/config). Nội dung dưới đây là khung hiện tại.

## 1. Câu hỏi nghiên cứu

Huấn luyện **chỉ trên flow benign của CICIDS2017 Thứ Hai** (semi-supervised /
novelty detection) và kiểm tra khả năng phát hiện tấn công trên các ngày
Thứ Ba–Thứ Sáu + testbed thật, khi kết hợp với Snort 3.

## 2. Dữ liệu

- CICIDS2017 bản relabel của Engelen et al., WTMC 2021 (sửa lỗi flow kết thúc
  sau một gói FIN và đếm cờ PSH/URG).
- Thứ Hai: chia **theo thời gian** thành train (80%) và validation benign
  (20%, chỉ dùng tính ngưỡng).
- Thứ Ba–Thứ Sáu: **test set**, không dùng cho train/chọn P/ngưỡng.
- Testbed thật: benign chia theo thời gian thành calibrate (50%) và held-out
  (50%, chỉ đo FPR).

`[auto]` Nguồn file thật, số dòng, hash SHA-256 trích từ `MANIFEST.sha256`,
`train_mode` (A/B), thời điểm train, phiên bản sklearn/numpy/pandas.

## 3. Cấu hình đã chốt trước evaluate

- `P = 99.0` (`threshold.percentile`), cố định **trước** khi chạy evaluate.
- Flow model: 76 feature nền + 20 context feature (96), Isolation Forest
  `n_estimators=200`, `max_samples=256`, `random_state=42`, không dùng
  `contamination`/`predict()` để quyết định nhãn.
- Window model vận hành cho DoS/PortScan/BruteForce: 2 Isolation Forest
  (volume/service) trên window 60s theo `Src IP`; volume P=99.0,
  service P=99.5; alert khi một trong hai vượt ngưỡng.
- `anomaly_score = -score_samples(X)`; `is_anomaly = anomaly_score > threshold`.
- `source_timezone = America/Moncton`, `log1p = false`, `write_all_scores = true`.

`[auto]` hash config, P, threshold, model_version.

## 4. Kết quả

### 4.1 CICIDS2017 — test Tue–Fri

<!-- AUTO:CICIDS_START -->
**Run:** 2026-11-25T17:10:41Z — model `if-20261125T170931Z-dacbb0a0`, P=99.0, threshold=`0.5758672689`, config `dacbb0a0c74e…`

Data: 1,729,065 flows (443,121 attack, 1,285,944 benign) from Tue–Fri; train_mode=A.

**Overall (Tue–Fri):** Precision=27.045%, Recall=1.348%, F1=0.0257, FPR=1.253%, TP=5,974, FP=16,115, TN=1,269,829, FN=437,147. ROC-AUC=0.9149, PR-AUC=0.6762.

**Benign FPR per set** (expected `(100−P)% = 1.000%)**:

| Set | Benign flows | False positives | FPR | Expected FPR |
|---|---|---|---|---|
| Monday validation | 74,362 | 744 | 1.001% | 1.000% |
| Tuesday | 315,031 | 3,926 | 1.246% | 1.000% |
| Wednesday | 319,216 | 4,298 | 1.346% | 1.000% |
| Thursday | 360,264 | 3,687 | 1.023% | 1.000% |
| Friday | 291,433 | 4,204 | 1.443% | 1.000% |

**Per attack category** (precision/F1/AUC are one-vs-benign; other attack types are excluded from that subset):

| Category | Flows | Flagged | Recall | Precision vs benign | F1 vs benign | ROC-AUC vs benign | PR-AUC vs benign |
|---|---|---|---|---|---|---|---|
| Bot | 2,208 | 43 | 1.947% | 0.266% | 0.005 | 0.568 | 0.002 |
| DDoS | 95,123 | 75 | 0.079% | 0.463% | 0.001 | 0.967 | 0.470 |
| DoS | 177,552 | 5,796 | 3.264% | 26.452% | 0.058 | 0.966 | 0.628 |
| FTP-Patator | 3,984 | 0 | 0.000% | 0.000% | 0.000 | 0.813 | 0.009 |
| Heartbleed | 11 | 11 | 100.000% | 0.068% | 0.001 | 1.000 | 0.025 |
| Infiltration | 48 | 28 | 58.333% | 0.173% | 0.003 | 0.875 | 0.002 |
| PortScan | 159,151 | 1 | 0.001% | 0.006% | 0.000 | 0.838 | 0.269 |
| SSH-Patator | 2,988 | 2 | 0.067% | 0.012% | 0.000 | 0.836 | 0.007 |
| Web Attack | 2,056 | 18 | 0.875% | 0.112% | 0.002 | 0.758 | 0.003 |

**WARNING:** Recall for Bot is 1.947% (< 50.000%) on 2,208 flows; Recall for DDoS is 0.079% (< 50.000%) on 95,123 flows; Recall for DoS is 3.264% (< 50.000%) on 177,552 flows; Recall for FTP-Patator is 0.000% (< 50.000%) on 3,984 flows; Recall for PortScan is 0.001% (< 50.000%) on 159,151 flows; Recall for SSH-Patator is 0.067% (< 50.000%) on 2,988 flows; Recall for Web Attack is 0.875% (< 50.000%) on 2,056 flows; train_mode=A: runtime flows are cut at ~60 s pcap boundaries; FPR distribution shift vs CICIDS is expected and quantified above.

**Sensitivity curve:** `reports/fpr_recall_curve.csv`, `reports/fpr_recall_curve.png` — only an analysis; the configured threshold was not selected from it.
<!-- AUTO:CICIDS_END -->

### 4.2 Window-level detector (DoS / PortScan / BruteForce)

<!-- AUTO:WINDOWS_START -->
**Run:** 2026-11-25T17:11:21Z — window model `win-20261125T170931Z-dacbb0a0`, window=60s, config `dacbb0a0c74e…`

Unit: **window** (Src IP × 60s), 23,922 windows (22,977 benign, 945 attack).

Thresholds: volume P=99.0 (`0.5003915342`), service P=99.5 (`0.5565295488`).

**Window FPR:** 1.684% (387/22,977); **overall window recall:** 26.878% (254/945).

**Recall by attack category (window level):**

| Category | Windows | Flagged | Recall |
|---|---|---|---|
| Bot | 592 | 4 | 0.68% |
| DDoS | 21 | 21 | 100.00% |
| DoS | 71 | 55 | 77.46% |
| FTP-Patator | 63 | 63 | 100.00% |
| Heartbleed | 11 | 11 | 100.00% |
| Infiltration | 27 | 19 | 70.37% |
| PortScan | 28 | 20 | 71.43% |
| SSH-Patator | 64 | 61 | 95.31% |
| Web Attack | 68 | 0 | 0.00% |

**WARNING:** Window recall for Bot is 0.676% (< 50.000%) on 592 windows; Window recall for Web Attack is 0.000% (< 50.000%) on 68 windows

Window model phát hiện hành vi nhiều flow; không thay thế flow-level FPR. Dùng cho DoS/PortScan/BruteForce, kết hợp Snort/correlation.
<!-- AUTO:WINDOWS_END -->

### 4.3 Testbed thật

<!-- AUTO:TESTBED_START -->
Chưa có kết quả. Chạy calibrate split + threshold, sau đó:
`python src/evaluate.py --dataset testbed --config config.yaml`
<!-- AUTO:TESTBED_END -->

Ghi chú chung: FPR kỳ vọng theo thiết kế là `(100 − P)%`; FPR trên benign
testbed chỉ đo trên phần held-out. Các đường FPR–Recall theo nhiều P chỉ là
phân tích độ nhạy, **không dùng để chọn ngưỡng**.

## 5. WARNING đã phát sinh

`[auto]` Danh sách WARNING từ log/report, đặc biệt:

- FPR benign Tue–Fri vượt mục tiêu quá 2 lần.
- Recall một loại tấn công thấp bất thường.
- Chênh lệch extractor/feature list; lỗi file/thư mục runtime.

Không điều chỉnh ngưỡng để làm đẹp số liệu. Nếu FPR lệch, ghi nhận và phân
tích nguyên nhân.

## 6. Hạn chế đã biết

1. **Lệch phân phối** giữa CICIDS2017 (testbed học thuật) và testbed thật;
   ngưỡng percentile học trên Thứ Hai vì vậy có thể cho FPR khác thiết kế.
2. **Flow bị cắt ở ranh giới pcap 60 s**: CICFlowMeter runtime thấy flow cụt
   ở biên file, khác flow trọn vẹn trong CSV CICIDS2017 (đặc biệt nếu
   `train_mode=A`).
3. **Detector theo từng flow** có thể kém với PortScan/Brute Force vì mỗi flow
   riêng lẻ ít bất thường; cần tương quan nhiều flow/worker để bổ khuyết.
4. **Ngưỡng percentile luôn cho FPR khác 0 theo thiết kế** (khoảng
   `100 − P`% flow benign vượt ngưỡng trên phân phối tham chiếu), nên một phần
   alert là nhiễu; cần Snort/correlation để giảm false positive.
5. **Window-level không phải flow-level**: window model đạt FPR 1.684% trên
   benign **windows** và recall DoS 77.5%, PortScan 71.4%, FTP 100%,
   SSH 95.3%; nhưng alert window (Src IP × 60s) phải được worker correlation
   xử lý riêng, không được cộng vào flow-level FPR. Bot/Web Attack vẫn kém.
6. Window hiện là cửa sổ 60s trong từng CSV; window bị cắt ở biên file có thể
   under-count. Chưa calibrate threshold window trên testbed thật.

## 7. Trích dẫn

Engelen, G., Rimmer, V., & Joosen, W. (2021). *Troubleshooting an Intrusion
Detection Dataset: the CICIDS2017 Case Study.* 2021 IEEE Security and Privacy
Workshops (SPW), 7–12. https://doi.org/10.1109/SPW53761.2021.00009
