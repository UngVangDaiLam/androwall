# Tầng 2 — đánh giá từng kỹ thuật trên APK thật (10/12/2026)

## Vì sao làm

Nghiệm thu Tầng 2 trước đây (`NGHIEM_THU_TANG_2_3.md`) dùng 24 APK **tổng hợp**; các kỹ thuật native, payload,
chuỗi mã hoá, tên ngắn chỉ có 1–2 mẫu dương. Đợt này đo trên **APK thật** với nhãn chuẩn gán độc lập.

## Dữ liệu

`dataset\raw_apk` (thư mục `malicious` là liên kết sang `F:\AndroWall\malicious`): **380 APK** khác SHA256 —
111 sạch (thư mục `benign`: F-Droid và Google Play/APKPure; trạng thái VirusTotal xem `benign_gplay_manifest.csv`), 265 độc (Adware 25, Banking 45, Dropper 30, Malware 5, RAT 40,
Ransomware 28, Riskware 27, SMS 25, Spyware 40), 4 chưa kiểm tra. Chỉ đọc tệp, **không cài/chạy APK**, không dùng mạng.

## Cách gán nhãn (độc lập với bộ quét)

`scripts/label_layer2_real.py` tự đọc ZIP và bảng DEX (string/type/method/class), **không import `scanner/` hay
Androguard**, chạy **trước** Tầng 2. Kết quả: `reports/layer2_real_20261210/labels_v2.json` (+ `.csv`), mỗi mẫu có
bằng chứng (tệp payload, chuỗi đã giải, package bị rút gọn tên).

| Kỹ thuật | Nhãn "Có" khi | "Chưa xác định" khi |
|---|---|---|
| native_loading | DEX tham chiếu `System/Runtime.load(Library)` **và** APK có tệp ELF | có lời gọi nhưng không có ELF; DEX hỏng |
| embedded_payload | tệp ngoài `lib/` và ngoài `classesN.dex` ở gốc có đầu tệp DEX/ELF/ZIP chứa `.dex` | — |
| encoded_strings | chuỗi hằng ≥16 ký tự Base64 **giải ra** DEX/ZIP/ELF hoặc văn bản ASCII đọc được | DEX hỏng |
| name_obfuscation | một package có ≥30 lớp và ≥50% tên lớp ≤2 ký tự | DEX hỏng |
| dynamic_loading | DEX tham chiếu DexClassLoader/InMemoryDexClassLoader/PathClassLoader/DelegateLastClassLoader/DexFile | DEX hỏng |
| reflection | DEX tham chiếu `Method.invoke`, `Class.forName/getMethod/getDeclaredMethod` | DEX hỏng |

Nhãn chuỗi mã hoá **chặt hơn** bộ quét (bộ quét chỉ xét hình dạng chuỗi ≥80 ký tự), nên đo được báo động giả.
Bản đầu từng gán nhầm tên định danh (`SystemJobScheduler`) và dãy số; đã siết (phải giải ra ASCII, bỏ số/hex thuần)
**trước khi** chạy Tầng 2; có test trong `tests/test_label_layer2_real.py`.

## Thay đổi bộ quét để đo được

Tầng 2 chỉ giữ 100 phát hiện; ở lượt đầu **108/212** báo cáo bị cắt và bộ chấm phải loại (không thấy luật trong danh
sách đã cắt ≠ không có). Đã thêm `rule_counts` (số phát hiện theo luật, đếm **trước** khi cắt) vào kết quả
`scanner/code_layers.py`; `scripts/evaluate_layers.py` dùng nó khi chấm cả APK (chấm theo phạm vi lớp vẫn loại như cũ).
Không đổi điểm, luật hay giao diện. Sao lưu: `*.bak-20261210-rulecounts`.

## Kết quả (`summary.json`, `evaluation_merged.json`)

Chạy: `scripts/run_benchmark.py` → `run3/` (380/380 báo cáo, 3 luồng, 180 s/APK).
Mẫu bị loại khỏi chấm: 15 phân tích không khả dụng + 24–27 phân tích dở dang (đa số app sạch rất lớn, hết thời
gian) + nhãn "chưa xác định". Bộ chấm được: **80/111 sạch, 257/265 độc**; 4 mẫu "chưa kiểm tra" đều bị loại.

| Kỹ thuật | Dương (sạch/độc) | Âm | TP | FP | FN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| native_loading | 97 (36/61) | 208 | 97 | 0 | 0 | 1,00 | 1,00 | 0,00 |
| embedded_payload | 39 (1/38) | 298 | 24 | 1 | 15 | 0,96 | 0,62 | 0,003 |
| encoded_strings | 59 (10/49) | 278 | 43 | 69 | 16 | 0,38 | 0,73 | 0,25 |
| name_obfuscation | 127 (40/87) | 210 | 72 | 5 | 55 | 0,94 | 0,57 | 0,02 |
| dynamic_loading | 129 (10/119) | 208 | 129 | 0 | 0 | 1,00 | 1,00 | 0,00 |
| reflection | 324 (78/246) | 13 | 324 | 1 | 0 | 1,00 | 1,00 | 0,08 |

Mẫu dương theo lớp độc (để biết kỹ thuật nào còn ít mẫu):

| Kỹ thuật | Adware | Banking | Dropper | Malware | RAT | Ransomware | Riskware | SMS | Spyware |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| native_loading | 10 | 13 | 11 | 2 | 5 | 4 | 4 | 3 | 9 |
| embedded_payload | 6 | 6 | 2 | 0 | 6 | 3 | 6 | 6 | 3 |
| encoded_strings | 8 | 9 | 2 | 0 | 6 | 2 | 8 | 10 | 4 |
| name_obfuscation | 23 | 15 | 1 | 1 | 9 | 4 | 5 | 14 | 15 |

## Đọc kết quả

- **native_loading, dynamic_loading, reflection ~1,00**: định nghĩa nhãn gần trùng cách bộ quét tìm lời gọi API, nên
  con số chủ yếu chứng minh bộ quét **đọc đúng** APK thật, không chứng minh khả năng phân biệt mã độc.
  Reflection có ở 78/80 app sạch — không dùng làm dấu hiệu độc một mình.
- **embedded_payload — 15 FN**:
  - 7 là lỗ hổng thật của bộ quét: `artifact_scan` chỉ xét `assets/` và `res/raw/`, bỏ sót APK/DEX giấu trong
    `res/drawable/image_1.png` (3 mẫu), `res/9W`, tệp `*.temp` tên Unicode ở gốc, `assets.dex` ở gốc.
  - 8 là DEX đặt **tên mục ZIP bất thường** (`//classes.dex`, `META-INF/classes.dex`, `classes.dex/classes2.dex`) —
    thủ thuật làm rối công cụ phân tích. Theo định nghĩa đã chốt là dương; nếu coi đây là kỹ thuật riêng thì
    recall payload "giấu trong tài nguyên" là 24/31 = 0,77.
  - 1 FP: `google-play-services.jar` chỉ chứa `.class` (không chạy trực tiếp trên Android) — bộ quét tính JAR là payload.
- **encoded_strings — điểm yếu nhất**: 69 FP vì bộ quét gắn cờ mọi chuỗi ≥80 ký tự trông giống Base64; trong các
  mẫu FP, toàn bộ 1.065 chuỗi được liệt kê trong báo cáo đều giải ra nhị phân không có nghĩa hoặc không giải được (khoá, chứng chỉ, mã băm).
  16 FN là chuỗi mã hoá ngắn 28–60 ký tự (vd tên API, URL) — dưới ngưỡng 80.
- **name_obfuscation — 55 FN**: bộ quét gộp lớp theo nguồn (ứng dụng / thư viện / chưa rõ) và tính tỉ lệ trên cả
  nhóm, nên package bị R8 rút gọn bị pha loãng bởi hàng nghìn lớp khác: lớp ở package gốc (13 mẫu), thư viện
  `j$` (desugar, 7), `anywheresoftware/b4a` (4)… Nhãn tính theo **từng package** nên bắt được.

## Giới hạn

- Nhãn do một người thiết kế, chưa có người thứ hai review mù. Đây là tập **development** (đã nhìn lỗi), không phải held-out.
- Nhãn không bắt chuỗi mã hoá kiểu XOR/AES tự viết, payload mã hoá toàn phần, hay lớp tên dài nhưng vô nghĩa.
- 31 app sạch lớn bị loại do phân tích dở dang/hết giờ → FPR trên tập sạch đo trên 80 app, thiên về app nhỏ.
- Trong lúc chạy `run3`, `scanner/capabilities.py` bị sửa 1 dòng chú thích (Volley) bởi phiên khác; tệp này không nằm
  trên đường Tầng 2 nên `run_benchmark` báo "detector changed" và không ghi `evaluation.json`; đánh giá được tạo lại
  bằng `scripts/summarize_layer2_real.py` (cùng hàm `evaluate`).

## Tái lập

```powershell
.\venv\Scripts\python.exe -X utf8 -I scripts\label_layer2_real.py dataset\raw_apk --output reports\layer2_real_NEW\labels_v2.json
.\venv\Scripts\python.exe -X utf8 -B -m scripts.run_benchmark reports\layer2_real_NEW\labels_v2.json --output-dir reports\layer2_real_NEW\run3 --workers 3
.\venv\Scripts\python.exe -X utf8 -B scripts\summarize_layer2_real.py reports\layer2_real_NEW --labels labels_v2.json --runs run3
```

## Cập nhật 11/12/2026 — luật 2.5.0 (siết `encoded_strings`, mở rộng quét payload)

Hai sửa đổi nhắm đúng hai điểm yếu của bảng kết quả ở trên. **Chưa chạy lại trên 380 APK thật** (APK độc nằm ở
`F:\AndroWall` bên máy Lâm, không có trên máy này), nên chưa có số Precision/Recall mới; số liệu cũ ở trên là của luật 2.4.0.

| Thay đổi | Mục tiêu | Tệp |
|---|---|---|
| `encoded_candidate` chỉ nhận chuỗi Base64 **giải ra DEX/ZIP/ELF hoặc văn bản ASCII đọc được**; hạ độ dài tối thiểu 80 → 28; loại chuỗi toàn hex/chữ số | 69 FP (khóa, chứng chỉ, mã băm) và 16 FN chuỗi ngắn | `scanner/code_layers.py` |
| `scan_artifacts` đọc 4 byte đầu của mọi tệp ngoài `assets/`, `res/raw/`, `lib/`, `classesN.dex`; nếu là DEX/ELF/ZIP thì quét như payload nhúng. Bắt `res/drawable/*.png`, tệp gốc `assets.dex`, tên mục ZIP lạ (`//classes.dex`, `META-INF/classes.dex`) | 7 + 8 FN của `embedded_payload` | `scanner/artifact_scan.py` |
| JAR chỉ chứa `.class` không còn là payload (cần `classes.dex` mới nạp được trên Android) | 1 FP `google-play-services.jar` | `scanner/artifact_scan.py` |

Đo trên **229 APK sạch có trong máy** (Google Play + F-Droid), chỉ phía báo nhầm, đọc chuỗi trong `classesN.dex`:

| Luật | App có ≥ 1 chuỗi gần-mã-hóa | Tổng chuỗi |
|---|---:|---:|
| 2.4.0 (≥ 80 ký tự, hình dạng Base64) | 24/229 (10,5%) | 473 |
| 2.5.0 (giải ra có nghĩa, ≥ 28 ký tự) | 5/229 (2,2%) | 10 |

10 chuỗi còn lại đều là Base64 hợp lệ trong app sạch (JSON cấu hình, khóa API lưu dạng Base64, thông điệp thư viện), nên vẫn chỉ là chỉ báo.

Đánh đổi: chuỗi mã hóa thật bằng AES/XOR giải ra nhị phân ngẫu nhiên, không phân biệt được với khóa/mã băm, nên **không còn bị bắt**
(nhãn `encoded_strings` của Lâm cũng không bắt loại này). Hạ ngưỡng xuống 28 ký tự có thể tăng FP chuỗi văn bản ngắn
— cần đo lại trên tập có APK độc. Nhãn v2 là tập development; sửa luật dựa trên lỗi của nó thì kết quả sau sửa cũng là development.

Chạy lại (máy có dữ liệu):

```powershell
.\venv\Scripts\python.exe -X utf8 -B -m scripts.run_benchmark reports\layer2_real_20261210\labels_v2.json --output-dir reports\layer2_real_20261211\run4 --workers 3
.\venv\Scripts\python.exe -X utf8 -B scripts\summarize_layer2_real.py reports\layer2_real_20261211 --labels labels_v2.json --runs run4
```

Test: `tests/test_artifact_scan_scope.py` (12 test), cập nhật `tests/test_code_layers.py`; toàn bộ 591 test đạt.
