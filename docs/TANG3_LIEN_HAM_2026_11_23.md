# Tầng 3 — nguồn trạm phát và rule liên hàm 1 bước (23/11/2026)

Luật Tầng 3: **2.2.0 → 2.2.1 → 2.3.0** (`scanner/code_layers.py`). Chỉ phân tích tĩnh (Androguard);
không cài/chạy APK. Mẫu nhỏ, **không có ý nghĩa thống kê** — số liệu dưới đây minh họa phương pháp.

## 1. Thay đổi

| Phiên bản | Thay đổi |
|---|---|
| 2.2.1 | Thêm nguồn `GsmCellLocation.getLac` / `getCid` (mã vùng/mã trạm phát → vị trí gần đúng), nhóm **Vị trí** |
| 2.3.0 | Rule mới `sensitive_network_call_chain`: nguồn và đích mạng ở **hai hàm gọi trực tiếp nhau (1 bước)** |

Rule liên hàm (tách riêng khỏi `sensitive_network_same_method`, `flow_confirmed: false`):

- `source_caller_to_sink_callee`: hàm A có nguồn, gọi thẳng hàm B có đích mạng, B **nhận tham số**;
- `sink_caller_to_source_callee`: hàm B có đích, gọi thẳng hàm A có nguồn, A **trả về giá trị**;
- `common_caller`: hàm C gọi cả A (có nguồn, trả về giá trị) lẫn B (có đích, nhận tham số).

Chỉ xét lời gọi tới hàm **trong app** (bỏ thư viện ngoài, hàm ảo/interface không có thân, tự gọi lại).
Hàm đã có cả nguồn và đích (đã báo "cùng hàm") không báo thêm. Mức `low` (mã app/chưa rõ) hoặc `info`
(thư viện), trọng số `10 + 3×số loại dữ liệu` so với `20 + 5×` của rule cùng hàm. Ở Tầng 5
(`scanner/capabilities.py`) rule mới dùng chung ánh xạ loại dữ liệu → capability; gộp theo **max** nên
không cộng dồn với rule cùng hàm. Chuỗi gọi (hàm, vai trò, vị trí lệnh gọi) ghi trong `chains`.

**Vì sao 1 bước, không 2**: `scripts/layer3_taintbench_call_distance.py` đo 86 luồng mạng khác hàm của
TaintBench trên đồ thị gọi tĩnh (`reports/layer3_taintbench_khoangcach.json`):

| Khoảng cách | Luồng | Nguồn thuộc danh sách Tầng 3 |
|---|---|---|
| Gọi trực tiếp 1 bước | 14 | 10 |
| 2 bước | 2 | **0** |
| Cùng một hàm gọi chung | 2 | 1 |
| Qua trường (field) | 9 | 0 |
| Xa hơn | 44 | 26 |
| Không tìm thấy hàm trong DEX | 15 | 6 |

Bước thứ 2 không thêm luồng nào có nguồn Tầng 3 mà tăng rủi ro báo động giả.

## 2. Sửa script đánh giá TaintBench

`scripts/eval_layer3_taintbench.py` trước 23/11 không chuẩn hoá tên lớp lồng: nhãn TaintBench viết
`ProxyService.PollerThread`, Androguard viết `ProxyService$PollerThread;` → phát hiện đúng trong lớp lồng
bị tính là trượt. Đã sửa (`$` → `.`) và đo lại 2.2.0 bằng script đã sửa: số không đổi (2.2.0 không có phát
hiện nào trong lớp lồng). Từ 2.3.0, một luồng khớp nếu hàm nguồn hoặc hàm đích của luồng là hàm giữ phát
hiện **hoặc bất kỳ hàm nào trong chuỗi gọi**; cột `detected_by` ghi rule đã bắt.

## 3. Kết quả trên TaintBench

39 APK mã độc thật; 27 app có luồng rò rỉ ra mạng; 95 luồng mạng, trong đó 9 cùng hàm, 86 khác hàm.

| Luật | Luồng mạng bắt được | Cùng hàm | Khác hàm | App có luồng mạng bị đánh dấu | Phát hiện ngoài nhãn |
|---|---|---|---|---|---|
| 2.2.0 | 2/95 (2,1%) | 2/9 | 0/86 | 1/27 | 1 |
| 2.2.1 | 3/95 (3,2%) | 3/9 | 0/86 | 2/27 | 1 |
| 2.3.0 | **7/95 (7,4%)** | 3/9 | **4/86** | **5/27 (18,5%)** | 5 |

Báo cáo: `reports/layer3_taintbench_220.json`, `_221.json`, `_230.json`.

Ghi chú trung thực:
- Khớp ở **mức hàm** (lỏng). Trong 4 luồng khác hàm, luồng `findViewById → execute` (fakebank) khớp do
  trùng hàm, còn phát hiện ở đó thuộc nhóm "Định danh thuê bao". Tính chặt (API nguồn đúng nhóm): **6/95**.
- 4 luồng khác hàm bắt thêm: exprespam (`getLine1Number`, `managedQuery`), fakebank (`getSimSerialNumber`, +1 khớp lỏng).
- "Ngoài nhãn" đều nằm trong app độc (vd fakebank đọc SMS/danh bạ rồi gửi đi; hummingbad gửi IMEI):
  nhãn TaintBench không đầy đủ nên **không** coi là báo động giả.
- Vẫn trượt nhiều: nguồn không thuộc Tầng 3 (`File`, `getStringExtra`, `getMacAddress`, `createFromPdu`…),
  đích không có trong danh sách (BaiduBCS `putObject`), luồng qua trường hoặc xa hơn 1 bước.

## 4. Báo động giả trên tập sạch

`scripts/eval_layer3_benign.py dataset\raw_apk\benign` → `reports/layer3_benign_230.json`.
75 app sạch (Google Play/APKPure/F-Droid); 70 `completed`, 5 `partial` (giới hạn sẵn có của vòng quét
hàm: 250.000 hàm hoặc 90 giây — app ngân hàng/ví lớn), tổng 1.154 giây.

| Rule | App sạch bị đánh dấu (trên 70 completed) | Kể cả `partial` (trên 75) |
|---|---|---|
| Cùng hàm | 0/70 | 0/75 |
| Liên hàm 1 bước | **1/70** | **2/75** |

Hai app: seafile (đọc tài khoản `AccountManager.getAccountsByType` → đồng bộ qua `retrofit2.Call.execute`)
và ZaloPay (`Location.getLatitude/getLongitude` → `okhttp3.Call.enqueue`). Mẫu hình đúng, mục đích hợp pháp —
giới hạn vốn có của phân tích tĩnh (không biết ý đồ). Do đó rule ở mức `low`, cần Tầng 4 xác nhận.

## 5. AndroTruth (chưa đo)

Chưa có `ABUSECH_AUTH_KEY` → 48 app có nhãn DroidBox (`strong` 9, `payload_only` 11, `weak` 28) chưa có APK.
Khi có khóa: xem `docs/DU_LIEU_2026_11_23.md` mục 1; `eval_layer3_androtruth.py` dùng `data_types` nên
tự tính cả rule liên hàm.
