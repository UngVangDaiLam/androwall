# Tầng 2 — điều chỉnh 2 luật YARA gây báo động giả (24/11/2026)

Dữ liệu: `dataset\raw_apk` — 75 app sạch, 118 app độc (Adware 17, Banking 45, Riskware 38, SMS 13,
chưa phân lớp 5); 1 APK chưa có nhãn trong `_cho_kiem_tra` bị bỏ qua. Chỉ đọc tệp, không chạy APK.
Mẫu nhỏ, **không có ý nghĩa thống kê**. Trước: `reports/yara_rules_eval_20261123_sua.json`;
sau: `reports/yara_rules_eval_20261124.json`.

## 1. Bỏ `Native_Dynamic_Linker`

Điều kiện cũ: tệp ELF có `dlopen` và `dlsym` — hàm chuẩn của gần như mọi thư viện native (JNI, Flutter, Rust).
Khớp **18/75 sạch (24%)** nhưng chỉ **14/118 độc (12%)**; ở 11 app sạch đây là luật YARA duy nhất khớp.
Bỏ không mất thông tin: nạp native vẫn được báo bởi `native_loading` (Tầng 2, lời gọi `System.loadLibrary`)
và `Native_DEX_Loader`. Tên luật được giữ trong `NO_CAPABILITY_RULES` (`retired`) để báo cáo/cache cũ còn
đọc được mà không lỗi.

## 2. Tách `DEX_Emulator_Checks` thành mạnh / yếu

Cả 5/75 app sạch khớp bản cũ là app tài chính (Sacombank, VCB, VIB, ZaloPay, Wise) — SDK chống gian lận
tự dò máy ảo. Chuỗi khớp:

| Chuỗi | Sạch | Độc |
|---|---|---|
| `goldfish` / `ranchu` / `genymotion` / `ro.kernel.qemu` | 4 / 4 / 4 / 3 | 24 / 15 / 22 / 5 |
| `/dev/socket/qemud` ($f) | 1 | 8 |
| `/system/lib/libc_malloc_debug_qemu.so` ($g) | **0** | 7 |
| `generic_x86` ($h) | **0** | 4 |

- `DEX_Emulator_Checks` (**mạnh**, vẫn tính điểm, capability `anti_analysis_hint`): ≥3 dấu hiệu **và** có ít nhất
  một trong $f/$g/$h.
- `DEX_Emulator_Checks_Weak` (**yếu**, `display_only = true`): ≥3 dấu hiệu, không có $f/$g/$h. Vẫn hiện trong danh
  sách phát hiện (gợi ý cho Tầng 4: app có thể im lặng trong sandbox) nhưng **không** vào điểm Tầng 2
  (`artifact_scan` bỏ `technique`, `code_layers.record` bỏ điểm) và **không** có capability họ B
  (`NO_CAPABILITY_RULES`, `display_only`). Hai bản loại trừ nhau.

| Luật | Sạch | Độc | Theo lớp (Adware/Banking/Malware/Riskware/SMS) |
|---|---|---|---|
| Bản cũ | 5/75 (7%) | 24/118 (20%) | 0/7/1/12/4 |
| **Mạnh** (tính điểm) | **1/75 (1%)** | 11/118 (9%) | 0/5/1/1/4 |
| Yếu (chỉ hiển thị) | 4/75 (5%) | 13/118 (11%) | 0/2/0/11/0 |

Đánh đổi: số mẫu độc được tính điểm giảm 24 → 11. Tổ hợp phổ biến nhất ở mẫu độc (`goldfish`+`ranchu`+`genymotion`,
13 mẫu) trùng tổ hợp của 2 app ngân hàng sạch, nên không tách được bằng chuỗi. 1 báo động giả còn lại: Sacombank
(có `/dev/socket/qemud`). Tập sạch có 5 app tài chính / 75 — có thể chưa đại diện.

Các luật khác không đổi so với `yara_rules_eval_20261123_sua.json`.

## 3. Ảnh hưởng tới Tầng 4

`scanner/rules/layer2.yar` dùng chung với sandbox: SHA256 mới
`7770f2215cb39409535b9b92a99c391a534318ea81d073ee099ae3b8709bdb68` (đã cập nhật trong
`docs/TANG4_CHEP_LEN_VM101.md`). `scanner/dynamic_features.py` không đổi: tệp thả ra lúc chạy khớp **bất kỳ**
luật nào (kể cả bản yếu) vẫn tính `dropped_code_payload` trọng số mặc định 0,20, vì bản thân việc thả mã khi
chạy đã đáng ngờ.
