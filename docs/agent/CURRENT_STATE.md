# Hiện trạng (17/12/2026)

Nền: GitHub `androwall` `182ae3a`; nhánh cục bộ `capnhat-20261217` có thêm luật Tầng 2 2.5.0, đã commit `f4d7ed3` và push lên nhánh `capnhat-20261217` của `androwall` (chưa vào `main`; push `main` sẽ làm web VM 100 tự cập nhật).
Số Tầng 1/4/5 dưới đây lấy từ tài liệu của Lâm, chưa chạy lại trên máy này.

## Tầng 1 — học máy tĩnh (họ A)
- XGBoost 9 lớp, 71 đặc trưng, 4554 mẫu (Dropper 272, thêm mẫu DEX mồi). Ngưỡng nhóm 0,93 (OOF: giữ 61,9%, đúng nhóm 0,914).
- Test giữ riêng 976 mẫu: accuracy 0,87; độc bị đoán sạch 11/669, sạch bị đoán độc 6/307. OOF 3578 mẫu: accuracy 0,790.
- 42 mẫu DEX mồi gần giống nhau nằm cả train lẫn test nên 41/42 là lạc quan. Chi tiết `docs/DEX_MOI_20261216.md`.

## Tầng 2/3 — luật tĩnh (họ B)
- Luật 2.5.0 (cục bộ): `encoded_strings` chỉ tính chuỗi giải ra có nghĩa; quét payload ngoài `assets/`, `res/raw/`.
- Số Precision/Recall trong `docs/TANG2_MAU_THAT_20261210.md` là của 2.4.0; 2.5.0 chưa đo trên 380 APK.
- Đã sửa lỗi của `ac34524`: payload trùng nội dung với DEX gốc hoặc với nhau bị bỏ khỏi danh sách.
- Tầng 3: chưa có mẫu dương APK thật đã gán nhãn.

## Tầng 4 — động (họ C)
- 40 mẫu độc mới (12/12): completed 27, hooks_failed 7, not_launched 6. Agent Ollama 3b không hơn Monkey.
- Họ C có điểm trên 67 mẫu (25 sạch, 42 độc); ngưỡng 0,2501 báo nhầm 1/25 (Audible). 4/6 app Play thiếu split, không cài được.

## Tầng 5 — trọng tài
- Ngưỡng yếu/mạnh: A 0,3707/0,9044; B 0,2329/0,3646 (hiệu chỉnh với luật 2.4.0); C 0,2501/0,2501.
- **Điểm yếu lớn nhất:** 99 app Google Play sạch (đo 12/12, ngưỡng A cũ): A yếu báo nhầm 12,1%, B yếu 50,5%,
  "A yếu và B yếu" 6,1%, "A mạnh và B mạnh" 0% (`docs/TANG_5.md` 4e). Chưa đo lại với model 16/12 và luật 2.5.0.

## Kiểm tra trên máy này (17/12)
- Python 607 test OK (skipped=5); 8 tệp `tests/*.cjs` đạt.
- Pipeline tĩnh trên 5 app Google Play: 4 hoàn tất; `squareup.cash` 134 MB quá hạn 240 s; Facebook Lite bị Tầng 5 xếp `danger`
  (khớp điểm yếu nêu trên).
