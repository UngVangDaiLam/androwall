# Hiện trạng (20/12/2026)

Nền (20/12): `androwall/main` = `76a5e58` (Lâm gộp E7 `989c4a2`, rồi nhánh `capnhat-20261217` ở `b33d424`: luật 2.5.0 + `b_support_only`; sau đó người dùng cho phép triển khai mô hình A mới `76a5e58`). VM 100 tự cập nhật từ `main`; chưa xác minh trên server. Các mục có ngày 17–19/12 bên dưới là lịch sử; mục mới nhất ở cuối.
Số Tầng 1/4/5 dưới đây lấy từ tài liệu của Lâm, chưa chạy lại trên máy này.

## Tầng 1 — học máy tĩnh (họ A)
- XGBoost 9 lớp, 71 đặc trưng, 4554 mẫu (Dropper 272, thêm mẫu DEX mồi). Ngưỡng nhóm 0,93 (OOF: giữ 61,9%, đúng nhóm 0,914).
- Test giữ riêng 976 mẫu: accuracy 0,87; độc bị đoán sạch 11/669, sạch bị đoán độc 6/307. OOF 3578 mẫu: accuracy 0,790.
- 42 mẫu DEX mồi gần giống nhau nằm cả train lẫn test nên 41/42 là lạc quan. Chi tiết `docs/DEX_MOI_20261216.md`.

## Tầng 2/3 — luật tĩnh (họ B)
- Luật 2.5.0 (cục bộ): `encoded_strings` chỉ tính chuỗi giải ra có nghĩa; quét payload ngoài `assets/`, `res/raw/`.
- Lâm đã chạy 2.5.0 trên 380 APK (18/12, `status=completed`, commit `0a572b1`): `encoded_strings` F1 0,503→0,938 (FP 69→0, 7 TP thành FN), `embedded_payload` F1 0,750→0,987 (Recall 0,615→1,0), `name_obfuscation` 0,706→0,702, còn lại ~1,0. Kết quả: `reports/layer2_real_20261210/r250/` (`SO_SANH_L2.md`). 380 APK là tập phát triển, số có thể lạc quan.
- Số trong `docs/TANG2_MAU_THAT_20261210.md` là của 2.4.0, kèm phần cập nhật 2.5.0.
- Đã sửa lỗi của `ac34524`: payload trùng nội dung với DEX gốc hoặc với nhau bị bỏ khỏi danh sách.
- Tầng 3: chưa có mẫu dương APK thật đã gán nhãn.

## Tầng 4 — động (họ C)
- 40 mẫu độc mới (12/12): completed 27, hooks_failed 7, not_launched 6. Agent Ollama 3b không hơn Monkey.
- Họ C có điểm trên 67 mẫu (25 sạch, 42 độc); ngưỡng 0,2501 báo nhầm 1/25 (Audible). 4/6 app Play thiếu split, không cài được.
- 21/12 (Lâm, VM 101/113, hybrid/90 s/Frida, `lam_20261221/`): 9/40 app Play đo được (31 split chưa cài), hook 30/30; **6/9 C>0** (đính chính của Lâm), 3/9 có hành vi ghi nhận; 3 app Agent thao tác ít (carscanner, memrise, automate). Thêm C **không đổi mức** app nào (4 danger/2 caution/3 safe); luật hiện tại không cho C hạ mức → C không giảm được 9,6%. automate C=0,05 do +0,05 ngữ cảnh (gốc 0,0).
- 22/12 (Lâm, 19 app split Play, `lam_20261222/`): họ C đo được 26/40 (2 crash sớm: brilliant SIGSEGV, khanacademy AssertionError; 12 chưa có gói). **C > 0,2501 ở 8/26 (30,8%; KTC95 16,5–50,0)** — cao hơn nhiều so với 1/25 lúc hiệu chỉnh. Cảnh báo (≥caution) 10/26 → 14/26; danger 8 → 11. 16 app ngẫu nhiên: 0/16 → 4/16 (25%; bỏ 2 app khác bản còn 3/14). 4 app bị nâng: vnexpress, wastickerapp, iStoria (safe→danger, B+C), bistrobridge (safe→warning, chỉ C; gọi `which su`). Nguyên nhân: B vượt ngưỡng ở hầu hết app Play nên chỉ cần C vượt là đủ 2 họ. => 9,6% là số khi chưa bật Tầng 4; khi Tầng 4 bật báo nhầm sẽ cao hơn. Chưa đổi ngưỡng/luật. 3 app khác bản A (live.translator, rvappstudios, iStoria): Lâm quét lại A; classroom A=0,5386 (Lâm) vs 0,5589 (An) cùng hash — chưa rõ.

## Tầng 5 — trọng tài
- Ngưỡng yếu/mạnh: A 0,3707/0,9044; B 0,2329/0,3646 (hiệu chỉnh với luật 2.4.0); C 0,2501/0,2501.
- **Điểm yếu lớn nhất:** 99 app Google Play sạch (đo 12/12, ngưỡng A cũ): A yếu báo nhầm 12,1%, B yếu 50,5%,
  "A yếu và B yếu" 6,1%, "A mạnh và B mạnh" 0% (`docs/TANG_5.md` 4e). Chưa đo lại với model 16/12 và luật 2.5.0.

## Đo báo nhầm app Google Play mới (18/12, model 16/12 + luật 2.5.0, timeout 600 s, 1 luồng)
- 97 app Play sạch không có trong tập train của Lâm (`reports/local/sach_20261218/ket_qua_play_moi.csv`); 92 có điểm A/B (completed 55, partial 37; timeout 3, rejected 2).
- A ≥ yếu 23/92 (25%), A ≥ mạnh 6/92 (6,5%); B ≥ yếu 78/92 (85%), B ≥ mạnh 28/92 (30%); A và B cùng yếu 19/92 (21%), cùng mạnh 3/92 (3%). Mức Tầng 5: danger 19, warning 24, caution 39, safe 8 trên 97.
- Tệ hơn số cũ (12/12: A yếu 12,1%, B yếu 50,5%): app mới lớn hơn và luật 2.5.0 giữ đủ tổ hợp nên điểm B không còn là cận dưới. **Vượt xa 5%: cần thêm app sạch vào train/hiệu chỉnh A và B.**

## Train lại Tầng 1 với app Play (19/12, ứng viên chưa triển khai)
- Thêm 49/97 app Play mới vào train (4603 mẫu, Benign 1621); 48 app giữ riêng (45 có điểm B). Model: `models_candidate/play_20261219/`; OOF: `reports/local/retrain_20261218/oof_play_20261219.csv`; ngưỡng A mới (OOF): yếu 0,3235, mạnh 0,9301 (cũ 0,3707/0,9044).
- Trên 48 app giữ riêng: model cũ A yếu 16/48 (33%), mạnh 5/48; model mới 12/48 (25%) và 2/48 ở ngưỡng cũ; ngưỡng mới yếu 12/48, mạnh 2/48. Giảm nhưng chưa đạt 5%.
- Lần 2 (19/12): thêm 22 app Play tải mới (tổng 71 app Play trong train; 4625 mẫu): `models_candidate/play_20261219b/`, OOF `oof_play_20261219b.csv`, ngưỡng A OOF yếu 0,3332 / mạnh 0,9257. Trên 48 app giữ riêng: A yếu 8/48 (17%), mạnh 3/48 (ngưỡng cũ); ngưỡng mới cho kết quả tương tự. Xu hướng giảm đều khi thêm app Play (33% → 25% → 17%) nhưng chưa đạt 5%. Chưa triển khai.
- Họ B: app Play có B trung vị 0,34, F-Droid 0,18. Ngưỡng B 5% tính từ F-Droid 220 + Play 47 là 0,3636 nhưng vẫn vượt 17/45 app Play giữ riêng (38%); mức 1% là 0,4614 vượt 2/45. B tĩnh gần như không phân biệt được app thương mại lớn; chưa đổi ngưỡng.
- Hướng tiếp: thêm nhiều app sạch Play (cần mạng + VT key), hoặc coi B chỉ là bằng chứng phụ khi A không báo.

## Tầng 5: họ B chỉ hỗ trợ (19/12, trên nhánh, chưa vào `main`)
- Cờ `b_support_only` trong `models/arbiter_thresholds.json` (đã bật trên nhánh): B vượt ngưỡng một mình không tự báo động, chỉ xác nhận chéo với A/C. `families_over` vẫn ghi B vượt; kết quả có `b_support_only: true`.
- Đo: 92 app Play mới: mức Tầng 5 cũ caution 39/warning 24/danger 19/safe 10 → mới safe 69/danger 19/caution 2/warning 2. 160 mẫu độc có nhãn (điểm B luật 2.4.0, A từ OOF): phát hiện không đổi (safe 6/caution 9/warning 75/danger 70 ở cả hai); 89 app sạch: caution 3→1.
- Còn 19/92 danger do A yếu và B yếu cùng vượt: phải giảm báo nhầm của họ A (thêm app Play sạch). 621 test OK. Push `main` sẽ đổi hành vi web VM 100: báo Lâm.

## Kiểm tra trên máy này (17/12)
- Python 607 test OK (skipped=5); 8 tệp `tests/*.cjs` đạt.
- Pipeline tĩnh trên 5 app Google Play: 4 hoàn tất; `squareup.cash` 134 MB quá hạn 240 s; Facebook Lite bị Tầng 5 xếp `danger`
  (khớp điểm yếu nêu trên).

## Triển khai mô hình A mới (20/12, `76a5e58` trên `main`)
- Dữ liệu: tải 1712 APK Play vào `D:\apk_benign` (SHA khớp, 0 trùng; chưa kiểm VT lúc tải). Trích đặc trưng 254 app ≤150 MB (Pool(2, maxtasksperchild=1); Pool thường bị MemoryError sau app lớn); `static_features_v5_play.csv` 4851 mẫu (Benign 1869), `static_features_play_hold3.csv` 202 app giữ riêng.
- Mô hình `play_20261220b` → `models/`. Ngưỡng A (OOF) yếu 0,3159 / mạnh 0,8933 (cũ 0,3707/0,9044); ngưỡng nhóm 0,93→0,95 (quy tắc cũ). Test 848 passed (Lâm chạy trên b33d424 và 76a5e58: 851 đạt, 11 skip; báo cáo dùng số của Lâm). VM 100 đã xác minh chạy 76a5e58.
- 202 app giữ riêng, 190 có VT 0 phát hiện (11 không có trên VT, 1 app có 1 engine báo): A yếu cũ 58/190 (30,5%) → mới 15/190 (7,9%); mạnh 13/190 (6,8%) → 3/190 (1,6%). Chưa đạt 5%.
- Đo đầu-cuối Tầng 5 (luật 2.5.0 + `b_support_only` + model mới, timeout 300 s, một luồng, chưa có họ C) trên **114** app Play giữ riêng đã được VT xác nhận (70 ngẫu nhiên + 44 app ≤60 MB mở rộng; 40 app chưa đo do quá lớn/RAM): safe 84, caution 4, **danger 11 (9,6%; KTC95 ~5,5–16,5%)**, unknown 15 (Tầng 2 `partial`). Số 3/70 (4,3%) của lượt đầu là lạc quan. A ≥ yếu 14/114 (12,3%), B ≥ yếu 93/114 (81,6%) → danger ≈ A vượt ngưỡng; xác nhận chéo A–B giúp ít. Trên 216 mẫu độc có A (OOF) và B (2.5.0): danger 54,6% (A yếu một mình 95,8%); nâng ngưỡng B yếu lên 0,35/0,47 đưa danger sạch 4,4%/1,8% nhưng mẫu độc 30,6%/10,6%. Chưa đổi ngưỡng; cần họ C độc lập. `reports/local/retrain_20261218/ket_qua_e2e_hold.csv` + `ket_qua_e2e_hold2.csv`.
- VT 231 app Play trong tập train: 202 tìm thấy, 199 có 0 phát hiện, 3 có đúng 1 engine báo, 29 không có trên VT (`vt_train_play.csv`).
- Họ B (luật 2.5.0, điểm mẫu độc của Lâm `family_b_scores_doc_luat250.csv`, 263 mẫu có điểm; sạch 98 F-Droid + 92 Play): ngưỡng 5%/1% là 0,470/0,577 nhưng chỉ phát hiện 9,9%/0,4% mẫu độc; ngưỡng đang chạy 0,2329/0,3646 vượt 56% sạch và 56% độc. B không phân biệt độc/sạch một mình → giữ `b_support_only`, không đổi ngưỡng B.
- Họ C (gói Lâm 18–19/12: 41 app sạch có A+C, 59 mẫu độc khớp OOF): ngưỡng vẫn ~0,25 (phát hiện 57,6% ở báo động giả 4,9%); không đổi.
- Rollback: `git revert 76a5e58` rồi push thường (không force).
