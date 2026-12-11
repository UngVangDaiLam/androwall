# Hiện trạng (11/12/2026)

Bản cũ (tới 23/11) lưu ở `CURRENT_STATE.md.bak-20261211`; số liệu trong đó đã lỗi thời.

## Tầng 1 — học máy tĩnh (họ A)
- Model triển khai: XGBoost 2.0.3, 9 lớp, 71 đặc trưng, train trên 4511 mẫu
  (Benign 1572, Banking 838, SMS 599, Spyware 598, RAT 473, Dropper 230, Adware 92, Riskware 71, Ransomware 38).
- Tách nhóm chống rò rỉ: test ngoài 980 mẫu, OOF 5 fold theo nhóm trên 3531 mẫu phát triển.
- Test ngoài: accuracy 0,874 (Benign-only 0,350), macro F1 0,74; nhị phân bỏ sót 16/637 độc, báo nhầm 10/343 sạch.
- OOF: accuracy 0,788, macro F1 0,62; SMS hay bị nhầm sang Banking (220/437).
- Ngưỡng "chưa xác định loại" τ = 0,86 chọn trên OOF: giữ 67,2%, độ chính xác nhóm 0,925 (không ngưỡng 0,726).
- Bản 5 lớp cũ: `models/*.bak-20261211`. Chi tiết: `docs/TANG1_9LOP_20261211.md`.

## Tầng 2/3 — luật tĩnh (họ B)
- Luật 2.4.0 (Volley `RequestQueue.add` thêm sau khi xem mẫu Projectspy → mẫu đó là dữ liệu phát triển).
- Đo trên APK thật: `docs/TANG2_MAU_THAT_20261210.md`.
- Điểm B trên 302 mẫu 9 nhóm: recall đơn lẻ 0,48, FPR 0,046; yếu với Ransomware.

## Tầng 4 — động (họ C)
- Web connector → `layer4_gate` → `run_sample.py`, khôi phục VM 113 và verify sau mỗi lượt.
- 26 app sạch (monkey + Frida): 23 dùng được, khôi phục 26/26, chặn mạng 7/7 đích, điểm C sạch tối đa 0,25.
- **20 mẫu độc thật (11/12)**: 15 có điểm C, 2 `hooks_failed`, 3 `not_launched`; khôi phục 21/21 `auto_verified`, chặn 7/7.
  C vượt ngưỡng 7/15 (Banking 3/3; Dropper, RAT, SMS, Spyware 1 mỗi nhóm; Adware, Ransomware, Riskware 0). Xem `docs/TANG_5.md` mục 4d.

## Tầng 5 — trọng tài
- Ngưỡng (yếu/mạnh): A 0,3056/0,8791 (1229 sạch), B 0,2329/0,3646 (100 sạch), C 0,2501/0,2501 (23 sạch).
- Trên 38 mẫu có điểm C: A và C cùng báo 7/15 độc, 0/23 sạch; C không thêm mẫu nào A bỏ sót.
- Ngưỡng làm tròn LÊN (`round_up4`) để mẫu sạch cao nhất không bị tính là vượt.
- Kết hợp A+B trên 302 mẫu (sạch 100, độc 202): A đơn lẻ FPR 0,048 / recall 0,971;
  xác nhận chéo từ "Đáng ngờ" FPR 0,030 / recall 0,941; Logistic Regression FPR 0,012 / recall 0,942.

## Web
- Chạy trên VM 100 (Docker, tự kéo code từ GitHub ~2 phút sau push).
- Trang kết quả có top-3 nhóm, ngưỡng xác định nhóm, nhớ kết quả quét theo SHA256 (`web/scan_cache.py`).

## Kiểm thử
- Python: 578 test, OK (skipped=11; 3 test Tầng 4 cần fcntl/fork chỉ chạy trên Linux).
- JS: 7 tệp `tests/*.cjs` đạt.
