# Việc còn mở (18/12/2026)

Phân việc chi tiết cho Lâm, người dùng và Claude: `docs/KE_HOACH_HOAN_THIEN_20261218.md`.

## Chờ người dùng quyết định
1. Commit và push nhánh `capnhat-20261217`. Lưu ý: web VM 100 tự kéo code sau khi push `androwall/main`, nên push là triển khai.

## Hoàn thiện (trước khi nâng cấp)
2. [19/12: đã train thử với 49 app, A yếu giữ riêng 33%→25%, B vẫn 38% — xem CURRENT_STATE] Giảm báo nhầm trên app thương mại lớn (đã đo 18/12 trên 97 app Play mới: A yếu 25%, B yếu 85%, cùng yếu 21%): thêm app sạch Google Play vào train Tầng 1 và tập hiệu chỉnh A/B; train vào `models_candidate/`, so với bản đang chạy rồi mới báo người dùng.
3. ~~Đo lại Tầng 2 2.5.0 trên 380 APK~~ xong 18/12 (Lâm, `reports/layer2_real_20261210/r250/`). Còn: hiệu chỉnh lại ngưỡng B với luật 2.5.0 (cần điểm B của mẫu độc chạy lại bằng 2.5.0 — nhờ Lâm hoặc tải mẫu).
   Lâm còn nợ: L3 họ C ≥20 app sạch có A+C (17/20), L4 nhãn Tầng 3 (chờ công cụ C3), L5 kiểm chéo, L6 kiểm model mới.
4. App lớn quá hạn (app Play >20 MB hay quá 180 s). Đã xử lý 'cận dưới' do cắt 100 phát hiện (score_complete + giữ mỗi tổ hợp 1 phát hiện); F-Droid 220 app: 'chưa đủ bằng chứng' 92 -> 0.
5. `name_obfuscation`: tính theo từng package thay vì theo nhóm nguồn (cần mẫu độc để đo).
6. Tầng 3: công cụ nhãn độc lập `scripts/label_layer3_real.py` đã viết (18/12, 9 test; trên 133 app Play: 8 dương, 2 app Tầng 3 hoàn tất khớp số phát hiện, 6 app lệch đều do Tầng 3 quá hạn 180 s). Còn: Lâm chạy trên `F:\AndroWall` (`--output reports/layer3_real/labels.json`), chạy Tầng 3, hai người kiểm chéo ~30 mẫu.
6b. Tầng 5 `b_support_only` đã bật trên nhánh (19/12); Lâm quyết định khi gộp `main`.
7. Tầng 4: nguyên nhân `hooks_failed`; app split APK (apkeep chỉ tải base); thêm mẫu sạch cho ngưỡng C.

## Sau đó
8. Nối ngữ cảnh "nguồn cài qua ADB" vào Tầng 5.
9. Dọn `*.bak*`, `_to_delete/`, `_gop_an/`, `requiement v3.txt` (hỏi trước khi xóa); APK nằm ở gốc repo GitHub.
10. Bổ sung báo cáo, hồ sơ (người dùng hoãn, làm sau).

## Giới hạn ghi vào báo cáo
Riskware 71 / Ransomware 38 mẫu; nhãn VirusTotal là đồng thuận engine; Tầng 4 không chạy app chỉ có mã ARM;
`perm__READ_CALENDAR` có thể là dấu vết của vài họ Spyware.
