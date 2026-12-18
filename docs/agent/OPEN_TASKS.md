# Việc còn mở (18/12/2026)

Phân việc chi tiết cho Lâm, người dùng và Claude: `docs/KE_HOACH_HOAN_THIEN_20261218.md`.

## Chờ người dùng quyết định
1. Commit và push nhánh `capnhat-20261217`. Lưu ý: web VM 100 tự kéo code sau khi push `androwall/main`, nên push là triển khai.

## Hoàn thiện (trước khi nâng cấp)
2. Giảm báo nhầm trên app thương mại lớn: thêm app sạch Google Play vào train Tầng 1 và tập hiệu chỉnh A/B.
3. Đo lại Tầng 2 2.5.0 trên 380 APK (máy Lâm, `F:\AndroWall`), sau đó hiệu chỉnh lại ngưỡng B.
4. App lớn quá hạn (app Play >20 MB hay quá 180 s). Đã xử lý 'cận dưới' do cắt 100 phát hiện (score_complete + giữ mỗi tổ hợp 1 phát hiện); F-Droid 220 app: 'chưa đủ bằng chứng' 92 -> 0.
5. `name_obfuscation`: tính theo từng package thay vì theo nhóm nguồn (cần mẫu độc để đo).
6. Tầng 3: gán nhãn mẫu dương APK thật, có người thứ hai kiểm tra.
7. Tầng 4: nguyên nhân `hooks_failed`; app split APK (apkeep chỉ tải base); thêm mẫu sạch cho ngưỡng C.

## Sau đó
8. Nối ngữ cảnh "nguồn cài qua ADB" vào Tầng 5.
9. Dọn `*.bak*`, `_to_delete/`, `_gop_an/`, `requiement v3.txt` (hỏi trước khi xóa); APK nằm ở gốc repo GitHub.
10. Bổ sung báo cáo, hồ sơ (người dùng hoãn, làm sau).

## Giới hạn ghi vào báo cáo
Riskware 71 / Ransomware 38 mẫu; nhãn VirusTotal là đồng thuận engine; Tầng 4 không chạy app chỉ có mã ARM;
`perm__READ_CALENDAR` có thể là dấu vết của vài họ Spyware.
