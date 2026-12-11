# Việc còn mở (11/12/2026)

Danh sách gộp; bản cũ ở `OPEN_TASKS.md.bak-20261211` (lịch sử, không còn đúng).

## Bắt buộc
1. ĐÃ XONG 11/12: 20 mẫu độc trên Tầng 4 (`reports/local/l4_mal_20261211/`), kết quả `docs/TANG_5.md` mục 4d.
   Không còn việc bắt buộc nào về kỹ thuật.

## Nên làm
2. Thêm app sạch từ Google Play cho họ B/C (hiện B 100 sạch, C 23 sạch).
3. Nối ngữ cảnh "nguồn cài qua ADB" vào Tầng 5.
3a. Thêm mẫu độc chạy Tầng 4 (hiện 15 có điểm C, 2–3 mẫu/nhóm); tìm nguyên nhân `hooks_failed` (brata.rat, ivory.tournament.stroke).

## Dọn dẹp (hỏi người dùng trước khi xóa)
4. `*.bak*`, `_to_delete/`, `_gop_an/`, file tạm ở gốc repo, `requiement v3.txt`, `requirementsV2.txt`;
   quyết định có commit `models_candidate/`.

## Giới hạn ghi vào báo cáo
Riskware 71 / Ransomware 38 mẫu; sạch chủ yếu F-Droid; nhãn VirusTotal là đồng thuận engine;
Tầng 4 không chạy app chỉ có mã ARM; 5/20 mẫu độc Tầng 4 không chạy được (né Frida/không khởi động); họ B yếu với Ransomware; 140/302 điểm B là cận dưới;
`perm__READ_CALENDAR` là đặc trưng quan trọng nhất của Tầng 1 vì 35% mẫu Spyware có quyền này
(các nhóm khác ≤ 2%) — có thể là dấu vết của vài họ Spyware, không phải quy luật chung.
