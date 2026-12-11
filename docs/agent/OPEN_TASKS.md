# Việc còn mở (11/12/2026)

Danh sách gộp; bản cũ ở `OPEN_TASKS.md.bak-20261211` (lịch sử, không còn đúng).

## Bắt buộc
1. **Chạy 20 mẫu độc trên Tầng 4** (`reports/local/l4_malware_plan_20261211.csv`, 8 nhóm, x86).
   Phải báo người dùng và chờ đồng ý trước lượt đầu. Người dùng chạy trên VM 100.
   Sau đó: `scripts/layer4_to_family_c.py ... --write` → `scanner/eval_fusion.py` → cập nhật `docs/TANG_5.md`.
   Điều kiện xong: có recall họ C theo nhóm (kèm số mẫu), khôi phục VM đạt mọi lượt.

## Nên làm
2. Thêm app sạch từ Google Play cho họ B/C (hiện B 100 sạch, C 23 sạch).
3. Nối ngữ cảnh "nguồn cài qua ADB" vào Tầng 5.

## Dọn dẹp (hỏi người dùng trước khi xóa)
4. `*.bak*`, `_to_delete/`, `_gop_an/`, file tạm ở gốc repo, `requiement v3.txt`, `requirementsV2.txt`;
   quyết định có commit `models_candidate/`.

## Giới hạn ghi vào báo cáo
Riskware 71 / Ransomware 38 mẫu; sạch chủ yếu F-Droid; nhãn VirusTotal là đồng thuận engine;
Tầng 4 không chạy app chỉ có mã ARM; họ B yếu với Ransomware; 140/302 điểm B là cận dưới;
`perm__READ_CALENDAR` là đặc trưng quan trọng nhất của Tầng 1 vì 35% mẫu Spyware có quyền này
(các nhóm khác ≤ 2%) — có thể là dấu vết của vài họ Spyware, không phải quy luật chung.
