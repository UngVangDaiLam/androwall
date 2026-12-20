# Việc còn mở (20/12/2026)

Phân việc cũ: `docs/KE_HOACH_HOAN_THIEN_20261218.md`. Tiến độ chi tiết: `CURRENT_STATE.md` (mục cuối).

## Cần xác minh / chờ người
1. ĐÃ XONG phần log (20/12, Lâm báo): VM 100 chạy `76a5e58`, nạp model 9 lớp OK, hash `static_model.pkl` khớp main, ngưỡng nhóm 0,95, 20 dòng log không lỗi. CÒN: Lâm chưa điền kết quả `com.facebook.lite` trên web (đo cục bộ: Benign 2,17%, Spyware 55,48%, A≈0,978 > 0,8933 → danger, báo nhầm thật, đã xác nhận đặc trưng khớp 71/71 với CSV, OOF cũng p_Benign 0,025; không phải lỗi triển khai, không rollback).
2. L4: 0/220 nhãn Tầng 3 người xác nhận; L5: kiểm chéo Tầng 2 (30) và Tầng 3 (30) cần người độc lập, chưa có Kappa thật. Sau L4 mới đánh giá Tầng 3 trên 220 mẫu.
3. Điều kiện của Lâm: VM 101 giữ ≥ 6144 MB RAM (hiện chỉ đặt lúc chạy).

## Kỹ thuật còn lại
4. Báo nhầm họ A còn 7,9% (yếu) / 1,6% (mạnh) trên 190 app Play; mục tiêu 5%/1%. Đường học đã phẳng (+89 app chỉ giảm 8,4→7,9%); thêm app sạch ít hiệu quả. Hướng: Tầng 5 xác nhận chéo B/C, hoặc đặc trưng mới.
5. Tầng 5: danger 9,6% trên 114 app Play (≈ A vượt ngưỡng vì B vượt ở 82% app Play); 13% `unknown` (Tầng 2 `partial`, app lớn; thử 900 s làm RAM tụt <1,2 GB nên dừng). Cần đo họ C trên app Play và chọn lại điểm làm việc A–B/A–C.
6. Họ B không phân biệt được độc/sạch (5% báo động giả chỉ bắt ~10%); giữ `b_support_only`; ghi vào báo cáo như kết quả âm.
7. `name_obfuscation` (F1 0,70): tính theo package. Tầng 4: `hooks_failed`, app split APK, mẫu độc lệch về mẫu dễ. Nối ngữ cảnh "cài qua ADB" vào Tầng 5.
8. Kiểm VT thêm cho app Play train (mới chỉ kiểm 202 app giữ riêng); 11 app không có trên VT.
9. Dọn `*.bak*`, `_to_delete/`, `_gop_an/`, `requiement v3.txt` (hỏi trước khi xóa).

## Sau đó
10. Báo cáo, hồ sơ, slide (người dùng hoãn).

## Giới hạn ghi vào báo cáo
Riskware 71 / Ransomware 38 mẫu; nhãn VirusTotal là đồng thuận engine; Tầng 4 không chạy app chỉ có mã ARM; 380 APK Tầng 2 là tập phát triển nên F1 lạc quan; tập giữ riêng Play chỉ 202 app (±5 điểm), toàn app phổ biến; `perm__READ_CALENDAR` có thể là dấu vết của vài họ Spyware.
