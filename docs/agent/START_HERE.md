# Đọc trước khi làm việc

**Cập nhật 17/12/2026.** Điểm bắt đầu chính cho agent là `AGENTS.md` ở gốc repo
(không đưa lên git). Thư mục này giữ tài liệu kỹ thuật dài hơn.

## Các dữ kiện cần giữ

- Repo: `D:\DoAn\DACS+DACN\Malware\android-malware-detection\android-malware-detection`
  (thư mục lồng bên trong thư mục cùng tên). Nhánh `main`, push lên `origin/main`.
  Đường dẫn cũ `D:\ĐACN\DACN_C02\...` trong các bản ghi trước 12/2026 không còn dùng.
- Python: luôn `.\venv\Scripts\python.exe`; scikit-learn giữ 1.9.0.
- Mẫu độc nằm ở `F:\AndroWall\malicious` (liên kết vào `dataset\raw_apk\malicious`);
  đọc qua liên kết có thể treo, script nên trỏ thẳng ổ F:.
- Tầng 1: XGBoost 9 lớp (Benign + 8 nhóm), 71 đặc trưng, 4554 mẫu; trạng thái
  "Mã độc – chưa xác định loại" khi xác suất nhóm < 0,93.
- Tầng 2/3: luật tĩnh 2.5.0 (họ B, tính là MỘT họ).
- Tầng 4: chạy qua web connector trên VM 100 → VM 113 (BlissOS cách ly, khôi phục
  snapshot `clean`). Đã chạy cả app sạch và mẫu độc (`docs/TANG_5.md` 4d, 4f, 4g).
- Tầng 5: trọng tài họ A/B/C, ngưỡng trong `models/arbiter_thresholds.json`.

## Đọc theo nhiệm vụ

| Việc | Đọc |
|---|---|
| Hiện trạng tổng | [CURRENT_STATE.md](CURRENT_STATE.md) |
| Việc còn mở | [OPEN_TASKS.md](OPEN_TASKS.md) |
| Checkpoint gần nhất | [HANDOFF_CURRENT.md](HANDOFF_CURRENT.md) |
| Quy tắc dữ liệu/đánh giá | [DATA_AND_EVALUATION.md](DATA_AND_EVALUATION.md) |
| Quyết định đã chốt | [DECISIONS.md](DECISIONS.md) |
| Tầng 1 9 lớp | `docs/TANG1_9LOP_20261211.md` |
| Tầng 2 trên APK thật | `docs/TANG2_MAU_THAT_20261210.md` |
| Tầng 4 | `docs/TANG4_NE_FRIDA_VA_HANG_LOAT_20261210.md` |
| Tầng 5 | `docs/TANG_5.md` (mục 4b, 4c) |
| Hình cho báo cáo | `docs/hinh/`, tạo lại bằng `scripts/make_report_figures.py` |
