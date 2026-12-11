# Môi trường, chạy web và lỗi đã gặp

## Đường dẫn và công cụ

- Repo: `D:\DoAn\DACS+DACN\Malware\android-malware-detection\android-malware-detection`; shell PowerShell.
- Python: `.venv\Scripts\python.exe`; đã quan sát Python 3.14.3 và
  `include-system-site-packages=true`. Không mặc định đây là môi trường khóa đủ.
- Dependency trực tiếp cho CLI tĩnh ở `requirements-layers.txt`; toàn dự án ở
  `requirements.txt`. Thêm `lightgbm` cho đối chứng; ở snapshot 21/11 chưa cài.
- `pip check` trước đây báo `sklearn-compat 0.1.5` đòi `scikit-learn<1.9`, trong
  khi môi trường dùng 1.9.0. Kiểm tra lại khi sửa môi trường; không tự thay gói
  nền hoặc pickle model đang dùng để xóa cảnh báo.
- Node.js có thể gọi qua `node` hoặc đường dẫn runtime cục bộ.
  Kiểm tra `Get-Command node` trước khi dùng vì đường dẫn runtime có thể đổi.
- SDK dexdump đã dùng ở Build Tools 36.1.0 cho review DroidBench; bộ tổng hợp
  ghi toolchain riêng (Build Tools 35.0.0, JDK 23, Android 33, NDK/R8).
- Oracle Java shim từng lỗi, nhưng JDK thật
  `C:\Program Files\Java\jdk-23\bin\java.exe` đã chạy được. Không suy ra thiếu
  Java chỉ từ shim. JADX chưa được dùng làm nguồn bắt buộc của các nhãn hiện có.

## Khởi động demo tĩnh

Launcher cục bộ có sẵn: `reports/local/run_web_experiment.py` (bị ignore, có thể
không có ở clone khác). Launcher đặt localhost, debugger off, thư mục scans
trong repo, MobSF rỗng, connector Tầng 4 `[]` và timeout phân tích 180 giây.

```powershell
# Chạy từ gốc repo; kiểm tra port 5000 và tiến trình của phiên mình trước.
.\.venv\Scripts\python.exe -X utf8 -B reports/local/run_web_experiment.py
```

URL: `http://127.0.0.1:5000/scan`; health: `/api/health`; log tiến trình:
`/api/scan-log`. Upload mẫu nhỏ, kiểm HTTP, trạng thái tầng và file lưu là kiểm
tra đủ cho restart đơn giản; health 200 một mình chưa chứng minh quét thành công.
Không hứa PID hoặc phiên server cũ vẫn chạy sau nhiều ngày.

Nếu không có launcher, dùng cấu hình tương đương trong phiên chạy; chú ý .env
có thể ghi đè giá trị mặc định. Không chép secret .env vào tài liệu/log. Khởi động
service nền bằng `Start-Process -WindowStyle Hidden`; chỉ dừng PID đã xác nhận
là tiến trình của phiên dự án, không kill toàn bộ Python.

Thư mục mặc định Windows của app vẫn là `C:\scans`, có thể không ghi được trong
môi trường hạn chế. Cấu hình `SCAN_FOLDER` sang `<repo>\scans`.
Đây là sửa cấu hình phiên demo, không phải đã đổi mặc định trong code.

## Lỗi và cách phân biệt

| Hiện tượng | Đã quan sát / hành động đúng |
|---|---|
| Upload 500, `PermissionError` tại `C:\scans\apk` | Đổi SCAN_FOLDER sang vùng ghi được, restart, kiểm upload thật; không kết luận APK hỏng |
| Trang mở được nhưng giao diện/code cũ | Server debug off cần restart; trình duyệt Ctrl+F5 để nạp asset mới |
| Timeout toàn pipeline | HTTP 504, trạng thái timeout/unknown, score null; không chuyển thành clean |
| APK lỗi cấu trúc | Preflight từ chối; báo trạng thái, không đi tiếp parser không giới hạn |
| `.pyc` bị modify/delete khi ghép remote | Giữ cache ngoài Git; không khôi phục file đã bị remote bỏ |
| Nhãn freeze sai hash sau stash | Git từng đổi xuống dòng; chỉ khôi phục byte khi SHA khớp giá trị cũ, không sửa hash chuẩn |
| CIC hiện “Server error” trong bản trích HTML | Kiểm phần đó có bị ẩn hay không; lần trước là cảnh báo ẩn, đã đính chính |
| CIC browse trả 403 | Phiên đăng ký không đi theo URL độc lập; không suy đoán file không tồn tại |

## Tầng 4 và Docker

`ANDROWALL_LAYER4_COMMAND` là mảng JSON chứa lệnh connector. Khi có lệnh, web có
thể gửi APK qua queue đến sandbox; vì vậy demo tĩnh đặt `[]` rõ ràng. Connector
dùng `LAYER4_SSH_TARGET`, key, known_hosts và gate trên máy ảo. Không tắt kiểm
tra host key. Có code không đồng nghĩa VM đã sẵn sàng hoặc snapshot reset đã đạt.

Dockerfile có SSH client và Gunicorn một worker do trạng thái job trong bộ nhớ.
Compose mount code/model, volume scans và external volume `androwall_layer4_ssh`.
Không mặc định `docker compose up` chạy được nếu external volume/SSH chưa có.
Không viết tài liệu khẳng định reloader đang bật: giá trị thực trong compose
hiện là `FLASK_DEBUG: "0"` dù một số comment cũ nói khác.

Nhật ký có thể ở `web/latest_scan.log`, `web/error_crash.log` và
`reports/local/*.log`. Chỉ đọc tail liên quan; không kéo toàn bộ log mỗi lần.
