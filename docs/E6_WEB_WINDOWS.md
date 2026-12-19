# E6: chạy web trên Windows, nối VM 101 qua SSH và gate (18/12/2026)

## 1. Phạm vi đã duyệt

- Web Flask chạy trên máy phát triển Windows.
- Web gọi Tầng 4 trên VM 101 qua đúng cơ chế đang dùng ở VM 100: `web/layer4_connector.py`, rồi `ssh`, rồi `~/lab/layer4_gate`.
- Không đổi production (VM 100). Không mở thêm dịch vụ mạng. Không nới tường lửa VM 101.

## 2. Đánh giá tương thích

| Thành phần | Trên Windows | Ghi chú |
|---|---|---|
| `web/layer4_jobs.py` | Chạy được | Gọi connector bằng `subprocess.run` theo danh sách đối số. Không dùng tín hiệu hay nhóm tiến trình POSIX. |
| `web/layer4_connector.py` | Chạy được sau sửa ở mục 3 | Trước khi sửa, dòng `import fcntl` ở đầu tệp làm hỏng cả connector lẫn `Layer4Jobs`. `Layer4Jobs` import `budget_s` từ connector khi đã đặt `ANDROWALL_LAYER4_COMMAND`. |
| Khôi phục ngầm (`LAYER4_RESET_IN_BACKGROUND=1`) | Không hỗ trợ | Cần `fcntl.flock` và `os.fork`. Connector từ chối với mã 2 trước khi gửi gì sang VM 101. |
| Tự khôi phục (`LAYER4_AUTO_RESET=1`) | Không bật trên Windows | Cần cấu hình Proxmox (`/run/layer4_ssh/proxmox.json`). Phiên này không chép thông tin xác thực Proxmox sang Windows. Khi tắt, người vận hành rollback VM 113 bằng tay. Lượt sau khi sandbox chưa sạch nhận `AWAITING_RESET`, ghi là chưa chạy, không bao giờ là "AN TOÀN". |
| `ssh` | Có sẵn | Đã kiểm `C:\WINDOWS\System32\OpenSSH\ssh.exe`, `OpenSSH_for_Windows_9.5p2`. |
| Mạng tới VM 101 | Dùng đường Tailscale sẵn có | Không mở cổng mới. |

## 3. Thay đổi mã

- `web/layer4_connector.py`: `import fcntl` nằm trong `try/except ImportError`. Khi không có `fcntl` mà bật `LAYER4_RESET_IN_BACKGROUND=1`, connector dừng với mã 2 và nói rõ lý do. Đường chạy trên Linux (VM 100) không đổi.
- `tests/test_layer4_windows.py` (mới, 3 test). Mỗi test chạy tiến trình riêng với `sys.modules['fcntl'] = None`:
  - nạp connector được, `budget_s` hybrid 90 s trả 1750;
  - `Layer4Jobs` khởi động được khi đã đặt lệnh, timeout 1810 s;
  - khôi phục ngầm bị từ chối với mã 2, không in báo cáo.

Ba test này đã chạy đỏ trước khi sửa (`ModuleNotFoundError: import of fcntl halted`) và xanh sau khi sửa.

## 4. Cấu hình mẫu cho `.env` trên Windows

Chỉ ghi tên biến. Giá trị thật do người dùng điền và không đưa vào commit hay log.

```
ANDROWALL_LAYER4_ENABLED=1
ANDROWALL_LAYER4_COMMAND=["D:\\...\\venv\\Scripts\\python.exe","D:\\...\\web\\layer4_connector.py"]
LAYER4_SSH_TARGET=cherry@<IP Tailscale cua VM 101>
LAYER4_SSH_KEY=<duong dan khoa rieng tren Windows>
LAYER4_SSH_KNOWN_HOSTS=<duong dan known_hosts tren Windows>
LAYER4_DRIVER=hybrid
LAYER4_DURATION=90
LAYER4_FRIDA=on
# Khong dat LAYER4_FRIDA_FALLBACK, LAYER4_AUTO_RESET, LAYER4_RESET_IN_BACKGROUND
```

## 5. Việc cần người dùng quyết định trước khi thử thật

1. Khóa SSH cho máy Windows. Có hai cách:
   - chép khóa đang dùng ở VM 100 sang Windows;
   - tạo khóa riêng và thêm vào `authorized_keys` của VM 101 với cùng hạn chế như khóa của VM 100.

   Cách thứ hai đổi cấu hình VM 101, nên cần người dùng duyệt. Phiên này không làm cách nào.
2. Tệp khóa trên Windows phải chỉ cho tài khoản hiện tại đọc. Nếu không, OpenSSH từ chối khóa.
3. Thử thật bằng một APK đối chứng lành tính (ví dụ `control_canvas.apk`). VM 113 phải ở snapshot sạch. Rollback lại sau lượt chạy, theo `reports/local/E1b_goi/HUONG_DAN_E1b.md`.

## 6. Chưa xác minh

- Chưa chạy connector từ Windows tới VM 101 thật, vì chưa có khóa trên Windows (mục 5).
- Chưa thử giao diện web trên Windows với một lượt Tầng 4 thật.
