# Kế hoạch hoàn thiện Tầng 1–3 (18/12/2026)

Phân việc cho hai người và Claude. "Xong khi" là tiêu chí để biết việc đã đóng. Danh sách file Lâm cần gửi thêm ở
`docs/YEU_CAU_DU_LIEU_BO_SUNG.md`. Hiện trạng: `docs/agent/CURRENT_STATE.md`.

## 0. Điều kiện chung
- Mọi lần chạy chỉ đọc APK, không cài/chạy. Mẫu độc chỉ nằm trong thư mục cách ly hoặc máy ảo; chỉ CSV/JSON đi ra ngoài.
- Không push `main` khi chưa báo nhau: web VM 100 tự kéo code sau push (khoảng 2 phút).
- Số liệu nào đo trên mẫu đã dùng để chỉnh luật/ngưỡng phải ghi "development", không ghi là kiểm tra độc lập.



## 2. Việc của người dùng
| # | Việc | Xong khi |
|---|---|---|
| U1 | Chốt **commit** nhánh `capnhat-20261217` (luật 2.5.0, `score_complete`, sửa bỏ trùng, tài liệu). Báo Lâm trước khi push | Commit không có trailer trợ lý; Lâm đồng ý trước khi push |
| U2 | Gửi Lâm patch/nhánh để chạy L2 | Lâm xác nhận nhận được |
| U3 | **Máy ảo tải mẫu độc** (nếu tự làm): tạo VM Linux VMware theo hướng dẫn, chạy `download_malwarebazaar.py`, `build_static_dataset_parallel.py`, chỉ chép CSV ra, revert snapshot. Cần khóa `MALWAREBAZAAR_AUTH_KEY` (đã có trong `.env`) | CSV đặc trưng mẫu mới + `manifest.csv`, thư mục `malicious/` không rời VM |
| U4 | Gán nhãn **Tầng 3**: kiểm tra ngẫu nhiên 30 APK nhãn do công cụ tạo, độc lập với Lâm | Biên bản đối chiếu |
| U5 | Gửi lại Lâm bản kiểm tra nhãn Tầng 2 (nếu Lâm nhờ) | – |
| U6 | Báo cáo, hồ sơ, slide: cập nhật số liệu 18/12 (làm sau, theo yêu cầu) | – |

## 3. Việc của Claude (làm được trên máy này)
| # | Việc | Phụ thuộc | Xong khi |
|---|---|---|---|
| C1 | Tải app Play mới (đang chạy), đo tuần tự timeout 600 s, tính báo nhầm A/B trên app thương mại lớn | Tải xong | Bảng báo nhầm app Play, loại app đã nằm trong tập Lâm |
| C2 | Nếu báo nhầm A hoặc B > 5%: thêm app sạch vào dữ liệu, train lại Tầng 1, tính OOF, hiệu chỉnh lại ngưỡng A và B, chưa triển khai | C1, dữ liệu Lâm (đã có) | Model ứng viên + ngưỡng mới + so sánh với bản đang chạy |
| C3 | Viết **công cụ gán nhãn Tầng 3** độc lập (dùng `dexdump`, không import `scanner/`), chốt nhãn trước khi chạy Tầng 3, kèm test | – | Công cụ + test, Lâm chạy được bằng một lệnh |
| C4 | Sửa `name_obfuscation` (tính theo từng package) và đo báo nhầm trên app sạch | – | Test + số báo nhầm; recall chờ L2 |
| C5 | So sánh Tầng 2 luật 2.4.0 và 2.5.0 khi có kết quả L2; hiệu chỉnh lại ngưỡng B | L2 | Bảng so sánh, ngưỡng B mới |
| C6 | Gộp mẫu độc mới (U3) vào bộ train, loại trùng SHA256, tách nhóm chống rò rỉ, train lại | U3 | Bộ train mới + kiểm tra rò rỉ |
| C7 | Cập nhật `CURRENT_STATE`, `OPEN_TASKS`, `HANDOFF` sau mỗi việc | – | Tài liệu khớp số liệu |

## 4. Thứ tự đề nghị
1. Ngay: C1 (đang chạy), L1, U1, U2.
2. Tiếp: C3 và C4 (song song), L2, L3.
3. Sau: C2 (nếu cần), L4, L5, U4, C5.
4. Cuối: C6, L6, U6.

## 5. Điều chưa làm được dù xong hết các việc trên
- Không chứng minh Tầng 3 phát hiện rò rỉ thật (cần phân tích luồng dữ liệu hoặc Tầng 4).
- Nhãn vẫn từ nhóm hai người, chưa có người ngoài nhóm kiểm tra.
- Riskware, Ransomware vẫn có thể thiếu mẫu thật ở MalwareBazaar; ghi số thực tế, không gán nhãn bù.
