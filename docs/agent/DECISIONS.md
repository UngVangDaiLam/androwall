# Các quyết định cần giữ giữa các phiên

## Phạm vi đồ án

Đầu vào chính là APK; Tầng 1 lọc tĩnh, Tầng 2 nhận kỹ thuật che giấu/nạp mã,
Tầng 3 xét nguồn và mạng cùng hàm, Tầng 4 xác minh động, Tầng 5 tổng hợp theo họ.
Web Flask hiện là giao diện chạy được. Desktop/PySide6/pywebview, ADB và thông báo
là mục tiêu cần đối chiếu nghiệm thu; chưa gọi chúng là sản phẩm đã hoàn thành.

CodeBERT, GNN, taint analysis toàn ứng dụng và AI agent động đã được thảo luận
như hướng mở rộng. Không có bằng chứng chúng là thành phần đã triển khai. Phiên
bản hiện tại dùng luật cho Tầng 2/3; dữ liệu cần thêm chủ yếu để đánh giá kỹ thuật.

## Đo lường

1. Nhãn độc lập trước detector; không dùng scanner nhóm để tạo đáp án cho chính
   scanner. Unknown/null giữ nguyên, không chuyển thành false.
2. Định nghĩa Tầng 3 hiện hành: nguồn nhạy cảm + API mạng IP trực tiếp cùng hàm.
   SMS/Log/file là những đích riêng. Không đổi tiêu chí sau khi xem kết quả chỉ
   để tăng số mẫu dương hoặc F1.
3. Phát hiện API không chứng minh leak thật, khả năng chạy nhánh hoặc malware.
   Reflection/crypto/native cũng có trong ứng dụng lành.
4. Tầng 2/3 cùng họ B; không đếm chúng là hai họ độc lập. Gộp capability lấy MAX
   rồi noisy-OR; không cộng số finding để tạo xác suất giả.
5. Không có gold dương: Recall/F1 phát hiện để null, nêu thiếu dữ liệu.
   Luôn báo cỡ mẫu, coverage, phạm vi lớp/file và lý do loại.
6. Fixture tổng hợp có nhiệm vụ kiểm chức năng. Bộ sửa lỗi theo benchmark được
   ghi development/regression. Không gọi là held-out hoặc thực nghiệm malware
   ngoài môi trường. Không cộng các bộ chồng lặp thành mẫu độc lập.
7. Giữ baseline nhãn/báo cáo cũ; lượt mới dùng thư mục mới và ghi hash/version.
8. Điểm heuristic chưa hiệu chuẩn không gọi là xác suất độc hại. Kết quả OOF
   5 lớp và nhị phân phải trình bày tách mục tiêu.

## Dữ liệu và môi trường

- Không chạy/cài malware trên máy chính. Archive mới chỉ được coi là “đã có
  file” cho tới khi có xác minh. Kiểm hash chỉ chứng minh toàn vẹn so với một
  giá trị tham chiếu, không chứng minh nội dung an toàn.
- Không đổi model hoặc schema 71 cột nếu chưa có quy trình và tập kiểm chứng
  phù hợp. Dùng cùng extractor khi train và inference.
- Không tắt bảo vệ/certificate validation hoặc xin cookie người dùng để xử lý
  vướng mắc tải CIC. Dùng phiên hợp lệ hoặc file người dùng đã tải.
- Demo đã chốt chạy local, debugger off, MobSF và Tầng 4 ngoài phiên tĩnh.
  Thiết lập thực nghiệm sandbox mới phải có phạm vi/máy đích rõ.

## Git và bảo toàn công việc

Quy tắc gốc nằm trong `D:\ĐACN\DACN_C02\AGENTS.md` ngoài Git repo.

- Dùng danh tính Git thật đã được người dùng xác nhận/đối chiếu; không tự đặt
  author/committer. Phiên push trước dùng `Nguyen Van An` và email đã có trong
  lịch sử. Không sao chép danh tính của chủ repo chỉ vì cùng remote.
- Không thêm danh tính công cụ làm author, committer, co-author, trailer,
  chữ ký hay thông báo nguồn tạo trong commit/PR.
- Trước push, xem toàn bộ commit đi ra: author, committer, message, trailers
  và danh sách file. Giữ attribution của người cộng tác thật.
- Không force-push hoặc viết lại lịch sử đã công bố khi chưa được yêu cầu.
  Remote từng được người khác rewrite; đã tạo nhánh backup và tích hợp trên
  nền remote mới để tránh khôi phục lại file bị loại.
- Không đưa APK, dataset, secret, log, cache hoặc báo cáo local vào commit mới.
  Remote có một APK đã track từ trước; không tự xóa lịch sử hoặc sửa attribution.
- Chỉ push khi có yêu cầu hiện tại/phạm vi được chấp thuận; việc tạo tài liệu
  không tự cấp quyền commit hoặc push.

## Thời gian và tiến độ

Người dùng xác nhận hiện ở **tuần 6** ngày 21/11/2026. Tuần 1–5 được hệ thống hóa
theo mốc công việc, chưa xác minh lịch học chi tiết; tuần 7–10 là kế hoạch.
Không dựng ngày bắt đầu/kết thúc giả hoặc lấy phần trăm tiến độ cũ làm nghiệm thu.
