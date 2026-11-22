# Tuần 10 — Kế hoạch nghiệm thu và bàn giao

**Trạng thái: dự kiến, chưa hoàn thành.** Không coi các checklist dưới đây là
bằng chứng sản phẩm đã nghiệm thu.

## Hoàn thiện tài liệu và báo cáo

1. Chốt kiến trúc thực sự triển khai, ranh giới luật/ML/động và mục tiêu đo.
2. Đưa bảng thực nghiệm từ phiên bản đã chốt, có nguồn và số mẫu. Phân biệt
   fixture tổng hợp, benchmark đã dùng phát triển và test giữ riêng.
3. Ghi các hạn chế: thiếu dữ liệu, lệch thời đại/nguồn, heuristic thư viện,
   truncation, trạng thái unknown, họ C chưa có nếu vẫn chưa chạy được.
4. Hoàn thiện hướng dẫn cài dependency, model/schema, chạy web/desktop theo
   phạm vi đã chốt, sandbox và khôi phục. Không yêu cầu người khác có cùng
   đường dẫn tuyệt đối hoặc file local bị ignore mà không hướng dẫn tạo.

## Nghiệm thu sản phẩm

Demo luồng APK hợp lệ, APK lỗi, có/thiếu model, timeout, có/thiếu sandbox, xem
bằng chứng và xuất JSON/PDF. Chốt mức kết luận chính, hành động cần người dùng
xác nhận và quản lý dữ liệu. Xác minh các mục desktop/ADB/thông báo nếu nằm
trong phạm vi nghiệm thu bắt buộc.

## Bàn giao Git và khả năng tiếp tục

Rà thay đổi, chạy kiểm tra phù hợp, kiểm danh tính author/committer/message và
trailers trước push được yêu cầu. Chỉ bàn giao code/docs/model theo phạm vi;
không thêm APK, secret hoặc dataset local vào Git theo thói quen `git add .`.

Cập nhật START_HERE/CURRENT_STATE, trạng thái từng tuần và OPEN_TASKS. Ghi rõ
commit cuối, tài sản ngoài repo cần sao lưu, lệnh tái lập và mục chưa làm được.
Giữ tài liệu cũ để truy xuất số liệu, không để nhận định cũ lẫn với trạng thái mới.

## Điều kiện kết thúc

Người nhận chạy được sản phẩm theo hướng dẫn, truy từ bảng kết quả về input và
phiên bản, hiểu giới hạn, và có thể tiếp tục mà không phải đọc lại toàn bộ lịch
sử hội thoại hoặc quét lại repository.
