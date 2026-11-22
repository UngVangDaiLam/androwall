# Tuần 3 — Bản sơ bộ Tầng 2/3 và tiến độ

**Loại hồ sơ:** tổng hợp yêu cầu và mốc lịch sử; chưa đối chiếu lại báo cáo DOCX
tuần 3 trong lần lập bộ nhớ này.

## Yêu cầu đã ghi nhận

Người dùng từng giao xây dựng sơ bộ Tầng 2 và Tầng 3 khoảng 30–40% mỗi tầng,
ưu tiên chạy được. Sau đó có yêu cầu hoàn thiện hai tầng, kiểm tra sự phù hợp
của báo cáo tuần 3 và thời gian cần để thực hiện các việc còn lại.

Phần trăm và ước lượng 3 ngày–1 tuần trong trao đổi là thông tin kế hoạch lúc
đó; không phải đo lường tiến độ hiện tại, không thay cho nghiệm thu từng đầu ra.

## Hướng kỹ thuật đã được lựa chọn

- Tầng 2: luật bytecode và tài nguyên để có bằng chứng giải thích được.
- Tầng 3: nhận nguy cơ qua nguồn nhạy cảm + API mạng cùng hàm.
- Không dùng thêm lớp phân loại họ malware nếu chưa có đủ mẫu cân bằng.
  Phân loại theo họ và gắn chỉ báo hành vi là hai bài toán khác nhau.
- Bổ sung API/capability không đồng nghĩa tăng số lớp của mô hình Tầng 1.
- Không chọn tự động tải malware và tự cập nhật model như một phần đã hoàn
  thành chỉ vì từng được nêu trong trao đổi.

## Đầu ra kế thừa

Prototype đã tiến hóa thành `scanner/code_layers.py`, giao diện bằng chứng và
các worker hiện có. Git có commit prototype trước bản hoàn thiện; xem
[HISTORY](../agent/HISTORY.md) để theo đúng mốc triển khai, không suy ngày tuần
3 từ các file đã được cập nhật nhiều lần.

## Việc chưa xác nhận

Nội dung đầy đủ và độ chính xác của `Bao_cao_tien_do_Tuan_3.docx` chưa được
kiểm chứng lại trong phiên tạo tài liệu. Nếu người dùng yêu cầu sửa báo cáo,
mở đúng tài liệu đó và so từng tuyên bố với bằng chứng; không lấy trang tuần
này làm xác nhận rằng báo cáo cũ đã đạt 50% hoặc đã được duyệt.

## Bàn giao

Chuyển từ “bản sơ bộ chạy được” sang hợp đồng đầu ra ổn định, xử lý lỗi và test
theo kỹ thuật. Mốc đó được hệ thống hóa ở [tuần 4](WEEK_04.md).
