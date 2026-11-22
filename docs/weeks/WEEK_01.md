# Tuần 1 — Đề cương và phạm vi

**Loại hồ sơ:** hệ thống hóa lịch sử theo giai đoạn; chưa xác minh lịch tuần học.

## Mục tiêu

Làm rõ đầu vào APK, nhiệm vụ từng tầng, sản phẩm dự kiến và cách chứng minh
hiệu quả. Đề tài nghiên cứu khả năng kết hợp nhiều nguồn bằng chứng, không lấy
việc có nhiều tầng làm bằng chứng mặc nhiên chính xác hơn.

## Những nội dung đã được trao đổi và chốt

- Tầng 1 phân loại tĩnh nhanh bằng quyền/Manifest/opcode/entropy.
- Tầng 2 nhận dấu hiệu che giấu, reflection, nạp mã động, payload và native.
- Tầng 3 tìm API nhạy cảm cùng API gửi dữ liệu qua mạng trong một hàm.
- Tầng 4 chạy ứng dụng đáng ngờ trong sandbox được cấu hình cô lập.
- Tầng 5 gom họ bằng chứng A/B/C, xét sự xác nhận chéo và thiếu dữ liệu.
- Có thảo luận dùng AI agent/local/offline; giải pháp thực tế đang triển khai
  Tầng 2/3 là luật và YARA. Không có bằng chứng đã triển khai CodeBERT/GNN.
- Web Flask là nền giao diện đã có. Các mục desktop, ADB và thông báo cần chốt
  phạm vi nghiệm thu cuối, không tự coi đã hoàn thành.

## Đầu ra có thể tra

Đề cương ở `D:\ĐACN\DACN_C02\DE_CUONG_DO_AN_CHUYEN_NGANH.pdf`.
Kiến trúc hiện hành và giới hạn tập trung ở
[ARCHITECTURE](../agent/ARCHITECTURE.md), các lựa chọn ở
[DECISIONS](../agent/DECISIONS.md).

## Điểm phải giữ cho các tuần sau

Tầng 2/3 cùng khai thác mã nên cùng họ B; không đếm đôi để đủ hai họ xác nhận.
Đánh giá từng tầng, hiệu quả khi kết hợp, false positive và thời gian. Nếu đa
tầng không hơn tầng đơn lẻ tốt nhất, vẫn ghi nhận kết quả đó.

## Việc chưa thể đóng từ hồ sơ này

Chưa có đối chiếu đầy đủ mốc tuần học/báo cáo gốc. Không bổ sung một lịch ngày
tháng giả để làm cho dòng thời gian trông đầy đủ.
