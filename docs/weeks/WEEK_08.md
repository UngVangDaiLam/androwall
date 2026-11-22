# Tuần 8 — Kế hoạch sandbox và tích hợp sản phẩm

**Trạng thái: dự kiến, chưa hoàn thành.** Tầng 4/5 đã có mã từ trước; tuần này
tập trung xác minh chạy thật và thống nhất hợp đồng, không ghi là bắt đầu lại.

## Công việc

1. Xác định VM/sandbox đích, tài nguyên, mạng và cơ chế snapshot. Kiểm kết nối
   SSH, host key và quyền gate trước khi gửi mẫu.
2. Kiểm đường queue → connector → kiểm SHA → thực nghiệm có giới hạn → JSON
   kết quả → reset snapshot. Chạy mẫu kiểm soát trước; ghi bằng chứng reset.
3. Xác minh dữ liệu động thật được ánh xạ đúng họ C, trạng thái thiếu/partial
   không biến thành điểm sạch. Không dùng log CIC bên ngoài như log VM vừa chạy.
4. Chốt khối kết luận chính giữa `verdict`, `tang5`, `arbiter`, cách ghi rõ nguồn
   bằng chứng và ngưỡng. Các khối tham khảo phải không làm người dùng hiểu nhầm.
5. Thử APK lớn, APK lỗi, timeout, queue đầy, quét liên tiếp, Unicode và JSON/PDF.
   Đối chiếu truncation và evidence ID giữa giao diện và báo cáo.
6. Đối chiếu yêu cầu desktop/ADB/thông báo trong đề cương để chốt phần cần làm
   trước nghiệm thu. Không tự đưa chức năng ngoài phạm vi vào kế hoạch bắt buộc.

## Đầu ra

Quy trình sandbox có thể kiểm lại, báo cáo động theo SHA và trạng thái; sơ đồ
tích hợp và hợp đồng UI thống nhất; danh sách lỗi sản phẩm có mức ưu tiên.

## Điều kiện nghiệm thu

Có bằng chứng đường chạy/reset thật hoặc ghi rõ blocker. Thiếu họ C được hiển
thị đúng; kết luận safe/danger tuân thủ hợp đồng. Không tắt kiểm tra certificate,
host key, hoặc nối mạng tùy ý chỉ để vượt bước kết nối.

Nguồn tham khảo nội bộ: [ARCHITECTURE](../agent/ARCHITECTURE.md),
[ENVIRONMENT](../agent/ENVIRONMENT.md), [TANG_5](../TANG_5.md).
