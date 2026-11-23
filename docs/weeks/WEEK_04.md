# Tuần 4 — Hoàn thiện chức năng Tầng 2/3

**Loại hồ sơ:** hệ thống hóa giai đoạn triển khai đã có; không khẳng định ngày
commit trùng lịch tuần học.

## Phần đã xây dựng

1. Luật Tầng 2 theo hàm: dynamic DEX, reflection, Cipher, Base64, native; tương
   quan loader + encoding; chỉ báo chuỗi và tên lớp ngắn.
2. Quét tài nguyên theo magic, nhận payload đổi đuôi, phân biệt ZIP ảnh với mã;
   bốn luật YARA có bằng chứng file/offset.
3. Tầng 3 xét nguồn và sink IP trong đúng chữ ký hàm, thêm ContentResolver/URI.
4. Origin application/third_party/unknown, ID bằng chứng, chống đếm lặp; giới
   hạn danh sách 100 finding/tầng và giữ tổng số phát hiện.
5. Trạng thái completed/partial/unavailable, score null khi chưa hoàn tất.
6. Worker/CLI tĩnh; web hiển thị bằng chứng, JSON và phần tóm tắt PDF.

## Ranh giới nghiên cứu

`sendTextMessage` là API gửi SMS riêng; không nhận thành API mạng IP. Tầng 3
không theo dõi taint liên hàm, không chứng minh dữ liệu thật được truyền, không
khẳng định nhánh đã chạy. Reflection/crypto trong app lành là bình thường.

Chưa giải mã payload tổng quát, chưa phân tích native ngữ nghĩa đầy đủ. CodeBERT
không phải thành phần đã được triển khai để ghi vào báo cáo thực nghiệm.

## Kiểm tra đã ghi nhận

Giai đoạn 2.0.0 ghi 48 kiểm thử Python và JS đạt; các mở rộng sau tăng số lượng
test. Các mẫu DynamicBoth1, DirectLeak1 và uNote đã được trao đổi như kiểm tra
parser/chỉ báo; không coi ba mẫu là một benchmark đại diện.

Tài liệu chi tiết: [TANG_2_3_HOAN_THIEN](../TANG_2_3_HOAN_THIEN.md),
[ARCHITECTURE](../agent/ARCHITECTURE.md).

## Hạn chế được nhận ra để chuyển tiếp

Đã chạy/demo không đồng nghĩa có đủ nhãn thực nghiệm. Evaluator cũ dùng ngưỡng
điểm tổng 15 không phù hợp chấm từng kỹ thuật. Thời điểm đó timeout mới bảo vệ
phân tích sâu, chưa bao trùm Tầng 1 trong web. Hai việc này được sửa trong các
mốc tiếp theo; không lặp lại chúng như lỗi còn nguyên ở phiên bản hiện tại.
