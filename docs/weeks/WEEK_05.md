# Tuần 5 — Dữ liệu DroidBench và nhãn độc lập

**Loại hồ sơ:** hệ thống hóa giai đoạn đánh giá; các lượt baseline được ghi
ngày 10/11/2026, chưa xác minh tương ứng lịch tuần học số 5.

## Quy trình đã thực hiện

1. Giữ CSV 50 ứng viên gốc; tải APK từ DroidBench chính thức tại commit
   `a57fa6f42f278591695672f1aa8b37c275139370`.
2. Kiểm kích thước, Git blob SHA-1, ZIP CRC, Manifest/DEX và SHA-256: 50 hợp lệ,
   50 SHA khác nhau.
3. Đọc 90 file Java cố định, đối chiếu bytecode bằng Android SDK dexdump.
   Có hai lệch tên lớp được ghi rõ thay vì tin tuyệt đối tên file/source.
4. Lập labels.xlsx/JSON/CSV, bằng chứng từng mẫu, chốt hash **trước** detector.
5. Chạy 50 APK qua Tầng 2/3 và đối chiếu nhãn; lưu báo cáo, metadata và chỉ số.

Toàn bộ bộ gốc ở `D:\ĐACN\DACN_C02\samples`, ngoài repo Git lồng `DACN`.
Chi tiết nguồn/bằng chứng: [DATA_AND_EVALUATION](../agent/DATA_AND_EVALUATION.md).

## Kết quả và tác động

- Baseline 2.0.0 nhận đủ 14 mẫu reflection **hoặc** dynamic loading, nhưng chấm
  reflection riêng chỉ TP=11/FN=3/F1=0,88. Dynamic loading TP=3/FN=0.
- Ba trường hợp reflection bỏ sót dùng `Class.newInstance`; bản 2.2.0 bổ sung
  API này. Kết quả sau sửa thuộc development/regression, không held-out.
- Không có mẫu gold dương cho nguồn nhạy cảm + mạng IP trực tiếp cùng hàm;
  Tầng 3 có TN=50 và Recall/F1=null, không phải F1=100%.
- Phần lớn leak DroidBench của tập chọn dùng SMS/Log hoặc qua nhiều hàm, nên
  không đổi chúng thành dương để vừa kết quả mong muốn.

## Công cụ được cải tiến

Evaluator chính chấm sáu kỹ thuật và Tầng 3, hỗ trợ bool/null hoặc Có/Không/
Chưa xác định, ràng buộc SHA, scope lớp và lý do loại. Runner phiên bản hóa
không ghi đè baseline. Worker web được mở rộng để cả Tầng 1–3 nằm trong một
deadline. Có 79 tests được ghi nhận ở giai đoạn mở rộng.

## Bàn giao

Giữ nguyên freeze và kết quả cũ; cần mẫu có kiểm soát để nghiệm thu mọi nhánh
chức năng, đồng thời tiếp tục tìm APK thực có nhãn phù hợp. Không gộp bộ hỗn
hợp 35 DroidBench + 15 F-Droid vào 50 DroidBench như hai tập độc lập.
