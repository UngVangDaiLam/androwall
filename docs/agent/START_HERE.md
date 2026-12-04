# Đọc trước khi làm việc

**Tuần 6/10; snapshot cục bộ 21/11/2026.** Bộ nhớ này giúp chọn đúng phần cần
đọc, không thay thế xác minh khi sửa mã hoặc công bố kết quả.

## Các dữ kiện cần giữ

- Workspace: `D:\ĐACN\DACN_C02`; Git repo: `D:\ĐACN\DACN_C02\DACN`.
- Nhánh cục bộ đã kiểm tra: `gop-an-20261111`, mã nền `244c6e4`. Không mặc định
  `main` mới nhất; lần trước code mới nằm trên nhánh này.
- Tầng 1: schema **71 cột**. Mục tiêu mới đã chốt: **Benign/Malware**, giữ nhóm
  nguồn để audit. Candidate binary_v1 đã train riêng trên 1.883 mẫu; model triển
  khai cũ giữ nguyên. Xem CURRENT_STATE và docs/BINARY_EXPERIMENT_V1.md.
- Tầng 2/3: luật tĩnh **2.2.0**. Tầng 3 xét nguồn nhạy cảm và mạng IP cùng hàm;
  `SmsManager.sendTextMessage` được tách SMS, không thuộc network sink.
- Tầng 4: có queue/SSH connector; chưa có bằng chứng phiên web này chạy sandbox thật.
- Tầng 5: **đã có trên web**, gồm `tang5` (weighted vote), `arbiter` (họ A/B/C)
  và `verdict` cũ. Không lặp lại nhận định lịch sử “chưa tích hợp Tầng 5”.
- Baseline: 50 DroidBench ngoài repo; bộ hỗn hợp 50 có mẫu chồng lặp; 24 APK tổng
  hợp trong repo cục bộ. Không gộp chúng thành một tập độc lập.
- Lần kiểm tra mã gần nhất đã ghi nhận **190 Python tests đạt + 2 JS tests đạt**
  khi cập nhật nhánh 11/11. Chưa chạy lại toàn bộ test ngày 21/11 chỉ vì viết docs.
- **Mới kiểm tra 21/11:** có `..\MalDroid-2020\APK\Adware.tar.gz`,
  1.975.926.745 byte. Chưa xác minh toàn vẹn, chưa trích mẫu; không gọi là dataset
  đã sẵn sàng. Không đọc/chép nội dung file `unzip password` vào docs.

## Đọc theo nhiệm vụ

Nếu tiếp tục công việc dở, đọc [checkpoint mới nhất](HANDOFF_CURRENT.md) trước.
Theo yêu cầu người dùng, mọi nhiệm vụ phải lưu checkpoint trước khi token/context
quá thấp, trước compaction hoặc dừng; ghi đúng thay đổi, test, việc còn thiếu và
bước tiếp theo. Không đợi hết ngân sách mới viết. Quy tắc áp dụng trong workspace này.

1. Đọc [CURRENT_STATE](CURRENT_STATE.md) nếu cần biết tiến độ hoặc mốc hiện tại.
2. Chọn đúng tuyến trong [WORKFLOWS](WORKFLOWS.md), thường chỉ thêm 1–2 file.
3. Muốn tiếp tục công việc: [OPEN_TASKS](OPEN_TASKS.md) và [tuần 6](../weeks/WEEK_06.md).
4. Muốn lịch sử: [HISTORY](HISTORY.md). Muốn 10 tuần: [weeks/README](../weeks/README.md).

Khởi đầu bằng `git status -sb`, `git log -1 --oneline`. Chỉ xem diff những đường
dẫn liên quan khi có thay đổi. Không mặc định chạy `rg --files` toàn workspace,
đọc mọi `.md`, parse toàn bộ APK hoặc chạy lại benchmark để “nhớ” dự án.

## Quy tắc ổn định

- Giữ thay đổi của người dùng; không tự thay model, schema hoặc nhãn đã freeze.
- Nhãn lấy độc lập từ nguồn/SDK bytecode trước detector; unknown không thành âm.
- Không có mẫu dương thì không công bố Recall/F1 phát hiện; điểm luật không phải
  xác suất malware. Tầng 2/3 cùng họ B, không tính là hai họ xác nhận độc lập.
- Không thực thi APK malware trên máy chính. Phiên demo tĩnh dùng launcher cục bộ
  tắt connector Tầng 4 và MobSF; chỉ bật sandbox khi có cấu hình thực nghiệm rõ.
- Tuân theo `AGENTS.md` ở workspace ngoài repo về Git authorship. Chỉ push khi
  người dùng yêu cầu; kiểm author/committer/message/trailers trước mỗi push.
- Sau nhiệm vụ có thay đổi thực chất, cập nhật trạng thái, việc còn mở và trang
  tuần đang làm. Không chép log dài vào file này.

Mục tiêu đọc ban đầu: file này; thêm trang theo việc cần làm. Có thể đặt mục tiêu
khoảng 1.500–2.500 token cho bối cảnh ban đầu, không coi đó là giới hạn cho nhiệm
vụ cần nghiên cứu sâu. Mức tiết kiệm thực tế tùy agent có tuân theo tuyến đọc.
