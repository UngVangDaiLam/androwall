# Công việc còn mở và điều kiện hoàn thành

Xuất bản code 22/11 đã hoàn tất: `2991e5b` trên androwall/gop-an-20261111,
SHA remote đã kiểm. Không còn chờ push code; tiếp theo là QA trực quan các
khối sơ đồ và các việc dữ liệu/thực nghiệm đã liệt kê bên dưới.

Xuất bản theo yêu cầu 22/11: kiểm tra 192 Python + 4 JS đã đạt; push nhánh
`gop-an-20261111` lên remote androwall sau audit metadata và kiểm remote SHA.
Trạng thái xuất bản thực tế xem HANDOFF_CURRENT/biên nhận local.

22/11: **đã tích hợp graph vào scan thật**, hai khối độc lập dùng cùng response.
Việc còn mở là QA trực quan gập/mở, chọn/kéo/zoom, theme/mobile và quét liên
tiếp; không còn chờ chốt tích hợp. Mốc demo phía dưới là lịch sử.

Demo lưới nhện xem trực tiếp ở `http://127.0.0.1:8765/apk-spider-standalone.html`
khi server còn chạy. HTTP/nội dung đã kiểm, QA kéo/zoom/đổi APK trực quan chưa
xong vì công cụ browser/native lỗi; không suy diễn đã nghiệm thu từ Node tests.

22/11: đã làm demo graph kiểu lưới nhện để người dùng xem trước. Chưa tích hợp
vào scan thật; sau khi chốt bố cục, gắn vào dữ liệu live, giữ gập/mở và QA
desktop/mobile/keyboard. Điểm tiếp tục ở HANDOFF_CURRENT.

Cập nhật 21/11/2026, tuần 6. Trạng thái dưới đây là kế hoạch làm việc, không phải
cam kết mọi mục phải có trước khi kết thúc một nhiệm vụ riêng lẻ.

Hành trình tương tác đã triển khai và qua kiểm tra JS/API; còn QA trực quan:

Đã có gập/mở ba khối (hành trình/sơ đồ APK/thông tin bước); cần kiểm thêm thao
tác bàn phím, giữ trạng thái khi progress đổi và đường nối sau khi mở lại.
bấm bước, mở cây mục ZIP, bàn phím, mobile, theme và lỗi/timeout/quét liên tiếp.
Xem [chi tiết triển khai](../HANH_TRINH_TUONG_TAC.md). Log hiện vẫn là lượt mới
nhất của server; cần kho sự kiện theo scan nếu triển khai nhiều người cùng lúc.

Sơ đồ đã tự sinh nhánh cấu trúc và nhóm luật theo APK, có event cấu trúc sớm.
QA còn mở cần kiểm cả việc chọn nhánh, nhánh biến mất/đổi sau quét APK khác,
và trạng thái partial/truncated. Chưa có stream từng phát hiện khi đang duyệt DEX.

| ID | Ưu tiên / tuần dự kiến | Việc tiếp theo | Điều kiện hoàn thành |
|---|---|---|---|
| D01 | P0, tuần 6–7 | Kiểm tra gói Adware đã có trong môi trường phù hợp; trước hết hash, định dạng, toàn vẹn và dung lượng giải nén dự kiến | Có biên nhận nguồn/hash, kết quả kiểm tra; chưa cần quét toàn bộ 1,98 GB để biết cấu trúc |
| D02 | P0, tuần 6–7 | Kiểm kê các nhóm CIC khác và mẫu sạch F-Droid, loại trùng SHA | Manifest có nguồn/nhãn gốc/thời gian có thật; không suy ra 5 lớp từ tên họ bằng luật yếu mà không ghi bất định |
| E01 | P0, tuần 6–7 | Bổ sung APK thực có gold dương và âm khó cho Tầng 3 | Nhãn nguồn + IP cùng hàm được review độc lập, freeze trước chạy; có đủ dương để tính recall |
| E02 | P0, tuần 7 | Mở rộng nhãn kỹ thuật Tầng 2 | Tăng mẫu cho chuỗi/native/payload/tên ngắn; báo từng kỹ thuật, scope, unknown và coverage |
| M01 | P0, tuần 6–7 | Phục hồi hoặc xây lại dataset Tầng 1 theo extractor hiện hành | Có static_features.csv hợp lệ, provenance, SHA, split theo package/thời gian/họ phù hợp, seed; model mới lưu phiên bản riêng |
| R01 | P1, tuần 7 | Tạo môi trường tái lập | Môi trường tách biệt, dependency khóa đủ; ghi nhận model/schema và xử lý xung đột sklearn không phá môi trường cũ |
| S01 | P1, tuần 8 | Xác minh sandbox Tầng 4 thật và connector | SSH/host key, mạng cô lập, nhận đúng SHA, chạy có giới hạn và reset snapshot được kiểm chứng; báo cáo hợp đồng hợp lệ |
| A01 | P1, tuần 8–9 | Chốt trọng tài hiển thị chính | Quy định vai trò verdict/tang5/arbiter; xử lý thiếu/cắt/mâu thuẫn được nghiệm thu, không báo safe khi thiếu bằng chứng |
| A02 | P1, tuần 9 | Hiệu chuẩn và đối chứng theo họ | Chọn ngưỡng chỉ trên train/calibration; file ngưỡng có nguồn/n/phiên bản; đánh giá trên phần giữ riêng |
| E03 | P1, tuần 9 | Đánh giá tổng thể và ablation | Từng tầng, OR/AND/vote/xác nhận chéo/đối chứng; coverage, CI, thời gian, false positive, tương quan lỗi; số liệu thật |
| U01 | P1, tuần 8–10 | Nghiệm thu web/JSON/PDF với APK lớn/lỗi và quét liên tiếp | Traceable bằng chứng, UTF-8, filename an toàn, timeout, cache/truncated rõ; không ghi đè báo cáo |
| P01 | P2, tuần 10 | Đóng gói sản phẩm, quy trình tái lập và báo cáo | Hướng dẫn cài/chạy đúng môi trường; demo, tài liệu, số liệu và hạn chế nhất quán |
| P02 | P2, theo đề cương | Đối chiếu desktop, ADB, thông báo Telegram/email | Chốt phạm vi bắt buộc với người dùng; không gọi UI web hiện có là đã hoàn thành mọi mục sản phẩm |
| H01 | Liên tục | Giữ bộ nhớ agent ngắn và mới | Sau mỗi nhiệm vụ cập nhật trạng thái/tuần; link bằng chứng còn đúng, không chép log hoặc đọc hết repo |

## Thứ tự thực hiện khuyến nghị

D01 + M01 trước để biết có thể tái lập gì bằng dữ liệu đang có. Sau đó D02/E01/E02
chốt nhãn, R01 ổn định môi trường; S01/A01 chuẩn bị tích hợp; A02/E03 chạy thí
nghiệm; U01/P01 bàn giao. Nếu vướng quyền tải, tiếp tục nguồn công khai và review
nhãn sẵn có thay vì lặp lại cùng link CIC 403.

## Các điểm cần người dùng/nhóm chốt khi đến bước liên quan

- Tuần học 1–5 và lịch giảng viên thực tế: tài liệu hiện chỉ tái dựng theo giai đoạn.
- Số mẫu mục tiêu và ngân sách lưu trữ/VM trước khi thu thập lớn.
- Môi trường sandbox nào được phép chạy, cách kiểm reset và quy tắc mạng.
- Đầu ra Tầng 5 nào là kết luận chính của giao diện/báo cáo cuối.
- Desktop/ADB/thông báo nằm trong phạm vi nghiệm thu bắt buộc hay phần mở rộng.

Không cần hỏi lại các quyết định đã có trong [DECISIONS](DECISIONS.md). Chỉ hỏi
thông tin thực sự thiếu khi công việc phụ thuộc vào nó.
