# Công việc còn mở và điều kiện hoàn thành

**23/11 cập nhật nhị phân:** đã bổ sung 200 Benign mới, 156 Banking pass, train
binary_v1 riêng và verify, 24 tests đạt. Không còn chờ đủ 5 nhóm để train pilot.
Còn: SMS/Riskware (archive/chấp thuận truy cập CIC hợp lệ), mở rộng Banking
ngoài tập chọn 200 và review mẫu lỗi; benign cùng thời kỳ/nguồn để giảm thiên lệch;
review nhãn malware/benign; review mù thứ hai T2/3; T4 thật và đối chứng T5 cùng test.
Ngưỡng v1 0,994 làm mất Recall Banking mà không giảm FP so với 0,5: không deploy,
không chỉnh bằng test đã xem. Chính sách sau phải chốt bằng development và
đánh giá trên holdout mới. Model triển khai cũ vẫn giữ nguyên, chưa push.

**23/11 mới nhất:** đã hoàn tất nối trainer/OOF với leakage_group và outer holdout;
hai dry-run giống hệt/không overlap, 14 tests liên quan đạt, model không đổi.
Không còn cần sửa row split. Còn bổ sung 3 lớp/review Benign, audit nhóm toàn tập
và khóa split phiên bản trước train; review mù thứ hai Tầng 2/3 vẫn chưa có.
Chi tiết docs/GROUP_SPLIT_20261123.md; các yêu cầu wire trainer bên dưới là lịch sử.

**23/11 cập nhật:** batch 1.514 và audit/CSV đã xong (1.507 Adware + 20 F-Droid theo nguồn).
Không cần chạy lại toàn bộ. Còn:
- Lấy Banking/SMS/Riskware có nguồn/manifest; chưa có ở vị trí đã biết, đã hỏi đường dẫn.
- Review nhãn Benign theo nguồn và cân bằng/đại diện, tránh chỉ dùng 20 app nhỏ F-Droid.
- Wire trainer/OOF vào leakage_group/split_manifest trước train; hiện row split cũ.
- Phân tích 3 mẫu opcode 0 và 4 lỗi I/O trong môi trường phù hợp; giữ ngoài train khi chưa đạt.
- Review mù thứ hai nhãn thực 7 APK, mở rộng 41 unknown/thêm âm đủ phạm vi;
  giữ freeze 8 Có trước detector, chưa công bố F1/Recall từ tập sơ bộ.
- QA browser lịch sử lỗi vẫn còn; chưa push những thay đổi local.

23/11 mới nhất: pilot 20 Adware đã hoàn tất và read-back kiểm chứng đạt,
không còn cần chạy pilot này lại. Bước dữ liệu tiếp theo: batch có resume/timeout/
quality, thêm Benign/Banking/SMS/Riskware, nhãn độc lập kỹ thuật Tầng 2/3.
Chưa khôi phục CSV training lịch sử hoặc huấn luyện mới; pilot chỉ nhãn nguồn Adware.

23/11: ZIP nguồn để gửi kiểm tra đã hoàn tất ở exports/DACN_Source_20261123.zip.
Không cần nén lại trừ khi nguồn đổi; gói có cả sửa UI chưa commit. Việc còn lại
là kiểm tra dữ liệu/pilot và QA browser đã ghi bên dưới, không phải tạo ZIP.

Manifest Adware đã tìm thấy/đọc ngày 23/11 tại D:\DACN\Dataset_Analysis;
không còn cần người dùng gửi lại CSV. Tiếp theo kiểm liên kết với archive,
pilot extractor có SHA/size/timeout/warning trước batch; chưa xác minh kỹ thuật.

Adware: lấy đúng adware_manifest.csv người dùng đã kiểm kê; pilot extractor
có timeout/quality log trước batch. Chú ý CSV nguồn 73 đặc trưng, model 71.
Không tự coi warning/fallback DEX là mẫu đầy đủ; chưa có batch 1.514 trong phiên này.

23/11: đã sửa lưu/hiển thị lượt quét lỗi và thống kê không đếm unknown là malware.
Còn QA browser với lịch sử sẵn có, lỗi/timeout/mất mạng/đóng tab; trạng thái chưa
nhận kết quả sau đóng tab chưa tự đồng bộ server. Thay đổi local, chưa push.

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
