# Hành trình APK tương tác

## Tích hợp hai góc nhìn — 22/11

Trang `/scan` hiện có hai khối cấp ngoài độc lập: **Hành trình phân tích** mở
mặc định, và **Mạng bằng chứng · kiểu Obsidian** gập mặc định. Danh sách nhóm
và inspector cũ được đặt bên trong hành trình. Hai khối nhận cùng snapshot
cấu trúc sớm và cùng response cuối; không chạy detector thêm lần nữa.

`web/static/js/evidence_network.js` tạo mạng APK → tầng → nhóm dữ liệu/luật →
tệp/hàm → API, chia sẻ nút API khi trùng chữ ký. Đường nối ghi loại quan hệ và
offset khi có. Đây là quan hệ dữ liệu/bằng chứng tĩnh, không chứng minh hành vi
thực thi hay taint flow. Node/chi tiết dùng textContent/setAttribute an toàn,
không đưa dữ liệu APK vào HTML hoặc tạo request tải/thực thi tệp.

Có kéo nút/nền, zoom/toàn cảnh, dropdown chọn nút bằng bàn phím, gập/mở nhánh
và thông tin nút riêng. Giữ trạng thái người dùng khi dữ liệu cập nhật; mở khối
đang ẩn sẽ tính lại kích thước. Quét mới destroy observer/controller cũ, không
giữ nút của APK trước. Giới hạn 140 nút/220 cạnh, tối đa 3 findings mỗi nhánh,
4 API/finding; có thông báo giới hạn/thiếu dữ liệu. Báo cáo đầy đủ ở bên dưới.

Kiểm tra: `tests/test_evidence_network.cjs`, journey/code_layers/arbiter JS đều
đạt. Test mounted DOM model kiểm hoạt động controller, không thay QA trình
duyệt. Smoke thật DirectLeak1/SYN14 thành công; model lần lượt 20/19 và 21/20
nút/cạnh; stored APKPure có 39 nút và cảnh báo coverage/giới hạn. `/scan` và
module JS trả HTTP 200 bản mới sau dọn launcher cũ trùng cổng. Chưa QA trực quan.

Các phần dưới mô tả tiến trình nâng cấp trước đó; cấu trúc khối hiện tại theo
mục tích hợp này.

Ba khối **Hành trình phân tích**, **Sơ đồ theo APK**, **Thông tin bước đang chọn**
có thanh thu gọn/mở rộng riêng, hỗ trợ chuột và bàn phím bằng details/summary.
Mặc định hành trình mở, hai khối còn lại gập. Bấm bước/nhánh sẽ mở thông tin;
progress và kết quả cuối không tự bung phần người dùng đã gập. Mở lại hành
trình sẽ tính lại đường nối. Inspector tiếp tục cập nhật dữ liệu khi bị gập.

## Sơ đồ tự sinh nhánh — bổ sung 21/11

Hành trình tổng quát 7 bước vẫn giữ làm trục. Phần **Sơ đồ theo APK** sinh số
lượng và nội dung nhánh từ dữ liệu thật: Manifest, DEX, native `.so`, assets,
resources, META-INF và tệp khác. Chỉ hiện nhóm có số tệp > 0. Phân nhóm dựa
trên tên/đường dẫn, không xác nhận nội dung là DEX/native hợp lệ hoặc mã độc.
Đếm trên toàn central directory, không suy ra từ 150 mục xem trước. Mỗi nhóm
giữ tối đa 3 đường dẫn mẫu, giới hạn 512 ký tự/mẫu và có dấu `…` nếu bị cắt.

Worker phát `structure_ready` ngay sau preflight; frontend đọc JSON và dựng
nhánh trước khi có kết quả cuối. Khi đọc mô hình/mã, hiện trạng thái đang làm;
khi response về, tự thêm nhóm luật thật của Tầng 2/3. Bấm nhánh xem đường dẫn,
mã luật, hàm và bằng chứng. Mỗi tầng hiển thị tối đa 24 nhóm luật; dữ liệu bị
cắt/partial/unavailable, không có phát hiện hoặc dừng phân tích có nhánh riêng.
Giữ lựa chọn nhánh nếu nó còn tồn tại khi cập nhật; lượt mới khởi tạo sạch.

Sơ đồ đổi theo APK, nhưng thuật toán/danh mục luật vẫn do mã nguồn quy định;
không tự tạo detector mới. Đường nối chỉ thể hiện quan hệ nhóm dữ liệu/bằng
chứng, không phải luồng điều khiển hoặc luồng dữ liệu Android đã chứng minh.
Các nhóm kỹ thuật có sau khi detector trả kết quả; chưa stream từng lệnh DEX.

Đã kiểm tra: 43 Python tests và 3 JS scripts liên quan đạt. POST hai APK thật
trong demo tĩnh: DirectLeak1 (Tầng 3 = 0) và SYN14 (Tầng 3 = 1), đều quan sát
được mốc cấu trúc sớm. Kết quả tại `reports/local/adaptive_journey_smoke.json`;
không thực thi APK. Test JS kiểm nhánh DEX/native khác nhau, nhóm reflection,
coverage/truncated, legacy thiếu thống kê, timeout, chọn nhánh, thay APK và escape.
QA trực quan vẫn chưa hoàn tất do công cụ Chrome không đọc được trạng thái.

Cập nhật 21/11/2026, tuần 6. Giữ sơ đồ 7 bước; mỗi nút chọn được bằng chuột
hoặc Tab rồi Enter/Space. Khung dưới mở đầu vào, công cụ, quy trình và đầu ra
của bước đang chọn. Chọn bước không chạy lại detector hoặc thực thi APK.

| Bước | Nội dung |
|---|---|
| Tệp APK | Tên, kích thước từ trình duyệt; SHA-256 khi worker trả về |
| Máy phân tích | Upload/worker, trạng thái, thời gian và cờ thực thi |
| Kiểm tra gói | Mục ZIP thật nhóm theo thư mục cấp đầu, mở/đóng xem đường dẫn và kích thước khai báo |
| Tầng 1 | Package, nguồn manifest, nhãn, confidence, số đặc trưng khác 0 và vector mẫu |
| Tầng 2 | Trạng thái, phiên bản, số hàm, số phát hiện, điểm chỉ báo, giới hạn và 8 bằng chứng đầu |
| Tầng 3 | Tương tự Tầng 2; giải thích nguồn nhạy cảm + IP cùng hàm, tách SMS |
| Báo cáo | SHA, trạng thái, kết luận theo họ và kết luận cũ; báo cáo đầy đủ bên dưới |

Quy trình giải thích thuật toán hiện có. Đầu ra chi tiết xuất hiện khi response cuối
trả về; nhóm cấu trúc được phát sớm như mô tả trên. Nhật ký lấy từ worker. Tầng 2/3 dùng
chung lượt đọc mã; không có phần trăm tiến độ tự ước lượng. VirusTotal chưa tích
hợp và được ghi rõ tại bước Tầng 1. Điểm luật không phải xác suất malware.

## Hợp đồng và giới hạn

- `preflight()` trả `apk_inventory`: `status`, `entry_count`, `truncated`,
  `entries[{path,size,directory}]`; pipeline đưa vào kết quả cấp ngoài `deep`.
- Tối đa 150 mục theo thứ tự ZIP. Tổng số mục của cả gói; size lấy từ central
  directory, chưa kiểm CRC/toàn vẹn mọi nội dung. Không extract, không tạo đường
  dẫn thật từ tên ZIP; escape mọi tên khi hiển thị. Không thêm route đọc/tải tệp.
- Giữ bước được chọn khi progress đổi, giữ DOM hành trình sau kết quả/lỗi. Tầng
  thiếu/partial không đổi thành hoàn tất. Hai tầng 2/3 thuộc cùng họ B.
- Upload có UUID; frontend chỉ nhận mốc từ log chứa đúng UUID. Log server vẫn
  lưu lượt gần nhất, chưa phải kho sự kiện riêng cho nhiều người đồng thời.
  Một trang chặn hai lượt quét chồng nhau.
- Không bổ sung chạy Tầng 4 hoặc gửi dữ liệu ra ngoài; sandbox tiếp tục hiển thị
  ở báo cáo hiện có, ngoài sơ đồ tĩnh 7 bước.

## File cần đọc khi sửa

- `web/static/js/analysis_journey.js`: inspector, trạng thái, escape và đầu ra.
- `web/templates/scan.html`: nút, giữ sơ đồ, nhận mốc và kết quả.
- `web/static/css/style.css`: sơ đồ cũ và inspector responsive.
- `scanner/analysis_runner.py`, `scanner/pipeline_runner.py`: inventory trong worker.
- `web/app.py`: UUID trong mốc bắt đầu nhật ký.

## Kiểm tra 21/11

- 11 test pipeline/web và 32 test completion đạt: 43 Python.
- 3 script JS đạt: journey, code layers, arbiter. Kiểm trạng thái thiếu, giữ
  lựa chọn khi progress đổi, escape tên tệp/bằng chứng/mục ZIP.
- POST thật DirectLeak1 thành công: 10 mục ZIP, hai tầng completed, Tầng 3 có
  0 phát hiện, `apk_executed=false`. Kết quả cục bộ:
  `reports/local/journey_directleak.json`, không đưa APK/log lên Git.
- Chưa nghiệm thu trực quan: browser host không khả dụng và Windows accessibility
  không đọc được Chrome sau thử lại. Test JS/API không thay thế QA bố cục.

## Tiếp theo

Mở `/scan`, tải APK kiểm thử, chọn các bước trong lúc chạy và sau hoàn tất;
mở thư mục, vector/bằng chứng; thử Tab/Enter, màn hình hẹp, theme sáng/tối,
APK lỗi/timeout và quét liên tiếp. Sau đó ghi nhận QA trực quan hoàn tất.
