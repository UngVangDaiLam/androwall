# Trạng thái hiện tại

**Đã push 22/11:** code + hồ sơ 10 tuần ở commit `2991e5b` trên
`androwall/gop-an-20261111`, remote SHA đã xác minh. 192 Python tests + 4 JS
scripts đạt; QA trình duyệt thực vẫn còn mở. Các mục chuẩn bị/chưa push bên
dưới là lịch sử. Không thay nhánh main hoặc nhánh UI riêng của androwall.

Kiểm tra chuẩn bị xuất bản 22/11: **192 Python tests và 4 JS scripts đạt** trên
checkout hiện tại. Đích yêu cầu là remote `androwall`, nhánh `gop-an-20261111`;
origin vẫn trỏ DACN. Xem HANDOFF_CURRENT/biên nhận local để xác minh trạng thái
push, không dùng các dòng “chưa push” lịch sử bên dưới làm trạng thái mới nhất.

**22/11 — đã tích hợp:** `/scan` có hai khối độc lập: hành trình cũ và mạng bằng
chứng Obsidian, cùng snapshot/kết quả của một lượt quét. Mạng hỗ trợ chọn/kéo/
zoom/gập nhánh, giữ trạng thái khi cập nhật, reset lượt mới. Module
`web/static/js/evidence_network.js`; 4 JS checks + HTTP smoke đạt, chưa QA trình
duyệt thực. Không gọi sơ đồ mạng hiện tại là chỉ demo; demo riêng bên dưới là
mốc trước tích hợp. Chưa commit/push. Chi tiết HANDOFF_CURRENT.

Demo lưới nhện đã chạy server localhost:8765, trang
`/apk-spider-standalone.html` trả HTTP 200. Đây là demo riêng, không phải scan
thật. Chưa QA thao tác trình duyệt do browser host/native accessibility lỗi.

Cập nhật 22/11: có demo riêng dạng graph/lưới nhện tại
`work/previews/apk-spider-demo.html`, dùng mẫu nút từ 3 báo cáo thật đã lưu.
Chưa thay giao diện quét hiện tại. Kiểm tra offline cú pháp/đồ thị/layout/gập
nhánh đạt; chưa QA trình duyệt thực. Xem HANDOFF_CURRENT để tiếp tục.

Snapshot: **21/11/2026, tuần 6/10**. Mã nền: `244c6e4`, nhánh
`gop-an-20261111`. Sau phiên viết tài liệu đã bổ sung hành trình APK tương tác,
khởi động web demo tĩnh và quét một APK kiểm thử; chưa fetch/push GitHub hay chạy benchmark mới.

## Cập nhật giao diện 21/11

Đã thêm thu gọn/mở rộng độc lập cho hành trình, sơ đồ APK và thông tin bước.
Mặc định hai phần chi tiết gập; chọn nút/nhánh mở inspector. Progress giữ trạng
thái gập; mở hành trình tính lại đường nối SVG. Kiểm tra 3 JS scripts cho thay
đổi frontend này; không chạy lại Python/benchmark chỉ vì thêm nút gập.

Đã bổ sung **Sơ đồ theo APK**: nhánh cấu trúc tự sinh từ thống kê toàn gói,
nhận sớm qua `structure_ready`; sau kết quả thêm nhóm luật/bằng chứng riêng
của APK và nhánh thiếu/lỗi/giới hạn. Hai lượt POST DirectLeak1 và SYN14 đều
nhận cấu trúc sớm; Tầng 3 lần lượt 0 và 1 phát hiện. 43 Python tests liên quan
+ 3 JS scripts đạt cho phiên nâng cấp này. Giữ nguyên hạn chế QA Chrome bên dưới.
Quy tắc checkpoint trước khi thiếu token đã lưu tại workspace AGENTS và
START_HERE; bàn giao hiện tại ở [HANDOFF_CURRENT](HANDOFF_CURRENT.md).

Đã thêm nút tương tác cho 7 bước, inspector quy trình/đầu ra, danh sách ZIP thật
giới hạn 150 mục và nhật ký có UUID lượt quét. Giữ sơ đồ sau kết quả/lỗi;
VirusTotal chưa tích hợp. 43 Python tests liên quan và 3 JS scripts đạt; POST
DirectLeak1 thành công, 10 mục ZIP, Tầng 3 có 0 phát hiện, không chạy APK.
Chưa QA trực quan do công cụ Chrome không đọc được trạng thái. Xem
[Hành trình tương tác](../HANH_TRINH_TUONG_TAC.md).

## Theo từng tầng

| Tầng | Đã có | Chưa được chứng minh/hoàn thiện |
|---|---|---|
| 1 | `models/static_model.pkl`, encoder, schema 71 cột; dự đoán 5 lớp | Thiếu CSV/split/dữ liệu nguồn để tái lập huấn luyện tại máy này |
| 2 | API loader/reflection/crypto/Base64/native, YARA, payload, entropy, tên ngắn, bằng chứng | Đánh giá APK thực của một số kỹ thuật còn rất ít mẫu; không giải mã/ngữ nghĩa native toàn diện |
| 3 | Nguồn nhạy cảm và sink IP cùng chữ ký hàm, ContentResolver có URI; bằng chứng có offset | Chưa có gold APK thực dương phù hợp; không chứng minh luồng dữ liệu liên hàm hoặc qua reflection |
| 4 | `web/layer4_jobs.py`, SSH connector, queue và kiểm hash báo cáo | Chưa xác nhận vận hành sandbox/khôi phục snapshot thực tế trong phiên demo của máy này |
| 5 | Họ A/B/C, gộp capability, `arbiter`, weighted vote `tang5`, công cụ hiệu chỉnh/so sánh | Chưa có file ngưỡng hiệu chỉnh tại máy này; họ C thiếu; còn cần chọn kết luận chính trên UI và kiểm chứng dữ liệu thực |

Ngưỡng trong mã là đề xuất nếu `models/arbiter_thresholds.json` vắng mặt. File
này hiện **không tồn tại**. LightGBM hiện **chưa cài**; đây là phần đối chứng tùy
chọn, không tự suy ra toàn pipeline không chạy được.

## Bằng chứng kiểm tra đã có

- Bản 2.0.0: 48 kiểm thử Python và JS được ghi nhận đạt.
- Giai đoạn mở rộng evaluator/worker: 79 Python tests được ghi nhận đạt.
- Sau tích hợp họ B: 124 Python tests + JS được ghi nhận đạt.
- Khi lấy nhánh `244c6e4`: **190 Python tests + hai JS checks đạt**. Có cảnh báo
  tài nguyên/WMIC trong log, không phải test fail. Đây là lịch sử kiểm tra, chưa
  phải lần chạy mới ở ngày snapshot.
- Upload thật qua Flask và fixture dương Tầng 3 qua upload/File Manager đã đạt.
- APKPure 3.20.6504: báo cáo cập nhật từng ghi 138.430 hàm, Tầng 2 = 680 phát
  hiện, giữ tối đa 100; Tầng 3 = 0. Đây không phải chứng minh APK an toàn.

## Dữ liệu tại máy

1. `..\samples\`: 50 DroidBench, nhãn và bằng chứng độc lập, baseline 2.0.0.
2. `samples/synthetic_v1/`: 24 APK `.apk.disabled`, nhãn freeze 310 đầu vào.
3. `reports/benchmark_frozen_v2_2/`, `reports/benchmark_mixed_v2_2/` và
   `reports/synthetic_integration_20261111/`: kết quả lưu, không tự chạy lại.
4. `..\MalDroid-2020\APK\Adware.tar.gz`: **đã có file 1.975.926.745 byte**;
   chưa kiểm tra archive và chưa lập manifest/nhãn cho các mẫu bên trong.
5. `..\MalDroid-2020\APK\unzip password`: có file phụ trợ; không đưa nội dung
   vào chat, repo hoặc bộ nhớ agent.
6. `dataset/processed/static_features.csv`, `oof_layer1.csv`, `family_b_scores.csv`
   hiện **không có**, dù các báo cáo lịch sử có mô tả chúng.

Chi tiết phạm vi/chỉ số: [DATA_AND_EVALUATION](DATA_AND_EVALUATION.md).

## Việc tiếp theo

Ưu tiên kiểm tra an toàn gói Adware đã có trong môi trường phù hợp, xác định
cần lấy thêm nhóm nào và tạo manifest SHA-256. Song song, chốt hợp đồng nhãn
APK thực Tầng 2/3 và phương án tái lập Tầng 1. Xem [OPEN_TASKS](OPEN_TASKS.md).

Các tỷ lệ tiến độ 70–80% trong trao đổi trước là ước lượng cũ đã được đính chính;
không dùng chúng làm tiêu chí nghiệm thu. Dùng đầu ra và điều kiện hoàn thành.
