# Trạng thái hiện tại

23/11: theo yêu cầu người dùng, tạm dừng phát triển để push và đối chiếu tuần
6 với tuần5/4. Pre-push **213 Python tests + 5 JS scripts đạt**; fetch cho thấy
HEAD/upstream đồng bộ trước commit. Kết quả dữ liệu/model thử dưới đây giữ nguyên.

**23/11 mới nhất — đã train thử nhị phân:** theo yêu cầu mới, ưu tiên Benign/Malware
và FPR, không buộc đủ 5 nhóm nguồn mới train. Bộ binary_v1 có 1.883 SHA riêng:
Adware 1.507/Banking 156/Benign 220; thiếu SMS/Riskware (CIC403, chưa thấy archive).
Banking inventory 2.506 file/2.468 candidate, chỉ chọn 200 unique; 21 I/O loại
trước worker, 179 extract ->156 pass/23 review. Benign 200 mới tải/extract pass.
Base Adware không đổi. Audit 1.665 nhóm, development 1.505/test 378, 5 fold chỉ dev.
Candidate models/experiments/binary_v1. Ngưỡng OOF 0,994061: test TP324/FP0/TN44/FN10,
Recall97,01%, F1 98,48%, FPR0/44 (Wilson95%0–8,03%); Banking Recall26/33=78,79%.
Đối chứng0,5 TP334/FN0/FP0, nên nâng ngưỡng KHÔNG giảm FPR quan sát mà làm giảm
Recall. Không deploy/tune theo test. 24 tests liên quan và read-back predictions/
input/source/model hash đạt; model gốc, CSV Adware và freeze T2/3 giữ nguyên,
chưa push. Chưa chứng minh kiến trúc 5 tầng giảm FPR.
Chi tiết [binary_v1](../BINARY_EXPERIMENT_V1.md), [định hướng](../BINARY_DIRECTION_20261123.md).
Các mốc “chưa train/phải đủ 5 lớp” bên dưới là lịch sử đã bị yêu cầu mới thay thế.

**23/11 mới nhất — Group Split đã tích hợp:** trainer và OOF dùng chung
scanner/group_split.py và manifest 1.360 nhóm, ràng buộc SHA/package/label/vector.
Hai dry-run trên 1.527 mẫu tạo assignment giống hệt: development 1.222/test thử 305,
5 fold chỉ development, overlap nhóm = 0, test vào OOF = 0. 14 tests liên quan đạt.
Model/encoder/schema hash không đổi; không train, không OOF probabilities mới,
không push. Train thật bị chặn khi thiếu 5 lớp; chỉ lưu model vào thư mục mới.
Đây là split chẩn đoán hai lớp, không là final test năm lớp. Xem
[Group Split](../GROUP_SPLIT_20261123.md) và HANDOFF; các mốc row split dưới là lịch sử.

**23/11 mới nhất — batch hoàn tất:** 1.514 Adware candidate ->1.507 pass,
3 needs_review (fallback/opcode0),4 I/O error,0 timeout. Toàn gzip CRC/SHA/size
đã kiểm. Thêm 20 F-Droid với nhãn Benign theo nguồn, 20/20 extractor pass. CSV gộp 1.527 SHA
ở dataset/processed/static_features_candidates73.csv và static_features_candidates71.csv;
Adware CSV chính static_features.csv vẫn 73 cột, model dùng 71. Read-back đạt.
Audit 1.360 nhóm package/vector/DEX; thiếu Banking/SMS/Riskware nên chưa split/train.
Trainer cũ còn row split: phải wire group manifest trước train/OOF. Model không đổi.
Nhãn thực sơ bộ 7 APK: 8 Có/41 unknown/0 Không, 2 T3 dương; freeze trước detector,
một reviewer, chưa review thứ hai/chạy detector/công bố chỉ số. 8 tests mới đạt.
Chi tiết [quy trình](../DATA_PIPELINE_20261123.md), HANDOFF và reports/local/DATA_RUN_20261123.md.
Chưa push; các mốc “chưa batch”/pilot bên dưới là lịch sử.

23/11 mới nhất: pilot Adware 20/20 A0001–A0020 khớp SHA/size manifest và
trích xuất pass (73 features, model 71), 0 error/timeout/warning ghi nhận,
45,436s tổng worker. Đọc lại APK-disabled/CSV/JSON đã đạt; model hash không đổi.
Xem reports/local/adware_pilot_20261123/PILOT_SUMMARY.md và HANDOFF_CURRENT.
Không VM, không thực thi APK/train; chưa batch toàn bộ, chưa nhãn gold Tầng 2/3.
Các ghi nhận “chưa pilot” bên dưới là trạng thái trước lượt thực hiện này.

23/11: đã xuất `exports/DACN_Source_20261123.zip` để kiểm tra nguồn/model
Tầng 1–3 (106 mục, 3.863.352 byte), có REVIEW_GUIDE và manifest hash; CRC đạt.
Không kèm APK, dữ liệu, .env, venv hay bộ nhớ nội bộ; chưa commit/push.
Chi tiết tái tạo và SHA ở HANDOFF_CURRENT; chưa khôi phục CSV huấn luyện.

23/11: đã đọc manifest thật tại D:\DACN\Dataset_Analysis\adware_manifest.csv:
1.515 dòng, 1.514 candidate, 1 .sh UNKNOWN; CSV không trùng/thiếu SHA, prefix
khớp tên. Chưa tái hash/archive hoặc pilot extractor. Xem checkpoint mới nhất;
các dòng “chưa tìm thấy manifest” bên dưới là lịch sử trước khi có đường dẫn.

23/11 đối chiếu extractor: sinh 73 đặc trưng, model dùng 71 sau loại min_sdk/
target_sdk, thứ tự đã kiểm khớp schema. Người dùng cung cấp thống kê Adware
1.514 ứng viên APK nhưng manifest chưa tìm thấy tại workspace để tự xác minh;
chưa chạy batch/tái huấn luyện. Xem DATA_AND_EVALUATION và checkpoint mới.

**23/11 — sửa lịch sử lỗi (chưa push):** mỗi lượt được lưu từ lúc bắt đầu,
upsert khi xong/lỗi/timeout/mất kết nối. History có trạng thái + lý do; dashboard
loại lượt không phân loại khỏi tỷ lệ/biểu đồ. Giữ legacy/50 lượt. 5 JS checks
đạt, HTTP xác minh trang mới sau restart; chưa QA browser thực. Xem HANDOFF_CURRENT.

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
| 5 | Họ A/B/C, gộp capability, `arbiter`, weighted vote `tang5`, công cụ hiệu chỉnh/so sánh | Ngưỡng A/B đã hiệu chỉnh trên 70 sạch F-Droid và có bảng so sánh thật n = 139 (`docs/TANG_5.md` mục 4a); họ C thiếu; còn cần chọn kết luận chính trên UI và chạy lại với model 9 lớp |

Ngưỡng trong mã là đề xuất nếu `models/arbiter_thresholds.json` vắng mặt. 10/12:
file đã có tại máy này (A 0,3651/0,7958; B 0,1925/0,2559) nhưng phải được commit
thì bản web trên VM mới dùng. LightGBM hiện **chưa cài**; đây là phần đối chứng tùy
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
