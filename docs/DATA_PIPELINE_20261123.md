# Dữ liệu thực Tầng 1–3 — 23/11/2026

**Cập nhật nhị phân:** đã có bộ thử 1.883 mẫu, 220 Benign/156 Banking/1.507 Adware
và candidate riêng; không còn buộc đủ 5 nhóm cho binary. Xem BINARY_EXPERIMENT_V1.md.
Các kết quả 1.527 mẫu/điều kiện 5 class trong tài liệu này là mốc trước đó.

**Cập nhật sau batch:** trainer/OOF đã dùng nhóm chung và outer holdout;
hai dry-run trên 1.527 mẫu đạt, không fit. Xem [Group Split](GROUP_SPLIT_20261123.md).
Các ghi nhận “trainer còn row split” phía dưới mô tả trạng thái trước bản sửa này.

## Kết quả đã chạy

Batch 1.514 đã hoàn tất: **1.507 pass, 3 needs_review, 4 I/O error, 0 timeout/pending**.
F-Droid 20/20 pass. Read-back CSV/JSON/hash/freeze đạt; model không đổi.
CSV gộp 1.527 SHA riêng: dataset/processed/static_features_candidates73.csv và
static_features_candidates71.csv. Audit 1.360 leakage groups, 1.368 package, 1.501 vector;
không split vì thiếu Banking/SMS/Riskware. Báo cáo cụ thể và ID mẫu loại:
`reports/local/DATA_RUN_20261123.md`. Không nhầm tổng worker 2.990,548s với wall time.

## Phạm vi

Trích xuất tĩnh, kiểm schema/chất lượng và chuẩn bị bằng chứng độc lập. Không
cài/chạy APK, không huấn luyện hoặc thay model. Subprocess timeout không phải
sandbox bảo mật; các lượt hiện tại chạy trên máy hiện tại, chưa trong VM.

## Batch và tiếp tục khi gián đoạn

```powershell
.venv\Scripts\python.exe -X utf8 -B scripts/batch_static_features.py `
  --manifest 'D:\DACN\Dataset_Analysis\adware_manifest.csv' `
  --archive '..\MalDroid-2020\APK\Adware.tar.gz' `
  --output reports/local/adware_batch_20261123 `
  --export-dir dataset/processed --workers 2 --batch-size 50 --timeout 90
```

Không khởi động hai runner cùng output. Nếu bị crash, kiểm tra tiến trình trước
khi xóa đúng `RUNNING.lock`. Chạy lại cùng lệnh: các kết quả đã có được kiểm hash,
không phân tích lại. Không đổi nguồn, model, manifest, archive, thư viện giữa một
run; fingerprint khác thì cần thư mục mới. `--retry-failed` chỉ chạy lại error/
timeout, không biến needs_review thành pass.

Archive được hash toàn file và đọc gzip đến EOF để kiểm CRC; chỉ regular member
có SHA/size khớp manifest mới được ghi vào staging dưới tên SHA.apk.disabled.
Không extractall, không dùng archive_path làm đường dẫn đích. A1512 UNKNOWN
không được đưa vào hàng đợi. Không chạy hoặc cài nội dung mẫu.

`results/<sample_id>.json` lưu source, SHA, trạng thái, thời gian, lý do và hash
JSON features; `logs/` giữ lỗi đầy đủ. `status.csv` và `summary.json` cập nhật
mỗi lô 50. Kết quả từng mẫu được ghi nguyên tử trước checkpoint tổng hợp.

## CSV và quality gate

- `dataset/processed/static_features.csv`: **73 features** đúng FEATURE_SCHEMA,
  thêm sha256, package_name, manifest_source, label. Tương thích loader train.
- `dataset/processed/static_features_model71.csv`: **71 features** đúng schema
  model, thêm cùng metadata/label; không dùng trực tiếp cho loader train cũ.
- Chỉ `pass` được xuất: đủ keys, giá trị số hữu hạn, hash khớp, package có giá
  trị, tổng nhóm opcode > 0, không Python warning ghi nhận. Error, timeout và
  needs_review được giữ trong sổ trạng thái, không tự điền vector 0 để train.
- Schema/quality pass không chứng minh mọi feature đúng ngữ nghĩa hoặc nhãn malware đúng.
- Đây là trích xuất mới từ Adware; không phải khôi phục CSV huấn luyện lịch sử.

## Các lớp còn lại và chống rò rỉ

20 ứng viên từ index HTTPS chính thức F-Droid được thu thập trong
`dataset/raw_apk/benign_fdroid_20261123/`, mỗi app chọn một phiên bản mới nhất
không quá 2 MiB, seed 20261123. SHA và size khớp index, ZIP CRC đạt; receipt có
URL/package/version/index hash. Chưa xác minh chữ ký index độc lập. Benign là
nhãn theo nguồn, chưa có phán quyết malware độc lập; cần review trước train.
Các file giữ .apk.disabled. CSV trích xuất riêng ở
`dataset/processed/fdroid_candidates/`; không tự ghép/ghi đè output Adware.

Chưa tìm thấy Banking/SMS/Riskware trong các vị trí đã biết; chờ đường dẫn hoặc
quyền truy cập nguồn hợp lệ. Không tạo mẫu giả hoặc suy lớp kỹ thuật thành họ malware.

Sau khi batch xong, kiểm CSV/group bằng:

```powershell
.venv\Scripts\python.exe -X utf8 -B scripts/audit_static_dataset.py `
  --csv dataset/processed/static_features.csv dataset/processed/fdroid_candidates/static_features.csv `
  --apk-dir reports/local/adware_batch_20261123/apk_disabled reports/local/fdroid_batch_20261123/apk_disabled `
  --output reports/local/static_dataset_audit_20261123
```

Tool từ chối schema sai, SHA trùng, số không hữu hạn, package rỗng và opcode 0.
Nhóm chống rò rỉ nối theo package, vector 71 cột giống hệt và bộ root DEX giống
hệt nếu có APK. Một nhóm chỉ thuộc một phía split. Không tạo split năm lớp khi
còn thiếu lớp hoặc không đủ nhóm độc lập cho mỗi phía. Seed chọn bằng phân bố
nhãn, không nhìn kết quả model. Test không dùng để chọn feature/ngưỡng/model;
mọi hiệu chuẩn/OOF phải nằm trong train và giữ cùng nhóm ở mỗi fold.

**Đã sửa trainer/OOF:** bắt buộc manifest nhóm ràng buộc CSV, chỉ OOF trên
development và xuất model vào thư mục mới. Hai dry-run trên dữ liệu thật đạt;
chưa train do còn thiếu lớp. Không dùng random row split cũ để công bố kết quả.
Nhóm trên chưa bảo đảm tách mọi họ/near-clone; nếu có
family/certificate/thời gian thu thập cần thêm nhóm hoặc holdout theo nguồn/thời gian.

## Nhãn Tầng 2/3 độc lập

`samples/real_adware_review_v1/` gồm 7 APK được chọn trước theo vị trí cố định
A0001, A0251, A0501, A0751, A1001, A1251, A1501; không chọn theo detector.
Android SDK dexdump 35.0.0 đọc raw DEX; không import scanner khi tạo bằng chứng.
Lỗi tool được lưu returncode, không coi là âm; A1001/A1251 chưa có dump thành công.

Đã review witness cụ thể và freeze 49 ô nhãn: **8 Có, 41 Chưa xác định, 0 Không**.
Có 2 mẫu dương theo tiêu chí API nhạy cảm + mạng IP cùng đúng chữ ký hàm;
reflection, DexClassLoader và System.loadLibrary có witness riêng. Dương có thể
nằm trong SDK quảng cáo đi kèm, không chỉ mã do tác giả app viết.
`labels.json`, `labels.csv`, full method witness và `labels_frozen.json` gắn SHA.
SMS không phải sink IP; cùng hàm không chứng minh taint, runtime hoặc rò rỉ.

Đây là review sơ bộ một người, chưa có người thứ hai review mù, không phải tập
đánh giá hoàn chỉnh. Chưa chạy detector trên bộ này sau freeze và chưa công bố
Recall/F1. Cần mở rộng nhãn, thêm âm được review đủ phạm vi và review thứ hai.
