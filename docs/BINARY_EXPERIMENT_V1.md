# Lượt thử Tầng 1 Benign/Malware — binary_v1

Ngày thực hiện: 23/11/2026. Mục tiêu: kiểm tra pipeline nhị phân có chia nhóm,
giữ nhãn nguồn và khảo sát FPR/Recall; không thay model triển khai.

## Kết quả chính và quyết định

Đã huấn luyện XGBoost **hai lớp**, đúng 71 đặc trưng. Ngưỡng chọn trước từ OOF
development là 0,9940612912, theo tiêu chí Recall OOF >=95%. Trên holdout 378 mẫu:

| Chỉ số | Ngưỡng OOF 0,994061 | Đối chứng cố định 0,5 |
|---|---:|---:|
| TP | 324 | 334 |
| FP | 0 | 0 |
| TN | 44 | 44 |
| FN | 10 | 0 |
| Recall Malware | 97,01% | 100% |
| F1 Malware | 98,48% | 100% |
| FPR quan sát | 0/44 = 0% | 0/44 = 0% |

**Nâng ngưỡng không cải thiện FPR quan sát, nhưng làm giảm Recall** trong lượt
thử này. Đặc biệt, Banking chỉ phát hiện 26/33 (78,79%) tại ngưỡng OOF, còn
Adware 298/301 (99,00%). Không chỉnh lại ngưỡng bằng holdout, không chọn lại
model sau khi xem bảng này. Không tự triển khai candidate hoặc thay model cũ.

FPR 0/44 không chứng minh FPR ngoài thực tế bằng 0: Wilson 95% khoảng
0–8,03%. Ngưỡng 0,5 là đối chứng đã định trước, không phải ngưỡng chọn sau test.
Kết quả 100% ở đối chứng cũng không là bằng chứng tổng quát hóa tốt: dữ liệu
ít nguồn, benign và malware khác thời kỳ, chỉ đánh giá những mẫu trích xuất đạt.

## Dữ liệu thực sự được dùng

| Nguồn | Số dòng qua quality gate |
|---|---:|
| Adware đã có, giữ nguyên | 1.507 |
| Banking bổ sung | 156 |
| Benign theo nguồn F-Droid | 220 (20 cũ + 200 mới) |
| SMS | 0 — chưa có |
| Riskware | 0 — chưa có |
| Tổng SHA-256 riêng biệt | **1.883** |

Không SHA trùng hoặc nhãn nguồn xung đột trong bộ gộp. Có CSV 73 cột lưu trích
xuất và CSV projection 71 cột cho model, cùng metadata/nhãn nguồn; metadata không
được đưa vào X. Không ghép CSV đặc trưng CIC khác schema, không tạo lại Adware.

Banking tìm được tại `C:\Users\An\Downloads\Banking.tar.gz`, 3.890.614.109 byte;
gzip CRC toàn file đạt, SHA-256:
`353c9d800ad73b0048fe6d7f8649008c30b6d776c68137041c0be9fc1258ffa7`.
Kiểm kê 2.506 file, 2.468 APK_CANDIDATE, 54 dòng trùng SHA trong toàn archive.
Chọn 200 unique candidate đầu (không ngẫu nhiên), loại 21 staging lỗi I/O;
179 worker cho 156 pass/23 needs_review/0 timeout/0 error. Các needs_review có
cảnh báo và opcode 0, không đưa vào train. Chưa xử lý toàn bộ Banking.
Archive `Banking_selected_200.tar.gz` bị pack dở vì I/O, không sử dụng nó;
archive dùng cho batch là `Banking_readable_selected.tar.gz` với 179 mẫu đọc được.

200 F-Droid mới khác 20 package cũ, latest/package <=8 MiB, không antiFeatures
được khai báo, SHA/size khớp index HTTPS và ZIP CRC đạt; extractor 200/200 pass.
Chưa xác minh chữ ký index độc lập, nhãn nguồn chưa được review malware từng APK.
Không coi thiếu antiFeatures hoặc có mặt trên F-Droid là bảo đảm vô hại tuyệt đối.

SMS/Riskware chưa tìm thấy trong Downloads và vị trí dữ liệu đã biết. Truy cập
cổng CIC trả **403 Registration required** trong phiên này; chưa tải được hai nhóm.
Không ghi hai nhóm đó là đã bổ sung hoặc gán chỉ số khi không có mẫu.

## Chia tập và quy trình

- Audit lại toàn bộ: 1.665 nhóm, 1.673 package, 1.844 vector model riêng;
  root DEX hash có cho cả 1.883 mẫu. Nối nhóm theo package/exact vector/root DEX.
- Development 1.505 mẫu: 1.206 Adware, 123 Banking, 176 Benign.
- Holdout 378 mẫu: 301 Adware, 33 Banking, 44 Benign; không nhóm trùng.
- SGKF 5 fold chỉ development, mỗi fold validation 301 mẫu. Không mẫu test
  tham gia fit OOF, chọn feature hoặc chọn ngưỡng. Mỗi development SHA có một OOF.
- XGBoost 300 cây/depth6/lr0,1, weights balanced chỉ tính trên train mỗi fold;
  objective binary được XGBoost chọn, eval_metric logloss, n_jobs1.
- OOF development ở ngưỡng chọn: TP1263/FN66, FP0/TN176,
  Recall95,03%, F1 97,45%. Model cuối chỉ fit 1.505 mẫu development.
- Riskware ánh xạ positive theo source trong endpoint nhị phân khi có dữ liệu;
  hiện chưa có để đánh giá. Năm nhóm nguồn không còn là năm target bắt buộc.

Group split giảm rò rỉ từ quan hệ đã biết, không bảo đảm tách mọi near-clone/họ.
Không có phán quyết độc lập từng nhãn malware, không có benign CIC cùng thời kỳ;
cần kiểm tra thiên lệch nguồn/thời gian và mở rộng tập khó. Banking được chọn có
điều kiện đọc/trích xuất thành công; Recall trên holdout không bao phủ 44 mẫu loại
trong lượt chọn 200 hoặc toàn bộ archive. Mọi coverage phải báo riêng khi đánh giá hệ thống.

## Tệp và khả năng tái lập

- Dataset: `dataset/processed/binary_v1/static_features71.csv`,
  `static_features73.csv`, `assembly.json`.
- Group audit: `reports/local/binary_dataset_audit_v1/`.
- Split, báo cáo split, OOF: `reports/local/binary_experiment_v1/`.
- Candidate: `models/experiments/binary_v1/static_model.pkl`, encoder, schema,
  `experiment.json`, `test_predictions.csv`. Thư mục candidate ignored, chưa deploy.
- Receipt kiểm chứng: `reports/local/binary_experiment_verification_v1.json`.
- Collector, inventory và verifier cục bộ nằm ở `reports/local/`, không commit.

Lệnh đã chạy (các thư mục đích đã có, không chạy lại ghi đè):

```powershell
.venv\Scripts\python.exe -X utf8 -B train_static_model.py --task binary `
  --csv dataset/processed/binary_v1/static_features71.csv `
  --groups reports/local/binary_dataset_audit_v1/leakage_groups.csv `
  --plan-dir reports/local/binary_experiment_v1 `
  --model-dir models/experiments/binary_v1 --target-recall 0.95
```

Đã đọc lại source/CSV/group/model hashes; load candidate và tính lại xác suất,
TP/FP/TN/FN khớp artifact. Split audit/trainer cùng test SHA; test không ở OOF;
model triển khai, CSV Adware gốc và freeze nhãn thực Tầng 2/3 giữ nguyên.
`experiment.json` ghi phiên bản thư viện, hash code, input, split và model.
24 tests liên quan đạt (binary3, group9, cấu hìnhOOF3, dataset audit4, batch5).
Không thực thi/cài APK, không dùng VM trong lượt tĩnh này, không push.

## Phần chưa đạt mục tiêu cuối

Chưa có SMS/Riskware, chưa review mù thứ hai nhãn Tầng 2/3, chưa chạy Tầng 4 và
chưa có so sánh Tầng 5 trên cùng holdout với model mới. Vì vậy **chưa chứng minh
kiến trúc 5 tầng giảm báo động giả**. Đây là giả thuyết cần đo bằng đối chứng,
coverage và Recall trên tập nhãn đủ tin cậy; xem BINARY_DIRECTION_20261123.md.
Chính sách ngưỡng cao của v1 không nên được đưa lên ứng dụng theo kết quả hiện tại.
