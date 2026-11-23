# Group Split cho trainer và OOF — 23/11/2026

**Cập nhật sau yêu cầu mới:** CLI mặc định binary, train cần đủ hai target,
không buộc đủ năm nhóm nguồn. Các điều kiện năm lớp dưới đây mô tả chế độ
multiclass/lượt dry-run trước. Xem BINARY_EXPERIMENT_V1.md cho lượt train thật mới.

## Thay đổi đã thực hiện

`train_static_model.py` và `scanner/oof_scores.py` dùng chung
`scanner/group_split.py`. Không còn row split hoặc fallback chỉ theo package.
Manifest nhóm phải khớp toàn bộ SHA, nhãn, package và hash vector 71 cột của CSV.
Những mẫu chung package/vector/root DEX phải có cùng leakage_group; manifest
thiếu mẫu, trùng SHA, lệch vector hoặc chia đôi quan hệ bị từ chối.

Outer holdout dùng GroupShuffleSplit, seed 42, tỷ lệ yêu cầu 20%. Trong 128
candidate split, chỉ xét phân bố nhãn/số dòng để chọn; không xét kết quả model.
Toàn bộ 5 fold StratifiedGroupKFold chỉ dùng development. Kiểm đủ lớp, group
disjoint và coverage một lần cho mọi mẫu trước lần fit đầu tiên. Không đủ nhóm
hoặc thiếu lớp trong fold thì dừng, không hạ fold/chuyển sang row split ngầm.

Hai chương trình phải dùng cùng CSV, manifest, seed, test-size và folds. Báo cáo
ghi hash CSV/groups/split; kiểm hai split_manifest.csv giống byte trước train/OOF.
OOF thực chỉ xuất các mẫu development, có leakage_group, role và fold; tập test
không vào permutation, fit in-sample, chọn feature, calibration hoặc huấn luyện meta.

Train thật bị chặn nếu thiếu một trong 5 lớp. `--model-dir` phải là thư mục mới,
không được ghi đè model triển khai. OOF từ chối ghi đè file xác suất đã có.
`--dry-run` chỉ ghi kế hoạch chia, không fit hoặc tạo xác suất OOF.

## Lượt kiểm tra thật trên CSV hiện tại

1.527 mẫu/1.360 nhóm; development 1.222 mẫu (Adware 1.206, Benign 16),
holdout thử 305 mẫu (Adware 301, Benign 4). Group overlap outer = 0.

| Fold | Train development | Validation | Nhóm trùng | Mẫu outer test trong fold |
|---|---:|---:|---:|---:|
| 0 | 977 | 245 | 0 | 0 |
| 1 | 978 | 244 | 0 | 0 |
| 2 | 977 | 245 | 0 | 0 |
| 3 | 978 | 244 | 0 | 0 |
| 4 | 978 | 244 | 0 | 0 |

Trainer và OOF xuất split manifest giống hệt, SHA-256:
`68ea146c04003537f95e85ee23f33ebb4fa02c779b41de430ea402381630e179`.
Đã đọc lại assignment CSV để kiểm overlap/coverage, không chỉ tin bộ đếm báo cáo.
Model/encoder/schema hash giữ nguyên so với run Adware/F-Droid trước đó.

Đây là **diagnostic split hai lớp**, chưa phải final test năm lớp. Banking,
SMS, Riskware còn thiếu; nhãn Benign vẫn theo nguồn F-Droid. Chưa train, chưa có
metrics/model/OOF mới. Khi bổ sung dữ liệu phải audit lại toàn bộ nhóm và khóa
phiên bản split trước lần đánh giá đầu tiên; không tự đổi holdout sau khi xem điểm.
Package/exact vector/root DEX chưa loại được mọi quan hệ near-clone/họ malware.

## Lệnh đã chạy

Các plan-dir dưới đây đã tồn tại; muốn kiểm tra lại hãy chọn tên mới, không ghi đè.

```powershell
.venv\Scripts\python.exe -X utf8 -B train_static_model.py `
  --csv dataset/processed/static_features_candidates73.csv `
  --groups reports/local/static_dataset_audit_20261123/leakage_groups.csv `
  --plan-dir reports/local/group_split_trainer_20261123 --dry-run

.venv\Scripts\python.exe -X utf8 -B -m scanner.oof_scores `
  --csv dataset/processed/static_features_candidates73.csv `
  --groups reports/local/static_dataset_audit_20261123/leakage_groups.csv `
  --plan-dir reports/local/group_split_oof_20261123 --dry-run
```

Kết quả ở `split_manifest.csv`/`split_report.json` trong mỗi plan-dir.
Read-back receipt: `reports/local/group_split_verification_20261123.json`.
Script read-back ignored: `reports/local/verify_group_split_run.py`.

14 tests liên quan đạt: 8 group_split, 3 cấu hình OOF và 3 dataset audit.
Gồm kiểm split 5 lớp trên fixture (không fit), outer/inner group disjoint,
test không vào mock fit_predict, fold lỗi bị chặn trước mọi fit, manifest stale/
tamper/thiếu/trùng bị chặn và gọi main thật của cả hai chương trình ở dry-run
với fit/save được mock để phát hiện nếu bị gọi.

## Việc kế tiếp

Bổ sung Banking/SMS/Riskware và mở rộng/review Benign; giữ 7 Adware chưa đạt
ngoài train. Review mù thứ hai nhãn Tầng 2/3 vẫn cần người khác, chưa hoàn tất
bằng thay đổi split này. Không trích xuất lại 1.507 mẫu đã đạt, không sửa nhãn
freeze theo detector, không push trong nhiệm vụ này.
