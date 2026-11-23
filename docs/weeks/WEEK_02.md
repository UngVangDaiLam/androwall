# Tuần 2 — Tầng 1, môi trường và dữ liệu ban đầu

**Loại hồ sơ:** hệ thống hóa lịch sử; có tài sản hiện tại nhưng chưa xác minh
mọi thao tác xảy ra đúng tuần 2.

## Mục tiêu

Xây dựng một quy trình trích đặc trưng tĩnh thống nhất, model baseline và cách
đưa APK qua giao diện. Chuẩn bị môi trường Python/Androguard và nguồn dữ liệu.

## Những gì đang có bằng chứng

- `models/static_model.pkl`, `static_label_encoder.pkl`,
  `static_feature_schema.json` có trong checkout; schema **71 cột**.
- `scanner/static_features.py`, `detect_and_classify.py`,
  `build_static_dataset.py`, `train_static_model.py` là đầu mối trích và train.
- Model tĩnh dùng 5 lớp: Benign, Adware, Banking, SMS, Riskware.
- Có model/tài sản cũ khác trong `models/`; không mặc định
  `malware_model.pkl` cũ là model tĩnh hiện đang được web nạp.
- Môi trường `.venv` chạy được nhưng kế thừa site-packages; đã quan sát xung
  đột sklearn-compat/scikit-learn. Không coi đã khóa đầy đủ dependency.

## Dữ liệu và báo cáo

Các nguồn đã nêu: F-Droid, MalwareBazaar, AndroZoo, Drebin và các bộ CIC.
Tập đặc trưng động/mạng của CIC phải dùng đúng mục đích; train model hiện tại
cần vector do extractor của nhóm tạo, cùng schema lúc inference.

Báo cáo XGBoost/OOF lưu ở `reports/oof_scores.txt`, stacking và ablation trong
`reports/`. [tang5_so_lieu](../tang5_so_lieu.md) ghi các số từ bảng nguồn lịch
sử. Tại snapshot 21/11, CSV nguồn tái lập chưa có ở `dataset/processed/`.

## Việc còn mở

Khôi phục nguồn APK/CSV, split theo package/họ/thời gian phù hợp, seed, cấu hình
train và dependency. Không train lại bằng dữ liệu tùy ý rồi ghi đè model đang
dùng. Xem M01/R01 trong [OPEN_TASKS](../agent/OPEN_TASKS.md).

## Bàn giao cho giai đoạn tiếp

Giữ hợp đồng đầu ra Tầng 1 để Tầng 2/3 bổ sung bằng chứng mà không sửa schema
hoặc giả định thứ tự lớp. Không dùng độ tự tin ML thay cho bằng chứng kỹ thuật.
