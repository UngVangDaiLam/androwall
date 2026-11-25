# Tầng 1 nhị phân và mục tiêu giảm báo động giả

Lượt thử đã chạy: [binary_v1](BINARY_EXPERIMENT_V1.md). Dữ liệu 1.883 SHA riêng,
candidate riêng, chưa deploy. Ngưỡng OOF cao không giảm FPR quan sát so với 0,5
nhưng giảm Recall; phải giữ kết quả này thay vì chỉnh lại ngưỡng theo holdout.

## Mục tiêu đã chốt với người dùng

Đầu ra chính là Benign/Malware. Adware, Banking, SMS, Riskware là nhãn nguồn
để phân tích coverage và Recall từng nhóm, không là năm đầu ra bắt buộc của
Tầng 1. Giữ model năm lớp đang triển khai; model nhị phân là candidate riêng.
Đề cương gốc trang 3–6, 11–12 nêu phân biệt benign/malware và kiểm chứng xem
đa tầng có giảm FPR mà không giảm đáng kể Recall; không bảo đảm trước kết quả.

`train_static_model.py` và `scanner/oof_scores.py` mặc định `--task binary`.
`--task multiclass` giữ chế độ đối chứng cũ. Binary cần đủ Benign và Malware;
thiếu một nhóm nguồn malware là hạn chế coverage, không là lỗi thiếu target.
Riskware được quy vào positive theo nhãn nguồn trong endpoint thử nghiệm;
không mặc nhiên khẳng định mọi riskware có ý đồ độc hại. Khi có tập này cần
báo cáo thêm độ nhạy của kết quả khi loại/để riêng riskware.

## Dữ liệu và nhãn

Giữ 1.507 Adware đã đạt; không trích lại. Tìm thấy Banking.tar.gz trong Downloads,
đã kiểm full gzip CRC và inventory/hash. Chọn 200 unique candidate đầu archive
cho lượt thử có giới hạn; 21 staging file lỗi I/O, 179 đưa extractor, 156 pass và
23 needs_review. Đây không phải lấy mẫu ngẫu nhiên hoặc xử lý hết Banking.
Không dùng kết quả scanner tự gán nhãn malware. Nhãn nguồn archive chưa được
đối chiếu phán quyết độc lập từng APK; ghi provenance và giới hạn trong kết quả.

Benign bổ sung từ F-Droid qua HTTPS: 200 package mới, một phiên bản mới nhất
không quá 8 MiB, loại ứng dụng có antiFeatures được index khai báo, khác 20 package
cũ. SHA/size khớp index và ZIP CRC đạt. Chữ ký index chưa xác minh độc lập;
nhãn Benign theo nguồn, không là bảo đảm không malware/không hành vi nhạy cảm.
Không coi thiếu antiFeatures là kiểm chứng benign độc lập.

Cổng CIC trả 403 Registration required trong phiên tải này; không tìm thấy
SMS/Riskware trong Downloads và vị trí dữ liệu đã biết. Không bỏ qua đăng ký,
không xin cookie/token để vượt giới hạn. Cần archive/nguồn hợp lệ để bổ sung.

CSV gộp thử nghiệm riêng ở `dataset/processed/binary_v1/`, giữ `label` nguồn,
hai bản 73/71 cột, source hashes, loại SHA trùng và quarantine nhãn nguồn xung đột.
Model dùng đúng 71 cột, không dùng label/package/SHA làm feature. Nhóm chống rò
rỉ audit lại toàn tập theo package/vector/root DEX, không dùng nhóm cũ thiếu mẫu.

## Quy trình huấn luyện thử

1. Chốt dữ liệu/nhóm/split trước fit, không dùng test chọn model/feature/ngưỡng.
2. Group holdout khoảng 20%; SGKF 5 fold chỉ trên development. Mọi fold phải
   đủ hai target, không có group trùng; tuyệt đối không fallback row split.
3. XGBoost 300 cây, max_depth 6, learning_rate 0,1, sample_weight balanced chỉ
   tính trong train của mỗi fold; n_jobs 1. Không SMOTE hoặc cân bằng trước split.
4. Chọn ngưỡng cao nhất đạt Recall >=95% trên development OOF. Đây là mục tiêu
   tiền định cho lượt thử, không phải bảo đảm Recall test >=95%. Ngưỡng cao nhất
   làm số FP trên OOF không tăng khi Recall constraint vẫn thỏa.
5. Fit model candidate trên development; mở test một lần, xuất kết quả tại
   ngưỡng đã chọn và ngưỡng 0,5 đối chứng. Không chọn lại ngưỡng tốt nhất từ test.
6. Báo TP/FP/TN/FN, Recall, F1, FPR và Wilson95CI của FPR; phân tích từng nhóm
   nguồn. Nhóm chưa có mẫu phải ghi not_evaluated, không gán Recall=0/1.
7. Lưu model/encoder/schema/experiment/test_predictions vào thư mục mới dưới
   models/experiments/ (ignored); development_oof ở plan-dir. Không deploy tự động.

Benign F-Droid hiện đại và malware CIC cũ có thể tạo thiên lệch nguồn/thời gian.
Group split không loại được mọi near-clone hoặc thiên lệch đó. Dù test đạt cao
vẫn chỉ là kết quả trên các nhãn nguồn đã thu thập, cần benign cùng thời kỳ/nguồn,
APK lớn đa dạng hơn, review nhãn, holdout theo thời gian/họ trước kết luận tổng quát.

## Đánh giá kiến trúc đa tầng tiếp theo

Giữ cùng tập test có nhãn độc lập cho các đối chứng: Tầng 1, họ B (2/3), Tầng 4,
và Tầng 5 tổng hợp A/B/C; thêm các cấu hình bỏ từng họ để đo đóng góp. Tầng 2/3
chung họ B, không đếm là hai xác nhận độc lập. T4 unavailable không là benign.

Trước đo phải khóa ngưỡng chuyển tầng, quy ước mức cảnh báo nào tính positive,
định nghĩa abstain/coverage và giới hạn thời gian. Báo riêng FPR trên benign,
Recall malware, F1, coverage, tỷ lệ phải chạy T4 và thời gian quét. So sánh theo
cùng mẫu; không giảm FPR bằng cách loại các ca khó mà không báo coverage/Recall.
Hiệu chỉnh trọng tài chỉ dùng development/OOF, test cuối chỉ cho so sánh đã chốt.

Hiện chưa chạy sandbox T4 hoặc đối chứng T5 với model mới, chưa có người thứ
hai review mù nhãn thực Tầng 2/3. Kết quả thử Tầng 1 không chứng minh giả thuyết
5 tầng; phần đó vẫn là thực nghiệm kế tiếp, kể cả khi chỉ số candidate cao.
