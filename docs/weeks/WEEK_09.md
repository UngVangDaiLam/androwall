# Tuần 9 — Kế hoạch thực nghiệm và đánh giá

**Trạng thái: dự kiến, chưa hoàn thành.** Chỉ bắt đầu kết luận định lượng khi
tập dữ liệu/nhãn và split đáp ứng điều kiện tuần 7–8.

## Thiết kế

- Định nghĩa endpoint: phân loại benign/malware, phân loại 5 lớp, phát hiện từng
  kỹ thuật, hoặc mức rủi ro; không dùng chung một con số cho mọi mục tiêu.
- Giữ độc lập dữ liệu train/calibration/test theo package; thời gian/họ chỉ dùng
  khi metadata thật đủ. Không bịa ngày hoặc họ để tạo split.
- Chọn ngưỡng từ train/calibration, đặt SMOTE/resampling trong fold train nếu
  thực sự dùng. Không dùng điểm/nhãn test để hiệu chỉnh trước báo cáo cuối.
- Điểm OOF và điểm in-sample phải tách rõ. Báo cáo 139 mẫu hiện có là baseline
  lịch sử và có nguy cơ lệch nguồn/thời đại, không phải gold của một tập mới.

## Các phép đo cần làm

1. Từng tầng và từng họ A/B/C, coverage có/không có dữ liệu.
2. Tầng 2 theo sáu kỹ thuật; Tầng 3 theo endpoint đã chốt; lỗi FP/FN kèm bằng chứng.
3. OR/AND/vote, weighted vote, xác nhận chéo, ablation bỏ từng họ; mô hình đối
   chứng Logistic Regression/LightGBM khi môi trường và cỡ mẫu phù hợp.
4. Precision/Recall/F1/FPR, confusion matrix, thời gian/quota; AUC và CI chỉ khi
   có đầu vào/điều kiện phù hợp. Mẫu không quyết định phải báo riêng.
5. Tương quan lỗi giữa họ, permutation để phát hiện rò rỉ, phân tích theo nhóm
   dữ liệu/nguồn/thời đại; không chỉ báo mỗi accuracy tổng.

## Đầu ra và nghiệm thu

Mỗi bảng có số mẫu, nguồn, phiên bản detector/model, hash, split, seed, phạm vi
và lệnh chạy. Lượt mới có thư mục riêng. Recall/F1 không xác định giữ null;
không bù số giả khi thiếu gold hoặc họ C.

Nếu đa tầng không tốt hơn baseline, ghi kết quả và phân tích lý do. So sánh
phải đủ để trả lời giả thuyết đồ án, không chọn duy nhất một bảng đẹp nhất.
Xem `scanner/eval_fusion.py`, `calibrate_arbiter.py`, `evaluate_ablation.py`
và [DATA_AND_EVALUATION](../agent/DATA_AND_EVALUATION.md).
