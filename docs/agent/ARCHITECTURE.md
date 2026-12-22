# Kiến trúc và hợp đồng kỹ thuật đã thống nhất

Nguồn mã nền đã đối chiếu: `244c6e4`; bộ luật `scanner/code_layers.py` = 2.2.0.

## Luồng xử lý

`web/app.py` lưu upload → `scanner/pipeline_runner.py` tạo worker → preflight ZIP
→ Tầng 1 → phân tích sâu Tầng 2/3 → điểm họ B → trọng tài → JSON/UI/PDF.

Worker có timeout cho toàn phần phân tích, mặc định 180 giây; thời gian truyền
HTTP/lưu upload không thuộc deadline này. Worker tách tiến trình không phải máy
ảo cô lập và chưa có quota RAM cấp hệ điều hành.

| Thành phần | File đầu mối | Vai trò |
|---|---|---|
| Tầng 1 | `scanner/static_features.py`, `detect_and_classify.py` | Trích đặc trưng cùng schema với model (71 đặc trưng), phân loại 9 lớp (Benign + 8 nhóm) |
| Nạp DEX | `scanner/dex_loader.py` | Nạp DEX theo thứ tự Android, bỏ DEX mồi (`decoy_dex`); dùng cho Tầng 1–3 |
| Tầng 2/3 | `scanner/code_layers.py` | Luật theo hàm (2.5.0), xref, nguồn/đích, bằng chứng; `score_complete` cho điểm họ B khi danh sách bị cắt |
| Họ B | `scanner/family_scores.py`, `scanner/capabilities.py` | Điểm theo năng lực (noisy-OR có trần); cận dưới chỉ khi mất tổ hợp luật/nguồn/mức độ |
| Tài nguyên/YARA | `scanner/artifact_scan.py`, `scanner/rules/layer2.yar` | Quét theo magic, payload, entropy, bốn luật YARA |
| Chuỗi hằng | `scanner/string_constants.py` | Theo dõi bảo thủ chuỗi đảo trong basic block; không phải giải mã tổng quát |
| CLI hai tầng | `scanner/analysis_runner.py` | Chạy tĩnh độc lập không cần model Tầng 1 |
| Web | `web/app.py`, `web/templates/scan.html`, `web/static/css/style.css` | Upload, File Manager, log tiến trình, JSON/PDF |
| Tầng 4 | `web/layer4_jobs.py`, `web/layer4_connector.py` | Queue và connector SSH đến sandbox cấu hình riêng |
| Họ B | `scanner/capabilities.py`, `scanner/family_scores.py` | Ánh xạ capability, lấy MAX cùng capability, noisy-OR giữa capability |
| Trọng tài theo họ | `scanner/family_arbiter.py` | Quy tắc xác nhận chéo A/B/C, ngữ cảnh và ngưỡng |
| Trọng tài weighted vote | `scanner/meta_arbiter.py` | Baseline bỏ phiếu, giữ khối `tang5` |
| Nghiên cứu kết hợp | `scanner/fusion_common.py`, `calibrate_arbiter.py`, `eval_fusion.py`, `evaluate_ablation.py`, `stacking.py` | Ngưỡng, OOF, baseline, ablation, mô hình đối chứng |

## Tầng 2/3

Tầng 2 nhận loader/reflection/Cipher/Base64/native, payload tài nguyên, chuỗi
che giấu và tên lớp ngắn. Có `Class.newInstance` từ bản 2.2.0. Không diễn giải
reflection, crypto hoặc native là chứng minh mã độc.

Tầng 3 tìm nguồn nhạy cảm và network sink trong **cùng chữ ký hàm**; không gộp
overload. Nguồn gồm SMS/MMS, định danh, vị trí, camera, clipboard, tài khoản,
âm thanh, thông báo, truy vấn dữ liệu qua ContentResolver có URI tương ứng.
Sink IP gồm HTTP/socket/UDP, OkHttp, Retrofit, Apache HttpClient,
`WebView.postUrl`, WebSocket. `SmsManager.sendTextMessage` không là sink IP.
Đồng xuất hiện không chứng minh dữ liệu từ nguồn thực sự tới đích, cùng nhánh
thực thi hoặc hàm có thể được gọi.

## JSON và thang điểm

- Upload web: `ai_result.deep.layer2` / `layer3`. File Manager: `deep.layer2` /
  `layer3` ngay trong kết quả.
- Layer có `available`, `status`, `version`, `sha256`, `score`, `findings`,
  `finding_count`, `truncated`, `issues`, `methods_scanned`, `analysis_errors`.
- `completed`: hoàn tất phạm vi đã cấu hình; `partial`: còn lỗi/giới hạn;
  `unavailable`: không đủ dữ liệu. Layer chưa hoàn tất giữ `score=null`.
- Điểm từng tầng là heuristic 0–100; không phải xác suất malware.
- Tối đa 100 finding/tầng, ưu tiên application. `finding_count` vẫn là tổng.
  `completed` và `truncated=true` có thể cùng tồn tại: một cái mô tả xử lý, một
  cái mô tả danh sách đầu ra.
- Origin application/third_party/unknown suy đoán bằng tiền tố; không là chứng
  nhận thư viện an toàn.
- `deep.family_b`: điểm 0–1 chưa hiệu chuẩn. Thiếu/cắt giữ `score=null`, có thể
  giữ `observed_score` cho bằng chứng hiện có. Trọng tài họ dùng nó như cận
  dưới và không cho kết luận safe chỉ dựa vào phần bằng chứng thiếu.

## Ba khối kết luận cần phân biệt

| Khóa | Nguồn | Cách hiểu |
|---|---|---|
| `verdict` | `deep_analysis.combine_verdict` | Cơ chế ML + rule_score cũ, còn để tham khảo |
| `tang5` | `meta_arbiter.arbitrate_from_results`, web | Weighted vote; không đồng nhất với xác nhận chéo theo họ |
| `arbiter` | `family_arbiter.arbitrate`, pipeline | Phương pháp theo họ A = cấu trúc, B = mã, C = động |

Hai tầng 2 và 3 đều thuộc họ **B/code_behavior**, không được gọi là hai họ độc
lập để đủ điều kiện “Nguy hiểm”. Tầng 5 còn phải chọn ngưỡng bằng dữ liệu phù
hợp và chốt khối chính cho UI/báo cáo. Xem [TANG_5](../TANG_5.md).
