# Lịch sử quyết định và thao tác quan trọng

Các mốc dưới đây tổng hợp cuộc trao đổi và file/commit đã kiểm tra. Thời điểm
theo tuần học được trình bày riêng ở [weeks](../weeks/README.md); không tự gán
ngày tháng cho những trao đổi chưa có nhật ký xác nhận.

| Mốc | Việc đã làm / kết luận | Dấu vết |
|---|---|---|
| Khởi đầu | Đọc/trao đổi đề cương 5 tầng, yêu cầu Tầng 2/3 bản sơ bộ 30–40% chạy được | Đề cương ngoài repo và yêu cầu người dùng; đây là mục tiêu lịch sử |
| Báo cáo tuần 3 | Trao đổi tính phù hợp báo cáo và thời gian làm | Chưa có kết quả đối chiếu lại file DOCX trong bộ nhớ này; không khẳng định báo cáo đã nghiệm thu |
| Định hướng mô hình | Thảo luận AI agent/local/offline; triển khai thực tế Tầng 2/3 chọn luật có bằng chứng | CodeBERT/GNN/taint là hướng mở rộng, không ghi là đã triển khai |
| Tầng 2/3 v2.0.0 | YARA, tài nguyên, API theo hàm, worker, web, bằng chứng | `docs/TANG_2_3_HOAN_THIEN.md`; 48 tests được ghi nhận |
| 10/11 — dữ liệu DroidBench | Tải 50 APK từ CSV; kiểm Git blob, kích thước, ZIP, Manifest/DEX, SHA-256, loại trùng | `..\samples\download_manifest.csv`, `valid_apks.csv` |
| 10/11 — nhãn độc lập | 90 file Java pin commit, SDK dexdump, review từng mẫu; phát hiện hai lệch tên lớp | `..\samples\source_index.json`, `bytecode_review.json`, `evidence\` |
| 10/11 — baseline | Freeze nhãn/bằng chứng rồi quét; reflection bỏ sót 3 Class.newInstance; Tầng 3 không có gold dương | `..\samples\labels_frozen.json`, `metrics.json`, `evaluation_report.md` |
| Mở rộng v2.2.0 | Sửa reflection, thêm evaluator 6 kỹ thuật + unknown, SHA và scope; timeout toàn pipeline | `docs/CAI_TIEN_2026_11_10.md`; 79 tests ghi nhận |
| Bộ tổng hợp | Tạo 24 APK có source và điểm gọi kiểm thử, nguồn dữ liệu giả; verifier SDK độc lập; freeze 310 tệp | `samples/synthetic_v1`, `docs/NGHIEM_THU_TANG_2_3.md` |
| 11/11 — fetch có rewrite | Remote main được rewrite từ lịch sử cũ; thấy `123817a`, thêm module Tầng 5 | Backup + stash trước tích hợp |
| 11/11 — tích hợp | Nhánh `integration/layers-20261111` từ remote; xử lý .gitignore, bỏ cache khỏi index; sửa mapping họ B, partial/unavailable | `docs/TICH_HOP_2026_11_11.md`; 124 tests ghi nhận |
| 11/11 — demo | Flask chạy localhost; gặp lỗi quyền ghi C:\scans; sửa cấu hình vào scans dự án, upload thật thành công | Log cục bộ và launcher `reports/local/run_web_experiment.py` |
| 11/11 — push được yêu cầu | Commit `93630db`, author/committer danh tính người dùng; audit message/trailers/file rồi fast-forward lên main | Không đưa dữ liệu/secret/AI attribution vào commit mới |
| 11/11 — lấy nhánh mới | Main chưa đổi, nhánh `gop-an-20261111` có thêm 21 commit và chứa code đã tích hợp; chuyển sang `244c6e4` | 190 Python tests và 2 JS checks đạt; LightGBM chưa cài |
| Sau cập nhật | Web trả thêm weighted vote và trọng tài họ; tắt connector động trong phiên thực nghiệm tĩnh | `web/app.py`, `scanner/pipeline_runner.py` |
| Thu thập nguồn | F-Droid tải thử RPN thành công; CIC vướng form/phiên; cần key cho AndroZoo/MalwareBazaar | Receipt F-Droid, `reports/local/cic_access/` |
| Đính chính cổng CIC | Dòng Server error là phần ẩn; HTTP 200 form không phải lỗi server đã chứng minh | Đã sửa nhận xét với người dùng |
| Tải CIC bằng browser | Người dùng mở được danh sách Adware/Banking/Benign/Riskware/SMS; gặp insecure download và gián đoạn | Ảnh người dùng; không dùng làm chứng cứ download hoàn tất |
| 21/11 — trạng thái mới | Phát hiện file Adware.tar.gz 1.975.926.745 byte đã có; chưa xác minh archive | `..\MalDroid-2020\APK\` |
| 21/11 — tuần 6 | Người dùng yêu cầu lưu toàn bộ quá trình và 10 tuần để giảm đọc lặp/token | Bộ tài liệu `docs/agent`, `docs/weeks` và chỉ dẫn workspace |

## Các ref cần giữ ý nghĩa

- `backup/pre-sync-20261111-13b0aba`: trạng thái commit cũ trước đồng bộ.
- Stash `Local workspace before origin main integration 2026-11-11`: công việc
  chưa commit trước tích hợp. Không tự drop stash hoặc xóa backup vì thấy đã push.
- `93630db`: phần Tầng 2/3 đã push; không gọi nó là HEAD mới nhất hiện tại.
- `244c6e4`: mã nền của snapshot này. Các commit của Lâm và cộng tác viên thật
  giữ nguyên attribution. `main` cục bộ cũ không phải nhánh nên reset theo thói quen.

Nhật ký này không chứng minh GitHub chưa đổi sau lần fetch cuối. Nếu người dùng
yêu cầu cập nhật code, fetch rồi kiểm refs thay vì đọc lại toàn bộ mã.

## 12–18/12/2026
- 12/12–17/12 (Lâm, GitHub `androwall`): đo báo nhầm 99 app Google Play, Tầng 4 trên 40 mẫu độc mới, agent Ollama so với
  Monkey, DEX mồi (`dex_loader.py`), huấn luyện lại Tầng 1 (4554 mẫu, ngưỡng 0,93), sửa `crashed_early` Tầng 4. Tới `182ae3a`.
- 17–18/12 (máy người dùng, nhánh `capnhat-20261217` từ `182ae3a`): ghép luật Tầng 2 2.5.0 với bản của Lâm, sửa lỗi bỏ trùng
  nội dung làm mất payload giấu, thêm `score_complete` và giữ mỗi tổ hợp một phát hiện khi cắt 100 (F-Droid 220 app: "chưa đủ
  bằng chứng" 92 → 0 ở các app đã chạy lại), đo 220 app F-Droid sạch, nhận dữ liệu nhóm 1 của Lâm
  (`APK/nhom1_20261218.zip`, 13 file khớp SHA256), viết `docs/KE_HOACH_HOAN_THIEN_20261218.md`.
