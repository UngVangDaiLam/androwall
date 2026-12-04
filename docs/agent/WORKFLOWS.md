# Quy trình làm việc và đọc có chọn lọc

Mọi đường dẫn tương đối dưới đây tính từ gốc repo `DACN`, trừ khi nói rõ khác.

## Bắt đầu phiên

1. Đọc [START_HERE](START_HERE.md). Đọc trạng thái nếu nhiệm vụ cần tiến độ.
2. Chạy `git status -sb` và `git log -1 --oneline` để thấy nhánh và thay đổi.
3. Chọn đúng tuyến trong bảng. Tìm tên hàm bằng `rg -n` trước khi đọc file dài.
4. Nếu mã đã khác snapshot, dùng `git diff --name-only 244c6e4..HEAD -- scanner web tests`
   và `git diff --name-only -- scanner web tests` để định vị phần đã đổi; mã nền
   chỉ là điểm so sánh, không phải lệnh reset. Nếu commit không có ở clone mới,
   dùng mốc cục bộ phù hợp và ghi nhận điều đó.

| Loại nhiệm vụ | Tài liệu/mã cần đọc | Kiểm tra phù hợp |
|---|---|---|
| Vị trí APK/nhãn | [DATA_AND_EVALUATION](DATA_AND_EVALUATION.md) | `Test-Path` đúng đường dẫn; không parse mọi APK |
| Luật Tầng 2/3 | [ARCHITECTURE](ARCHITECTURE.md), `scanner/code_layers.py`, `artifact_scan.py` hoặc `string_constants.py` tùy lỗi | Test liên quan trong `tests/test_code_layers.py`, `test_layer_completion.py`, `test_string_constants.py` |
| Nhãn/chấm điểm | [DATA_AND_EVALUATION](DATA_AND_EVALUATION.md), `scripts/evaluate_layers.py` | `test_evaluation_v2.py`, `test_layer_evaluation.py`, `test_benchmark_runner.py` |
| Web/timeout/progress | [ENVIRONMENT](ENVIRONMENT.md), `web/app.py`, `scanner/pipeline_runner.py` | `test_web_pipeline.py`, `test_pipeline_runner.py`, JS khi sửa UI |
| Hành trình tương tác | [Thiết kế và giới hạn](../HANH_TRINH_TUONG_TAC.md), `web/static/js/analysis_journey.js`, `scan.html` | `test_analysis_journey.cjs` và test web/pipeline |
| Mạng bằng chứng Obsidian | `web/static/js/evidence_network.js`, `AnalysisJourney.attach.render`, [hợp đồng](../HANH_TRINH_TUONG_TAC.md) | `test_evidence_network.cjs`, journey và HTTP scan; không nhầm DOM model test với browser QA |
| Lịch sử lỗi/thống kê | `web/static/js/scan_history.js`, `scan.html`, `history.html`, `dashboard.html` | `test_scan_history.cjs`; kiểm origin/localStorage, không xóa lịch sử người dùng để test |
| Họ B/trọng tài | [ARCHITECTURE](ARCHITECTURE.md), `docs/TANG_5.md`, module `family_*`/`meta_arbiter.py` tùy kết luận | `test_layer5_integration.py`, `test_family_arbiter.py`, `test_meta_arbiter.py`, JS arbiter |
| Sandbox | [ENVIRONMENT](ENVIRONMENT.md), `web/layer4_jobs.py`, `layer4_connector.py` | Kiểm cấu hình/kết nối rõ phạm vi trước; không chạy APK mặc định |
| Huấn luyện/OOF | `scanner/group_split.py`, `train_static_model.py`, `scanner/oof_scores.py`, `docs/GROUP_SPLIT_20261123.md` | --dry-run với cùng CSV/groups/seed/test-size; test_group_split/test_oof_config; không ghi đè model |
| Git pull/push | [HISTORY](HISTORY.md), quy tắc ở `..\AGENTS.md` | Fetch, so nhánh, bảo toàn local; metadata trước push |

## Các lệnh thường dùng

```powershell
# CLI Tầng 2/3, đọc APK tĩnh, xuất vào thư mục cục bộ đã tạo.
.\.venv\Scripts\python.exe -X utf8 -B -m scanner.analysis_runner sample.apk --output reports/local/result.json

# Toàn pipeline cục bộ, có deadline mặc định 180 giây.
.\.venv\Scripts\python.exe -X utf8 -B -m scanner.pipeline_runner sample.apk --output reports/local/pipeline.json

# Kiểm đầu vào tổng hợp đã freeze; không build hoặc sửa nhãn.
.\.venv\Scripts\python.exe -X utf8 -B scripts/verify_synthetic_suite.py samples/synthetic_v1

# Ví dụ test có chọn lọc (không giả định tests/ là Python package).
.\.venv\Scripts\python.exe -X utf8 -B -m unittest discover -s tests -p test_layer5_integration.py

# Chạy toàn bộ chỉ khi phạm vi thay đổi đủ rộng hoặc trước bàn giao lớn.
.\.venv\Scripts\python.exe -X utf8 -B -m unittest discover -s tests -p 'test_*.py'
node tests/test_code_layers_ui.cjs
node tests/test_arbiter_ui.cjs
```

`node` trên PATH có thể vắng; dùng Node bundled đã xác nhận nếu cần. Chi tiết
đường dẫn ở [ENVIRONMENT](ENVIRONMENT.md). Không cài lại dependency chỉ để đọc docs.

## Benchmark độc lập

1. Chọn endpoint và phạm vi lớp/file trước.
2. Lập nhãn bằng nguồn/SDK disassembly, ghi unknown khi thiếu chứng cứ.
3. Freeze nhãn, nguồn và bằng chứng bằng SHA-256.
4. Chạy detector vào **thư mục kết quả mới**, ghi phiên bản/hash.
5. Báo coverage, số TP/TN/FP/FN, mẫu loại và giới hạn. Không sửa nhãn theo output.

```powershell
.\.venv\Scripts\python.exe -X utf8 -B -m scripts.run_benchmark samples/synthetic_v1/labels.json --output-dir reports/run_NEW_VERSION
```

Không tái dùng tên thư mục đã tồn tại. Lệnh `verify` cũ trong `..\samples`
kiểm cả detector 2.0.0 nên có thể báo khác sau nâng cấp; runner mới giữ nhãn cũ
và ghi hash detector mới riêng. Không sửa freeze để làm mất cảnh báo.

## Kết thúc nhiệm vụ

- Ghi thay đổi, file liên quan, kết quả kiểm tra thực sự và việc còn thiếu theo
  [HANDOFF_TEMPLATE](HANDOFF_TEMPLATE.md).
- Cập nhật [CURRENT_STATE](CURRENT_STATE.md), [OPEN_TASKS](OPEN_TASKS.md), trang
  tuần hiện tại khi có thay đổi đáng kể. Chỉ sửa START_HERE khi dữ kiện cốt lõi đổi.
- Ghi ngày, mã nền và nguồn bằng chứng. Giữ log chi tiết trong `reports/local/`
  hoặc báo cáo phiên bản; chỉ đưa kết luận cần thiết vào bộ nhớ ngắn.
- Không chạy lại test/benchmark chỉ vì sửa tài liệu. Kiểm link, đường dẫn và sự
  nhất quán nội dung là đủ cho nhiệm vụ chỉ tài liệu.
