# Kế hoạch E2–E7, 18/12/2026

Trạng thái duyệt (18/12/2026): E2–E5 được duyệt làm trên nhánh làm việc; E4 được dùng `family_arbiter` làm
nguồn kết luận chính sau khi so sánh xong và báo cáo khác biệt; E6 ưu tiên chạy web trên máy Windows, nối VM 101
qua SSH và gate hiện có. **E7 chưa duyệt.**

Kế hoạch này đi tiếp sau E1 (`docs/BAO_CAO_E1_20261218.md`). Các nguyên tắc từ bước E vẫn giữ:

- Hệ thống chính thức có 4 tầng. Tầng 5 cũ thành chức năng "Tổng hợp kết quả" của backend.
- AI Agent là bộ điều khiển chính, Monkey chỉ bổ sung.
- `family_arbiter` là nguồn kết luận chính sau khi so sánh ở E4. `meta_arbiter` và `combine_verdict` giữ lại để
  đối chứng.
- Thiếu Tầng 4 không được coi là sạch. Nếu Tầng 4 lỗi, vẫn tổng hợp Tầng 1–3.
- Không đổi thuật toán, ngưỡng, trọng số. Không redesign giao diện (chủ dự án làm luồng giao diện riêng).
- Giữ tương thích với báo cáo và lịch sử cũ, gồm 32 lượt B6.9 và các CSV.
- Không commit, push hoặc triển khai lên VM 100 khi chưa được duyệt.

Mỗi bước dưới đây chỉ bắt đầu khi bước trước đạt và chủ dự án đã duyệt.

## E2. Tích hợp backend với báo cáo Tầng 4 mới (chỉ máy Windows, test mock)

Mục tiêu: chuỗi `layer4_connector` → `layer4_jobs` → `dynamic_features` → `family_arbiter.add_family_c` đọc đúng
báo cáo hybrid mới và vẫn đọc đúng báo cáo cũ.

Việc:

1. Lấy `s3.json` và `r1.json` của E1 làm fixture (bản sao trong `tests/fixtures`, đã bỏ trường nhạy cảm nếu có).
2. Test: báo cáo hybrid có Monkey, hybrid không Monkey, `awaiting_reset`, `DEVICE_NOT_RESET`, báo cáo bước D và B6.9 cũ.
3. Kiểm tra `_agent_summary` giữ đủ trường Monkey/ngân sách (đã thêm ở phương án 1).

Tiêu chí đạt: test mới pass, toàn bộ suite pass, không file nào ngoài `web/` và `tests/` bị sửa.

Kết quả 18/12: `tests/test_layer4_e1_fixtures.py` dùng bản sao byte của `s2.json`, `s3.json`, `r1.json`
(SHA kiểm trong test). Có test cho hybrid có Monkey, hybrid không Monkey và `awaiting_reset`. `DEVICE_NOT_RESET` đã
có test sẵn ở `test_layer4_autoreset.py` và `test_run_sample_lifecycle.py`. Chưa thêm fixture từ báo cáo bước D và
B6.9 cũ. Rà ngày 18/12: bản cục bộ có 12 `report.json` của bước D (APK đối chứng `3bb5976d90c68255`) trong
`reports/local/D_evidence/` (thư mục `x/` và `D_evidence_20261218.tar.gz`), có thể dùng làm fixture ở lượt sau.
Báo cáo chạy của 32 lượt B6.9 không có ở máy cục bộ (thư mục `reports/local/B69` chỉ có `expected.json`, APK và
script), nên phần fixture B6.9 còn chưa xác định và cần người vận hành chép từ VM 101.

## E3. Hàng đợi Tầng 4

Hiện trạng: `Layer4Jobs` dùng `queue.Queue(maxsize=4)`, một luồng xử lý; gate giữ khóa `~/lab/.layer4.lock`; hạn chót
= thời lượng + dự phòng gate + thời gian truyền (hybrid 90 s: 90 + 1420 + 240 = 1750 s).

Việc:

1. Test hàng đợi với các kết cục `awaiting_reset`, `DEVICE_NOT_RESET`, `runner_timeout`, web khởi động lại giữa chừng.
2. Kiểm tra thông báo tiếng Việt cho người dùng ở từng kết cục, nhất là khi sandbox chờ rollback.
3. Đo xem khi một APK chờ rollback thì các APK sau trong hàng đợi bị xử lý thế nào.

Không đổi kích thước hàng đợi, hạn chót hay chính sách reset trong bước này. Nếu thấy cần đổi, trình riêng để duyệt.

Kết quả 18/12: test hàng đợi 3 job (s3, rồi r1, r1). Job đầu hoàn tất. Hai job sau kết thúc ở
`AWAITING_RESET`/`not_attempted`, thông báo có "rollback VM 113", thiếu họ C và không bao giờ "AN TOÀN".
`runner_timeout` đã có test sẵn. Kịch bản web khởi động lại có test sẵn ở `test_layer4_store.py`. Không đổi kích
thước hàng đợi, hạn chót hay chính sách reset.

## E4. Tổng hợp kết quả (Tầng 5 cũ chuyển vào backend)

Việc:

1. Viết mô tả hợp đồng dữ liệu của khối "Tổng hợp kết quả": đầu vào Tầng 1–4, đầu ra (kết luận, họ bằng chứng,
   lý do, trạng thái từng tầng).
2. **Kiểm chứng trước khi đổi nguồn chính:** so `family_arbiter` với `meta_arbiter` và `combine_verdict` trên dữ liệu
   đã có (OOF Tầng 1, bảng điểm họ B và họ C). Báo cáo số ca khác nhau. Không tạo số mới khi chưa chạy.
3. Bảo đảm: Tầng 4 lỗi hoặc thiếu thì kết luận ghi rõ "chưa có phân tích động", không bao giờ thành "sạch".

Tiêu chí đạt: bảng so sánh có nguồn dữ liệu và SHA; chủ dự án duyệt việc chọn `family_arbiter` làm nguồn chính.

Kết quả 18/12: xem `docs/BAO_CAO_E4_20261218.md`. So trên 302 mẫu, với nguồn dữ liệu và SHA, không đổi ngưỡng.
`family_arbiter` và `meta_arbiter` bất đồng ở 16/302 mẫu. Mục 7 của báo cáo là hợp đồng dữ liệu. Giao diện vẫn còn
hai chỗ lấy nguồn khác; chúng được bàn giao cho luồng giao diện.

## E5. Phần web liên quan backend

Chỉ sửa phần dữ liệu web nhận từ backend (JSON, nhãn trạng thái), không đổi bố cục hay thiết kế.

Việc:

1. Bàn giao danh sách trường mới cho luồng giao diện: `mode`, `agent_trace.monkey_*`, `over_budget_s`,
   `limitations`, trạng thái `awaiting_reset`.
2. Hiển thị đúng ý nghĩa: `mode = agent_plus_monkey` nghĩa là "Agent, Monkey được phép bổ sung"; Monkey có chạy hay
   không xem `monkey_rounds`.
3. Test giao diện hiện có (`tests/*.cjs`) phải pass.

Kết quả 18/12: `_report_summary` của `web/layer4_jobs.py` có thêm `mode`. Chỉ nhận `agent_only`,
`agent_plus_monkey` hoặc `monkey_only`; giá trị khác thành `null`. Danh sách trường bàn giao nằm ở mục 7 của
`docs/BAO_CAO_E4_20261218.md`. Test giao diện Node 9/9 pass.

## E6. Chạy thử đầu-cuối trước khi lên VM 100

Việc: chạy web từ worktree (không phải VM 100), gửi 3 APK đối chứng qua giao diện, kiểm tra kết quả tổng hợp,
thông báo chờ rollback và lịch sử quét.

Đã duyệt (18/12): chạy web trên máy Windows, nối VM 101 bằng cơ chế SSH và `layer4_gate` hiện có nếu tương thích.
Không đổi production, không mở thêm dịch vụ mạng, không nới tường lửa VM 101 khi chưa được duyệt.

Kết quả 18/12: xem `docs/E6_WEB_WINDOWS.md`. Connector nạp được trên Windows (`fcntl` không còn bắt buộc). Khôi phục
ngầm bị từ chối rõ ràng khi chạy trên Windows. Chưa chạy thật từ Windows tới VM 101 vì cần người dùng quyết định khóa SSH.

## E7. Triển khai VM 100

Chỉ làm khi chủ dự án duyệt rõ.

1. Commit trên nhánh làm việc (thông điệp "Tang N: …", không ghi đồng tác giả), rồi gộp vào `main`. Push lên
   `main` là triển khai, vì VM 100 tự cập nhật từ `main`.
2. Cập nhật VM 101 bằng gói đã kiểm (E1/E1b) nếu chưa.
3. Đổi cấu hình container `androwall-web-1` từ `agent/90/(trống)/(trống)` sang `LAYER4_DRIVER=hybrid`,
   `LAYER4_DURATION=90`, `LAYER4_FRIDA=on`, `LAYER4_FRIDA_FALLBACK=0`, theo checklist mục H (H1, H2).
4. Quét 1 APK đối chứng qua web và đối chiếu với E1.
5. Phương án quay lui: revert commit trên `main`; khôi phục `~/lab` của VM 101 từ `~/lab_bak_truoc_E1_20261218.tar.gz`;
   trả cấu hình container về giá trị cũ.

Lưu ý: hai VM phải cùng phiên bản. Web cũ gửi `run 90 agent` vẫn chạy được trên gate mới (Agent không Monkey); web
mới gửi `hybrid` cho gate cũ sẽ bị trả `bad_request`.

## Việc ngoài chuỗi E (để riêng)

- Băm SHA-256 thư mục mẫu độc trên ổ F (nhóm 2, mục 10): chạy lại ngày 18/12 bằng script đọc từng file, ghi
  từng dòng, chạy tiếp được khi bị ngắt.
  Kết quả 18/12, ĐÃ DỪNG HẲN theo quyết định của người dùng: ổ F hỏng phần cứng (nhật ký Windows có `disk` 51,
  `disk` 153 và `UASPStor` 129 lặp lại). Băm được 2424/3001 file, gồm 2422 hash duy nhất và 2 file trùng
  (`cf178e04…`, `69a1d8dc…`, ở cả `Dropper/` và `Malware/`, nhãn huấn luyện là Dropper). Tám nhóm Adware đến SMS đã
  đủ. Spyware mới có 24/601: 2 file treo (`09f0561a…`, `0c4b08be…`), còn 575 file chưa đọc. SHA-256 của
  `malicious_sha256.csv`: `895ce27af202779eaa0813a66e4ca501d2e2318b9454406a59643dc0b8934b32`. Báo cáo tạm nằm ở
  worktree đang làm (`reports/local/nhom2_sha_20261218/BAO_CAO_TAM_20261218.md`). CSV, nhật ký và bản sao lưu
  `sao_luu_20261218/` (có `SHA256SUMS.txt`, kiểm lại 5/5 OK) nằm ở `reports/local/nhom2_sha_20261218/` của bản
  checkout chính. Không đọc, quét, sửa hay ghi gì thêm lên ổ F. Cập nhật 19/12: không còn thiếu phần nào. Phiên
  gói dữ liệu bổ sung đã băm đủ 3001 file lúc 17:30–17:45 ngày 18/12, kết quả ở
  `reports/local/goi_bo_sung_20261218/goi/malicious_sha256_nhom.csv`. Bảng có 2999 hash khác nhau và Spyware 601 file.
  Bảng khớp 2424/2424 hash của lượt băm trên, và cả hai file từng treo đều có hash bằng tên file.
- Chạy lại Tầng 2 với luật 2.5.0 (nhóm 3): chờ nhận nhánh hoặc commit chứa luật đó.
- Sửa lỗi `fcntl` trên Windows: đã làm ở E6 (connector); các test cũ vẫn giữ shim.
