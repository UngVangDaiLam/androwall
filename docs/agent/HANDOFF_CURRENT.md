# Checkpoint công việc hiện tại

## Đã xuất bản code (22/11)

Đã push **2991e5bdc8096588448e816014a3f34ede60d94a** thành công lên
`https://github.com/UngVangDaiLam/androwall`, nhánh `gop-an-20261111`; ls-remote
xác minh đúng SHA sau push. Commit gồm hai sơ đồ và hồ sơ 10 tuần; 192 Python
tests + 4 JS scripts đạt. Author/committer đối chiếu danh tính Git người dùng;
message và attribution trailers đã audit. Không thay main hoặc nhánh UI riêng.

Tài liệu ghi nhận này được cập nhật sau khi push code. Việc còn mở vẫn là QA
thao tác trực quan; không suy ra đã nghiệm thu trình duyệt từ HTTP/DOM model.
Mục chuẩn bị bên dưới giữ làm lịch sử. Khi bắt đầu phiên mới, kiểm remote và
status thay vì dùng trạng thái “chưa push” của các mốc cũ.

## Git: chuẩn bị xuất bản sang androwall (22/11)

Người dùng yêu cầu kiểm tra và push `UngVangDaiLam/androwall`. Remote mới
`androwall` tách khỏi origin/DACN. Nhánh đích `gop-an-20261111` đang ở đúng nền
244c6e4; không thay main hoặc nhánh ui/androwall-workspace. Danh tính Git đối
chiếu config + commit 93630db là Nguyen Van An; giữ ghi nhận người cộng tác thật.

Kiểm tra trước commit: toàn bộ **192 Python tests + 4 JS scripts đạt**. Có
cảnh báo môi trường joblib/WMIC và ResourceWarning từ test cũ; không có test
thất bại. Demo trong work/, reports/, APK/dataset/cấu hình riêng không đưa vào
commit mới. Bộ docs 10 tuần được đưa cùng tài liệu chức năng. Trước push phải
audit full author/committer/message/trailers và danh sách file staged.

Sau push, kiểm remote SHA; biên nhận cục bộ nếu có nằm tại
`reports/local/git_push_receipt.json` (không commit). Không suy ra đã push chỉ
từ checkpoint này; đối chiếu remote hoặc biên nhận. Các mục sau là lịch sử.

## Hiện hành: đã tích hợp hai sơ đồ riêng (22/11)

Giữ **Hành trình phân tích** (mặc định mở, chứa danh sách/inspector cũ); thêm
**Mạng bằng chứng · kiểu Obsidian** thành khối riêng (mặc định gập). Cùng nhận
snapshot cấu trúc và final report từ `AnalysisJourney.attach.render`; không
gọi API quét mới. Module mới `web/static/js/evidence_network.js`: createModel,
layout, visibleGraph, mount/update/destroy. Template nạp module trước journey.
Giữ zoom/pan, nút đang chọn, vị trí nút, trạng thái gập trong một lượt; controller
cũ destroy khi quét mới. Đường nối có quan hệ/offset, không khẳng định thực thi.

Kiểm tra: 4 JS scripts (network/journey/code_layers/arbiter) đạt; mounted DOM
model kiểm chọn/zoom/gập/cập nhật/cleanup, không phải QA trình duyệt. HTTP thật
DirectLeak1/SYN14 và model từ report thật có số nút/cạnh khác nhau; stored
APKPure kiểm giới hạn. `/scan` và JS mới đã xác minh HTTP 200 đúng phiên.

Đã dọn nhiều web launcher cũ cùng cổng 5000: Stop-Process lỗi nội bộ, dùng
CIM Terminate đúng các process có commandline launcher trong repo; đã khởi động
một phiên static-only. Khi tiếp tục kiểm PID/port, không tin PID cũ. Cấu hình
launcher `reports/local/run_web_experiment.py`. Không chạy APK, chưa commit/push.

Việc tiếp: QA trình duyệt desktop/mobile/theme/keyboard, nhất là gập/mở canvas,
kéo/zoom và quét liên tiếp. Công cụ browser/native từng lỗi; không ghi đã QA
thao tác thật. Giới hạn mạng: 140 nút/220 cạnh, 3 findings/nhánh, 4 API/finding,
coverage/giới hạn ghi trên mạng; báo cáo đầy đủ bên dưới. Chi tiết tại
`docs/HANH_TRINH_TUONG_TAC.md`. Các mục bên dưới là mốc lịch sử demo trước tích hợp.

## Mới nhất: demo mạng nút ngày 22/11/2026

Đã xuất bản xem thử cục bộ thành `work/previews/apk-spider-standalone.html`
bằng visualize render.py; chạy HTTP tại
`http://127.0.0.1:8765/apk-spider-standalone.html` (bind localhost, chỉ phục vụ
work/previews). HTTP 200 và nội dung 3 mẫu đã xác nhận; Node offline checks đạt.
Chưa xác nhận tương tác trình duyệt: browser host unavailable; native Cốc Cốc
không đọc được accessibility, screenshot trả VS Code đang foreground,
launch_app lỗi `accessibility window-opened handler did not become ready`.
Đã dừng UI input tránh tác động nhầm cửa sổ. Không ghi rằng đã QA kéo/zoom.
Chạy lại server khi cần: Python `-m http.server 8765 --bind 127.0.0.1
--directory work/previews` từ gốc repo; kiểm port/process trước khi chạy lại.

Người dùng muốn xem trước graph kiểu Obsidian/lưới nhện. Đã tạo demo riêng tại
`work/previews/apk-spider-demo.html`, chưa thay sơ đồ quét thật. Dữ liệu lấy từ
3 báo cáo cục bộ đã có: APKPure (30 nút/33 cạnh), DirectLeak1 (7/6), SYN14 (11/10).
Có chọn APK/nút, kéo nút/nền, zoom, gập nhánh, thông tin gập/mở và liên kết lân
cận. Cạnh là quan hệ bằng chứng/tham chiếu, không phải luồng thực thi được chứng
minh. Không quét/thực thi APK, không gửi dữ liệu ngoài.

Tái tạo dữ liệu: `python -X utf8 -B reports/local/build_spider_demo.py` (giữ nguyên
fragment; script chỉ thay khối DATA). Kiểm tra bằng Node với
`reports/local/check_spider_demo.cjs`: cú pháp, dữ liệu offline, cạnh hợp lệ,
layout 320/736/1024, gập/mở và graph khác nhau đạt. Chưa kiểm tra bằng trình duyệt
thực; không ghi nhận đã QA thao tác trực quan. Đây là demo trả trong hội thoại.

Nếu người dùng chốt kiểu này: tích hợp graph với buildBranches/snapshot thực
trong analysis_journey.js, giữ các nút gập và kiểm trạng thái unknown/truncated;
không dùng demo như báo cáo đầy đủ. Mọi thay đổi trước vẫn chưa commit/push.

21/11/2026, tuần 6; nhánh `gop-an-20261111`, nền `244c6e4`. Chưa commit/push.

## Yêu cầu

Sơ đồ tự sinh nhánh theo APK thay cho chỉ 7 bước cố định; giữ hành trình và
khả năng xem chi tiết. Lưu bàn giao trước khi thiếu token/context cho mọi việc.

## Nền đã có

Inspector 7 bước ở `web/static/js/analysis_journey.js`, gắn tại `scan.html`.
Worker trả `apk_inventory` metadata tối đa 150 mục. Log có UUID lượt quét.
Phiên trước: 43 Python tests + 3 JS scripts đạt, POST DirectLeak1 thành công.
Tất cả thay đổi này và bộ docs trước đó vẫn chưa commit; phải giữ nguyên.

## Đã hoàn thành trong phiên nâng cấp

Sơ đồ có nhánh cấu trúc tự sinh (đếm toàn ZIP, 3 path mẫu/nhóm), event
`structure_ready` qua progress; final thêm nhóm luật và coverage/lỗi. Module
journey giữ nhánh đang chọn; `scan.html` nhận snapshot, giữ sơ đồ và lọc đúng
prefix mốc worker. Không thay detector/model/nhãn, không chạy APK.

43 Python tests (11 pipeline/web + 32 completion), 3 JS scripts đạt. Smoke HTTP
hai mẫu DirectLeak1/SYN14 đều nhận cấu trúc sớm, Tầng 3 lần lượt 0/1. Bằng chứng:
`reports/local/adaptive_journey_smoke.json` và `journey_directleak.json`,
`journey_syn14.json`. Web tĩnh tại localhost:5000, launcher
`reports/local/run_web_experiment.py`; không tin PID cũ khi tiếp tục.

## Điểm tiếp tục

Cập nhật thu gọn theo yêu cầu mới: ba khối dùng native details/summary ở
`scan.html`: hành trình (mặc định mở), sơ đồ theo APK và thông tin bước (mặc
định gập). Chọn nút/nhánh mới mở inspector; progress/snapshot/final không tự
mở lại. Mở hành trình gọi lại layout SVG, tránh đường nối sai khi khối bị ẩn.
Thay đổi frontend, chạy 3 JS scripts; không cần chạy lại benchmark/Python.

Việc còn mở: QA trực quan Chrome (browser host/accessibility lỗi phiên trước),
Tab/Enter, theme/mobile, nhánh chuyển/giữ lựa chọn, APK lỗi/timeout/quét liên tiếp.
Xem `docs/HANH_TRINH_TUONG_TAC.md` để biết giới hạn: đây là đồ thị nhóm dữ liệu,
không phải luồng thực thi; final mới có nhóm bằng chứng; log server vẫn latest-only.
Nếu cần stream từng bằng chứng hoặc nhiều người quét đồng thời, cần nâng hợp
đồng sự kiện riêng theo scan; chưa triển khai. Không push nếu chưa được yêu cầu.
Đọc đúng module JS + `scan.html` để tiếp tục, không quét lại toàn repo.
