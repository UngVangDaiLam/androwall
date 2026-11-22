# Tuần 6 — Hiện tại: tích hợp, nghiệm thu và dữ liệu thật

**Đang ở tuần 6/10 theo xác nhận người dùng ngày 21/11/2026.** Trang này ghi
trạng thái kế thừa đến hiện tại; các thao tác Git 11/11 vẫn giữ ngày thật, không
được dùng để suy mọi thao tác đó xảy ra đúng tuần học 6.

## Đầu ra đã có

- Tầng 2/3 2.2.0, timeout toàn pipeline, bằng chứng/JSON/PDF và progress từ worker.
- 24 APK tổng hợp build thật, ký test, source/SDK witness và gold freeze 310 tệp.
  Mẫu ở `samples/synthetic_v1/apks/SYN01.apk.disabled` đến `SYN24.apk.disabled`.
- Bộ tổng hợp chạy lại hoàn tất; Tầng 3 TP=4/TN=20/FP=0/FN=0, sáu kỹ thuật đạt
  hợp đồng fixture. Không dùng kết quả này làm độ chính xác malware thực.
- Tương thích họ B: đầy đủ rule/data type, gộp capability, thiếu/cắt giữ score
  null và observed_score; output `deep.family_b`.
- Đã push commit `93630db` lên main theo yêu cầu sau kiểm metadata tác giả.
- Đã lấy nhánh mới `gop-an-20261111`, mã `244c6e4`, chứa thêm Tầng 4/5; 190
  Python tests và hai JS checks được ghi nhận đạt tại lần cập nhật đó.
- Web có cả `verdict`, `tang5`, `arbiter`. Tầng 4 có queue/SSH connector nhưng
  chưa có bằng chứng VM chạy được trong phiên thực nghiệm của máy này.
- Demo localhost đã upload APK thành công. Lỗi quyền `C:\scans\apk` được sửa
  bằng SCAN_FOLDER trong repo. Launcher cục bộ tắt MobSF/Tầng 4 để giữ phiên tĩnh.
- APKPure 3.20.6504 đã cập nhật báo cáo 2.2.0; bản 2.0.0 được lưu archive.

## Dữ liệu mới kiểm tra ngày 21/11

`D:\ĐACN\DACN_C02\MalDroid-2020\APK\Adware.tar.gz` đã tồn tại, kích thước
**1.975.926.745 byte**. Có file `unzip password` đi kèm. Chưa đọc mật khẩu vào
bộ nhớ, chưa giải nén, chưa xác nhận archive tải đủ hoặc mẫu nào hợp lệ.

Các CSV `static_features.csv`, `oof_layer1.csv`, `family_b_scores.csv` và file
ngưỡng `models/arbiter_thresholds.json` vẫn chưa có tại checkout. LightGBM chưa
cài. Báo cáo OOF lưu từ 139 mẫu không thay thế những đầu vào còn thiếu này.

## Việc cần làm tiếp trong tuần

1. Kiểm tra gói Adware theo D01 trong [OPEN_TASKS](../agent/OPEN_TASKS.md), xác
   định trạng thái toàn vẹn và dữ liệu có thể lấy mẫu trong môi trường phù hợp.
2. Lập kế hoạch đủ nhóm dữ liệu thật, nhãn gốc/nhãn kỹ thuật, SHA, split và cỡ mẫu.
3. Chốt endpoint Tầng 3 cùng hàm/IP và bổ sung dương/âm thật, review độc lập.
4. Khôi phục dữ liệu Tầng 1 hoặc tạo dataset phiên bản mới cùng extractor.
5. Chốt môi trường sandbox trước khi thực nghiệm Tầng 4; chốt khối trọng tài
   chính để tránh ba kết luận trên UI gây hiểu nhầm.

## Hồ sơ giảm token được tạo ở tuần này

Đã tổ chức `docs/agent` cho trạng thái/quy trình/quy ước và `docs/weeks` cho 10
tuần; giữ sáu tài liệu cũ làm bằng chứng chuyên sâu. Agent đọc START_HERE trước,
mở đúng tuyến, cập nhật bàn giao sau việc thực chất. Không chạy lại quét APK chỉ
để trả lời câu hỏi vị trí file hoặc để nhớ dự án.

## Điều kiện đóng tuần 6

Đã push bản hai sơ đồ và hồ sơ 10 tuần: `2991e5b` trên
`androwall/gop-an-20261111`, xác minh SHA GitHub khớp. Bộ kiểm tra 192 Python
+ 4 JS đạt. Tuần 6 vẫn mở vì QA trực quan/dữ liệu/thực nghiệm còn việc.

22/11: chuẩn bị push bản hai sơ đồ và hồ sơ 10 tuần sang androwall theo yêu
cầu; toàn bộ 192 Python tests + 4 JS scripts đạt. Không đưa demo/báo cáo local,
APK hoặc dataset vào commit mới. Audit danh tính và đối chiếu remote trước/sau
push; trạng thái thực tế được lưu trong checkpoint/biên nhận local.

22/11, sau khi người dùng chốt: đã tích hợp mạng Obsidian vào `/scan`, tách khỏi
hành trình cũ, gập/mở độc lập. Dùng chung dữ liệu, không quét hai lần; 4 JS
checks + smoke HTTP thật đạt. Chưa QA thao tác trên trình duyệt, chưa push.

Đã chạy bản demo lưới nhện riêng trên localhost:8765 và kiểm HTTP 200. Native
Cốc Cốc không truy cập được đúng cửa sổ, nên thao tác trực quan còn chưa QA;
đường dẫn xem thử và cách chạy lại lưu trong HANDOFF_CURRENT.

22/11: demo riêng dạng mạng nút theo ảnh tham chiếu, dùng 3 báo cáo đã lưu;
có kéo/zoom/chọn/gập nhánh. Offline test cú pháp, model, 3 kích thước và gập/mở
đạt. Chưa thay màn hình quét hoặc nghiệm thu trực quan; chưa commit/push.

Đã thêm nút gập/mở ba khối sơ đồ/thông tin để gọn trang, giữ trạng thái khi dữ
liệu cập nhật; chọn bước mở thông tin tương ứng. 3 JS scripts kiểm tra frontend;
nghiệm thu trực quan vẫn nằm trong việc còn mở.

Nâng cấp tiếp theo yêu cầu: sơ đồ tự sinh nhánh từ cấu trúc toàn APK và nhóm
luật thật, nhận cấu trúc sớm từ worker. Thử DirectLeak1 và SYN14 qua HTTP đều
nhận được event sớm; khác nhau ở nhánh Tầng 3. 43 Python + 3 JS scripts đạt.
Đã lưu quy tắc checkpoint trước thiếu token trong AGENTS/START_HERE và tạo
HANDOFF_CURRENT để agent khác tiếp tục; QA trực quan còn mở, chưa push Git.

Cập nhật giao diện: đã nâng cấp hành trình APK với 7 nút tương tác, khung quy
trình/đầu ra, cây mục ZIP và mốc worker có UUID. 43 Python tests liên quan + 3
JS scripts đạt; quét DirectLeak1 thật qua API thành công. Còn nghiệm thu trực
quan trên trình duyệt do công cụ đọc Chrome lỗi. Xem
[Hành trình tương tác](../HANH_TRINH_TUONG_TAC.md); chưa commit/push thay đổi.

Có checkpoint dữ liệu thật và danh sách việc thiếu với bằng chứng; chức năng
hiện có được mô tả đúng; công việc tuần 7 có đầu vào cụ thể. Hiện tuần 6 vẫn
**đang mở**, không đánh dấu hoàn tất vì đã viết trang này.
