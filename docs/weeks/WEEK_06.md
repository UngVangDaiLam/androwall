# Tuần 6 — Hiện tại: tích hợp, nghiệm thu và dữ liệu thật

**25/11 — đóng gói bộ mẫu kiểm thử theo yêu cầu mới:**
Đã tạo và lưu `D:\ĐACN\DACN_C02\APK\Kiểm thử\Android_TestSuite_20261125.zip` (26,645,420 byte),
SHA256 `e24feec5d1948bc6201d62d70b446a5033ebd921660c5823610eb3fb8920368d`; đọc lại hash bản đích khớp.
ZIP CRC đạt, 849 entries, 848 checksum nội bộ đạt, harness 969 checks đạt.
Có 85 APK (50 DroidBench/24 synthetic/3 F-Droid dev/2 Banking dev/3 Banking lỗi
parser lịch sử/1 Adware trùng entry TEST lịch sử/2 OWASP), thêm 5 invalid container
và13 JSON fixture. Mapping18:11 MATERIAL_READY/6PARTIAL/1MISSING; đây là vật liệu,
không là18ca pipeline nghiệm thu. Partial A4/B1/B2/B8/C1/C3; C4 chưa log động thật.
Tải OWASP pinned c80a12abf2ece138fbd906e90c325ccca2754a4f; 3 APK F-Droid tải lại
HTTPS hash khớp cached dev, kèm source tar; không nâng nhãn nguồn thành gold.
300 file freeze DroidBench+310 synthetic khớp; fresh SDK79 APK public/synthetic/
F-Droid (74 disassembly khớp freeze sau chuẩn hóa blank/newline). Hash44 protected
trước/sau giữ nguyên. Banking/Adware chỉ hash/ZIP/copy, chưa parser lại trong VM.
Không chạy APK/model/train, không sửa holdout/freeze/dataset/code production/push.
Harness gọi snapshot family_arbiter/capabilities và ngưỡng đề xuất; không là full
web/SSH/sandbox test. Code hiện cho safe khi A/B đầy đủ thấp dù C vắng, đã ghi rõ.
Hướng dẫn Windows/VM và bảng18ca nằm cùng ZIP; bundle có gold cũ nên KHÔNG gửi
nguyên gói cho reviewer mù. Cần reviewer độc lập, VM parser, transport timeout,
gold benign/malware thật và sandbox log thực trước nghiệm thu các ca còn thiếu.
Biên nhận và bản dự phòng: `C:\Users\An\Documents\Codex\2026-11-25\referenced-chatgpt-conversation-this-is-an-2\outputs`.
Thay đổi local mới: chỉ bốn docs bộ nhớ được thêm checkpoint; giữ nguyên các
thay đổi scan.html/docs đang có. Git đầu lượt HEAD1330ea3, gop-an-20261111;
không commit/push. Khi tiếp tục đọc18_KICH_BAN.txt và receipt; không quét lại1883
APK hoặc train chỉ để nhớ trạng thái. Dùng VM cô lập cho bước parser malware.

25/11: tiếp nhận ZIP QA (608.232 byte), kiểm CRC/20 checksum/44 protected hash
đạt; xác minh Adware a3815acd... trùng Manifest/DEX khác nội dung, giữ test v1.
Triage 44 Banking cũ: 23 REVIEW/SHA+ZIPCRC đạt nhưng log parser lỗi opcode0,
17 staging SHA lệch QUARANTINED, 4 IO_ERROR. Không mẫu nào được phục hồi.
Đã có phiếu mù49 và chọn40 APK dev từ gói, chưa review nhãn độc lập mới.
Không train/deploy/push; xem [QA tiếp nối](../DATA_QA_FOLLOWUP_20261125.md).

23/11 chốt: đã push code `1330ea3` lên `androwall/gop-an-20261111`, kiểm SHA
GitHub khớp. 213 Python tests + 5 JS scripts đạt. Tạm dừng phát triển theo yêu cầu;
đối chiếu với tuần4/5 ở [báo cáo so sánh](../SO_SANH_TUAN_04_05_06.md).
Báo cáo/checkpoint sau push lưu local. Tuần6 vẫn mở, không xem việc push là nghiệm thu.

**Đang ở tuần 6/10 theo xác nhận người dùng ngày 21/11/2026.** Trang này ghi
trạng thái kế thừa đến hiện tại; các thao tác Git 11/11 vẫn giữ ngày thật, không
được dùng để suy mọi thao tác đó xảy ra đúng tuần học 6.

## Đầu ra đã có

- 23/11 trước push: kiểm tra tổng thể đạt **213 Python tests + 5 JS scripts**.
  Tạm dừng phát triển theo yêu cầu để chốt code và đối chiếu tuần6 với tuần5/4.

- 23/11 đổi mục tiêu chính sang Benign/Malware theo người dùng: tìm Banking
  trong Downloads, full inventory/hash/CRC; chọn 200 unique, 21 I/O loại, 179 worker
  ->156 pass/23 review. Tải thêm 200 F-Droid và extract 200 pass; gộp 1.883 SHA riêng
  (1.507 Adware/156 Banking/220 Benign theo nguồn), audit 1.665 nhóm, dev1.505/test378.
  Train candidate binary 71 features riêng; OOF threshold0,994061 cho Recall test97,01%,
  F1 98,48%, FP0/44; baseline0,5 Recall100%, FP0/44. Banking Recall ở threshold cao
  chỉ26/33; không deploy vì chưa lợi FPR và giảm Recall. 24 tests+read-back đạt,
  model gốc giữ nguyên. Thiếu SMS/Riskware, review thứ hai T2/3, T4/T5 đối chứng.
  Xem docs/BINARY_EXPERIMENT_V1.md, không gọi là đã chứng minh mục tiêu 5 tầng.

- 23/11 sau batch: trainer/OOF đã dùng manifest nhóm chung và outer holdout;
  dry-run 1.527 mẫu/1.360 nhóm -> development 1.222/test thử 305, 5 fold chỉ
  development, group overlap 0 và test lọt vào OOF 0. Hai assignment giống byte;
  14 tests liên quan đạt, hash model giữ nguyên. Chưa train/OOF thật do thiếu
  Banking/SMS/Riskware; xem docs/GROUP_SPLIT_20261123.md.

- 23/11 tiếp theo: toàn archive CRC và 1.514 SHA/size đạt; batch 1.514 candidate:
  1.507 pass, 3 needs_review, 4 I/O error, 0 timeout. CSV 73/71 chỉ chứa pass;
  thêm 20 F-Droid với nhãn Benign theo nguồn, 20 pass. Tổng 1.527 SHA riêng,
  CSV gộp/read-back đạt, model không đổi. Audit 1.360 nhóm chống rò rỉ;
  thiếu Banking/SMS/Riskware, chưa split/train/OOF. Nhãn thực sơ bộ 7 APK review
  SDK độc lập: 8 Có/41 unknown/0 Không, 2 T3 dương; freeze, chưa review thứ hai,
  chưa chạy detector/công bố chỉ số. 8 tests mới đạt.
  Xem docs/DATA_PIPELINE_20261123.md và reports/local/DATA_RUN_20261123.md.

- 23/11: pilot 20 Adware A0001–A0020, 20 SHA/size khớp manifest; extractor
  20/20 pass, 73 fields/71 model, opcode khác 0, không timeout/error/warning ghi nhận.
  Tổng worker 45,436s; đọc lại APK-disabled/JSON/CSV kiểm chứng đạt, model hash giữ nguyên.
  Output reports/local/adware_pilot_20261123; không VM/thực thi APK/train/batch toàn bộ.
  Nhãn nguồn Adware chưa phải nhãn kỹ thuật độc lập hoặc đánh giá thực nghiệm Tầng 2/3.

- 23/11: gói nguồn `exports/DACN_Source_20261123.zip`, 106 mục (~3,9 MB),
  gồm hướng dẫn đối chiếu model 71 cột/extractor 73 cột và manifest từng file;
  kiểm CRC đạt, loại dữ liệu/APK/.env/venv/bộ nhớ nội bộ. Chưa commit/push;
  không phải kết quả khôi phục dữ liệu hoặc huấn luyện mới.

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

23/11 sau khi nhận đúng đường dẫn: đã đọc 1.515 dòng manifest Adware, xác nhận
1.514 candidate + 1 UNKNOWN (.sh), CSV không thiếu/trùng SHA và prefix khớp.
Chưa đọc lại archive hoặc trích đặc trưng; mốc chưa thấy CSV phía dưới đã cũ.

23/11: người dùng chuyển thống kê kiểm kê Adware 1.514 ứng viên APK, chưa thấy
manifest trong workspace để tự kiểm. Đã đối chiếu mã: extractor 73 đặc trưng,
model 71 (bỏ 2 SDK); thứ tự khớp schema. Chưa chạy batch hoặc tái huấn luyện.

23/11: sửa thiếu lịch sử lượt quét lỗi (log thực xác nhận timeout 180 giây).
Lưu lifecycle theo scan_id, hiển thị trạng thái/lý do, sửa thống kê loại unknown;
5 JS checks đạt và trang mới HTTP 200 sau restart. Chưa QA browser, chưa push.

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

## Cập nhật 19–20/12/2026
Tải 1712 APK Play; trích 254 app; train lại Tầng 1 (`play_20261220b`) và triển khai lên `main` `76a5e58` (người dùng cho phép). Báo nhầm họ A trên app Play giữ riêng 30,5% → 7,9% (yếu), 6,8% → 1,6% (mạnh). Đo đầu-cuối Tầng 5 trên 114 app Play: danger 9,6%, unknown 13% (lượt đầu 70 app cho 4,3% là lạc quan). Họ B không phân biệt độc/sạch (giữ `b_support_only`). Chi tiết `CURRENT_STATE.md`; việc mở `OPEN_TASKS.md`.

## Cập nhật 22/12/2026
Nhận từ Lâm `results_l4_play_hoC_20261221.jsonl` (SHA khớp) + `tong_hop_9app.csv` (A+B+C, 9 app). Họ C không đổi mức app nào; 6/9 C>0. Muốn giảm báo nhầm 9,6% phải đổi luật tổng hợp hoặc giảm báo nhầm họ A, không chờ thêm họ C. Chờ: file split của 31 app, kiểm L4 (67 mẫu), FB Lite web, timeout 300. Chi tiết: `OPEN_TASKS.md`.

## Cập nhật 22/12/2026 (tối)
Lâm đo họ C trên 19 app split (hybrid/90 s/Frida): 26/40 đo được. Phát hiện: C>0,2501 ở 8/26 app Play (30,8%), thêm C làm danger 8→11/26 và báo nhầm trên 16 app ngẫu nhiên 0→4. Số 9,6% không đại diện khi Tầng 4 bật. Chưa đổi ngưỡng/luật. Dữ liệu `reports/local/baocao_20261220/lam_20261222/`.
