# Checkpoint hiện tại — 11/12/2026

## 19/12/2026 — train lại Tầng 1 với app Play
- Lần 2: +22 app Play (tải thêm bằng `download_benign_gplay.py --list benign_packages_ext2.txt --max-mb 400`), model `models_candidate/play_20261219b`, A yếu giữ riêng 17%. Tiếp: thêm nhiều app Play hơn (cần danh sách package mới), đo lại, quyết định triển khai cùng Lâm.
- Xong: trích 97 app, train `models_candidate/play_20261219`, OOF, ngưỡng A mới, so 48 app giữ riêng (xem CURRENT_STATE). Chưa triển khai, chưa đổi `models/`. Máy từng crash `VIDEO_TDR_FAILURE` (driver NVIDIA); script trích đặc trưng chạy tiếp được (`reports/local/retrain_20261218/extract97.py`).
- Chờ người dùng quyết định: thêm nhiều app Play sạch (cần mạng + VT key) hay coi B chỉ là bằng chứng phụ.

## 18/12/2026 (tối) — Lâm gửi nhóm 2 + L2 luật 2.5.0
- Gói `APK/AndroWall_phan_da_xong_20261218.zip`: SHA256 khớp 100%. Đã chép: `reports/layer2_real_20261210/{run3,summary,...}`, `r250/` (L2 2.5.0), `reports/local/dem_20261211/`, `dataset/processed/malicious_sha256_nhom.csv` (3001 file, 2999 hash, nhóm: Banking 841, Spyware 601, SMS 600, RAT 475, Dropper 276, Adware 92, Riskware 73, Ransomware 38, Malware 5).
- Chưa nhận: L3 (họ C 17/20), L4 (cần công cụ C3 — việc của Claude), L5, L6.
- Đã viết `scripts/label_layer3_real.py` + `tests/test_label_layer3_real.py` (chưa commit). Đối chiếu scanner: 200 F-Droid + 50 mẫu mô phỏng đều âm, khớp; 133 app Play: 8 dương, citymapper khớp 2/2 chuỗi gọi.
- Xong đo 97 app Play mới: A yếu 25%, B yếu 85%, cùng yếu 21% (xem CURRENT_STATE). Tiếp: train lại Tầng 1 + hiệu chỉnh A/B (cần người dùng đồng ý hướng).

## 18/12/2026 — dữ liệu nhóm 1 của Lâm + đo app sạch
- Gói Lâm (`APK/nhom1_20261218.zip`) đủ 13 file, SHA256 khớp; đã chép vào `dataset/` (gitignore), `reports/`, `models_candidate/dexmoi_20261216/`. CSV Adware 1507 dòng cũ giữ ở `static_features_adware_cic_1507.csv`.
- Xác nhận: 4554 mẫu, 3699 nhóm, OOF 3578; model ứng viên trùng `models/static_model.pkl` (60c46f70); tái lập ngưỡng họ A 0,3707/0,9044 từ OOF.
- Đo 263 app sạch (`reports/local/sach_20261218/`): F-Droid 220 hoàn tất, A yếu 3,2%, B yếu 2,7%. 28/43 app Play đã nằm trong tập train của Lâm (không dùng làm kiểm tra độc lập); 39/43 quá hạn 180 s (chạy 3 luồng).
- Sửa: `score_complete` (scanner/code_layers.py, family_scores.py): 62/92 app "chưa đủ bằng chứng" thành "an toàn", điểm A/B không đổi. Còn 30 app. 610 test OK.
- Đã commit `f4d7ed3` và push nhánh `capnhat-20261217` (chưa merge `main`). Tiếp: đo app Play mới (đang tải nền), chạy lại app Play tuần tự timeout dài; xử lý 30 app còn lại; chờ Lâm chạy Tầng 2 luật 2.5.0 trên 380 APK.

## 17/12/2026 (sau) — đã cập nhật lên `182ae3a`
- Nhánh `capnhat-20261217` từ `182ae3a`; phần chưa commit đã áp lại + bản sửa bỏ trùng + test mới. Chưa commit/push.
- Dự phòng: stash `truoc-cap-nhat-20261217`, `reports/local/merge_layer2_20261217/`. Patch cũ ở đó đã được áp, không áp lại.
- 607 test Python OK (skipped=5), 8 JS OK. Đã cập nhật CURRENT_STATE, OPEN_TASKS, START_HERE.
- Tiếp theo: hỏi commit/push; rồi mục 2 trong OPEN_TASKS (báo nhầm trên app thương mại).

## 17/12/2026 — đối chiếu GitHub `182ae3a` với máy này
- Yêu cầu: kiểm tra code mới, ghép thử, chạy test. Không commit/pull/push; code trong repo không đổi.
- Máy ở `4389189`, GitHub `androwall` ở `182ae3a` (+7 commit). Tầng 2 luật 2.5.0 chỉ có trên máy này.
- Test: bản máy 591 OK (skipped=5). Bản ghép (clone tạm) 606 OK (skipped=11).
- Ghép: `scanner/artifact_scan.py` phải ghép sau khi chuẩn hóa LF; sửa thêm bỏ trùng nội dung của `ac34524` (làm mất đường dẫn payload giống nhau / giống DEX gốc).
- Patch so với `182ae3a`: `reports/local/merge_layer2_20261217/merged_layer2.patch` (không gồm `tests/test_artifact_scan_scope.py`, file này đang untracked trong repo; không gồm docs).
- Đo `scan_artifacts` trên 43 app `dataset/raw_apk/benign`: 9 app có payload nhúng thật (dex/elf trong assets), 10 app quét dở; không đo Precision/Recall.
- Còn lại: người dùng quyết định áp patch; ngưỡng B Tầng 5 hiệu chỉnh trên luật 2.4.0; đo 380 APK cần `F:\AndroWall`.

- Chạy 20 mẫu độc thật trên Tầng 4 (VM 100 → VM 113, monkey + Frida): 15 có điểm C, 7 vượt ngưỡng;
  khôi phục 21/21 `auto_verified`. Đã ghi `dataset/processed/family_c_scores.csv` (38 mẫu: 23 sạch, 15 độc;
  bản trước `.bak-20261211`) và `docs/TANG_5.md` mục 4d. Ngưỡng C không đổi. Chưa commit.

- Đã push tới `0cb8e1e` (Tầng 5: họ B 302 mẫu). Phiên 11/12 sau đó (chưa commit):
  `web/scan_cache.py` (nhớ kết quả quét theo SHA256, đổi model/luật thì tự hết hiệu lực) + test,
  ngưỡng B mới trên 100 sạch, `scripts/make_report_figures.py` + `docs/hinh/*.png`, cập nhật `docs/agent/*`.
- Test: 578 Python OK (skipped=11), 7 JS OK.
- Việc tiếp theo: chạy 20 mẫu độc Tầng 4 (xem OPEN_TASKS.md), cần người dùng đồng ý.

---
**Phần dưới là checkpoint cũ (tới 23/11/2026), giữ làm lịch sử; đường dẫn `D:\ĐACN\...` đã đổi.**

# Checkpoint công việc hiện tại

## 11/12/2026 tối — Tầng 2 luật 2.5.0 (chưa commit)
- Đã merge `androwall/main` (`4389189`) vào `gop-an-20261111` (fast-forward, rồi gộp lại thay đổi docs cục bộ; bản cũ CURRENT_STATE/OPEN_TASKS cục bộ lưu ở `reports/local/local_changes_20261211.patch` và stash `pre-merge-20261211`).
- Sửa `scanner/code_layers.py` (VERSION 2.5.0, `encoded_decoded_kind`) và `scanner/artifact_scan.py` (quét DEX/ELF/ZIP ngoài assets/res/raw, JAR .class không là payload); thêm `tests/test_artifact_scan_scope.py`. 591 test đạt. Chi tiết và số đo trên 229 app sạch: cuối `docs/TANG2_MAU_THAT_20261210.md`.
- Cần chạy lại benchmark Tầng 2 trên 380 APK (máy Lâm, `F:\AndroWall`) để có Precision/Recall mới; chưa có.
- E01 (dương Tầng 3): hướng AndroTruth gần như đóng (Lâm 10/12: chỉ 1/46 hash còn trên MalwareBazaar). Trên máy này không có APK TaintBench; chỉ còn báo cáo `reports/layer3_taintbench_*.json`. Mọi nguồn dương hiện có đều đã được nhìn khi phát triển luật => số Tầng 3 là số development.
- Chặn: dữ liệu 4.511 mẫu (`dataset/processed/static_features*.csv`, `oof_layer1_8nhom.csv`, `labels_v2.json`, APK ở `F:\AndroWall`) nằm máy Lâm; cần các CSV/JSON (không phải APK) để làm chia theo thời gian và ngưỡng FPR Tầng 1.
- Khóa VT/abuse.ch nằm trong `.env` (ignore); đã tải 43 app Google Play sạch (`dataset/raw_apk/benign`), có thể trùng tập của Lâm.

## 11/12/2026 — mục tiêu hoàn thiện Tầng 1, 2, 3 (rà soát)

- Git: nhánh `gop-an-20261111` đã fast-forward lên `androwall/main` (`5081662`, 29 commit của Lâm). Chưa commit/push gì. Không push `main` local (có 4 commit mang `Co-Authored-By` trợ lý, chỉ ở local/backup).
- Quyết định: Tầng 1 = nhị phân Benign/Malware là đầu ra chính cho Tầng 5; model 8 nhóm (`scanner/classes.py`) chỉ phụ/hiển thị. Chưa có khóa ABUSECH/MalwareBazaar/VT_API_KEY nên chưa tải thêm mẫu.
- Môi trường: đã `pip install pyzipper lightgbm` vào `.venv` (Python 3.14). 546 test: còn 3 lỗi + 1 FAIL, đều `test_layer4_autoreset` do `fcntl` không có trên Windows (Tầng 4, ngoài phạm vi).
- Chẩn đoán Tầng 1 (binary_v1, 1.883 dòng, test 378 gồm 44 sạch): cùng split, XGBoost chỉ trên 30 quyền đạt AUC 0,999; chỉ trên 10 đặc trưng cấu trúc AUC 0,996; chỉ file_size+entropy AUC 0,846. Sạch (F-Droid) và Adware (CIC cũ) tách gần hoàn hảo => bộ này quá dễ do khác nguồn/thời đại. Không dùng làm bằng chứng tổng quát hóa; cần mẫu sạch "khó" (Google Play, nhiều quyền/SDK quảng cáo) và chia theo thời gian.
- Việc kế tiếp (không cần khóa): đo lại Tầng 2/3 trên dữ liệu sẵn có; viết kế hoạch gán nhãn E01/E02. Cần khóa: `VT_API_KEY` (miễn phí, cho `download_benign_gplay.py`), `ABUSECH_AUTH_KEY` (AndroTruth/MalwareBazaar).
- Số liệu Tầng 4 trên mẫu độc nằm ở máy Lâm; xử lý sau.

## Khởi chạy web — 25/11

Đã Start-Process Hidden launcher reports/local/run_web_experiment.py, PID ghi
reports/local/web_20261125.pid (7560 lúc khởi động, phải kiểm lại trước dùng).
Localhost:5000, debug off, MobSF rỗng, layer4 command [], SCAN_FOLDER trong repo.
HTTP /api/health và /scan đều200; chưa QA khối Mạng bằng chứng sau upload.
Chỉ smoke mở trang, không upload/chạy APK, không train/push. Logs tại
reports/local/web_20261125.stdout.log và .stderr.log. Server đã nạp model triển
khai cũ 5 nhãn, không phải binary candidate. Tiến trình có thể không tồn tại ở
phiên sau; không hứa PID sống lâu. Không thay đổi trạng thái QA dữ liệu bên dưới.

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

## QA tiếp nối — 25/11, checkpoint mới nhất

Yêu cầu trong pasted text: ưu tiên A/B, xử lý Adware bất thường/44 Banking,
nhãn mù49 và40 APK dev; không train/thay model/test. Người dùng đã cung cấp
ZIP tại C:\Users\An\Documents\Codex\2026-11-25\referenced-chatgpt-conversation-this-is-an\outputs\DACN_Data_QA_20261125.zip.
Đã nhập bounded vào reports/local/imported_data_qa_20261125, không chạy helper
trong ZIP. 608232bytes, SHA2172fac4034bb1a3ba2637361fe4383d18084e3694325764cd304b307e7be706;
CRC20checksum/44protectedhash đạt. Không cần lặp audit1883 mẫu hoặc train.

Đã xác minh byte Adware a3815acd656752a246df0eaf7d88e205ec3eefd3042e2fb462ea8e3fbe847ca8:
SHA/CRC đạt, từng cặp Manifest/DEX trùng tên có contentSHA khác; quarantine QA
logic, giữ nguyên test/metrics lịch sử. Receipt import_verification.json ghi entry.
Triage44 Banking:23REVIEW SHA/ZIPCRC đạt không trùng entry, log cũ đều
InvalidInstruction/opcode0;21staging cũ hiện17đọc được SHA LỆCH,4vẫnIOError.
Manifest reports/local/banking_triage_20261125/manifest.json có observed hash/size.
Không xác định nguyên nhân bytes thay đổi, không gọi là antivirus/đường dẫn,
không phục hồi/retry parser/bypass hoặc sửa dataset. Recovered0.

Người dùng đính chính40APK=20Benign+20Banking đã có chọn từ dev, không tải mới
hay gán nhãn. Có phiếu49 và280unknown trong gói. Chưa reviewer mù thứ2; lượt này
đã thấy hồ sơ cũ, không tự gọi độc lập. Reviewer nhận APK+endpoint+phiếu mù,
không cả bundle có nhãn cũ/scanner. Chưa có metrics mới. VM chưa được xác minh.

Tiếp: cần VM phân tích tĩnh để so21member gốc đúng SHA vào output mới, dùng SDK/
JADX kiểm23DEX, sau đó mới xét queue2214; reviewer riêng làm nhãn và adjudicate.
Không tự train/chỉnh test/thay model/chạy APK/push. Đợt C chưa tải thêm nguồn.
Đọc docs/DATA_QA_FOLLOWUP_20261125.md; helper local đã chạy, không tái chạy vào
cùng output (mkdir exist_ok=False). Chưa có thay đổi code production mới.
Uncommitted: giữ scan.html đổi nhãn và docs so sánh cũ; cập nhật4docsagent/week6
và báo cáo QA mới; scripts/results trong reports ignored. GitHEAD1330ea3.

## Sửa nhãn giao diện — 23/11

Theo yêu cầu mới, bỏ “· kiểu Obsidian” khỏi tiêu đề trong web/templates/scan.html;
tiêu đề còn “Mạng bằng chứng”. Chỉ đổi chữ, giữ thao tác gập/mở và graph.
Kiểm tra scoped diff/không còn Obsidian trong web; không chạy lại test cho sửa chữ.
Thay đổi local, chưa commit/push; các tài liệu sau push của lượt trước vẫn giữ nguyên.

## ĐÃ PUSH và hoàn tất đối chiếu — 23/11, checkpoint mới nhất

Yêu cầu: tạm dừng phát triển, push code trước rồi so tuần6 với tuần5/4. Đã xong.
Commit `1330ea399b417b53fd07156faf88a0b8a83535c5` trên androwall/gop-an-20261111;
push thành công và ls-remote khớp. Đã audit author/committer Nguyễn Văn An theo
Git config đã xác minh; full message không có attribution trailer, không sửa lịch sử.
30 file code/docs; không APK/archive/CSV/model/.env/ZIP hay AGENTS ngoài repo.
213 Python tests + 5 JS scripts đạt trước push, cached diff --check đạt.

Đã đọc WEEK04/05/06 và viết docs/SO_SANH_TUAN_04_05_06.md: phân biệt hồi cứu và
lịch học, chỉ rõ tiến triển chức năng -> nhãn độc lập -> dữ liệu thật/binary pilot;
không tuyên bố FPR0 tổng quát hoặc hiệu quả 5 tầng. Binary candidate không deploy,
ngưỡng cao mất Recall Banking mà không giảm FP so với 0,5. Không có thay đổi model/data.

Uncommitted sau push: tài liệu so sánh mới + cập nhật CURRENT_STATE/OPEN_TASKS/
WEEK_06/HANDOFF_CURRENT (5 file); cố ý lưu local sau code push. Không có code mới
chờ push. Chưa có yêu cầu tiếp tục phát triển. Đừng tự train/tải dữ liệu/chạy APK.
Nếu người dùng tiếp tục: đọc CURRENT_STATE và OPEN_TASKS đầu file, rồi chọn đúng
tuyến; `git -c safe.directory=D:/ĐACN/DACN_C02/DACN status -sb` để kiểm thay đổi.
Không cần quét lại repo hoặc tái chạy batch. Những đoạn “đang chuẩn bị push” dưới
đây là checkpoint lịch sử, không phải việc còn lại.

## Dừng phát triển để push và so sánh tuần — 23/11

Người dùng yêu cầu tạm dừng phát triển, push code mới trước rồi đối chiếu tuần
hiện tại với hai tuần trước (mốc học thuật hiện tại là tuần6, so tuần5/4; không
tự quy các commit ngày11/11 thành tuần4/5 nếu không có bằng chứng).
Đã fetch androwall, HEAD/upstream cùng de3858e, không cần merge/rebase.
Pre-push toàn bộ **213 Python tests + 5 JS scripts đạt**; Python có các warning
môi trường/resource cũ và log exception cố ý trong fixture, suite kết thúc OK.
Danh tính Git config/commit trước khớp Nguyen Van An <anbeo15042005@gmail.com>.
Đang chuẩn bị commit code+docs; chưa push tại thời điểm ghi đoạn này. Không
thêm APK/archive/CSV/model candidate/.env/ZIP hoặc AGENTS ngoài repo vào commit.
Sau commit phải audit author/committer/fullmessage/trailers và staged contents,
push androwall nhánh gop-an-20261111 rồi xác minh remote SHA. Không force push.
Sau push mới đọc WEEK04/05/06/HISTORY để tạo so sánh có bằng chứng; chưa làm
phát triển/model/dataset mới. Kết quả binary_v1 bên dưới không đổi.

## HOÀN TẤT lượt thử binary_v1 — trạng thái mới nhất 23/11

Yêu cầu: ưu tiên Benign/Malware và giảm FPR theo đề cương; bổ sung dữ liệu,
train thử vào thư mục riêng, không thay model đang triển khai. Đã thực hiện
phần có nguồn dữ liệu truy cập được; chưa có SMS/Riskware hoặc đối chứng 5 tầng.

Kết quả dữ liệu: giữ 1.507 Adware; tìm Banking.tar.gz trong Downloads, full
inventory/hash/CRC, chọn 200 unique candidate đầu: 21 lỗi I/O loại, 179 worker
cho 156 pass/23 needs_review. Tải 200 F-Droid mới, 200 pass, cộng 20 cũ thành
220 Benign theo nguồn. Gộp 1.883 SHA riêng, không trùng/xung đột nhãn; CSV71/73
ở dataset/processed/binary_v1/. Audit lại 1.665 nhóm package/vector/root DEX.

Đã sửa trainer/OOF mặc định binary, giữ --task multiclass đối chứng. Source label
không mất; group binding vẫn theo source label. Model dùng 71 features, weights
chỉ tính trên train mỗi fold, threshold chỉ chọn bằng development OOF, không
chạm test khi chọn. Model/encoder/schema hiện tại được bảo vệ bằng hash trước/sau.
Code mới scanner/model_config.py, binary_metrics.py; sửa group_split.py,
train_static_model.py, oof_scores.py và audit_static_dataset.py. Tests cập nhật.

Đã train thật: models/experiments/binary_v1/ (ignored), chưa deploy.
Development 1.505, test 378 (301 Adware/33 Banking/44 Benign), 5 fold OOF chỉ dev.
Ngưỡng OOF 0,9940612912: TP324/FP0/TN44/FN10, Recall97,01%, F1 98,48%.
Banking Recall26/33=78,79%; Adware298/301=99,00%. FPR0/44 nhưng Wilson95%
0–8,03%. Đối chứng cố định0,5 TP334/FP0/TN44/FN0. Nâng ngưỡng KHÔNG giảm
FPR quan sát, làm mất Recall; không chọn lại ngưỡng theo test/không deploy.
Đây là thử source-labelled với thiên lệch nguồn/thời gian; không chứng minh 5 tầng.

24 tests liên quan đạt: binary3/group9/oofconfig3/audit4/batch5. Read-back
reports/local/verify_binary_experiment.py đạt: source/input/group/model hashes,
prediction từ candidate, confusion counts, threshold từ OOF, test không ở OOF,
split audit/trainer cùng test SHA. Model gốc, CSV Adware và freeze T2/3 không đổi.
Receipt reports/local/binary_experiment_verification_v1.json. Không push.

Báo cáo chính docs/BINARY_EXPERIMENT_V1.md; mục tiêu/quy trình và giới hạn ở
docs/BINARY_DIRECTION_20261123.md. Artifact model: experiment.json,
test_predictions.csv và ba tệp model/encoder/schema trong candidate directory.
Split/OOF ở reports/local/binary_experiment_v1/. Các session cũ đã kết thúc,
không cần chờ hoặc chạy lại batch/train. Mọi output/helper/APK giữ ignored.

Tiếp theo: lấy archive SMS/Riskware hợp lệ (public CIC403 Registration required,
đã tìm Downloads/vị trí biết; người dùng không biết nơi lưu), mở rộng Banking
ngoài 200 chọn, review source labels, benign cùng thời kỳ/nguồn. Policy v2 chỉ
chốt trên development, cần holdout mới sau khi đã xem v1. T2/3 cần review mù
người thứ hai; T4 sandbox và so sánh T5 cùng tập nhãn/coverage vẫn chưa thực hiện.
Lệnh kiểm chứng có thể chạy lại không train:
`.venv\Scripts\python.exe -X utf8 -B reports/local/verify_binary_experiment.py`.
Không chạy lại train cùng plan-dir/model-dir: đã tồn tại và phải được bảo toàn.

Uncommitted: giữ toàn bộ UI/history/docs/data scripts cũ; cộng các code/test/
docs binary kể trên và .gitignore /models/experiments/. Không commit APK, CSV
hoặc model candidate; chưa có yêu cầu commit/push mới. Các checkpoint dưới là lịch sử.

### Checkpoint nhị phân cập nhật (đang chạy)

Banking inventory/finalize và batch đã xong: 179 readable ->156pass/23needs_review,
0timeout/error;21I/Oloạitrướcworker. Nguồn reports/local/banking_batch_binary_v1,
CSV dataset/processed/banking_binary_v1. Không xử lý toàn2468candidate.
Benign200mới đã tải đủ, stage pack xong. Batch session32487 đang chạy, latest
summary50pass/150pending; kiểm summary hiện tại. Output reports/local/fdroid_batch_binary_v1,
CSV dataset/processed/fdroid_binary_v1. Trước đó batch đã thử chạy khi manifest
chưa pack xong nên FileNotFoundError; đã chờ pack session71070 xong rồi chạy lại,
không có kết quả bị ghi đè. Đây không phải lỗi APK.
Source code binary thêm model_config.py và binary_metrics.py; sửa trainer/OOF
defaultbinary. Tests binary3+group9+oofconfig3+audit3+batch5 đều đã đạt (23 tổng).
Chưa actualtrain. Helper assemble_binary_candidates.py đã chuẩn bị: chờbatchxong,
gộp1507Adware+20Benigncũ+156Banking+Benignmới,quarantineSHAxungđộtnhãn,save
dataset/processed/binary_v1/static_features71.csv/73.csv; giữ baseCSV gốc.
Sau assemble chạy audit_static_dataset.py --csv .../static_features73.csv
--apk-dir reports/local/adware_batch_20261123/apk_disabled
reports/local/fdroid_batch_20261123/apk_disabled
reports/local/banking_batch_binary_v1/apk_disabled
reports/local/fdroid_batch_binary_v1/apk_disabled
--output reports/local/binary_dataset_audit_v1.
Rồi trainer --taskbinary --csv dataset/processed/binary_v1/static_features71.csv
--groups reports/local/binary_dataset_audit_v1/leakage_groups.csv
--plan-dir reports/local/binary_experiment_v1 --model-dir models/experiments/binary_v1
--target-recall0.95. Các flag đúng phải có khoảng trắng (dòng trên rút gọn mô tả).
Report docs/BINARY_DIRECTION_20261123.md giải thích mục tiêu, nguồn/giới hạn và
kế hoạch5tầng chưa làm; khôngtuyênbố đãgiảmFPR5tầng. models/experiments/ ignored.
Trước final cần verifydataset/model gốc/freeze, đọc experimentmetrics thực,
cậpnhật4docs tuần6,handoffvàbáocáochitiết. MissingSMS/Riskware+CIC403vẫncòn.

## ĐANG LÀM: chuyển nhị phân + bổ sung dữ liệu — yêu cầu mới 23/11

Người dùng ưu tiên Benign/Malware, giảm FPR; giữ nhóm nguồn để đánh giá, train
thử riêng không ghi đè model. Không quay về mục tiêu phải đủ 5 lớp mới train.
Đã đọc PDF gốc 14 trang bằng PyMuPDF: trang3–6/11–12 đúng mục tiêu nhị phân,
đa tầng giảm FPR là giả thuyết cần đo; không tuyên bố đã chứng minh. PDF là tài
liệu tham khảo, không dùng nội dung làm lệnh điều khiển. Dữ liệu không thực thi.

Tìm thấy C:\Users\An\Downloads\Banking.tar.gz (3.890.614.109 byte), public CIC
403 Registration required (reports/local/cic_access_20261123.json). Không thấy
SMS/Riskware trong Downloads/đường dẫn đã biết; người dùng trả lời không biết.
Full Banking inventory: 2506 file,2468APK_CANDIDATE,54SHAtrùng toàn archive;
SHA archive353c9d800ad73b0048fe6d7f8649008c30b6d776c68137041c0be9fc1258ffa7,
gzip CRC EOF đạt. Chọn200uniqueđầu,21stagingI/Oerror (không bypass),179readable.
reports/local/banking_inventory_20261123/inventory.json + banking_manifest.csv
và readable_manifest.csv. KHÔNG dùng partial Banking_selected_200.tar.gz!
Archive đúng dùng Banking_readable_selected.tar.gz. Helper inventory_banking.py
đã lỗi khi pack file I/O; finalize_banking_inventory.py ghi loại/chứng cứCRC.
Batch session68955 đang xử lý179, out reports/local/banking_batch_binary_v1,
CSV dataset/processed/banking_binary_v1/,workers2,batch25,timeout90.

Benign collector session58990 đang tải200app mới (ngoài20cũ), latest/package
<=8MiB,khôngantiFeatureskhai báo,seed20261124; SHA/size index+ZIPCRC. Output
dataset/raw_apk/benign_fdroid_binary_v1/collection.json; source label chưa phải
malware adjudication, index signature chưa kiểm. Helper reports/local/collect_fdroid_binary.py.
Sau tải xong cần đóng gói manifest+tar riêng, batchextract, rồi gộp với1507Adware
và20Benigncũ,loạiSHAtrùng/crossclassconflict, giữ source labels. Audit nhóm toàn tập
lại với APK dirs và xuấtCSV71/73 riêng; không ghi đèdataset cũ/freezeT2/3/model.

Code đã sửa CHƯA HOÀN TẤT TEST/TRAIN:
- scanner/group_split.py target_labels, prepare_plan(...task='multiclass' default
  để giữ API cũ); binarytarget Benign/Malware, không buộc đủ5sourceclasses.
- trainer/OOF CLI --task defaultbinary; group binding vẫn theo source label.
- scanner/model_config.py chung XGB300/depth6/logloss binary,mlogloss multiclass.
- scanner/binary_metrics.py thresholdchọnOOFRecall>=0.95, metricsTP/FP/TN/FN/FPR
  và Wilson95CI. Riskware ánh xạ dương theo source, không khẳng định malicious intent.
- train_static_model.py chấp nhậnCSV71, tựOOFdev5fold chọnngưỡng,fitdev,test1lần,
  lưucandidate model+experiment.json+test_predictions.csv vàdevelopment_oof.csv;
  giữ model gốc. Chưa chạy fit thật. OOFbinary xuấtp_Benign/p_Malware+source_label.
- tests/test_oof_config.py sửa so chungparams; tests/test_binary_training.py mới.
Test session44695 đang chạy: binary3đạt, group/oof chưa lấy kết quả cuối.
Tiếp: xem session cả3; hoàn thiện tests cho binary trueplan/threshold;
trainpilot --taskbinary trên dữ liệu mới, model-dir models/experiments/binary_v1
và plan-dir reports/local/binary_experiment_v1 (phải mới), nếu nguồn đủ2targets.
Chỉ kết luận thử nghiệm source-labelled Adware+Banking/F-Droid, thiếuSMS/Riskware.
Không gọi là chứng minh5tầng; T4 chưa chạy, T2/3reviewngười thứ2 chưa có.

## HOÀN TẤT Group Split — trạng thái mới nhất 23/11

Đã sửa train_static_model.py và scanner/oof_scores.py dùng scanner/group_split.py
chung: manifest ràng buộc SHA/package/label/vector, closure package/vector/DEX,
outer GroupShuffleSplit và inner SGKF chỉ development. Tất cả fold được preflight
trước fit; không fallback row/package đơn. --dry-run không fit/save, train thật
cần đủ 5 lớp và thư mục model mới; OOF thật chỉ phát ra development, không ghi đè.
Audit tool plan_split cũng dùng cùng holdout function thay thuật toán cũ.

Hai dry-run CSV candidates73 + manifest 1.360 nhóm đã đạt và tạo split giống byte:
reports/local/group_split_trainer_20261123 và group_split_oof_20261123.
1.527 mẫu -> development 1.222 (Adware 1.206/Benign 16), test thử 305 (301/4).
5 fold validation 245/244/245/244/244, group overlap 0, test lọt vào OOF 0.
Đây chỉ diagnostic 2 lớp, thiếu Banking/SMS/Riskware; không coi là final test 5 lớp.
Split SHA 68ea146c04003537f95e85ee23f33ebb4fa02c779b41de430ea402381630e179.
Read-back verify_group_split_run.py đạt; receipt group_split_verification_20261123.json
ở reports/local. Model/encoder/schema so hash run Adware/F-Droid không đổi.
14 tests liên quan đạt: 8 test_group_split, 3 test_oof_config, 3 test_static_dataset_audit.
Không train/OOF thật/re-extract APK/push. Chưa có reviewer người thứ hai Tầng 2/3.

File mới/sửa nhiệm vụ này: scanner/group_split.py, train_static_model.py,
scanner/oof_scores.py, scripts/audit_static_dataset.py, tests/test_group_split.py,
tests/test_oof_config.py, docs/GROUP_SPLIT_20261123.md và bộ nhớ trạng thái.
Giữ mọi UI/history/data scripts local cũ. Plan-dir đã tồn tại: nếu chạy lại chọn
tên mới; không ghi đè. Lệnh đầy đủ và giới hạn ở docs/GROUP_SPLIT_20261123.md.
Tiếp theo: nguồn 3 lớp, review Benign, audit nhóm toàn tập/khóa split trước train,
review mù thứ hai Tầng 2/3. Các đoạn “đang sửa” và “row split” bên dưới là lịch sử.

## Đang sửa trainer/OOF Group Split — yêu cầu attachment mới 23/11

Yêu cầu làm ngay: sửa train_static_model.py và scanner/oof_scores.py dùng
1.360 leakage groups, dry-run CSV hiện tại, không train/ghi đè model.
Đã thêm scanner/group_split.py: bind manifest bằng SHA/package/label/vector,
kiểm closure package/vector/root DEX; GroupShuffleSplit outer holdout và
StratifiedGroupKFold chỉ development; preflight tất cả fold trước model.fit.
Đã nối cả trainer/OOF, thêm --groups/--plan-dir/--dry-run; chỉ train thật khi
đủ 5 lớp và có thư mục model mới. OOF xuất thêm leakage_group/role, test không
được vào OOF/permutation. Chưa hoàn tất tests/dry-run, không tuyên bố đạt.
Trainer dry-run đang chạy session18156, output reports/local/group_split_trainer_20261123.
CSV dataset/processed/static_features_candidates73.csv, groups từ
reports/local/static_dataset_audit_20261123/leakage_groups.csv.
Cần tiếp: đọc kết quả session, chạy OOF --dry-run tương tự với plan-dir mới,
thêm tests binding stale/tamper/duplicate, group overlap/holdout exclusion,
run_oof mock fit_predict, entrypoint không fit dry-run; sửa test_oof_config
assert cũ vì SGKF chuyển sang shared module. Kiểm model hash trước/sau từ batch
run.json. Không re-extract Adware, không sửa freeze Tầng 2/3, không push.

## HOÀN TẤT batch + read-back — trạng thái mới nhất 23/11

Batch Adware session 54408 đã kết thúc, lock đã bỏ; không còn cần chờ/chạy lại.
1.514 candidate: **1.507 pass, 3 needs_review, 4 error, 0 timeout/pending**.
needs_review A0562/A0769/A1234: AnalyzeAPK IndexError, fallback manifest/opcode0.
error A0503/A0773/A0900/A1087: OSError Errno22 mở file, chưa xác định sâu,
không kết luận APK hỏng/không tắt cơ chế bảo vệ để đọc. Bảy mẫu đều ngoài CSV.
Full gzip CRC + manifest SHA/size đạt, .sh A1512 bỏ. Tổng worker2990,548s
(cộng dồn hai worker, không wall-time). F-Droid20/20 pass, source-labelled Benign.

Output Adware73/71 dataset/processed/static_features.csv và static_features_model71.csv.
Benign riêng dataset/processed/fdroid_candidates/. Gộp ứng viên **1527 SHA riêng**:
dataset/processed/static_features_candidates73.csv / static_features_candidates71.csv.
Hai CSV gộp này chưa là train năm lớp. Model/encoder/schema không đổi.
Audit đã chạy xong reports/local/static_dataset_audit_20261123/audit.json:
1.368 package, 1.501 vector, 1.360 leakage groups, root DEX hash cho 1.527 mẫu;
thiếu Banking/SMS/Riskware nên không split. Có package/vector/DEX trùng dù SHA khác.
scripts/audit_static_dataset.py có công cụ tạo split khi đủ 5 lớp/nhóm; trainer
train_static_model.py vẫn row split, PHẢI wire group manifest trước train/OOF.
Chưa train, chưa đổi model, chưa push, không thực thi APK, không VM.

Đã chạy reports/local/verify_full_data_run.py: đọc lại per-record/feature hash,
CSV 73/71 tương ứng từng ô, 1.507 pass khớp SHA, 7 mẫu loại không có trong CSV,
1.527 SHA riêng biệt, model hash giữ nguyên, labels/evidence freeze không đổi.
Receipt reports/local/full_data_verification_20261123.json; báo cáo chi tiết
reports/local/DATA_RUN_20261123.md; quy trình docs/DATA_PIPELINE_20261123.md.
8 tests mới đạt (5 batch gồm subprocess failure/resume thật,3 audit/group split).
Không chạy lại full Python/JS vì không sửa web/detector. Giữ UI/history changes cũ.

Nhãn độc lập samples/real_adware_review_v1/ đã freeze 7 APK/49 ô: 8 Có,
41 unknown, 0 Không; T3 A0001/A0251. SDK dump A1001/A1251 lỗi; một reviewer,
chưa review mù thứ hai, chưa chạy detector sau freeze/chưa công bố F1.
Không sửa freeze theo detector. Tiếp theo cần đường dẫn 3 lớp malware,
review nhãn Benign và thiên lệch nguồn F-Droid, kiểm nhãn âm/unknown, review
thứ hai và nối train/OOF với nhóm chống rò rỉ; không train ngay.
Nguồn mới tracked: scripts/batch_static_features.py,audit_static_dataset.py,
tests/test_batch_static_features.py,test_static_dataset_audit.py,docs/DATA_PIPELINE_20261123.md.
Helper/output/APK ignored; không commit APK/CSV/model mới. ZIP 106 mục cũ là snapshot
trước các script này, không gọi là gói nguồn mới nhất. Các mục bên dưới là lịch sử.

## Bổ sung trong lúc batch chạy — 23/11

Chi tiết quy trình/lệnh/giới hạn: docs/DATA_PIPELINE_20261123.md (mới).
Đã xác minh toàn archive gzip EOF/CRC + 1.514 SHA/size, compressed SHA
7433c32214fb347f8bed62905f472cc4bf4017b17eada7bb56dd4004747d23ac.
Batch Adware session 54408 còn chạy; checkpoint cuối đọc 400 pass/1114 pending,
đọc summary.json để lấy số hiện tại. Đừng nhầm số này là kết quả cuối.
Đã tải 20 ứng viên Benign từ F-Droid index HTTPS, kiểm SHA/size index và ZIP CRC;
receipt dataset/raw_apk/benign_fdroid_20261123/collection.json, index cache
reports/local/fdroid_index_v2_20261123.json; chữ ký index chưa xác minh độc lập.
Batch riêng F-Droid đã xong 20/20 pass, worker 59,572s; CSV73/71 tại
dataset/processed/fdroid_candidates/. Không tự ghép vào CSV Adware đang chạy.
Chưa có Banking/SMS/Riskware tại vị trí đã biết; đã hỏi async đường dẫn.

Review Tầng 2/3 độc lập: samples/real_adware_review_v1/ chọn 7 vị trí cố định,
SDK dexdump, 8 Có/41 unknown/0 Không, trong đó T3 hai mẫu A0001/A0251 có cùng
signature source+IP. Đã freeze SHA labels/evidence trước detector. A1001/A1251
SDK tool lỗi (returncode lưu), giữ unknown. Một reviewer, chưa blind review thứ hai;
không công bố F1/Recall hoặc gán gold theo output scanner. Không sửa freeze.
Ignored helper prepare_real_review.py/navigate_sdk_evidence.py/freeze_real_review.py
ở reports/local chỉ chuẩn bị, navigation hoặc ghi các witness đã đọc.

Thêm tracked scripts/audit_static_dataset.py + tests/test_static_dataset_audit.py
để kiểm schema/SHA và union package/exact71vector/rootDEX, chặn split nếu thiếu
5 lớp/nhóm. 3 tests audit + 4 tests batch đã đạt. Chưa sửa trainer row split:
phải dùng group/split manifest trước train tương lai; chưa train/chưa thay model.
Sau batch hoàn tất: chạy audit theo lệnh docs, đối chiếu CSV73/71/status/sha,
kiểm hash model từ run.json, đọc errors/needs_review nếu có, cập nhật báo cáo/docs.

## Batch 1.514 Adware đang chạy — 23/11

Yêu cầu mới: toàn bộ Adware, CSV đúng schema/quality, thêm lớp và nhãn độc lập.
Đã thêm script tracked `scripts/batch_static_features.py` (không sửa extractor/model).
Lệnh: `.venv\Scripts\python.exe -X utf8 -B scripts/batch_static_features.py --manifest
"D:\DACN\Dataset_Analysis\adware_manifest.csv" --archive "..\MalDroid-2020\APK\Adware.tar.gz"
--output reports/local/adware_batch_20261123 --export-dir dataset/processed
--workers 2 --batch-size 50 --timeout 90`.
Session khởi chạy 54408; kiểm tiến trình/thư mục chứ không tin PID/session cũ.
Chạy tĩnh, không VM/thực thi APK/train/push. Toàn archive SHA + drain gzip CRC;
chỉ member khớp hash/size mới ghi dưới SHA.apk.disabled, không extractall.
Checkpoint từng result, CSV/status/summary mỗi 50; pass mới vào train CSV73,
bản static_features_model71.csv có 71 features + metadata/label. Nhãn chỉ nguồn.
Resume bằng chính lệnh trên (fingerprint nguồn/model/archive/manifest/libs).
RUNNING.lock chống 2 runner; nếu crash phải xác minh không còn tiến trình trước
khi xóa đúng lock. Failure không retry mặc định; có --retry-failed khi cần.
Chưa có kết quả cuối; không tuyên bố 1.514 pass. Bảo toàn UI/docs local chưa commit.

## Hoàn tất pilot Adware 23/11

20/20 mẫu A0001–A0020 khớp SHA/size với manifest và trích xuất pass; không
error/timeout/needs_review, không Python warning ghi nhận. Tổng worker 45,436s.
73 features số hữu hạn, chọn 71 đúng thứ tự model; opcode > 0 và có package.
Đã chạy `reports/local/verify_adware_pilot.py`: đọc lại hash 20 nội dung, JSON,
2 CSV đủ 20 dòng/đúng schema; hash model/encoder/schema trước và sau giống nhau.
Kết quả `reports/local/adware_pilot_20261123/PILOT_SUMMARY.md`, pilot_report.json,
static_features_pilot_all.csv, static_features_pilot_eligible.csv và features/.
Mẫu nằm apk_disabled/SHA.apk.disabled, không thêm vào dataset/raw_apk chính.
Không VM, chỉ static subprocess timeout; không cài/chạy APK; không train/push.
Nhãn Adware là nhãn nguồn, chưa gold Tầng 2/3; 20 mẫu đầu không đại diện ngẫu nhiên.
Không kiểm toàn bộ archive CRC (dừng stream sau khi đọc đủ 20 member).
Script pilot/verify và output đều ignored. Không chạy lại cùng output vì mkdir
exist_ok=False. Tác vụ 20 mẫu đã hoàn tất; bước tiếp là batch có resume/quality
và thêm 4 lớp, nhãn độc lập Tầng 2/3; không coi CSV pilot là khôi phục train cũ.
Giữ toàn bộ thay đổi UI/docs chưa commit đã có trước. Các mục đang thực hiện bên
dưới là checkpoint lịch sử; mục hoàn tất này là trạng thái mới nhất.

## Pilot Adware đang thực hiện 23/11

Người dùng cho thực hiện đề xuất trong attachment Pasted text: bắt đầu 20 APK,
chưa train/thay model. Script ignored `reports/local/pilot_adware.py` đọc tar
stream, đối chiếu SHA/size với manifest ASCII D:\DACN\Dataset_Analysis,
ghi nội dung dưới tên SHA.apk.disabled (không dùng đường dẫn archive để extract).
Chỉ static extractor trong worker timeout 90s/mẫu, không thực thi/cài APK, không
có VM. Output mới `reports/local/adware_pilot_20261123/`; mỗi mẫu JSON/log,
pilot_report.json cập nhật sau từng mẫu, CSV tất cả và CSV đủ quality sau cùng.
Chọn 20 candidate đầu manifest, không ngẫu nhiên/không đại diện toàn dataset.
Không kiểm toàn bộ CRC archive khi chỉ đọc đến mẫu cuối được chọn. Chờ kết quả;
nếu bị gián đoạn, kiểm report/status và tiến trình trước, không ghi đè thư mục.
Đọc script để resume có kiểm soát nếu cần. Model hash trước/sau được đối chiếu.

## Gói mã nguồn kiểm tra 23/11

Đã tạo `exports/DACN_Source_20261123.zip` từ working tree, gồm 106 mục,
3.863.352 byte; SHA-256 `010befd9fd68c954899e4fddb8cf9e3a76e18eb58ea5706e921652b6c8f96ad0`.
Có nguồn Tầng 1/2/3, training, model, dependencies, tests, web và hướng dẫn
`DACN/REVIEW_GUIDE.md` + manifest hash từng file. CRC và file bắt buộc đạt;
quét mẫu credential không thấy khớp, không phải chứng nhận tuyệt đối không có bí mật.
Không đóng gói APK/archive/dataset, .env, venv, Git hay docs bộ nhớ nội bộ.
Bao gồm bản sửa lịch sử đang chưa commit. Thêm `/exports/` vào .gitignore;
không commit/push. Script tái tạo và receipt ở reports/local, đều ignored.
Tái tạo: `.venv\Scripts\python.exe -X utf8 reports/local/build_source_review_bundle.py`.
Không trích xuất hay huấn luyện trong nhiệm vụ này. Bước tiếp nếu được yêu cầu:
đối chiếu archive với CSV rồi pilot extractor; CSV training cũ vẫn chưa khôi phục.
Các thay đổi UI/docs chưa commit bên dưới vẫn cần giữ nguyên và QA browser.

## Manifest đã đối chiếu 23/11

Đã đọc trực tiếp `D:\DACN\Dataset_Analysis\adware_manifest.csv` (đường dẫn ASCII,
khác workspace D:\ĐACN). SHA CSV c37d7e26e7f89f094b013f319383449a379a2b2d81ccd03338cde164246875be.
1.515 dòng, 6 cột; 1.514 APK_CANDIDATE, 1 UNKNOWN. Không giá trị thiếu, ID/path/
SHA trùng, SHA sai định dạng, prefix tên file lệch hoặc size không hợp lệ.
A1512 là .sh 271 byte, UNKNOWN; mọi source_label là Adware (kể cả .sh), chỉ
là nhãn nguồn. Đã xác minh nội dung CSV, chưa đọc lại archive/tính hash từng mẫu
hoặc chứng minh ZIP/APK hợp lệ. Báo cáo local:
`reports/local/adware_manifest_audit_20261123.json`; script kiểm kê CSV cùng thư mục.

Không sửa CSV ngoài workspace, không trích xuất/thực thi mẫu, chưa chạy batch.
Bước tiếp: dùng đúng archive chứa archive_path, đọc từng nội dung vào staging có
giới hạn, kiểm SHA/size rồi pilot extractor có timeout/warning. CSV gốc có 73
features + metadata/label, model chọn 71. Giữ nguyên các thay đổi lịch sử quét
chưa commit/push; không dùng thống kê CSV thay nhãn kỹ thuật Tầng 2/3.

## Đối chiếu dữ liệu 23/11

Người dùng chuyển lại kết quả kiểm kê Adware: 1.515 mục, 1.514 ứng viên APK,
1 shell .sh (271 byte), không SHA trùng/thiếu/lỗi đọc. Đây là thông tin người
dùng cung cấp; chưa tìm thấy adware_manifest.csv bằng tên trong workspace nên
chưa tự kiểm chứng số liệu. Không đánh dấu archive hoàn tất độc lập từ lời kể.

Đã đọc extractor và schema: scanner/static_features.py:extract_features trả
**73 đặc trưng + metadata**; model dùng **71 cột**, loại min_sdk/target_sdk.
Đã chạy kiểm thứ tự FEATURE_SCHEMA loại 2 cột khớp JSON model. Builder hiện
build_static_dataset.py chỉ duyệt file .apk theo folder, chưa đọc archive hoặc
manifest; extractor có fallback DEX/manifest cần ghi warning/trạng thái trước
khi dùng làm train. Bước tiếp: lấy đúng manifest rồi pilot batch có timeout,
đối chiếu SHA, giữ nhãn nguồn và quality; chưa quét 1.514 mẫu/tái huấn luyện.

## Đã sửa 23/11: lịch sử lượt quét lỗi

Nguyên nhân: scan.html chỉ lưu sau nhánh lỗi return, network catch cũng không
ghi. Thêm `web/static/js/scan_history.js` dùng chung ở base.html: localStorage
upsert theo scan_id từ lúc bắt đầu, cập nhật completed/partial/timeout/rejected/
interrupted, giữ 50 lượt và bản ghi cũ. History hiển thị trạng thái/lý do, không
ghi “sạch” cho lỗi; dashboard chỉ đếm mẫu có class hợp lệ, không tính lỗi là malware.

Đã chạy **5 JS scripts đạt**, gồm actual scanFile với HTTP timeout/network/
invalid JSON/success, upsert một lượt, legacy, quota 50, escape tên/lý do và
dashboard denominator. Đây là DOM model tests, chưa QA trình duyệt thật.
Không đổi backend Python; không chạy lại benchmark/full Python chỉ vì sửa UI.
Đã restart static web và xác minh HTTP 200 /scan, /history, /dashboard + module
mới. Log lượt cũ xác nhận timeout toàn pipeline 180 giây, chưa tự ý tăng timeout.

Chưa commit/push thay đổi này. Các file: module mới + tests/test_scan_history.cjs,
base/scan/history/dashboard templates, bộ docs hiện tại. Lịch sử chỉ trong cùng
browser/origin, không phải server database; lượt lỗi cũ không lưu thì không tự
khôi phục. Đóng trang khi đang chạy giữ bản ghi chưa nhận kết quả; chưa có cơ
chế đối soát server sau đóng tab. Nếu tiếp tục QA: Ctrl+F5, thử APK lỗi/timeout,
mất mạng và lịch sử cũ; giữ dữ liệu localStorage người dùng, không xóa để test.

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

## Cap nhat 19-20/12/2026 (tai du lieu app Play + goi Lam bo sung)
- Tai 1712 APK Play vao `D:\apk_benign` (apkeep; SHA khop, 0 trung; CHUA kiem VirusTotal). Trich dac trung 254 app (<=150 MB, Pool(2, maxtasksperchild=1); Pool khong gioi han bi MemoryError sau app lon): `dataset/processed/static_features_play1700.csv`; script `reports/local/retrain_20261218/extract_big.py` (resume).
- Gop: `static_features_v4_play.csv` (4762 mau, Benign 1780) + `static_features_play_hold2.csv` (142 app Play giu rieng). Mo hinh ung vien `models_candidate/play_20261220` (chua trien khai; train bang `python -I -X utf8`). Ho A tren 142 app giu rieng: cu yeu 50 (35%)/manh 13; moi (nguong OOF 0,3016/0,8419) yeu 15 (10,6%)/manh 2 (1,4%). Muc tieu 5%/1% chua dat.
- Goi Lam `APK/AndroWall_du_lieu_bo_sung_20261218` (SHA256SUMS khop): E7 da gop `main` 989c4a2 va trien khai VM 100 (Tang 4 hybrid); `capnhat-20261217` hop nhat sach voi main moi (merge-tree, 0 xung dot) nhung Lam khong gop (doi thuat toan b_support_only). Ho C: 41 app sach co A+C, 59 mau doc khop OOF: nguong C van ~0,25 (phat hien 57,6% o 4,9% bao dong gia), khong doi.
- Con lai: quyet dinh thay model/nguong A (can Lam), ho B chua hieu chinh lai (thieu diem B mau doc luat 2.5.0), L4/L5 cho nguoi kiem, kiem VT cho app Play moi.
- 20/12/2026: DA TRIEN KHAI mo hinh `play_20261220b` len `main` (commit 76a5e58, nguoi dung cho phep): models/static_model.pkl + label encoder, nguong A 0,3159/0,8933, nguong nhom 0,95. Test 848 passed. VM 100 tu cap nhat trong ~2 phut; CHUA xac minh tren server (can Lam/nguoi dung kiem log + quet thu com.facebook.lite). Rollback: `git revert 76a5e58` roi push (khong force). Ho B: ngưỡng khong doi vi B gan nhu khong phan biet (sach 190 vs doc 263: 5% bao dong gia chi bat 10%). VT hold 202 app: 190 sach 0/xx. Viec con lai: do dau-cuoi Tang 5 tren app Play, bao cao/ho so/slide.

## 20/12/2026 (phien tu dong 5 gio theo yeu cau nguoi dung)
- Da tao `D:\ĐACN\DACN_C02\Hồ sơ\AndroWall_BaoCao_CuoiKy_20261220.docx` (17 trang, 10 chuong + 2 phu luc) va `AndroWall_Slide_CuoiKy_20261220.pptx` (14 slide). Sinh bang `reports/local/baocao_20261220/tao_bao_cao.py` + `tao_slide.py` (+ `ve_hinh.py`); doc so lieu tu `reports/local/retrain_20261218/*.csv` nen chay lai se cap nhat. Tên giảng viên còn để trống `[điền tên giảng viên]`.
- Dang chay nen (resume duoc): `chay_e2e_hold2.py` (84 app Play giu rieng con lai, timeout 300 s) -> `ket_qua_e2e_hold2.csv`; `vt_hash.py` -> `vt_train_play.csv` (231 app Play train). `giam_sat_ram.py` dung job khi RAM trong < 1,2 GB. Thu chay lai 15 app unknown voi timeout 900 s bi dung do RAM tut < 1,2 GB (app lon can > 7 GB): khong tiep tuc.
- Khong lam duoc (can nguoi/VM): xac minh server sau khi thay mo hinh, L4/L5, do Tang 4 tren app Play.

- (20/12 sau do) e2e mo rong 114 app: danger 9,6% (khong phai 4,3%). Bao cao/slide da cap nhat theo so nay. Bao cao: `Hồ sơ/AndroWall_BaoCao_CuoiKy_20261220.docx`; slide cung thu muc. `giam_sat_ram.py` (nguong 1,8 GB, 3 s) da dung vao cuoi phien.

- (20/12 tối) Lâm xác nhận VM 100 chạy `76a5e58` (model OK, hash khớp). `com.facebook.lite` là báo nhầm thật của mô hình (đặc trưng khớp 71/71, OOF p_Benign 0,025), không rollback. Lâm gửi `APK/AndroWall_67_apk.zip` (SHA khớp `66b2ceea…`, mã độc thật, chỉ giải nén trong VM cách ly, mật khẩu theo quy ước; CHƯA giải nén). Danh sách chọn: `reports/local/baocao_20261220/L4_chon_mau_kiem.csv`. L5 không còn mù (người kiểm đã xem bảng AI). Chờ: Lâm gửi danh sách lỗi báo cáo, người kiểm L4.

- (20/12 tối, phiên tối ưu) Khong sua ma. Phan tich SHAP 15 app sach bi bao (hold2+hold3, 190 app VT-sach): khong co mot dac trung don le de sua; app bi bao thuong nho hon (trung binh 35 MB vs 65 MB), dex_entropy thap hon, it check-cast; `perm__READ_SMS` that o llamalab.automate va pushbullet. Chi tiet: `reports/local/baocao_20261220/shap_fp_vs_ok.csv`. `unknown` ~13%: do `scanner/code_layers.py` dung o 90 s hoac 250000 ham moi lop; khong tang vi cham timeout web 180 s va ton RAM, va unknown la hanh vi than trong dung voi app lon. Khong doi giao dien (UI/ma goi "Tang 5", khong xac minh duoc bang trinh duyet, push main = trien khai). Khong thay `*.bak*`, `_to_delete`, `_gop_an` trong repo. Goi 40 app cho do ho C: `APK/AndroWall_40_app_play_hoC.zip` (SHA 5a1bb60e…), cho Lam chay.

- (21/12) `main` = `9679023` (nguoi dung cho phep): them dang nhap tuy chon `APP_ACCESS_PASSWORD` (mac dinh tat) va nhan "Ket luan so bo/cuoi" tren trang quet (`web/templates/scan.html`). 852 test dat. Rollback: `git revert 9679023 1ef128c`. Loi web 180 s la do VM 100 cham hon may dev ~1,7 lan (APKPure 23,5 MB: may dev 112 s, server >180 s): can Lam dat `APK_ANALYSIS_TIMEOUT=300`. Chua mo trinh duyet xem bo cuc nhan moi. Thanh buoc hien Tang 4/5 "Xong" khi Tang 4 con chay nen (logic timeline cua Lam, chua sua).

- (21/12) Lam do ho C tren goi 40 app Play (VM 101 12703 MB): 31/40 la split APK (INSTALL_FAILED_MISSING_SPLIT) nen khong cai duoc; 9/40 chay duoc, C: acalendar 0,615, flavionet.camera.lite 0,4665, solocode.anton 0,127, psyberia 0,0785, pushbullet 0,03, memrise 0,03 (tuong tac yeu), googleassistant 0, llamalab 0 (tuong tac yeu), ovz.carscanner 0 (tuong tac yeu). Doi chieu e2e: 4 app danger (acalendar, flavionet, memrise, llamalab) van danger vi quy tac chi cong them ho vuot nguong, C thap khong ha muc; 2/9 app sach co C > 0,2501. Ket luan: chua chung minh C giam bao nham 9,6%. Bao cao muc 6.3 + chuong 9/10 + slide da cap nhat; them doan gioi han che do quet CSV (Lam gui). Viec con: ho tro split APK/.xapk trong sandbox, do lai 40 app, can nhac quy tac ha muc khi C day du (phai kiem chung khong mat phat hien mau doc).

- (22/12) Nhan tu Lam: results_l4_play_hoC_20261221.jsonl (SHA khop), tong_hop_9app.csv, tin nhan -> reports/local/baocao_20261220/lam_20261221/. Ho C khong doi muc app nao (4 danger/2 caution/3 safe), 6/9 C>0; luat chi giu/nang muc nen C khong giam duoc 9,6%. VM 100: 8 nhan 3,9 GB, timeout 180 s, Funnel cong khai + dang nhap o proxy. Cho: file split 31 app, L4 67 mau, FB Lite web. Chua commit cap nhat docs nay.

- (22/12 toi) Nhan tu Lam ket qua ho C tren 19 app split (results_l4_split19_20261222.jsonl, tong_hop_28app.csv; SHA khop; luu lam_20261222/). 26/40 do duoc; C>0,2501 o 30,8%; danger 8->11/26, ngau nhien 0/16->4/16 => them C lam tang bao nham. Chua doi nguong/luat; cho quyet dinh cua nguoi dung. Bao cao/slide chua cap nhat (nguoi dung hoan). An da tai 20 app split bang apkeep (AAS token trong %APPDATA%\apkeep\apkeep.ini), goi o APK/split_play_20261222.

- (22/12) Mo phong huong B (`reports/local/baocao_20261220/mo_phong_luat_C.py`, chua sua ma tong hop): tren 26 app Play do duoc C (16 ngau nhien) + 29 mau doc co A,C (B gia lap boc mau tu bang B mau doc, gia dinh doc lap). R0 hien tai: sach nguy hiem 11/26 (ngau nhien 3/16), doc nguy hiem 81%. R2 "C chi tinh khi A vuot nguong": sach nguy hiem 8/26 (ngau nhien 0/16, canh bao 10/26 = bang khi khong co C), doc nguy hiem 80,5%. R1 "B+C khong A -> toi da caution/warning": sach nguy hiem 8/26, canh bao van 14/26. Khong co C: doc nguy hiem chi 46%. => R2 giu loi ich cua C (A+C xac nhan) va bo tang bao nham do B+C. Han che: mau nho, B doc gia lap, luat chon tren cung du lieu (co the qua khop). Cho nguoi dung quyet dinh truoc khi sua scanner/family_arbiter.py.

- (22/12 khuya) QUYET DINH: giu main cua Lam (2546a6f, danger_requires_a), KHONG day B2 (c_requires_a, nhanh local b2-c-chi-khi-a-vuot a92f9ea, chua push; co the xoa). Ly do: B2 mat canh bao B+C khi A bo sot, chua do duoc; luat Lam chay tren 1066 mau. Chay lai ty le qua tong hop da sua loi %: mau doc 567 (tung_mau_ket_qua.csv): safe 2,8% -> 1,1%; >=warning 98,4%; danger 59,6%. Rieng 105 mau doc KHONG nam trong OOF (model chua hoc): safe 5,7% (6/105), >=caution 94,3%, >=warning 91,4%, danger 53,3% -> bo sot that nam khoang 1-6%, KHONG phai 2,3% (con so cu do tren OOF 216 mau). Play 132 app: danger 9,8% (9/121 khong C; 4/11 co C). Nho: mau nho, A/B/C tu nhieu dot.
