# Dữ liệu, nhãn và kết quả đã lưu

**23/11 binary_v1:** dataset/processed/binary_v1/static_features71.csv và73.csv,
1.883 SHA riêng =1.507 Adware+156 Banking+220 Benign theo nguồn. Banking archive
C:\Users\An\Downloads\Banking.tar.gz đã full CRC/hash; 156 chỉ là tập con qua
quality gate của 200 candidate chọn, không phải toàn 2.468 candidate. 200 Benign
mới tải/extract pass. Group audit reports/local/binary_dataset_audit_v1/ có 1.665 nhóm; plan/OOF ở
reports/local/binary_experiment_v1/; model riêng models/experiments/binary_v1/.
Test 378=301 Adware+33 Banking+44 Benign: threshold OOF0,994061 TP324/FP0/TN44/FN10;
baseline0,5 TP334/FP0/TN44/FN0. FPR0/44 CI95%0–8,03%, chưa là bằng chứng 5 tầng.
Readbackreceipt reports/local/binary_experiment_verification_v1.json. Không
đổi dataset/mô hình cũ/nhãn freeze T2/3; nhãn nguồn chưa được phán quyết độc lập.
SMS/Riskware thiếu; các trạng thái bắt buộc 5 class bên dưới là lịch sử.

**Cập nhật mới nhất 23/11:** full archive CRC và 1.514 SHA/size đạt; batch 1.507 pass,
3 needs_review/4 I/O error/0 timeout. CSV Adware 73/71 ở dataset/processed/;
20 F-Droid với nhãn Benign theo nguồn trích xuất pass ở fdroid_candidates/.
CSV gộp 1.527 SHA riêng: static_features_candidates73.csv/candidates71.csv.
Audit 1.360 nhóm package/vector/root DEX, thiếu Banking/SMS/Riskware, chưa split/train.
Model giữ nguyên, read-back đạt. Quy trình docs/DATA_PIPELINE_20261123.md, kết quả
reports/local/DATA_RUN_20261123.md; các ghi nhận chưa kiểm archive dưới là lịch sử.
samples/real_adware_review_v1: 7 APK review SDK độc lập, 49 ô gồm 8 Có/41 unknown/0 Không,
T3 dương sơ bộ A0001/A0251; freeze trước detector, một reviewer/chưa review thứ hai.

Snapshot đường dẫn: 21/11/2026. Đường dẫn tương đối tính từ repo
`D:\DoAn\DACS+DACN\Malware\android-malware-detection\android-malware-detection`. Chỉ đọc đúng bộ cần làm; không liệt kê/quét mọi APK.

**Đã đọc manifest 23/11:** `D:\DACN\Dataset_Analysis\adware_manifest.csv` có
1.515 dòng, 1.514 APK_CANDIDATE và A1512 UNKNOWN (.sh, 271 byte). Không thiếu
trường, trùng SHA/ID/path, sai định dạng SHA hoặc lệch prefix tên file trong CSV.
Tất cả nhãn nguồn là Adware; đây chưa là xác minh malware hay nhãn kỹ thuật.
Không đọc lại archive trong lượt kiểm CSV này. Báo cáo local:
`reports/local/adware_manifest_audit_20261123.json`. Mục “chưa tìm thấy manifest”
bên dưới là mốc trước khi người dùng cung cấp đường dẫn ASCII này.

## Bản đồ dữ liệu

| Nội dung | Đường dẫn | Trạng thái |
|---|---|---|
| 50 DroidBench gốc | `..\samples\` = `D:\ĐACN\DACN_C02\samples (đường dẫn cũ, không còn tồn tại 12/2026)` | Ngoài repo; đã có APK, nhãn và bằng chứng |
| Nhãn DroidBench | `..\samples\labels.xlsx`, `labels.json`, `labels.csv` | Chốt trước detector; dùng JSON cho công cụ |
| Bằng chứng DroidBench | `..\samples\source\`, `evidence\`, `source_index.json` | 90 file Java, SDK dexdump, review từng mẫu |
| Baseline 2.0.0 | `..\samples\results.csv`, `metrics.json`, `reports\` | Giữ nguyên; không ghi đè bằng kết quả 2.2.0 |
| DroidBench chạy lại 2.2.0 | `reports/benchmark_frozen_v2_2/` | Có evaluation, metadata và báo cáo từng APK |
| Bộ hỗn hợp 35 DroidBench + 15 F-Droid | `reports/benchmark_mixed_v2_2/` | Báo cáo/nhãn đầu vào đã lưu; không coi độc lập với bộ DroidBench |
| 24 APK tổng hợp | `samples/synthetic_v1/apks/` | `SYN01.apk.disabled` đến `SYN24.apk.disabled`; `.idsig` chỉ là sidecar |
| Nguồn và nhãn tổng hợp | `samples/synthetic_v1/source/`, `evidence/`, `labels.json`, `labels_frozen.json`, `design_contract.json`, `build_log.json`, `toolchain.json` | Freeze 310 tệp; không sửa để khớp output |
| Kết quả tổng hợp | `reports/synthetic_v1_detector_v2_2/`, `reports/synthetic_integration_20261111/` | Mỗi lượt giữ thư mục riêng |
| APKPure phân tích thực | `reports/local/apkpure_layers.json` | Đã cập nhật 2.2.0; bản cũ ở `reports/local/archive/` |
| APK upload web | `scans/apk/` | Dữ liệu người dùng upload, không phải nhãn chuẩn |
| Tải thử F-Droid | `dataset/raw_apk/source_probe_fdroid/` | RPN `com.ath0.rpn_18.apk`, 169.260 byte, có download_receipt.json; chưa review kỹ thuật |
| Gói CIC mới thấy | `..\MalDroid-2020\APK\Adware.tar.gz` | 1.975.926.745 byte; chưa xác minh tải đủ/CRC/archive |
| Mật khẩu gói CIC | `..\MalDroid-2020\APK\unzip password` | Có file; không chép nội dung vào docs hoặc Git |

`..\APK\APKPure_v3.19.80.apk` là phiên bản khác APKPure 3.20.6504 dùng trong
smoke test. Không dùng lẫn kết quả/SHA. File `..\APK\stupid.apk` được quan sát
có 0 byte; không đưa vào tập APK hợp lệ nếu chưa được thay bằng dữ liệu thật.

## Quy trình tạo nhãn độc lập

1. Tải mẫu và ghi URL/nguồn/phiên bản; tính SHA-256, loại trùng, kiểm cấu trúc.
2. Chốt tiêu chí và phạm vi review (lớp ứng dụng hay toàn APK/file payload).
3. Review mã nguồn/SDK dexdump hoặc JADX độc lập với scanner. Ghi lớp, hàm,
   chữ ký, API, offset/line và lý do; giữ unknown nếu chưa đủ chứng cứ.
4. Chốt hash nhãn và bằng chứng rồi mới chạy detector.
5. Báo TP/TN/FP/FN, Precision/Recall/F1, coverage và mẫu không đánh giá được.

Một người đã thực hiện lượt review hiện có; chưa có review mù người thứ hai.
Nguồn và APK cùng commit không tự chứng minh source-to-APK build tái lập.
DroidBench S019 có `AnonymousClass1`/`AnnonymousClass1`; S033 có `Button5`/`Button1`:
đã đối chiếu bytecode và ghi phạm vi lớp thật. S049 có chú thích số leak mâu thuẫn
mô tả; không dùng chú thích đó thay cho nhãn kỹ thuật.

## Các chỉ số phải đọc đúng bối cảnh

| Lượt đo | Kết quả quan trọng | Giới hạn |
|---|---|---|
| 50 DroidBench, detector 2.0.0 | Reflection TP=11, FN=3, F1=0,88; dynamic TP=3, FN=0 | Ba FN dùng Class.newInstance; nhãn có trước detector |
| 50 DroidBench, detector 2.2.0 | Reflection TP=14/TN=36; dynamic TP=3/TN=47, F1=1 trên endpoint tương ứng | Đã sửa API theo bộ này nên là development/regression, không held-out |
| 50 DroidBench, Tầng 3 | TP=0/TN=50, Recall/F1=null | Không có gold dương theo nguồn + mạng IP cùng hàm |
| 50 hỗn hợp | Số mẫu đánh giá dynamic=16, reflection=48, chuỗi=2, payload=46, native=18, tên ngắn=1, Tầng 3=13 | Unknown/phạm vi khác nhau; các mẫu Tầng 3 được chấm đều âm; không dùng F1=1 trên ít mẫu để khẳng định tổng quát |
| 24 tổng hợp, 2.2.0 | Tầng 3 TP=4/TN=20/FP=0/FN=0; sáu kỹ thuật đều đạt hợp đồng fixture | Chỉ nghiệm thu chức năng tổng hợp; không phải hiệu quả trên malware thực |

Các bộ có mẫu trùng/chồng lặp. Không cộng thành 100/124 mẫu độc lập. Chấm riêng
khả năng phát hiện kỹ thuật và benign/malware. Ứng dụng lành vẫn có reflection,
crypto hoặc truyền dữ liệu nhạy cảm hợp lệ. API SMS gửi tin không là sink IP.

Ngưỡng tổng Tầng 2 >=15 không thay thế chấm từng kỹ thuật; mẫu có điểm 3–7,5
vẫn có thể có bằng chứng đúng. Partial/unavailable/truncated không âm thầm
trở thành dự đoán âm trong evaluator.

## XGBoost/OOF và tái lập

Đối chiếu mã ngày 23/11: extractor `scanner/static_features.py` sinh **73 đặc
trưng** và metadata. `train_static_model.py` loại `min_sdk`, `target_sdk` để
model dùng **71 cột**; đã xác minh thứ tự khớp models/static_feature_schema.json.
CSV train vẫn cần đủ FEATURE_SCHEMA 73 cột theo loader hiện tại. Builder
`build_static_dataset.py` chỉ tìm file .apk theo thư mục, chưa nhận manifest/archive.

Người dùng báo kiểm kê Adware có 1.515 mục/1.514 ứng viên APK/1 .sh và không
SHA trùng; chưa tìm thấy bản adware_manifest.csv trong workspace để tự xác minh.
Đây là cập nhật do người dùng cung cấp, không phải kết quả kiểm kê chạy trong
phiên này. Không tự nâng ứng viên APK thành mẫu nhãn kỹ thuật đã được xác nhận.

- `models/static_model.pkl`, `static_label_encoder.pkl`, `static_feature_schema.json`
  có tại máy; schema được kiểm tra có **71 phần tử**.
- Báo cáo lưu: `reports/oof_scores.txt`, `ablation.csv`, `ablation_notes.txt`,
  `stacking_l1.txt`, `oof_permute*.txt`, `stacking_permute.txt`.
- `docs/tang5_so_lieu.md` mô tả 139 mẫu OOF (Benign 70, độc 69), accuracy 5 lớp
  khoảng 0,835 và accuracy nhị phân khoảng 0,957. Hai con số đo hai mục tiêu khác
  nhau, không được thay thế nhau hoặc gọi là kết quả mới chạy tại máy này.
- File nguồn `dataset/processed/static_features.csv`, `oof_layer1.csv`,
  `family_b_scores.csv` chưa có trong checkout. Không tự tái tạo “bằng” các con
  số báo cáo. Dữ liệu train, split, seed, môi trường và nguồn APK cần phục hồi.

## Nguồn tải đã trao đổi

- [DroidBench](https://github.com/secure-software-engineering/DroidBench): có
  source và APK; 50 mẫu được tải từ commit
  `a57fa6f42f278591695672f1aa8b37c275139370`.
- [F-Droid](https://f-droid.org/en/packages/): đã tải thử thành công mẫu nhỏ.
  Chọn dữ liệu đại diện, không mặc định mọi kỹ thuật trong app là âm.
- [CICAndMal2017](https://www.unb.ca/cic/datasets/andmal2017.html),
  [CICMalDroid2020](https://www.unb.ca/cic/datasets/maldroid-2020.html),
  [CCCS-CIC-AndMal2020](https://www.unb.ca/cic/datasets/andmal2020.html): ba bộ
  riêng; CSV đặc trưng mạng/động không ghép trực tiếp vào schema tĩnh 71 cột.
- Cổng `cicresearch.ca/.../browse.php` từng trả 403 `Registration required` từ
  phiên tải độc lập; tab trình duyệt người dùng mở được. Tham số `t`/`p=APKs`
  không thay thế phiên đăng ký. Không yêu cầu người dùng gửi cookie hay mật khẩu.
- Dòng `Server error` trong form CIC từng bị hiểu nhầm là lỗi máy chủ; kiểm HTML
  sau đó thấy đây là phần thông báo bị ẩn và đã đính chính.
- “Insecure download blocked” là cảnh báo đường truyền; “Something went wrong”
  chỉ báo gián đoạn, chưa xác định nguyên nhân. Không tự suy ra máy đã nhiễm.
- [Drebin](https://drebin.mlsec.org/): cần xin truy cập nghiên cứu.
  [AndroZoo](https://androzoo.uni.lu/access): cần API key riêng, không chỉ chứa
  malware. [MalwareBazaar](https://bazaar.abuse.ch/api/): cần Auth-Key. Trong lần
  kiểm tra trước chưa có hai key ở cấu hình dự án; không in secret để kiểm tra.

Đây là hồ sơ truy cập đã quan sát trong phiên trước, không cam kết website hoặc
điều kiện cấp quyền vẫn giống ở lần dùng sau. Chỉ kiểm tra lại nguồn đang cần.

## Cập nhật 18/12/2026
- Bộ Tầng 1 hiện hành: 4554 mẫu, 3699 nhóm chống rò rỉ, OOF 3578 mẫu (`dataset/processed/*dexmoi_20261216*`, nhận từ Lâm 18/12).
- 28/43 app Google Play tải 11/12 đã nằm trong tập train của Lâm: không dùng làm kiểm tra độc lập; chỉ app Play mới tải 18/12 là độc lập.
- Đo báo nhầm trên 220 app F-Droid (169 app không trùng tập Lâm): họ A vượt ngưỡng yếu 3,2%, họ B 3,2%, hai họ cùng vượt 1 app.
  `reports/local/sach_20261218/` (không commit). App Google Play lớn quá hạn 180 giây nên chưa đo được.
- Ngưỡng B tính từ 220 app sạch với điểm B đầy đủ: yếu 0,2168, mạnh 0,3078 (thấp hơn ngưỡng đang dùng 0,2329/0,3646), chưa đổi.
- Thiếu: nhóm 2 từ Lâm, đo Tầng 2 luật 2.5.0 trên 380 APK, mẫu dương Tầng 3 thật, thêm mẫu Riskware/Ransomware/Adware.
