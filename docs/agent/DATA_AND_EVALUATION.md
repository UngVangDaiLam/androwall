# Dữ liệu, nhãn và kết quả đã lưu

Snapshot đường dẫn: 21/11/2026. Đường dẫn tương đối tính từ repo
`D:\ĐACN\DACN_C02\DACN`. Chỉ đọc đúng bộ cần làm; không liệt kê/quét mọi APK.

## Bản đồ dữ liệu

| Nội dung | Đường dẫn | Trạng thái |
|---|---|---|
| 50 DroidBench gốc | `..\samples\` = `D:\ĐACN\DACN_C02\samples` | Ngoài repo; đã có APK, nhãn và bằng chứng |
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
