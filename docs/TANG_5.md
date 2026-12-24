# Tầng 5 — Bộ trọng tài xác nhận chéo theo họ bằng chứng

Cập nhật: 11/11/2026; ngưỡng hiệu chỉnh và số thật bổ sung 10/12/2026. Người làm: Lâm. Dựng trên nhánh `gop-an-20261111` (commit `c628aef`).

## 0. Quan hệ với phần Tầng 5 đã có

- `scanner/meta_arbiter.py` (`arbitrate`, `arbitrate_from_results`): **bỏ phiếu có trọng số**, đang là
  khối "Tầng 5 — Kết luận tổng hợp" trên web (`result['tang5']`). Số liệu thật của nó ở
  `docs/tang5_so_lieu.md` (n = 139, Benign 70). **Không bị sửa.**
- Tài liệu này mô tả phần **thêm vào**: trọng tài xác nhận chéo theo họ (phương pháp chính của đề
  cương), xuất ở `result['arbiter']` và hiện thành một khối riêng ngay dưới khối trên. `result['verdict']`
  (`combine_verdict`) giữ nguyên. Khối nào là kết luận chính trên giao diện: nhóm chưa chốt.
- Trong `scanner/eval_fusion.py`, dòng "Bỏ phiếu có trọng số (baseline)" dùng trọng số
  A 0,45 / B 0,10 trên điểm họ; nó **không** phải `meta_arbiter.arbitrate` (dùng `rule_score`, L2 = 0).
  Số của `meta_arbiter` lấy từ `scanner/evaluate_ablation.py`.

## 1. Ý tưởng

Không cộng điểm thô giữa các tầng. Bằng chứng được gom thành **ba họ độc lập**, mỗi họ cho một
điểm trong [0, 1]:

| Họ | Nguồn | Điểm |
|---|---|---|
| A — Cấu trúc tĩnh | Tầng 1 | `1 − P(Benign)` của mô hình |
| B — Hành vi trong mã | Tầng 2 + Tầng 3 | Gộp theo `capability` (mỗi năng lực tính một lần), noisy-OR có trần (`family_scores.py`) |
| C — Hành vi động | Tầng 4 | Chưa có; hợp đồng: `{"score": 0..1, "evidence": [{"capability": ...}], "partial": bool}` |

Luật kết luận (`family_arbiter.decide_level`):

| Tình huống | Mức | Hành động đề nghị |
|---|---|---|
| ≥ 2 họ cùng vượt ngưỡng | Nguy hiểm | Gỡ / thu hồi quyền (người dùng xác nhận) |
| 1 họ vượt ngưỡng mạnh | Đáng ngờ | Đưa sang Tầng 4 |
| 1 họ vượt ngưỡng yếu | Cần lưu ý | Theo dõi, xem lại quyền |
| Không họ nào vượt, A và B đầy đủ | An toàn | Không |
| Không họ nào vượt, A/B vắng mặt hoặc bị cắt | Chưa đủ bằng chứng | Phân tích lại / Tầng 4 |

Quy tắc an toàn: họ vắng mặt **không** được tính là sạch; điểm họ B bị cắt (Tầng 2 chỉ giữ 100
bằng chứng) được dùng như **cận dưới**; APK bị làm méo manifest/zip không bao giờ ra An toàn.

## 2. Ngưỡng

- Mặc định (đề xuất, chỉ dùng khi thiếu file ngưỡng): A 0,60 / 0,85; B 0,50 / 0,75; C 0,50 / 0,75.
- **Đã hiệu chỉnh (10/12/2026, tái lập đúng bản 11/11)** trên 70 mẫu sạch F-Droid, ghi ở
  `models/arbiter_thresholds.json`:

  | Họ | Ngưỡng yếu (≤ 5% sạch vượt) | Ngưỡng mạnh (≤ 1%) | Báo động giả trong mẫu | Phát hiện trong mẫu (chỉ tham khảo) |
  |---|---|---|---|---|
  | A | 0,3651 (KTC95% 0,293–0,796) | 0,7958 (0,336–0,796) | 3/70 · 0/70 | 97,1% · 89,9% |
  | B | 0,1925 (0,161–0,256) | 0,2559 (0,170–0,256) | 3/70 · 0/70 | 34,8% · 30,4% |
  | C | 0,50 (đề xuất) | 0,75 (đề xuất) | chưa có mẫu | — |

  70 mẫu sạch quá ít cho mức 1%: ngưỡng mạnh nằm ngay trên điểm sạch cao nhất, khoảng tin cậy rất
  rộng. Đây là ngưỡng dùng khi chạy; số đánh giá ở mục 4a dùng ngưỡng chọn lại trên từng fold train.
- Hiệu chỉnh: `scanner/calibrate_arbiter.py` chọn ngưỡng **chỉ từ điểm của mẫu sạch**: ngưỡng yếu
  là ngưỡng nhỏ nhất để không quá 5% mẫu sạch vượt, ngưỡng mạnh 1%. Ghi
  `models/arbiter_thresholds.json`; trọng tài tự đọc file này, giao diện ghi rõ đã hiệu chỉnh
  trên bao nhiêu mẫu sạch và nguồn nào.
- Họ không đủ mẫu sạch có điểm (hiện là họ C) không được ghi, vẫn dùng giá trị đề xuất.

## 3. Ngữ cảnh cài đặt

`family_arbiter.build_context(deep, device)` → điều chỉnh điểm mỗi họ có mặt, tổng bị chặn trong
[−0,15; +0,10]:

| Yếu tố | Điều chỉnh | Nguồn |
|---|---|---|
| Cài từ kho tin cậy | −0,05 | Thiết bị (ADB) — chưa nối |
| Chữ ký nhà phát triển đã biết | −0,10 | `models/known_signers.json` (đang rỗng) |
| Đã dùng ≥ 90 ngày | −0,05 | Thiết bị (ADB) — chưa nối |
| Khai báo dịch vụ trợ năng | +0,05 | Manifest |
| Khai báo quản trị thiết bị | +0,05 | Manifest |

Thông tin không có = "chưa biết", không điều chỉnh. APK bị làm méo không được giảm điểm.
Các hệ số là đề xuất. Lưu ý: Tầng 1 cũng có đặc trưng quyền trợ năng/quản trị, nên phần tăng điểm
có thể trùng một phần với họ A — đã giới hạn ở mức nhỏ, cần nêu trong báo cáo.

## 4. Thí nghiệm

Chạy theo thứ tự (PowerShell, ở gốc repo):

```powershell
.\venv\Scripts\python.exe scanner\oof_scores.py                 # điểm họ A (out-of-fold)
.\venv\Scripts\python.exe scanner\score_family_b.py             # điểm họ B (có cache)
.\venv\Scripts\python.exe scanner\calibrate_arbiter.py          # xem ngưỡng; thêm --write để ghi
.\venv\Scripts\python.exe scanner\eval_fusion.py                # CV nhóm, 5 lần lặp
.\venv\Scripts\python.exe scanner\eval_fusion.py --split family # giữ riêng từng lớp mã độc
.\venv\Scripts\python.exe scanner\eval_fusion.py --split time   # cần cột ngay trong malware_manifest.csv
.\venv\Scripts\python.exe scanner\eval_fusion.py --permute      # kiểm tra rò rỉ: mô hình học phải về AUC ~ 0,5
```

Hiệu chỉnh họ C (khi đã chạy Tầng 4 hàng loạt bằng `scripts\layer4_batch.py`):

```powershell
# Chạy Tầng 4 trên các APK CÓ TRONG oof_layer1.csv: tối thiểu 20 app sạch + một số mẫu độc
.\venv\Scripts\python.exe scripts\layer4_batch.py --apk-dir dataset\l4_batch --out reports\local\l4_batch_<ngay> --drivers monkey --frida on --run
# Gộp mỗi mẫu thành một điểm họ C (xem trước; --write để ghi dataset\processed\family_c_scores.csv)
.\venv\Scripts\python.exe scripts\layer4_to_family_c.py reports\local\l4_batch_<ngay>
.\venv\Scripts\python.exe scripts\layer4_to_family_c.py reports\local\l4_batch_<ngay> --write
# Sau đó chạy lại calibrate_arbiter.py --write và eval_fusion.py như trên
```

`layer4_to_family_c.py` chỉ lấy **một** cấu hình cho mỗi mẫu, mặc định giống web (`monkey`, Frida
bật). Nếu VM 100 đặt `LAYER4_DRIVER`/`LAYER4_FRIDA` khác thì truyền `--driver`/`--frida` cho khớp,
vì ngưỡng phải hiệu chỉnh đúng trên cấu hình người dùng gặp. Lượt không dùng được → họ C vắng mặt
(không coi là sạch). Script in số mẫu sạch khớp với `oof_layer1.csv` và cảnh báo khi dưới 20.
Đã thử đầu-cuối bằng điểm giả lập (không ghi vào dữ liệu thật): hiệu chỉnh nhận họ C, bảng so sánh
có thêm dòng "bỏ họ C", VÀ và bỏ phiếu đa số tách nhau khi có ba họ.

`score_family_b.py` phải chạy lại một lần sau bản cập nhật này để có cột `observed_score_b`
(dùng cache nên nhanh); nếu không, các mẫu bị cắt bằng chứng sẽ bị coi là thiếu họ B.

`eval_fusion.py` ghi vào `reports\layer5\`:

- `fusion_report_<split>.md`, `fusion_metrics_<split>.csv`: Accuracy, Precision, Recall, F1,
  tỉ lệ báo động giả, AUC cho: từng tầng đơn lẻ, HOẶC, VÀ, bỏ phiếu đa số, cộng điểm có giới hạn
  theo họ, bỏ phiếu có trọng số (`meta_arbiter`, baseline), xác nhận chéo theo họ (3 điểm cắt),
  ablation bỏ từng họ, Logistic Regression và LightGBM học trên điểm các họ.
- `levels_by_label.csv`: phân bố 4 mức theo lớp.
- `error_correlation.json`: hai họ A, B báo/sai trên cùng mẫu hay khác mẫu (phi, Yule Q).
- `fusion_per_heldout_class.csv`: recall trên lớp mã độc bị giữ riêng.

Chống ảo tưởng: ngưỡng và mô hình học chỉ chọn trên fold train; chia fold theo nhóm package;
điểm họ A là out-of-fold; luôn in số mẫu thật từng lớp.

## 4a. Kết quả thật (10/12/2026, n = 139)

Dữ liệu: 139 APK (Benign 70 F-Droid; Adware 15, Banking 19, Riskware 22, SMS 13), 136 nhóm package;
điểm họ A là out-of-fold của Tầng 1 (`dataset/processed/oof_layer1.csv`), họ B từ
`family_b_scores.csv` (59 mẫu bị cắt bằng chứng, dùng làm cận dưới); họ C: 0 mẫu. CV nhóm 5 fold
× 5 lần lặp, ngưỡng chọn trên fold train (mục tiêu báo động giả 5% / 1%), đo trên fold test.
Số TP/FP/FN/TN là trung bình mỗi lần lặp. Chạy lại `eval_fusion.py` ngày 10/12 cho kết quả
giống hệt bản 11/11.

| Cách kết hợp | Accuracy | Precision | Recall | F1 | Báo động giả | AUC | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|---|---|
| Tầng 1 đơn lẻ (họ A) | 0,945 | 0,961 | 0,928 | 0,944 | 3,7% | 0,997 | 64,0 | 2,6 | 5,0 | 67,4 |
| Tầng 2+3 đơn lẻ (họ B) | 0,650 | 0,893 | 0,336 | 0,488 | 4,0% | 0,732 | 23,2 | 2,8 | 45,8 | 67,2 |
| **HOẶC** (một họ vượt ngưỡng yếu) | 0,931 | 0,923 | 0,939 | 0,931 | 7,7% | — | 64,8 | 5,4 | 4,2 | 64,6 |
| **VÀ** (cả hai họ vượt) | 0,665 | 1,000 | 0,325 | 0,490 | 0,0% | — | 22,4 | 0,0 | 46,6 | 70,0 |
| **Bỏ phiếu đa số** | 0,665 | 1,000 | 0,325 | 0,490 | 0,0% | — | 22,4 | 0,0 | 46,6 | 70,0 |
| Cộng điểm có giới hạn theo họ | 0,820 | 0,955 | 0,670 | 0,787 | 3,1% | 0,983 | 46,2 | 2,2 | 22,8 | 67,8 |
| Bỏ phiếu có trọng số A 0,45/B 0,10 (baseline) | 0,950 | 0,970 | 0,928 | 0,948 | 2,9% | 0,997 | 64,0 | 2,0 | 5,0 | 68,0 |
| **Xác nhận chéo**: chỉ Nguy hiểm | 0,665 | 1,000 | 0,325 | 0,490 | 0,0% | — | 22,4 | 0,0 | 46,6 | 70,0 |
| **Xác nhận chéo**: từ Đáng ngờ | 0,937 | 0,955 | 0,916 | 0,935 | 4,3% | 0,953 | 63,2 | 3,0 | 5,8 | 67,0 |
| **Xác nhận chéo**: từ Cần lưu ý | 0,931 | 0,923 | 0,939 | 0,931 | 7,7% | — | 64,8 | 5,4 | 4,2 | 64,6 |
| Xác nhận chéo từ Đáng ngờ, bỏ họ A | 0,647 | 0,925 | 0,316 | 0,471 | 2,6% | — | 21,8 | 1,8 | 47,2 | 68,2 |
| Xác nhận chéo từ Đáng ngờ, bỏ họ B | 0,942 | 0,981 | 0,901 | 0,940 | 1,7% | — | 62,2 | 1,2 | 6,8 | 68,8 |
| Logistic Regression học trên điểm họ | 0,957 | 0,970 | 0,942 | 0,956 | 2,9% | 0,996 | 65,0 | 2,0 | 4,0 | 68,0 |
| LightGBM học trên điểm họ | 0,941 | 0,939 | 0,942 | 0,941 | 6,0% | 0,983 | 65,0 | 4,2 | 4,0 | 65,8 |

Đọc bảng:

- Với hai họ, VÀ = bỏ phiếu đa số = "Nguy hiểm" (cần ≥ 2 họ đồng ý) và HOẶC = "từ Cần lưu ý";
  các dòng trùng số là đúng về định nghĩa, không phải lỗi. Khác biệt sẽ chỉ xuất hiện khi có họ C.
- Họ B yếu (recall 0,34) nên mọi cách đòi B xác nhận (VÀ, đa số, Nguy hiểm) mất 2/3 mã độc.
  Bỏ họ B thì xác nhận chéo có báo động giả thấp nhất (1,7%) — **trên dữ liệu này họ B chưa đóng
  góp**, chỉ thêm báo động giả.
- Hai họ sai gần như độc lập (phi = 0,012; Yule Q = 0,05; cả hai cùng sai 3/139 mẫu), nên xác nhận
  chéo có cơ sở về nguyên tắc, nhưng cần họ thứ hai mạnh hơn (hoặc họ C) mới có lợi thật.
- Phân bố mức (lần lặp đầu): 22/70 mẫu sạch ra "Chưa đủ bằng chứng" do họ B bị cắt, không có mẫu
  sạch nào ra Nguy hiểm.

Kiểm tra bổ sung (cùng ngày):

- Xáo trộn nhãn (`--permute`): Logistic AUC 0,482, LightGBM 0,557 → không thấy rò rỉ.
- Giữ riêng từng lớp mã độc (`--split family`): recall xác nhận chéo từ Đáng ngờ trên lớp chưa thấy
  — Adware 1,000; Banking 0,737; Riskware 1,000; SMS 0,923 (Tầng 1 đơn lẻ: 0,933 / 0,842 / 1,000 / 1,000).

Giới hạn: 139 mẫu, 5 lớp cũ, sạch chỉ F-Droid, nhãn theo nguồn. Số này minh họa phương pháp, cần
chạy lại khi có model 9 lớp và tập sạch Google Play/AndroZoo (≥ 100 mẫu sạch để ngưỡng 1% có nghĩa).

## 4b. Cập nhật 11/12/2026: model Tầng 1 9 lớp và Tầng 4 hàng loạt

**Họ A hiệu chỉnh lại** theo OOF của model 9 lớp (`dataset/processed/oof_layer1_8nhom.csv`: sạch 1229,
độc 2302). Ngưỡng ghi vào `models/arbiter_thresholds.json` (bản cũ: `.bak-20261211`):

| Họ | Ngưỡng yếu | Ngưỡng mạnh | Mẫu sạch | Ghi chú |
|---|---|---|---|---|
| A | 0,3056 (KTC95% 0,202–0,478) | 0,8791 (0,797–0,956) | 1229 | trước: 0,3651 / 0,7958 trên 70 sạch |
| B | 0,1925 | 0,2560 | 70 | hiệu chỉnh trên bảng 11/11 — họ B không phụ thuộc model Tầng 1; bảng mới chỉ còn 55 sạch có điểm B |
| C | 0,2501 | 0,2501 | 23 | 23 app sạch chạy Tầng 4, **chưa có mẫu độc**; yếu = mạnh vì điểm sạch tối đa 0,25 |

**Sửa lỗi làm tròn ngưỡng (11/12/2026).** `fusion_common.calibrate` làm tròn ngưỡng bằng `round(.., 4)`.
Ngưỡng chọn "ngay trên điểm sạch cao nhất" (vd 0,25000000000000006) bị làm tròn **xuống** đúng bằng điểm đó,
trong khi trọng tài so sánh `>=`, nên chính mẫu sạch đó bị tính là vượt ngưỡng. Lỗi có từ bản 11/11 (ngưỡng mạnh
B 0,2559 = điểm sạch cao nhất). Nay làm tròn **lên** (`round_up4`, có test); B mạnh thành 0,2560.

**Đánh giá kết hợp** (`eval_fusion.py`, CV nhóm 5 fold × 5 lần, ngưỡng chọn trên fold train):

- Trên toàn bộ 3531 mẫu, họ A đơn lẻ: precision 0,973 / recall 0,975 / FPR 0,050 / AUC 0,995 (sạch 1229, độc 2302).
  Họ B chỉ có điểm ở 107/3531 mẫu nên các dòng kết hợp trên bảng này gần như chỉ phản ánh họ A
  (`reports/layer5_9lop_20261211/`).
- Trên **107 mẫu có cả A và B** (sạch 55; độc 52 gồm Banking 17, Riskware 17, Adware 9, SMS 9 — chỉ 4 nhóm cũ;
  `reports/layer5_9lop_coB_20261211/`):

| Cách kết hợp | Precision | Recall | FPR |
|---|---|---|---|
| Họ A đơn lẻ | 0,960 | 1,000 | 0,040 |
| Họ B đơn lẻ | 0,887 | 0,331 | 0,040 |
| HOẶC | 0,942 | 1,000 | 0,058 |
| VÀ / bỏ phiếu đa số | 0,934 | 0,331 | 0,022 |
| Xác nhận chéo từ "Đáng ngờ" | 0,977 | 0,965 | 0,022 |
| Bỏ phiếu có trọng số (baseline) | 1,000 | 0,962 | 0,000 |

  n quá nhỏ (55 sạch) để phân biệt các cách kết hợp có ý nghĩa thống kê; FPR 0,000 nghĩa là 0/55 trung bình.
  Tương quan lỗi A–B thấp (phi 0,048): khi B sai thì A thường đúng.

**Tầng 4 hàng loạt (họ C), 11/12/2026** — `reports/local/l4_batch_20261211/` (không vào git): 20 app sạch
có trong OOF 9 lớp, Monkey 60 s, Frida bật, chạy qua đúng đường của web trên VM 100.

- Lượt bổ sung `l4_batch_20261211b` (6 app sạch, chọn app có mã x86 hoặc không có mã native): 5/6 dùng được,
  BatteryIndicator `not_launched`; 0/5 có hành vi; 6/6 khôi phục đạt, mạng ra bị chặn 7/7. Tổng họ C: **23 app sạch có điểm**.
- Lượt chính: 18/20 lượt dùng được. Shazam (Google Play) `install_failed` (gói chỉ có mã ARM, BlissOS x86);
  flashdim `not_launched` (app không có màn hình chính). Hai mẫu này coi là vắng họ C, không coi là sạch.
- Khôi phục VM 113 sau **mỗi** lượt: 20/20 đạt cả ba điều kiện (tệp mốc mất, 0 gói sót, mạng ra bị chặn 7/7 đích:
  3 địa chỉ Internet, router <IP_ROUTER_LAN>, Proxmox, NAS, VM 100). Rollback 51–76 s, cả vòng 97–122 s.
- 5/18 app sạch có hành vi (capability trọng số > 0,05), điểm C tối đa 0,25 (`shell_exec` ở app đo pin / quản lý
  tiến trình, `sensitive_data_access`). Không lượt nào nghi né Frida.
- Chưa có mẫu độc nào chạy trên Tầng 4, nên **chưa có số phát hiện của họ C**.

## 4c. Họ B mở rộng lên 302 mẫu, đủ 9 nhóm (11/12/2026)

Tập con chọn ngẫu nhiên có phân tầng từ OOF model 9 lớp (`oof_layer1_8nhom_subsetB.csv`, mỗi mẫu mới một leakage group):
Benign 100; Spyware 30, RAT 30, Dropper 30, Banking 27, Riskware 27, Ransomware 20, Adware 19, SMS 19 (299 package).
Chấm bằng `scanner/score_family_b.py --path-map` (302/302 có điểm; 140 mẫu có điểm B là cận dưới vì phân tích bị cắt).
Đánh giá `eval_fusion.py`, CV nhóm 5 fold × 5 lần lặp, ngưỡng chọn trên fold train (`reports/layer5_9lop_302B_20261211/`):

| Cách | Precision | Recall | FPR | AUC |
|---|---|---|---|---|
| Họ A đơn lẻ | 0,976 | 0,971 | 0,048 | 0,997 |
| Họ B đơn lẻ | 0,954 | 0,476 | 0,046 | 0,779 |
| HOẶC | 0,963 | 0,971 | 0,076 | – |
| Xác nhận chéo từ "Đáng ngờ" | 0,985 | 0,941 | 0,030 | 0,968 |
| Bỏ phiếu có trọng số (baseline) | 1,000 | 0,931 | 0,000 | 0,996 |
| Logistic Regression (học) | 0,994 | 0,942 | 0,012 | 0,997 |

(sạch n=100, độc n=202.) Tương quan lỗi A–B: phi 0,15; cả hai cùng sai 8/302 mẫu.
Họ B một mình bắt kém Ransomware (điểm B tối đa 0,16) và Banking; mạnh ở Dropper, RAT, Spyware.
Nhận xét: kết hợp A+B giảm báo động giả (0,048 → 0,012–0,030) với recall giảm 3–4 điểm; HOẶC tăng báo động giả.
Giới hạn: 100 sạch nên mức FPR 1% chỉ có độ phân giải 0,01; họ C chưa có trên tập này.

**Ngưỡng họ B hiệu chỉnh lại trên bảng này (11/12/2026)** — `calibrate_arbiter.py --oof oof_layer1_8nhom_subsetB.csv
--family-b family_b_scores_9lop.csv`, chỉ ghép phần B vào `models/arbiter_thresholds.json` (A, C giữ nguyên):

| Họ B | Ngưỡng | KTC95% | Báo động giả (sạch n=100) | Phát hiện trên chính tập (độc n=202, chỉ tham khảo) |
|---|---|---|---|---|
| yếu | 0,2329 (trước 0,1925, 70 sạch) | 0,175–0,256 | 0,05 | 0,455 |
| mạnh | 0,3646 (trước 0,2560) | 0,240–0,365 | 0,01 | 0,158 |

Hình: `docs/hinh/tang5_so_sanh_ket_hop.png` (tạo bằng `scripts/make_report_figures.py`).

Lưu ý: 53/100 mẫu sạch có điểm B là **cận dưới** (phân tích bị cắt), nên báo động giả thật có thể cao hơn một chút.
Ngưỡng mạnh bằng đúng điểm sạch cao nhất (0,3646) vì mục 1% trên 100 sạch cho phép đúng 1 mẫu sạch vượt.

## 4d. Họ C trên 20 mẫu độc thật (11/12/2026)

Lần đầu chạy mẫu độc thật trên Tầng 4. 20 mẫu thuộc 8 nhóm, đều x86 và nằm trong OOF Tầng 1
(`reports/local/l4_malware_plan_20261211.csv`). Chạy qua đúng đường web: `layer4_batch.py` → `layer4_gate`
→ `run_sample.py`, cấu hình monkey + Frida, 60 s/lượt, mọi mẫu được coi là "chưa rõ" (không có `--benign`).
Kết quả ở `reports/local/l4_mal_20261211/`.

**An toàn.** Có 21 vòng khôi phục VM 113: 20 vòng sau lượt chạy và 1 vòng trước lượt. Cả 21 vòng đều
`auto_verified`: tệp mốc đã mất, 0 gói sót, mạng ra bị chặn 7/7 đích. Rollback mất 51–90 s; cả vòng khôi phục 97–136 s (trung vị 99 s).

**Trạng thái lượt chạy (n=20):**

| Trạng thái | Số mẫu | Mẫu |
|---|---|---|
| `completed` (có điểm C) | 15 | |
| `hooks_failed` (Frida không nạp được hook, 0 hook) | 2 | RAT `com.brata.rat`, Riskware `ivory.tournament.stroke` |
| `not_launched` (cài được nhưng không lên tiến trình) | 3 | Ransomware `com.XPhantom.id`, SMS `com.datemark.camera.fulleffect`, Spyware `com.example.myapplication` |

5 mẫu không dùng được thì họ C **vắng mặt** (không coi là sạch), đúng như người dùng web sẽ gặp.
Hai mẫu `hooks_failed` khiến Frida treo tới hết thời gian chờ (khoảng 300 s). Có thể mẫu chống Frida
hoặc mã native làm hỏng tiến trình được spawn. Chưa kiểm chứng nguyên nhân.

**Phát hiện theo nhóm**, với ngưỡng C = 0,2501. Ngưỡng này chọn trên 23 app sạch, trước khi có mẫu độc nào:

| Nhóm | n | Có điểm C | Vượt ngưỡng C | Năng lực thấy được ở mẫu vượt |
|---|---|---|---|---|
| Banking | 3 | 3 | 3 | nạp mã lúc chạy, thả payload mã, truy cập dữ liệu nhạy cảm, WebView JS bridge |
| Dropper | 2 | 2 | 1 | nạp mã lúc chạy, dữ liệu nhạy cảm, WebView JS bridge |
| RAT | 3 | 2 | 1 | chạy lệnh shell |
| SMS | 3 | 2 | 1 | dữ liệu nhạy cảm, chạy lệnh shell |
| Spyware | 3 | 2 | 1 | nạp mã lúc chạy, dữ liệu nhạy cảm, WebView JS bridge |
| Adware | 2 | 2 | 0 | (cao nhất 0,214) |
| Ransomware | 2 | 1 | 0 | |
| Riskware | 2 | 1 | 0 | |
| **Tổng** | **20** | **15** | **7** | |

Họ C đơn lẻ phát hiện 7/15 mẫu có điểm, tức 7/20 nếu tính cả mẫu vắng mặt. Trên 23 app sạch thì
0/23 vượt ngưỡng, nhưng con số này **không độc lập** vì ngưỡng được chọn trên chính 23 app đó.
Điểm C của mẫu độc: trung vị 0,214, cao nhất 0,652. Của app sạch: cao nhất 0,250.

**Kết hợp với họ A trên 38 mẫu có điểm C** (sạch 23, độc 15). Điểm A lấy từ OOF, ngưỡng yếu là 0,3056:

| | Sạch (n=23) | Độc (n=15) |
|---|---|---|
| A ≥ ngưỡng yếu | 1 | 14 |
| C ≥ ngưỡng | 0 | 7 |
| A hoặc C | 1 | 14 |
| A và C (hai họ độc lập cùng báo) | 0 | 7 |
| Chỉ C báo, A bỏ sót | 0 | 0 |

Nhận xét:
- Với tập này, họ C **không thêm mẫu nào** mà A bỏ sót. Mẫu Ransomware `ir.kamiyar.kamiyarvirus`
  có A = 0,06 và C = 0, nên cả hai họ đều bỏ sót.
- Giá trị của họ C là **xác nhận chéo**: 7/15 mẫu độc có hai họ độc lập cùng báo, nên đủ điều kiện
  lên "Nguy hiểm".
- Mẫu sạch duy nhất bị A báo nhầm (`com.ammar.sharing`, A = 0,819) có C = 0, nên không được xác nhận.
- Chỉ 3/15 mẫu độc có điểm B, nên chưa đánh giá được ba họ cùng lúc.

`eval_fusion.py` chạy trên toàn bộ 3531 mẫu OOF (`reports/local/eval_fusion_c_20261211/`) không cho
thông tin về C, vì chỉ 38/3531 mẫu có điểm C. Bảng con ở trên mới là kết quả cần báo cáo. Không chạy
CV riêng cho C: mỗi fold train chỉ còn khoảng 18 mẫu sạch, dưới mức tối thiểu 20 để hiệu chỉnh ngưỡng.
Ngưỡng C giữ nguyên, vì ngưỡng chỉ chọn trên mẫu sạch và số mẫu sạch không đổi.

Giới hạn: n rất nhỏ (2–3 mẫu mỗi nhóm), nên tỉ lệ phát hiện theo nhóm chỉ mang tính minh họa.
Mỗi mẫu chạy một lượt, 60 s, Monkey ngẫu nhiên, một seed. Hành vi cần tương tác thật hoặc chờ lâu
(máy chủ C2, hẹn giờ) không quan sát được.

## 4e. Báo động giả trên 99 app sạch Google Play (12/12/2026)

**Mục đích:** kiểm tra ngưỡng A/B (chọn trên tập sạch cũ, chủ yếu F-Droid) trên app thương mại lớn **chưa từng dùng
để train hay hiệu chỉnh**. Đây là tập kiểm tra độc lập: không app nào trùng package với tập OOF của Tầng 1.

**Dữ liệu:** 100 app tải từ Google Play bằng apkeep (hồ sơ thiết bị Pixel 9a), 13 thể loại; nhãn "sạch" theo nguồn,
chưa tra VirusTotal. Kích thước trung vị 108 MB/app. 1 app hỏng file (`tasks`) → còn **99 app có điểm A và B**.
Chỉ phân tích tĩnh APK chính (base); file split không phân tích. Không có mẫu độc trong thí nghiệm này,
nên **chỉ báo tỉ lệ báo động giả**, không báo Recall/F1.

| Họ | Ngưỡng | Vượt (n = 99 sạch) | Tỉ lệ | Mục tiêu khi hiệu chỉnh |
|---|---|---|---|---|
| A yếu | 0,3056 | 12 | 12,1% | 5% |
| A mạnh | 0,8791 | 3 | 3,0% | 1% |
| B yếu | 0,2329 | 50 | 50,5% | 5% |
| B mạnh | 0,3646 | 15 | 15,2% | 1% |
| A yếu **hoặc** B yếu | | 56 | 56,6% | |
| A yếu **và** B yếu | | 6 | 6,1% | |
| A mạnh **và** B mạnh | | 0 | 0% | |

- **Họ A:** trung vị A = 0,0097; Tầng 1 đoán 91/99 là Benign, 8 app bị đoán là mã độc (SMS 6, Riskware 1, Spyware 1),
  ví dụ Facebook Lite (A = 0,998), Khan Academy (0,979), TikTok Lite (0,986). Tỉ lệ báo nhầm gấp khoảng 2,4 lần
  mục tiêu (nguyên nhân: xem SHAP bên dưới).
- **Vì sao A báo nhầm (SHAP, 12 app vượt ngưỡng yếu; `reports/local/dem_20261211/SHAP_GPLAY.md`):**
  - `num_providers` (số content provider): app Play có 5–18 (Firebase, WorkManager...), trong khi trong tập train chỉ 3,8% app
    sạch có ≥ 5 nhưng khoảng 20% mẫu SMS/Adware/RAT/Riskware có → app thương mại bị kéo về lớp **SMS** (6/8 app bị đoán sai).
  - `file_size_kb`: app Play 18–165 MB, trung vị app sạch trong train 6,6 MB → mô hình phải ngoại suy ngoài vùng dữ liệu.
  - `perm__REQUEST_INSTALL_PACKAGES = 0` đẩy về lớp SMS (lớp SMS gần như không có quyền này: 1,2%), tức là đặc trưng
    phân biệt giữa các nhóm mã độc, không phải bằng chứng độc.
  - Facebook Lite bị đoán Spyware do xin `READ_CALENDAR`, `READ_CALL_LOG`, vị trí, 73 quyền (trung vị sạch 5).
  → Nguyên nhân chính là **lệch phân bố** giữa app sạch trong train (nhỏ, ít thành phần) và app thương mại lớn.
- **Họ B:** 97/99 app ở trạng thái `partial` (app quá lớn, phân tích bị cắt; điểm là cận dưới, xử lý giống bảng 302 mẫu).
  Hầu hết app lớn đều có `reflection_use`, `encoded_payload_hint`, `native_code_loading`, `crypto_use`, nhiều app có
  `dynamic_code_loading` (LinkedIn, Lazada B = 0,526). Các năng lực này phổ biến ở app thương mại nên **họ B một mình
  không tách được app sạch lớn khỏi mã độc**.
- **Ngưỡng B ứng viên** (gộp 100 sạch cũ + 99 Play = 199 sạch): yếu 0,3998, mạnh 0,5263. Khi đó phát hiện trên
  202 mẫu độc có điểm B (bảng 302 mẫu) giảm từ 45,5% xuống 14,9% (yếu) và từ 15,8% xuống 1,0% (mạnh).
  Tính lại chỉ trên 100 sạch cũ ra đúng ngưỡng đang chạy (kiểm tra chéo). **Không thay ngưỡng đang triển khai**;
  B chỉ dùng làm bằng chứng phụ, cần đi cùng A hoặc C (ô "A mạnh và B mạnh" không báo nhầm app nào).
- **Tầng 4:** chỉ 6/100 app có thể chạy trên BlissOS x86 (91 app là split APK, phần còn lại chỉ có mã ARM);
  khi chạy thật (mục 4f) thêm 4/6 báo thiếu split, chỉ 2 app chạy được.

Tệp (không commit): `reports/local/dem_20261211/cham_tinh_gplay.py`, `gplay_static_scores.csv`, `nguong_moi_gplay.py`,
`NGUONG_GPLAY.md`.

## 4f. Tầng 4 trên 40 mẫu độc mới, app Google Play và trình điều khiển kịch bản (14/12/2026)

**Cách chạy:** chuỗi `l4_dem.sh` trên VM 100 (10:15 → 14:14, khoảng 4 giờ), 3 chặng nối tiếp, Frida bật, mỗi lượt 60 giây
tương tác rồi khôi phục VM 113 về snapshot `clean`. Kết quả: `reports/local/l4_mal40_20261212/`,
`l4_sach_gplay_20261212/`, `l4_mal_scripted_20261212/`; phân tích: `reports/local/dem_20261211/PHAN_TICH_VM.md`.
Thời gian trung bình mỗi lượt Monkey: mẫu độc khoảng 3,8 phút, app sạch khoảng 2,8 phút (gồm cài, chạy, quét bộ nhớ, khôi phục).

| Chặng | Số lượt | Trạng thái | Khôi phục kiểm chứng |
|---|---|---|---|
| 40 mẫu độc mới, Monkey | 40 | completed 27, hooks_failed 7, not_launched 6 | 41/41 đạt (gồm 1 lượt cũ) |
| 6 app sạch Google Play, Monkey | 6 | completed 2, install_failed 4 | 6/6 đạt |
| 20 mẫu độc cũ (mục 4d), kịch bản | 20 | completed 13, not_launched 5, hooks_failed 2 | 20/20 đạt |

**Khôi phục snapshot đạt 67/67 lượt**, không lượt nào để lại trạng thái bẩn cho lượt sau.

**App Google Play:** 4/6 app (Authenticator, Calculator, Clock, Quora) báo `INSTALL_FAILED_MISSING_SPLIT`: app phát hành
dạng split APK, apkeep chỉ tải file base nên Android từ chối cài. Chỉ 2 app chạy được: Authy (C = 0,03) và
Audible (C = 0,2725, có năng lực `shell_exec`). **Audible vượt ngưỡng C đang chạy (0,2501)**; A = 0,009 (dưới ngưỡng),
B quan sát = 0,240 (vượt B yếu 0,2329). Đây là báo nhầm của họ C trên app sạch.

**Gộp họ C (Monkey + Frida bật), n = 67 mẫu có điểm: sạch 25, độc 42** (25 = 23 sạch mục 4b + 2 Play; 42 = 15 mục 4d + 27 mới):

| Ngưỡng C | Giá trị | Sạch vượt (n = 25) | Độc vượt (n = 42) |
|---|---|---|---|
| Đang chạy (23 sạch) | 0,2501 | 1 (Audible) | 21 (50,0%) |
| Ứng viên (25 sạch) | 0,2725 | 0 | 20 (47,6%) |

Với 25 mẫu sạch, ngưỡng chỉ nằm ngay trên điểm sạch cao nhất; chưa đủ 20 mẫu sạch có **cả** điểm A và C trong
`oof_layer1.csv` để `calibrate_arbiter.py` hiệu chỉnh họ C. **Không thay ngưỡng đang triển khai**; ghi nhận làm giới hạn.

**A + B + C trên 40 mẫu độc mới (ngưỡng yếu đang chạy, n = 5 mỗi nhóm):**

| Nhóm | n | có điểm C | A bắt | B bắt | C bắt | A hoặc B hoặc C | chỉ C bắt |
|---|---|---|---|---|---|---|---|
| Adware | 5 | 3 | 5 | 1 | 1 | 5 | 0 |
| Banking | 5 | 4 | 5 | 1 | 2 | 5 | 0 |
| Dropper | 5 | 5 | 4 | 1 | 2 | 4 | 0 |
| RAT | 5 | 1 | 5 | 3 | 0 | 5 | 0 |
| Ransomware | 5 | 5 | 4 | 0 | 5 | 5 | 1 |
| Riskware | 5 | 2 | 5 | 1 | 1 | 5 | 0 |
| SMS | 5 | 4 | 5 | 2 | 2 | 5 | 0 |
| Spyware | 5 | 3 | 5 | 3 | 1 | 5 | 0 |
| **Tổng** | **40** | **27** | **38** | **12** | **14** | **39** | **1** |

- Họ C **cứu 1 mẫu** mà A và B cùng bỏ lọt: Ransomware `seyedcyber.com` (A = 0,134, B = 0, C = 0,45).
- Mẫu lọt cả ba họ: Dropper `com.xifeng.xjvvjqrdv` (A = 0,117, B = 0,117, C = 0,2305, dưới ngưỡng C).
- C bắt tốt nhất ở Ransomware (5/5) và kém ở RAT (0/5, chỉ 1/5 có điểm): RAT thường chờ lệnh từ máy chủ điều khiển,
  mà sandbox cắt mạng nên hành vi không lộ ra trong 60 giây.
- Mỗi nhóm chỉ 5 mẫu: các tỉ lệ theo nhóm chỉ mang tính minh họa, không đủ để so sánh thống kê.

**Kịch bản so với Monkey (cùng 20 mẫu độc mục 4d):**

| Trình điều khiển | completed | có điểm C | vượt ngưỡng C | trung vị C |
|---|---|---|---|---|
| Monkey | 15 | 15 | 7 | 0,214 |
| Kịch bản | 13 | 13 | 5 | 0,127 |

Trên 13 mẫu cả hai cùng có điểm: kịch bản thấp hơn ở 4 mẫu, bằng ở 9, không cao hơn ở mẫu nào. Kịch bản cố định
(bấm theo nút/chữ đã biết) **không kích hoạt thêm hành vi** so với Monkey ngẫu nhiên; kịch bản cũng mất thêm 2 mẫu
`not_launched`. Đây là lý do thử trình điều khiển agent (Ollama cục bộ) ở bước sau.

## 4g. Tầng 4: agent Ollama so với Monkey (14–15/12/2026)

Chi tiết: `docs/TANG4_AGENT_4GIB_20261215.md`. VM 113 4 GiB, runner v0.5, agent `qwen2.5:3b` (Ollama cục bộ trên VM 101),
Frida bật, mỗi lượt agent dừng ở 40 bước. Khôi phục snapshot đạt 32/32 lượt (12 sạch + 20 độc).

| Tập | n | Trình điều khiển | Lượt dùng được | Vượt ngưỡng C 0,2501 | Thời gian TB/lượt |
|---|---|---|---|---|---|
| App sạch | 6 | Monkey | 5 | 1 (Audible) | – |
| App sạch | 6 | Agent | 6 | 1 (Audible) | 40 bước × 11,6 s |
| Mẫu độc | 10 | Monkey | 9 | 3 | 647 s |
| Mẫu độc | 10 | Agent | 8 | 2 | 399 s |

Trên 7 mẫu độc cả hai cùng chạy được, cả hai vượt ngưỡng ở đúng 2 mẫu như nhau (Banking 33ece839, Dropper fceae66b).
Agent không phát hiện thêm năng lực nào; Monkey thấy thêm `clipboard_read` ở 1 mẫu. Báo nhầm Audible (`shell_exec`)
lặp lại với cả hai trình điều khiển, nên đây là đặc điểm của app chứ không phải của Monkey. 10 mẫu độc được chọn trong
số mẫu đã chạy được ngày 12/12 (thiên lệch chọn mẫu), mỗi nhóm 1–2 mẫu: chỉ minh họa. **Không đổi ngưỡng C; Monkey
vẫn là mặc định cho chạy hàng loạt.** Các lượt này chưa gộp vào `family_c_scores.csv` (số liệu mục 4f giữ nguyên).

## 5. Tệp

| Tệp | Vai trò |
|---|---|
| `scanner/family_arbiter.py` | Trọng tài: điểm họ, ngưỡng, ngữ cảnh, luật, hành động |
| `scanner/family_scores.py`, `scanner/capabilities.py` | Điểm họ B, danh sách năng lực |
| `scanner/fusion_common.py` | Bảng điểm mỗi mẫu, chọn ngưỡng, các cách kết hợp |
| `scanner/calibrate_arbiter.py` | Hiệu chỉnh ngưỡng trên tập sạch |
| `scanner/eval_fusion.py` | So sánh cách kết hợp, ablation, tương quan lỗi, mô hình học |
| `scanner/pipeline_runner.py` | Thêm khối `arbiter` vào báo cáo (không đổi `verdict`) |
| `scanner/score_family_b.py` | Thêm cột `observed_score_b`, `status_b` |
| `scripts/layer4_to_family_c.py` | Gộp kết quả Tầng 4 hàng loạt thành `family_c_scores.csv` (một cấu hình/mẫu) |
| `models/known_signers.json` | Danh sách chữ ký đã biết (nhóm tự điền) |
| `tests/test_family_arbiter.py`, `tests/test_fusion.py`, `tests/test_arbiter_ui.cjs` | Kiểm thử |

Báo cáo quét có thêm `arbiter` (mức, hành động, từng họ, lý do, ngữ cảnh, thông tin ngưỡng).
Lỗi khi tính → `arbiter = {"error": ...}`, không làm hỏng lượt quét.

## 6. Chưa làm được và giới hạn

- **Số thật đã có cho n = 139** (mục 4a); chưa có cho model 9 lớp và tập sạch mới.
- **Ngưỡng hiệu chỉnh trên tập sạch chủ yếu F-Droid không giữ được FPR trên app Google Play** (mục 4e):
  A yếu 12,1% (mục tiêu 5%), B yếu 50,5% trên 99 app Play. Chưa thay ngưỡng; cần thêm app sạch thương mại vào train
  Tầng 1 và tập hiệu chỉnh.
- **139 mẫu (Benign 70, độc 69), nhãn trùng nguồn tải, chưa có ngày**: chia theo thời gian chưa
  chạy được; khoảng tin cậy rộng. Với 70 mẫu sạch, mục tiêu 5% nghĩa là tối đa 3 mẫu sạch vượt
  ngưỡng, còn ngưỡng mạnh 1% sẽ nằm ngay trên điểm sạch cao nhất (cần ≥ 100 mẫu sạch mới có nghĩa).
- **Danh sách 5 lớp vẫn viết cứng** ở `meta_arbiter.py`, `oof_scores.py`, `stacking.py` (chưa gom).
- **Họ C mới có trên 67 mẫu** (25 sạch, 42 độc; mục 4d, 4f). Ablation ba họ trên toàn tập chưa có ý nghĩa.
  Mẫu độc không chạy được: 5/20 (mục 4d) và 13/40 (mục 4f: 7 Frida không nạp được hook, 6 không khởi động).
  Ngưỡng C 0,2501 báo nhầm 1/25 app sạch khi chạy Monkey (Audible, `shell_exec`). Từ 24/12/2026 ngưỡng là 0,39 (mục 4i),
  vẫn không đạt mục tiêu báo nhầm 5%.
- **Agent Tầng 4 (Ollama 3b) không bắt thêm mẫu độc so với Monkey** (mục 4g, n = 10 độc, 6 sạch); dừng cứng 40 bước,
  mô hình 7b không chạy được do máy chủ thiếu RAM.
- **App Google Play trên Tầng 4:** split APK (apkeep chỉ tải base) không cài được: 4/6 app x86 thất bại, chỉ 2 app chạy.
- **Ngữ cảnh nguồn cài và thời gian dùng** cần đọc từ thiết bị qua ADB; chưa nối. Ngữ cảnh chưa
  tham gia `eval_fusion.py` vì bảng điểm không có các cột này.
- **Phân loại nhiều cấp** (loại/họ mã độc) chưa làm; trọng tài hiện chỉ ra mức rủi ro và năng lực.

## 4h. Ngưỡng họ A theo model Tầng 1 mới (16/12/2026)

Model Tầng 1 đã được huấn luyện lại, có thêm 42 mẫu Dropper chứa DEX mồi (`docs/DEX_MOI_20261216.md` mục 6). Ngưỡng họ A vì vậy được hiệu chỉnh lại bằng `calibrate_arbiter.py --oof oof_layer1_dexmoi_20261216.csv` (sạch 1265, độc 2313):
- Ngưỡng yếu: 0,3056 → **0,3707**.
- Ngưỡng mạnh: 0,8791 → **0,9044**.

Họ B (0,2329 / 0,3646) và họ C (0,2501) giữ nguyên. Các số liệu Tầng 5 ghi trước ngày này dùng model và ngưỡng cũ.

## 4i. Ngưỡng họ C theo cấu hình hybrid (24/12/2026)

**Lý do đổi.** Ngưỡng 0,2501 được đặt từ 23 app sạch chạy bằng Monkey, còn web chạy `hybrid` (Agent điều khiển, Monkey bổ sung).
Khi chạy hybrid, app sạch lộ nhiều hành vi hơn nên ngưỡng cũ báo nhầm nhiều. Ngưỡng họ C đổi từ 0,2501 lên **0,39** (yếu = mạnh);
họ A và B giữ nguyên.

**Riêng họ C** (cấu hình hybrid + Frida, chỉ tính lượt có điểm C):

| Ngưỡng C | App sạch, tập chọn ngưỡng (n = 38) | App sạch, ngoài tập chọn ngưỡng (n = 27) | Mẫu độc (n = 30) |
|---|---|---|---|
| 0,2501 | 16 (42,1%) | 8 (29,6%) | 18 (60,0%) |
| **0,39** | **5 (13,2%; KTC 95% 5,8–27,3%)** | **6 (22,2%; KTC 95% 10,6–40,8%)** | **15 (50,0%)** |

Có 10/40 mẫu độc và 1/39 app sạch không có điểm C. Tính trên cả 40 mẫu độc thì họ C vượt ngưỡng 18/40 và 15/40.

**Kết luận tổng hợp A/B/C** (điểm A và B của web, 40 mẫu độc và 39 app sạch):

| Ngưỡng C | Mẫu độc (n = 40) | App sạch (n = 39) |
|---|---|---|
| 0,2501 | Nguy hiểm 30, Đáng ngờ 10 | Nguy hiểm 1, Đáng ngờ 16, Chưa đủ bằng chứng 7, An toàn 15 |
| **0,39** | Nguy hiểm 30, Đáng ngờ 10 | Nguy hiểm 1, Đáng ngờ 5, Chưa đủ bằng chứng 13, An toàn 20 |

**Giới hạn.**
- 0,39 được chọn trên chính 38 app sạch và 30 mẫu độc ở bảng đầu, nên 13,2% là số lạc quan. Số nên dùng khi nói về app mới là 22,2%.
- 27 app ngoài chạy ngày 21–22/12, trước lần sửa Agent ngày 23/12; nhãn sạch của chúng chưa được kiểm lại.
  Hai app vượt ngưỡng vì ẩn biểu tượng (`0e7d57a9…`, `386b5aa0…`) cần đối chiếu VirusTotal.
- Không chỉnh ngưỡng tiếp theo 27 app này: đã xem kết quả thì chúng không còn là tập kiểm chứng độc lập.
- 40 mẫu độc đều nằm trong dữ liệu huấn luyện Tầng 1, nên 30/40 là số lạc quan.
- Ngưỡng không đạt mục tiêu báo nhầm 5%/1%. App sạch hay vượt ngưỡng vì `runtime_code_loading`, `webview_js_bridge`, `shell_exec`.
  Vì vậy họ C là bằng chứng bổ sung, không dùng một mình để kết luận mã độc.

Nguồn: `reports/local/l4_doc_agentsua_20261223`, `l4_sach_agentsua_20261223`, `caweb_20261223` (tập chọn ngưỡng);
`l4_play40_hoC_20261221`, `l4_split19_20261222`, `l4_smoke_split_20261222` (tập ngoài).
