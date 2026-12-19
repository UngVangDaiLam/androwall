# Dữ liệu cần Lâm gửi (18/12/2026)

Máy này chỉ có `static_features.csv` 1507 dòng (toàn Adware, 23/11). Các file dưới đây nằm ở máy Lâm, cần để train lại
Tầng 1, hiệu chỉnh lại ngưỡng Tầng 5 và đo lại Tầng 2. **Không cần gửi APK mã độc** ở nhóm 1–2.

## Nhóm 1 — bắt buộc (CSV/JSON, nhỏ)
| # | File (đường dẫn trong repo của Lâm) | Dùng để |
|---|---|---|
| 1 | `dataset/processed/static_features.csv` (bản 4554 mẫu, 16/12) | Train lại Tầng 1 có thêm app sạch |
| 2 | `dataset/processed/static_features_cache.jsonl` | Trích đặc trưng mẫu mới mà không làm lại mẫu cũ |
| 3 | `dataset/processed/oof_layer1_dexmoi_20261216.csv` | Hiệu chỉnh ngưỡng họ A của Tầng 5 |
| 4 | `reports/local/audit_dexmoi_20261216/leakage_groups.csv` | Chia nhóm chống rò rỉ khi train |
| 5 | `dataset/processed/family_c_scores.csv` và bảng điểm họ B 302 mẫu (`family_b_scores_9lop.csv`) | Hiệu chỉnh/so sánh Tầng 5 |
| 6 | `reports/layer2_real_20261210/labels_v2.json` (+ `.csv`) | Nhãn 380 APK để đo lại Tầng 2 |
| 7 | `models_candidate/dexmoi_20261216/` (cả thư mục) | Đối chiếu model đang chạy |

## Nhóm 2 — nên có
| # | File | Dùng để |
|---|---|---|
| 8 | `reports/layer2_real_20261210/run3/` hoặc `summary.json`, `evaluation_merged.json` | So sánh Tầng 2 trước/sau (luật 2.4.0) |
| 9 | `reports/local/dem_20261211/` (SHAP_GPLAY.md, gplay_static_scores.csv, NGUONG_GPLAY.md, PHAN_TICH_VM.md) | Số liệu báo cáo Tầng 5 và Tầng 4 |
| 10 | Danh sách SHA256 của `F:\AndroWall\malicious` kèm nhóm nhãn | Biết mẫu nào là mẫu nào, không gửi APK |

## Nhóm 3 — nhờ Lâm chạy giúp (không cần gửi APK)
- Chạy lại Tầng 2 luật 2.5.0 trên 380 APK: sau khi nhận nhánh `capnhat-20261217` (hoặc commit tương ứng) chạy
  `scripts/run_benchmark.py` rồi `scripts/summarize_layer2_real.py` như trong `docs/TANG2_MAU_THAT_20261210.md`.
- Gửi lại thư mục kết quả (`run*/`, `summary.json`).

## Kiểm tra file sau khi nhận
```powershell
Get-FileHash <file> -Algorithm SHA256        # Lâm gửi kèm hash để đối chiếu
(Import-Csv dataset\processed\static_features.csv).Count   # kỳ vọng 4554
```
## 1. Việc của Lâm
| # | Việc | Xong khi |
|---|---|---|
| L1 | Gửi **nhóm 2** (xem `YEU_CAU_DU_LIEU_BO_SUNG.md` mục 8–10): kết quả Tầng 2 cũ (`run3/`, `summary.json`), `reports/local/dem_20261211/`, danh sách SHA256 + nhóm của `F:\AndroWall\malicious` (không gửi APK), kèm `SHA256SUMS.txt` | File khớp hash |
| L2 | Sau khi nhận nhánh `capnhat-20261217` (người dùng gửi patch hoặc push): chạy lại **Tầng 2 luật 2.5.0 trên 380 APK**: `scripts/run_benchmark.py` rồi `scripts/summarize_layer2_real.py` (lệnh ở cuối `docs/TANG2_MAU_THAT_20261210.md`), gửi thư mục kết quả | Có Precision/Recall luật 2.5.0 cạnh số 2.4.0 |
| L3 | **Tầng 4**: chạy `scripts/layer4_batch.py` cho mẫu độc mới (ưu tiên Riskware, Ransomware, Adware, RAT) và 20+ app sạch Play đã ghép đủ split; gửi `family_c_scores.csv` mới | Họ C có ≥ 20 app sạch có cả điểm A và C |
| L4 | Chạy **công cụ gán nhãn Tầng 3** (Claude viết, mục C3) trên `F:\AndroWall\malicious`; gửi JSON nhãn | Có nhãn cho ≥ 200 APK, chưa chạy Tầng 3 trên chúng |
| L5 | **Kiểm tra chéo ngẫu nhiên** 30 APK nhãn Tầng 3 do người dùng gán, và 30 APK nhãn Tầng 2 (`labels_v2.json`) | Có bảng đồng ý/khác nhau, ghi hệ số đồng thuận |
| L6 | Sau khi người dùng train lại: kiểm tra model/ngưỡng mới trên máy Lâm rồi mới triển khai VM 100 | Quét lại 20 mẫu quen, kết quả khớp |

Sau khi có các kết quả cần thiết , tiến hành đóng gói hoặc cập nhật các file vào một file zip tổng và để file zip vào phần download của máy .