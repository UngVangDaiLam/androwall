# Tuần 11 — Hoàn thiện 5 tầng (05–11/12/2026)

**Trạng thái: đã làm, có số liệu.** Số mẫu ghi cạnh mọi chỉ số; chi tiết trong các tệp docs dẫn bên dưới.

## Tầng 1
- Mở rộng từ 5 lên 9 lớp (Benign + Banking, SMS, Spyware, RAT, Dropper, Adware, Riskware, Ransomware), 4511 mẫu.
- Test ngoài tách nhóm (980 mẫu): accuracy 0,874, macro F1 0,74. OOF (3531): accuracy 0,788.
- Trạng thái "Mã độc – chưa xác định loại" khi xác suất nhóm < 0,86 (chọn trên OOF).
- Hình: `docs/hinh/tang1_ma_tran_nham_lan_oof.png`, `tang1_nguong_chua_xac_dinh.png`, `tang1_dac_trung_quan_trong.png`.
- Tài liệu: `docs/TANG1_9LOP_20261211.md`.

## Tầng 2/3
- Luật 2.4.0 đã commit; đo trên APK thật: `docs/TANG2_MAU_THAT_20261210.md`.

## Tầng 4
- Chạy hàng loạt 26 app sạch trên VM 100 → VM 113: 23 dùng được, khôi phục 26/26, chặn mạng 7/7 đích.
- Chưa chạy mẫu độc (việc còn lại duy nhất bắt buộc).

## Tầng 5
- Hiệu chỉnh ngưỡng: A trên 1229 sạch, B trên 100 sạch, C trên 23 sạch.
- Sửa lỗi làm tròn ngưỡng xuống bằng điểm sạch (`round_up4`).
- Kết hợp A+B trên 302 mẫu 9 nhóm: giảm báo động giả 0,048 → 0,012–0,030, recall giảm 3–4 điểm.
- Hình: `docs/hinh/tang5_so_sanh_ket_hop.png`. Tài liệu: `docs/TANG_5.md` mục 4b, 4c.

## Web
- Model 9 lớp lên web VM 100; top-3 nhóm, ngưỡng xác định nhóm, nhớ kết quả quét theo SHA256.
