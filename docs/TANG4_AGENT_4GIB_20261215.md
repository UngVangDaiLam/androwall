# Tầng 4: agent Ollama so với Monkey, VM 113 4 GiB (14–15/12/2026)

Tài liệu này ghi lại các lượt chạy Tầng 4 ngày 14–15/12/2026: sửa lỗi DHCP khi VM 113 khởi động lạnh, snapshot `clean`
mới với 4 GiB RAM, thử agent (Ollama cục bộ `qwen2.5:3b`), rồi so agent với Monkey trên 6 app sạch và 10 mẫu độc.
Kết quả chi tiết (không commit): `reports/local/l4_cmp_20261214/PHAN_TICH.md`, `reports/local/l4_mal10_20261215/PHAN_TICH.md`.

## 1. Hạ tầng

**Lỗi DHCP khi khởi động lạnh.** VM 113 (BlissOS) khởi động lạnh không nhận được IP trên `eth0`. Nguyên nhân: chain
`input` của bảng `inet androwall` trên VM 101 bỏ gói DHCP mới đi vào từ `enp6s18` (cổng nối vmbr7). Trước đây VM 113
chỉ chạy từ snapshot có RAM nên lease cũ còn hiệu lực và lỗi bị che. Sửa bằng đúng một luật:

```
iifname "enp6s18" udp sport 68 udp dport 67 accept
```

Bản cũ: `/etc/androwall/androwall.nft.bak-20261214`. Luật tồn tại sau khởi động lại (đếm dport 67 = 1).
Không mở thêm luật nào khác; Ollama vẫn chỉ nghe `127.0.0.1:11434`.

**Snapshot `clean` mới (4 GiB RAM, có RAM).** Chụp mất 65 giây, khôi phục 34 giây. WARP trên VM 101 ở trạng thái inactive.

**Phiên bản runner.** `run_sample.py` trên VM 101 lên v0.5 ngày 14/12. **Mọi lượt Tầng 4 trước 14/12 dùng v0.4**
(và VM 113 16 GiB); so sánh với các lượt cũ phải ghi rõ điều này.

## 2. Thử agent 3b và 7b trên 1 app sạch (Authy)

| Mô hình | Kết quả |
|---|---|
| `qwen2.5:3b` | 35 bước, 4 màn hình, 11,4% thao tác bị từ chối, khoảng 17 s/bước, dừng do hết hạn 600 s, C = 0,03 |
| `qwen2.5:7b` | Không chạy được: máy chủ `arya` hết RAM (46 GiB vật lý, khoảng 64 GiB đã cấp cho các VM, swap đầy), OOM killer giết tiến trình kvm của VM 101 lúc 21:33:21 ngày 14/12 |

Lượt 3b: khôi phục tự động báo `auto_failed` do `TimeoutError` tạm thời khi gọi API Proxmox (timeout 15 s).
Cách tránh: gọi `curl -sk -o /dev/null -w 'pve: %{http_code}\n' https://100.107.28.55:8006/` ngay trước mỗi lô để
"làm nóng" kết nối. Chọn `qwen2.5:3b` (`L4_LLM_MODEL` trong `~/lab/layer4.env` trên VM 101) cho mọi lượt sau.

**Khôi phục sau lượt bị ngắt (OOM 7b).** Quy trình đã dùng:
1. Giữ lại cờ `.needs_reset` (đã chuyển sang `~/lab/bak_20261214/needs_reset_7b_oom.moved`) làm bằng chứng.
2. Kiểm tra trên Android xem gói mẫu còn cài không.
3. Rollback VM 113 về `clean`.
4. Xóa `.needs_reset` và `.sandbox_dirty`.
5. Chạy `verify-reset`, chỉ tiếp tục khi ra `verified | canary: not_applicable | pkgs: 5 | isolation: blocked`.

## 3. Agent so với Monkey trên 6 app sạch (`l4_cmp_20261214`)

Chạy 14/12 22:01 → 15/12 00:07 (giờ VN), Frida bật, 12 lượt, **khôi phục 12/12 đạt**. Rollback 35–51 s, cả vòng 81–97 s.
n = 6 app sạch (2 Google Play: Authy, Audible; 4 F-Droid).

| App | Monkey: trạng thái / năng lực / C | Agent: trạng thái / năng lực / C | Agent: bước / màn hình / từ chối / s mỗi bước |
|---|---|---|---|
| Authy | completed / network / 0,03 | completed / network / 0,03 | 40 / 4 / 7 / 13,0 |
| Audible | completed / shell_exec, component_disable / **0,2725** | completed / shell_exec, component_disable / **0,2725** | 40 / 3 / 1 / 9,9 |
| biketrackd | completed / location_read / 0,0785 | completed / – / 0,03 | 40 / 3 / 0 / 10,6 |
| vapetools | completed / clipboard_read / 0,10 | completed / – / 0 | 40 / 2 / 1 / 12,6 |
| kabelwacht | not_launched (còn sống 1/3) | completed / – / 0 | 40 / 3 / 2 / 14,7 |
| KeePassDX | completed / – / 0 | completed / – / 0 | 40 / 9 / 1 / 8,5 |

- Agent: 240 bước, 12 bị từ chối (5,0%), trung bình 11,6 s/bước. Cả 6 lượt dừng ở giới hạn 40 bước, trước hạn 600 s.
- Báo nhầm của họ C trên Audible (0,2725 > ngưỡng 0,2501) **lặp lại với cả hai trình điều khiển**: do app, không do Monkey.
- kabelwacht Monkey bị đánh dấu nghi né phân tích chỉ vì `not_launched`, không có dấu hiệu né Frida thật.

## 4. Agent so với Monkey trên 10 mẫu độc (`l4_mal10_20261215`)

**Chọn mẫu** (`reports/local/l4_mal10_chon_20261215.md`): 10 mẫu trong `mal40_labels.csv`, mỗi nhóm 1–2 mẫu
(Adware 1, Banking 2, Dropper 2, RAT 1, Ransomware 1, Riskware 1, SMS 1, Spyware 1), tất cả đã `completed` với Monkey
ngày 12/12 (6 mẫu điểm C cũ thấp, 4 mẫu cao). **Thiên lệch chọn mẫu:** chỉ lấy mẫu đã từng chạy được.

Chạy 15/12 18:06 → 21:01 (giờ VN), 20 lượt, **khôi phục 20/20 verified**, rollback 37–89 s, cả vòng 83–135 s,
thăm dò mạng bị chặn 7/7. Trước lượt mẫu độc đầu tiên đã báo người dùng và kiểm chứng cách ly như quy định.

| Nhóm | sha256 (8 ký tự) | Monkey C | Agent C (bước / màn hình / từ chối / giây) | C cũ 12/12 (v0.4) |
|---|---|---|---|---|
| Ransomware | 06e29cf3 | 0,45 (overlay) | not_launched | 0,45 |
| RAT | 0cf2beac | 0,25 (shell_exec) | 0,25 (40 / 2 / 5 / 449) | 0,25 |
| Spyware | 0f73ac88 | 0,03 | 0,03 (40 / 2 / 0 / 173) | – |
| SMS | 1680a3c4 | 0 | 0 (40 / 1 / 15 / 399, kẹt 1 màn hình) | – |
| Banking | 33ece839 | **0,6807** | **0,6807** (40 / 9 / 0 / 400) | 0,6342 |
| Dropper | 5c15f480 | 0 | 0 (40 / 1 / 1 / 363) | – |
| Banking | 692e7b0f | not_launched (device_id_read 302, component_disable 2; nghi né: frida_session_ended, process_gone_early) | 0 (40 / 4 / 0 / 152) | 0,05 |
| Adware | 78fd8752 | 0,1706 (device_id_read 6; nghi né: frida_session_ended, process_gone_early) | not_launched | 0,0785 |
| Riskware | b2a9b559 | 0 | 0 (40 / 5 / 4 / 353) | – |
| Dropper | fceae66b | **0,433** (dynamic_code_loading, js_bridge, clipboard_read) | **0,37** (40 / 5 / 1 / 267) | – |

(– : giá trị cũ không ghi lại trong bảng chọn mẫu.)

**Tổng hợp (n = 10 mẫu độc, ngưỡng C 0,2501):**

| Chỉ số | Monkey | Agent |
|---|---|---|
| Lượt dùng được | 9/10 | 8/10 |
| Vượt ngưỡng C | 3/10 | 2/10 |
| Vượt ngưỡng trên 7 mẫu cả hai cùng chạy | 2/7 | 2/7 (cùng 2 mẫu: 33ece839, fceae66b) |
| Năng lực chỉ trình điều khiển này thấy | 1 (clipboard_read) | 0 |
| Nghi né phân tích | 2/10 | 2/10 |
| Thời gian trung bình mỗi lượt | 647 s | 399 s |

Agent: 320 bước, trung bình 3,6 màn hình, 26 bị từ chối (8,1%), 0 lần chuyển sang Monkey dự phòng, 0 lần nghi chèn lệnh
(prompt injection) từ màn hình mẫu.

## 5. Kết luận

- **Agent 3b không tìm thêm được mẫu độc nào** so với Monkey: trên 7 mẫu cả hai cùng chạy, cả hai bắt đúng 2 mẫu như nhau;
  Monkey còn thấy thêm `clipboard_read` ở 1 mẫu. Trên app sạch, agent cũng không làm giảm báo nhầm Audible.
- Agent mở được nhiều màn hình hơn ở một số app (KeePassDX 9, Banking 33ece839 9) nhưng không đổi điểm C.
- Agent chạy nhanh hơn (399 s so với 647 s mỗi lượt mẫu độc) vì dừng ở 40 bước.
- `not_launched` dao động giữa các lượt và không gắn với trình điều khiển (Ransomware 06e29cf3 lỗi ở agent,
  Banking 692e7b0f lỗi ở Monkey, kabelwacht lỗi ở Monkey).
- Kết quả ổn định so với lượt cũ v0.4 / 16 GiB: 7/9 mẫu cho cùng điểm C.
- **Giữ Monkey làm mặc định cho chạy hàng loạt; giữ nguyên ngưỡng C 0,2501.** Agent vẫn dùng được trên web
  (`LAYER4_DRIVER=agent`).

## 6. Cấu hình web Tầng 4 (container trên VM 100)

`LAYER4_DRIVER=agent`, `LAYER4_DURATION=90`, `LAYER4_FRIDA` không đặt (Frida bật), `LAYER4_FRIDA_FALLBACK` không đặt,
`LAYER4_RESET_IN_BACKGROUND=1`. Một lượt quét web mất khoảng 4–6 phút. Web và chạy hàng loạt dùng chung khóa trên
VM 101: không chạy đồng thời; nếu web đã dùng thì chạy `verify-reset` (phải ra `verified`) trước lô hàng loạt.

## 7. Giới hạn

- Agent dừng cứng ở 40 bước (`--steps` mặc định của `run_sample.py`); gate và connector chưa cho chỉnh số bước.
- Trên web, 90 giây chỉ đủ khoảng 6–10 bước agent, dưới mức kiểm tra 15 bước / 3 màn hình.
- Mô hình 7b không chạy được vì máy chủ thiếu RAM; chỉ có kết quả cho 3b.
- Bộ phát hiện né Frida báo nhầm khi app chỉ `not_launched` (kabelwacht).
- n nhỏ (6 sạch, 10 độc), mẫu độc chọn từ các mẫu đã chạy được: không đủ để so sánh thống kê, chỉ minh họa.
- VM 100 không có `tmux`; chạy nền bằng `nohup ... > ~/l4_out/<tên>.log 2>&1 &`.
