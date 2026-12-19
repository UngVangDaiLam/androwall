# Tầng 4 v0.5: mẫu phát hiện Frida + chạy hàng loạt so sánh Monkey / kịch bản / agent (10/12/2026)

## 1. Vấn đề

- Một số mẫu kiểm tra có Frida (tiến trình `frida-server`, cổng 27042, luồng `gum-js-loop`…) rồi tự thoát
  hoặc nằm im. Trước đây Tầng 4 chỉ ghi "không quan sát được hành vi", không phân biệt "sạch" với "né".
- Chưa có số liệu so sánh ba cách thao tác (Monkey, kịch bản cố định, agent) vì chưa chạy hàng loạt.

## 2. Cách xử lý đã chọn

Không giấu Frida (đổi tên `frida-server`, đổi cổng, gadget, repack) vì trái quy tắc "không Frida tuỳ
biến, không repack". Thay vào đó:

1. **Đánh dấu nghi né** ở lượt có Frida (`report.anti_analysis`): app không khởi động; phiên Frida bị kết
   thúc (`Process terminated/crashed`); tiến trình tự thoát trước nửa thời gian thao tác; log **của chính app**
   (lọc theo PID, bỏ dòng SELinux `avc:`) nhắc tới frida/gum-js-loop/27042/xposed. Đây chỉ là **nghi ngờ**
   (app bị crash cũng cho dấu hiệu tương tự).
2. **Chạy lại không Frida** (`run_sample.py --no-frida`, cổng `run <s> <driver> nofrida`): dừng
   `frida-server`, gỡ chuyển cổng 27042, không hook. Hai lượt dùng **cùng một bộ quan sát**: tiến trình có còn
   sống (mỗi 3 giây), socket của uid app (`/proc/net/tcp*`, `udp*`; thấy cả kết nối `SYN_SENT` bị tường lửa chặn),
   log và tệp thả ra (YARA như cũ).
3. **So sánh** (`scanner/layer4_compare.py`): nếu lượt không Frida chạy được trong khi lượt có Frida thì không,
   tiến trình sống lâu hơn ≥ 30 điểm phần trăm thời gian, mở thêm kết nối hoặc thả thêm tệp/khớp YARA thì kết
   luận là `evasion_observed`. Nếu không thì `no_difference`; còn thiếu lượt nào thì `inconclusive`.

Điểm họ C (trọng số **đề xuất, chưa hiệu chỉnh**):

| Tình huống | Capability | Trọng số |
|---|---|---|
| So sánh cho thấy hành xử khác | `anti_analysis_evasion` | 0.35 |
| Chỉ có tín hiệu nghi ở lượt có Frida | `anti_analysis_evasion` | 0.10 |
| Bộ quan sát thấy socket của app | `network_activity` | 0.03 |

Vì SDK chống gian lận của app sạch cũng phát hiện Frida (APKPure khớp `Frida_Detection`), nên kết quả "né" chỉ
cộng vào các bằng chứng khác, không tự kết luận mẫu độc. Khi chỉ có tín hiệu nghi, web **không** hiện câu
"không quan sát được hành vi" nữa mà hiện "nghi mẫu phát hiện Frida".

## 3. Đưa lên VM 101 (Lâm làm)

Trên Windows (PowerShell, thư mục dự án):

```powershell
scp sandbox\vm101\run_sample.py sandbox\vm101\layer4_gate <user>@<IP_TAILSCALE_VM101>:lab/
```

Trên VM 101:

```bash
cd ~/lab && cp -p run_sample.py run_sample.py.v04 2>/dev/null; chmod 755 layer4_gate && sha256sum -c <<'EOF'
0610e83cf16982bd5eefb84cdedaa3642ee5f312dec28b391ca9b92531ce6334  run_sample.py
45cec33fab245e6c8e33e05d4afc19eb36cca0d9c5451015a17ca10a295b84ba  layer4_gate
EOF
~/lab-venv/bin/python -m py_compile run_sample.py && python3 -c "import ast; ast.parse(open('layer4_gate').read())"
./layer4_gate run 60 nofrida < /dev/null        # -> bad_request (nofrida phai sau driver)
# Thu voi app SACH, khong Frida (sau do frida-server se duoc bat lai o luot co Frida ke tiep):
~/lab-venv/bin/python run_sample.py ~/lab/<app_sach>.apk --benign --duration 60 --no-frida
```

Báo cáo phải có `"frida_mode": "off"`, `"status": "completed"`, `observed.samples` > 0 và `observed.uid` là số.
`hooks.js` và gói `sandbox/` không đổi.

Rồi kiểm sandbox sẵn sàng cho mẫu lạ (sau lượt app sạch ở trên phải rollback VM 113 + verify-reset trước):

```bash
set -a; . ~/lab/layer4.env; set +a
~/lab-venv/bin/python ~/lab/run_sample.py --self-test; echo "exit=$?"
```

Phải thấy `"ready_for_unknown_samples": true` và `exit=0`. Chụp nguyên màn hình (giữ thanh tác vụ có giờ)
làm bằng chứng.

## 4. Bật trên web

Thêm vào `.env` (cần `LAYER4_AUTO_RESET=1` đã bật theo mục 12 của `TANG4_CHEP_LEN_VM101.md`):

```
LAYER4_FRIDA_FALLBACK=1
```

rồi chạy `docker compose up -d`. Khi lượt có Frida bị nghi né, bộ kết nối rollback VM 113 về clean, kiểm
chứng sạch, rồi chạy lại **cùng mẫu không Frida**. Báo cáo lượt 2 nằm trong `no_frida_run`, và việc khôi
phục sau đó là của lượt 2. Mỗi lượt như vậy dài thêm khoảng một lượt chạy + một vòng khôi phục (~3–4 phút).
`LAYER4_FRIDA=off` thì chạy không Frida ngay từ đầu (chỉ dùng khi thử).

## 5. Chạy hàng loạt (Monkey / kịch bản / agent × có/không Frida)

Mỗi lượt đi đúng đường của web: bộ kết nối → `layer4_gate` → `run_sample.py`. Bộ chạy tự kiểm cách ly
từ trong Android trước khi cài, và VM 113 được rollback + verify-reset sau **mỗi** lượt. Script dừng ngay nếu
sandbox chưa sạch hoặc khôi phục lỗi. Chạy lại cùng lệnh thì các lượt đã xong được bỏ qua.

Chuẩn bị:

- Thư mục mẫu **ngoài repo**, ví dụ `D:\l4_batch\benign\*.apk` và `D:\l4_batch\malicious\*.apk` (nhãn lấy
  từ tên thư mục cha; hoặc dùng `--labels` với CSV `sha256,label`).
- Agent cần `L4_LLM_URL` (Ollama cục bộ) trong `~/lab/layer4.env` trên VM 101; kịch bản cần `~/lab/agent_script.json`.
- **Không quét trên web trong lúc chạy hàng loạt** (hai nơi cùng ra lệnh rollback có thể cắt ngang lượt của nhau).
- Còn quy tắc 23/11: báo nhóm trước lượt mẫu độc đầu tiên; `run_sample.py --self-test` phải trả
  `"ready_for_unknown_samples": true`.

```powershell
# 1) Xem ke hoach (khong gui gi sang sandbox)
docker compose run --rm -v D:\l4_batch:/l4_batch:ro -e LAYER4_RESET_IN_BACKGROUND=0 web python scripts/layer4_batch.py --apk-dir /l4_batch --out reports/local/l4_batch_20261210
```

```powershell
# 2) Chay that
docker compose run --rm -v D:\l4_batch:/l4_batch:ro -e LAYER4_RESET_IN_BACKGROUND=0 web python scripts/layer4_batch.py --apk-dir /l4_batch --out reports/local/l4_batch_20261210 --run
```

```powershell
# 3) Chi tong hop lai
docker compose run --rm web python scripts/layer4_batch.py --out reports/local/l4_batch_20261210 --summarize
```

Tuỳ chọn: `--drivers monkey,scripted` / `--frida on` / `--duration 120` / `--limit 5`.

Thời gian: khoảng (thời lượng + 2–3 phút cài/thu tệp + ~1,5 phút khôi phục) cho mỗi lượt. Agent dài hơn.
Ví dụ 10 mẫu × 3 driver × 2 chế độ × ~4,5 phút ≈ 4,5 giờ. Muốn nhanh thì bắt đầu với
`--drivers monkey,scripted --frida on` trên vài mẫu rồi mở rộng.

Kết quả trong `reports/local/l4_batch_20261210/` (thư mục `reports/` không vào Git):

| Tệp | Nội dung |
|---|---|
| `summary.md` | Bảng 1 theo driver × Frida (có hành vi, độc bị phát hiện, sạch bị gắn cờ, TB capability/điểm/thời gian, tỷ lệ nghi né); Bảng 2 độ phủ giữa các driver (capability chỉ driver đó thấy); Bảng 3 so sánh có/không Frida từng mẫu. Có ghi số mẫu từng nhãn |
| `summary_runs.csv`, `per_sample.csv` | Số liệu để vẽ biểu đồ / đưa vào báo cáo |
| `reset_evidence.csv` + mục 4 của `summary.md` | Bằng chứng khôi phục VM 113 **sau mỗi lượt** (xem mục 5.1) |
| `results.jsonl`, `reports/*.json` | Từng lượt và báo cáo đầy đủ của bộ chạy |

### 5.1 Bằng chứng khôi phục snapshot sau mỗi lượt

Bộ chạy hàng loạt luôn khôi phục **đồng bộ** (`LAYER4_RESET_IN_BACKGROUND=0`), nên mỗi lượt có vòng khôi phục
nằm ngay trong báo cáo của lượt đó (`reset.auto`). Từ 10/12, khi verify-reset đạt, bộ kết nối giữ lại kết quả
kiểm của cổng (`reset.auto.evidence`). `reset_evidence.csv` có một dòng cho mỗi vòng, gồm: thời điểm, mẫu,
driver, Frida, snapshot, thời gian rollback, thời gian cả vòng, số lần verify, **tệp mốc** (`gone` nghĩa là đĩa
đã thật sự quay về), **số gói còn sót**, **mạng ra** (`blocked` + số đầu dò bị chặn), và cột "Đạt". Một vòng
chỉ được tính là đạt khi đủ cả ba điều kiện: tệp mốc đã mất, không còn gói sót, mạng ra bị chặn.
`summary.md` mục 4 liệt kê lượt nào thiếu vòng đạt.

Nên lưu thêm bên ngoài (chụp nguyên khung, giữ thanh tác vụ có giờ hệ thống):

- Proxmox → VM 113 → **Task History**: các dòng `VM 113 - Rollback` có giờ khớp cột `finished_at`.
- Màn hình lúc chạy lệnh `--run` (log `[i/n] mẫu driver frida=...`).
- `summary.md` mục 4 mở trong VS Code.

## 6. Giới hạn cần ghi trong báo cáo

- Lượt không Frida không có hook API: chỉ thấy tiến trình, socket, log, tệp thả ra; mẫu né bằng cách khác
  (phát hiện máy ảo, root, chờ thời gian) vẫn có thể nằm im ở cả hai lượt.
- Tệp `frida-server` vẫn nằm trên đĩa máy Android (đã dừng); app thường không đọc được `/data/local/tmp`,
  nhưng mẫu có root vẫn có thể thấy.
- Tín hiệu "nghi né" có thể do crash thật; chỉ so sánh hai lượt mới là bằng chứng hành xử khác.
- Mỗi lượt một seed, một lần chạy; trọng số là đề xuất, chưa hiệu chỉnh trên tập sạch.

## 7. Tệp đã đổi

| Tệp | Thay đổi |
|---|---|
| `sandbox/vm101/run_sample.py` (v0.5) | `--no-frida`, bộ quan sát `Observer`, `anti_analysis`, logcat lấy cả khi app không khởi động |
| `sandbox/vm101/layer4_gate` (v0.5) | nhận `run <s> <driver> nofrida` |
| `web/layer4_connector.py` | `LAYER4_FRIDA`, `LAYER4_FRIDA_FALLBACK` (khôi phục rồi chạy lại không Frida) |
| `web/layer4_jobs.py`, `web/templates/scan.html` | nhận kết quả lượt không Frida, hiện "né phân tích"/"nghi né" |
| `scanner/layer4_compare.py` (mới), `scanner/dynamic_features.py`, `scanner/capabilities.py` | so sánh hai lượt, capability `anti_analysis_evasion` |
| `scripts/layer4_batch.py` (mới) | chạy hàng loạt + tổng hợp + `reset_evidence.csv` |
| `web/layer4_autoreset.py` | giữ kết quả kiểm của verify-reset (`evidence`) khi khôi phục đạt |
| `tests/test_run_sample.py`, `tests/test_layer4_antifrida.py` (mới) | thêm 34 test |

Bản sao lưu trước khi sửa: `*.bak-20261210` cạnh từng tệp.
