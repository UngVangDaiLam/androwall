# Tầng 4 — đưa bản v0.3 lên VM 101 (Lâm tự làm)

Bản trong repo: `sandbox/vm101/` (run_sample.py **v0.3**, hooks.js v0.3, layer4_gate **v0.3**) cùng gói
`sandbox/` và `scanner/rules/layer2.yar`. Chưa chép gì lên VM 101. **Tầng 4 trên web vẫn tắt.**

Thứ tự đã chốt (23/11): Monkey + YARA chạy ổn với app sạch → kiểm chứng cách ly + khôi phục
(`--self-test`) → báo nhóm trước lượt mẫu độc đầu tiên → mới bật trên web → sau cùng mới thêm agent (Ollama).

## Điểm mới của v0.3 (vì sao phải làm theo thứ tự trên)

- Gate **không còn tự thêm `--benign`**: APK từ web là mẫu không rõ nguồn. Bộ chạy chỉ cài khi:
  1. không có cờ `~/lab/.sandbox_dirty` (lần khôi phục trước bị lỗi) — nếu có: `sandbox_dirty`;
  2. có `L4_RESET_COMMAND` (lệnh quay về snapshot sạch của máy Android) — nếu không: `reset_unavailable`;
  3. **từ bên trong Android**, mọi đầu dò `L4_EGRESS_PROBES` (TCP bằng `toybox nc` + ICMP) đều thất bại
     — nếu có đầu dò lọt, hoặc không đo được: `isolation_failed`.
  Từ chối xảy ra **trước khi cài APK**, có `report.json` trả về web.
- Sau mỗi lượt (kể cả cài lỗi, app không mở): chạy `L4_RESET_COMMAND`, chờ thiết bị có root lại, kiểm
  danh sách gói bên thứ ba **trùng với trước khi cài** (bắt cả app do mẫu tự cài thêm). Lỗi → ghi
  `~/lab/.sandbox_dirty`, mọi lượt sau bị từ chối tới khi bạn tự khôi phục và xoá cờ.
- Gate giết bộ chạy vì quá giờ → cũng ghi cờ bẩn (app có thể còn trên máy).
- Báo cáo thêm: `isolation`, `reset`, `monkey` (số sự kiện đã bơm / dự kiến, crash, ANR),
  `yara_rules_sha256`, `host_default_route` (chỉ ghi lại: VM 101 cần đường ra cho Tailscale,
  thứ phải cắt là đường ra của **máy Android**).
- `--self-test`: kiểm cách ly → chạy khôi phục → kiểm cách ly lần nữa, **không cài APK**.
- Cấu hình bộ chạy đọc từ `~/lab/layer4.env` (gate chỉ nhận các khoá `L4_RESET_COMMAND`,
  `L4_EGRESS_PROBES`, `L4_DEVICE`, `L4_LLM_URL`, `L4_LLM_MODEL`, `L4_LLM_KEY_ENV`).

## 1. Trên VM 101: sao lưu bản đang chạy

```bash
ssh cherry@100.108.205.41
mkdir -p ~/lab/bak_20261123 ~/lab/sandbox ~/lab/rules
cp -p ~/lab/run_sample.py ~/lab/hooks.js ~/lab/layer4_gate ~/lab/bak_20261123/
sha256sum ~/lab/bak_20261123/*
```

SHA256 bản cũ v0.1/v0.2 (đã chép về repo, commit `580c204`):

```
b28f47f09ca66b3e4a7f2bc0914812b5b94f16bfba8c859f03ad03e8bfaf8875  run_sample.py   (v0.1)
6723a479b32ae4c9d1586c382217c458c2984c2ca1755cb6bab379b039a89c09  hooks.js        (v0.2)
8fbd25a680c5bcf781715553c5de9c4aeac7dc2e74de46248c1bf34f30147eab  layer4_gate     (v0.1)
```

## 2. Trên Windows (PowerShell, trong thư mục dự án): chép lên

```powershell
scp sandbox\vm101\run_sample.py sandbox\vm101\hooks.js sandbox\vm101\layer4_gate sandbox\vm101\agent_script.json cherry@100.108.205.41:lab/
scp sandbox\__init__.py sandbox\adb.py sandbox\agent.py sandbox\dropped_files.py sandbox\models.py sandbox\ui_tree.py sandbox\run_agent.py cherry@100.108.205.41:lab/sandbox/
scp scanner\rules\layer2.yar cherry@100.108.205.41:lab/rules/
```

Các tệp này luôn là LF (`.gitattributes`: `sandbox/** text eol=lf`), nên SHA256 dưới đây đúng với
bản trong Git và bản trên đĩa.

## 3. Trên VM 101: kiểm SHA256, quyền chạy, thư viện

```bash
cd ~/lab && chmod 755 layer4_gate && sha256sum -c <<'EOF'
e913ae7e21f2ef102f0090667c073b58696a69f77206b0d53996e90175a0e183  run_sample.py
6224c557ba44253c0efdab137276253c998bd58ebebaedc598ab8879e6a35bae  hooks.js
e2821300126bc590c52eac318a46cd7de298d67eaf51a2eb99ac746f1a287582  layer4_gate
c17a121bab3f99ba98478eb42fb568b885a3e8d9968a9e5e8b2708410065f06e  agent_script.json
8fef58dab6b52a40e0570215223420c7d813903ac7570a86725e3e4638d05fa1  sandbox/__init__.py
a5baa1b7ff94334aff3261f2cf2f3f4e829cc9dfb6fa7e3d6cae8a3f4147a744  sandbox/adb.py
158dc161baa610877390cd2b2d615604239b74ffbe6b5c228ad4e1465f2ab389  sandbox/agent.py
07a1235f5dc4bbcb612dd6ee43b73dc0e9549757d7565fa4072a03174be2caea  sandbox/dropped_files.py
881ce7afeed69479e3362e95739bee19545c516183ff8427675ffca1d6782320  sandbox/models.py
1555c1fedce1ff81e55a395aabbb9ff9ad44f3a091d7606970e71516e0304b14  sandbox/ui_tree.py
ba9595a7cac4f3b62aac5ff81ba8ead521ab4e9619d1c65c54ab757fb74a916c  sandbox/run_agent.py
7770f2215cb39409535b9b92a99c391a534318ea81d073ee099ae3b8709bdb68  rules/layer2.yar
EOF
~/lab-venv/bin/python -c "import yara; print(yara.__version__)" || ~/lab-venv/bin/python -m pip install yara-python
```

## 4. Kiểm tra không chạy APK nào

```bash
cd ~/lab
~/lab-venv/bin/python -m py_compile run_sample.py && python3 -c "import ast; ast.parse(open('layer4_gate').read())"
~/lab-venv/bin/python -c "import sys; sys.path.insert(0, '$HOME/lab'); import sandbox.agent, sandbox.dropped_files, sandbox.adb; print('sandbox ok')"
./layer4_gate run 9 < /dev/null          # -> bad_request "duration must be 10..600"
./layer4_gate run 60 shell < /dev/null   # -> bad_request (driver la)
~/lab-venv/bin/python run_sample.py --self-test; echo "exit=$?"
```

Lúc này `--self-test` **phải** báo `"ready_for_unknown_samples": false` (chưa cách ly, chưa có lệnh khôi phục).
Xem `isolation.probes`: `tcp_exit: 0` ở đầu dò nào nghĩa là Android ra được tới đó.

## 5. Chạy thử Monkey + YARA với app sạch (chưa cần cách ly)

```bash
~/lab-venv/bin/python ~/lab/run_sample.py ~/lab/<app_sach>.apk --benign --duration 60
```

Trong `report.json` (đường dẫn in ở dòng `REPORT`) cần thấy:
`status: completed`, `hooks_version: 0.3`, `monkey.events_injected` gần bằng `monkey.requested_events`
(thiếu nhiều → tăng `--duration` hoặc app bị treo), `dropped_scan.yara_status: completed`,
`yara_rules_sha256` khớp `rules/layer2.yar` ở bước 3, `isolation.status` (lúc này thường là `open`,
có ghi chú trong `limitations`). Nên chạy 3–5 app sạch khác nhau và ghi lại thời gian mỗi lượt.

## 6. Cách ly máy Android + lệnh khôi phục (làm trước khi chạy mẫu lạ)

Cấu trúc mạng lab mỗi máy một khác, nên phần này **bạn tự quyết cách làm**. Yêu cầu là kết quả, và
bộ chạy tự kiểm kết quả mỗi lượt:

- Máy Android (`L4_DEVICE`, hiện `10.10.10.106:5555`) **không** ra được Internet, Tailscale, máy Windows,
  router hay máy khác trong LAN; VM 101 vẫn vào được nó qua adb (chiều VM 101 → Android).
  Ví dụ nếu VM 101 là máy định tuyến cho `10.10.10.0/24` (sửa cho đúng giao diện/địa chỉ của bạn):
  ```bash
  sudo iptables -I FORWARD -s 10.10.10.106 -j DROP
  sudo iptables -I INPUT -s 10.10.10.106 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  sudo iptables -A INPUT -s 10.10.10.106 -j DROP
  ```
  Nếu router/hypervisor khác định tuyến thì chặn ở đó (luật chặn nằm **ngoài** máy Android, mẫu có root
  cũng không gỡ được).
- `L4_RESET_COMMAND`: lệnh trên VM 101 đưa máy Android về snapshot sạch (ví dụ script gọi API
  hypervisor). Thoát mã 0 khi xong. Bộ chạy tự chờ adb có root lại (tối đa 60 s).

Tệp `~/lab/layer4.env` (quyền `600`):

```bash
cat > ~/lab/layer4.env <<'EOF'
L4_RESET_COMMAND=["/home/cherry/lab/revert_android.sh"]
# Đầu dò: Internet + các máy trong LAN mà Android không được chạm tới (thêm IP Windows/router của bạn)
L4_EGRESS_PROBES=1.1.1.1:443,8.8.8.8:53,9.9.9.9:443
EOF
chmod 600 ~/lab/layer4.env
set -a; . ~/lab/layer4.env; set +a      # để chạy tay run_sample.py; gate tự đọc tệp này
~/lab-venv/bin/python ~/lab/run_sample.py --self-test; echo "exit=$?"
```

Chỉ khi `--self-test` thoát `0` (`isolation`, `reset`, `isolation_after_reset` đều đạt) thì mới **báo nhóm**
và chạy lượt mẫu độc đầu tiên (không `--benign`). Lỗi khôi phục → cờ `~/lab/.sandbox_dirty`: tự khôi
phục snapshot bằng tay, chạy lại `--self-test`, rồi mới `rm ~/lab/.sandbox_dirty`.

## 7. Bật Tầng 4 trên web (chỉ sau bước 6)

`.env` của máy chạy Flask (chỉ khi `--self-test` đạt và nhóm đồng ý):

```
ANDROWALL_LAYER4_ENABLED=1
ANDROWALL_LAYER4_COMMAND=["python","/app/web/layer4_connector.py"]
LAYER4_DURATION=60
LAYER4_DRIVER=monkey
```

Hạn chờ phía web tự tính theo thời lượng + driver (Monkey 60 s → 60 + 1120 + 240 + 60 = 1480 s, khoảng
25 phút cho lượt tệ nhất), không còn cắt ở 180 s. Hạn này không tính thời gian xếp hàng ở gate: nếu bạn
đang chạy tay một lượt khác, web có thể báo hết hạn dù gate vẫn chạy xong lượt đó. Các lần từ chối hiện trên thẻ Tầng 4 bằng lời (ví dụ "Sandbox chưa cách ly mạng").

## 8. Thêm agent (sau cùng, dùng Ollama cục bộ)

Trên máy Windows (hoặc máy nội bộ khác có GPU/CPU đủ):

```powershell
ollama pull qwen2.5:3b
$env:OLLAMA_HOST = "0.0.0.0:11434"; ollama serve     # nghe cả trên Tailscale
```

Thêm vào `~/lab/layer4.env` (`http://` chỉ được chấp nhận với IP nội bộ/Tailscale 100.64.0.0/10/localhost):

```
L4_LLM_URL=http://<IP Tailscale máy chạy Ollama>:11434/v1
L4_LLM_MODEL=qwen2.5:3b
```

Thứ tự thử: `--driver scripted` (không cần model) với app sạch → `--driver agent` với app sạch → mẫu lạ
qua gate (`layer4_gate run 300 agent`). Trên web: `LAYER4_DRIVER=agent`. Model chỉ nhận **chữ trên màn hình**,
không nhận APK hay log Frida; máy Android vẫn bị chặn mạng (Ollama do VM 101 gọi, không phải Android).

## 9. Quay lại bản cũ

```bash
cp -p ~/lab/bak_20261123/run_sample.py ~/lab/bak_20261123/hooks.js ~/lab/bak_20261123/layer4_gate ~/lab/
```

## 10. Kết quả 24/11/2026 và khôi phục snapshot tự động

Hạ tầng thật: **VM 101** (Ubuntu, `10.10.10.1` trên `vmbr7`, `ufw` chặn chiều ra, `routed: disabled`,
`dnsmasq` cấp DHCP dải `.100–.110`) và **VM 113** (BlissOS 16.9.7 / Android 13, bản `user`, chỉ nối `vmbr7`).
Root và `frida-server` 17.26.2 có trong snapshot **`clean`** (10/11, có RAM) — khởi động lại thường sẽ mất IP/root,
nên luôn dùng Rollback về `clean` (sáng 24/11 đã Rollback tay: `TASK OK`).

Bộ v0.3 đã chép và kiểm SHA256 (12/12 `OK`). Bản cũ trên VM (`run_sample.py` `92d7a10a…`, `layer4_gate`
`8b829b2a…` — không có trong repo) lưu ở `~/lab/bak_20261124/`.

Chạy thử 5 app sạch F-Droid, `--benign --duration 60`, Monkey:

| App | Trạng thái | Monkey | Sự kiện hook | YARA tệp thả | Thời gian |
|---|---|---|---|---|---|
| com.aka.alarm | completed | 150/150 | 0 | completed, 0 tệp | 100 s |
| com.gluege.nightlight | completed | 150/150 | 0 | completed, 0 tệp | 100 s |
| com.oF2pks.applicationsinfo | completed | 150/150 | 0 | completed, 0 tệp | 100 s |
| exe.bbllw8.anemo | completed | 150/150 | 0 | completed, 0 tệp | 99 s |
| nl.hansdezwart.bgclock | completed | 150/150 | `clipboard_read` ×2 | completed, 0 tệp | 100 s |

Không crash/ANR; hook v0.3; bộ luật `7770f221…`. `--self-test`: cách ly **`blocked`** (1.1.1.1:443,
8.8.8.8:53, 9.9.9.9:443 đều thất bại cả TCP lẫn ICMP từ trong Android); `reset: not_configured` → `false`.

### 10.1 Lệnh khôi phục: `revert_android.py`

`sandbox/vm101/revert_android.py` (v0.1, SHA256 `7c267b78bf3163c915ac293d743dad6fc42e0f13eb486d8d0552841d642c1bb7`)
gọi API Proxmox: Rollback VM 113 về `clean` → chờ tác vụ `OK` → chờ VM `running`, hết khoá (tổng ≤ 280 s,
trong hạn 300 s của bộ chạy). **Ghim chứng chỉ** Proxmox (SHA-256): token chỉ gửi khi chứng chỉ khớp.
Cấu hình `~/lab/revert_android.json` phải `chmod 600`; secret không bao giờ in ra.

1. **API token** (Proxmox → Datacenter → Permissions → API Tokens → Add): user `DaiLam@pve`, Token ID `l4revert`.
   Nên bật *Privilege Separation* và cấp quyền **chỉ trên `/vms/113`** (Permissions → Add → API Token Permission,
   role có `VM.Snapshot.Rollback`, `VM.PowerMgmt`, `VM.Audit`, vd `PVEVMAdmin`). Nếu tài khoản không tự cấp quyền
   được, tắt Privilege Separation (token mang đúng quyền của user: chỉ VM 101 và 113). Secret chỉ hiện một lần.
2. **ufw trên VM 101** — hiện chặn cả `100.64.0.0/10`; mở đúng một đích:
   ```bash
   sudo ufw insert 1 allow out on tailscale0 to 100.107.28.55 port 8006 proto tcp comment 'Proxmox API: rollback VM 113'
   ```
3. **Vân tay chứng chỉ** (trên VM 101), đối chiếu với trình duyệt (biểu tượng ổ khoá/“Không bảo mật” → chứng chỉ → SHA-256):
   ```bash
   openssl s_client -connect 100.107.28.55:8006 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```
4. **Ghim IP Android** (bản sao lưu để NGOÀI `/etc/dnsmasq.d/` vì dnsmasq đọc mọi tệp trong đó):
   ```bash
   cp -p /etc/dnsmasq.d/labnet.conf ~/lab/bak_20261124/labnet.conf
   echo 'dhcp-host=bc:24:11:e0:ce:f7,10.10.10.106' | sudo tee -a /etc/dnsmasq.d/labnet.conf
   sudo dnsmasq --test && sudo systemctl restart dnsmasq
   ```
5. **Cấu hình** `~/lab/revert_android.json` (chmod 600) và `~/lab/layer4.env` (chmod 600):
   ```
   {"host": "100.107.28.55", "port": 8006, "node": "arya", "vmid": 113, "snapshot": "clean",
    "token_id": "DaiLam@pve!l4revert", "token_secret": "<secret>", "cert_sha256": "<vân tay bước 3>"}
   ```
   ```
   L4_RESET_COMMAND=["/home/cherry/lab-venv/bin/python","/home/cherry/lab/revert_android.py"]
   L4_EGRESS_PROBES=1.1.1.1:443,8.8.8.8:53,9.9.9.9:443,192.168.2.1:53,100.107.28.55:8006,100.108.205.41:22,100.124.52.26:445
   ```
   Không đưa `10.10.10.1` vào đầu dò: VM 101 (ufw) trả lời ICMP nên đầu dò sẽ báo `open` dù Android không ra
   được ngoài; cổng dịch vụ của VM 101 đã bị `ufw` chặn chiều vào (chỉ mở 67/udp).
6. **Kiểm**: `revert_android.py --check` → `"status": "ok", "snapshot_has_ram": true`; rồi chạy thật một lần
   (ghi thời gian); rồi `run_sample.py --self-test` phải `"ready_for_unknown_samples": true` → báo nhóm trước
   lượt mẫu độc đầu tiên.
