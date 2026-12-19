# Tầng 4 — đưa bản v0.3 lên VM 101 (Lâm tự làm)

> Địa chỉ và tên người dùng thật được thay bằng chỗ trống `<IP_TAILSCALE_VM101>`, `<IP_PROXMOX>`, `<IP_NAS>`, `<IP_DAU_DO>`, `<IP_LAN_VM101>`, `<IP_ROUTER_LAN>`, `<user>` vì repo công khai. Giá trị thật ghi ở bản cục bộ `reports/local/E7_20261219/GIA_TRI_THAT_PLACEHOLDER.md` (không đưa lên Git).

> **Cập nhật 17/12 — v0.6 (theo dõi vòng đời, mốc Frida, trạng thái từng nguồn).** Cần chép lại ba tệp
> `run_sample.py`, `hooks.js` và `layer4_gate` vào `~/lab/`; nhớ sao lưu bản đang chạy trước khi chép.
> Biến mới, không bắt buộc, trong `~/lab/layer4.env`: `L4_LAUNCH_WAIT_S` là số giây chờ ứng dụng khởi chạy
> (1 đến 20, mặc định 15). Lượt đối chứng không Frida dùng lại `LAYER4_FRIDA_FALLBACK=1` trên VM 100 và cần
> `LAYER4_AUTO_RESET=1`; mỗi mẫu có nhiều nhất một lượt. Bản này mới được kiểm bằng mock, chưa chạy trên
> VM 101/VM 113.
>
> Trạng thái mới `execution_unconfirmed`: có tiến trình của ứng dụng nhưng không có bằng chứng mã ứng dụng đã
> chạy. Lượt này có `dynamic_available: 0` và không tính là chạy thành công. Bằng chứng nằm ở `launch.evidence`
> (callback Activity, cửa sổ đã vẽ, sự kiện API, kết nối mạng, tệp thả ra, mã ứng dụng trong vết crash); kết luận ở
> `launch.execution`. Nhật ký chỉ tính từ lúc bắt đầu lượt và phải đúng PID hoặc đúng package. Kết nối chỉ tính khi
> UID thuộc riêng ứng dụng; nếu không, nó nằm ở `observed.net_unattributed`. Tệp thả ra chỉ tính khi nằm trong
> `/data/data/<package>`. Tệp ở `/sdcard` hay `/data/local/tmp` vẫn được quét YARA nhưng không chứng minh ứng dụng đã
> chạy. Lệnh chép, SHA256 và các bước kiểm nằm trong `docs/CHECKLIST_TICH_HOP_TANG4.md`.

> **Cập nhật 10/12 — v0.5 (mẫu phát hiện Frida + chạy hàng loạt).** `run_sample.py` và `layer4_gate` lên
> v0.5; SHA256 mới, cách chép và cách chạy nằm trong `docs/TANG4_NE_FRIDA_VA_HANG_LOAT_20261210.md`.

> **Cập nhật 24/11 — v0.4, phương án A (khôi phục bên ngoài + kiểm lại).** VM 101 **không** nói chuyện với
> Proxmox, nên `L4_RESET_COMMAND` để trống: sau mỗi mẫu lạ, Lâm Rollback VM 113 bằng tay rồi chạy
> `layer4_gate verify-reset`. Xem **mục 11**. Các mục 1–10 bên dưới giữ nguyên làm lịch sử v0.3.
>
> **Cập nhật 24/11 (tối) — phương án B trên web (tự khôi phục).** Bộ kết nối web trên laptop có thể tự
> Rollback VM 113 qua API Proxmox rồi gọi `layer4_gate verify-reset`; VM 101 vẫn không có token và vẫn
> không tới được Proxmox. Mặc định **tắt**; bật theo **mục 12**.

Bản trong repo: `sandbox/vm101/` (run_sample.py **v0.4**, hooks.js v0.3, layer4_gate **v0.4**) cùng gói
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
ssh <user>@<IP_TAILSCALE_VM101>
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
scp sandbox\vm101\run_sample.py sandbox\vm101\hooks.js sandbox\vm101\layer4_gate sandbox\vm101\agent_script.json <user>@<IP_TAILSCALE_VM101>:lab/
scp sandbox\__init__.py sandbox\adb.py sandbox\agent.py sandbox\dropped_files.py sandbox\models.py sandbox\ui_tree.py sandbox\run_agent.py sandbox\monkey.py <user>@<IP_TAILSCALE_VM101>:lab/sandbox/
scp scanner\rules\layer2.yar <user>@<IP_TAILSCALE_VM101>:lab/rules/
```

Các tệp này luôn là LF (`.gitattributes`: `sandbox/** text eol=lf`), nên SHA256 dưới đây đúng với
bản trong Git và bản trên đĩa.

## 3. Trên VM 101: kiểm SHA256, quyền chạy, thư viện

```bash
cd ~/lab && chmod 755 layer4_gate && sha256sum -c <<'EOF'
a2dc40f392399b10c171422166fcb1cfe57b08b7c24743d51ef3f723dc786807  run_sample.py
9a40f51b4e0f7b39afae798fe5087412453c87f13ce07e56a39d89e6f4f8bda8  hooks.js
219361e16cdbec9ea37b57e92658c29f1a47088fb7f26fbdf42f0683404b4285  layer4_gate
fe500da7038da8763a26c5bc62a19dd58c67b22b4b6cb19bdd873475ddb3968e  agent_script.json
8fef58dab6b52a40e0570215223420c7d813903ac7570a86725e3e4638d05fa1  sandbox/__init__.py
8806330eb4316769f7203660f84ae14da8fc09edbda0e82432808c6d6b600830  sandbox/adb.py
c73563a397f2926e9218ea5ff95f0931b899bb792374e98aadd0fade42a98a3c  sandbox/agent.py
07a1235f5dc4bbcb612dd6ee43b73dc0e9549757d7565fa4072a03174be2caea  sandbox/dropped_files.py
e6b125308faefa8088adc94bd8f17ff0bf0b6cbfd5b2ef91cc75abdd69ca2787  sandbox/models.py
d8a89a93f3ebd4985700a849f4336989811b8596284e6286f850a19dab4da0dc  sandbox/monkey.py
b0755f283f55f4fe460c576fd1641d14070ff8edcaa4265b720aa31231685751  sandbox/ui_tree.py
ba9595a7cac4f3b62aac5ff81ba8ead521ab4e9619d1c65c54ab757fb74a916c  sandbox/run_agent.py
7770f2215cb39409535b9b92a99c391a534318ea81d073ee099ae3b8709bdb68  rules/layer2.yar
EOF
~/lab-venv/bin/python -c "import yara; print(yara.__version__)" || ~/lab-venv/bin/python -m pip install yara-python
```

## 4. Kiểm tra không chạy APK nào

```bash
cd ~/lab
~/lab-venv/bin/python -m py_compile run_sample.py && python3 -c "import ast; ast.parse(open('layer4_gate').read())"
~/lab-venv/bin/python -c "import sys; sys.path.insert(0, '$HOME/lab'); import sandbox.agent, sandbox.monkey, sandbox.dropped_files, sandbox.adb; print('sandbox ok')"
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
L4_RESET_COMMAND=["/home/<user>/lab/revert_android.sh"]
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

Từ bước E (chưa triển khai VM 100): bỏ trống `LAYER4_DRIVER` thì mặc định là `hybrid` (Agent điều khiển,
Monkey chỉ bổ sung khi Agent bế tắc, chung một thời lượng; gate chạy `run_sample.py --driver agent
--monkey-fallback`). Ghi rõ `LAYER4_DRIVER=monkey` thì giữ nguyên cách chạy cũ. Frida fallback
(`LAYER4_FRIDA_FALLBACK`) là đường riêng, vẫn tắt.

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

### 10.1 Lệnh khôi phục: `revert_android.py` (KHÔNG dùng trên VM 101 — xem mục 11)

> Quyết định 24/11: VM 101 không được nói chuyện với Proxmox (không mở ufw tới `:8006`, không để token
> trên VM 101). Phần dưới chỉ còn là tài liệu cho **phương án B** sau này: cùng phần gọi API + ghim chứng
> chỉ, nhưng chạy **trên laptop**, không phải trên VM 101.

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
   sudo ufw insert 1 allow out on tailscale0 to <IP_PROXMOX> port 8006 proto tcp comment 'Proxmox API: rollback VM 113'
   ```
3. **Vân tay chứng chỉ** (trên VM 101), đối chiếu với trình duyệt (biểu tượng ổ khoá/“Không bảo mật” → chứng chỉ → SHA-256):
   ```bash
   openssl s_client -connect <IP_PROXMOX>:8006 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```
4. **Ghim IP Android** (bản sao lưu để NGOÀI `/etc/dnsmasq.d/` vì dnsmasq đọc mọi tệp trong đó):
   ```bash
   cp -p /etc/dnsmasq.d/labnet.conf ~/lab/bak_20261124/labnet.conf
   echo 'dhcp-host=bc:24:11:e0:ce:f7,10.10.10.106' | sudo tee -a /etc/dnsmasq.d/labnet.conf
   sudo dnsmasq --test && sudo systemctl restart dnsmasq
   ```
5. **Cấu hình** `~/lab/revert_android.json` (chmod 600) và `~/lab/layer4.env` (chmod 600):
   ```
   {"host": "<IP_PROXMOX>", "port": 8006, "node": "arya", "vmid": 113, "snapshot": "clean",
    "token_id": "DaiLam@pve!l4revert", "token_secret": "<secret>", "cert_sha256": "<vân tay bước 3>"}
   ```
   ```
   L4_RESET_COMMAND=["/home/<user>/lab-venv/bin/python","/home/<user>/lab/revert_android.py"]
   L4_EGRESS_PROBES=1.1.1.1:443,8.8.8.8:53,9.9.9.9:443,<IP_ROUTER_LAN>:53,<IP_PROXMOX>:8006,<IP_NAS>:445
   ```
   Không đưa **địa chỉ nào của chính VM 101** vào đầu dò (`10.10.10.1`, `<IP_LAN_VM101>`, `<IP_TAILSCALE_VM101>`):
   gói tới đó là chiều vào VM 101, ufw cho phép ping nên đầu dò báo `open` dù Android không ra được ngoài;
   cổng dịch vụ của VM 101 đã bị `ufw` chặn chiều vào từ `10.10.10.0/24` (chỉ mở 67/udp).
6. **Kiểm**: `revert_android.py --check` → `"status": "ok", "snapshot_has_ram": true`; rồi chạy thật một lần
   (ghi thời gian); rồi `run_sample.py --self-test` phải `"ready_for_unknown_samples": true` → báo nhóm trước
   lượt mẫu độc đầu tiên.

## 11. Phương án A: khôi phục bên ngoài + kiểm lại (v0.4, chốt 24/11)

VM 101 tách hẳn khỏi hypervisor. Chỉ Lâm (trên Proxmox) mới Rollback được VM 113. Nguyên tắc giữ nguyên:
**không mẫu lạ nào được chạy khi mẫu trước chưa được dọn sạch và kiểm chứng.**

### 11.1 Bộ chạy làm gì

- `~/lab/layer4.env` **không** có dòng `L4_RESET_COMMAND` → chế độ khôi phục bên ngoài.
- Mẫu lạ (không `--benign`) qua được kiểm cách ly → **trước khi cài** ghi `~/lab/.needs_reset` (JSON: SHA256,
  danh sách gói bên thứ ba trước khi cài). Bộ chạy có chết giữa chừng thì cờ vẫn còn.
- Chạy xong (kể cả cài lỗi, app không mở): gỡ app như thường, rồi để một **tệp mốc** ngẫu nhiên
  `/data/local/tmp/.l4_canary_<16 hex>` trên Android và ghi đường dẫn vào cờ. Báo cáo có
  `reset: {"status": "awaiting_external"}`; web hiện "Sandbox đang chờ khôi phục … trước lượt kế tiếp".
- Còn cờ `.needs_reset` → **mọi** lượt (kể cả `--benign`) bị từ chối ngay, không chạm tới thiết bị:
  trạng thái `awaiting_reset`, web hiện "Sandbox đang chờ khôi phục: cần rollback VM 113 về clean rồi chạy
  layer4_gate verify-reset".

### 11.2 Sau mỗi mẫu lạ (Lâm làm)

1. Proxmox → VM 113 → Snapshots → `clean` → **Rollback** (chờ `TASK OK`).
2. Trên VM 101:
   ```bash
   ~/lab/layer4_gate verify-reset; echo "exit=$?"
   ```
   Gate giữ cùng khoá với lượt chạy, gọi `run_sample.py --verify-reset` và in một dòng JSON
   (`status`, `note`, `verify.checks`). Kiểm: adb có **root**; **không còn gói** nào ngoài danh sách trước khi
   cài; **tệp mốc đã mất** (đĩa thật sự quay về snapshot — chỉ gỡ app thì tệp mốc vẫn còn); vẫn **chặn mạng**
   (mọi đầu dò `L4_EGRESS_PROBES` thất bại).

| `status` | exit | Nghĩa | Làm gì |
|---|---|---|---|
| `verified` | 0 | Đạt: xoá `.needs_reset`, ghi `~/lab/.last_reset_verified` | Chạy mẫu tiếp được |
| `device_unavailable` / `retry` | 1 | Android chưa lên / adb chưa trả lời; cờ **giữ nguyên** | Đợi 30 s, chạy lại |
| `failed` | 1 | Tệp mốc còn, gói lạ còn, mạng mở hoặc cờ hỏng → ghi `.sandbox_dirty` (cờ `.needs_reset` vẫn giữ) | Rollback lại, `rm ~/lab/.sandbox_dirty`, chạy lại `verify-reset` |
| `sandbox_dirty` | 1 | Đang có cờ bẩn | Như dòng trên |

Quên Rollback mà chạy `verify-reset` → `failed` (tệp mốc còn) → sandbox bẩn: đây là chủ ý.

### 11.3 Lần đầu / kiểm tổng

```bash
# sau khi chép bản v0.4 (SHA256 ở mục 3) và Rollback VM 113 về clean
# layer4.env KHÔNG có L4_RESET_COMMAND = chế độ khôi phục bên ngoài.
# Đầu dò: không dùng địa chỉ của chính VM 101 (xem 10.1 bước 5).
cat > ~/lab/layer4.env <<'EOF'
L4_EGRESS_PROBES=1.1.1.1:443,8.8.8.8:53,9.9.9.9:443,<IP_ROUTER_LAN>:53,<IP_PROXMOX>:8006,<IP_NAS>:445
EOF
chmod 600 ~/lab/layer4.env
~/lab/layer4_gate verify-reset                       # chưa có mẫu nào chờ: chỉ kiểm root + mạng, ghi mốc
set -a; . ~/lab/layer4.env; set +a
~/lab-venv/bin/python ~/lab/run_sample.py --self-test; echo "exit=$?"
```

`--self-test` ở chế độ này **không** chạy khôi phục; báo `"reset_mode": "external"` và
`"ready_for_unknown_samples": true` khi: cách ly `blocked`, không có `.sandbox_dirty`, không có `.needs_reset`,
và đã có `.last_reset_verified` (`reset.status: "external"`; chưa từng kiểm → `"never_verified"`).

### 11.4 Giới hạn đã biết

- Mỗi mẫu lạ cần một lần Rollback tay → hợp với demo, chạy ít mẫu. Chạy nhiều mẫu liên tục: phương án B
  (laptop gọi API Proxmox qua Tailscale rồi gọi `layer4_gate verify-reset` qua SSH; dùng lại phần gọi API
  và ghim chứng chỉ của `revert_android.py`). Gate đã nhận lệnh `verify-reset` qua `SSH_ORIGINAL_COMMAND`,
  nên B chỉ cần thêm bước rollback phía laptop.
- Tệp mốc chứng minh `/data` đã quay về, không chứng minh mọi phân vùng. Mẫu có root có thể tự xoá tệp
  mốc (nó được đặt sau khi gỡ app, nhưng tiến trình nền có root có thể còn) — kiểm gói và chặn mạng bù một phần.
- `--benign` khi không có `L4_RESET_COMMAND`: không ghi cờ, không khôi phục (như v0.3).

### 11.5 Kết quả chạy thử trên VM 101 (24/11/2026, 17:15–17:30)

Bản v0.4 đã chép lên VM 101, SHA256 khớp (`run_sample.py` `7c99e38b…`, `layer4_gate` `c3dfeba1…`);
`~/lab/revert_android.py` đã xoá; `~/lab/layer4.env` chỉ có `L4_EGRESS_PROBES` (6 đầu dò, xem 11.3).

| Bước | Kết quả |
|---|---|
| `verify-reset` lần đầu (chưa có mẫu chờ) | `verified`, 6/6 đầu dò `blocked` (cả `<IP_ROUTER_LAN>:53`, `<IP_PROXMOX>:8006`, `<IP_NAS>:445`) |
| `--self-test` | `version 0.4`, `reset_mode external`, `ready_for_unknown_samples: true` |
| Lượt 1 qua gate, không `--benign` (`com.aka.alarm`) | `completed`, `reset: awaiting_external`, `canary_set: true`, có `.needs_reset` |
| Lượt 2 ngay sau (`com.gluege.nightlight`) | `awaiting_reset`, không chạm thiết bị |
| `verify-reset` khi **chưa** Rollback | `failed`: tệp mốc `present` → `.sandbox_dirty` (đúng chủ ý; lặp lại 3 lần, lần nào cũng chặn) |
| Rollback VM 113 về `clean` (uptime Android 83132 s → 82558 s), `rm .sandbox_dirty`, `verify-reset` | `verified`, tệp mốc `gone`, không gói sót (5 gói = như trước khi cài), `.needs_reset` đã xoá |

Lưu ý khi Rollback trên Proxmox: phải **bấm chọn dòng `clean`** trước, nút Rollback mới sáng. Đồng hồ Android
quay về giờ chụp snapshot (10/11) sau mỗi lần Rollback — không ảnh hưởng gì, chỉ đừng đọc nhầm giờ trên máy.
Lỗi hiển thị nhỏ: `last_reset_verified.sample_sha256` in `"None"` thay vì `null` khi chưa có mẫu (sửa ở bản sau).

## 12. Phương án B: web tự Rollback + verify-reset (thêm 24/11, mặc định tắt)

Không đổi gì trên VM 101 (vẫn v0.4, vẫn `L4_RESET_COMMAND` trống). Chỉ container web trên laptop
giữ token Proxmox. Mỗi lượt quét:

1. Web gửi APK qua `layer4_gate run …` như cũ → bộ chạy ghi `.needs_reset`, đặt tệp mốc, trả báo cáo
   `reset: awaiting_external`.
2. `web/layer4_autoreset.py` gọi API Proxmox: Rollback VM 113 về `clean` (kèm `start=1`), chờ task xong
   và VM `running` (ghim chứng chỉ, dùng lại `sandbox/vm101/revert_android.py`).
3. Gọi `layer4_gate verify-reset` qua SSH (cùng khoá bị khoá vào cổng), thử lại tối đa 6 lần khi Android
   chưa lên (`device_unavailable`/`retry`/`busy_timeout`).
4. Báo cáo trên web đổi `reset` thành `auto_verified` (sạch, lượt sau chạy được ngay) hoặc `auto_failed`
   (hiện lý do; cần Lâm làm tay như mục 11.2). `failed`/`sandbox_dirty` dừng ngay, **không** thử lại và
   **không** xoá cờ bẩn.
5. Nếu lượt quét gặp `awaiting_reset` (lượt trước chưa khôi phục), web khôi phục một lần rồi chạy lại APK;
   khôi phục hỏng → không chạy APK.

Cổng vẫn là nơi duy nhất quyết định sandbox sạch: Rollback mà tệp mốc còn thì vẫn `failed`.

### 12.1 Tạo token Proxmox chỉ có quyền trên VM 113 (Lâm làm, shell của node `arya`, quyền root)

```bash
pveum role add AndroWallL4Revert --privs "VM.Audit VM.PowerMgmt VM.Snapshot.Rollback"
pveum user add l4revert@pve --comment "AndroWall Tang 4: chi rollback VM 113"
pveum acl modify /vms/113 --users l4revert@pve --roles AndroWallL4Revert
pveum user token add l4revert@pve web --privsep 1
pveum acl modify /vms/113 --tokens 'l4revert@pve!web' --roles AndroWallL4Revert
```

- Lệnh `token add` in `value` (bí mật) **một lần duy nhất** — chép ngay vào bước 12.3, không dán vào chat/nhóm.
- Proxmox cũ không có `VM.Snapshot.Rollback` → dùng `VM.Snapshot` thay thế.
- User `l4revert@pve` không cần mật khẩu (chỉ dùng token). Không dùng token của `DaiLam@pve`.

Vân tay chứng chỉ (để ghim), cũng trên node `arya`:

```bash
openssl x509 -in /etc/pve/local/pveproxy-ssl.pem -noout -fingerprint -sha256 2>/dev/null \
  || openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256
```

### 12.2 Cấu hình `proxmox.json`

```json
{"host": "<IP_PROXMOX>", "port": 8006, "node": "arya", "vmid": 113, "snapshot": "clean",
 "token_id": "l4revert@pve!web", "token_secret": "<value ở 12.1>", "cert_sha256": "<AB:CD:… ở 12.1>"}
```

### 12.3 Đặt vào volume Docker `androwall_layer4_ssh` (PowerShell trên laptop)

```powershell
docker run --rm -it -v androwall_layer4_ssh:/v alpine sh -c "cat > /v/proxmox.json && chmod 600 /v/proxmox.json && ls -l /v"
```

Dán JSON ở 12.2, Enter, rồi **Ctrl+D**. Phải thấy `-rw-------` cho `proxmox.json` (không phải 600 → bị từ chối).
Volume được gắn chỉ đọc vào `/run/layer4_ssh/` trong container, đường dẫn mặc định `/run/layer4_ssh/proxmox.json`
(đổi bằng `LAYER4_PROXMOX_CONFIG`).

### 12.4 Kiểm token mà không Rollback

```powershell
docker compose exec web python sandbox/vm101/revert_android.py --check --config /run/layer4_ssh/proxmox.json
```

Mong đợi: `"status": "ok"`, `"snapshot_has_ram": true`, `"vm_status": "running"`. Lỗi `certificate does not
match` → sai vân tay; `HTTP 401` → sai token; `HTTP 403` → thiếu quyền ở 12.1.

### 12.5 Bật

Thêm vào `.env` rồi tạo lại container (đổi `.env` cần `up -d`, `restart` không đọc lại):

```
LAYER4_AUTO_RESET=1
```

```powershell
docker compose up -d
```

Quét thử một app sạch trên web: thông báo phải có "đã tự rollback VM 113 về clean và kiểm chứng sạch".
Quét app thứ hai ngay sau phải chạy được (không còn `awaiting_reset`). Bật mà thiếu/sai `proxmox.json`
→ mọi lượt quét báo "Cấu hình bộ kết nối sandbox không hợp lệ" và **không** gửi APK.

Tắt lại: xoá dòng `LAYER4_AUTO_RESET=1` (hoặc đặt `0`) rồi `docker compose up -d` → quay về mục 11.2.
Thu hồi token: `pveum user token remove l4revert@pve web`.

### 12.6 Giới hạn

- Mỗi lượt quét dài thêm khoảng 1 phút (Rollback + Android tiếp tục từ RAM + verify-reset); hạn chót của
  job web cộng thêm tối đa 2 × 790 s.
- Chỉ chạy khi laptop đang bật web; quét bằng tay trên VM 101 vẫn phải khôi phục theo mục 11.2.
- Chứng chỉ Proxmox là Let's Encrypt (`trungtamanninhmang.xyz`, hết hạn 20/02/2027, vân tay chứng chỉ
  `b6a26787…eeb633` lấy 24/11): tự gia hạn khoảng 21/01/2027 → vân tay đổi → tự khôi phục báo `auto_failed`
  (an toàn, không gửi token). **14/01/2027 (trước buổi báo cáo 15/01)**: chạy lại 12.4; nếu `certificate does
  not match` thì lấy vân tay mới trên Chrome (ổ khoá → Chi tiết về chứng chỉ → Vân tay SHA-256 → Chứng chỉ)
  và ghi lại `proxmox.json` (12.3).
- Token nằm trên laptop: ai chiếm được laptop/container có thể Rollback/bật/tắt VM 113 (không hơn), không
  chạm được VM 101 hay VM khác.

### 12.7 Kết quả bật thật (25/11/2026, sáng)

Token `l4revert@pve!web` (privsep, chỉ `/vms/113`: `VM.Audit`, `VM.PowerMgmt`, `VM.Snapshot.Rollback`, hết hạn
31/01/2027) do người có root trên `arya` tạo; `--check` → `ok`, `snapshot_has_ram: true`. `.env` thêm
`LAYER4_AUTO_RESET=1` (sao lưu `.env.bak-20261125`), `docker compose up -d`.

| Bước | Kết quả |
|---|---|
| Lượt 1 (`com.aka.alarm`) | `device_unavailable`: Android chạy liền ~16 h sau Rollback tay hôm trước, adb từ VM 101 mất kết nối. Không cài APK |
| Một vòng tự khôi phục (Rollback + verify-reset) | `verified`, Rollback 49 s, cả vòng 91 s |
| Lượt 1 chạy lại | `completed`, cách ly `blocked`, Monkey 150/150, 0 sự kiện, `reset: auto_verified` (Rollback 53 s, vòng 95 s), tổng 214 s |
| Lượt 2 ngay sau (`au.id.colby.nfcquicksettings`) | chạy được ngay (không `awaiting_reset`), `completed`, `auto_verified` (vòng 91 s), tổng 210 s |

Chỉ **một** web được bật Tầng 4 + tự khôi phục: hai nơi cùng ra lệnh Rollback có thể cắt ngang lượt của nhau
(cổng vẫn chặn, sandbox bị đánh dấu bẩn). Nhóm dùng chung một web (Tailscale Serve hoặc LXC riêng), máy còn lại
để Tầng 4 tắt. **Sau buổi báo cáo 15/01**: `pveum user token remove l4revert@pve web` (secret đã lộ trong chat).

