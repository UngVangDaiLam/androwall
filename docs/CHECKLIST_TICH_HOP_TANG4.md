# Checklist kiểm thử tích hợp Tầng 4 v0.6 (VM 100, VM 101, VM 113)

Viết ngày 17/12/2026. Người thực hiện: Lâm. Tài liệu này kiểm bản v0.6 trên môi trường thật.
Đến lúc viết, v0.6 mới được kiểm bằng mock trên Windows, **chưa có mục nào dưới đây được chạy**.

Phạm vi:

- Chỉ dùng ứng dụng lành tính. Không chạy mẫu độc trong đợt này.
- `LAYER4_FRIDA_FALLBACK` giữ ở trạng thái **tắt**.
- Không đổi RAM, firewall, snapshot hay cấu hình mạng. Rollback VM 113 về `clean` là thao tác vận hành sẵn có.
- Kết quả đợt này chỉ trả lời "hệ thống chạy đúng không". Chưa dùng để so với con số 27/40.

Dừng ngay và không làm bước tiếp nếu gặp một trong các trạng thái: `sandbox_dirty`, `isolation_failed`,
`verify-reset` báo `failed`.

Chụp màn hình để nguyên khung, có đồng hồ hệ thống. Không chụp `.env`, `proxmox.json` hay khóa SSH.

## A. Điều kiện trước khi bắt đầu

- [ ] **A1.** Host `arya`: chạy `free -h`. RAM trống còn ít hoặc swap gần đầy thì hoãn (ngày 16/12 rollback
  từng kẹt vì hết RAM). Balloon VM 101 đang để 4096.
- [ ] **A2.** Không có ai đang quét trên web. Chỉ một nơi được bật tự khôi phục VM 113.
- [ ] **A3.** VM 113 đã Rollback về `clean`. Trên VM 101:

  ```bash
  ~/lab/layer4_gate verify-reset; echo "exit=$?"
  ```

  Đạt khi `status` là `verified` và `exit=0`.

## B. VM 101 và VM 113 (không cần web)

### B1. Sao lưu và ghi lại bản đang chạy

Trên VM 101:

```bash
mkdir -p ~/lab/bak_20261217
cp -p ~/lab/run_sample.py ~/lab/hooks.js ~/lab/layer4_gate ~/lab/bak_20261217/
sha256sum ~/lab/bak_20261217/*
```

- [ ] Ghi lại ba SHA256. Nếu đang là bản của commit `182ae3a` thì chúng bắt đầu bằng `3d87fab2`
  (`run_sample.py`), `40496490` (`hooks.js`) và `45cec33f` (`layer4_gate`). Khác cũng không sao,
  miễn là đã có bản sao lưu.

### B2. Chép ba tệp mới

Trên Windows. Bản mới nằm trong worktree, chưa có ở thư mục dự án chính:

```powershell
cd "D:\DoAn\DACS+DACN\Malware\android-malware-detection\android-malware-detection\.claude\worktrees\github-update-c0a061"
```

```powershell
& "E:\Dowload\Git\usr\bin\scp.exe" sandbox/vm101/run_sample.py sandbox/vm101/hooks.js sandbox/vm101/layer4_gate <user>@<IP_TAILSCALE_VM101>:lab/
```

Trên VM 101:

```bash
cd ~/lab && chmod 755 layer4_gate && sha256sum -c <<'EOF'
25b95078ead19832e95697d5ac9a1d38cf1e9db78437c07c6fe6c61c5081bc7a  run_sample.py
9a40f51b4e0f7b39afae798fe5087412453c87f13ce07e56a39d89e6f4f8bda8  hooks.js
105af6a2e20851fa92087a973ffe3310d7e58350aec13e354a3739cd76b4d762  layer4_gate
EOF
~/lab-venv/bin/python -m py_compile run_sample.py && echo "cu phap dat"
```

- [ ] Cả ba dòng báo `OK` và cú pháp đạt.

### B3. Tự kiểm, chưa cài ứng dụng nào

```bash
set -a; . ~/lab/layer4.env; set +a
~/lab-venv/bin/python ~/lab/run_sample.py --self-test; echo "exit=$?"
```

- [ ] `version` là `0.6`, `ready_for_unknown_samples` là `true`, `exit=0`.

### B4. BlissOS có cho đọc nhật ký Activity không (quan trọng nhất)

Bản v0.6 chỉ coi ứng dụng là đã chạy khi có bằng chứng. Với ứng dụng sạch ít hoạt động, bằng chứng
chính là nhật ký vòng đời Activity hoặc dòng cửa sổ đã vẽ. Mock không kiểm được điều này.

**Kết quả ngày 17/12 trên VM 113 (Android 13):** buffer `events` đọc được nhưng không có sự kiện
`wm_on_..._called`; dòng `ActivityTaskManager: Displayed` có, nằm trong buffer `main`. Lần thử đầu chỉ đọc
`events` và `system` nên không thấy gì. `run_sample.py` đã được sửa để đọc thêm `main`. Vì vậy trên máy này bằng
chứng giao diện là `window_displayed`, không phải `activity_callback`. Lỗi được tìm và sửa trước khi chép v0.6
lên VM 101.

```bash
D=10.10.10.106:5555
adb connect $D; adb -s $D shell id
S=$(adb -s $D shell date +%s | tr -d '\r'); echo "moc=$S"
adb -s $D shell am start -a android.settings.SETTINGS
sleep 3
echo "pid=$(adb -s $D shell pidof com.android.settings)"
adb -s $D shell "logcat -d -v threadtime -T $S.000 -b events -b system -b main | grep -E '[aw]m_on_[a-z_]+_called|Displayed ' | tail -n 10"
adb -s $D shell "pm list packages -U" | head -n 3
```

`-T` chỉ lấy nhật ký từ lúc bắt đầu thử, đúng như `run_sample.py` làm, nên dòng cũ không lọt vào.

- [ ] Có ít nhất một dòng `wm_on_..._called` hoặc `am_on_..._called` mà cột thứ ba trùng số sau `pid=`,
  hoặc một dòng `Displayed com.android.settings/...`.
- [ ] Ba dòng cuối có dạng `package:<tên> uid:<số>`. Thiếu `uid:` thì kết nối mạng sẽ không được dùng làm
  bằng chứng (`observed.uid_note` ghi "owner of the app uid unknown").
- Nếu không có dòng nào: **dừng ở đây** và gửi lại đầu ra. Khi đó nhiều ứng dụng sạch sẽ bị xếp
  `execution_unconfirmed` dù đã chạy.

### B5. Chuẩn bị ứng dụng đối chứng

Các tệp lấy từ `dataset\raw_apk\benign`:

| Ký hiệu | Tệp | Vai trò |
|---|---|---|
| S1 | `com.martinmimigames.littlemusicplayer_15.apk` | Có giao diện, có xin quyền Internet |
| S2 | `io.github.ebraminio.bouncy_1.apk` | Có giao diện, không xin quyền Internet |
| S3 | `com.zinaro.cachecleanerwidget_1.apk` | Chỉ là widget, không có launcher |
| S4 | `gplay_org.thoughtcrime.securesms.apk` | Manifest yêu cầu split, chỉ có APK gốc |

```powershell
cd "D:\DoAn\DACS+DACN\Malware\android-malware-detection\android-malware-detection\dataset\raw_apk\benign"
```

```powershell
& "E:\Dowload\Git\usr\bin\scp.exe" com.martinmimigames.littlemusicplayer_15.apk io.github.ebraminio.bouncy_1.apk com.zinaro.cachecleanerwidget_1.apk gplay_org.thoughtcrime.securesms.apk <user>@<IP_TAILSCALE_VM101>:/tmp/
```

Lệnh tóm tắt báo cáo, dán một lần vào phiên SSH:

```bash
tomtat() { python3 - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
l, f = r.get('launch') or {}, r.get('frida') or {}
print('status    ', r['status'], '| dynamic_available', r['dynamic_available'], '| coverage', r['coverage'])
print('launch    ', l.get('state'), '| execution', l.get('execution'), '| evidence', l.get('evidence'))
o = r.get('observed') or {}
print('mang      ', 'cua app', len(o.get('net_endpoints') or []), '| khong quy duoc',
      len(o.get('net_unattributed') or []), '|', o.get('uid_note'))
print('frida     ', f.get('state'), '| hooks', f.get('hooks'), '| error', f.get('error'))
for k, v in (r.get('sources') or {}).items():
    print('nguon %-8s' % k, v['status'], v['events'], v['error'] or '')
PY
}
```

### B6. Chạy từng ca

Mẫu lệnh, thay tên tệp theo bảng. Dòng `REPORT` cuối đầu ra là đường dẫn cho `tomtat`:

```bash
~/lab-venv/bin/python ~/lab/run_sample.py /tmp/com.martinmimigames.littlemusicplayer_15.apk --benign --duration 60
```

```bash
tomtat <đường dẫn report.json vừa in>
```

Mỗi ca có Frida phải chạy ngay sau một lần Rollback VM 113 về `clean` (xem mục G). Nếu chạy tiếp mà không
Rollback, bản sau 18/12 không bật Frida và ghi Frida `DEVICE_NOT_RESET`; ca đó không tính cho B6.1 hay B6.2.

| Đạt | Ca | Cách chạy | Kết quả mong đợi |
|---|---|---|---|
| [ ] | B6.1 | S1 | `completed`, `STARTED`, `execution confirmed`, `evidence` có `activity_callback` hoặc `window_displayed`; Frida `READY`; `coverage full` |
| [ ] | B6.2 | S2 | Như B6.1; nguồn `network` là `ok` với số 0, không phải `None` |
| [ ] | B6.3 | S1 thêm `--no-frida` | `completed`, `execution confirmed` **dù không có Frida**; Frida `NOT_USED`; nguồn `api` là `not_run`; `coverage partial` |
| [ ] | B6.4 | S3 | `not_launched`, `NO_LAUNCHER`, `execution not_attempted`, `coverage none` |
| [ ] | B6.5 | S4 | `install_failed`, `launch` là `MISSING_SPLIT`. Nếu Android từ chối vì lý do khác (ABI, phiên bản) thì là `INSTALL_FAILED`; ghi lại nguyên văn |
| [ ] | B6.6 | S1, gây crash chủ động (bên dưới) | `crashed_early`, `CRASHED_JAVA`, `coverage` không phải `full` |

B6.6: mở phiên SSH thứ hai, chạy lệnh này **trước**, rồi chạy S1 ở phiên thứ nhất. Lệnh chờ ứng dụng
mở rồi yêu cầu Android làm nó crash; APK không bị sửa.

```bash
P=com.martinmimigames.littlemusicplayer; until adb -s 10.10.10.106:5555 shell pidof $P | grep -q .; do sleep 0.5; done; sleep 2; adb -s 10.10.10.106:5555 shell am crash $P
```

Nếu crash tới sau 5 giây đầu thì `status` có thể là `completed` và lỗi nằm ở `launch.later_crash`. Ghi lại và chạy lại.

- [ ] **B6.7.** Không ca nào có `execution unconfirmed` mà `dynamic_available` lại là 1.
- [ ] **B6.8.** Nếu S1 hoặc S2 ra `execution_unconfirmed` trong khi nhìn thấy ứng dụng trên màn hình VM 113:
  đó là lỗi bộ thu bằng chứng. Giữ nguyên thư mục báo cáo và gửi lại, không sang phần C.
- Trạng thái `execution_unconfirmed` không có cách gây ra chắc chắn bằng ứng dụng lành tính. Trạng thái
  này hiện chỉ được kiểm bằng mock.

### B7. Dọn

- [ ] `rm /tmp/*.apk` trên VM 101, Rollback VM 113 về `clean`, rồi chạy lại A3 cho tới khi `verified`.

## C. VM 100 (web)

Phần này cần mã mới trên VM 100. VM 100 tự cập nhật từ nhánh `main`, nên đưa mã lên `main` đồng nghĩa với
triển khai. Chỉ làm khi phần B đạt và Lâm đã quyết định commit/push.

Nên cập nhật VM 101 trước rồi đến web trong cùng buổi. Web mới đọc được báo cáo của bộ chạy cũ; web cũ
chưa biết trạng thái `execution_unconfirmed` và sẽ báo lỗi chung cho trạng thái đó.

Chạy các lệnh sau trong thư mục dự án trên VM 100. Nếu VM 100 không dùng `docker compose` thì thay bằng
lệnh tương ứng.

- [ ] **C1.** Bản đang chạy đúng commit mới: `git log -1 --oneline`.
- [ ] **C2.** Fallback tắt. Đạt khi in `TAT` hoặc `0`:

  ```bash
  docker compose exec web sh -c 'echo ${LAYER4_FRIDA_FALLBACK:-TAT}'
  ```

- [ ] **C3.** Thư mục lưu trạng thái nằm trên volume. Đạt khi có một mount trùng hoặc là cha của `SCAN_FOLDER`:

  ```bash
  docker compose exec web sh -c 'echo $SCAN_FOLDER; df -h $SCAN_FOLDER'
  docker inspect $(docker compose ps -q web) --format '{{range .Mounts}}{{.Destination}} {{end}}'
  ```

  Nếu không nằm trên volume thì trạng thái còn sau `restart` nhưng **mất khi dựng lại container**.
- [ ] **C4.** Chỉ một tiến trình Gunicorn worker (`-w 1`). Nhiều worker sẽ không thấy trạng thái của nhau.

### C5. Quét trên web

| Đạt | Ca | Kết quả mong đợi |
|---|---|---|
| [ ] | S1 | Ban đầu hiện kết luận sơ bộ, sau đó tự chuyển sang kết luận cuối mà không tải lại trang. Thẻ Tầng 4 có dòng "Bằng chứng mã ứng dụng đã chạy" |
| [ ] | S3 | Báo không tìm thấy điểm mở từ giao diện. Tầng 5 **không** ghi "AN TOÀN" |
| [ ] | S4 | Báo thiếu split hoặc lý do Android từ chối. Tầng 5 **không** ghi "AN TOÀN" |
| [ ] | S1 lần hai | Chạy được ngay, không bị `awaiting_reset` |

- [ ] **C6.** Nhãn và điểm Tầng 1–3 của từng tệp giống nhau giữa bản sơ bộ và bản cuối.

### C7. Khởi động lại Flask khi job đang chạy

Lấy `task_id` trong tab Network của trình duyệt, ở yêu cầu `/api/status/<task_id>`. Lệnh khởi động lại:

```bash
docker compose restart web
```

| Đạt | Thời điểm khởi động lại | Kết quả mong đợi ở `/api/status/<task_id>` |
|---|---|---|
| [ ] | Job đã xong | HTTP 200, nội dung như trước khi khởi động lại |
| [ ] | Job đang `running` | HTTP 200, `verdict_stage` là `final`, `dynamic.reason` là `WEB_RESTARTED`; giao diện có cảnh báo |
| [ ] | Job còn `queued` (quét hai tệp liền nhau) | Như trên, `dynamic.execution` là `not_attempted` |

Sau ca `running`, lượt trên VM 101 vẫn chạy tiếp và để lại `.needs_reset`; web không nhận báo cáo của lượt đó.

- [ ] Chờ lượt trên VM 101 kết thúc, quét lại S1: web phải tự khôi phục rồi chạy được. Nếu không, Rollback
  VM 113 bằng tay và làm lại A3.
- [ ] Thư mục trạng thái không tăng quá 100 tệp:
  `docker compose exec web sh -c 'ls $SCAN_FOLDER/layer4_jobs | wc -l'`.

### C8. PDF và giao diện

- [ ] Xuất PDF của S1 (đủ dữ liệu) và S3 (thiếu dữ liệu động). Bản S3 phải có khung cảnh báo
  "thiếu bằng chứng động" và không ghi "AN TOÀN" ở kết luận cuối.
- [ ] Xuất PDF khi Tầng 4 còn chạy: có dòng "Kết luận sơ bộ".
- [ ] PDF không cắt ngang chữ, có chân trang ở trang cuối. Xuất PDF cần Internet vì thư viện tải từ CDN.
- [ ] Trang Quản lý file không hiện thư mục `layer4_jobs`. Xóa một tệp APK cũ rồi mở lại `/api/status/<task_id>`
  đã xong: vẫn HTTP 200. Không xóa APK của lượt Tầng 4 còn chờ hoặc đang chạy.
- [ ] Trang quét ở bề rộng 768, 800, 991, 1000 và 1200 px: không cuộn ngang, chữ không bị ép thành cột hẹp.

## D. Tiêu chí kết thúc

Đạt khi B2–B7 và C1–C8 đều đạt, VM 113 ở trạng thái `verified` và không còn `.sandbox_dirty`.

Chỉ sau đó mới lên kế hoạch đánh giá thực nghiệm: chạy lại đúng 40 mẫu cũ, cùng driver, thời lượng và
snapshot, rồi so với 27 `completed`, 7 `hooks_failed`, 6 `not_launched`. Phép so đó cần tách
`execution_unconfirmed` thành nhóm riêng, vì bản cũ có thể đã tính nhóm này vào `completed`.

## E. Quay lui

VM 101:

```bash
cp -p ~/lab/bak_20261217/run_sample.py ~/lab/bak_20261217/hooks.js ~/lab/bak_20261217/layer4_gate ~/lab/
```

```bash
cd ~/lab && sha256sum run_sample.py hooks.js layer4_gate bak_20261217/*
```

Web: `git revert` commit mới trên `main` rồi chờ VM 100 cập nhật. Thư mục `layer4_jobs` để lại không ảnh hưởng
bản cũ, vì bản cũ không đọc nó.

## G. Bước D: Frida chỉ chạy được phiên đầu sau Rollback (18/12/2026)

Đã chạy trên VM 101 và VM 113 với Frida 17.26.2 (CLI và server), hooks v0.5, ứng dụng đối chứng `control_nav`
(một lượt dùng `io.github.ebraminio.bouncy`). Bằng chứng nằm trong `reports/local/D1/` và `reports/local/D1R/`
trên Windows. Gói D1, báo cáo R1–R4 và G1–G3 đã chép về `reports/local/D_evidence/D_evidence_20261218.tar.gz`,
SHA-256 `98e8eb6b…75ec` khớp giữa VM 101 và Windows. Ba gói D1 bên trong khớp SHA đã ghi lúc chạy
(`cfe8655f…`, `1669b3da…`, `e7fcc37b…`).

| Lượt | Trạng thái máy | Kết quả |
|---|---|---|
| D1 `probe spawn` | ngay sau Rollback | `JAVA_READY` ở 1118 ms, `Java.perform` trả về, đủ nhịp `TICK` |
| D1 `v05 spawn` | ngay sau Rollback | `READY` |
| D1 `v05 spawn bouncy` | ngay sau Rollback | `READY` |
| R1 `run_sample` Monkey 90 s | ngay sau Rollback | `READY`, 30/30 hook, Java sẵn sàng sau 4,3 s |
| R2 | không Rollback, ngay sau R1 | chỉ có `Waiting for spawn to appear...`; `UNKNOWN`, chờ 116 s, `hooks_failed` |
| R3 | không Rollback, khởi động lại `frida-server` | bắt được spawn, `SCRIPT_LOADED`, rồi `Failed to load script: timeout was reached` |
| R4 | ngay sau Rollback | `READY`, 30/30 hook, Java sẵn sàng sau 3,6 s |

Kết luận đã kiểm: Frida gắn hook được ở phiên Frida đầu tiên sau Rollback. Phiên thứ hai trong cùng lần khởi động
thì hỏng, kể cả khi khởi động lại `frida-server`. Các giả thuyết đã loại: gọi `Java.perform` quá sớm, lỗi riêng
của một ứng dụng, lỗi của `run_sample.py`, `zygote` hoặc `system_server` bị nhiễm agent Frida (không thấy thư viện
Frida trong bộ nhớ hai tiến trình này). Cơ chế bên trong Frida gây lỗi **chưa xác định**.

Sửa trong `run_sample.py` (SHA-256 `635b20b0…a079`; bản cũ `25b95078…bc7a` lưu ở `~/lab/bak_20261218/` trên VM 101). Đã kiểm bằng mock và trên VM ngày 18/12:

1. Mỗi lượt có Frida tạo tệp `/data/local/tmp/.l4_frida_used` trước khi chạy Frida. Rollback xóa tệp này.
2. Lượt sau thấy tệp còn thì không bật Frida: dừng `frida-server`, chạy như `--no-frida`, ghi `frida_mode` là
   `off`, Frida `DEVICE_NOT_RESET`, nguồn `api` là `not_run`, kèm giới hạn yêu cầu Rollback rồi chạy lại.
   Trước đây lượt này ra `hooks_failed` và trông như lỗi hook.
3. Lệnh dừng `frida-server` đổi từ `pkill -9 -f frida-server; killall -9 frida-server` sang
   `kill -9 $(pidof frida-server)`. `pkill -f` khớp cả dòng lệnh của chính shell chạy nó nên shell bị giết trước.

Luồng mẫu chưa biết (không `--benign`) vốn đã bắt buộc Rollback và `verify-reset` trước lượt sau, nên không đổi.
Thay đổi chủ yếu ảnh hưởng các lượt `--benign` chạy liên tiếp. `LAYER4_FRIDA_FALLBACK` vẫn tắt.

- [x] **G1.** Rollback VM 113, chạy một ca có Frida: Frida `READY`, tệp `/data/local/tmp/.l4_frida_used` tồn tại.
  Kết quả: `completed`, `on`, `READY`, 30 hook, tệp có. Báo cáo `3bb5976d90c68255_20261218_102208_81223`.
- [x] **G2.** Không Rollback, chạy lại cùng ca: `frida_mode off`, Frida `DEVICE_NOT_RESET`, không có `hooks_failed`.
  Kết quả: `completed`, `off`, `DEVICE_NOT_RESET`, `api not_run`, có giới hạn nhắc Rollback, `frida-server` đã dừng.
  Báo cáo `3bb5976d90c68255_20261218_102456_81394`.
- [x] **G3.** Chạy `--no-frida` khi `frida-server` đang chạy: server dừng, lệnh không bị ngắt giữa chừng.
  Kết quả: bật lại server (PID 4340), chạy `--no-frida` ra `completed`, sau đó `pidof` không còn server.
  Báo cáo `3bb5976d90c68255_20261218_102721_81547`.

Lưu ý từ bước E: hành vi G2 đã đổi. Khi chưa Rollback mà dấu Frida còn, bộ chạy từ chối trước khi cài
(`awaiting_reset`, Frida `DEVICE_NOT_RESET`), không còn tự tắt Frida để chạy tiếp. Lượt `--benign` có
`--no-frida` vẫn được chạy.

## H. Cấu hình web Tầng 4 trên VM 100 (bước E, 18/12/2026)

Cấu hình thực tế của container `androwall-web-1`, người dùng kiểm ngày 18/12/2026:

| Biến | Giá trị hiện tại | Giá trị khi triển khai web chính thức |
|---|---|---|
| `LAYER4_DRIVER` | `agent` | `hybrid` |
| `LAYER4_DURATION` | `90` | `90` |
| `LAYER4_FRIDA` | chưa thiết lập (mặc định `on`) | `on` |
| `LAYER4_FRIDA_FALLBACK` | chưa thiết lập (mặc định tắt) | `0` |

Chưa thay đổi cấu hình VM 100.

Tương thích với source mới (kiểm bằng test `test_vm100_current_and_target_config` trong
`tests/test_layer4_web_v03.py`):

- Cả hai bộ giá trị đều hợp lệ.
- `hybrid` gọi gate `run 90 hybrid`. Gate chạy `run_sample.py --driver agent --monkey-fallback`: Agent điều khiển,
  Monkey chỉ bổ sung trong cùng 90 giây. Hạn chờ phía web giống driver `agent` (90 + 1420 + truyền tệp).
- `LAYER4_FRIDA_FALLBACK=0` giữ fallback tắt, kể cả khi bật `LAYER4_AUTO_RESET=1`.
- `LAYER4_DRIVER=agent` hiện tại vẫn hợp lệ: chỉ Agent, không có Monkey bổ sung.

Lưu ý khi VM 101 đã chạy bộ chạy mới mà VM 100 chưa cập nhật:

- Web hiện tại gửi `run 90 agent`, nên dùng Agent B6.9 mới nhưng không có Monkey bổ sung.
- Web cũ chưa có câu cảnh báo tiếng Việt cho `DEVICE_NOT_RESET`. Trạng thái `awaiting_reset` vẫn đi theo
  luồng tự khôi phục sẵn có.
- `hybrid` chỉ dùng được sau khi cả VM 101 và VM 100 đã cập nhật. Gate cũ trả `bad_request` cho driver lạ.

- [ ] **H1.** Trước khi đổi sang `hybrid`, E1 trên VM 101 đã đạt và VM 100 đã chạy commit mới.
- [ ] **H2.** Sau khi đổi, kiểm lại bốn biến trong container:

  ```bash
  docker compose exec web sh -c 'echo $LAYER4_DRIVER $LAYER4_DURATION ${LAYER4_FRIDA:-on} ${LAYER4_FRIDA_FALLBACK:-TAT}'
  ```

  Kết quả mong đợi: `hybrid 90 on 0`.

## I. Quyết định đã chốt về cách điều khiển app (18/12/2026)

Hai quyết định sau đã được chủ dự án chốt chính thức và không cần xin duyệt lại:

1. **Driver Agent và Hybrid không cài APK với `-g`.** Quyền runtime chỉ được cấp khi Agent gặp hộp thoại
   hệ thống và bấm cho phép, giống người dùng thật. Driver Monkey độc lập (nhóm đối chứng) vẫn cài với `-g`
   vì Monkey không trả lời được hộp thoại quyền.
2. **Chưa có chức năng nhập dữ liệu giả vào form.** Agent chỉ có ba hành động: tap, wait, done. Các ô nhập
   liệu bị bỏ trống, nên luồng nào cần nhập chữ (đăng nhập, đăng ký, tìm kiếm) sẽ không được khám phá. Đây là
   giới hạn đã biết, được ghi trong báo cáo của từng lượt chạy, và là hướng phát triển tương lai.

## F. Bảng ghi kết quả

| Mục | Giờ | Kết quả thực tế | Đường dẫn báo cáo hoặc ảnh | Đạt / Không đạt |
|---|---|---|---|---|
| | | | | |
