# Tầng 4 — chép bản v0.2 lên VM 101 (Lâm tự làm)

Bản trong repo: `sandbox/vm101/` (run_sample.py v0.2, hooks.js v0.3, layer4_gate v0.2) cùng gói `sandbox/`
và `scanner/rules/layer2.yar`. Chưa chép gì lên VM 101. Tầng 4 trên web vẫn tắt.

**Trước khi làm:** VM 101/113 **chưa cách ly mạng**. Chỉ chạy app sạch hoặc APK tự tạo. Gate vẫn
luôn thêm `--benign`. Không đụng ufw, Tailscale, `authorized_keys` hay snapshot.

## 1. Trên VM 101: sao lưu bản đang chạy

```bash
ssh cherry@100.108.205.41
mkdir -p ~/lab/bak_20261116 ~/lab/sandbox ~/lab/rules
cp -p ~/lab/run_sample.py ~/lab/hooks.js ~/lab/layer4_gate ~/lab/bak_20261116/
sha256sum ~/lab/bak_20261116/*
```

SHA256 của bản cũ (đã chép về repo, commit `580c204`):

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

Các tệp này luôn là LF (`.gitattributes`: `sandbox/** text eol=lf`), nên SHA256 bên dưới đúng với
bản trong Git và bản trên đĩa.

## 3. Trên VM 101: kiểm SHA256, quyền chạy, thư viện

```bash
cd ~/lab && chmod 755 layer4_gate && sha256sum -c <<'EOF'
96549f750d005be873aa731d33dca00beb305deefe9098f357a84a761ed9c210  run_sample.py
6224c557ba44253c0efdab137276253c998bd58ebebaedc598ab8879e6a35bae  hooks.js
04505147fd81e83d2bc1763ef2808f1487b134af0867a99417ce42c033bc18b5  layer4_gate
c17a121bab3f99ba98478eb42fb568b885a3e8d9968a9e5e8b2708410065f06e  agent_script.json
8fef58dab6b52a40e0570215223420c7d813903ac7570a86725e3e4638d05fa1  sandbox/__init__.py
a5baa1b7ff94334aff3261f2cf2f3f4e829cc9dfb6fa7e3d6cae8a3f4147a744  sandbox/adb.py
158dc161baa610877390cd2b2d615604239b74ffbe6b5c228ad4e1465f2ab389  sandbox/agent.py
07a1235f5dc4bbcb612dd6ee43b73dc0e9549757d7565fa4072a03174be2caea  sandbox/dropped_files.py
d0a015be4f4a9cf825b1d75ede429f966f5f5a05dfadf55a69abed792817c1b0  sandbox/models.py
1555c1fedce1ff81e55a395aabbb9ff9ad44f3a091d7606970e71516e0304b14  sandbox/ui_tree.py
ba9595a7cac4f3b62aac5ff81ba8ead521ab4e9619d1c65c54ab757fb74a916c  sandbox/run_agent.py
2467564ac63f39d1bc1820290558591fb154f9b8b4028f3f4af31db198d06fa0  rules/layer2.yar
EOF
# YARA cho tep tha ra (thieu thi collect() van chay, ghi yara_status = "unavailable: ...")
~/lab-venv/bin/python -c "import yara; print(yara.__version__)" || ~/lab-venv/bin/python -m pip install yara-python
```

## 4. Trên VM 101: kiểm tra không chạy APK nào

```bash
cd ~/lab
~/lab-venv/bin/python -m py_compile run_sample.py && python3 -c "import ast; ast.parse(open('layer4_gate').read())"
~/lab-venv/bin/python -c "import sys; sys.path.insert(0, '$HOME/lab'); import sandbox.agent, sandbox.dropped_files, sandbox.adb; print('sandbox ok')"
~/lab-venv/bin/python run_sample.py --help | grep -- --driver
./layer4_gate run 9 < /dev/null          # -> {"status": "bad_request", ... "duration must be 10..600"}
./layer4_gate run 60 shell < /dev/null   # -> bad_request (driver la)
```

Hai lệnh gate trên bị từ chối ở bước đọc yêu cầu, trước khi nhận APK, nên không cài gì lên VM 113.

## 5. Chạy thử (chỉ app sạch / APK tự tạo, khi bạn quyết định)

```bash
~/lab-venv/bin/python ~/lab/run_sample.py ~/lab/<app_sach>.apk --benign --duration 60                       # monkey
~/lab-venv/bin/python ~/lab/run_sample.py ~/lab/<app_sach>.apk --benign --duration 120 --driver scripted    # kich ban co dinh
```

Xem `report.json` (in ở dòng `REPORT`): `driver`, `hooks_version` = `0.3`, `dropped_scan`,
`dropped_files`, `agent_trace` (với scripted/agent; vết đầy đủ ở `agent_trace.json` cùng thư mục).
`--driver agent` cần `--llm` (hoặc biến `L4_LLM_URL`): model nhận chữ trên màn hình. Nếu là API
đám mây thì VM 101 phải ra được Internet. Nên dùng model cục bộ.

## 6. Quay lại bản cũ

```bash
cp -p ~/lab/bak_20261116/run_sample.py ~/lab/bak_20261116/hooks.js ~/lab/bak_20261116/layer4_gate ~/lab/
```

Bản cũ không dùng `~/lab/sandbox`, `~/lab/rules`, `agent_script.json`, nên để nguyên các tệp đó cũng không sao.
