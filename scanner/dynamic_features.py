r"""Tang 4 -> ho bang chung C. Noi DUY NHAT quy bao cao chay dong thanh diem.

Dau vao: report.json cua bo chay sandbox (run_sample.py tren VM 101), da qua kiem tra cua
web/layer4_jobs.py:  {"layer": 4, "status": "completed", "hooks_ready": true, "dynamic_available": 1,
  "driver": "monkey" | "agent" | ..., "events": [{"capability", "api", "detail"}...],
  "event_count": int, "truncated": bool, "dropped_files": [{... "yara": [rule...]}] (tuy chon)}

Dau ra (hop dong cua family_arbiter.family_c_from_layer4):
  {"available": bool, "score": float|None, "partial": bool, "evidence": [...], "notes": [...]}

Nguyen tac (theo de cuong + thong nhat truoc do):
  * Bao cao khong hoan tat / hook chua san sang -> available=False, KHONG cho diem 0 gia.
  * Hoan tat nhung khong co hanh vi nao -> score 0 NHUNG kem ghi chu: "khong quan sat duoc"
    khong phai "sach" (mau co the nam im, phat hien may ao/Frida).
  * Moi capability chi tinh MOT lan (lay trong so lon nhat), gop noisy-OR, co tran.
  * Trong so la DE XUAT, chua hieu chinh tren tap sach.
"""

CAP = 0.95

# capability phat ra tu hooks.js -> (capability chung, trong so)
WEIGHTS = {
    "sms_send": ("sms_send", 0.55),
    "accessibility_abuse": ("accessibility_abuse", 0.55),
    "accessibility": ("accessibility_abuse", 0.55),
    "overlay": ("overlay", 0.45),
    "device_admin": ("device_admin", 0.45),
    "hide_icon": ("hide_icon", 0.45),
    "nfc_relay": ("nfc_relay", 0.55),
    "screen_capture": ("screen_capture", 0.45),
    "keylogging": ("keylogging", 0.55),
    "dynamic_code_loading": ("runtime_code_loading", 0.30),
    "shell_exec": ("shell_exec", 0.25),
    "root_check": ("shell_exec", 0.25),
    "dropped_code_payload": ("dropped_code_payload", 0.35),
    "network_connect": ("network_activity", 0.03),
    "crypto": ("network_activity", 0.0),
    # 16/11: ten hooks.js phat ra ma truoc day chua co trong so (bi ghi chu, khong tinh).
    # Doc du lieu don le: app sach cung lam, nen trong so THAP (de xuat, chua hieu chinh).
    "sensitive_data_read": ("sensitive_data_access", 0.15),   # query SMS/danh ba/nhat ky cuoc goi
    "clipboard_read": ("sensitive_data_access", 0.10),
    "device_id_read": ("sensitive_data_access", 0.05),
    "location_read": ("sensitive_data_access", 0.05),
    "camera_use": ("sensitive_data_access", 0.05),
    "audio_record": ("audio_capture", 0.10),
    # Tat thanh phan khong phai launcher (hooks.js v0.2 tach ra khoi hide_icon): trung tinh.
    # Capability rieng de bang chung khong hien nham la "doc du lieu nhay cam".
    "component_disable": ("component_disable", 0.0),
    # hooks.js v0.4 (06/12): trang WebView tu xa / cau noi JS. Nhieu app sach cung dung -> thap.
    "webview_remote": ("network_activity", 0.05),
    "js_bridge": ("webview_js_bridge", 0.10),
}
# Tep tha ra luc chay ma khop luat YARA nay -> capability rieng (bang chung manh hon tep tron)
DROPPED_RULE_WEIGHT = {
    "DEX_SMS_Interception": 0.45, "DEX_Accessibility_Automation": 0.45,
    "DEX_Device_Admin_Lock": 0.40, "DEX_Telegram_Bot_API": 0.35,
    "DEX_Dynamic_Load_Reflection": 0.30, "Native_DEX_Loader": 0.30,
}
QUIET_NOTE = ("Không quan sát được hành vi đáng ngờ trong lượt chạy này; mã độc có thể nằm im, "
              "chờ thao tác hoặc phát hiện máy ảo/Frida. Đây không phải bằng chứng an toàn.")


def unavailable(reason):
    return {"available": False, "score": None, "partial": False, "evidence": [], "notes": [reason]}


def score_family_c(report):
    if not isinstance(report, dict) or report.get("layer") != 4:
        return unavailable("Không có báo cáo Tầng 4")
    if report.get("status") != "completed":
        return unavailable("Tầng 4 không hoàn tất (%s)" % report.get("status"))
    if report.get("hooks_ready") is not True or report.get("dynamic_available") != 1:
        return unavailable("Hook Frida chưa sẵn sàng; không dùng kết quả")
    events = report.get("events") if isinstance(report.get("events"), list) else []
    best, counts, unknown = {}, {}, set()
    for e in events:
        if not isinstance(e, dict):
            continue
        raw = str(e.get("capability") or "")
        if raw not in WEIGHTS:
            if raw:
                unknown.add(raw)
            continue
        cap, w = WEIGHTS[raw]
        counts[cap] = counts.get(cap, 0) + 1
        if w >= best.get(cap, (-1, None))[0]:
            best[cap] = (w, {"api": str(e.get("api", ""))[:200], "detail": str(e.get("detail", ""))[:300]})
    for f in report.get("dropped_files") or []:
        if not isinstance(f, dict):
            continue
        for rule in f.get("yara") or []:
            w = DROPPED_RULE_WEIGHT.get(str(rule), 0.20)
            key = "dropped_code_payload"
            counts[key] = counts.get(key, 0) + 1
            if w > best.get(key, (-1, None))[0]:
                best[key] = (w, {"api": "dropped_file", "detail": "%s khớp %s" % (str(f.get("path", ""))[:150], rule)})
    remain = 1.0
    for w, _ in best.values():
        remain *= (1.0 - w)
    score = round(min(CAP, 1.0 - remain), 4)
    evidence = [{"capability": cap, "weight": w, "count": counts[cap], **ex}
                for cap, (w, ex) in sorted(best.items(), key=lambda kv: -kv[1][0])]
    notes = []
    partial = bool(report.get("truncated"))
    if partial:
        notes.append("Danh sách sự kiện bị cắt; điểm là cận dưới")
    if not any(w > 0.05 for w, _ in best.values()):
        notes.append(QUIET_NOTE)
    if unknown:
        notes.append("Capability chưa có trọng số (không tính): " + ", ".join(sorted(unknown)[:10]))
    driver = report.get("driver")
    if driver:
        notes.append("Cách tương tác: %s" % driver)
    return {"available": True, "score": score, "partial": partial, "evidence": evidence, "notes": notes,
            "quiet": not any(w > 0.05 for w, _ in best.values())}
