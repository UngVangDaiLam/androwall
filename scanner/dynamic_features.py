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


# Ne phan tich (run_sample.py v0.5 + scanner/layer4_compare.py). Trong so DE XUAT, chua hieu chinh:
# SDK chong gian lan cua app sach cung phat hien Frida, nen "nghi" chi la goi y nhe.
EVASION_OBSERVED_W = 0.35   # luot khong Frida hanh xu khac (co so sanh)
EVASION_SUSPECTED_W = 0.10  # chi co tin hieu o luot co Frida, chua so sanh duoc
NET_OBSERVED_W = 0.03       # socket cua uid app thay boi bo quan sat (ca hai che do)
EVASION_NOTE = ("Mẫu có dấu hiệu phát hiện Frida ({signals}); lượt chạy có Frida không phản ánh "
                "hành vi thật. Đây không phải bằng chứng an toàn.")
SIGNAL_TEXT = {"not_launched": "app không khởi động khi có Frida",
               "frida_session_ended": "phiên Frida bị app kết thúc",
               "process_gone_early": "tiến trình tự thoát sớm",
               "frida_words_in_logcat": "log của app nhắc tới Frida"}


def _usable(report):
    """(dung duoc, ly do). Luot co Frida can hook READY; luot khong Frida chi can hoan tat."""
    if report.get("status") != "completed":
        return False, "Tầng 4 không hoàn tất (%s)" % report.get("status")
    if report.get("dynamic_available") != 1:
        return False, "Tầng 4 không có dữ liệu động"
    if str(report.get("frida_mode") or "on") == "on" and report.get("hooks_ready") is not True:
        return False, "Hook Frida chưa sẵn sàng; không dùng kết quả"
    return True, None


def score_family_c(report):
    if not isinstance(report, dict) or report.get("layer") != 4:
        return unavailable("Không có báo cáo Tầng 4")
    nofrida = report.get("no_frida_run")
    nofrida = nofrida if isinstance(nofrida, dict) and nofrida.get("layer") == 4 else None
    main_ok, why = _usable(report)
    nf_ok = nofrida is not None and _usable(nofrida)[0]
    if not main_ok and not nf_ok:
        return unavailable(why)

    best, counts, unknown = {}, {}, set()

    def add(cap, w, ex):
        counts[cap] = counts.get(cap, 0) + 1
        if w >= best.get(cap, (-1, None))[0]:
            best[cap] = (w, ex)

    runs = [r for r, ok in ((report, main_ok), (nofrida, nf_ok)) if ok]
    for r in runs:
        events = r.get("events") if isinstance(r.get("events"), list) else []
        for e in events:
            if not isinstance(e, dict):
                continue
            raw = str(e.get("capability") or "")
            if raw not in WEIGHTS:
                if raw:
                    unknown.add(raw)
                continue
            cap, w = WEIGHTS[raw]
            add(cap, w, {"api": str(e.get("api", ""))[:200], "detail": str(e.get("detail", ""))[:300]})
        for f in r.get("dropped_files") or []:
            if not isinstance(f, dict):
                continue
            for rule in f.get("yara") or []:
                w = DROPPED_RULE_WEIGHT.get(str(rule), 0.20)
                add("dropped_code_payload", w, {"api": "dropped_file", "detail": "%s khớp %s" % (
                    str(f.get("path", ""))[:150], rule)})
        obs = r.get("observed") if isinstance(r.get("observed"), dict) else {}
        for ep in (obs.get("net_endpoints") or [])[:50]:
            if isinstance(ep, dict):
                add("network_activity", NET_OBSERVED_W, {"api": "observer:/proc/net", "detail": "%s %s:%s %s" % (
                    str(ep.get("proto", ""))[:5], str(ep.get("ip", ""))[:45], str(ep.get("port", ""))[:5],
                    str(ep.get("state", ""))[:12])})
    behaviour = any(w > 0.05 for w, _ in best.values())

    # Ne phan tich: so sanh hai luot neu co, neu khong chi la nghi.
    aa = report.get("anti_analysis") if isinstance(report.get("anti_analysis"), dict) else {}
    signals = [str(x)[:40] for x in (aa.get("signals") or [])][:6] if aa.get("suspected") else []
    evasion, comparison = None, None
    if nofrida is not None:
        from scanner.layer4_compare import compare_runs
        comparison = compare_runs(report, nofrida)
        if comparison["verdict"] == "evasion_observed":
            evasion = "observed"
            add("anti_analysis_evasion", EVASION_OBSERVED_W, {
                "api": "so sánh có/không Frida", "detail": "; ".join(comparison["reasons"])[:300]})
    if evasion is None and signals:
        evasion = "suspected"
        add("anti_analysis_evasion", EVASION_SUSPECTED_W, {
            "api": "tín hiệu lượt có Frida", "detail": ", ".join(signals)})

    remain = 1.0
    for w, _ in best.values():
        remain *= (1.0 - w)
    score = round(min(CAP, 1.0 - remain), 4)
    evidence = [{"capability": cap, "weight": w, "count": counts[cap], **ex}
                for cap, (w, ex) in sorted(best.items(), key=lambda kv: -kv[1][0])]
    notes = []
    partial = any(bool(r.get("truncated")) for r in runs)
    if partial:
        notes.append("Danh sách sự kiện bị cắt; điểm là cận dưới")
    if signals:
        notes.append(EVASION_NOTE.format(signals=", ".join(SIGNAL_TEXT.get(x, x) for x in signals)))
    if comparison is not None:
        if comparison["verdict"] == "evasion_observed":
            notes.append("Chạy lại không Frida: mẫu hành xử khác (" + "; ".join(comparison["reasons"])[:400] + ")")
        elif comparison["verdict"] == "no_difference":
            notes.append("Chạy lại không Frida: không khác lượt có Frida trên các đo đạc chung")
        else:
            notes.append("Chạy lại không Frida: chưa so sánh được (" + "; ".join(comparison["reasons"])[:200] + ")")
    if not main_ok:
        notes.append("Lượt có Frida không dùng được (%s); điểm dựa trên lượt không Frida" % why)
    if str(report.get("frida_mode") or "on") == "off":
        notes.append("Lượt chạy không Frida: không có hook API, chỉ quan sát tiến trình, kết nối, log và tệp thả ra")
    if not behaviour and not signals:
        notes.append(QUIET_NOTE)
    if unknown:
        notes.append("Capability chưa có trọng số (không tính): " + ", ".join(sorted(unknown)[:10]))
    driver = report.get("driver")
    if driver:
        notes.append("Cách tương tác: %s" % driver)
    return {"available": True, "score": score, "partial": partial, "evidence": evidence, "notes": notes,
            "quiet": not behaviour, "evasion": evasion,
            "comparison": None if comparison is None else {
                "verdict": comparison["verdict"], "reasons": comparison["reasons"][:6]}}
