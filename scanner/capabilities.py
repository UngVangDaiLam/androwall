"""Tang 5 - Danh sach nang luc (capability) dung chung va bo gop hoc B.

Chuyen output hien co cua Tang 2/3 (code_layers.py) thanh bang chung theo capability,
KHONG can sua code cua An: neu finding da co truong 'capability' thi dung, neu chua co
thi suy ra tu rule_id (+ data_type voi Tang 3). Moi capability chi tinh MOT lan trong
hoc B du xuat hien o ca Tang 2 va Tang 3.

Cac he so SEVERITY_WEIGHT / ORIGIN_FACTOR la DE XUAT, chua hieu chinh tren tap sach.
"""

FAMILY_A, FAMILY_B, FAMILY_C = "static_structure", "code_behavior", "dynamic_behavior"

CAPABILITIES = {
    # ho B (Tang 2 + 3)
    "dynamic_code_loading": FAMILY_B,
    "native_code_loading": FAMILY_B,
    "reflection_use": FAMILY_B,
    "crypto_use": FAMILY_B,
    "encoded_payload_hint": FAMILY_B,
    "embedded_code_payload": FAMILY_B,
    "name_obfuscation_hint": FAMILY_B,
    "high_entropy_hint": FAMILY_B,
    "sms_exfiltration_risk": FAMILY_B,
    "location_exfiltration_risk": FAMILY_B,
    "device_id_exfiltration_risk": FAMILY_B,
    "phone_number_exfiltration_risk": FAMILY_B,
    "camera_exfiltration_risk": FAMILY_B,
    "clipboard_exfiltration_risk": FAMILY_B,
    "account_exfiltration_risk": FAMILY_B,
    "audio_exfiltration_risk": FAMILY_B,
    "notification_exfiltration_risk": FAMILY_B,
    "contacts_exfiltration_risk": FAMILY_B,
    "call_log_exfiltration_risk": FAMILY_B,
    "calendar_exfiltration_risk": FAMILY_B,
    # ho B - chi bao ky thuat tu luat YARA tinh bo sung 16/11/2026 (khac ho C: day la ma CO TRONG
    # APK, chua chung minh da chay; Tang 4 quan sat duoc hanh vi tuong ung thi la bang chung ho C).
    "packer_protection": FAMILY_B,
    "accessibility_automation_hint": FAMILY_B,
    "sms_interception_hint": FAMILY_B,
    "device_admin_lock_hint": FAMILY_B,
    "messaging_c2_hint": FAMILY_B,
    "anti_analysis_hint": FAMILY_B,
    # ho C (Tang 4) - de san, Tang 4 chua lam
    "accessibility_abuse": FAMILY_C,
    "overlay": FAMILY_C,
    "sms_send": FAMILY_C,
    "nfc_relay": FAMILY_C,
    "device_admin": FAMILY_C,
    "hide_icon": FAMILY_C,
    "screen_capture": FAMILY_C,
    "keylogging": FAMILY_C,
    "runtime_code_loading": FAMILY_C,     # Tang 4 thay app nap DEX luc chay
    "shell_exec": FAMILY_C,
    "dropped_code_payload": FAMILY_C,     # tep thuc thi app tha ra luc chay (quet YARA)
    "network_activity": FAMILY_C,
    # ho C - doc du lieu don le luc chay (hooks.js: sensitive_data_read, clipboard_read, device_id_read,
    # location_read, camera_use) va ghi am (audio_record). App sach cung lam -> trong so thap.
    "sensitive_data_access": FAMILY_C,
    "audio_capture": FAMILY_C,
    "component_disable": FAMILY_C,        # tat thanh phan KHONG phai launcher: trung tinh, trong so 0
    "webview_js_bridge": FAMILY_C,        # hooks.js v0.4: WebView.addJavascriptInterface (trong so thap)
    # run_sample.py v0.5: mau hanh xu khac khi co/khong Frida (hoac chi nghi o luot co Frida)
    "anti_analysis_evasion": FAMILY_C,
}

RULE_TO_CAPABILITY = {
    "dynamic_dex": "dynamic_code_loading",
    "native_loading": "native_code_loading",
    "reflection": "reflection_use",
    "crypto": "crypto_use",
    "encoded_string": "encoded_payload_hint",
    "base64_decode": "encoded_payload_hint",
    "encoded_string_reversal": "encoded_payload_hint",
    "loader_with_encoding": "dynamic_code_loading",
    "embedded_payload": "embedded_code_payload",
    "short_class_names": "name_obfuscation_hint",
    "dex_high_entropy": "high_entropy_hint",
    "resource_high_entropy": "high_entropy_hint",
    # Explicit rules emitted by scanner/rules/layer2.yar; never trust arbitrary
    # technique metadata as permission to accept an unknown rule.
    "yara_DEX_Dynamic_Load_Reflection": "dynamic_code_loading",
    "yara_DEX_Cipher_Base64": "encoded_payload_hint",
    "yara_Native_DEX_Loader": "dynamic_code_loading",
    "yara_DEX_Packer_Stub": "packer_protection",
    "yara_DEX_Accessibility_Automation": "accessibility_automation_hint",
    "yara_DEX_SMS_Interception": "sms_interception_hint",
    "yara_DEX_Device_Admin_Lock": "device_admin_lock_hint",
    "yara_DEX_Telegram_Bot_API": "messaging_c2_hint",
    "yara_DEX_Emulator_Checks": "anti_analysis_hint",
    "yara_Frida_Detection": "anti_analysis_hint",
    "yara_Native_Anti_Debug": "anti_analysis_hint",
}

# Rule hop le nhung KHONG mang capability (khong vao diem ho B). Danh sach tuong minh:
#  - display_only: luat trong layer2.yar co meta display_only = true (test kiem hai noi khop nhau);
#  - retired: luat da bo khoi layer2.yar; bao cao/cache cu van co the chua ten nay.
#  - artifact_only: phat hien muc tep cua artifact_scan (khong phai luat YARA), chi hien thi.
NO_CAPABILITY_RULES = {
    "yara_DEX_Emulator_Checks_Weak": "display_only",   # 24/11/2026: SDK chong gian lan app tai chinh
    "yara_Native_Dynamic_Linker": "retired",           # 24/11/2026: 18/75 sach vs 14/118 doc
    "decoy_dex": "artifact_only",                       # 16/12/2026: chi hien thi, chua hieu chinh vao diem ho B
}

# Tang 3: rule cung ham va rule lien ham 1 buoc (v2.3.0; v2.4.0 chi them dich Volley) cung anh xa theo loai du lieu.
# Muc nghiem trong cua lien ham thap hon (low/info) nen SEVERITY_WEIGHT tu giam dong gop.
DATA_TYPE_RULES = ("sensitive_network_same_method", "sensitive_network_call_chain")

DATA_TYPE_TO_CAPABILITY = {
    "SMS": "sms_exfiltration_risk",
    "MMS": "sms_exfiltration_risk",
    "Vị trí": "location_exfiltration_risk",
    "Định danh thiết bị": "device_id_exfiltration_risk",
    "Định danh thuê bao": "device_id_exfiltration_risk",
    "Số điện thoại": "phone_number_exfiltration_risk",
    "Camera": "camera_exfiltration_risk",
    "Clipboard": "clipboard_exfiltration_risk",
    "Tài khoản": "account_exfiltration_risk",
    "Âm thanh": "audio_exfiltration_risk",
    "Âm thanh/hình ảnh": "audio_exfiltration_risk",
    "Thông báo": "notification_exfiltration_risk",
    "Danh bạ": "contacts_exfiltration_risk",
    "Nhật ký cuộc gọi": "call_log_exfiltration_risk",
    "Lịch": "calendar_exfiltration_risk",
}

SEVERITY_WEIGHT = {"info": 0.05, "low": 0.15, "medium": 0.35}
ORIGIN_FACTOR = {"application": 1.0, "unknown": 0.6, "third_party": 0.15}
_SEV_ORDER = {"info": 0, "low": 1, "medium": 2}


def capabilities_of(finding):
    """Tra ve danh sach capability cua mot finding. Ten la hoac khong anh xa duoc -> loi."""
    cap = finding.get("capability")
    if finding.get("rule_id") in NO_CAPABILITY_RULES:
        return []
    if cap:
        caps = [cap]
    elif finding.get("rule_id") in DATA_TYPE_RULES:
        caps = []
        for dt in finding.get("data_types") or []:
            if dt not in DATA_TYPE_TO_CAPABILITY:
                raise ValueError("data_type chua co capability: %r" % dt)
            c = DATA_TYPE_TO_CAPABILITY[dt]
            if c not in caps:
                caps.append(c)
    elif finding.get("rule_id") in RULE_TO_CAPABILITY:
        caps = [RULE_TO_CAPABILITY[finding["rule_id"]]]
    else:
        raise ValueError("rule_id chua co capability: %r" % finding.get("rule_id"))
    for c in caps:
        if c not in CAPABILITIES:
            raise ValueError("capability khong co trong danh sach chung: %r" % c)
    return caps


def merge_family_b(*layers):
    """Gop findings cua cac tang (dict layer2/layer3 hoac None) theo capability.

    Tra ve {capability: {severity, origin, weight, count, rules, layers}}.
    weight = SEVERITY_WEIGHT[severity] * ORIGIN_FACTOR[origin], lay MAX giua cac finding
    (khong cong don) de mot capability khong bi dem nhieu lan. Tang vang mat bi bo qua.
    """
    merged = {}
    for layer in layers:
        if not layer or layer.get('available') is False or layer.get('status') == 'unavailable':
            continue
        for f in layer.get("findings") or []:
            sev, origin = f.get("severity"), f.get("origin", "unknown")
            if sev not in SEVERITY_WEIGHT:
                raise ValueError("severity la: %r" % sev)
            if origin not in ORIGIN_FACTOR:
                raise ValueError("origin la: %r" % origin)
            w = SEVERITY_WEIGHT[sev] * ORIGIN_FACTOR[origin]
            for cap in capabilities_of(f):
                if CAPABILITIES[cap] != FAMILY_B:
                    raise ValueError("%s khong thuoc ho B" % cap)
                m = merged.setdefault(cap, {"severity": sev, "origin": origin, "weight": 0.0,
                                            "count": 0, "rules": set(), "layers": set()})
                m["count"] += 1
                m["rules"].add(f.get("rule_id"))
                if layer.get("layer") is not None:
                    m["layers"].add(layer["layer"])
                if w > m["weight"]:
                    m.update(weight=w, severity=sev, origin=origin)
                elif w == m["weight"] and _SEV_ORDER[sev] > _SEV_ORDER[m["severity"]]:
                    m["severity"] = sev
    return merged
