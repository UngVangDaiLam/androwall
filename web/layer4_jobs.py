"""Queue Tầng 4 jobs for a configured sandbox connector.

ANDROWALL_LAYER4_COMMAND is a JSON array of command arguments. The connector
receives the saved APK path and SHA256 as its last two arguments, and writes one
runner report as UTF-8 JSON to stdout. The connector verifies the transferred APK
before running it and owns sandbox checks and snapshot reset.
"""

import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import uuid


LAYER4_STATES = {
    "disabled": "Tầng 4 chưa đưa vào sử dụng: đang hoàn thiện Monkey, YARA và agent. "
                "APK không được gửi sang sandbox.",
    "not_configured": "Tầng 4 đã bật nhưng chưa cấu hình kết nối đến sandbox.",
    "invalid": "Tầng 4 đã bật nhưng cấu hình kết nối không hợp lệ.",
    "enabled": "Tầng 4 đang bật: APK sẽ được gửi sang sandbox.",
}


def layer4_setting(environ):
    """Doc cong tac Tang 4 tu bien moi truong. Tra (chuoi lenh hoac None, trang thai).

    MAC DINH TAT. Chi khi ANDROWALL_LAYER4_ENABLED dung bang "1" thi
    ANDROWALL_LAYER4_COMMAND moi duoc dung; moi gia tri khac (trong, 0, true, yes...)
    deu la tat, de mot dong cau hinh go nham khong the lam APK bi gui sang sandbox.
    """
    if str(environ.get("ANDROWALL_LAYER4_ENABLED", "")).strip() != "1":
        return None, "disabled"
    command = environ.get("ANDROWALL_LAYER4_COMMAND")
    if not command or not command.strip():
        return None, "not_configured"
    return command, "enabled"


# Trang thai bao cao cua run_sample.py v0.3 -> loi hien cho nguoi dung (khong phai ket luan an toan).
REPORT_STATUS_MESSAGES = {
    "isolation_failed": "Sandbox chưa cách ly mạng (kiểm từ trong Android), APK không được chạy.",
    "reset_unavailable": "Sandbox chưa cấu hình khôi phục snapshot, APK không được chạy.",
    "sandbox_dirty": "Sandbox đang chờ khôi phục thủ công sau lượt trước, APK không được chạy.",
    "awaiting_reset": "Sandbox đang chờ khôi phục: cần rollback VM 113 về clean rồi chạy "
                      "layer4_gate verify-reset. APK không được chạy.",
    "device_unavailable": "Không kết nối được thiết bị Android trong sandbox.",
    "driver_unavailable": "Bộ điều khiển (Monkey/agent) trong sandbox chưa sẵn sàng.",
    "install_failed": "Sandbox không cài được APK.",
}
# Mau khong chay duoc (khong phai sandbox hong) -> trang thai "no_data": khong bao do, khong cham ho C.
NO_DATA_MESSAGES = {
    "package_unknown": "Không có dữ liệu động: đã cài APK nhưng không xác định được gói ứng dụng.",
    "not_launched": "Không có dữ liệu động: ứng dụng không khởi động (không có màn hình chính "
                    "hoặc không chạy được trên máy ảo).",
    "hooks_failed": "Không có dữ liệu động: Frida không gắn được hook vào ứng dụng này.",
}
NO_DATA_NOTE = "Đây không phải kết luận an toàn."
# install_failed: ly do that cua Android nam trong limitations (run_sample.py ghi lai loi adb).
MISSING_SPLIT_MESSAGE = ("APK này chỉ là phần base của một gói tách (App Bundle), thiếu split nên Android "
                         "không cho cài.")
# Khoi phuc ngoai (run_sample.py v0.4, khong co L4_RESET_COMMAND): luot nay xong nhung sandbox
# cho rollback tay + verify-reset truoc luot ke tiep.
AWAITING_RESET_NOTE = ("Sandbox đang chờ khôi phục (rollback VM 113 về clean rồi chạy "
                       "layer4_gate verify-reset) trước lượt kế tiếp.")
# Tu khoi phuc (web/layer4_autoreset.py, LAYER4_AUTO_RESET=1).
AUTO_RESET_OK_NOTE = "Sandbox đã tự rollback VM 113 về clean và kiểm chứng sạch (verify-reset)."
AUTO_RESET_BACKGROUND_NOTE = ("VM 113 đang tự rollback về clean ở chế độ chạy ngầm; lượt quét kế "
                              "tiếp sẽ tự chờ rollback và kiểm chứng sạch xong rồi mới chạy.")
AUTO_RESET_FAILED_NOTE = ("Tự khôi phục sandbox thất bại ({reason}): cần rollback VM 113 thủ công "
                          "rồi chạy layer4_gate verify-reset.")


def _auto_reset_reason(reset):
    auto = reset.get("auto") if isinstance(reset, dict) else None
    if not isinstance(auto, dict):
        return "không rõ"
    parts = [str(auto.get("status") or "")[:30], str(auto.get("gate_status") or "")[:30]]
    return " / ".join(part for part in parts if part and part != "None") or "không rõ"
# Ma thoat cua web/layer4_connector.py.
CONNECTOR_EXIT_MESSAGES = {
    2: "Cấu hình bộ kết nối sandbox không hợp lệ.",
    3: "Sandbox không tạo được báo cáo (bận, quá giờ hoặc lỗi bộ chạy).",
    4: "Lỗi SSH hoặc phản hồi không hợp lệ từ sandbox.",
}
# Du phong ngoai han chot cua bo ket noi (bo ket noi tu dung truoc).
JOB_MARGIN_S = 60


def _no_data_message(report):
    """Ly do mau khong cho du lieu dong, hoac None neu loi thuoc ve sandbox (van bao do)."""
    status = report.get("status")
    if status == "crashed_early":
        crash = str(report.get("crash") or "")[:300]
        text = ("Ứng dụng chạy rồi crash, thu được một phần hành vi. Lỗi: %s." % crash.rstrip(".") if crash
                else "Ứng dụng chạy rồi tự thoát, thu được một phần hành vi.")
    elif status == "install_failed":
        # Khong co ma INSTALL_* (adb mat ket noi, qua gio) hoac het dung luong: loi cua sandbox.
        why = str(report.get("limitations"))
        code = re.search(r"INSTALL_[A-Z0-9_]+", why)
        if code is None or "INSUFFICIENT_STORAGE" in why:
            return None
        text = (MISSING_SPLIT_MESSAGE if code[0] == "INSTALL_FAILED_MISSING_SPLIT"
                else "Không có dữ liệu động: Android từ chối cài APK này (%s)." % code[0])
    elif status in NO_DATA_MESSAGES:
        text = NO_DATA_MESSAGES[status]
    else:
        return None
    return "%s %s (%s)" % (text, NO_DATA_NOTE, status)


def _reset_note(report):
    reset = report.get("reset") if isinstance(report.get("reset"), dict) else {}
    status = reset.get("status")
    if status == "auto_failed":
        return " " + AUTO_RESET_FAILED_NOTE.format(reason=_auto_reset_reason(reset))
    note = {"awaiting_external": AWAITING_RESET_NOTE, "auto_background": AUTO_RESET_BACKGROUND_NOTE,
            "auto_verified": AUTO_RESET_OK_NOTE}.get(status)
    return " " + note if note else ""


class Layer4ReportError(Exception):
    """An error suitable for display in the scan UI."""


class Layer4Jobs:
    def __init__(self, setting, statuses, environ=None):
        self.statuses = statuses
        self.command = json.loads(setting) if setting else []
        if not isinstance(self.command, list) or any(
            not isinstance(arg, str) or not arg or "\0" in arg for arg in self.command
        ):
            raise ValueError("ANDROWALL_LAYER4_COMMAND phải là mảng JSON chứa các đối số.")
        # Han chot = cua bo ket noi (thoi luong + phan them cua driver + truyen) + du phong.
        # Sai LAYER4_DURATION/LAYER4_DRIVER -> ValueError ngay luc khoi dong (trang thai invalid).
        from web.layer4_connector import budget_s
        self.timeout = (budget_s(os.environ if environ is None else environ) + JOB_MARGIN_S
                        if self.command else None)

        self.pending = queue.Queue(maxsize=4)
        if self.command:
            threading.Thread(target=self.work, daemon=True, name="androwall-layer4").start()

    def submit(self, filepath, sha256, on_complete=None):
        """on_complete(trang_thai_hoan_tat) -> dict them vao trang thai (vd. Tang 5 tinh lai).
        Loi trong on_complete khong lam hong ket qua Tang 4."""
        if not self.command:
            return None

        task_id = str(uuid.uuid4())
        self.statuses[task_id] = {"status": "queued", "message": "Đã xếp hàng phân tích động."}
        try:
            self.pending.put_nowait((task_id, filepath, sha256, on_complete))
        except queue.Full:
            self.statuses[task_id] = {"status": "error", "message": "Hàng đợi Tầng 4 đã đầy."}
        return task_id

    def work(self):
        while True:
            task_id, filepath, sha256, on_complete = self.pending.get()
            try:
                self.statuses[task_id] = {
                    "status": "running", "message": "Đang chạy APK trong sandbox."
                }
                state = self.run(filepath, sha256)
                if on_complete is not None and state["status"] == "completed":
                    try:
                        state.update(on_complete(state) or {})
                    except Exception as exc:     # Tang 5 tinh lai hong: van giu ket qua Tang 4
                        state["rearbitrate_error"] = ("Không tính lại được Tầng 5 (%s)."
                                                     % type(exc).__name__)
                self.statuses[task_id] = state
            except subprocess.TimeoutExpired:
                self.statuses[task_id] = {
                    "status": "error", "message": "Tầng 4 hết thời gian chờ báo cáo."
                }
            except Layer4ReportError as exc:
                self.statuses[task_id] = {"status": "error", "message": str(exc)}
            except (OSError, ValueError):
                self.statuses[task_id] = {
                    "status": "error",
                    "message": "Tầng 4 không đọc được APK hoặc phản hồi từ bộ kết nối.",
                }
            finally:
                self.pending.task_done()

    def run(self, filepath, sha256):
        with open(filepath, "rb") as apk:
            if hashlib.file_digest(apk, "sha256").hexdigest() != sha256:
                raise Layer4ReportError("SHA256 của APK đã lưu không khớp với lượt quét.")

        result = subprocess.run(
            [*self.command, filepath, sha256],
            capture_output=True, timeout=self.timeout, encoding="utf-8", check=False,
        )
        if result.returncode:
            raise Layer4ReportError(CONNECTOR_EXIT_MESSAGES.get(
                result.returncode, "Bộ kết nối sandbox trả lỗi."))

        report = json.loads(result.stdout)
        if not isinstance(report, dict) or report.get("layer") != 4:
            raise Layer4ReportError("Bộ kết nối trả báo cáo Tầng 4 không hợp lệ.")
        if report.get("sha256") != sha256:
            raise Layer4ReportError("SHA256 của báo cáo Tầng 4 không khớp với APK.")
        # Luot co Frida that bai/khong hook duoc nhung luot chay lai KHONG Frida hoan tat
        # (bo ket noi, LAYER4_FRIDA_FALLBACK=1): dung ket qua luot 2.
        second = report.get("no_frida_run")
        second_ok = (isinstance(second, dict) and second.get("layer") == 4
                     and second.get("sha256") == sha256 and second.get("status") == "completed"
                     and second.get("dynamic_available") == 1)
        if report.get("status") != "completed" and not second_ok:
            status = report.get("status")
            reset = report.get("reset")
            if (status == "awaiting_reset" and isinstance(reset, dict)
                    and reset.get("status") == "auto_failed"):
                raise Layer4ReportError(
                    AUTO_RESET_FAILED_NOTE.format(reason=_auto_reset_reason(reset))
                    + " APK không được chạy. (awaiting_reset)")
            no_data = _no_data_message(report)
            if no_data is not None:
                events = [e for e in (report.get("events") or []) if isinstance(e, dict)]
                count = report.get("event_count")
                return {"status": "no_data", "message": no_data + _reset_note(report),
                        "report": _report_summary(
                            report, events, count if type(count) is int else len(events))}
            if status in REPORT_STATUS_MESSAGES:
                raise Layer4ReportError(f"{REPORT_STATUS_MESSAGES[status]} ({status})")
            raise Layer4ReportError("Sandbox không hoàn tất lượt chạy.")
        frida_on = str(report.get("frida_mode") or "on") == "on"
        if report.get("status") == "completed" and frida_on and not second_ok and (
                report.get("dynamic_available") != 1 or report.get("hooks_ready") is not True):
            raise Layer4ReportError("Báo cáo Tầng 4 thiếu xác nhận hook sẵn sàng.")
        if report.get("status") == "completed" and not frida_on and report.get("dynamic_available") != 1:
            raise Layer4ReportError("Báo cáo Tầng 4 (không Frida) thiếu dữ liệu động.")

        events = report.get("events")
        event_count = report.get("event_count")
        if (
            not isinstance(events, list) or type(event_count) is not int
            or event_count < len(events)
            or (event_count != len(events) and report.get("truncated") is not True)
            or any(not isinstance(event, dict) for event in events)
        ):
            raise Layer4ReportError("Danh sách sự kiện trong báo cáo Tầng 4 không hợp lệ.")

        from scanner.dynamic_features import score_family_c
        family_c = score_family_c(report)
        message = "Đã hoàn tất phân tích động."
        if family_c.get("evasion") == "observed":
            message += " Mẫu hành xử khác khi có Frida (né phân tích); đã dùng thêm lượt chạy không Frida."
        elif family_c.get("evasion") == "suspected":
            message += " Nghi mẫu phát hiện Frida; kết quả lượt có Frida có thể không đầy đủ."
        elif not frida_on:
            message += " Lượt chạy không dùng Frida (chỉ quan sát tiến trình, kết nối, log, tệp thả ra)."
        message += _reset_note(report)
        return {
            "status": "completed",
            "message": message,
            "family_c": family_c,
            "report": _report_summary(report, events, event_count),
        }


def _report_summary(report, events, event_count):
    """Phan bao cao gui ra the Tang 4 (da cat ngan)."""
    return {
        "driver": str(report.get("driver") or "")[:40],
        "frida_mode": "on" if str(report.get("frida_mode") or "on") == "on" else "off",
        "anti_analysis": _anti_summary(report.get("anti_analysis")),
        "no_frida_run": _second_summary(report.get("no_frida_run")),
        "observed": _observed_summary(report.get("observed")),
        "isolation": str((report.get("isolation") or {}).get("status") or "")[:20],
        "reset": str((report.get("reset") or {}).get("status") or "")[:20],
        "agent": _agent_summary(report.get("agent_trace")),
        "monkey": _small_dict(report.get("monkey"), (
            "requested_events", "events_injected", "crashed", "anr", "timed_out")),
        "dropped_files": [
            {"path": str(item.get("path", ""))[:300],
             "yara": [str(rule)[:80] for rule in (item.get("yara") or [])][:10]}
            for item in (report.get("dropped_files") or [])[:20] if isinstance(item, dict)
        ],
        "limitations": [str(item)[:300] for item in (report.get("limitations") or [])][:12],
        "event_count": event_count,
        "events": [
            {key: str(event.get(key, ""))[:500] for key in ("capability", "api", "detail")}
            for event in events[:50]
        ],
    }


def rearbitrate_callback(result):
    """Ham goi lai cho Layer4Jobs: khi Tang 4 xong (bat dong bo, sau khi bao cao tinh da tra),
    tinh lai Tang 5 voi diem ho C. Giu ban sao dau vao de lan quet sau khong anh huong."""
    import copy
    arbiter = copy.deepcopy(result.get('arbiter'))
    tang5 = copy.deepcopy(result.get('tang5'))

    def on_complete(state):
        family_c = state.get('family_c')
        if not family_c:
            return {}
        out = {}
        if arbiter and arbiter.get('families') and not arbiter.get('error'):
            from scanner.family_arbiter import add_family_c
            out['arbiter'] = add_family_c(arbiter, family_c)
        if tang5 and not tang5.get('error'):
            t = copy.deepcopy(tang5)
            count = (state.get('report') or {}).get('event_count')
            if family_c.get('available') and family_c.get('score') is not None:
                note = ("Tang 4: diem ho C (hanh vi dong) = %.2f, %s su kien. Da dua vao khung "
                        "'Xac nhan cheo theo ho bang chung'; khong vao phep bo phieu lop vi Tang 4 "
                        "khong cho xac suat theo lop." % (family_c['score'], count))
                t['l4_family_only'] = True
                t['layers_present'] = list(t.get('layers_present') or []) + ['L4']
            else:
                note = "Tang 4: da chay nhung " + str((family_c.get('notes') or ['khong co diem'])[0])
            t.setdefault('evidence_by_layer', {})['L4'] = [note]
            out['tang5'] = t
        return out
    return on_complete


def _anti_summary(aa):
    if not isinstance(aa, dict):
        return None
    return {"suspected": aa.get("suspected") is True,
            "signals": [str(x)[:40] for x in (aa.get("signals") or [])][:6],
            "logcat_hits": aa.get("logcat_hits") if type(aa.get("logcat_hits")) is int else None}


def _observed_summary(obs):
    if not isinstance(obs, dict):
        return None
    eps = obs.get("net_endpoints") if isinstance(obs.get("net_endpoints"), list) else []
    return {"alive_ratio": obs.get("alive_ratio") if isinstance(obs.get("alive_ratio"), (int, float)) else None,
            "first_gone_s": obs.get("first_gone_s") if isinstance(obs.get("first_gone_s"), (int, float)) else None,
            "net_endpoints": ["%s %s:%s" % (str(e.get("proto", ""))[:5], str(e.get("ip", ""))[:45],
                                            str(e.get("port", ""))[:5]) for e in eps[:10] if isinstance(e, dict)]}


def _second_summary(second):
    if not isinstance(second, dict):
        return None
    return {"status": str(second.get("status") or "")[:30],
            "reason": str(second.get("reason") or "")[:200] or None,
            "observed": _observed_summary(second.get("observed")),
            "dropped_files": len(second.get("dropped_files") or []) if isinstance(
                second.get("dropped_files"), list) else 0}


def _agent_summary(trace):
    """Tom tat ngan agent_trace de the Tang 4 cho biet agent co thuc su chay khong."""
    if not isinstance(trace, dict):
        return None
    out = _small_dict(trace, ("step_count", "distinct_screens", "rejected", "fallback_steps",
                              "elapsed_s")) or {}
    out = {key: value for key, value in out.items() if value is not None}
    for key, limit in (("model", 80), ("stop_reason", 40), ("error", 80)):
        if trace.get(key) is not None:
            out[key] = str(trace.get(key))[:limit]
    checklist = trace.get("checklist")
    if isinstance(checklist, dict):
        out["checklist"] = {str(k)[:40]: v for k, v in list(checklist.items())[:10]
                            if isinstance(v, bool) or (type(v) is int and v >= 0)}
    return out


def _small_dict(value, keys):
    """Chi giu cac truong so/bool/None cua mot dict nho tu sandbox."""
    if not isinstance(value, dict):
        return None
    return {key: value.get(key) for key in keys
            if isinstance(value.get(key), (int, float, bool)) or value.get(key) is None}
