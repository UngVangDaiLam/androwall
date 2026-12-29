"""Queue Tầng 4 jobs for a configured sandbox connector.

ANDROWALL_LAYER4_COMMAND is a JSON array of command arguments. The connector
receives the saved APK path and SHA256 as its last two arguments, and writes one
runner report as UTF-8 JSON to stdout. The connector verifies the transferred APK
before running it and owns sandbox checks and snapshot reset.
"""

import copy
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


# Trang thai job luu ra SCAN_FOLDER/layer4_jobs/<task_id>.json de con nguyen khi Flask khoi dong lai.
MAX_STORED_JOBS = 100
TASK_ID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
RESTARTED_MESSAGES = {
    "queued": "Máy chủ web khởi động lại khi APK còn chờ trong hàng đợi, APK chưa được chạy thử. "
              "Hãy quét lại để có dữ liệu động.",
    "running": "Máy chủ web khởi động lại khi đang phân tích động nên không nhận được báo cáo. "
               "Hãy quét lại để có dữ liệu động.",
}

# run_sample.py v0.6: launch.state. Chi nhom EXECUTED moi co bang chung app da chay.
EXECUTED = ("STARTED", "PROCESS_EXITED", "CRASHED_JAVA", "CRASHED_NATIVE")
NOT_ATTEMPTED = ("MISSING_SPLIT", "INSTALL_FAILED", "NO_LAUNCHER")
LAUNCH_WARNINGS = {
    "MISSING_SPLIT": MISSING_SPLIT_MESSAGE,
    "INSTALL_FAILED": "Chưa chạy thử ứng dụng vì Android không cài được APK.",
    "NO_LAUNCHER": "Chưa chạy thử ứng dụng vì không tìm thấy điểm mở từ giao diện.",
    "LAUNCH_REJECTED": "Chưa xác nhận được ứng dụng đã chạy: Android từ chối yêu cầu mở ứng dụng.",
    "LAUNCH_TIMEOUT": "Chưa xác nhận được ứng dụng đã chạy trong thời gian quan sát.",
    "PERMISSION_REVIEW": "Chưa chạy được ứng dụng: Android dừng ở màn hình duyệt quyền trước khi mở ứng dụng đời cũ.",
    "OBSERVATION_UNKNOWN": "Mất khả năng quan sát thiết bị, chưa xác nhận được ứng dụng đã chạy.",
}
EXECUTION_WARNING = ("Đã thấy tiến trình của ứng dụng nhưng chưa đủ bằng chứng mã ứng dụng đã thực thi, "
                     "nên không tính là chạy thành công.")
FRIDA_WARNINGS = {
    "HOOKS_INCOMPLETE": "Frida chỉ gắn được một phần hook bắt buộc",
    "JAVA_ERROR": "lỗi Java khi gắn hook",
    "JAVA_NOT_READY": "máy ảo Java của ứng dụng không sẵn sàng",
    "ATTACH_FAILED": "Frida không gắn được vào tiến trình",
    "SCRIPT_ERROR": "lỗi trong script hook",
    "TOOL_ERROR": "lỗi công cụ Frida",
    "UNKNOWN": "mất dấu Frida trước khi sẵn sàng",
    "DEVICE_NOT_RESET": "thiết bị chưa được khôi phục snapshot sau lần dùng Frida trước",
}
# run_sample tu choi truoc khi cai: dau Frida con tren may (VM 113 chua rollback)
DEVICE_NOT_RESET_NOTE = ("Sandbox chưa được khôi phục snapshot sau lần dùng Frida trước: cần rollback "
                         "VM 113 về clean rồi chạy lại. APK không được cài.")
MODES = ("agent_only", "agent_plus_monkey", "monkey_only")
# API dung dau: cau canh bao liet ke nguon thieu theo thu tu nay.
SOURCE_NAMES = {"api": "dữ liệu API", "process": "tiến trình", "log": "nhật ký", "network": "mạng", "files": "tệp"}
DYNAMIC_PENDING = {"status": "pending", "execution": "pending", "coverage": "none", "reason": None,
                   "frida_status": "pending",
                   "warning": "Kết luận sơ bộ từ Tầng 1–3. Đang chờ phân tích hành vi."}


def _code(value):
    value = str(value or "")
    return value if re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}", value) else None


def _dict(value):
    return value if isinstance(value, dict) else {}


def _join(names):
    return ", ".join(names[:-1]) + " và " + names[-1] if len(names) > 1 else "".join(names)


def _partial_warning(report, frida_state):
    sources = _dict(report.get("sources"))
    if sources:
        seen = [k for k in SOURCE_NAMES if _dict(sources.get(k)).get("status") in ("ok", "partial")]
    else:                                            # bao cao cu: chi biet co/khong Frida
        seen = ["process"] + (["api"] if report.get("hooks_ready") is True else [])
    lost = [k for k in SOURCE_NAMES if k not in seen] if sources else [k for k in ("api",) if k not in seen]
    parts = []
    if seen:
        parts.append("Đã ghi nhận " + _join([SOURCE_NAMES[k] for k in seen]))
    if lost:
        parts.append("thiếu " + _join([SOURCE_NAMES[k] for k in lost]))
    text = "Phân tích động một phần."
    if parts:
        seen_text = ", ".join(parts)
        text += " %s%s." % (seen_text[0].upper(), seen_text[1:])
    state = _dict(report.get("launch")).get("state")
    if state in ("CRASHED_JAVA", "CRASHED_NATIVE") or (not state and report.get("status") == "crashed_early"):
        text += " Ứng dụng đã chạy rồi dừng sớm."
    elif state == "PROCESS_EXITED":
        text += " Ứng dụng đã chạy rồi tự thoát."
    if frida_state in FRIDA_WARNINGS:
        text += " Nguyên nhân: %s." % FRIDA_WARNINGS[frida_state]
    return text


def dynamic_summary(report, second_ok=False):
    """Trang thai Tang 4 cho giao dien: da chay that chua, thay duoc bao nhieu, vi sao thieu.

    Doc ca bao cao cu (khong co `launch`). Khong suy ra nguy co: day chi la do phu bang chung."""
    main_frida = _code(_dict(report.get("frida")).get("state"))
    used = report["no_frida_run"] if second_ok and report.get("status") != "completed" else report
    status, launch = used.get("status"), _code(_dict(used.get("launch")).get("state"))
    if launch:
        execution = ("confirmed" if launch in EXECUTED else
                     "not_attempted" if launch in NOT_ATTEMPTED else "unconfirmed")
        if execution == "confirmed" and _dict(used.get("launch")).get("execution") == "unconfirmed":
            execution = "unconfirmed"                # co tien trinh, chua co bang chung ma app chay
        coverage = used.get("coverage") if used.get("coverage") in ("full", "partial", "none") else "none"
    else:
        execution = "confirmed" if status in ("completed", "crashed_early") else (
            "not_attempted" if status == "install_failed" else "unconfirmed")
        coverage = ("none" if execution != "confirmed" else
                    "full" if status == "completed" and used.get("hooks_ready") is True else "partial")
    if execution != "confirmed":
        coverage = "none"
    elif used is not report and coverage == "full":
        coverage = "partial"                         # luot doi chung khong co du lieu API
    reason = warning = None
    if coverage == "partial":
        reason = (main_frida if main_frida in FRIDA_WARNINGS else
                  launch if launch and launch != "STARTED" else
                  _code(str(status).upper()) if status != "completed" else "SOURCE_MISSING")
        warning = _partial_warning(used, main_frida)
    elif coverage == "none":
        reason = launch or _code(str(status).upper())
        if execution == "confirmed":
            warning = "Ứng dụng đã chạy nhưng không thu được dữ liệu quan sát."
        elif launch in EXECUTED:
            reason, warning = "EXECUTION_UNCONFIRMED", EXECUTION_WARNING
            if main_frida in FRIDA_WARNINGS:
                warning += " Nguyên nhân có thể: %s." % FRIDA_WARNINGS[main_frida]
        elif launch in LAUNCH_WARNINGS:
            warning = LAUNCH_WARNINGS[launch]
        elif status == "install_failed":
            warning = LAUNCH_WARNINGS["INSTALL_FAILED"]
        else:
            warning = "Chưa xác nhận được ứng dụng đã chạy."
    return {"status": {"full": "completed", "partial": "partial"}.get(
                coverage, "skipped" if execution == "not_attempted" else "no_data"),
            "execution": execution, "coverage": coverage, "reason": reason,
            "frida_status": main_frida.lower() if main_frida else None, "warning": warning}


def _no_data_message(report):
    """Ly do mau khong cho du lieu dong, hoac None neu loi thuoc ve sandbox (van bao do)."""
    status = report.get("status")
    launch = _dict(report.get("launch"))
    if status == "crashed_early" and launch.get("execution") == "unconfirmed":
        text = dynamic_summary(report)["warning"]
        if report.get("crash"):
            text += " Lỗi: %s." % str(report["crash"])[:300].rstrip(".")
    elif status == "crashed_early":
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
    elif status in ("not_launched", "hooks_failed", "execution_unconfirmed") and launch.get("state"):
        text = dynamic_summary(report)["warning"]
    elif status in NO_DATA_MESSAGES:
        text = NO_DATA_MESSAGES[status]
    else:
        return None
    return "%s %s (%s)" % (text, NO_DATA_NOTE, status)


def _reset_note(report):
    reset = report.get("reset") if isinstance(report.get("reset"), dict) else {}
    status = reset.get("status")
    retried = (" Frida bị treo ở lượt đầu; đã khôi phục máy ảo và chạy lại một lần."
               if _dict(report.get("hook_retry")).get("status") == "done" else "")
    if status == "auto_failed":
        return retried + " " + AUTO_RESET_FAILED_NOTE.format(reason=_auto_reset_reason(reset))
    note = {"awaiting_external": AWAITING_RESET_NOTE, "auto_background": AUTO_RESET_BACKGROUND_NOTE,
            "auto_verified": AUTO_RESET_OK_NOTE}.get(status)
    return retried + (" " + note if note else "")


class Layer4ReportError(Exception):
    """An error suitable for display in the scan UI."""

    def __init__(self, message, reason="SANDBOX_ERROR", execution="unknown"):
        super().__init__(message)
        self.reason, self.execution = reason, execution


def _error_state(message, reason, execution="unknown"):
    return {"status": "error", "message": message,
            "dynamic": {"status": "error", "execution": execution, "coverage": "none", "reason": reason,
                        "frida_status": None, "warning": "Không có dữ liệu động. " + message}}


class Layer4Jobs:
    def __init__(self, setting, statuses, environ=None, store_dir=None):
        self.statuses, self.store_dir = statuses, store_dir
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

        self.lock = threading.Lock()
        self.pending = queue.Queue(maxsize=4)
        self.restore()
        if self.command:
            threading.Thread(target=self.work, daemon=True, name="androwall-layer4").start()

    def stored_files(self):
        """Tep trang thai, moi nhat truoc."""
        with os.scandir(self.store_dir) as entries:
            found = [(e.stat().st_mtime, e.path, e.name[:-5]) for e in entries
                     if e.name.endswith(".json") and TASK_ID_RE.fullmatch(e.name[:-5])]
        return [(path, task_id) for _, path, task_id in sorted(found, reverse=True)]

    def restore(self):
        """Nap lai khi khoi dong. Viec dang do thanh ban cuoi co ly do; KHONG tu chay lai mau.
        Chi doc, khong ghi: import web.app o noi khac khong dong vao viec cua may chu dang chay."""
        if not self.store_dir or not os.path.isdir(self.store_dir):
            return
        try:
            files = self.stored_files()[:MAX_STORED_JOBS]
        except OSError:
            return
        for path, task_id in reversed(files):
            try:
                with open(path, encoding="utf-8") as f:
                    state = json.load(f)
            except (OSError, ValueError):
                continue
            if not isinstance(state, dict) or not state:
                continue
            if state.get("verdict_stage") == "final":
                self.publish(task_id, state, store=False)
                continue
            status = state.get("status") if state.get("status") in RESTARTED_MESSAGES else "running"
            self.publish_final(task_id, _error_state(
                RESTARTED_MESSAGES[status], "WEB_RESTARTED", "not_attempted" if status == "queued" else "unknown"),
                rearbitrate_callback(state), state, store=False)

    def save(self, task_id, state):
        """Ghi nguyen tu (tep tam + doi ten). Loi dia khong lam hong job: trang thai van o bo nho."""
        path = os.path.join(self.store_dir, task_id + ".json")
        try:
            os.makedirs(self.store_dir, mode=0o700, exist_ok=True)
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(state, f, ensure_ascii=False,
                          default=lambda o: o.tolist() if hasattr(o, "tolist") else str(o))
            os.replace(path + ".tmp", path)
            for old, _ in self.stored_files()[MAX_STORED_JOBS:]:
                os.unlink(old)
        except (OSError, TypeError, ValueError) as exc:
            print("Tầng 4: không lưu được trạng thái job (%s)." % type(exc).__name__)

    def publish(self, task_id, state, store=True):
        """Ghi trang thai. Da co ban cuoi thi bo qua moi ban den sau (so bo tre, giao trung)."""
        with self.lock:
            if self.statuses.get(task_id, {}).get("verdict_stage") == "final":
                return False
            self.statuses[task_id] = state
            if store and self.store_dir:
                self.save(task_id, state)
            return True

    def publish_final(self, task_id, state, on_complete, preliminary, store=True):
        """Ban cuoi cho MOI ket cuc cua Tang 4: ket luan tinh + phan Tang 5 tinh lai.
        Loi trong on_complete khong lam hong ket qua Tang 4."""
        state = {**preliminary, **state}
        if on_complete is not None:
            try:
                state.update(on_complete(state) or {})
            except Exception as exc:
                state["rearbitrate_error"] = "Không tổng hợp lại được kết quả (%s)." % type(exc).__name__
        state.update(job_id=task_id, revision=2, verdict_stage="final")
        self.publish(task_id, state, store)

    def submit(self, filepath, sha256, on_complete=None, preliminary=None):
        """on_complete(trang_thai_ket_thuc) -> dict them vao trang thai (vd. Tang 5 tinh lai).
        preliminary: ket qua tinh; `arbiter`/`tang5` cua no la ket luan so bo (ban 1)."""
        if not self.command:
            return None

        task_id = str(uuid.uuid4())
        static = {key: copy.deepcopy(preliminary[key]) for key in ("arbiter", "tang5")
                  if (preliminary or {}).get(key)}
        static.update(job_id=task_id, revision=1, verdict_stage="preliminary", dynamic=dict(DYNAMIC_PENDING))
        self.publish(task_id, {**static, "status": "queued", "message": "Đã xếp hàng phân tích động."})
        try:
            self.pending.put_nowait((task_id, filepath, sha256, on_complete, static))
        except queue.Full:
            self.publish_final(task_id, _error_state("Hàng đợi Tầng 4 đã đầy.", "QUEUE_FULL", "not_attempted"),
                               on_complete, static)
        return task_id

    def work(self):
        while True:
            task_id, filepath, sha256, on_complete, static = self.pending.get()
            try:
                if not self.publish(task_id, {**static, "status": "running",
                                              "message": "Đang chạy APK trong sandbox."}):
                    continue                         # viec da co ban cuoi: khong chay lai
                try:
                    state = self.run(filepath, sha256)
                except subprocess.TimeoutExpired:
                    state = _error_state("Tầng 4 hết thời gian chờ báo cáo.", "REPORT_TIMEOUT")
                except Layer4ReportError as exc:
                    state = _error_state(str(exc), exc.reason, exc.execution)
                except (OSError, ValueError):
                    state = _error_state("Tầng 4 không đọc được APK hoặc phản hồi từ bộ kết nối.", "READ_ERROR")
                except Exception as exc:             # bao cao sai dang: luong nen phai song tiep
                    state = _error_state("Tầng 4 lỗi khi xử lý báo cáo (%s)." % type(exc).__name__,
                                         "INTERNAL_ERROR")
                self.publish_final(task_id, state, on_complete, static)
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
                result.returncode, "Bộ kết nối sandbox trả lỗi."), "CONNECTOR_EXIT_%d" % abs(result.returncode))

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
                    + " APK không được chạy. (awaiting_reset)", "AWAITING_RESET", "not_attempted")
            if status == "awaiting_reset" and _dict(report.get("frida")).get("state") == "DEVICE_NOT_RESET":
                raise Layer4ReportError(DEVICE_NOT_RESET_NOTE + " (awaiting_reset)",
                                        "AWAITING_RESET", "not_attempted")
            no_data = _no_data_message(report)
            if no_data is not None:
                events = [e for e in (report.get("events") or []) if isinstance(e, dict)]
                count = report.get("event_count")
                return {"status": "no_data", "message": no_data + _reset_note(report),
                        "dynamic": dynamic_summary(report),
                        "report": _report_summary(
                            report, events, count if type(count) is int else len(events))}
            if status in REPORT_STATUS_MESSAGES:
                raise Layer4ReportError(f"{REPORT_STATUS_MESSAGES[status]} ({status})",
                                        status.upper(), "not_attempted")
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
            "dynamic": dynamic_summary(report, second_ok),
            "family_c": family_c,
            "report": _report_summary(report, events, event_count),
        }


def _report_summary(report, events, event_count):
    """Phan bao cao gui ra the Tang 4 (da cat ngan)."""
    return {
        **_run_summary(report),
        "driver": str(report.get("driver") or "")[:40],
        # Thiet ke duoc cau hinh (run_sample.design); Monkey co chay hay khong xem agent.monkey_rounds.
        "mode": report.get("mode") if report.get("mode") in MODES else None,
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


def _run_summary(report):
    """Danh tinh luot chay, vong doi, moc Frida, trang thai tung nguon (None voi bao cao cu)."""
    launch, frida, sources = (_dict(report.get(k)) for k in ("launch", "frida", "sources"))
    request, hooks = _dict(launch.get("request")), _dict(frida.get("hooks"))

    def text(value, limit=200):
        return str(value)[:limit] if value else None
    return {
        "run_id": text(report.get("run_id"), 64),
        "coverage": report.get("coverage") if report.get("coverage") in ("full", "partial", "none") else None,
        "launch": {"state": _code(launch.get("state")), "reason": text(launch.get("reason"), 300),
                   "request_output": text(request.get("out"), 300),
                   "execution": text(launch.get("execution"), 20),
                   "evidence": [str(x)[:40] for x in (launch.get("evidence") or [])][:10],
                   **(_small_dict(launch, ("wait_s", "waited_s", "started_s", "ended_s")) or {})} if launch else None,
        "frida": {"state": _code(frida.get("state")), "last": text(frida.get("last"), 40),
                  "error": text(frida.get("error"), 300),
                  "hooks": _small_dict(hooks, ("expected", "ok", "failed"))} if frida else None,
        "sources": {key: {"status": text(_dict(sources.get(key)).get("status"), 20),
                          "events": _small_dict(_dict(sources.get(key)), ("events",)).get("events"),
                          "error": text(_dict(sources.get(key)).get("error"))}
                    for key in SOURCE_NAMES if key in sources} if sources else None,
    }


def rearbitrate_callback(result):
    """Ham goi lai cho Layer4Jobs: khi Tang 4 ket thuc (bat dong bo, moi ket cuc), tinh lai Tang 5.
    Thieu du lieu dong: ho C vang mat kem ly do, nhan/diem tinh giu nguyen, khong thanh diem 0.
    Giu ban sao dau vao de lan quet sau khong anh huong."""
    arbiter = copy.deepcopy(result.get('arbiter'))
    tang5 = copy.deepcopy(result.get('tang5'))

    def on_complete(state):
        dynamic = state.get('dynamic') or {}
        family_c = state.get('family_c') or {
            'available': False, 'score': None,
            'notes': [dynamic.get('warning') or 'Tầng 4 không có dữ liệu động.']}
        if dynamic.get('coverage') == 'partial' and family_c.get('available'):
            family_c = dict(family_c, partial=True)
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
                note = "Tầng 4: " + str((family_c.get('notes') or ['không có điểm'])[0])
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
    return {**_run_summary(second),
            "status": str(second.get("status") or "")[:30],
            "reason": str(second.get("reason") or "")[:200] or None,
            "observed": _observed_summary(second.get("observed")),
            "dropped_files": len(second.get("dropped_files") or []) if isinstance(
                second.get("dropped_files"), list) else 0}


def _agent_summary(trace):
    """Tom tat ngan agent_trace de the Tang 4 cho biet agent co thuc su chay khong."""
    if not isinstance(trace, dict):
        return None
    out = _small_dict(trace, ("step_count", "distinct_screens", "rejected", "fallback_steps",
                              "elapsed_s",
                              # Monkey bo sung (chi khi Agent be tac) va thoi gian tung pha, tach khoi Frida
                              "monkey_enabled", "monkey_rounds", "monkey_events_requested",
                              "monkey_events_injected", "agent_time", "monkey_time",
                              "total_elapsed_time", "over_budget_s", "screens_discovered_by_agent",
                              "screens_discovered_by_monkey")) or {}
    out = {key: value for key, value in out.items() if value is not None}
    for key, limit in (("model", 80), ("stop_reason", 40), ("error", 80),
                       ("monkey_trigger_reason", 40), ("monkey_not_triggered_reason", 40)):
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
