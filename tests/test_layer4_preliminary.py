r"""Ket luan so bo -> ket luan cuoi khi Tang 4 ket thuc (moi ket cuc).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_preliminary
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import fcntl  # noqa: F401
except ImportError:                  # bo ket noi chi chay tren Linux; Windows chi can import duoc
    _f = types.ModuleType("fcntl")
    _f.LOCK_EX, _f.LOCK_NB, _f.LOCK_UN = 2, 4, 8
    _f.flock = lambda fd, op: None
    sys.modules["fcntl"] = _f

from scanner.family_arbiter import add_family_c, arbitrate  # noqa: E402
from web.layer4_jobs import Layer4Jobs, rearbitrate_callback  # noqa: E402

TH = {"A": (0.60, 0.85), "B": (0.50, 0.75), "C": (0.50, 0.75)}
CLEAN = {"probabilities": {"Benign": 95.0, "Adware": 5.0}}
BAD = {"probabilities": {"Benign": 5.0, "Banking": 95.0}}
LOW_B = {"available": True, "score": 0.1, "evidence": []}
SOURCES = ("process", "network", "log", "files", "api")


def static_result(layer1=CLEAN):
    return {"arbiter": arbitrate(layer1, LOW_B, None, thresholds=TH),
            "tang5": {"label": "Banking" if layer1 is BAD else "Benign", "p_malicious": 0.9, "confidence": 0.9,
                      "layers_present": ["L1", "L2", "L3"], "evidence_by_layer": {}, "error": None}}


def sources(**over):
    out = {k: {"status": "ok", "events": 0, "window_s": 60, "error": None} for k in SOURCES}
    for key, status in over.items():
        out[key] = {"status": status, "events": None, "window_s": None, "error": "x"}
    return out


def launched(state, reason=None):
    return {"state": state, "reason": reason, "wait_s": 15, "waited_s": 2.0, "pids": [1], "crash": None}


class Base(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        f.write(b"PK apk")
        f.close()
        self.addCleanup(os.unlink, f.name)
        self.path, self.sha = f.name, hashlib.sha256(b"PK apk").hexdigest()
        patch = mock.patch("scanner.family_arbiter.load_thresholds", lambda path=None: (TH, False, {}))
        patch.start()
        self.addCleanup(patch.stop)

    def report(self, **over):
        rep = {"layer": 4, "status": "completed", "sha256": self.sha, "dynamic_available": 1,
               "hooks_ready": True, "events": [], "event_count": 0, "truncated": False}
        rep.update(over)
        return rep

    def jobs(self):
        self.statuses = {}
        with mock.patch("web.layer4_jobs.threading.Thread"):
            return Layer4Jobs('["connector"]', self.statuses, environ={})

    def finish(self, jobs, effect):
        """Chay mot viec trong hang doi. effect: dict bao cao, Exception, hoac ma thoat."""
        items = [jobs.pending.get_nowait()]

        def get(*a, **k):
            if not items:
                raise RuntimeError("stop")
            return items.pop()

        def run(cmd, **k):
            if isinstance(effect, Exception):
                raise effect
            return mock.Mock(returncode=effect if isinstance(effect, int) else 0,
                             stdout=json.dumps(effect) if isinstance(effect, dict) else "")
        with mock.patch("web.layer4_jobs.subprocess.run", run), mock.patch.object(jobs.pending, "get", get):
            with self.assertRaises(RuntimeError):
                jobs.work()

    def drive(self, effect, layer1=CLEAN):
        jobs, result = self.jobs(), static_result(layer1)
        task = jobs.submit(self.path, self.sha, on_complete=rearbitrate_callback(result), preliminary=result)
        self.finish(jobs, effect)
        return self.statuses[task]


class RevisionTests(Base):
    def test_preliminary_is_stored_before_layer4_runs(self):
        jobs, result = self.jobs(), static_result(BAD)
        task = jobs.submit(self.path, self.sha, on_complete=rearbitrate_callback(result), preliminary=result)
        st = self.statuses[task]
        self.assertEqual((st["job_id"], st["revision"], st["verdict_stage"]), (task, 1, "preliminary"))
        self.assertEqual((st["status"], st["dynamic"]["status"]), ("queued", "pending"))
        self.assertEqual(st["arbiter"]["level"], result["arbiter"]["level"])
        result["tang5"]["label"] = "changed"
        self.assertEqual(st["tang5"]["label"], "Banking")

    def test_every_ending_publishes_one_final_revision(self):
        endings = [self.report(), self.report(status="not_launched"), self.report(status="device_unavailable"),
                   subprocess.TimeoutExpired("x", 1), OSError("x"), 4]
        for effect in endings:
            st = self.drive(effect, BAD)
            self.assertEqual((st["revision"], st["verdict_stage"]), (2, "final"), effect)
            self.assertEqual(st["tang5"]["label"], "Banking")
            self.assertTrue(st["tang5"]["evidence_by_layer"]["L4"])
            self.assertIn("A", st["arbiter"]["families_over"])

    def test_queue_full_is_final_too(self):
        jobs, result = self.jobs(), static_result()
        for _ in range(5):
            task = jobs.submit(self.path, self.sha, on_complete=rearbitrate_callback(result), preliminary=result)
        st = self.statuses[task]
        self.assertEqual((st["status"], st["verdict_stage"], st["dynamic"]["reason"]),
                         ("error", "final", "QUEUE_FULL"))
        self.assertTrue(st["tang5"]["evidence_by_layer"]["L4"])

    def test_late_preliminary_or_duplicate_never_overwrites_final(self):
        jobs, result = self.jobs(), static_result()
        calls = []
        real = rearbitrate_callback(result)
        task = jobs.submit(self.path, self.sha, preliminary=result,
                           on_complete=lambda s: calls.append(1) or real(s))
        item = jobs.pending.get_nowait()
        jobs.pending.put_nowait(item)
        self.finish(jobs, self.report())
        final = dict(self.statuses[task])
        jobs.pending.put_nowait(item)                       # cung mot viec bi giao lai
        self.finish(jobs, self.report(status="not_launched"))
        self.assertEqual(self.statuses[task], final)
        self.assertEqual(len(calls), 1)
        jobs.publish(task, {"status": "running", "revision": 1, "verdict_stage": "preliminary"})
        self.assertEqual(self.statuses[task], final)

    def test_callback_failure_keeps_static_verdict(self):
        jobs, result = self.jobs(), static_result(BAD)
        task = jobs.submit(self.path, self.sha, on_complete=lambda s: 1 / 0, preliminary=result)
        self.finish(jobs, self.report())
        st = self.statuses[task]
        self.assertEqual(st["verdict_stage"], "final")
        self.assertEqual(st["tang5"]["label"], "Banking")
        self.assertIn("ZeroDivisionError", st["rearbitrate_error"])


class DynamicStateTests(Base):
    def test_launch_states_are_told_apart(self):
        cases = [("NO_LAUNCHER", "not_launched", "skipped", "not_attempted", "không tìm thấy điểm mở"),
                 ("LAUNCH_TIMEOUT", "not_launched", "no_data", "unconfirmed", "trong thời gian quan sát"),
                 ("LAUNCH_REJECTED", "not_launched", "no_data", "unconfirmed", "từ chối"),
                 ("PERMISSION_REVIEW", "not_launched", "no_data", "unconfirmed", "duyệt quyền"),
                 ("OBSERVATION_UNKNOWN", "not_launched", "no_data", "unconfirmed", "Mất khả năng quan sát")]
        for state, status, dyn, execution, text in cases:
            st = self.drive(self.report(status=status, dynamic_available=0, hooks_ready=False,
                                        launch=launched(state), coverage="none", sources=sources(api="not_run"),
                                        frida={"state": "NOT_ATTEMPTED"}))
            d = st["dynamic"]
            self.assertEqual((d["status"], d["execution"], d["coverage"], d["reason"], d["frida_status"]),
                             (dyn, execution, "none", state, "not_attempted"))
            self.assertIn(text, d["warning"])
            self.assertIn(text, st["message"])

    def test_frida_failure_with_other_sources_is_partial(self):
        st = self.drive(self.report(status="hooks_failed", dynamic_available=0, hooks_ready=False,
                                    launch=launched("STARTED"), coverage="partial",
                                    sources=sources(api="error", network="error"),
                                    frida={"state": "JAVA_NOT_READY", "error": "Java not ready"}))
        d = st["dynamic"]
        self.assertEqual((d["status"], d["execution"], d["coverage"], d["reason"]),
                         ("partial", "confirmed", "partial", "JAVA_NOT_READY"))
        self.assertIn("Phân tích động một phần", d["warning"])
        self.assertIn("tiến trình", d["warning"])
        self.assertIn("thiếu dữ liệu API", d["warning"])
        self.assertNotIn("mạng", d["warning"].split("thiếu")[0])
        self.assertEqual(st["report"]["sources"]["api"]["events"], None)      # null khac 0
        self.assertEqual(st["report"]["sources"]["log"]["events"], 0)

    def test_process_without_execution_evidence_is_unconfirmed(self):
        launch = dict(launched("STARTED"), execution="unconfirmed", evidence=[])
        for status, frida in (("execution_unconfirmed", "READY"), ("hooks_failed", "SCRIPT_ERROR"),
                              ("crashed_early", "READY")):
            st = self.drive(self.report(status=status, dynamic_available=0, launch=launch, coverage="none",
                                        sources=sources(), frida={"state": frida}), BAD)
            d = st["dynamic"]
            self.assertEqual((st["status"], d["status"], d["execution"], d["coverage"], d["reason"]),
                             ("no_data", "no_data", "unconfirmed", "none", "EXECUTION_UNCONFIRMED"), status)
            self.assertIn("chưa đủ bằng chứng", d["warning"])
            self.assertIn("chưa đủ bằng chứng", st["message"])
            self.assertNotIn("family_c", st)
            self.assertFalse(st["arbiter"]["layer4_included"])
            self.assertEqual(st["report"]["launch"]["execution"], "unconfirmed")
        self.assertIn("lỗi trong script hook",
                      self.drive(self.report(status="hooks_failed", launch=launch,
                                             frida={"state": "SCRIPT_ERROR"}))["dynamic"]["warning"])
        ok = dict(launch, execution="confirmed", evidence=["activity_callback"])
        st = self.drive(self.report(launch=ok, coverage="full", sources=sources(), frida={"state": "READY"}))
        self.assertEqual((st["dynamic"]["execution"], st["report"]["launch"]["evidence"]),
                         ("confirmed", ["activity_callback"]))

    def test_full_run_has_no_warning(self):
        d = self.drive(self.report(launch=launched("STARTED"), coverage="full", sources=sources(),
                                   frida={"state": "READY"}))["dynamic"]
        self.assertEqual((d["status"], d["execution"], d["coverage"], d["warning"]),
                         ("completed", "confirmed", "full", None))

    def test_old_reports_still_classified(self):
        self.assertEqual(self.drive(self.report())["dynamic"]["coverage"], "full")
        d = self.drive(self.report(status="crashed_early", dynamic_available=0))["dynamic"]
        self.assertEqual((d["status"], d["execution"], d["coverage"]), ("partial", "confirmed", "partial"))
        d = self.drive(self.report(status="not_launched", dynamic_available=0))["dynamic"]
        self.assertEqual((d["status"], d["execution"], d["coverage"], d["reason"]),
                         ("no_data", "unconfirmed", "none", "NOT_LAUNCHED"))

    def test_sandbox_errors(self):
        d = self.drive(self.report(status="isolation_failed"))["dynamic"]
        self.assertEqual((d["status"], d["execution"], d["reason"]), ("error", "not_attempted", "ISOLATION_FAILED"))
        d = self.drive(subprocess.TimeoutExpired("x", 1))["dynamic"]
        self.assertEqual((d["status"], d["execution"], d["coverage"], d["reason"]),
                         ("error", "unknown", "none", "REPORT_TIMEOUT"))
        self.assertTrue(d["warning"])

    def test_control_run_without_frida_is_at_most_partial(self):
        second = self.report(frida_mode="off", run_id="r2", hooks_ready=False, launch=launched("STARTED"),
                             coverage="full", sources=sources(api="not_run"), frida={"state": "NOT_USED"})
        st = self.drive(self.report(status="hooks_failed", dynamic_available=0, hooks_ready=False, run_id="r1",
                                    launch=launched("STARTED"), coverage="partial", sources=sources(api="error"),
                                    frida={"state": "TOOL_ERROR"}, no_frida_run=second))
        self.assertEqual((st["status"], st["dynamic"]["status"], st["dynamic"]["coverage"]),
                         ("completed", "partial", "partial"))
        self.assertEqual((st["report"]["run_id"], st["report"]["no_frida_run"]["run_id"]), ("r1", "r2"))


class MissingIsNotZeroTests(Base):
    def test_missing_layer4_keeps_static_level_and_gives_reason(self):
        st = self.drive(self.report(status="not_launched", dynamic_available=0, launch=launched("NO_LAUNCHER"),
                                    coverage="none"), BAD)
        before = static_result(BAD)
        self.assertEqual(st["arbiter"]["level"], before["arbiter"]["level"])
        c = [f for f in st["arbiter"]["families"] if f["key"] == "C"][0]
        self.assertEqual((c["available"], c["score"]), (False, None))
        self.assertIn("điểm mở", c["notes"][0])
        self.assertFalse(st["arbiter"]["layer4_included"])
        self.assertEqual(st["tang5"]["layers_present"], ["L1", "L2", "L3"])
        self.assertEqual(st["tang5"]["p_malicious"], 0.9)

    def test_static_clean_without_execution_is_not_called_safe(self):
        for arb in (static_result()["arbiter"], self.drive(self.report(status="not_launched"))["arbiter"]):
            self.assertEqual(arb["level"], "safe")                   # nguong va muc khong doi
            self.assertNotIn("AN TOÀN", arb["verdict"])
            self.assertIn("chưa thể xác nhận an toàn", arb["verdict"])
            self.assertNotEqual(arb["action"], "Không cần hành động.")

    def test_safe_only_with_full_family_c(self):
        arb = static_result()["arbiter"]
        c = {"available": True, "score": 0.0, "partial": False, "evidence": [], "notes": []}
        self.assertIn("AN TOÀN", add_family_c(arb, c)["verdict"])
        self.assertNotIn("AN TOÀN", add_family_c(arb, dict(c, partial=True))["verdict"])


if __name__ == "__main__":
    unittest.main()
