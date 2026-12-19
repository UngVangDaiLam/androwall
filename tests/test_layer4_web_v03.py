r"""Tang 4 phia web (v0.3): bo ket noi SSH, han chot hang doi, thong bao loi, model cho agent.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_web_v03
Khong ket noi SSH that: subprocess.run luon la ban gia.
"""
import hashlib
import importlib.machinery
import importlib.util
import io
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

from web import layer4_connector as conn  # noqa: E402
from web.layer4_jobs import (Layer4Jobs, Layer4ReportError, MISSING_SPLIT_MESSAGE, NO_DATA_MESSAGES,  # noqa: E402
                             NO_DATA_NOTE, REPORT_STATUS_MESSAGES,
                             CONNECTOR_EXIT_MESSAGES, JOB_MARGIN_S)
from sandbox.models import check_base_url, openai_compatible  # noqa: E402


def load_gate():
    fake = types.ModuleType("fcntl")
    fake.LOCK_EX, fake.LOCK_NB, fake.flock = 2, 4, lambda fd, op: None
    with mock.patch.dict(sys.modules, {"fcntl": fake}):
        loader = importlib.machinery.SourceFileLoader("aw_gate_web", str(ROOT / "sandbox" / "vm101" / "layer4_gate"))
        spec = importlib.util.spec_from_loader("aw_gate_web", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
    return mod


GATE = load_gate()


class ConnectorSettingsTests(unittest.TestCase):
    def test_defaults(self):
        # Agent la driver mac dinh, Monkey chi bo sung khi Agent be tac (hybrid)
        self.assertEqual(conn.settings({}), (60, "hybrid"))
        self.assertEqual(conn.settings({"LAYER4_DRIVER": "  "}), (60, "hybrid"))

    def test_valid_values(self):
        self.assertEqual(conn.settings({"LAYER4_DURATION": "10", "LAYER4_DRIVER": "agent"}), (10, "agent"))
        self.assertEqual(conn.settings({"LAYER4_DURATION": "600", "LAYER4_DRIVER": "scripted"}), (600, "scripted"))
        self.assertEqual(conn.settings({"LAYER4_DURATION": "90", "LAYER4_DRIVER": "monkey"}), (90, "monkey"))

    def test_vm100_current_and_target_config(self):
        # VM 100 (18/12): LAYER4_DRIVER=agent, LAYER4_DURATION=90, LAYER4_FRIDA* chua dat
        now = {"LAYER4_DRIVER": "agent", "LAYER4_DURATION": "90"}
        self.assertEqual(conn.settings(now), (90, "agent"))
        self.assertEqual(conn.frida_settings(now), (True, False))
        self.assertEqual(GATE.runner_timeout(90, "agent") + 0, conn.run_budget_s(now) - conn.TRANSFER_S)
        # Cau hinh dich khi trien khai web chinh thuc
        target = {"LAYER4_DRIVER": "hybrid", "LAYER4_DURATION": "90", "LAYER4_FRIDA": "on",
                  "LAYER4_FRIDA_FALLBACK": "0"}
        self.assertEqual(conn.settings(target), (90, "hybrid"))
        self.assertEqual(conn.frida_settings(target), (True, False))
        for auto in ("", "1"):           # FALLBACK=0 tat ca khi bat tu khoi phuc
            self.assertEqual(conn.frida_settings(dict(target, LAYER4_AUTO_RESET=auto))[1], False)
        self.assertGreater(conn.run_budget_s(target), GATE.runner_timeout(90, "hybrid"))

    def test_gate_hybrid_runs_agent_with_monkey_fallback(self):
        seen = {}
        old = GATE.run_cmd
        GATE.run_cmd = lambda cmd, timeout: seen.update(cmd=cmd, timeout=timeout) or (0, "", False)
        try:
            GATE.run_runner("/x.apk", 90, "hybrid", True)
            hybrid = seen["cmd"]
            GATE.run_runner("/x.apk", 90, "agent", False)
            agent = seen["cmd"]
        finally:
            GATE.run_cmd = old
        self.assertEqual(hybrid[hybrid.index("--driver") + 1:], ["agent", "--monkey-fallback"])
        self.assertEqual(seen["timeout"], GATE.runner_timeout(90, "agent"))
        self.assertEqual(GATE.runner_timeout(90, "hybrid"), GATE.runner_timeout(90, "agent"))
        self.assertNotIn("--monkey-fallback", agent)          # agent thuan: khong Monkey
        self.assertIn("--no-frida", agent)                    # Frida tach rieng khoi Monkey

    def test_gate_default_driver_is_hybrid(self):
        old = os.environ.pop("SSH_ORIGINAL_COMMAND", None)
        os.environ["SSH_ORIGINAL_COMMAND"] = "layer4_gate run 90"
        try:
            self.assertEqual(GATE.parse_request(), ("run", 90, "hybrid", True))
            os.environ["SSH_ORIGINAL_COMMAND"] = "layer4_gate run 90 hybrid nofrida"
            self.assertEqual(GATE.parse_request(), ("run", 90, "hybrid", False))
        finally:
            os.environ.pop("SSH_ORIGINAL_COMMAND", None)
            if old is not None:
                os.environ["SSH_ORIGINAL_COMMAND"] = old

    def test_invalid_values(self):
        for env in ({"LAYER4_DURATION": "9"}, {"LAYER4_DURATION": "601"}, {"LAYER4_DURATION": "abc"},
                    {"LAYER4_DURATION": "-5"}, {"LAYER4_DURATION": "60s"}, {"LAYER4_DRIVER": "shell"},
                    {"LAYER4_DRIVER": "monkey;id"}, {"LAYER4_DRIVER": "Monkey"}):
            with self.assertRaises(ValueError, msg=env):
                conn.settings(env)

    def test_drivers_and_limits_match_gate(self):
        self.assertEqual(conn.DRIVERS, GATE.DRIVERS)
        self.assertEqual((conn.MIN_DURATION, conn.MAX_DURATION), (GATE.MIN_DURATION, GATE.MAX_DURATION))

    def test_budget_covers_gate_runner_timeout(self):
        # bo ket noi khong duoc cat ngang mot luot ma cong van coi la hop le
        for driver in conn.DRIVERS:
            for duration in (10, 60, 600):
                env = {"LAYER4_DURATION": str(duration), "LAYER4_DRIVER": driver}
                self.assertGreater(conn.budget_s(env), GATE.runner_timeout(duration, driver), (driver, duration))


class ConnectorMainTests(unittest.TestCase):
    SHA = "a" * 64

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.key, self.hosts, self.apk = d / "id", d / "known_hosts", d / "s.apk"
        for p in (self.key, self.hosts, self.apk):
            p.write_bytes(b"x")
        self.env = {"LAYER4_SSH_TARGET": "cherry@100.64.0.9"}

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, run, env=None, sha=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(conn, "KEY", str(self.key)), \
                mock.patch.object(conn, "KNOWN_HOSTS", str(self.hosts)), \
                mock.patch.object(conn.subprocess, "run", run), \
                mock.patch.dict(os.environ, dict(self.env, **(env or {})), clear=True), \
                mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            try:
                conn.main([str(self.apk), sha or self.SHA])
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def reply(self, report, **extra):
        class P:
            returncode = 0
            stdout = json.dumps(dict({"gate_version": "0.3", "status": (report or {}).get("status"),
                                      "report": report}, **extra)).encode()
            stderr = b""
        return P()

    def test_command_has_driver_duration_and_strict_host_key(self):
        seen = {}

        def run(cmd, **kw):
            seen["cmd"], seen["timeout"] = cmd, kw.get("timeout")
            return self.reply({"layer": 4, "status": "completed", "sha256": self.SHA})
        code, out, _ = self.call(run, {"LAYER4_DURATION": "120", "LAYER4_DRIVER": "agent"})
        self.assertEqual(code, 0)
        self.assertEqual(seen["cmd"][-1], "~/lab/layer4_gate run 120 agent")
        self.assertIn("StrictHostKeyChecking=yes", seen["cmd"])
        self.assertEqual(seen["timeout"], conn.budget_s({"LAYER4_DURATION": "120", "LAYER4_DRIVER": "agent"}))
        self.assertEqual(json.loads(out)["status"], "completed")

    def test_refusal_report_is_forwarded_with_exit_0(self):
        code, out, _ = self.call(lambda cmd, **kw: self.reply(
            {"layer": 4, "status": "isolation_failed", "sha256": self.SHA}))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "isolation_failed")

    def test_ssh_timeout_exit_4(self):
        def run(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        code, _, err = self.call(run)
        self.assertEqual(code, 4)
        self.assertIn("han chot", err)

    def test_bad_settings_exit_2_before_ssh(self):
        run = mock.Mock()
        for env in ({"LAYER4_DRIVER": "rm"}, {"LAYER4_DURATION": "5"}, {"LAYER4_SSH_TARGET": "root@x;id"}):
            code, _, _ = self.call(run, env)
            self.assertEqual(code, 2, env)
        self.assertEqual(code, 2)
        self.assertEqual(self.call(run, sha="ABC")[0], 2)
        run.assert_not_called()

    def test_gate_without_report_exit_3(self):
        code, _, err = self.call(lambda cmd, **kw: self.reply(None, status="runner_timeout", note="killed"))
        self.assertEqual(code, 3)
        self.assertIn("runner_timeout", err)

    def test_sha_mismatch_and_garbage_exit_4(self):
        code, _, _ = self.call(lambda cmd, **kw: self.reply({"layer": 4, "status": "completed", "sha256": "b" * 64}))
        self.assertEqual(code, 4)

        class Junk:
            returncode, stdout, stderr = 255, b"not json", b"Permission denied (publickey)"
        code, _, err = self.call(lambda cmd, **kw: Junk())
        self.assertEqual(code, 4)
        self.assertIn("publickey", err)


class JobsTests(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        f.write(b"PK apk")
        f.close()
        self.addCleanup(os.unlink, f.name)
        self.path, self.sha = f.name, hashlib.sha256(b"PK apk").hexdigest()

    def jobs(self, environ=None):
        with mock.patch("web.layer4_jobs.threading.Thread"):
            return Layer4Jobs('["connector"]', {}, environ=environ or {})

    def run_with(self, returncode=0, stdout="", jobs=None):
        class R:
            pass
        R.returncode, R.stdout = returncode, stdout
        seen = {}

        def run(cmd, **kw):
            seen.update(kw, cmd=cmd)
            return R()
        with mock.patch("web.layer4_jobs.subprocess.run", run):
            try:
                return (jobs or self.jobs()).run(self.path, self.sha), seen
            except Layer4ReportError as exc:
                return str(exc), seen

    def report(self, **kw):
        rep = {"layer": 4, "status": "completed", "sha256": self.sha, "dynamic_available": 1,
               "hooks_ready": True, "events": [], "event_count": 0, "truncated": False, "driver": "monkey"}
        rep.update(kw)
        return json.dumps(rep)

    def test_timeout_follows_connector_budget(self):
        for env in ({}, {"LAYER4_DURATION": "300", "LAYER4_DRIVER": "agent"}):
            jobs = self.jobs(env)
            self.assertEqual(jobs.timeout, conn.budget_s(env) + JOB_MARGIN_S)
            _, seen = self.run_with(stdout=self.report(), jobs=jobs)
            self.assertEqual(seen["timeout"], jobs.timeout)
        self.assertGreater(self.jobs().timeout, 180)            # v0.2 cat ngang o 180 s

    def test_bad_driver_is_invalid_config_only_when_enabled(self):
        with self.assertRaises(ValueError):
            self.jobs({"LAYER4_DRIVER": "bash"})
        with mock.patch("web.layer4_jobs.threading.Thread"):
            off = Layer4Jobs(None, {}, environ={"LAYER4_DRIVER": "bash"})  # tat: khong kiem, khong loi
        self.assertIsNone(off.timeout)
        self.assertIsNone(off.submit(self.path, self.sha))

    def test_every_refusal_status_has_a_message(self):
        for status in ("isolation_failed", "reset_unavailable", "sandbox_dirty", "awaiting_reset", "device_unavailable",
                       "driver_unavailable"):
            msg, _ = self.run_with(stdout=self.report(status=status))
            self.assertEqual(msg, "%s (%s)" % (REPORT_STATUS_MESSAGES[status], status))
        msg, _ = self.run_with(stdout=self.report(status="weird"))
        self.assertEqual(msg, "Sandbox không hoàn tất lượt chạy.")

    def test_sample_that_cannot_run_is_no_data_not_error(self):
        for status in ("package_unknown", "not_launched", "hooks_failed"):
            out, _ = self.run_with(stdout=self.report(status=status, dynamic_available=0))
            self.assertEqual(out["status"], "no_data")
            self.assertEqual(out["message"], "%s %s (%s)" % (NO_DATA_MESSAGES[status], NO_DATA_NOTE, status))
            self.assertNotIn("family_c", out)                # Tang 5 khong cham diem C cho luot do dang

    def test_install_failure_of_the_sandbox_stays_an_error(self):
        for why in ("error: device offline", "Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]", ""):
            out, _ = self.run_with(stdout=self.report(status="install_failed", limitations=[why]))
            self.assertEqual(out, REPORT_STATUS_MESSAGES["install_failed"] + " (install_failed)")

    def test_crashed_early_keeps_partial_events(self):
        events = [{"capability": "dynamic_code_loading", "api": "InMemoryDexClassLoader", "detail": "x"}] * 2
        out, _ = self.run_with(stdout=self.report(
            status="crashed_early", dynamic_available=0, events=events, event_count=2,
            crash="java.lang.ClassNotFoundException: a.B", reset={"status": "auto_background"}))
        self.assertEqual(out["status"], "no_data")
        self.assertIn("crash", out["message"])
        self.assertIn("ClassNotFoundException: a.B", out["message"])
        self.assertIn("chạy ngầm", out["message"])
        self.assertEqual((out["report"]["event_count"], len(out["report"]["events"])), (2, 2))
        out, _ = self.run_with(stdout=self.report(status="crashed_early", dynamic_available=0, crash=None))
        self.assertIn("tự thoát", out["message"])

    def test_no_data_with_failed_reset_says_so(self):
        out, _ = self.run_with(stdout=self.report(status="not_launched", reset={"status": "auto_failed"}))
        self.assertIn("Tự khôi phục sandbox thất bại", out["message"])

    def test_early_refusal_without_events_is_no_data(self):
        rep = {"layer": 4, "status": "package_unknown", "sha256": self.sha, "dynamic_available": 0}
        out, _ = self.run_with(stdout=json.dumps(rep))
        self.assertEqual((out["status"], out["report"]["event_count"]), ("no_data", 0))

    def test_missing_split_is_explained(self):
        adb = "adb: failed to install a.apk: Failure [INSTALL_FAILED_MISSING_SPLIT: Missing split for p]"
        out, _ = self.run_with(stdout=self.report(status="install_failed", limitations=["x", adb]))
        self.assertEqual(out["status"], "no_data")
        self.assertEqual(out["message"], "%s %s (install_failed)" % (MISSING_SPLIT_MESSAGE, NO_DATA_NOTE))
        out, _ = self.run_with(stdout=self.report(
            status="install_failed", limitations=["Failure [INSTALL_FAILED_NO_MATCHING_ABIS]"]))
        self.assertEqual(out["status"], "no_data")
        self.assertIn("INSTALL_FAILED_NO_MATCHING_ABIS", out["message"])

    def test_completed_run_awaiting_external_reset_says_so(self):
        out, _ = self.run_with(stdout=self.report(reset={"status": "awaiting_external", "canary_set": True}))
        self.assertEqual(out["status"], "completed")
        self.assertIn("chờ khôi phục", out["message"])
        self.assertEqual(out["report"]["reset"], "awaiting_external")
        out, _ = self.run_with(stdout=self.report(reset={"status": "completed"}))
        self.assertEqual(out["message"], "Đã hoàn tất phân tích động.")

    def test_connector_exit_codes(self):
        for code, text in CONNECTOR_EXIT_MESSAGES.items():
            self.assertEqual(self.run_with(returncode=code)[0], text)
        self.assertEqual(self.run_with(returncode=9)[0], "Bộ kết nối sandbox trả lỗi.")

    def test_completed_report_fields_are_bounded(self):
        out, _ = self.run_with(stdout=self.report(
            isolation={"status": "blocked", "probes": []}, reset={"status": "completed"},
            monkey={"requested_events": 150, "events_injected": 150, "crashed": False, "anr": False,
                    "timed_out": False, "exit": "<script>", "extra": "x"},
            dropped_files=[{"path": "/data/data/p/" + "a" * 500, "yara": ["R%d" % i for i in range(30)]}] * 25
            + ["not a dict"],
            limitations=["l" * 1000] * 20))
        r = out["report"]
        self.assertEqual((r["isolation"], r["reset"]), ("blocked", "completed"))
        self.assertEqual(set(r["monkey"]), {"requested_events", "events_injected", "crashed", "anr", "timed_out"})
        self.assertEqual(len(r["dropped_files"]), 20)
        self.assertEqual(len(r["dropped_files"][0]["path"]), 300)
        self.assertEqual(len(r["dropped_files"][0]["yara"]), 10)
        self.assertEqual(len(r["limitations"]), 12)
        self.assertEqual(len(r["limitations"][0]), 300)
        json.dumps(out, ensure_ascii=False)

    def test_completed_report_without_new_fields(self):
        out, _ = self.run_with(stdout=self.report())                # bao cao v0.2 van doc duoc
        self.assertEqual(out["status"], "completed")
        self.assertEqual((out["report"]["isolation"], out["report"]["monkey"], out["report"]["dropped_files"]),
                         ("", None, []))


class ModelUrlTests(unittest.TestCase):
    def test_allowed(self):
        for url in ("http://127.0.0.1:11434/v1", "http://localhost:11434/v1", "http://10.10.10.1:11434/v1",
                    "http://192.168.1.20:11434/v1", "http://172.16.0.5/v1", "http://100.101.102.103:11434/v1",
                    "https://api.example.com/v1"):
            check_base_url(url)

    def test_rejected(self):
        for url in ("http://8.8.8.8/v1", "http://evil.example.com/v1", "http://127.0.0.1.evil.com/v1",
                    "http://10.0.0.1@evil.com/v1", "http://user:pw@127.0.0.1/v1", "ftp://127.0.0.1/",
                    "http://0.0.0.0:11434/v1", "http://100.128.0.1/v1", "file:///etc/passwd", "", "127.0.0.1:11434"):
            with self.assertRaises(ValueError, msg=url):
                check_base_url(url)
            with self.assertRaises(ValueError, msg=url):
                openai_compatible(url, "m")


if __name__ == "__main__":
    unittest.main()


def test_agent_summary_is_trimmed_for_the_card():
    from web.layer4_jobs import _agent_summary
    assert _agent_summary(None) is None
    out = _agent_summary({"driver": "agent", "step_count": 26, "distinct_screens": 8,
                          "stop_reason": "done", "model": "qwen2.5:3b", "rejected": 11,
                          "checklist": {"min_steps": 15, "min_steps_met": True, "x": "bad"},
                          "trace_file": "agent_trace.json", "steps": [{"a": 1}]})
    assert out == {"step_count": 26, "distinct_screens": 8, "rejected": 11,
                   "model": "qwen2.5:3b", "stop_reason": "done",
                   "checklist": {"min_steps": 15, "min_steps_met": True}}


def test_agent_summary_keeps_monkey_fallback_and_budget():
    # Monkey bo sung va thoi gian vuot ngan sach phai den duoc the Tang 4, tach rieng khoi Frida
    from web.layer4_jobs import _agent_summary
    out = _agent_summary({"step_count": 9, "monkey_enabled": True, "monkey_rounds": 2,
                          "monkey_events_requested": 50, "monkey_events_injected": 47,
                          "monkey_trigger_reason": "no_targets", "monkey_not_triggered_reason": None,
                          "agent_time": 41.2, "monkey_time": 24.9, "total_elapsed_time": 92.5,
                          "over_budget_s": 2.5, "screens_discovered_by_monkey": 1,
                          "monkey_trigger_reason_x": "<script>"})
    assert out["monkey_enabled"] is True and out["monkey_rounds"] == 2
    assert (out["monkey_events_requested"], out["monkey_events_injected"]) == (50, 47)
    assert out["monkey_trigger_reason"] == "no_targets"
    assert (out["agent_time"], out["monkey_time"], out["total_elapsed_time"], out["over_budget_s"]) == (
        41.2, 24.9, 92.5, 2.5)
    assert out["screens_discovered_by_monkey"] == 1
    assert "monkey_trigger_reason_x" not in out and "monkey_not_triggered_reason" not in out
