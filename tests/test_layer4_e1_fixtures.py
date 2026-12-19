r"""E2: backend Tang 4 doc dung phan hoi THAT cua layer4_gate ghi trong E1 (18/12/2026, VM 101).

Fixture tests/fixtures/layer4_e1/*.json la ban sao nguyen byte cua reports/local/E1_ketqua (SHA-256 ghi
trong docs/BAO_CAO_E1_20261218.md muc 6): s2 hybrid Monkey khong chay, s3 hybrid Monkey chay (no_targets),
r1 tu choi awaiting_reset. Chi APK doi chung lanh tinh. Khong SSH that: subprocess.run la ban gia.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_e1_fixtures
"""
import hashlib
import json
import os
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
except ImportError:                       # Windows: bo ket noi chi chay tren Linux
    _f = types.ModuleType("fcntl")
    _f.LOCK_EX, _f.LOCK_NB, _f.LOCK_UN = 2, 4, 8
    _f.flock = lambda fd, op: None
    sys.modules["fcntl"] = _f

from web import layer4_connector as conn  # noqa: E402
from web.layer4_jobs import Layer4Jobs, Layer4ReportError, REPORT_STATUS_MESSAGES  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "layer4_e1"
SHA = {"s2.json": "154d3ce7b3d233a0021d285bcec7d82ec2ecf64bd87144b026e7375ce78c3a80",
       "s3.json": "0dd8fca3e3c40f8dabd85905aaaddd1dc77d167dd5c3c49c8e04e417a2bd5975",
       "r1.json": "6186e1abd57d1cf6635ba76cc23641ef43b58d72cb0f8a9f140ea78c7d250b2c"}


def gate_reply(name):
    raw = (FIX / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA[name], "fixture %s khac ban E1" % name
    return raw


class P:
    def __init__(self, stdout):
        self.stdout, self.stderr, self.returncode = stdout, b"", 0


class ConnectorReadsE1Replies(unittest.TestCase):
    def test_run_gate_returns_report_of_real_hybrid_reply(self):
        for name in ("s2.json", "s3.json", "r1.json"):
            raw = gate_reply(name)
            sha = json.loads(raw)["report"]["sha256"]
            with tempfile.NamedTemporaryFile(delete=False) as apk:
                apk.write(b"PK")
            self.addCleanup(os.unlink, apk.name)
            seen = {}

            def run(cmd, **kw):
                seen["request"] = cmd[-1]
                return P(raw)
            with mock.patch.object(conn.subprocess, "run", run), \
                    mock.patch.dict(os.environ, {"LAYER4_DRIVER": "hybrid", "LAYER4_DURATION": "90"}):
                report = conn.run_gate(["ssh"], apk.name, sha, 90, "hybrid")
            self.assertEqual(seen["request"], "~/lab/layer4_gate run 90 hybrid")
            self.assertEqual(report["sha256"], sha)
            self.assertEqual(report["mode"], "agent_plus_monkey")


class JobsReadE1Reports(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        f.write(b"PK control apk")
        f.close()
        self.addCleanup(os.unlink, f.name)
        self.path, self.sha = f.name, hashlib.sha256(b"PK control apk").hexdigest()

    def run_report(self, name):
        report = json.loads(gate_reply(name))["report"]
        report["sha256"] = self.sha                  # bo ket noi da doi chieu SHA that; o day dung APK gia

        class R:
            returncode, stdout = 0, json.dumps(report)
        with mock.patch("web.layer4_jobs.threading.Thread"):
            jobs = Layer4Jobs('["connector"]', {}, environ={"LAYER4_DRIVER": "hybrid", "LAYER4_DURATION": "90"})
        with mock.patch("web.layer4_jobs.subprocess.run", lambda cmd, **kw: R()):
            return jobs.run(self.path, self.sha)

    def test_hybrid_with_monkey_round(self):
        st = self.run_report("s3.json")
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["dynamic"]["coverage"], "full")
        self.assertEqual(st["dynamic"]["execution"], "confirmed")
        self.assertTrue(st["family_c"]["available"])
        rep = st["report"]
        self.assertEqual(rep["mode"], "agent_plus_monkey")
        self.assertEqual(rep["frida"]["state"], "READY")
        self.assertEqual(rep["frida"]["hooks"]["ok"], 30)
        self.assertEqual(rep["isolation"], "blocked")
        self.assertEqual({k: v["status"] for k, v in rep["sources"].items()},
                         {k: "ok" for k in ("api", "process", "log", "network", "files")})
        agent = rep["agent"]
        self.assertEqual(agent["monkey_rounds"], 1)
        self.assertEqual(agent["monkey_trigger_reason"], "no_targets")
        self.assertEqual(agent["monkey_events_injected"], 25)
        self.assertEqual((agent["agent_time"], agent["monkey_time"], agent["over_budget_s"]), (85.2, 5.2, 0.4))
        self.assertEqual(agent["screens_discovered_by_monkey"], 1)

    def test_hybrid_without_monkey_round(self):
        rep = self.run_report("s2.json")["report"]
        self.assertEqual(rep["mode"], "agent_plus_monkey")    # thiet ke duoc cau hinh, khong phai "Monkey da chay"
        self.assertEqual(rep["agent"]["monkey_rounds"], 0)
        self.assertEqual(rep["agent"]["monkey_not_triggered_reason"], "agent_not_stuck")
        self.assertEqual(rep["agent"]["over_budget_s"], 1.1)

    def test_awaiting_reset_is_refusal_not_result(self):
        with self.assertRaises(Layer4ReportError) as ctx:
            self.run_report("r1.json")
        self.assertEqual(ctx.exception.reason, "AWAITING_RESET")
        self.assertEqual(ctx.exception.execution, "not_attempted")
        self.assertIn(REPORT_STATUS_MESSAGES["awaiting_reset"], str(ctx.exception))


class QueueWhileSandboxAwaitsReset(unittest.TestCase):
    """E3: VM 113 khong tu rollback (cau hinh VM 100 hien tai). Sau mot mau, cac APK con trong hang doi
    nhan awaiting_reset tu gate: moi viec co ban cuoi rieng, khong chay APK, khong thanh ket luan sach."""

    setUp = JobsReadE1Reports.setUp

    def test_later_jobs_finish_as_not_attempted_and_never_safe(self):
        from scanner.family_arbiter import arbitrate
        from web.layer4_jobs import rearbitrate_callback
        th = {"A": (0.60, 0.85), "B": (0.50, 0.75), "C": (0.50, 0.75)}
        clean_l1 = {"probabilities": {"Benign": 95.0, "Adware": 1.0, "Banking": 2.0, "SMS": 1.0, "Riskware": 1.0}}
        patch = mock.patch("scanner.family_arbiter.load_thresholds", lambda path=None: (th, False, {}))
        patch.start()
        self.addCleanup(patch.stop)

        replies = []
        for name in ("s3.json", "r1.json", "r1.json"):
            rep = json.loads(gate_reply(name))["report"]
            rep["sha256"] = self.sha
            replies.append(json.dumps(rep))
        statuses = {}
        with mock.patch("web.layer4_jobs.threading.Thread"):
            jobs = Layer4Jobs('["connector"]', statuses, environ={"LAYER4_DRIVER": "hybrid", "LAYER4_DURATION": "90"})
        tasks = []
        for _ in replies:
            result = {"arbiter": arbitrate(clean_l1, {"available": True, "score": 0.1, "evidence": []}, None,
                                           thresholds=th)}
            tasks.append(jobs.submit(self.path, self.sha, on_complete=rearbitrate_callback(result),
                                     preliminary=result))
        self.assertEqual([statuses[t]["status"] for t in tasks], ["queued"] * 3)

        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return mock.Mock(returncode=0, stdout=replies[len(calls) - 1])

        items = [jobs.pending.get_nowait() for _ in tasks][::-1]   # thu tu FIFO, lay bang pop()

        def get(*a, **k):
            if not items:
                raise RuntimeError("stop")
            return items.pop()
        with mock.patch("web.layer4_jobs.subprocess.run", run), mock.patch.object(jobs.pending, "get", get):
            with self.assertRaises(RuntimeError):
                jobs.work()

        self.assertEqual(len(calls), 3)                       # moi viec goi bo ket noi dung mot lan, theo thu tu
        first, later = statuses[tasks[0]], [statuses[t] for t in tasks[1:]]
        self.assertEqual(first["status"], "completed")
        self.assertTrue(first["arbiter"]["layer4_included"])
        for st in later:
            self.assertEqual(st["verdict_stage"], "final")
            self.assertEqual(st["status"], "error")
            self.assertEqual((st["dynamic"]["reason"], st["dynamic"]["execution"]), ("AWAITING_RESET", "not_attempted"))
            self.assertIn("rollback VM 113", st["message"])
            self.assertEqual(st["arbiter"]["families_absent"], ["C"])
            self.assertFalse(st["arbiter"]["layer4_included"])
            self.assertNotIn("AN TOÀN", st["arbiter"]["verdict"])


if __name__ == "__main__":
    unittest.main()
