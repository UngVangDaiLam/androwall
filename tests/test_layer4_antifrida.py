r"""Tang 4 v0.5: mau phat hien Frida - so sanh co/khong Frida, diem ho C, bo ket noi chay lai
khong Frida, web nhan ket qua, bo chay hang loat.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_antifrida
Khong SSH/Proxmox/thiet bi that: subprocess.run va auto_reset deu la ban gia.
"""
import hashlib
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

try:
    import fcntl  # noqa: F401
except ImportError:                       # Windows: bo ket noi chi chay tren Linux
    _f = types.ModuleType("fcntl")
    _f.LOCK_EX, _f.LOCK_NB, _f.LOCK_UN = 2, 4, 8
    _f.flock = lambda fd, op: None
    sys.modules["fcntl"] = _f

from scanner.capabilities import CAPABILITIES, FAMILY_C  # noqa: E402
from scanner.dynamic_features import QUIET_NOTE, score_family_c  # noqa: E402
from scanner.layer4_compare import compare_runs  # noqa: E402
from web import layer4_connector as conn  # noqa: E402
from web.layer4_jobs import Layer4Jobs, Layer4ReportError  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
import layer4_batch as batch  # noqa: E402

SHA = "a" * 64


def report(status="completed", frida="on", alive=1.0, endpoints=(), dropped=(), events=(),
           suspected=False, signals=(), **kw):
    r = {"layer": 4, "sha256": SHA, "status": status, "frida_mode": frida, "driver": "monkey",
         "dynamic_available": 1 if status == "completed" else 0,
         "hooks_ready": status == "completed" and frida == "on",
         "events": list(events), "event_count": len(events), "truncated": False,
         "dropped_files": list(dropped),
         "observed": {"alive_ratio": alive, "first_gone_s": None,
                      "net_endpoints": [{"proto": "tcp", "ip": ip, "port": port, "state": "SYN_SENT"}
                                        for ip, port in endpoints]},
         "anti_analysis": {"checked": frida == "on", "suspected": suspected, "signals": list(signals)}}
    r.update(kw)
    return r


class CompareTests(unittest.TestCase):
    def test_unconfirmed_execution_proves_nothing(self):
        out = compare_runs(report("execution_unconfirmed", alive=0.1), report(frida="off", alive=1.0))
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertIn("chưa xác nhận", out["reasons"][0])

    def test_not_launched_with_frida_but_runs_without(self):
        crashed = compare_runs(report("crashed_early", alive=0.0), report(frida="off", alive=0.9))
        self.assertIn("có Frida app không chạy được, không Frida thì chạy", crashed["reasons"])
        c = compare_runs(report("not_launched", alive=0.0), report(frida="off", alive=0.9))
        self.assertEqual(c["verdict"], "evasion_observed")
        self.assertTrue(any("không chạy được" in r for r in c["reasons"]))

    def test_more_connections_or_drops_without_frida(self):
        c = compare_runs(report(endpoints=[("1.2.3.4", 443)]),
                         report(frida="off", endpoints=[("1.2.3.4", 443), ("5.6.7.8", 80)],
                                dropped=[{"path": "/data/x.dex", "yara": ["DEX_SMS_Interception"]}]))
        self.assertEqual(c["verdict"], "evasion_observed")
        self.assertEqual(len(c["reasons"]), 2)

    def test_alive_gap(self):
        self.assertEqual(compare_runs(report(alive=0.2), report(frida="off", alive=0.95))["verdict"],
                         "evasion_observed")
        self.assertEqual(compare_runs(report(alive=0.8), report(frida="off", alive=0.95))["verdict"],
                         "no_difference")

    def test_broken_frida_is_not_evasion(self):
        first = dict(report("hooks_failed", alive=1.0), frida={"state": "SCRIPT_ERROR"})
        c = compare_runs(first, report(frida="off", endpoints=[("9.9.9.9", 443)]))
        self.assertEqual(c["verdict"], "inconclusive")
        self.assertIn("SCRIPT_ERROR", c["reasons"][0])
        first["no_frida_run"] = report(frida="off", endpoints=[("9.9.9.9", 443)])
        out = score_family_c(first)
        self.assertTrue(out["available"])
        self.assertIsNone(out["evasion"])
        self.assertNotIn("anti_analysis_evasion", [e["capability"] for e in out["evidence"]])
        # log cua app nhac toi Frida la bang chung rieng, van so sanh nhu cu
        first["anti_analysis"] = {"suspected": True, "signals": ["frida_words_in_logcat"]}
        self.assertEqual(compare_runs(first, first["no_frida_run"])["verdict"], "evasion_observed")

    def test_inconclusive(self):
        self.assertEqual(compare_runs(report(), None)["verdict"], "inconclusive")
        self.assertEqual(compare_runs(report(), report("install_failed", frida="off"))["verdict"],
                         "inconclusive")
        self.assertEqual(compare_runs("rac", report())["verdict"], "inconclusive")


class FamilyCEvasionTests(unittest.TestCase):
    def test_capability_is_family_c(self):
        self.assertEqual(CAPABILITIES.get("anti_analysis_evasion"), FAMILY_C)

    def test_old_reports_unchanged(self):
        old = report(events=[{"capability": "sms_send", "api": "a", "detail": "d"}])
        for k in ("frida_mode", "observed", "anti_analysis"):
            old.pop(k)
        out = score_family_c(old)
        self.assertAlmostEqual(out["score"], 0.55)
        self.assertIsNone(out["evasion"])

    def test_suspected_only_is_weak_and_replaces_quiet_note(self):
        out = score_family_c(report(suspected=True, signals=["process_gone_early"]))
        self.assertTrue(out["available"])
        self.assertEqual(out["evasion"], "suspected")
        self.assertAlmostEqual(out["score"], 0.10)
        self.assertTrue(out["quiet"])
        self.assertNotIn(QUIET_NOTE, out["notes"])
        self.assertTrue(any("phát hiện Frida" in n for n in out["notes"]))

    def test_observed_evasion_uses_second_run(self):
        first = report("not_launched", alive=0.0, suspected=True, signals=["not_launched"])
        first["no_frida_run"] = report(frida="off", alive=0.9, endpoints=[("9.9.9.9", 443)],
                                       dropped=[{"path": "/data/p.dex", "yara": ["DEX_SMS_Interception"]}])
        out = score_family_c(first)
        self.assertTrue(out["available"])
        self.assertEqual(out["evasion"], "observed")
        self.assertEqual(out["comparison"]["verdict"], "evasion_observed")
        caps = {e["capability"]: e["weight"] for e in out["evidence"]}
        self.assertEqual(caps["anti_analysis_evasion"], 0.35)
        self.assertEqual(caps["dropped_code_payload"], 0.45)
        self.assertIn("network_activity", caps)
        self.assertAlmostEqual(out["score"], round(1 - 0.65 * 0.55 * 0.97, 4))
        self.assertTrue(any("không dùng được" in n for n in out["notes"]))

    def test_no_frida_only_run_is_usable_without_hooks(self):
        out = score_family_c(report(frida="off"))
        self.assertTrue(out["available"])
        self.assertTrue(any("không Frida" in n for n in out["notes"]))
        self.assertFalse(score_family_c(report(hooks_ready=False))["available"])

    def test_skipped_second_run_is_ignored(self):
        first = report("not_launched", alive=0.0, suspected=True, signals=["not_launched"])
        first["no_frida_run"] = {"status": "skipped", "reason": "x"}
        self.assertFalse(score_family_c(first)["available"])


def gate_reply(rep):
    class P:
        returncode = 0
        stdout = json.dumps({"gate_version": "0.5", "status": rep.get("status"), "report": rep}).encode()
        stderr = b""
    return P()


class ConnectorFallbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.key, self.hosts, self.apk = d / "id", d / "known_hosts", d / "s.apk"
        for p in (self.key, self.hosts, self.apk):
            p.write_bytes(b"x")

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, runs, env, resets=("verified",)):
        runs, resets, log = list(runs), list(resets), []

        def run(cmd, **kw):
            log.append(cmd[-1])
            return gate_reply(runs.pop(0))

        def auto_reset(cfg, verify):
            log.append("RESET")
            return {"status": resets.pop(0) if resets else "verified"}
        out = io.StringIO()
        base_env = {"LAYER4_SSH_TARGET": "cherry@100.64.0.9"}
        with mock.patch.object(conn, "KEY", str(self.key)), \
                mock.patch.object(conn, "KNOWN_HOSTS", str(self.hosts)), \
                mock.patch.object(conn.subprocess, "run", run), \
                mock.patch.object(conn.autoreset, "auto_reset", auto_reset), \
                mock.patch.object(conn.autoreset, "load_config", lambda environ=None: {}), \
                mock.patch.object(conn, "sandbox_stale", lambda: False), \
                mock.patch.object(conn, "RESET_MARK", str(Path(self.tmp.name) / "reset.ok")), \
                mock.patch.dict(os.environ, dict(base_env, **env), clear=True), \
                mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", io.StringIO()):
            try:
                conn.main([str(self.apk), SHA])
                code = 0
            except SystemExit as e:
                code = e.code
        text = out.getvalue()
        return code, (json.loads(text) if text else None), log

    def test_settings(self):
        self.assertEqual(conn.frida_settings({}), (True, False))
        self.assertEqual(conn.frida_settings({"LAYER4_FRIDA": "off"}), (False, False))
        self.assertEqual(conn.frida_settings({"LAYER4_FRIDA_FALLBACK": "1"}), (True, False),
                         "chay lai can tu khoi phuc")
        self.assertEqual(conn.frida_settings({"LAYER4_FRIDA_FALLBACK": "1", "LAYER4_AUTO_RESET": "1"}),
                         (True, True))
        with self.assertRaises(ValueError):
            conn.frida_settings({"LAYER4_FRIDA": "maybe"})
        env = {"LAYER4_AUTO_RESET": "1"}
        self.assertGreater(conn.budget_s(dict(env, LAYER4_FRIDA_FALLBACK="1")), conn.budget_s(env))

    def test_broken_frida_states_match_the_comparison(self):
        from scanner.layer4_compare import FRIDA_BROKEN
        self.assertEqual(conn.FRIDA_BROKEN, FRIDA_BROKEN)

    def test_frida_off_requests_nofrida(self):
        _, rep, log = self.call([report(frida="off")], {"LAYER4_FRIDA": "off"})
        self.assertEqual(log, ["~/lab/layer4_gate run 60 hybrid nofrida"])

    def test_suspected_run_is_reset_then_rerun_without_frida(self):
        first = report("not_launched", suspected=True, signals=["not_launched"],
                       reset={"status": "awaiting_external"})
        second = report(frida="off", reset={"status": "awaiting_external"})
        code, rep, log = self.call([first, second], {"LAYER4_AUTO_RESET": "1", "LAYER4_FRIDA_FALLBACK": "1"})
        self.assertEqual(code, 0)
        self.assertEqual(log, ["~/lab/layer4_gate run 60 hybrid", "RESET",
                               "~/lab/layer4_gate run 60 hybrid nofrida", "RESET"])
        self.assertEqual(rep["no_frida_run"]["frida_mode"], "off")
        self.assertEqual(rep["first_run_reset"]["status"], "auto_verified")
        self.assertEqual(rep["reset"]["status"], "auto_verified")

    def test_no_rerun_when_not_suspected_or_disabled(self):
        _, rep, log = self.call([report(reset={"status": "awaiting_external"})],
                                {"LAYER4_AUTO_RESET": "1", "LAYER4_FRIDA_FALLBACK": "1"})
        self.assertEqual(log, ["~/lab/layer4_gate run 60 hybrid", "RESET"])
        self.assertNotIn("no_frida_run", rep)
        _, rep, log = self.call([report(suspected=True, signals=["x"], reset={"status": "awaiting_external"})],
                                {"LAYER4_AUTO_RESET": "1"})
        self.assertNotIn("nofrida", " ".join(log))

    FALLBACK = {"LAYER4_AUTO_RESET": "1", "LAYER4_FRIDA_FALLBACK": "1"}

    def first(self, launch="STARTED", frida="SCRIPT_ERROR", status="hooks_failed", crash=None, **kw):
        return dict(report(status, **kw), run_id="r1", launch={"state": launch, "crash": crash},
                    frida={"state": frida}, reset={"status": "awaiting_external"})

    def test_broken_frida_without_data_gets_exactly_one_control_run(self):
        # luot doi chung cung khong co du lieu: van khong chay them luot thu ba
        second = report("not_launched", frida="off", run_id="r2", reset={"status": "awaiting_external"})
        code, rep, log = self.call([self.first(), second], self.FALLBACK)
        self.assertEqual(code, 0)
        self.assertEqual(log, ["~/lab/layer4_gate run 60 hybrid", "RESET",
                               "~/lab/layer4_gate run 60 hybrid nofrida", "RESET"])
        self.assertEqual((rep["run_id"], rep["no_frida_run"]["run_id"]), ("r1", "r2"))
        self.assertEqual((rep["status"], rep["no_frida_run"]["status"]), ("hooks_failed", "not_launched"))
        self.assertEqual(rep["sha256"], rep["no_frida_run"]["sha256"])

    def test_no_control_run_when_it_cannot_help(self):
        cases = {
            "da co su kien": self.first(events=[{"capability": "sms_send"}]),
            "da co ket noi": self.first(endpoints=[("1.2.3.4", 443)]),
            "da co tep tha ra": self.first(dropped=[{"path": "/data/x.dex"}]),
            "thieu split": self.first("MISSING_SPLIT", "NOT_ATTEMPTED", "install_failed"),
            "khong cai duoc": self.first("INSTALL_FAILED", "NOT_ATTEMPTED", "install_failed"),
            "khong launcher": self.first("NO_LAUNCHER", "NOT_ATTEMPTED", "not_launched", suspected=True),
            "loi dong goi": self.first("CRASHED_JAVA", "JAVA_NOT_READY", "crashed_early", suspected=True,
                                       crash="java.lang.ClassNotFoundException: Didn't find class \"a.B\""),
            "Frida tot": self.first(frida="READY", status="completed"),
            "sandbox tu choi": report("isolation_failed"),
        }
        for name, rep in cases.items():
            with self.subTest(name):
                _, out, log = self.call([rep], self.FALLBACK)
                self.assertNotIn("nofrida", " ".join(log))
                self.assertNotIn("no_frida_run", out)

    def test_suspected_run_without_data_still_gets_a_control_run(self):
        _, rep, log = self.call([self.first(frida="READY", status="crashed_early", launch="PROCESS_EXITED",
                                            suspected=True), report(frida="off")], self.FALLBACK)
        self.assertIn("nofrida", " ".join(log))

    def test_failed_reset_skips_rerun(self):
        first = report("not_launched", suspected=True, signals=["not_launched"],
                       reset={"status": "awaiting_external"})
        _, rep, log = self.call([first], {"LAYER4_AUTO_RESET": "1", "LAYER4_FRIDA_FALLBACK": "1"},
                                resets=("rollback_failed",))
        self.assertEqual(log, ["~/lab/layer4_gate run 60 hybrid", "RESET"])
        self.assertEqual(rep["no_frida_run"]["status"], "skipped")
        self.assertEqual(rep["reset"]["status"], "auto_failed")


class JobsTests(unittest.TestCase):
    def go(self, rep):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"apk")
        sha = hashlib.sha256(b"apk").hexdigest()
        rep = json.loads(json.dumps(rep).replace(SHA, sha))

        class P:
            returncode = 0
            stdout = json.dumps(rep)
        try:
            with mock.patch("web.layer4_jobs.subprocess.run", lambda *a, **k: P()):
                return Layer4Jobs('["x"]', {}, environ={}).run(f.name, sha)
        finally:
            os.unlink(f.name)

    def test_not_launched_with_completed_rerun_is_accepted(self):
        first = report("not_launched", alive=0.0, suspected=True, signals=["not_launched"])
        first["no_frida_run"] = report(frida="off", alive=0.9, endpoints=[("9.9.9.9", 443)])
        out = self.go(first)
        self.assertEqual(out["status"], "completed")
        self.assertEqual(out["family_c"]["evasion"], "observed")
        self.assertIn("né phân tích", out["message"])
        self.assertEqual(out["report"]["no_frida_run"]["status"], "completed")
        self.assertTrue(out["report"]["anti_analysis"]["suspected"])

    def test_not_launched_without_rerun_has_no_family_c(self):
        out = self.go(report("not_launched", suspected=True, signals=["not_launched"]))
        self.assertEqual(out["status"], "no_data")
        self.assertNotIn("family_c", out)

    def test_no_frida_run_alone(self):
        out = self.go(report(frida="off"))
        self.assertEqual(out["report"]["frida_mode"], "off")
        self.assertIn("không dùng Frida", out["message"])

    def test_frida_run_without_hooks_still_errors(self):
        with self.assertRaises(Layer4ReportError):
            self.go(report(hooks_ready=False))


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make_apks(self):
        for sub, name in (("malicious", "m1.apk"), ("benign", "b1.apk")):
            (self.d / "in" / sub).mkdir(parents=True, exist_ok=True)
            (self.d / "in" / sub / name).write_bytes(name.encode())

    def test_plan_only_by_default_sends_nothing(self):
        self.make_apks()
        out = io.StringIO()
        with mock.patch.object(batch.subprocess, "run", lambda *a, **k: self.fail("khong duoc chay")), \
                mock.patch.object(sys, "stdout", out):
            code = batch.main(["--apk-dir", str(self.d / "in"), "--out", str(self.d / "out")])
        self.assertEqual(code, 0)
        self.assertIn("Luot: 12", out.getvalue())          # 2 mau x 3 driver x 2 che do
        self.assertIn("benign 1, malicious 1", out.getvalue())

    def test_run_requires_auto_reset(self):
        self.make_apks()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(sys, "stdout", io.StringIO()):
            self.assertEqual(batch.main(["--apk-dir", str(self.d / "in"), "--out", str(self.d / "o"), "--run"]), 2)

    def fake_runner(self, plan_reports):
        calls = []

        def run(cmd, env=None, **kw):
            calls.append((env["LAYER4_DRIVER"], env["LAYER4_FRIDA"], env["LAYER4_FRIDA_FALLBACK"]))
            rep = plan_reports(cmd[-1], env["LAYER4_DRIVER"], env["LAYER4_FRIDA"])

            class P:
                returncode = 0 if rep else 3
                stdout = json.dumps(rep) if rep else ""
                stderr = "" if rep else "cong khong co bao cao"
            return P()
        return run, calls

    def test_execute_summary_and_resume(self):
        self.make_apks()
        samples = [{"path": str(p), "name": p.name, "sha256": batch.sha256_file(p),
                    "label": batch.label_of(p, {})} for p in batch.find_apks(self.d / "in", None)]
        mal = [s for s in samples if s["label"] == "malicious"][0]["sha256"]

        def reports(sha, driver, frida):
            if sha == mal and frida == "on":
                return dict(report("not_launched", alive=0.0, suspected=True, signals=["not_launched"]), sha256=sha)
            if sha == mal:
                ev = [{"capability": "sms_send", "api": "a", "detail": "d"}] if driver == "agent" else []
                return dict(report(frida="off", events=ev, endpoints=[("9.9.9.9", 443)]), sha256=sha)
            return dict(report(frida=frida), sha256=sha)
        run, calls = self.fake_runner(reports)
        plan = batch.plan_runs(samples, ["monkey", "agent"], ["on", "off"])
        out = self.d / "out"
        with mock.patch.object(batch, "timeout_for", lambda env: 100), \
                mock.patch.dict(os.environ, {"LAYER4_AUTO_RESET": "1"}, clear=False):
            code = batch.execute(plan, out, 60, {}, runner=run, log=lambda *a: None)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 8)
        self.assertTrue(all(c[2] == "0" for c in calls), "hang loat tu chay ca hai che do, khong chay lai ngam")
        self.assertEqual(batch.write_summary(out), 0)
        md = (out / "summary.md").read_text(encoding="utf-8")
        self.assertIn("Số mẫu: 2 (benign 1, malicious 1)", md)
        self.assertIn("evasion_observed 2", md)
        self.assertTrue((out / "per_sample.csv").exists() and (out / "summary_runs.csv").exists())
        # chay lai: khong goi lai luot da xong
        run2, calls2 = self.fake_runner(reports)
        with mock.patch.object(batch, "timeout_for", lambda env: 100):
            batch.execute(plan, out, 60, {}, runner=run2, log=lambda *a: None)
        self.assertEqual(calls2, [])

    def test_stops_when_sandbox_not_clean(self):
        self.make_apks()
        samples = [{"path": str(p), "name": p.name, "sha256": batch.sha256_file(p), "label": "x"}
                   for p in batch.find_apks(self.d / "in", None)]
        run, calls = self.fake_runner(lambda sha, d, f: dict(report("sandbox_dirty"), sha256=sha))
        with mock.patch.object(batch, "timeout_for", lambda env: 100):
            code = batch.execute(batch.plan_runs(samples, ["monkey"], ["on", "off"]), self.d / "o", 60, {},
                                 runner=run, log=lambda *a: None)
        self.assertEqual((code, len(calls)), (2, 1))

    def test_connector_error_is_retried_next_time(self):
        self.make_apks()
        samples = [{"path": str(p), "name": p.name, "sha256": batch.sha256_file(p), "label": "x"}
                   for p in batch.find_apks(self.d / "in", None)][:1]
        run, calls = self.fake_runner(lambda sha, d, f: None)
        with mock.patch.object(batch, "timeout_for", lambda env: 100):
            batch.execute(batch.plan_runs(samples, ["monkey"], ["on"]), self.d / "o", 60, {},
                          runner=run, log=lambda *a: None)
        self.assertEqual(batch.done_keys(self.d / "o" / "results.jsonl"), set())

    def test_driver_coverage(self):
        rows = [{"sha256": "s", "frida": "on", "available": True, "driver": "monkey", "capabilities": ["a"]},
                {"sha256": "s", "frida": "on", "available": True, "driver": "agent", "capabilities": ["a", "b"]},
                {"sha256": "s", "frida": "on", "available": True, "driver": "scripted", "capabilities": []}]
        cov = batch.driver_coverage(rows)
        self.assertEqual(cov["agent"], {"samples": 1, "unique_caps": 1, "best": 1})
        self.assertEqual(cov["monkey"]["best"], 0)


VERIFY_REPLY = {"gate_version": "0.5", "status": "verified", "note": None, "verify": {
    "version": "0.5", "status": "verified", "pending_sample": {"sha256": SHA, "package": "com.x"},
    "checks": {"root": "ok", "packages": {"count": 3, "left": []}, "canary": "gone",
               "isolation": {"status": "blocked", "probes": [
                   {"target": "1.1.1.1:443", "tcp_exit": 1, "icmp_exit": 1},
                   {"target": "8.8.8.8:53", "tcp_exit": 1, "icmp_exit": 1}]}}}}


class ResetEvidenceTests(unittest.TestCase):
    def test_verify_evidence_keeps_checks(self):
        from web import layer4_autoreset as AR
        ev = AR.verify_evidence(VERIFY_REPLY)
        self.assertEqual((ev["canary"], ev["packages_left"], ev["isolation"], ev["sample_sha256"]),
                         ("gone", [], "blocked", SHA))
        self.assertEqual(len(ev["probes"]), 2)
        self.assertIsNone(AR.verify_evidence({"status": "verified"}))
        self.assertIsNone(AR.verify_evidence(None))

    def test_auto_reset_returns_evidence(self):
        from web import layer4_autoreset as AR
        R = AR.revert_module()
        t = [0.0]

        class Api:
            def __init__(self, cfg):
                pass
        with mock.patch.object(R, "rollback", lambda api, cfg, sleep, clock: {"seconds": 49.0}):
            res = AR.auto_reset({"vmid": 113, "snapshot": "clean"}, lambda timeout: VERIFY_REPLY,
                                api_factory=Api, sleep=lambda s: t.__setitem__(0, t[0] + s),
                                clock=lambda: t[0])
        self.assertEqual(res["status"], "verified")
        self.assertEqual(res["rollback_s"], 49.0)
        self.assertEqual(res["evidence"]["canary"], "gone")
        self.assertTrue(res["finished_at"])

    def test_batch_forces_foreground_reset(self):
        self.assertEqual(batch.run_env("monkey", "on", 60, {"LAYER4_RESET_IN_BACKGROUND": "1"})
                         ["LAYER4_RESET_IN_BACKGROUND"], "0")

    def test_batch_reset_rounds_and_csv(self):
        good = {"status": "auto_verified", "auto": {"status": "verified", "snapshot": "clean", "rollback_s": 49.0,
                                                    "seconds": 91.0, "tries": 1, "finished_at": "2026-12-10T10:00:00",
                                                    "evidence": {"canary": "gone", "packages_left": [],
                                                                 "isolation": "blocked", "probes": [
                                                                     {"tcp_exit": 1, "icmp_exit": 1}]}}}
        bad = {"status": "auto_failed", "auto": {"status": "verify_failed", "reason": "canary still present"}}
        rounds = batch.reset_rounds({"reset": good})
        self.assertEqual(len(rounds), 1)
        self.assertTrue(batch.reset_ok(rounds[0]))
        self.assertEqual(rounds[0]["probes_blocked"], "1/1")
        self.assertFalse(batch.reset_ok(batch.reset_rounds({"reset": bad})[0]))
        self.assertFalse(batch.reset_ok(batch.reset_rounds(
            {"reset": {"status": "auto_verified", "auto": {"status": "verified"}}})[0]),
            "khong co bang chung thi khong tinh la dat")
        pre = batch.reset_rounds({"auto_pre_reset": good["auto"], "reset": good})
        self.assertEqual([r["when"] for r in pre], ["truoc_luot", "sau_luot"])

        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            rows = [dict(key="k1", sample="m.apk", sha256=SHA, label="malicious", driver="monkey", frida="on",
                         outcome="report", status="completed", available=True, behaviour=False,
                         time="2026-12-10T10:00:00", reset_evidence=batch.reset_rounds({"reset": good})),
                    dict(key="k2", sample="m.apk", sha256=SHA, label="malicious", driver="monkey", frida="off",
                         outcome="report", status="completed", available=True, behaviour=False,
                         time="2026-12-10T10:05:00", reset_evidence=batch.reset_rounds({"reset": bad}))]
            (out / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            with mock.patch.object(sys, "stdout", io.StringIO()):
                batch.write_summary(out)
            md = (out / "summary.md").read_text(encoding="utf-8")
            self.assertIn("Khôi phục VM 113 sau mỗi lượt", md)
            self.assertIn("Lượt đã cài APK: 2. Có vòng khôi phục sau lượt: 2; kiểm chứng sạch đủ cả ba điều kiện "
                          "(tệp mốc đã mất, không còn gói lạ, mạng ra vẫn bị chặn): 1", md)
            self.assertIn("Lượt thiếu bằng chứng khôi phục đạt: m.apk/monkey/off", md)
            csv_text = (out / "reset_evidence.csv").read_text(encoding="utf-8")
            self.assertIn("gone", csv_text)
            self.assertEqual(len(csv_text.strip().splitlines()), 3)


if __name__ == "__main__":
    unittest.main()
