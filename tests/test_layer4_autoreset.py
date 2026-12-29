r"""Phuong an B: web tu rollback VM 113 qua Proxmox roi goi layer4_gate verify-reset.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_autoreset
Khong goi Proxmox hay SSH that: API va subprocess.run deu la ban gia.
"""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Bo ket noi chi chay tren Linux (fcntl.flock, os.fork). Tren Windows dung fcntl gia de import duoc;
# cac test can khoa file / tach tien trinh that thi bo qua (POSIX_ONLY).
POSIX_ONLY = unittest.skipIf(os.name == "nt", "can fcntl.flock/os.fork that (chi Linux)")
try:
    import fcntl  # noqa: F401
except ImportError:
    import types
    _f = types.ModuleType("fcntl")
    _f.LOCK_EX, _f.LOCK_NB, _f.LOCK_UN = 2, 4, 8
    _f.flock = lambda fd, op: None
    sys.modules["fcntl"] = _f

from web import layer4_autoreset as AR  # noqa: E402
from web import layer4_connector as conn  # noqa: E402
from web.layer4_jobs import Layer4Jobs, Layer4ReportError  # noqa: E402

R = AR.revert_module()
SECRET = "0f1e2d3c-aaaa-bbbb-cccc-1234567890ab"
CFG = {"host": "100.107.28.55", "port": 8006, "node": "arya", "vmid": 113, "snapshot": "clean",
       "token_id": "l4revert@pve!web", "token_secret": SECRET, "cert_sha256": ":".join(["AB"] * 32)}
UPID = "UPID:arya:0001:0002:0003:qmrollback:113:l4revert@pve!web:"


class FakeApi:
    """Rollback thanh cong ngay (hoac nem loi), ghi lai lenh goi."""

    def __init__(self, cfg, error=None):
        self.cfg, self.error, self.calls = cfg, error, []

    def call(self, method, path, params=None):
        self.calls.append((method, path, params))
        if self.error:
            raise self.error
        if method == "POST" and path.endswith("/snapshot/clean/rollback"):
            return UPID
        if "/tasks/" in path:
            return {"status": "stopped", "exitstatus": "OK"}
        if path.endswith("/status/current"):
            return {"status": "running", "lock": None}
        raise AssertionError(path)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def gate(status, note=None):
    return {"gate_version": "0.4", "status": status, "note": note}


class AutoResetTests(unittest.TestCase):
    def go(self, replies, error=None):
        clock, apis, seen = Clock(), [], []
        replies = list(replies)

        def factory(cfg):
            apis.append(FakeApi(cfg, error))
            return apis[-1]

        def verify(timeout):
            seen.append(timeout)
            clock.t += 5
            return replies.pop(0) if replies else gate("retry")
        res = AR.auto_reset(CFG, verify, api_factory=factory, sleep=clock.sleep, clock=clock)
        return res, apis, seen

    def test_rollback_then_verified(self):
        res, apis, seen = self.go([gate("verified")])
        self.assertEqual(res["status"], "verified")
        self.assertEqual(res["tries"], 1)
        self.assertEqual(apis[0].calls[0][0:2], ("POST", "/nodes/arya/qemu/113/snapshot/clean/rollback"))
        self.assertEqual(apis[0].calls[0][2], {"start": 1})
        self.assertLessEqual(seen[0], AR.VERIFY_SSH_S)
        self.assertNotIn(SECRET, json.dumps(res))

    def test_device_not_up_yet_is_retried(self):
        res, _, seen = self.go([gate("device_unavailable"), None, gate("busy_timeout"), gate("verified")])
        self.assertEqual(res["status"], "verified")
        self.assertEqual(len(seen), 4)

    def test_failed_verify_stops_at_once(self):
        for st in ("failed", "sandbox_dirty", "error", "bad_request"):
            res, _, seen = self.go([gate(st, "canary still present"), gate("verified")])
            self.assertEqual(res["status"], "verify_failed", st)
            self.assertEqual(res["gate_status"], st)
            self.assertEqual(len(seen), 1, st)

    def test_rollback_failure_never_calls_verify(self):
        for err in (R.RevertError("rollback task ended: snapshot locked"), OSError("down")):
            res, _, seen = self.go([gate("verified")], error=err)
            self.assertEqual(res["status"], "rollback_failed")
            self.assertEqual(seen, [])
            self.assertNotIn(SECRET, json.dumps(res))

    def test_never_verified_gives_up(self):
        res, _, seen = self.go([])
        self.assertEqual(res["status"], "verify_timeout")
        self.assertEqual(len(seen), AR.MAX_VERIFY_TRIES)
        self.assertEqual(res["gate_status"], "retry")

    def test_config_errors_are_valueerror_without_secret(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "proxmox.json"
            p.write_text(json.dumps(dict(CFG, cert_sha256="nope")), encoding="utf-8")
            if os.name == "posix":
                os.chmod(p, 0o600)
            with self.assertRaises(ValueError) as cm:
                AR.load_config({"LAYER4_PROXMOX_CONFIG": str(p)})
            self.assertNotIn(SECRET, str(cm.exception))
            p.write_text(json.dumps(CFG), encoding="utf-8")
            self.assertEqual(AR.load_config({"LAYER4_PROXMOX_CONFIG": str(p)})["vmid"], 113)
        with self.assertRaises(ValueError):
            AR.load_config({"LAYER4_PROXMOX_CONFIG": "/khong/co.json"})

    def test_switch_only_exact_1(self):
        for v, want in (("1", True), ("0", False), ("true", False), ("", False)):
            self.assertIs(AR.enabled({"LAYER4_AUTO_RESET": v}), want, v)
        self.assertFalse(AR.enabled({}))


class ConnectorAutoResetTests(unittest.TestCase):
    SHA = "a" * 64

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.key, self.hosts, self.apk = d / "id", d / "known_hosts", d / "s.apk"
        for p in (self.key, self.hosts, self.apk):
            p.write_bytes(b"x")
        self.env = {"LAYER4_SSH_TARGET": "cherry@100.64.0.9", "LAYER4_AUTO_RESET": "1"}
        self.mark = d / "reset.ok"
        self.mark.write_text("vua khoi phuc")          # mac dinh: sandbox con moi

    def tearDown(self):
        self.tmp.cleanup()

    def proc(self, obj):
        class P:
            returncode = 0
            stdout = json.dumps(obj).encode()
            stderr = b""
        return P()

    def report(self, status="completed", **kw):
        return dict({"layer": 4, "status": status, "sha256": self.SHA}, **kw)

    def call(self, runs, verifies, env=None, api_error=None, cfg_error=None, patches=()):
        """runs: cac report cho moi phien 'run'; verifies: tra loi cho moi 'verify-reset'."""
        runs, verifies, log, apis = list(runs), list(verifies), [], []

        def run(cmd, **kw):
            log.append((cmd[-1], kw))
            if cmd[-1].endswith("verify-reset"):
                return self.proc(verifies.pop(0) if verifies else gate("retry"))
            rep = runs.pop(0)
            return self.proc({"gate_version": "0.4", "status": rep.get("status"), "report": rep})

        def factory(cfg):
            apis.append(FakeApi(cfg, api_error))
            return apis[-1]

        clock = Clock()
        real = AR.auto_reset

        def fake_auto_reset(cfg, verify):
            return real(cfg, verify, api_factory=factory, sleep=clock.sleep, clock=clock)

        def fake_load(environ=None):
            if cfg_error:
                raise ValueError(cfg_error)
            return dict(CFG)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(conn, "KEY", str(self.key)), \
                mock.patch.object(conn, "KNOWN_HOSTS", str(self.hosts)), \
                mock.patch.object(conn.subprocess, "run", run), \
                mock.patch.object(conn.autoreset, "auto_reset", fake_auto_reset), \
                mock.patch.object(conn.autoreset, "load_config", fake_load), \
                mock.patch.dict(os.environ, dict(self.env, **(env or {})), clear=True), \
                mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(conn, "RESET_LOCK", str(Path(self.tmp.name) / "reset.lock")), \
                mock.patch.object(conn, "RESET_MARK", str(self.mark)), \
                contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            try:
                conn.main([str(self.apk), self.SHA])
                code = 0
            except SystemExit as e:
                code = e.code
        text = out.getvalue()
        rep = json.JSONDecoder().raw_decode(text)[0] if text else None
        self.stdout_text = text
        return code, rep, log, apis, err.getvalue()

    def test_run_then_rollback_and_verify(self):
        code, rep, log, apis, _ = self.call(
            [self.report(reset={"status": "awaiting_external", "canary_set": True})], [gate("verified")])
        self.assertEqual(code, 0)
        self.assertEqual([c for c, _ in log], ["~/lab/layer4_gate run 60 hybrid", "~/lab/layer4_gate verify-reset"])
        self.assertIs(log[1][1]["stdin"], subprocess.DEVNULL)
        self.assertEqual(len(apis), 1)
        self.assertEqual(rep["reset"]["status"], "auto_verified")
        self.assertTrue(rep["reset"]["canary_set"])
        self.assertEqual(rep["reset"]["auto"]["status"], "verified")

    def test_verify_command_keeps_strict_host_key(self):
        _, _, log, _, _ = self.call([self.report(reset={"status": "awaiting_external"})], [gate("verified")])
        cmd_seen = []
        with mock.patch.object(conn.subprocess, "run", lambda cmd, **kw: cmd_seen.append(cmd) or self.proc(gate("verified"))):
            conn.verifier(["ssh", "-o", "StrictHostKeyChecking=yes", "-T", "u@h"])(30)
        self.assertEqual(cmd_seen[0][-1], "~/lab/layer4_gate verify-reset")
        self.assertIn("StrictHostKeyChecking=yes", cmd_seen[0])

    def test_failed_verify_reported_not_hidden(self):
        code, rep, _, _, _ = self.call(
            [self.report(reset={"status": "awaiting_external"})], [gate("failed", "canary still present")])
        self.assertEqual(code, 0)
        self.assertEqual(rep["reset"]["status"], "auto_failed")
        self.assertEqual(rep["reset"]["auto"]["gate_status"], "failed")

    def test_no_reset_needed_no_proxmox_call(self):
        for reset in ({"status": "completed"}, None):
            code, rep, log, apis, _ = self.call([self.report(reset=reset)], [])
            self.assertEqual((code, len(log), apis), (0, 1, []))
        code, rep, log, apis, _ = self.call([self.report("isolation_failed")], [])
        self.assertEqual((rep["status"], len(log), apis), ("isolation_failed", 1, []))

    def test_awaiting_reset_is_recovered_then_rerun(self):
        code, rep, log, apis, _ = self.call(
            [self.report("awaiting_reset"), self.report(reset={"status": "awaiting_external"})],
            [gate("device_unavailable"), gate("verified"), gate("verified")])
        self.assertEqual(code, 0)
        self.assertEqual([c.split()[-1] for c, _ in log],
                         ["hybrid", "verify-reset", "verify-reset", "hybrid", "verify-reset"])
        self.assertEqual(len(apis), 2)
        self.assertEqual(rep["status"], "completed")
        self.assertEqual(rep["auto_pre_reset"]["status"], "verified")
        self.assertEqual(rep["reset"]["status"], "auto_verified")

    def test_awaiting_reset_not_rerun_if_recovery_fails(self):
        code, rep, log, _, _ = self.call([self.report("awaiting_reset")], [gate("sandbox_dirty")])
        self.assertEqual(code, 0)
        self.assertEqual(len(log), 2)                       # khong chay lai APK
        self.assertEqual(rep["status"], "awaiting_reset")
        self.assertEqual(rep["reset"]["status"], "auto_failed")

    def test_rollback_error_no_verify(self):
        code, rep, log, _, _ = self.call([self.report(reset={"status": "awaiting_external"})], [],
                                         api_error=R.RevertError("HTTP 403"))
        self.assertEqual(len(log), 1)
        self.assertEqual(rep["reset"]["auto"]["status"], "rollback_failed")

    def test_disabled_keeps_old_behaviour(self):
        code, rep, log, apis, _ = self.call(
            [self.report(reset={"status": "awaiting_external"})], [], env={"LAYER4_AUTO_RESET": "0"})
        self.assertEqual((len(log), apis, rep["reset"]["status"]), (1, [], "awaiting_external"))

    def test_bad_proxmox_config_exit_2_before_ssh(self):
        code, rep, log, _, err = self.call([self.report()], [], cfg_error="cau hinh Proxmox: chmod 600")
        self.assertEqual((code, log, rep), (2, [], None))
        self.assertIn("Proxmox", err)

    def test_budget_includes_two_resets_only_when_enabled(self):
        off, on = conn.budget_s({}), conn.budget_s({"LAYER4_AUTO_RESET": "1"})
        self.assertEqual(on - off, 3 * AR.RESET_BUDGET_S + off)      # gom mot luot chay lai khi Frida treo
        self.assertEqual(conn.budget_s({"LAYER4_AUTO_RESET": "1", "LAYER4_HOOK_RETRY": "0"}) - off,
                         2 * AR.RESET_BUDGET_S)
        self.assertEqual(conn.budget_s({"LAYER4_AUTO_RESET": "1", "LAYER4_FRIDA": "off"}) - off,
                         2 * AR.RESET_BUDGET_S)
        self.assertEqual(conn.run_budget_s({"LAYER4_AUTO_RESET": "1"}), off)


    def age_mark(self, seconds):
        t = time.time() - seconds
        os.utime(self.mark, (t, t))

    def steps(self, log):
        return [c.split()[-1] for c, _ in log]

    def test_stale_or_unknown_sandbox_is_rolled_back_before_run(self):
        for lost in (False, True):
            self.mark.write_text("cu")
            self.age_mark(conn.MAX_SANDBOX_AGE_S + 60)
            if lost:
                self.mark.unlink()
            code, rep, log, apis, _ = self.call(
                [self.report(reset={"status": "awaiting_external"})], [gate("verified"), gate("verified")])
            self.assertEqual((code, self.steps(log)), (0, ["verify-reset", "hybrid", "verify-reset"]))
            self.assertEqual(len(apis), 2)
            self.assertEqual(rep["auto_pre_reset"]["status"], "verified")
            self.assertEqual(rep["reset"]["status"], "auto_verified")
            self.assertLess(time.time() - self.mark.stat().st_mtime, 60)      # moc duoc lam moi

    def test_fresh_sandbox_has_no_extra_rollback(self):
        self.age_mark(conn.MAX_SANDBOX_AGE_S - 600)
        _, rep, log, _, _ = self.call([self.report()], [])
        self.assertEqual(self.steps(log), ["hybrid"])
        self.assertNotIn("auto_pre_reset", rep)

    def test_mark_from_the_future_counts_as_stale(self):
        self.age_mark(-3600)
        with mock.patch.object(conn, "RESET_MARK", str(self.mark)):
            self.assertTrue(conn.sandbox_stale())

    def test_failed_stale_rollback_is_reported_and_not_marked(self):
        self.mark.unlink()
        _, rep, log, apis, _ = self.call([self.report("awaiting_reset")], [gate("sandbox_dirty")])
        self.assertEqual(self.steps(log), ["verify-reset", "hybrid"])   # khong thu khoi phuc lan hai
        self.assertEqual(len(apis), 1)
        self.assertEqual(rep["auto_pre_reset"]["status"], "verify_failed")
        self.assertEqual(rep["reset"]["status"], "auto_failed")
        self.assertFalse(self.mark.exists())

    def test_disabled_auto_reset_ignores_stale_mark(self):
        self.mark.unlink()
        _, _, log, apis, _ = self.call([self.report()], [], env={"LAYER4_AUTO_RESET": "0"})
        self.assertEqual((self.steps(log), apis), (["hybrid"], []))

    def hung(self, **frida):
        return self.report("hooks_failed", reset={"status": "awaiting_external"},
                           frida=dict({"state": "UNKNOWN", "last": None, "error": None}, **frida))

    def test_silent_frida_is_retried_once(self):
        ok = self.report(reset={"status": "awaiting_external"})
        lost = self.hung(state="TOOL_ERROR", error="Failed to handle spawn: unable to find process with pid 3543")
        for first, second, status in ((self.hung(), ok, "completed"), (self.hung(), self.hung(), "hooks_failed"),
                                      (lost, ok, "completed")):
            _, rep, log, _, _ = self.call([first, second], [gate("verified"), gate("verified")])
            self.assertEqual(self.steps(log), ["hybrid", "verify-reset", "hybrid", "verify-reset"])
            self.assertEqual((rep["status"], rep["reset"]["status"]), (status, "auto_verified"))
            self.assertEqual(rep["hook_retry"]["first_status"], "hooks_failed")
            self.assertEqual(rep["hook_retry"]["first_reset"]["status"], "auto_verified")

    def test_other_hook_failures_or_switch_off_not_retried(self):
        for first, env in ((self.hung(state="TOOL_ERROR"), {}), (self.hung(last="script_loaded"), {}),
                           (self.hung(), {"LAYER4_HOOK_RETRY": "0"})):
            _, rep, log, _, _ = self.call([first], [gate("verified")], env=env)
            self.assertEqual(self.steps(log), ["hybrid", "verify-reset"])
            self.assertNotIn("hook_retry", rep)

    def test_retry_skipped_keeps_first_report(self):
        _, rep, log, _, _ = self.call([self.hung()], [gate("sandbox_dirty")])
        self.assertEqual(self.steps(log), ["hybrid", "verify-reset"])      # khong chay tren may chua sach
        self.assertEqual((rep["status"], rep["reset"]["status"], rep["hook_retry"]["status"]),
                         ("hooks_failed", "auto_failed", "skipped"))
        _, rep, _, _, _ = self.call([self.hung(), self.report("awaiting_reset")], [gate("verified")])
        self.assertEqual((rep["status"], rep["hook_retry"]["status"]), ("hooks_failed", "skipped"))

    BG = {"LAYER4_RESET_IN_BACKGROUND": "1"}

    @POSIX_ONLY
    def test_background_parent_returns_report_before_rollback(self):
        code, rep, log, apis, _ = self.call(
            [self.report(reset={"status": "awaiting_external"})], [gate("verified")], env=self.BG,
            patches=[mock.patch.object(conn, "detach", lambda: True)])
        self.assertEqual(code, 0)
        self.assertEqual(rep["reset"]["status"], "auto_background")
        self.assertEqual([c for c, _ in log], ["~/lab/layer4_gate run 60 hybrid"])
        self.assertEqual(apis, [])          # rollback khong chay o tien trinh cha

    @POSIX_ONLY
    def test_background_child_rolls_back_and_verifies(self):
        exits = []

        def fake_exit(code):
            exits.append(code)
            raise SystemExit(code)
        code, rep, log, apis, _ = self.call(
            [self.report(reset={"status": "awaiting_external"})], [gate("verified")], env=self.BG,
            patches=[mock.patch.object(conn, "detach", lambda: False),
                     mock.patch.object(conn.os, "_exit", fake_exit)])
        self.assertEqual(exits, [0])
        self.assertEqual([c for c, _ in log], ["~/lab/layer4_gate run 60 hybrid",
                                               "~/lab/layer4_gate verify-reset"])
        self.assertEqual(len(apis), 1)
        self.assertIn('"status": "verified"', self.stdout_text)
        self.assertNotIn(SECRET, self.stdout_text)

    def test_background_off_without_auto_reset(self):
        self.assertFalse(conn.background_reset({"LAYER4_RESET_IN_BACKGROUND": "1"}))
        self.assertTrue(conn.background_reset({"LAYER4_RESET_IN_BACKGROUND": "1",
                                               "LAYER4_AUTO_RESET": "1"}))
        self.assertFalse(conn.background_reset({"LAYER4_AUTO_RESET": "1"}))

    @POSIX_ONLY
    def test_next_run_waits_for_background_reset_lock(self):
        import fcntl
        lock = Path(self.tmp.name) / "held.lock"
        held = os.open(lock, os.O_RDWR | os.O_CREAT)
        fcntl.flock(held, fcntl.LOCK_EX)
        clock = Clock()
        try:
            with mock.patch.object(conn, "RESET_LOCK", str(lock)), \
                    mock.patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    conn.wait_reset_lock(30, sleep=clock.sleep, clock=clock)
            self.assertEqual(cm.exception.code, 3)
            fcntl.flock(held, fcntl.LOCK_UN)
            with mock.patch.object(conn, "RESET_LOCK", str(lock)):
                fd = conn.wait_reset_lock(30, sleep=clock.sleep, clock=clock)
            os.close(fd)
        finally:
            os.close(held)


class JobsMessageTests(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        f.write(b"PK apk")
        f.close()
        self.addCleanup(os.unlink, f.name)
        self.path, self.sha = f.name, hashlib.sha256(b"PK apk").hexdigest()

    def run_with(self, **kw):
        rep = {"layer": 4, "status": "completed", "sha256": self.sha, "dynamic_available": 1,
               "hooks_ready": True, "events": [], "event_count": 0, "truncated": False}
        rep.update(kw)

        class Res:
            returncode, stdout = 0, json.dumps(rep)
        with mock.patch("web.layer4_jobs.threading.Thread"):
            jobs = Layer4Jobs('["connector"]', {}, environ={})
        with mock.patch("web.layer4_jobs.subprocess.run", lambda cmd, **k: Res()):
            try:
                return jobs.run(self.path, self.sha)
            except Layer4ReportError as exc:
                return str(exc)

    def test_auto_verified(self):
        out = self.run_with(reset={"status": "auto_verified", "auto": {"status": "verified"}})
        self.assertIn("kiểm chứng sạch", out["message"])
        self.assertEqual(out["report"]["reset"], "auto_verified")

    def test_hook_retry_note(self):
        out = self.run_with(hook_retry={"status": "done"}, reset={"status": "auto_background"})
        self.assertIn("chạy lại một lần", out["message"])

    def test_auto_background_note(self):
        out = self.run_with(reset={"status": "auto_background"})
        self.assertEqual(out["status"], "completed")
        self.assertIn("chạy ngầm", out["message"])
        self.assertEqual(out["report"]["reset"], "auto_background")

    def test_auto_failed_after_run(self):
        out = self.run_with(reset={"status": "auto_failed", "auto": {"status": "verify_failed",
                                                                     "gate_status": "failed"}})
        self.assertEqual(out["status"], "completed")
        self.assertIn("thất bại (verify_failed / failed)", out["message"])
        self.assertIn("thủ công", out["message"])

    def test_awaiting_reset_with_failed_recovery(self):
        msg = self.run_with(status="awaiting_reset",
                            reset={"status": "auto_failed", "auto": {"status": "rollback_failed"}})
        self.assertIn("rollback_failed", msg)
        self.assertTrue(msg.endswith("(awaiting_reset)"))

    def test_device_not_reset_refusal_has_vietnamese_warning(self):
        # E1: run_sample tu choi truoc khi cai vi dau Frida con (VM chua rollback)
        msg = self.run_with(status="awaiting_reset",
                            frida={"state": "DEVICE_NOT_RESET", "error": "Frida already used"})
        self.assertIn("chưa được khôi phục snapshot", msg)
        self.assertIn("APK không được cài", msg)
        self.assertTrue(msg.endswith("(awaiting_reset)"))

    def test_old_report_frida_skipped_on_used_device_keeps_label(self):
        # bao cao cu (buoc D, G2): chay tiep khong Frida -> van ghi ro nguyen nhan
        from web.layer4_jobs import dynamic_summary
        rep = {"status": "completed", "frida_mode": "off", "coverage": "partial",
               "frida": {"state": "DEVICE_NOT_RESET"}, "launch": {"state": "STARTED"},
               "sources": {"process": {"status": "ok"}, "api": {"status": "not_run"}}}
        out = dynamic_summary(rep)
        self.assertEqual(out["reason"], "DEVICE_NOT_RESET")
        self.assertIn("chưa được khôi phục snapshot", out["warning"])


if __name__ == "__main__":
    unittest.main()
