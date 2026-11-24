r"""sandbox/vm101/revert_android.py: L4_RESET_COMMAND rollback VM Android ve snapshot sach qua API Proxmox.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_revert_android
Khong goi Proxmox that: API la ban gia ghi lai tung lenh goi.
"""
import importlib.util
import io
import json
import os
import ssl
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("revert_android", ROOT / "sandbox" / "vm101" / "revert_android.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

SECRET = "0f1e2d3c-aaaa-bbbb-cccc-1234567890ab"
FP = ":".join(["AB"] * 32)
CFG = {"host": "100.107.28.55", "port": 8006, "node": "arya", "vmid": 113, "snapshot": "clean",
       "token_id": "DaiLam@pve!l4revert", "token_secret": SECRET, "cert_sha256": FP}
UPID = "UPID:arya:0001:0002:0003:qmrollback:113:DaiLam@pve!l4revert:"


class FakeApi:
    """Tra loi theo kich ban; ghi lai (method, path, params)."""

    def __init__(self, cfg, task_states=("running", "stopped"), exitstatus="OK",
                 vm_states=(("running", None),), snaps=None, upid=UPID):
        self.cfg, self.calls = cfg, []
        self.task_states, self.exitstatus = list(task_states), exitstatus
        self.vm_states, self.upid = list(vm_states), upid
        self.snaps = snaps if snaps is not None else [{"name": "clean-install"}, {"name": "clean", "vmstate": 1},
                                                      {"name": "current"}]

    def call(self, method, path, params=None):
        self.calls.append((method, path, params))
        if method == "POST" and path.endswith("/snapshot/clean/rollback"):
            return self.upid
        if path.endswith("/snapshot"):
            return self.snaps
        if "/tasks/" in path:
            st = self.task_states.pop(0) if len(self.task_states) > 1 else self.task_states[0]
            return {"status": st, "exitstatus": self.exitstatus if st == "stopped" else None}
        if path.endswith("/status/current"):
            st, lock = self.vm_states.pop(0) if len(self.vm_states) > 1 else self.vm_states[0]
            return {"status": st, "lock": lock}
        raise AssertionError("unexpected call %s %s" % (method, path))


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def write_cfg(d, cfg, mode=0o600):
    p = Path(d) / "revert_android.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    os.chmod(p, mode)
    return str(p)


class ConfigTests(unittest.TestCase):
    def test_valid_config_loads(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(R.load_config(write_cfg(d, CFG))["vmid"], 113)

    def test_invalid_fields_rejected(self):
        bad = [("node", "arya; rm -rf /"), ("snapshot", "../x"), ("vmid", "113"), ("vmid", 5),
               ("token_id", "no-bang"), ("token_secret", "x y"), ("cert_sha256", "AB:CD"), ("port", 0),
               ("host", "a b")]
        with tempfile.TemporaryDirectory() as d:
            for key, value in bad:
                with self.subTest(key=key, value=value):
                    with self.assertRaises(R.RevertError):
                        R.load_config(write_cfg(d, dict(CFG, **{key: value})))

    @unittest.skipUnless(os.name == "posix", "quyen tep chi kiem tren Linux (VM 101)")
    def test_world_readable_config_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(R.RevertError):
                R.load_config(write_cfg(d, CFG, 0o644))


class RollbackTests(unittest.TestCase):
    def test_rollback_waits_task_and_running(self):
        api, clk = FakeApi(CFG, vm_states=(("running", "rollback"), ("running", None))), Clock()
        res = R.rollback(api, CFG, clk.sleep, clk)
        methods = [(m, p.split("/")[-1]) for m, p, _ in api.calls]
        self.assertEqual(methods[0], ("POST", "rollback"))
        self.assertEqual(api.calls[0][1], "/nodes/arya/qemu/113/snapshot/clean/rollback")
        self.assertEqual(api.calls[0][2], {"start": 1})
        self.assertIn(("GET", "status"), methods)          # trang thai task
        self.assertEqual(methods[-1], ("GET", "current"))   # VM chay lai, het khoa
        self.assertGreaterEqual(res["seconds"], 0)
        self.assertNotIn(":", api.calls[1][1].split("/tasks/")[1].split("/")[0])  # UPID da ma hoa URL

    def test_failed_task_is_error(self):
        api, clk = FakeApi(CFG, exitstatus="snapshot 'clean' does not exist"), Clock()
        with self.assertRaises(R.RevertError):
            R.rollback(api, CFG, clk.sleep, clk)

    def test_task_timeout_is_error(self):
        api, clk = FakeApi(CFG, task_states=("running",)), Clock()
        with self.assertRaisesRegex(R.RevertError, "still running"):
            R.rollback(api, CFG, clk.sleep, clk)
        self.assertLessEqual(clk.t, R.TASK_DEADLINE_S + R.POLL_S)

    def test_vm_not_running_is_error(self):
        api, clk = FakeApi(CFG, vm_states=(("stopped", None),)), Clock()
        with self.assertRaisesRegex(R.RevertError, "not running"):
            R.rollback(api, CFG, clk.sleep, clk)

    def test_bad_upid_is_error(self):
        api, clk = FakeApi(CFG, upid=None), Clock()
        with self.assertRaises(R.RevertError):
            R.rollback(api, CFG, clk.sleep, clk)

    def test_deadlines_fit_runner_budget(self):
        # run_sample.py cho lenh reset 300 s
        self.assertLess(R.TASK_DEADLINE_S + R.RUNNING_DEADLINE_S + 2 * R.POLL_S, 300)


class CheckAndMainTests(unittest.TestCase):
    def run_main(self, argv, api):
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as d, redirect_stdout(buf):
            code = R.main(argv + ["--config", write_cfg(d, CFG)], api_factory=lambda cfg: api)
        return code, json.loads(buf.getvalue()), buf.getvalue()

    def test_check_does_not_roll_back(self):
        api = FakeApi(CFG)
        code, out, _ = self.run_main(["--check"], api)
        self.assertEqual((code, out["status"], out["snapshot_has_ram"]), (0, "ok", True))
        self.assertFalse([c for c in api.calls if c[0] == "POST"])

    def test_check_missing_snapshot(self):
        code, out, _ = self.run_main(["--check"], FakeApi(CFG, snaps=[{"name": "other"}]))
        self.assertEqual((code, out["status"]), (2, "failed"))

    def test_secret_never_printed(self):
        for argv, api in ((["--check"], FakeApi(CFG)), ([], FakeApi(CFG, exitstatus="boom"))):
            _, _, raw = self.run_main(argv, api)
            self.assertNotIn(SECRET, raw)

    def test_rollback_main_ok_exit_zero(self):
        with mock.patch.object(R.time, "sleep"):
            code, out, _ = self.run_main([], FakeApi(CFG))
        self.assertEqual((code, out["status"], out["mode"]), (0, "ok", "rollback"))


class PinTests(unittest.TestCase):
    def test_pin_mismatch_closes_before_sending_token(self):
        class Sock:
            def getpeercert(self, binary_form=False):
                return b"not the pinned cert"

        class Conn:
            def __init__(self, *a, **k):
                self.sock, self.closed, self.sent = Sock(), False, False

            def connect(self):
                pass

            def close(self):
                self.closed = True

            def request(self, *a, **k):
                self.sent = True

        conns = []
        with mock.patch.object(R.http.client, "HTTPSConnection", side_effect=lambda *a, **k: conns.append(Conn()) or conns[-1]):
            with self.assertRaisesRegex(R.RevertError, "does not match"):
                R.Api(CFG).call("GET", "/version")
        self.assertTrue(conns[0].closed)
        self.assertFalse(conns[0].sent)

    def test_fingerprint_normalisation(self):
        self.assertEqual(R.normalize_fingerprint("AB:cd:EF"), "abcdef")


if __name__ == "__main__":
    unittest.main()
