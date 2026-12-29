r"""Tang 4 tren VM 101: sandbox/vm101/run_sample.py (v0.2) va sandbox/vm101/layer4_gate (v0.2).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_run_sample
Khong can thiet bi/Frida that: adb, frida va thiet bi deu la ban gia, moi thao tac ghi vao
mot nhat ky chung de kiem THU TU (snapshot/collect phai xong truoc khi go app).
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / "sandbox" / "vm101"
RULES = ROOT / "scanner" / "rules" / "layer2.yar"
PKG = "com.evil.bank"
DEV = "10.10.10.106:5555"
RESET_CMD = ["/home/cherry/lab/revert_snapshot.sh", "clean"]
SMS_DEX = b"dex\n035\x00createFromPdu\x00abortBroadcast\x00getMessageBody\x00"


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


rs = load("aw_run_sample", VM / "run_sample.py")

SCREEN = ("<?xml version='1.0' encoding='UTF-8'?><hierarchy rotation=\"0\">"
          "<node text=\"Mo\" resource-id=\"id/a\" class=\"android.widget.Button\" package=\"%s\" "
          "content-desc=\"\" clickable=\"true\" bounds=\"[0,0][100,100]\"/></hierarchy>" % PKG)

LIFE = "12-16 20:39:17.100  4242  4242 I am_on_resume_called: [0,%s.Main,RESUME_ACTIVITY]\n" % PKG


class World:
    """adb + frida + thiet bi gia dung chung mot nhat ky su kien."""

    def __init__(self, launched=True, hook_events=(), drop_files=None, snapshot_fails=False,
                 egress="unknown", reset="ok", root=True, monkey_out=None, install_ok=True):
        self.log, self.installed, self.launched = [], False, launched
        self.hook_events = list(hook_events)
        self.drop = dict(drop_files or {})          # tep app "tha ra" luc chay: path -> bytes
        self.ran, self.snapshot_fails = False, snapshot_fails
        self.frida_cmd = None
        # egress: "open" | "blocked" | "unknown" (toybox nc khong co -> 127) | "silent" (khong in gi)
        self.egress, self.reset, self.root = egress, reset, root
        self.monkey_out = monkey_out
        self.install_ok = install_ok
        self.dropper = False
        self.canaries = set()             # tep moc trong /data/local/tmp (v0.4)
        self.canary_ok = True
        # v0.5: frida-server dang chay?; frida_stuck = khong tat duoc; net/logcat cho bo quan sat
        self.frida_running, self.frida_stuck = True, False
        self.frida_marked = False                   # buoc D: dau Frida da dung tu lan rollback truoc
        self.frida_mark_unreadable = False          # E: adb tra loi la khi doc dau Frida
        self.net_lines = ""
        self.logcat_out = "logcat"
        # v0.6: vong doi theo dong ho gia (giay ke tu yeu cau mo app); None = khong xay ra
        self.launch_at, self.die_at = 0, None
        self.adb_lost = self.log_lost = False       # mat nguon quan sat
        self.launcher_out, self.launch_out = "", (0, "")
        self.frida_lines = None                     # None = kich ban hook mac dinh
        self.frida_code = 0
        self.gate_at = 0                            # giay ke tu mo frida toi luc in "Waiting for spawn"
        self.prime_lost = 0                         # so tien trinh moi dau tien ma frida khong bao
        self.raw_path = None
        self.popen_error = None                     # HDH khong mo duoc frida
        # nhat ky vong doi Activity; None = im lang, mac dinh: Activity da chay khi tien trinh song
        self.life_out = LIFE
        self.main_out = ""                          # dong chi co trong buffer main
        self.requested = None
        self.uid_out = "package:com.android.chrome uid:10999\npackage:%s uid:10123\n" % PKG

    def elapsed(self):
        return -1 if self.requested is None else time.monotonic() - self.requested

    def alive(self):
        return (self.launched and self.installed and self.elapsed() >= self.launch_at
                and (self.die_at is None or self.elapsed() < self.die_at))

    def rollback(self):
        """Rollback VM Android ve snapshot sach (lam tay tren Proxmox)."""
        self.installed, self.dropper = False, False
        self.canaries.clear()
        self.frida_marked = False

    # --- sh() cua run_sample: lenh adb kieu danh sach ---
    def sh(self, cmd, timeout=60):
        if cmd[:1] == ["ip"]:
            return 0, ""
        if cmd == RESET_CMD:
            self.log.append(("reset",))
            if self.reset == "fail":
                return 1, "snapshot revert failed"
            if self.reset != "leftover":
                self.rollback()
            return 0, "reverted"
        if cmd[:2] == ["adb", "connect"]:
            return 0, "connected"
        assert cmd[:3] == ["adb", "-s", DEV], cmd
        args = cmd[3:]
        self.log.append(("adb",) + tuple(args))
        if len(args) == 2 and args[0] == "shell" and "toybox nc" in args[1]:
            self.log.append(("probe", args[1].split()[3]))
            return 0, {"open": "NC=0\nPING=1\n", "blocked": "NC=1\nPING=1\n",
                       "unknown": "NC=127\nPING=1\n", "silent": ""}[self.egress]
        if len(args) == 2 and args[0] == "shell" and ".l4_canary_" in args[1]:
            path = args[1].split()[-1] if args[1].startswith("echo") else args[1].split()[2].rstrip(";")
            if args[1].startswith("echo"):
                self.log.append(("canary_set", path))
                if not self.canary_ok:
                    return 1, "read-only"
                self.canaries.add(path)
                return 0, args[1].split()[1] + "\n"
            self.log.append(("canary_check", path))
            if self.egress == "silent":
                return 0, ""
            return 0, "E=%d\n" % (0 if path in self.canaries else 1)
        if args[:1] in (["install"], ["install-multiple"]):
            if not self.install_ok:
                return 1, "Failure [INSTALL_FAILED_INVALID_APK]"
            self.installed = True
            self.dropper = self.reset == "leftover"     # mau tu cai them mot app khac
            return 0, "Success"
        if args[:1] == ["uninstall"]:
            self.installed = False
            return 0, "Success"
        if args == ["shell", "id"]:
            return 0, "uid=0(root)" if self.root else "uid=2000(shell)"
        if args == ["shell", "pidof frida-server"]:
            return 0, "77" if self.frida_running else ""
        if len(args) == 2 and args[0] == "shell" and "/data/local/tmp/.l4_frida_used" in args[1]:
            if args[1].startswith("touch "):
                self.log.append(("frida_mark_set",))
                self.frida_marked = True
                return 0, ""
            if self.frida_mark_unreadable:
                return 1, "error: closed\n"
            return (0, "/data/local/tmp/.l4_frida_used\n") if self.frida_marked else \
                (1, "ls: /data/local/tmp/.l4_frida_used: No such file or directory\n")
        if len(args) == 2 and args[0] == "shell" and "kill" in args[1] and "frida-server" in args[1]:
            self.log.append(("frida_server_kill", args[1]))
            self.frida_running = self.frida_stuck
            return 0, ""
        if len(args) == 2 and args[0] == "shell" and args[1].startswith("/data/local/tmp/frida-server"):
            self.frida_running = True
            return 0, ""
        if len(args) == 2 and args[0] == "shell" and args[1].startswith("stat -c %u /data/data/"):
            return 0, "10123\n"
        if args[:3] == ["shell", "am", "force-stop"]:
            return 0, ""
        if args[:3] == ["shell", "content", "query"]:
            self.log.append(("prime",))
            self.prime_lost -= 1
            if self.prime_lost >= 0:
                return 124, ""
            with open(self.raw_path, "a") as f:
                f.write("Ignoring: Spawn(pid=9, identifier='%s')\n" % rs.PRIME_PKG)
            return 0, "No result found."
        if self.adb_lost and self.requested is not None and args[0] in ("shell", "logcat"):
            return 1, "error: device offline"
        if len(args) == 2 and args[0] == "shell" and "query-activities" in args[1]:
            return 0, self.launcher_out
        if args[:2] == ["shell", "monkey"] and "android.intent.category.LAUNCHER" in args:
            self.requested = time.monotonic()
            return self.launch_out
        if len(args) == 2 and args[0] == "shell" and "_called" in args[1]:
            if not (self.launched and self.installed):
                return 0, ""
            return 0, (self.life_out or "") + (self.main_out if "-b main" in args[1] else "")
        if len(args) == 2 and args[0] == "shell" and "@@END" in args[1]:
            return 0, ("4242 10123\n" if self.alive() else "") + "@@END\n"
        if len(args) == 2 and args[0] == "shell" and "@@NET" in args[1]:
            self.log.append(("observe",))
            pid = "4242\n" if self.alive() else "\n"
            return 0, pid + "@@NET tcp\n" + self.net_lines
        if args == ["shell", "pm list packages -U"]:
            return 0, self.uid_out
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return 0, ("package:com.android.chrome\n" + ("package:%s\n" % PKG if self.installed else "")
                       + ("package:com.evil.dropper\n" if self.dropper else ""))
        if args == ["shell", "date", "+%s"]:
            return 0, "1700000000"
        if args[:2] == ["shell", "monkey"] and "--throttle" in args:
            self.ran = True
            count = int(args[-1])
            out = self.monkey_out if self.monkey_out is not None else \
                "Events injected: %d\n// Monkey finished\n" % count
            return 0, out
        if args[:2] == ["logcat", "-d"]:
            if self.log_lost:
                return 1, "logcat: cannot open"
            return 0, self.logcat_out() if callable(self.logcat_out) else self.logcat_out
        return 0, ""

    # --- frida gia ---
    def popen(self, cmd, stdout=None, **kw):
        world = self
        self.frida_cmd = cmd
        self.log.append(("frida_start",))
        if self.popen_error:
            raise self.popen_error
        lines = ["HOOKED dalvik.system.DexClassLoader.$init x1", "VERSION 0.3", "READY"]
        lines += ["EVT " + json.dumps(dict(e, t=i)) for i, e in enumerate(self.hook_events)]
        if self.frida_lines is not None:
            run = re.search(r"L4_RUN_ID = '(\w+)'", Path(cmd[cmd.index("-l") + 1]).read_text())
            lines = [x.replace("<RUN>", run.group(1)) for x in self.frida_lines]
        stdout.write("\n".join(lines) + "\n")
        stdout.flush()
        raw_path = self.raw_path = stdout.name
        started, gated = time.monotonic(), []

        class P:
            returncode = self.frida_code

            def poll(self):
                if world.gate_at is not None and not gated and time.monotonic() - started >= world.gate_at:
                    gated.append(1)
                    with open(raw_path, "a") as f:
                        f.write("Waiting for spawn to appear...\n")
                    world.log.append(("frida_gated",))
                return None

            def wait(self, timeout=None):
                world.log.append(("frida_wait", timeout))
                return 0

            def send_signal(self, sig):
                world.log.append(("frida_sigint",))

            def kill(self):
                world.log.append(("frida_kill",))
        return P()

    # --- thiet bi cho snapshot / pull / agent ---
    def driver(self):
        world = self

        class D:
            def shell(self, *argv):
                if argv[:2] == ("sh", "-c") and "find" in argv[2]:
                    world.log.append(("snapshot", argv[-1]))
                    if world.snapshot_fails:
                        raise OSError("adb loi")
                    if not world.installed:
                        return ""            # da go: /data/data/<pkg> mat het
                    files = {"/data/data/%s/shared_prefs/a.xml" % PKG: b"<x/>"}
                    if world.ran or world.agent_steps:
                        files.update(world.drop)
                    return "".join("%d 1700000000 %s\n" % (len(b), p)
                                   for p, b in files.items() if p.startswith(argv[-1]))
                return ""

            def pull(self, remote, local):
                world.log.append(("pull", remote))
                if not world.installed or remote not in world.drop:
                    raise OSError("khong co")
                Path(local).write_bytes(world.drop[remote])

            def dump_ui(self):
                world.agent_steps += 1
                return SCREEN

            def foreground(self):
                return PKG

            def focus(self):
                return {"package": PKG, "kind": "app", "raw": "test"}

            def tap(self, x, y):
                world.log.append(("tap", x, y))

            def text(self, v):
                world.log.append(("text", v))

            def key(self, c):
                world.log.append(("key", c))

            def swipe(self, *a):
                world.log.append(("swipe",))

            def launch(self, p):
                world.log.append(("launch", p))
        return D()

    agent_steps = 0

    def index(self, pred):
        for i, e in enumerate(self.log):
            if pred(e):
                return i
        return None


class RunSampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lab = Path(self.tmp.name)
        self.apk = self.lab / "s.apk"
        self.apk.write_bytes(b"PK\x03\x04 fake apk")

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, world, *args, benign=True, env=None):
        script = self.lab / "agent_script.json"
        if not script.exists():
            script.write_text(json.dumps(['{"action":"tap","target":0}'] * 3 + ['{"action":"done"}']),
                              encoding="utf-8")
        shutil.rmtree(self.lab / "reports", ignore_errors=True)   # moi lan chay: 1 bao cao
        environ = {k: v for k, v in os.environ.items() if not k.startswith("L4_")}
        environ.update(env or {})
        real, skipped = time.monotonic, [0.0]      # dong ho gia: sleep chi day kim, khong cho that
        with mock.patch.object(rs, "sh", world.sh), \
                mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(rs.time, "monotonic", lambda: real() + skipped[0]), \
                mock.patch.object(rs, "HOOKS", str(VM / "hooks.js")), \
                mock.patch.object(rs, "make_driver", world.driver), \
                mock.patch.object(rs.subprocess, "Popen", world.popen), \
                mock.patch.object(rs.time, "sleep",
                                  lambda s: skipped.__setitem__(0, skipped[0] + s)), \
                mock.patch.object(rs, "LAB", str(self.lab)), \
                mock.patch.object(rs, "RULES", str(RULES)), \
                mock.patch.object(rs, "DEVICE", DEV):
            with self.assertRaises(SystemExit) as cm:
                rs.main([str(self.apk)] + (["--benign"] if benign else []) +
                        ["--duration", "30", "--script", str(script)] + list(args))
        reports = sorted(self.lab.glob("reports/*/report.json"))
        self.assertEqual(len(reports), 1)
        return json.loads(reports[0].read_text()), reports[0].parent, cm.exception.code

    def hook_and_drop(self):
        p = "/data/data/%s/files/p.dex" % PKG
        return dict(hook_events=[{"capability": "dynamic_code_loading", "api": "dalvik.system.PathClassLoader.$init",
                                  "detail": p + ":/sdcard/Download/x.jar"},
                                 {"capability": "sms_send", "api": "SmsManager.sendTextMessage", "detail": "to=1"}],
                    drop_files={p: SMS_DEX})

    def assert_collect_before_uninstall(self, w):
        uninstall = w.index(lambda e: e[:2] == ("adb", "uninstall"))
        self.assertIsNotNone(uninstall)
        snaps = [i for i, e in enumerate(w.log) if e[0] == "snapshot"]
        pulls = [i for i, e in enumerate(w.log) if e[0] == "pull"]
        self.assertTrue(pulls, "collect() chua keo tep nao")
        self.assertLess(max(snaps + pulls), uninstall, "snapshot/collect phai xong TRUOC khi go app")
        return uninstall

    def test_app_opens_only_after_frida_gating(self):
        w = World()
        w.gate_at = 20                              # cham hon 6 giay cho cu
        rep, _, _ = self.run_main(w)
        gated = w.index(lambda e: e == ("frida_gated",))
        opened = w.index(lambda e: e[:3] == ("adb", "shell", "monkey"))
        self.assertIsNotNone(gated)
        self.assertLess(gated, opened)
        self.assertGreater(rep["frida_gate_wait_s"], 10)

    def test_primes_gating_until_frida_reports_a_process(self):
        for lost, tries, count in ((0, 1, 1), (1, 2, 2), (9, None, rs.PRIME_TRIES)):
            w = World()
            w.prime_lost = lost
            rep, _, _ = self.run_main(w)
            self.assertEqual(rep["frida_prime_tries"], tries)
            primes = [i for i, e in enumerate(w.log) if e == ("prime",)]
            self.assertEqual(len(primes), count)
            self.assertLess(primes[-1], w.index(lambda e: e[:3] == ("adb", "shell", "monkey")))

    def test_gating_wait_is_bounded(self):
        w = World()
        w.gate_at = None                            # frida treo: van mo app sau gioi han
        rep, _, _ = self.run_main(w)
        self.assertIsNone(rep["frida_gate_wait_s"])
        self.assertIsNotNone(w.index(lambda e: e[:3] == ("adb", "shell", "monkey")))
        self.assertIsNone(rs.wait_gating(mock.Mock(poll=lambda: 1), os.devnull))    # frida da thoat

    def test_monkey_default_order_fields_and_dropped_yara(self):
        w = World(**self.hook_and_drop())
        rep, out_dir, code = self.run_main(w)
        self.assertEqual(code, 0)
        self.assertEqual(rep["status"], "completed")
        for k in ("layer", "status", "hooks_ready", "dynamic_available", "events", "event_count",
                  "truncated", "driver", "sha256", "dropped_files", "agent_trace"):
            self.assertIn(k, rep)
        self.assertEqual((rep["layer"], rep["driver"], rep["hooks_ready"], rep["dynamic_available"]),
                         (4, "monkey", True, 1))
        self.assertIsNone(rep["agent_trace"])
        self.assertEqual(rep["hooks_version"], "0.3")
        install = w.index(lambda e: e[:2] == ("adb", "install"))
        self.assertIn("-g", w.log[install])                 # Monkey giu -g
        # snapshot TRUOC: sau khi cai, truoc khi mo app (frida + launcher)
        first_snap = w.index(lambda e: e[0] == "snapshot")
        launch = w.index(lambda e: e[:3] == ("adb", "shell", "monkey") and "LAUNCHER" in " ".join(e))
        self.assertTrue(install < first_snap < w.index(lambda e: e[0] == "frida_start") < launch)
        self.assert_collect_before_uninstall(w)
        self.assertEqual(w.frida_cmd[w.frida_cmd.index("-t") + 1], "119")   # duration + cho gating 30 + tien trinh moi 24 + cho khoi chay 20 + 15
        # tep tu hook (2 duong dan noi bang ':') duoc keo ve, quet YARA
        pulled = [e[1] for e in w.log if e[0] == "pull"]
        self.assertIn("/data/data/%s/files/p.dex" % PKG, pulled)
        self.assertIn("/sdcard/Download/x.jar", pulled)
        by = {f["path"]: f for f in rep["dropped_files"]}
        self.assertIn("DEX_SMS_Interception", by["/data/data/%s/files/p.dex" % PKG]["yara"])
        self.assertEqual(rep["dropped_scan"]["yara_status"], "completed")
        # lien thong voi ho C
        from scanner.dynamic_features import score_family_c
        caps = {e["capability"] for e in score_family_c(rep)["evidence"]}
        self.assertTrue({"dropped_code_payload", "runtime_code_loading", "sms_send"} <= caps)

    def run_hybrid(self, monkey_rounds):
        # Tom tat Agent gia: chi so dot Monkey thay doi giua hai ca
        trace = dict(driver="agent", model_calls=3, taps=2, after_tap={"changed": 1}, stop_reason="deadline",
                     monkey_enabled=True, monkey_rounds=monkey_rounds)
        with mock.patch.object(rs, "run_agent", lambda *a, **k: dict(trace)):
            return self.run_main(World(**self.hook_and_drop()), "--driver", "scripted", "--monkey-fallback")[0]

    def test_monkey_limitation_only_when_monkey_ran(self):
        quiet, ran = self.run_hybrid(0), self.run_hybrid(1)
        self.assertEqual((quiet["mode"], ran["mode"]), ("agent_plus_monkey",) * 2)   # mode = thiet ke, giu cho grade.py
        self.assertFalse(any("Monkey touches" in l for l in quiet["limitations"]))
        self.assertTrue(any("Monkey touches" in l for l in ran["limitations"]))

    def test_agent_limitations_match_decisions_20261218(self):
        rep = self.run_hybrid(0)
        text = " ".join(rep["limitations"])
        self.assertNotIn("fake data", text)                  # Agent khong nhap form
        self.assertIn("no text is typed", text)
        self.assertIn("without -g", text)

    def test_scripted_agent_no_g_deadline_and_trace(self):
        w = World(**self.hook_and_drop())
        rep, out_dir, code = self.run_main(w, "--driver", "scripted", "--steps", "6", "--min-steps", "2")
        self.assertEqual(rep["status"], "completed")
        self.assertEqual(rep["driver"], "scripted")
        install = w.log[w.index(lambda e: e[:2] == ("adb", "install"))]
        self.assertNotIn("-g", install)                      # agent tu cap quyen
        self.assertTrue(any("without -g" in l for l in rep["limitations"]))
        self.assertFalse(w.ran)                              # khong chay Monkey ngau nhien
        t = rep["agent_trace"]
        self.assertEqual((t["driver"], t["deadline_s"], t["trace_file"]), ("scripted", 30, "agent_trace.json"))
        self.assertIn("checklist", t)
        self.assertNotIn("steps", t)                         # bao cao chi co ban tom tat
        full = json.loads((out_dir / "agent_trace.json").read_text())
        self.assertEqual(len(full["steps"]), t["step_count"])
        self.assertEqual(w.frida_cmd[w.frida_cmd.index("-t") + 1], str(
            30 + rs.GATE_WAIT_MAX_S + rs.PRIME_TRIES * rs.PRIME_TIMEOUT_S + rs.LAUNCH_WAIT_MAX_S + rs.AGENT_FRIDA_MARGIN_S))
        self.assertIn(("frida_sigint",), w.log)              # dung frida khi agent xong
        self.assert_collect_before_uninstall(w)
        self.assertLess(w.index(lambda e: e[0] == "tap"), w.index(lambda e: e[:2] == ("adb", "uninstall")))

    def test_not_launched_still_collects_before_uninstall(self):
        w = World(launched=False, **self.hook_and_drop())
        w.drop = {"/data/data/%s/files/p.dex" % PKG: SMS_DEX}
        w.ran = True       # gia su app kip tha tep truoc khi chet
        rep, _, code = self.run_main(w)
        self.assertEqual(rep["status"], "not_launched")
        self.assertEqual(code, 1)
        self.assert_collect_before_uninstall(w)

    def test_keep_does_not_uninstall(self):
        w = World(**self.hook_and_drop())
        rep, _, _ = self.run_main(w, "--keep")
        self.assertIsNone(w.index(lambda e: e[:2] == ("adb", "uninstall")))
        self.assertTrue(rep["dropped_files"])

    def test_snapshot_failure_is_contained_and_app_removed(self):
        w = World(snapshot_fails=True, **self.hook_and_drop())
        rep, _, _ = self.run_main(w)
        self.assertEqual(rep["status"], "completed")
        self.assertTrue(any("BEFORE snapshot failed" in l for l in rep["limitations"]))
        self.assertIsNotNone(w.index(lambda e: e[:2] == ("adb", "uninstall")))
        # chi con duong dan tu hook
        self.assertTrue(all(f["source"] == "hook" for f in rep["dropped_files"]))

    def test_frida_helper_files_are_ignored(self):
        # tep helper xuat hien SAU khi chay (khong co trong snapshot TRUOC) -> van bi bo qua
        w = World(drop_files={"/data/local/tmp/re.frida.server/frida-agent-64.so": b"\x7fELF frida"})
        rep, _, _ = self.run_main(w)
        self.assertEqual(rep["dropped_scan"]["candidates"], 0)
        self.assertEqual(rep["dropped_files"], [])
        self.assertNotIn(("pull", "/data/local/tmp/re.frida.server/frida-agent-64.so"), w.log)

    def test_driver_unavailable_before_install(self):
        w = World()
        rep, _, code = self.run_main(w, "--driver", "agent")           # khong co --llm
        self.assertEqual(rep["status"], "driver_unavailable")
        self.assertIsNone(w.index(lambda e: e[:2] == ("adb", "install")))
        (self.lab / "bad.json").write_text("{}", encoding="utf-8")
        import shutil
        shutil.rmtree(self.lab / "reports")      # lan chay thu 2 trong cung giay -> cung ten thu muc
        rep, _, _ = self.run_main(World(), "--driver", "scripted", "--script", str(self.lab / "bad.json"))
        self.assertEqual(rep["status"], "driver_unavailable")

    def test_event_list_truncated(self):
        w = World(hook_events=[{"capability": "network_connect", "api": "URL", "detail": str(i)}
                               for i in range(rs.MAX_EVENTS + 5)])
        rep, _, _ = self.run_main(w)
        self.assertTrue(rep["truncated"])
        self.assertEqual(rep["event_count"], rs.MAX_EVENTS + 5)
        self.assertEqual(len(rep["events"]), rs.MAX_EVENTS)

    def test_bad_package_name_is_not_used(self):
        w = World()
        orig = w.sh

        def sh(cmd, timeout=60):
            if cmd[3:7] == ["shell", "pm", "list", "packages"] and w.installed:
                return 0, "package:com.android.chrome\npackage:com.x;reboot\n"
            return orig(cmd, timeout)
        w.sh = sh
        rep, _, _ = self.run_main(w)
        self.assertEqual(rep["status"], "package_unknown")
        self.assertIsNone(w.index(lambda e: "com.x;reboot" in e))


UNKNOWN_ENV = {"L4_RESET_COMMAND": json.dumps(RESET_CMD)}


class IsolationAndResetTests(unittest.TestCase):
    """v0.3: mau khong ro nguon (khong --benign) chi duoc cai khi Android bi chan ra ngoai
    va co lenh khoi phuc snapshot; khoi phuc loi -> sandbox 'ban', tu choi moi luot sau."""
    setUp, tearDown = RunSampleTests.setUp, RunSampleTests.tearDown
    run_main, hook_and_drop = RunSampleTests.run_main, RunSampleTests.hook_and_drop
    assert_collect_before_uninstall = RunSampleTests.assert_collect_before_uninstall

    def installed_ever(self, w):
        return w.index(lambda e: e[:2] == ("adb", "install")) is not None

    # --- tu choi TRUOC khi cai ---
    def test_unknown_sample_with_invalid_reset_command_is_refused(self):
        for bad in ("not json", "[]", '["ok", ""]', '"just a string"', '[1, 2]'):
            w = World(egress="blocked")
            rep, _, _ = self.run_main(w, benign=False, env={"L4_RESET_COMMAND": bad})
            self.assertEqual(rep["status"], "reset_unavailable", bad)
            self.assertFalse(self.installed_ever(w))

    def test_egress_open_unknown_or_silent_refuses_unknown_sample(self):
        for egress in ("open", "unknown", "silent"):
            w = World(egress=egress)
            rep, _, _ = self.run_main(w, benign=False, env=UNKNOWN_ENV)
            self.assertEqual(rep["status"], "isolation_failed", egress)
            self.assertFalse(self.installed_ever(w), egress)
            self.assertIsNone(w.index(lambda e: e[0] == "reset"), egress)   # chua cai -> khong can khoi phuc
            self.assertEqual(rep["isolation"]["status"], egress if egress == "open" else "unknown")
            self.assertEqual(len(rep["isolation"]["probes"]), len(rs.DEFAULT_PROBES))

    def test_invalid_probe_setting_refuses_unknown_sample(self):
        w = World(egress="blocked")
        rep, _, _ = self.run_main(w, benign=False, env=dict(UNKNOWN_ENV, L4_EGRESS_PROBES="1.1.1.1:443;reboot"))
        self.assertEqual(rep["status"], "isolation_failed")
        self.assertFalse(self.installed_ever(w))

    def test_device_without_root_is_reported_not_crashed(self):
        w = World(egress="blocked", root=False)
        rep, _, _ = self.run_main(w, benign=False, env=UNKNOWN_ENV)
        self.assertEqual(rep["status"], "device_unavailable")
        self.assertFalse(self.installed_ever(w))

    def test_keep_is_not_allowed_for_unknown_sample(self):
        with self.assertRaises(SystemExit) as cm, mock.patch("sys.stderr"):
            rs.main([str(self.apk), "--keep"])
        self.assertEqual(cm.exception.code, 2)

    # --- chay du ---
    def test_isolated_unknown_sample_runs_then_resets_after_uninstall(self):
        w = World(egress="blocked", **self.hook_and_drop())
        rep, _, code = self.run_main(w, benign=False, env=UNKNOWN_ENV)
        self.assertEqual((rep["status"], code), ("completed", 0))
        self.assertFalse(rep["benign_flag"])
        self.assertEqual(rep["isolation"]["status"], "blocked")
        self.assertEqual(rep["reset"], {"status": "completed"})
        probe = w.index(lambda e: e[0] == "probe")
        install = w.index(lambda e: e[:2] == ("adb", "install"))
        uninstall = self.assert_collect_before_uninstall(w)
        reset = w.index(lambda e: e[0] == "reset")
        self.assertTrue(probe < install < uninstall < reset)
        self.assertFalse((self.lab / rs.DIRTY_FLAG_NAME).exists())

    def test_reset_also_runs_when_install_failed(self):
        w = World(egress="blocked", install_ok=False)
        rep, _, _ = self.run_main(w, benign=False, env=UNKNOWN_ENV)
        self.assertEqual(rep["status"], "install_failed")
        self.assertIsNotNone(w.index(lambda e: e[0] == "reset"))
        self.assertEqual(rep["reset"]["status"], "completed")

    def test_reset_runs_when_app_did_not_launch(self):
        w = World(egress="blocked", launched=False)
        rep, _, _ = self.run_main(w, benign=False, env=UNKNOWN_ENV)
        self.assertEqual(rep["status"], "not_launched")
        self.assertEqual(rep["reset"]["status"], "completed")

    # --- khoi phuc loi -> ban ---
    def test_failed_reset_marks_sandbox_dirty_and_refuses_next_run(self):
        for mode in ("fail", "leftover"):
            (self.lab / rs.DIRTY_FLAG_NAME).unlink(missing_ok=True)
            w = World(egress="blocked", reset=mode)
            rep, _, _ = self.run_main(w, benign=False, env=UNKNOWN_ENV)
            self.assertEqual(rep["reset"]["status"], "failed", mode)
            self.assertTrue((self.lab / rs.DIRTY_FLAG_NAME).exists(), mode)
            self.assertTrue(any("reset failed" in l for l in rep["limitations"]), mode)
            if mode == "leftover":
                self.assertIn("com.evil.dropper", rep["reset"]["reason"])
            # luot sau, ke ca --benign: tu choi, khong dong toi thiet bi
            w2 = World(egress="blocked")
            rep2, _, _ = self.run_main(w2)
            self.assertEqual(rep2["status"], "sandbox_dirty", mode)
            self.assertEqual(w2.log, [], mode)

    # --- --benign (chay tay voi app sach) ---
    def test_benign_run_records_isolation_and_skips_reset_when_not_configured(self):
        w = World(egress="open")
        rep, _, _ = self.run_main(w)
        self.assertEqual(rep["status"], "completed")
        self.assertEqual(rep["isolation"]["status"], "open")
        self.assertEqual(rep["reset"], {"status": "not_configured"})
        self.assertTrue(any("--benign while Android egress is open" in l for l in rep["limitations"]))

    def test_benign_run_uses_reset_when_configured(self):
        w = World(egress="blocked")
        rep, _, _ = self.run_main(w, env=UNKNOWN_ENV)
        self.assertEqual(rep["reset"]["status"], "completed")

    def test_report_records_rules_hash_and_host_route(self):
        rep, _, _ = self.run_main(World())
        import hashlib
        self.assertEqual(rep["yara_rules_sha256"], hashlib.sha256(RULES.read_bytes()).hexdigest())
        self.assertIs(rep["host_default_route"], False)

    # --- Monkey ---
    def test_monkey_summary_full_run(self):
        rep, _, _ = self.run_main(World())
        m = rep["monkey"]
        self.assertEqual(m["events_injected"], m["requested_events"])
        self.assertEqual(m["requested_events"], 30 * 1000 // 400)
        self.assertFalse(m["crashed"] or m["anr"] or m["aborted"] or m["timed_out"])
        self.assertFalse(any("Monkey injected" in l for l in rep["limitations"]))

    def test_monkey_crash_and_short_run_are_reported(self):
        out = "// CRASH: com.evil.bank (pid 4242)\nEvents injected: 12\n** Monkey aborted due to error.\n"
        rep, _, _ = self.run_main(World(monkey_out=out))
        m = rep["monkey"]
        self.assertEqual((m["events_injected"], m["crashed"], m["aborted"]), (12, True, True))
        self.assertTrue(any("crashed" in l for l in rep["limitations"]))
        self.assertTrue(any("Monkey injected 12 of 75" in l for l in rep["limitations"]))

    def test_monkey_without_summary_line(self):
        rep, _, _ = self.run_main(World(monkey_out=""))
        self.assertIsNone(rep["monkey"]["events_injected"])
        self.assertTrue(any("Monkey injected None" in l for l in rep["limitations"]))

    def test_agent_driver_has_no_monkey_summary(self):
        rep, _, _ = self.run_main(World(), "--driver", "scripted", "--steps", "6", "--min-steps", "2")
        self.assertIsNone(rep["monkey"])


class SelfTestTests(unittest.TestCase):
    """--self-test: kiem cach ly + khoi phuc ma KHONG cai APK nao."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lab = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def self_test(self, world, env=None):
        environ = {k: v for k, v in os.environ.items() if not k.startswith("L4_")}
        environ.update(env or {})
        out = io.StringIO()
        with mock.patch.object(rs, "sh", world.sh), \
                mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(rs.time, "sleep", lambda s: None), \
                mock.patch.object(rs, "LAB", str(self.lab)), \
                mock.patch.object(rs, "DEVICE", DEV), \
                mock.patch.object(sys, "stdout", out):
            with self.assertRaises(SystemExit) as cm:
                rs.main(["--self-test"])
        self.assertIsNone(world.index(lambda e: e[:2] == ("adb", "install")), "self-test khong duoc cai APK")
        return json.loads(out.getvalue()), cm.exception.code

    def test_ready_when_blocked_and_reset_works(self):
        w = World(egress="blocked")
        res, code = self.self_test(w, UNKNOWN_ENV)
        self.assertEqual(code, 0)
        self.assertTrue(res["ready_for_unknown_samples"])
        self.assertEqual((res["isolation"]["status"], res["reset"]["status"], res["isolation_after_reset"]["status"]),
                         ("blocked", "completed", "blocked"))
        probes = [i for i, e in enumerate(w.log) if e[0] == "probe"]
        self.assertTrue(probes[0] < w.index(lambda e: e[0] == "reset") < probes[-1])   # do lai sau khoi phuc

    def test_not_ready_cases(self):
        cases = [
            (dict(egress="open"), UNKNOWN_ENV, lambda r: r["isolation"]["status"] == "open"),
            (dict(egress="unknown"), UNKNOWN_ENV, lambda r: r["isolation"]["status"] == "unknown"),
            (dict(egress="blocked"), {}, lambda r: r["reset"]["status"] == "never_verified"),
            (dict(egress="blocked"), {"L4_RESET_COMMAND": "[]"}, lambda r: r["reset"]["status"] == "invalid"),
            (dict(egress="blocked", reset="fail"), UNKNOWN_ENV, lambda r: r["reset"]["status"] == "failed"),
            (dict(egress="blocked", root=False), UNKNOWN_ENV, lambda r: "no root" in r["device"]),
            (dict(egress="blocked"), dict(UNKNOWN_ENV, L4_EGRESS_PROBES="x"),
             lambda r: r["isolation"]["status"] == "invalid"),
        ]
        for world_kw, env, check in cases:
            res, code = self.self_test(World(**world_kw), env)
            self.assertEqual(code, 1, (world_kw, env))
            self.assertFalse(res["ready_for_unknown_samples"], (world_kw, env))
            self.assertTrue(check(res), (world_kw, env, res))

    def test_dirty_sandbox_is_not_ready(self):
        (self.lab / rs.DIRTY_FLAG_NAME).write_text("x")
        res, code = self.self_test(World(egress="blocked"), UNKNOWN_ENV)
        self.assertEqual(code, 1)
        self.assertTrue(res["sandbox_dirty"])

    def test_isolation_lost_after_reset_is_not_ready(self):
        w = World(egress="blocked")
        orig = w.sh

        def sh(cmd, timeout=60):
            out = orig(cmd, timeout)
            if cmd == RESET_CMD:
                w.egress = "open"               # snapshot cu con duong ra ngoai
            return out
        w.sh = sh
        res, code = self.self_test(w, UNKNOWN_ENV)
        self.assertEqual(code, 1)
        self.assertEqual(res["isolation_after_reset"]["status"], "open")

    def test_apk_required_without_self_test(self):
        with self.assertRaises(SystemExit) as cm, mock.patch("sys.stderr"):
            rs.main([])
        self.assertEqual(cm.exception.code, 2)


class ExternalResetTests(unittest.TestCase):
    """v0.4, phuong an A: khong co L4_RESET_COMMAND (VM 101 khong goi duoc Proxmox).
    Mau la chay xong -> co .needs_reset; moi luot sau bi tu choi toi khi rollback tay
    + --verify-reset dat."""
    setUp, tearDown = RunSampleTests.setUp, RunSampleTests.tearDown
    run_main, hook_and_drop = RunSampleTests.run_main, RunSampleTests.hook_and_drop
    assert_collect_before_uninstall = RunSampleTests.assert_collect_before_uninstall
    self_test = SelfTestTests.self_test

    @property
    def flag(self):
        return self.lab / rs.NEEDS_RESET_NAME

    @property
    def dirty(self):
        return self.lab / rs.DIRTY_FLAG_NAME

    def verify(self, world, env=None):
        environ = {k: v for k, v in os.environ.items() if not k.startswith("L4_")}
        environ.update(env or {})
        out = io.StringIO()
        start = len(world.log)
        with mock.patch.object(rs, "sh", world.sh), \
                mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(rs.time, "sleep", lambda s: None), \
                mock.patch.object(rs, "LAB", str(self.lab)), \
                mock.patch.object(rs, "DEVICE", DEV), \
                mock.patch.object(sys, "stdout", out):
            with self.assertRaises(SystemExit) as cm:
                rs.main(["--verify-reset"])
        self.assertFalse([e for e in world.log[start:] if e[:2] in (("adb", "install"), ("adb", "uninstall"))])
        return json.loads(out.getvalue()), cm.exception.code

    def run_unknown(self, w):
        return self.run_main(w, benign=False)

    def test_unknown_sample_runs_and_leaves_flag_with_canary(self):
        w = World(egress="blocked", **self.hook_and_drop())
        rep, _, code = self.run_unknown(w)
        self.assertEqual((rep["status"], code), ("completed", 0))
        self.assertEqual(rep["reset"], {"status": "awaiting_external", "canary_set": True})
        self.assertIsNone(w.index(lambda e: e[0] == "reset"))         # khong tu goi lenh khoi phuc
        self.assertTrue(any("verify-reset" in l for l in rep["limitations"]))
        rec = json.loads(self.flag.read_text())
        self.assertEqual((rec["sha256"], rec["package"], rec["run_status"]), (rep["sha256"], PKG, "completed"))
        self.assertEqual(rec["baseline_packages"], ["com.android.chrome"])
        self.assertRegex(rec["canary"], rs.CANARY_RE)
        self.assertIn(rec["canary"], w.canaries)
        # canary dat SAU khi go app
        uninstall = self.assert_collect_before_uninstall(w)
        self.assertLess(uninstall, w.index(lambda e: e[0] == "canary_set"))

    def test_flag_is_written_before_install(self):
        w = World(egress="blocked")
        orig = w.sh
        seen = {}

        def sh(cmd, timeout=60):
            if cmd[3:4] == ["install"]:
                seen["flag"] = self.flag.exists()
            return orig(cmd, timeout)
        w.sh = sh
        self.run_unknown(w)
        self.assertTrue(seen["flag"])

    def test_flag_also_after_failed_install_or_no_launch(self):
        for kw in (dict(install_ok=False), dict(launched=False)):
            self.flag.unlink(missing_ok=True)
            rep, _, _ = self.run_unknown(World(egress="blocked", **kw))
            self.assertEqual(rep["reset"]["status"], "awaiting_external", kw)
            self.assertTrue(self.flag.exists(), kw)

    def test_refusal_before_install_leaves_no_flag(self):
        rep, _, _ = self.run_unknown(World(egress="open"))
        self.assertEqual(rep["status"], "isolation_failed")
        self.assertFalse(self.flag.exists())

    def test_cannot_write_flag_refuses_before_install(self):
        w = World(egress="blocked")
        with mock.patch.object(rs, "write_json", side_effect=OSError("ro")):
            rep, _, _ = self.run_unknown(w)
        self.assertEqual(rep["status"], "reset_unavailable")
        self.assertIsNone(w.index(lambda e: e[:2] == ("adb", "install")))

    def test_next_run_refused_until_verified_even_benign(self):
        self.run_unknown(World(egress="blocked"))
        for benign in (False, True):
            w2 = World(egress="blocked")
            rep, _, code = self.run_main(w2, benign=benign)
            self.assertEqual((rep["status"], code), ("awaiting_reset", 1))
            self.assertEqual(w2.log, [])                                 # khong dong toi thiet bi
            self.assertTrue(any("verify-reset" in l for l in rep["limitations"]))

    def test_full_cycle_rollback_then_verify_then_next_sample(self):
        w = World(egress="blocked", **self.hook_and_drop())
        self.run_unknown(w)
        w.rollback()                                                     # bam Rollback tren Proxmox
        res, code = self.verify(w)
        self.assertEqual((res["status"], code), ("verified", 0))
        self.assertEqual(res["checks"]["canary"], "gone")
        self.assertEqual(res["checks"]["packages"]["left"], [])
        self.assertEqual(res["checks"]["isolation"]["status"], "blocked")
        self.assertEqual(res["pending_sample"]["package"], PKG)
        self.assertFalse(self.flag.exists())
        self.assertFalse(self.dirty.exists())
        ver = json.loads((self.lab / rs.VERIFIED_NAME).read_text())
        self.assertEqual(ver["packages"], ["com.android.chrome"])
        rep, _, _ = self.run_unknown(World(egress="blocked"))
        self.assertEqual(rep["status"], "completed")

    def test_verify_without_rollback_marks_dirty(self):
        w = World(egress="blocked")
        self.run_unknown(w)                    # app da go nhung chua rollback: canary con
        res, code = self.verify(w)
        self.assertEqual((res["status"], code), ("failed", 1))
        self.assertEqual(res["checks"]["canary"], "present")
        self.assertTrue(self.dirty.exists())
        self.assertTrue(self.flag.exists())   # van giu: sau khi xoa co ban van phai verify lai
        res, _ = self.verify(w)
        self.assertEqual(res["status"], "sandbox_dirty")

    def test_verify_reports_frida_mark_left_without_rollback(self):
        # E1: dau Frida con = VM chua rollback; khong duoc bao verified
        w = World(egress="blocked")
        w.frida_marked = True
        res, code = self.verify(w)
        self.assertEqual((res["status"], code, res["checks"]["frida_mark"]), ("retry", 1, "present"))
        w.rollback()
        res, code = self.verify(w)
        self.assertEqual((res["status"], code, res["checks"]["frida_mark"]), ("verified", 0, "gone"))

    def test_verify_leftover_package_or_open_egress_marks_dirty(self):
        cases = [("pkg", lambda w: setattr(w, "dropper", True), "packages not in"),
                 ("egress", lambda w: setattr(w, "egress", "open"), "egress from Android is open")]
        for name, spoil, text in cases:
            self.flag.unlink(missing_ok=True)
            self.dirty.unlink(missing_ok=True)
            w = World(egress="blocked")
            self.run_unknown(w)
            w.rollback()
            spoil(w)
            res, code = self.verify(w)
            self.assertEqual((res["status"], code), ("failed", 1), name)
            self.assertIn(text, res["reason"], name)
            self.assertTrue(self.dirty.exists(), name)

    def test_no_canary_fails_closed(self):
        w = World(egress="blocked")
        w.canary_ok = False
        rep, _, _ = self.run_unknown(w)
        self.assertEqual(rep["reset"], {"status": "awaiting_external", "canary_set": False})
        w.rollback()
        res, _ = self.verify(w)
        self.assertEqual((res["status"], res["checks"]["canary"]), ("failed", "not_set"))
        self.assertTrue(self.dirty.exists())

    def test_device_down_or_unmeasurable_keeps_flag_without_dirty(self):
        w = World(egress="blocked")
        self.run_unknown(w)
        w.rollback()
        for spoil, status in ((dict(root=False), "device_unavailable"), (dict(egress="silent"), "retry")):
            for k, v in spoil.items():
                setattr(w, k, v)
            res, code = self.verify(w)
            self.assertEqual((res["status"], code), (status, 1))
            self.assertTrue(self.flag.exists())
            self.assertFalse(self.dirty.exists())
            w.root, w.egress = True, "blocked"
        self.assertEqual(self.verify(w)[0]["status"], "verified")

    def test_corrupt_flag_marks_dirty(self):
        for content in ("not json", "[]", '{"baseline_packages": "x"}',
                        '{"baseline_packages": [], "canary": "/data/local/tmp/x; reboot"}'):
            self.dirty.unlink(missing_ok=True)
            self.flag.write_text(content)
            w = World(egress="blocked")
            res, code = self.verify(w)
            self.assertEqual((res["status"], code), ("failed", 1), content)
            self.assertTrue(self.dirty.exists(), content)
            self.assertEqual(w.log, [], content)                        # khong chay lenh tu co

    def test_verify_without_pending_sample_records_state(self):
        res, code = self.verify(World(egress="blocked"))
        self.assertEqual((res["status"], code), ("verified", 0))
        self.assertEqual(res["checks"]["canary"], "not_applicable")
        self.assertTrue((self.lab / rs.VERIFIED_NAME).exists())

    def test_self_test_external_mode(self):
        res, code = self.self_test(World(egress="blocked"))
        self.assertEqual((code, res["reset_mode"], res["reset"]["status"]), (1, "external", "never_verified"))
        self.verify(World(egress="blocked"))
        res, code = self.self_test(World(egress="blocked"))
        self.assertEqual(code, 0)
        self.assertTrue(res["ready_for_unknown_samples"])
        self.assertEqual(res["reset"]["status"], "external")
        self.assertIsNotNone(res["last_reset_verified"])
        self.assertIsNone(res["isolation_after_reset"])
        # dang cho khoi phuc -> chua san sang
        self.run_unknown(World(egress="blocked"))
        res, code = self.self_test(World(egress="blocked"))
        self.assertEqual(code, 1)
        self.assertTrue(res["needs_reset"])
        res, code = self.self_test(World(egress="open"))
        self.assertFalse(res["ready_for_unknown_samples"])

    def test_benign_run_without_reset_command_leaves_no_flag(self):
        rep, _, _ = self.run_main(World(egress="blocked"))
        self.assertEqual(rep["reset"], {"status": "not_configured"})
        self.assertFalse(self.flag.exists())


class ProbeAndResetParsingTests(unittest.TestCase):
    def test_egress_probes(self):
        defaults = [(p.split(":")[0], int(p.split(":")[1])) for p in rs.DEFAULT_PROBES]
        self.assertEqual(rs.egress_probes(""), defaults)
        self.assertEqual(rs.egress_probes("10.10.10.1:22, 1.1.1.1:443"), [("10.10.10.1", 22), ("1.1.1.1", 443)])
        for bad in ("1.1.1.1", "999.1.1.1:443", "1.1.1.1:0", "1.1.1.1:70000", "a.b.c.d:1",
                    "1.1.1.1:443;reboot", "1.1.1.1:443 && id", ",".join(["1.1.1.1:443"] * 9), ","):
            with self.assertRaises(ValueError, msg=bad):
                rs.egress_probes(bad)

    def test_check_egress_classification(self):
        def fake(outputs):
            it = iter(outputs)
            return lambda *a, **k: (0, next(it))
        probes = [("1.1.1.1", 443), ("8.8.8.8", 53)]
        cases = [(["NC=1\nPING=1\n", "NC=1\nPING=1\n"], "blocked"),
                 (["NC=1\nPING=1\n", "NC=0\nPING=1\n"], "open"),
                 (["NC=1\nPING=0\n", "NC=1\nPING=1\n"], "open"),      # chi ICMP lot qua cung la ho
                 (["NC=127\nPING=1\n", "NC=1\nPING=1\n"], "unknown"),  # thieu toybox nc
                 (["", "NC=1\nPING=1\n"], "unknown"),                   # adb khong tra loi
                 (["NC=1\nPING=1\nNC=0\n", "NC=1\nPING=1\n"], "blocked")]  # chi doc dong dau
        for outputs, expected in cases:
            with mock.patch.object(rs, "adb", fake(outputs)):
                self.assertEqual(rs.check_egress(probes)["status"], expected, outputs)

    def test_reset_command(self):
        self.assertIsNone(rs.reset_command(""))
        self.assertIsNone(rs.reset_command("   "))
        self.assertEqual(rs.reset_command('["a", "b c"]'), ["a", "b c"])
        for bad in ("{}", "[]", '[""]', "[null]", '"x"', '["a\\u0000"]'):
            with self.assertRaises(ValueError, msg=bad):
                rs.reset_command(bad)

    def test_monkey_summary(self):
        s = rs.monkey_summary(124, "Events injected: 3", 10)
        self.assertEqual((s["events_injected"], s["timed_out"], s["requested_events"]), (3, True, 10))
        self.assertTrue(rs.monkey_summary(0, "// NOT RESPONDING: x", 5)["anr"])


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fake = types.ModuleType("fcntl")             # gate chi chay tren Linux
        fake.LOCK_EX, fake.LOCK_NB, fake.flock = 2, 4, lambda fd, op: None
        with mock.patch.dict(sys.modules, {"fcntl": fake}):
            cls.g = load("aw_layer4_gate", VM / "layer4_gate")

    def parse(self, argv=None, ssh=None):
        env = {"SSH_ORIGINAL_COMMAND": ssh} if ssh is not None else {}
        out = []
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(self.g.sys, "argv", ["layer4_gate"] + (argv or [])), \
                mock.patch.object(self.g, "reply", side_effect=lambda code, status, note=None, **k:
                                  (_ for _ in ()).throw(SystemExit((code, status)))):
            if ssh is None:
                os.environ.pop("SSH_ORIGINAL_COMMAND", None)
            try:
                out.append(self.g.parse_request())
            except SystemExit as e:
                out.append(e.code)
        return out[0]

    def test_web_samples_are_never_declared_benign(self):
        # v0.3: mau tu web la khong ro nguon; run_sample tu kiem cach ly roi moi cai
        self.assertEqual(self.g.RUNNER_FLAGS, [])
        self.assertEqual(self.g.GATE_VERSION, "0.5")

    def test_dirty_flag_shared_with_runner(self):
        self.assertEqual(os.path.basename(self.g.DIRTY_FLAG), rs.DIRTY_FLAG_NAME)
        with tempfile.TemporaryDirectory() as d:
            flag = os.path.join(d, rs.DIRTY_FLAG_NAME)
            self.g.mark_dirty("runner killed", path=flag)
            self.assertIn("runner killed", Path(flag).read_text())

    def test_env_file_only_allowed_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "layer4.env")
            Path(path).write_text("\n".join([
                "# ghi chu",
                'L4_RESET_COMMAND=["/home/cherry/lab/revert.sh"]',
                "L4_LLM_URL='http://100.64.1.2:11434/v1'",
                'L4_LLM_MODEL="qwen2.5:3b"',
                "L4_EGRESS_PROBES = 1.1.1.1:443",
                "LD_PRELOAD=/tmp/evil.so",
                "PATH=/tmp",
                "L4_DEVICE=",
                "L4_LLM_KEY_ENV=" + "x" * 3000,
                "khong co dau bang",
            ]), encoding="utf-8")
            env = self.g.load_env_file(path)
            self.assertEqual(env, {"L4_RESET_COMMAND": '["/home/cherry/lab/revert.sh"]',
                                   "L4_LLM_URL": "http://100.64.1.2:11434/v1",
                                   "L4_LLM_MODEL": "qwen2.5:3b",
                                   "L4_EGRESS_PROBES": "1.1.1.1:443"})
            self.assertEqual(self.g.load_env_file(os.path.join(d, "khong_co.env")), {})

    def test_runner_env_comes_from_file_not_caller(self):
        seen = {}

        class P:
            pid, returncode = 1, 0

            def communicate(self, timeout=None):
                return "REPORT x\n", None

        def popen(cmd, **kw):
            seen.update(kw)
            return P()
        with mock.patch.object(self.g.subprocess, "Popen", popen), \
                mock.patch.object(self.g, "load_env_file", lambda: {"L4_RESET_COMMAND": '["ok"]'}), \
                mock.patch.dict(os.environ, {"L4_EGRESS_PROBES": "8.8.8.8:1", "L4_RESET_COMMAND": '["caller"]'}):
            self.g.run_runner("/tmp/a.apk", 60, "monkey")
        self.assertEqual(seen["env"]["L4_RESET_COMMAND"], '["ok"]')
        self.assertNotIn("L4_EGRESS_PROBES", seen["env"])

    def test_runner_timeout_marks_sandbox_dirty(self):
        calls = []

        def stop(code, status, note=None, **k):
            raise SystemExit((code, status))
        with tempfile.TemporaryDirectory() as d:
            apk = os.path.join(d, "in.apk")
            Path(apk).write_bytes(b"PK\x03\x04")
            with mock.patch.object(self.g, "parse_request", lambda: ("run", 60, "monkey", True)), \
                    mock.patch.object(self.g, "receive_apk", lambda: apk), \
                    mock.patch.object(self.g, "wait_for_lock", lambda: (3, 0)), \
                    mock.patch.object(self.g, "run_runner", lambda *a: (124, "", True)), \
                    mock.patch.object(self.g, "mark_dirty", lambda reason: calls.append(reason)), \
                    mock.patch.object(self.g, "reply", stop):
                with self.assertRaises(SystemExit) as cm:
                    self.g.main()
            self.assertEqual(cm.exception.code, (3, "runner_timeout"))
            self.assertEqual(len(calls), 1)
            self.assertFalse(os.path.exists(apk))                # APK tam luon bi xoa

    def test_refusal_report_is_passed_through(self):
        def stop(code, status, note=None, **k):
            raise SystemExit((code, status, k.get("report", {}).get("status")))
        with tempfile.TemporaryDirectory() as d:
            apk = os.path.join(d, "in.apk")
            Path(apk).write_bytes(b"PK\x03\x04")
            rep = {"layer": 4, "status": "isolation_failed"}
            with mock.patch.object(self.g, "parse_request", lambda: ("run", 60, "monkey", True)), \
                    mock.patch.object(self.g, "receive_apk", lambda: apk), \
                    mock.patch.object(self.g, "wait_for_lock", lambda: (3, 0)), \
                    mock.patch.object(self.g, "run_runner", lambda *a: (1, "STATUS isolation_failed\n", False)), \
                    mock.patch.object(self.g, "load_report", lambda out: (rep, None)), \
                    mock.patch.object(self.g, "mark_dirty", lambda reason: self.fail("khong duoc danh dau ban")), \
                    mock.patch.object(self.g, "reply", stop):
                with self.assertRaises(SystemExit) as cm:
                    self.g.main()
        self.assertEqual(cm.exception.code, (0, "isolation_failed", "isolation_failed"))

    def test_parse_driver_and_duration(self):
        self.assertEqual(self.parse(["run", "60"]), ("run", 60, "hybrid", True))   # Agent mac dinh, Monkey bo sung
        self.assertEqual(self.parse(ssh="~/lab/layer4_gate run 300 agent"), ("run", 300, "agent", True))
        self.assertEqual(self.parse(ssh="run 600 scripted"), ("run", 600, "scripted", True))
        self.assertEqual(self.parse(ssh="run 60 monkey nofrida"), ("run", 60, "monkey", False))
        self.assertEqual(self.parse(["verify-reset"]), ("verify-reset", None, None, True))
        self.assertEqual(self.parse(ssh="~/lab/layer4_gate verify-reset"), ("verify-reset", None, None, True))
        for bad in ("run 9", "run 601", "run 60 shell", "run 60 agent x", "run 60 --benign",
                    "run 60 'agent;id'", "run abc", "verify-reset now", "verify-reset;id",
                    "run 60 nofrida", "run 60 monkey nofrida x", "run 60 monkey --no-frida",
                    "verify-reset nofrida"):
            self.assertEqual(self.parse(ssh=bad)[0], 2, bad)

    def test_runner_command_and_timeout(self):
        seen = {}

        class P:
            pid, returncode = 1, 0

            def communicate(self, timeout=None):
                seen["timeout"] = timeout
                return "REPORT x\n", None

        def popen(cmd, **kw):
            seen["cmd"] = cmd
            return P()
        with mock.patch.object(self.g.subprocess, "Popen", popen):
            self.g.run_runner("/tmp/a.apk", 300, "agent")
        cmd = seen["cmd"]
        self.assertNotIn("--benign", cmd)
        self.assertEqual(cmd[cmd.index("--driver") + 1], "agent")
        self.assertEqual(cmd[cmd.index("--duration") + 1], "300")
        # du cho: deadline agent + frida margin + phan con lai cua mot luot + do cach ly + khoi phuc
        isolation_and_reset = rs.MAX_PROBES * 20 + rs.RESET_TIMEOUT_S + rs.DEVICE_BACK_TRIES * 3
        self.assertGreaterEqual(seen["timeout"], 300 + rs.AGENT_FRIDA_MARGIN_S + rs.COLLECT_BUDGET_S
                                + 180 + isolation_and_reset)
        self.assertEqual(self.g.runner_timeout(60, "monkey"), 60 + self.g.RUNNER_EXTRA_S["monkey"])
        self.assertGreaterEqual(self.g.runner_timeout(60, "monkey"), 60 + 600 + isolation_and_reset)

    def gate_verify(self, run_cmd):
        def stop(code, status, note=None, **k):
            raise SystemExit((code, status, k.get("verify")))
        seen = {}

        def fake(cmd, timeout):
            seen.update(cmd=cmd, timeout=timeout)
            return run_cmd()
        with mock.patch.object(self.g, "parse_request", lambda: ("verify-reset", None, None, True)), \
                mock.patch.object(self.g, "receive_apk", lambda: self.fail("verify khong doc APK")), \
                mock.patch.object(self.g, "wait_for_lock", lambda: (3, 0)), \
                mock.patch.object(self.g, "run_cmd", fake), \
                mock.patch.object(self.g, "mark_dirty", lambda reason: self.fail("gate khong tu danh dau")), \
                mock.patch.object(self.g, "reply", stop):
            with self.assertRaises(SystemExit) as cm:
                self.g.main()
        return cm.exception.code, seen

    def test_gate_verify_reset(self):
        ok = json.dumps({"status": "verified", "checks": {}})
        code, seen = self.gate_verify(lambda: (0, ok, False))
        self.assertEqual(code[:2], (0, "verified"))
        self.assertEqual(seen["cmd"][1:], [self.g.RUNNER, "--verify-reset"])
        self.assertEqual(seen["timeout"], self.g.VERIFY_TIMEOUT_S)
        self.assertGreaterEqual(self.g.VERIFY_TIMEOUT_S, rs.MAX_PROBES * 20 + 60 * 3)
        bad = json.dumps({"status": "failed", "reason": "canary file still on the device"})
        self.assertEqual(self.gate_verify(lambda: (1, bad, False))[0][:2], (1, "failed"))
        self.assertEqual(self.gate_verify(lambda: (1, "Traceback", False))[0][:2], (3, "runner_error"))
        self.assertEqual(self.gate_verify(lambda: (124, "", True))[0][:2], (3, "runner_timeout"))
        # exit 0 nhung status khac verified -> khong tinh la dat
        self.assertEqual(self.gate_verify(lambda: (0, json.dumps({"status": "retry"}), False))[0][:2], (1, "retry"))

    def test_drivers_match_runner(self):
        # hybrid chi la ten cua cong: chay run_sample.py --driver agent --monkey-fallback
        self.assertEqual(tuple(d for d in self.g.DRIVERS if d != "hybrid"), rs.DRIVERS)


TCP_HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
# 10.0.2.15:40000 -> 93.184.216.34:443 SYN_SENT, uid 10123; dong cua uid khac; loopback
TCP_LINES = (TCP_HDR
             + "   0: 0F02000A:9C40 22D8B85D:01BB 02 00000000:00000000 00:00000000 00000000 10123 0 1 1\n"
             + "   1: 0F02000A:9C41 08080808:0035 01 00000000:00000000 00:00000000 00000000 10999 0 2 1\n"
             + "   2: 0100007F:9C42 0100007F:1F90 01 00000000:00000000 00:00000000 00000000 10123 0 3 1\n")


class AntiFridaTests(unittest.TestCase):
    """v0.5: chay khong Frida, bo quan sat, tin hieu nghi ne Frida."""

    def setUp(self):
        self.base = RunSampleTests("run")
        self.base.setUp()

    def tearDown(self):
        self.base.tearDown()

    def go(self, w, *args, **kw):
        return self.base.run_main(w, *args, **kw)

    def test_no_frida_run_stops_server_and_never_starts_frida(self):
        w = World(**self.base.hook_and_drop())
        w.net_lines = TCP_LINES
        rep, _, code = self.go(w, "--no-frida")
        self.assertEqual(code, 0)
        self.assertEqual(rep["status"], "completed")
        self.assertEqual(rep["frida_mode"], "off")
        self.assertEqual(rep["dynamic_available"], 1)
        self.assertFalse(rep["hooks_ready"])
        self.assertIsNone(w.frida_cmd, "khong duoc khoi dong frida")
        self.assertIn(("adb", "forward", "--remove", "tcp:27042"), w.log)
        self.assertLess(w.index(lambda e: e[0] == "frida_server_kill"),
                        w.index(lambda e: e[:2] == ("adb", "install")))
        self.assertTrue(any("WITHOUT Frida" in x for x in rep["limitations"]))
        self.assertFalse(rep["anti_analysis"]["checked"])
        obs = rep["observed"]
        self.assertEqual(obs["uid"], 10123)
        self.assertGreaterEqual(obs["samples"], 1)
        self.assertEqual([(e["ip"], e["port"], e["state"]) for e in obs["net_endpoints"]],
                         [("93.184.216.34", 443, "SYN_SENT")])
        # tep tha ra van duoc quet YARA truoc khi go app
        self.base.assert_collect_before_uninstall(w)
        self.assertTrue(rep["dropped_files"])

    def test_no_frida_refused_before_install_when_server_cannot_be_stopped(self):
        w = World()
        w.frida_stuck = True
        rep, _, code = self.go(w, "--no-frida")
        self.assertEqual(rep["status"], "device_unavailable")
        self.assertIsNone(w.index(lambda e: e[:2] == ("adb", "install")))

    def test_with_frida_server_is_kept_and_observer_runs(self):
        w = World(**self.base.hook_and_drop())
        rep, _, code = self.go(w)
        self.assertEqual(rep["frida_mode"], "on")
        self.assertIsNotNone(w.frida_cmd)
        self.assertIsNone(w.index(lambda e: e[0] == "frida_server_kill"))
        self.assertIsNotNone(rep["observed"])
        self.assertTrue(rep["anti_analysis"]["checked"])
        self.assertFalse(rep["anti_analysis"]["suspected"])

    def test_not_launched_with_frida_is_suspected(self):
        w = World(launched=False)
        rep, _, _ = self.go(w)
        self.assertEqual(rep["status"], "not_launched")
        self.assertTrue(rep["anti_analysis"]["suspected"])
        self.assertIn("not_launched", rep["anti_analysis"]["signals"])
        self.assertTrue(any("--no-frida" in x for x in rep["limitations"]))

    START = ("12-16 20:39:15.618   600   620 I ActivityManager: Start proc 4242:%s/u0a123 for "
             "pre-top-activity {%s/%s.Main}\n" % (PKG, PKG, PKG))

    def test_crash_after_start_is_crashed_early_and_keeps_events(self):
        w = World(launched=False, **self.base.hook_and_drop())
        w.logcat_out = self.START + (
            "12-16 20:39:16.900   999   999 E AndroidRuntime: Caused by: java.lang.Other: app khac\n"
            "12-16 20:39:16.994  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main\n"
            "12-16 20:39:16.994  4242  4242 E AndroidRuntime: Process: %s, PID: 4242\n"
            "12-16 20:39:16.994  4242  4242 E AndroidRuntime: java.lang.RuntimeException: Unable to instantiate\n"
            "12-16 20:39:16.994  4242  4242 E AndroidRuntime: \tat android.app.ActivityThread.x(A.java:1)\n"
            "12-16 20:39:16.994  4242  4242 E AndroidRuntime: Caused by: java.lang.ClassNotFoundException: a.B on path: DexPathList[]\n"
            % PKG)
        rep, _, code = self.go(w)
        self.assertEqual((rep["status"], code), ("crashed_early", 1))
        self.assertEqual(rep["crash"], "java.lang.ClassNotFoundException: a.B")
        self.assertEqual(rep["dynamic_available"], 0)
        self.assertGreater(rep["event_count"], 0)
        self.assertIn("not_launched", rep["anti_analysis"]["signals"])    # van kich hoat luot khong Frida

    def test_native_crash_and_silent_exit(self):
        w = World(launched=False)
        w.logcat_out = self.START + ("12-16 20:39:16.994  4242  4250 F libc    : Fatal signal 11 (SIGSEGV), "
                                     "code 1 in tid 4250\n")
        rep, _, _ = self.go(w)
        self.assertEqual(rep["status"], "crashed_early")
        self.assertTrue(rep["crash"].startswith("Fatal signal 11 (SIGSEGV)"))
        w = World(launched=False)
        w.logcat_out = self.START                       # tu thoat, khong co vet crash
        rep, _, _ = self.go(w)
        self.assertEqual((rep["status"], rep["crash"]), ("crashed_early", None))

    def test_start_proc_of_another_package_is_still_not_launched(self):
        w = World(launched=False)
        w.logcat_out = self.START.replace("4242:" + PKG, "4242:" + PKG + ".other")
        rep, _, _ = self.go(w)
        self.assertEqual(rep["status"], "not_launched")

    def test_logcat_hits_only_from_app_pid_and_not_avc(self):
        w = World(**self.base.hook_and_drop())
        w.logcat_out = ("12-10 10:00:00.000  4242  4250 W Guard   : frida server detected, exiting\n"
                        "12-10 10:00:00.000   333   333 W auditd  : avc: denied { read } comm=frida-server\n"
                        "12-10 10:00:00.000   999   999 I other   : frida in another app\n")
        rep, _, _ = self.go(w)
        aa = rep["anti_analysis"]
        self.assertIn("frida_words_in_logcat", aa["signals"])
        self.assertEqual(aa["logcat_hits"], 1)
        w2 = World(**self.base.hook_and_drop())
        w2.logcat_out = "12-10 10:00:00.000   333   333 W auditd  : avc: denied comm=frida-server\n"
        rep2, _, _ = self.go(w2)
        self.assertFalse(rep2["anti_analysis"]["suspected"])


class ObserverParsingTests(unittest.TestCase):
    def test_parse_net_filters_uid_loopback_and_maps_states(self):
        text = "@@NET tcp\n" + TCP_LINES + "@@NET tcp6\n" + TCP_HDR + (
            "   0: 0000000000000000FFFF00000F02000A:9C40 0000000000000000FFFF000022D8B85D:0050 06 "
            "00000000:00000000 00:00000000 00000000 10123 0 9 1\n") + "@@NET udp\n" + TCP_HDR + (
            "   0: 0F02000A:A000 08080808:0035 07 00000000:00000000 00:00000000 00000000 10123 0 7 1\n"
            "   1: 0F02000A:A001 00000000:0000 07 00000000:00000000 00:00000000 00000000 10123 0 8 1\n")
        got = rs.parse_net(text, 10123)
        self.assertEqual(got, [("tcp", "93.184.216.34", 443, "SYN_SENT"),
                               ("tcp6", "93.184.216.34", 80, "TIME_WAIT"),
                               ("udp", "8.8.8.8", 53, "UDP")])
        self.assertEqual(rs.parse_net(text, 1), [])
        self.assertEqual(rs.parse_net("rac\n@@NET tcp\nkhong hop le\n", 10123), [])

    def test_anti_analysis_signals(self):
        aa = rs.anti_analysis(True, True, "Process terminated\n", "", {"first_gone_s": 4.0}, 60, "p")
        self.assertEqual(aa["signals"], ["frida_session_ended", "process_gone_early"])
        late = rs.anti_analysis(True, True, "", "", {"first_gone_s": 50.0}, 60, "p")
        self.assertFalse(late["suspected"])
        off = rs.anti_analysis(False, False, "Process terminated", "frida", None, 60, "p")
        self.assertEqual((off["checked"], off["suspected"]), (False, False))

    def test_app_log_lines_without_pid_use_package_name(self):
        lines = rs.app_log_lines("a com.x.y frida\nb other frida\n", [], "com.x.y")
        self.assertEqual(lines, ["a com.x.y frida"])

    def test_gate_passes_no_frida_flag(self):
        fake = types.ModuleType("fcntl")
        fake.LOCK_EX, fake.LOCK_NB, fake.flock = 2, 4, lambda fd, op: None
        with mock.patch.dict(sys.modules, {"fcntl": fake}):
            g = load("aw_layer4_gate_nf", VM / "layer4_gate")
        seen = {}
        with mock.patch.object(g, "run_cmd", lambda cmd, t: seen.setdefault("cmd", cmd)):
            g.run_runner("/tmp/a.apk", 60, "monkey", False)
        self.assertEqual(seen["cmd"][-1], "--no-frida")
        self.assertNotIn("--benign", seen["cmd"])
        seen.clear()
        with mock.patch.object(g, "run_cmd", lambda cmd, t: seen.setdefault("cmd", cmd)):
            g.run_runner("/tmp/a.apk", 60, "monkey")
        self.assertNotIn("--no-frida", seen["cmd"])


class HookVersionTests(unittest.TestCase):
    def test_hooks_js_version_and_new_loaders(self):
        js = (VM / "hooks.js").read_text(encoding="utf-8")
        self.assertIn("var HOOKS_VERSION = '0.5';", js)
        for needle in ("'dalvik.system.PathClassLoader', '$init'", "'dalvik.system.DexFile', 'loadDex'",
                       "'dalvik.system.DexClassLoader', '$init'", "'dalvik.system.InMemoryDexClassLoader', '$init'"):
            self.assertIn(needle, js)
        self.assertTrue(all(ord(c) < 128 for c in js), "hooks.js phai la ASCII")

    def test_agent_script_is_valid(self):
        from sandbox.agent import parse_action
        replies = json.loads((VM / "agent_script.json").read_text(encoding="utf-8"))
        self.assertTrue(1 <= len(replies) <= rs.MAX_SCRIPT_REPLIES)
        self.assertTrue(all(parse_action(r)[0] for r in replies))


if __name__ == "__main__":
    unittest.main()
