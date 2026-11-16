r"""Tang 4 tren VM 101: sandbox/vm101/run_sample.py (v0.2) va sandbox/vm101/layer4_gate (v0.2).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_run_sample
Khong can thiet bi/Frida that: adb, frida va thiet bi deu la ban gia, moi thao tac ghi vao
mot nhat ky chung de kiem THU TU (snapshot/collect phai xong truoc khi go app).
"""
import importlib.machinery
import importlib.util
import json
import os
import shlex
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / "sandbox" / "vm101"
RULES = ROOT / "scanner" / "rules" / "layer2.yar"
PKG = "com.evil.bank"
DEV = "10.10.10.106:5555"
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


class World:
    """adb + frida + thiet bi gia dung chung mot nhat ky su kien."""

    def __init__(self, launched=True, hook_events=(), drop_files=None, snapshot_fails=False):
        self.log, self.installed, self.launched = [], False, launched
        self.hook_events = list(hook_events)
        self.drop = dict(drop_files or {})          # tep app "tha ra" luc chay: path -> bytes
        self.ran, self.snapshot_fails = False, snapshot_fails
        self.frida_cmd = None

    # --- sh() cua run_sample: lenh adb kieu danh sach ---
    def sh(self, cmd, timeout=60):
        if cmd[:1] == ["ip"]:
            return 0, ""
        if cmd[:2] == ["adb", "connect"]:
            return 0, "connected"
        assert cmd[:3] == ["adb", "-s", DEV], cmd
        args = cmd[3:]
        self.log.append(("adb",) + tuple(args))
        if args[:1] == ["install"]:
            self.installed = True
            return 0, "Success"
        if args[:1] == ["uninstall"]:
            self.installed = False
            return 0, "Success"
        if args == ["shell", "id"]:
            return 0, "uid=0(root)"
        if args == ["shell", "pidof frida-server"]:
            return 0, "77"
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return 0, "package:com.android.chrome\n" + ("package:%s\n" % PKG if self.installed else "")
        if args == ["shell", "date", "+%s"]:
            return 0, "1700000000"
        if args == ["shell", "pidof", PKG]:
            return 0, "4242" if self.launched else ""
        if args[:2] == ["shell", "monkey"] and "--throttle" in args:
            self.ran = True
        if args[:2] == ["logcat", "-d"]:
            return 0, "logcat"
        return 0, ""

    # --- frida gia ---
    def popen(self, cmd, stdout=None, **kw):
        world = self
        self.frida_cmd = cmd
        self.log.append(("frida_start",))
        lines = ["HOOKED dalvik.system.DexClassLoader.$init x1", "VERSION 0.3", "READY"]
        lines += ["EVT " + json.dumps(dict(e, t=i)) for i, e in enumerate(self.hook_events)]
        stdout.write("\n".join(lines) + "\n")
        stdout.flush()

        class P:
            returncode = 0

            def poll(self):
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

    def run_main(self, world, *args):
        script = self.lab / "agent_script.json"
        if not script.exists():
            script.write_text(json.dumps(['{"action":"tap","target":0}'] * 3 + ['{"action":"done"}']),
                              encoding="utf-8")
        with mock.patch.object(rs, "sh", world.sh), \
                mock.patch.object(rs, "make_driver", world.driver), \
                mock.patch.object(rs.subprocess, "Popen", world.popen), \
                mock.patch.object(rs.time, "sleep", lambda s: None), \
                mock.patch.object(rs, "LAB", str(self.lab)), \
                mock.patch.object(rs, "RULES", str(RULES)), \
                mock.patch.object(rs, "DEVICE", DEV):
            with self.assertRaises(SystemExit) as cm:
                rs.main([str(self.apk), "--benign", "--duration", "30",
                         "--script", str(script)] + list(args))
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
        self.assertEqual(w.frida_cmd[w.frida_cmd.index("-t") + 1], "45")   # duration + 15 nhu v0.1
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
        self.assertEqual(w.frida_cmd[w.frida_cmd.index("-t") + 1], str(30 + rs.AGENT_FRIDA_MARGIN_S))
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

    def test_benign_flag_kept(self):
        self.assertEqual(self.g.RUNNER_FLAGS, ["--benign"])

    def test_parse_driver_and_duration(self):
        self.assertEqual(self.parse(["run", "60"]), (60, "monkey"))
        self.assertEqual(self.parse(ssh="~/lab/layer4_gate run 300 agent"), (300, "agent"))
        self.assertEqual(self.parse(ssh="run 600 scripted"), (600, "scripted"))
        for bad in ("run 9", "run 601", "run 60 shell", "run 60 agent x", "run 60 --benign",
                    "run 60 'agent;id'", "run abc"):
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
        self.assertIn("--benign", cmd)
        self.assertEqual(cmd[cmd.index("--driver") + 1], "agent")
        self.assertEqual(cmd[cmd.index("--duration") + 1], "300")
        # du cho: deadline agent + frida margin + phan con lai cua mot luot
        self.assertGreaterEqual(seen["timeout"], 300 + rs.AGENT_FRIDA_MARGIN_S + rs.COLLECT_BUDGET_S + 180)
        self.assertEqual(self.g.runner_timeout(60, "monkey"), 60 + self.g.RUNNER_EXTRA_S["monkey"])
        self.assertGreater(self.g.runner_timeout(60, "monkey"), 60 + 420)

    def test_drivers_match_runner(self):
        self.assertEqual(tuple(self.g.DRIVERS), rs.DRIVERS)


class HookVersionTests(unittest.TestCase):
    def test_hooks_js_version_and_new_loaders(self):
        js = (VM / "hooks.js").read_text(encoding="utf-8")
        self.assertIn("var HOOKS_VERSION = '0.3';", js)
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
