r"""Tang 4 v0.6: vong doi khoi chay, moc Frida, tinh trang tung nguon thu (run_sample.py).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_run_sample_lifecycle
Thiet bi, Frida va dong ho deu la ban gia (World trong test_run_sample): khong cho that.
"""
import types
import unittest
from unittest import mock

from tests import test_run_sample as base
from tests.test_run_sample import PKG, TCP_LINES, World, rs

START = ("12-16 20:39:15.618   600   620 I ActivityManager: Start proc 4242:%s/u0a123 for "
         "pre-top-activity {%s/%s.Main}\n" % (PKG, PKG, PKG))
JAVA_CRASH = ("12-16 20:39:16.994  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main\n"
              "12-16 20:39:16.994  4242  4242 E AndroidRuntime: java.lang.IllegalStateException: hong\n"
              "12-16 20:39:16.994  4242  4242 E AndroidRuntime: \tat com.evil.bank.Main.onCreate(Main.java:9)\n")
ALL_HOOKS = ["HOOKED %s x1" % m for ms in rs.REQUIRED_HOOKS.values() for m in ms] \
    if hasattr(rs, "REQUIRED_HOOKS") else []
MARKS = ["MARK SCRIPT_LOADED run=<RUN> t=1700000001000",
         "MARK JAVA_READY run=<RUN> t=1700000002000 expected=%d" % len(ALL_HOOKS)]
GOOD_FRIDA = MARKS + ALL_HOOKS + ["MARK HOOKS_DONE run=<RUN> t=1700000002500", "VERSION 0.5", "READY"]


class Base(unittest.TestCase):
    def setUp(self):
        self.base = base.RunSampleTests("run")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)

    def go(self, w, *args, **kw):
        return self.base.run_main(w, *args, **kw)[0]


class ReviewWorld(World):
    """Android hien man hinh duyet quyen truoc khi tao tien trinh cua app target SDK <= 22."""
    PC = "com.android.permissioncontroller"

    def __init__(self, button="continue_button", works=True, dump_fails=0):
        super().__init__(launched=False)
        self.button, self.works, self.dump_fails, self.open = button, works, dump_fails, True

    def sh(self, cmd, timeout=60):
        if cmd[3:] == ["shell", "dumpsys window"]:
            window = "%s/%s.permission.ui.ReviewPermissionsActivity" % (self.PC, self.PC) \
                if self.open and self.requested is not None else "com.android.launcher3/.Launcher"
            return 0, "  mCurrentFocus=Window{81ce508 u0 %s}\n" % window
        return super().sh(cmd, timeout)

    def driver(self):
        world, dev = self, super().driver()
        dump, tap = dev.dump_ui, dev.tap

        def dump_ui():
            if world.launched or not world.open:
                return dump()
            if world.dump_fails:
                world.dump_fails -= 1
                raise OSError("adb loi")
            row = '<node text="%s" resource-id="%s:id/%s" class="android.widget.Button" package="%s" ' \
                  'clickable="true" enabled="true" bounds="[%d,0][%d,100]"/>'
            return "<?xml version='1.0'?><hierarchy>%s%s</hierarchy>" % (
                row % ("Cancel", world.PC, "cancel_button", world.PC, 0, 100),
                row % ("Continue", world.PC, world.button, world.PC, 200, 300))

        def do_tap(x, y):
            tap(x, y)
            if world.open and world.works and (x, y) == (250, 50):
                world.open, world.launched = False, True
        dev.dump_ui, dev.tap = dump_ui, do_tap
        return dev


class PermissionReviewTests(Base):
    def taps(self, w):
        return [e for e in w.log if e == ("tap", 250, 50)]

    def test_continue_is_tapped_once_and_the_app_runs(self):
        w = ReviewWorld(dump_fails=1)                 # lan doc man hinh dau loi: thu lai
        rep = self.go(w, "--driver", "scripted")
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("completed", "STARTED"))
        self.assertEqual(len(self.taps(w)), 1)
        self.assertIsNotNone(rep["launch"]["permission_review"]["tapped_s"])
        self.assertTrue(any("permission review" in x for x in rep["limitations"]))
        install = next(e for e in w.log if e[:2] == ("adb", "install"))
        self.assertNotIn("-g", install)

    def test_stuck_review_is_not_called_evasion(self):
        for kw, taps in (({"works": False}, 1), ({"button": "other"}, 0), ({"dump_fails": 99}, 0)):
            w = ReviewWorld(**kw)
            rep = self.go(w, "--driver", "scripted")
            self.assertEqual((rep["status"], rep["launch"]["state"]), ("not_launched", "PERMISSION_REVIEW"), kw)
            self.assertEqual(len(self.taps(w)), taps, kw)
            self.assertFalse(rep["anti_analysis"]["suspected"], kw)
            self.assertLess(rep["launch"]["waited_s"], 45)

    def test_other_windows_are_never_tapped(self):
        w = ReviewWorld()
        w.PC = "com.evil.permissioncontroller"
        rep = self.go(w, "--driver", "scripted")
        self.assertEqual(rep["launch"]["state"], "LAUNCH_TIMEOUT")
        self.assertIsNone(rep["launch"]["permission_review"])
        self.assertEqual(self.taps(w), [])
        self.assertTrue(rep["anti_analysis"]["suspected"])


class LaunchTests(Base):
    def test_start_at_second_8_is_started(self):
        w = World()
        w.launch_at = 8
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("completed", "STARTED"))
        self.assertTrue(8 <= rep["launch"]["started_s"] < 10)
        self.assertEqual(rep["launch"]["wait_s"], 15)

    def test_wait_is_configurable_and_capped(self):
        w = World()
        w.launch_at = 18
        self.assertEqual(self.go(w)["launch"]["state"], "LAUNCH_TIMEOUT")
        w = World()
        w.launch_at = 18
        rep = self.go(w, env={"L4_LAUNCH_WAIT_S": "20"})
        self.assertEqual(rep["launch"]["state"], "STARTED")
        for raw, want in (("99", 20), ("0", 1), ("abc", 15), ("", 15)):
            with mock.patch.dict(rs.os.environ, {"L4_LAUNCH_WAIT_S": raw}):
                self.assertEqual(rs.launch_wait_s(), want)

    def test_timeout_needs_a_working_observer(self):
        rep = self.go(World(launched=False))
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("not_launched", "LAUNCH_TIMEOUT"))
        self.assertGreaterEqual(rep["launch"]["waited_s"], 15)
        for attr in ("adb_lost", "log_lost"):
            w = World(launched=False)
            setattr(w, attr, True)
            rep = self.go(w)
            self.assertEqual(rep["launch"]["state"], "OBSERVATION_UNKNOWN", attr)
            self.assertTrue(rep["launch"]["reason"])

    def test_no_launcher_only_when_the_query_worked(self):
        w = World()
        w.launcher_out = "No activities found\n"
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("not_launched", "NO_LAUNCHER"))
        self.assertIsNone(w.requested, "khong duoc gui yeu cau mo")
        self.assertIsNone(w.frida_cmd, "khong can Frida")
        self.assertEqual(rep["frida"]["state"], "NOT_ATTEMPTED")
        self.assertFalse(rep["anti_analysis"]["suspected"])
        self.assertIsNotNone(w.index(lambda e: e[:2] == ("adb", "uninstall")))
        for out, want in (("", "unknown"), ("Unknown command: query-activities", "unknown"),
                          ("1 activities found:\n  Activity #0:\n    %s/.AliasMain\n" % PKG, "found")):
            w = World()
            w.launcher_out = out
            rep = self.go(w)
            self.assertEqual((rep["launch"]["launcher"]["state"], rep["launch"]["state"]), (want, "STARTED"))

    def test_rejected_request_keeps_the_error(self):
        w = World(launched=False)
        w.launch_out = (252, "** No activities found to run, monkey aborted.")
        rep = self.go(w)
        self.assertEqual(rep["launch"]["state"], "LAUNCH_REJECTED")
        self.assertIn("No activities found to run", rep["launch"]["request"]["out"])
        self.assertLess(rep["launch"]["waited_s"], 5)

    def test_install_failure_and_missing_split(self):
        w = World(install_ok=False)
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("install_failed", "INSTALL_FAILED"))
        self.assertEqual(rep["coverage"], "none")
        w = World(install_ok=False)
        real = w.sh
        w.sh = lambda cmd, timeout=60: ((1, "Failure [INSTALL_FAILED_MISSING_SPLIT: Missing split]")
                                        if "install" in cmd else real(cmd, timeout))
        self.assertEqual(self.go(w)["launch"]["state"], "MISSING_SPLIT")
        self.assertIsNone(w.requested)

    def test_crash_at_second_2_before_ready(self):
        w = World()
        w.die_at = 2
        w.logcat_out = lambda: START + (JAVA_CRASH if w.elapsed() >= 2 else "")
        w.frida_lines = MARKS[:1]
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("crashed_early", "CRASHED_JAVA"))
        self.assertIn("IllegalStateException", rep["crash"])
        self.assertEqual(rep["frida"]["state"], "JAVA_NOT_READY")          # trang thai phu, van giu
        self.assertEqual(rep["coverage"], "partial")

    def test_short_lived_process_is_found_in_the_log(self):
        for tail, want in (("", "PROCESS_EXITED"), (JAVA_CRASH, "CRASHED_JAVA"),
                           ("12-16 20:39:16.994  4242  4250 F libc    : Fatal signal 11 (SIGSEGV)\n",
                            "CRASHED_NATIVE")):
            w = World(launched=False)
            w.logcat_out = START + tail
            rep = self.go(w)
            self.assertEqual((rep["status"], rep["launch"]["state"]), ("crashed_early", want))

    def test_start_proc_of_another_uid_is_ignored(self):
        w = World(launched=False)
        w.logcat_out = START.replace("/u0a123", "/u0a999")
        self.assertEqual(self.go(w)["launch"]["state"], "LAUNCH_TIMEOUT")

    def test_crash_after_start_is_still_recorded(self):
        w = World()
        w.frida_lines = GOOD_FRIDA
        w.logcat_out = lambda: START + (JAVA_CRASH if w.ran else "")
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("completed", "STARTED"))
        self.assertIn("IllegalStateException", rep["launch"]["later_crash"])

    def test_launch_record_is_made_before_the_request(self):
        rep = self.go(World())
        self.assertRegex(rep["run_id"], r"^[0-9a-f]{16}$")
        self.assertEqual(rep["launch"]["request"]["device_s"], 1700000000)


class ExecutionTests(Base):
    """Co tien trinh khong co nghia la ma cua app da chay."""

    def silent(self, **kw):
        w = World(**kw)
        w.frida_lines, w.life_out = GOOD_FRIDA, None
        return w

    def test_live_process_without_evidence_is_not_a_successful_run(self):
        for args in ((), ("--no-frida",)):
            rep = self.go(self.silent(), *args)
            self.assertEqual((rep["status"], rep["dynamic_available"], rep["coverage"]),
                             ("execution_unconfirmed", 0, "none"), args)
            self.assertEqual((rep["launch"]["state"], rep["launch"]["execution"], rep["launch"]["evidence"]),
                             ("STARTED", "unconfirmed", []))
            self.assertEqual(rep["sources"]["process"]["status"], "ok")      # van giu du lieu da thu

    def test_process_held_by_a_broken_frida_is_unconfirmed(self):
        w = self.silent()
        w.frida_lines = MARKS[:1]
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["execution"], rep["coverage"]),
                         ("hooks_failed", "unconfirmed", "none"))

    def test_each_kind_of_evidence_confirms(self):
        shown = "12-16 20:39:17.1   600   620 I ActivityTaskManager: Displayed %s/.Main: +1s\n" % PKG
        cases = {"activity_callback": {"life_out": base.LIFE}, "window_displayed": {"life_out": shown},
                 "api_event": {"frida_lines": GOOD_FRIDA + ['EVT {"t":1,"capability":"c","api":"a","detail":""}']},
                 "network": {"net_lines": base.TCP_LINES},
                 "app_code_in_crash": {"logcat_out": lambda: START + JAVA_CRASH}}
        for name, attrs in cases.items():
            w = self.silent()
            for k, v in attrs.items():
                setattr(w, k, v)
            rep = self.go(w)
            self.assertEqual((rep["launch"]["evidence"], rep["launch"]["execution"], rep["status"]),
                             ([name], "confirmed", "completed"))
        p = "/data/data/%s/files/p.dex" % PKG
        self.assertEqual(self.go(self.silent(drop_files={p: base.SMS_DEX}))["launch"]["evidence"], ["dropped_file"])

    def test_lines_of_other_processes_are_not_evidence(self):
        w = self.silent()
        w.life_out = (base.LIFE.replace("4242", "9999")
                      + "12-16 20:39:17.1 600 620 I ActivityTaskManager: Displayed com.evil.bankx/.Main: +1s\n")
        self.assertEqual(self.go(w)["launch"]["execution"], "unconfirmed")

    def test_files_in_shared_folders_are_not_evidence(self):
        # app khac / he thong cung ghi duoc vao day; tep van duoc quet YARA
        for p in ("/sdcard/Download/x.dex", "/data/local/tmp/x.dex", "/sdcard/Android/data/%s/x.dex" % PKG):
            rep = self.go(self.silent(drop_files={p: base.SMS_DEX}))
            self.assertEqual([f["path"] for f in rep["dropped_files"]], [p])
            self.assertEqual((rep["launch"]["evidence"], rep["status"]), ([], "execution_unconfirmed"), p)

    def test_sockets_of_a_shared_uid_are_not_attributed(self):
        for uid_out, why in (("package:%s uid:10123\npackage:com.other.app uid:10123\n" % PKG, "shared"),
                             ("package:%s uid:10123,1010123\npackage:com.other.app uid:1010124,10123\n" % PKG, "shared"),
                             ("Error: Unknown option: -U\n", "unknown")):
            w = self.silent(drop_files={"/data/data/%s/files/p.dex" % PKG: base.SMS_DEX})
            w.net_lines, w.uid_out = TCP_LINES, uid_out
            rep = self.go(w)
            self.assertEqual((rep["launch"]["evidence"], rep["status"]), ([], "execution_unconfirmed"), why)
            self.assertEqual(rep["observed"]["net_endpoints"], [])
            self.assertEqual([e["ip"] for e in rep["observed"]["net_unattributed"]], ["93.184.216.34"])
            self.assertEqual(rep["sources"]["network"]["status"], "partial")
            self.assertIn(why, rep["sources"]["network"]["error"])

    def test_own_uid_is_attributed(self):
        w = self.silent()
        w.net_lines = TCP_LINES
        rep = self.go(w)
        self.assertEqual((len(rep["observed"]["net_endpoints"]), rep["observed"]["net_unattributed"],
                          rep["sources"]["network"]["status"]), (1, [], "ok"))

    def test_network_without_a_process_of_the_app_is_not_evidence(self):
        self.assertEqual(rs.execution_evidence([], "", set(), PKG, {"net_endpoints": [{}]}, [], []), [])

    def test_pid_taken_over_by_another_app_is_not_evidence(self):
        w = self.silent()
        w.life_out = base.LIFE
        w.logcat_out = START + START.replace("4242:" + PKG + "/u0a123", "4242:com.android.settings/1000")
        rep = self.go(w)
        self.assertEqual((rep["launch"]["evidence"], rep["status"]), ([], "execution_unconfirmed"))

    def test_window_line_of_blissos_is_in_the_main_buffer(self):
        # do tren VM 113 (Android 13) 17/12: khong co wm_on_*_called, "Displayed" chi nam o main
        w = self.silent()
        w.main_out = ("12-14 22:16:26.825  1269  1284 I ActivityTaskManager: Displayed %s/.Main: +1s209ms\n" % PKG)
        rep = self.go(w)
        self.assertEqual((rep["launch"]["evidence"], rep["status"]), (["window_displayed"], "completed"))

    def test_activity_log_is_read_from_the_start_of_this_run(self):
        w = self.silent()
        self.go(w)
        reads = [e[2] for e in w.log if e[:2] == ("adb", "shell") and "_called" in e[2]]
        self.assertTrue(reads)
        self.assertTrue(all("-T 1700000000.000 " in r for r in reads), reads[:1])

    def test_crash_before_any_app_code_is_unconfirmed(self):
        w = self.silent(launched=False)
        w.logcat_out = START + ("12-16 20:39:16.9 4242 4242 E AndroidRuntime: FATAL EXCEPTION: main\n"
                                "12-16 20:39:16.9 4242 4242 E AndroidRuntime: java.lang.ClassNotFoundException: x.App\n"
                                "12-16 20:39:16.9 4242 4242 E AndroidRuntime: \tat android.app.LoadedApk.makeApplication(L.java:1)\n")
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["launch"]["state"], rep["launch"]["execution"], rep["coverage"]),
                         ("crashed_early", "CRASHED_JAVA", "unconfirmed", "none"))


class FridaProcessTests(Base):
    """He dieu hanh khong mo duoc Frida, va cac loi subprocess lien quan."""

    def test_os_cannot_start_frida(self):
        for exc in (FileNotFoundError(2, "No such file", "/home/cherry/lab-venv/bin/frida"),
                    PermissionError(13, "Permission denied"), OSError(8, "Exec format error"),
                    OSError(12, "Cannot allocate memory")):
            w = World()
            w.popen_error = exc
            rep = self.go(w)
            name = type(exc).__name__
            self.assertEqual((rep["status"], rep["hooks_ready"], rep["frida"]["state"]),
                             ("hooks_failed", False, "TOOL_ERROR"), name)
            self.assertIn(name, rep["frida"]["error"])
            self.assertIsNone(rep["frida"]["exit_code"])
            self.assertNotIn("cherry", str(rep["frida"]))
            # cac nguon khac van chay, app van duoc go
            self.assertEqual((rep["sources"]["api"]["status"], rep["sources"]["api"]["events"]), ("error", None))
            for src in ("process", "network", "log", "files"):
                self.assertEqual(rep["sources"][src]["status"], "ok", src)
            self.assertEqual((rep["launch"]["execution"], rep["coverage"]), ("confirmed", "partial"))
            self.assertIsNotNone(w.index(lambda e: e[:2] == ("adb", "uninstall")))
            self.assertIsNone(w.index(lambda e: e[0] in ("frida_sigint", "frida_kill")))

    def test_frida_that_cannot_start_is_not_evasion(self):
        w = World()
        w.popen_error = FileNotFoundError()
        self.assertFalse(self.go(w)["anti_analysis"]["suspected"])

    def test_frida_quits_at_once_with_an_error_code(self):
        w = World()
        w.frida_lines, w.frida_code = ["Failed to connect to remote frida-server: connection refused"], 1
        rep = self.go(w)
        self.assertEqual((rep["frida"]["state"], rep["frida"]["exit_code"]), ("TOOL_ERROR", 1))

    def proc(self, **kw):
        p = mock.Mock(**{"poll.return_value": None})
        p.configure_mock(**kw)
        return p

    def test_stop_frida(self):
        p = self.proc(**{"poll.return_value": 1})
        self.assertTrue(rs.stop_frida(p))
        p.send_signal.assert_not_called()
        p = self.proc(**{"send_signal.side_effect": ProcessLookupError()})    # chet giua poll va signal
        self.assertTrue(rs.stop_frida(p))
        p = self.proc(**{"wait.side_effect": [rs.subprocess.TimeoutExpired("frida", 10), 0]})
        self.assertFalse(rs.stop_frida(p))
        p.kill.assert_called_once()

    def test_frida_killed_is_noted(self):
        with mock.patch.object(rs, "stop_frida", return_value=False):
            rep = self.go(World())
        self.assertTrue([n for n in rep["limitations"] if "killed" in n])

    def test_sh_never_raises(self):
        with mock.patch.object(rs.subprocess, "run", side_effect=rs.subprocess.TimeoutExpired("adb", 1)):
            self.assertEqual(rs.sh(["adb"]), (124, ""))
        for exc in (FileNotFoundError(2, "x"), PermissionError(13, "x")):
            with mock.patch.object(rs.subprocess, "run", side_effect=exc):
                rc, out = rs.sh(["adb"])
            self.assertEqual(rc, 127)
            self.assertIn(type(exc).__name__, out)


class FridaTests(Base):
    def frida(self, lines, **kw):
        w = World(**kw)
        w.frida_lines = lines
        return self.go(w)

    def test_full_run(self):
        rep = self.frida(GOOD_FRIDA)
        fr = rep["frida"]
        self.assertEqual((rep["status"], fr["state"], rep["coverage"]), ("completed", "READY", "full"))
        self.assertEqual((fr["milestones"]["script_loaded_s"], fr["milestones"]["java_ready_s"],
                          fr["milestones"]["ready_s"]), (1.0, 2.0, 2.5))
        self.assertEqual((fr["hooks"]["expected"], fr["hooks"]["ok"], fr["hooks"]["failed"]),
                         (len(ALL_HOOKS), len(ALL_HOOKS), 0))
        self.assertEqual(fr["exit_code"], 0)

    def test_script_loaded_but_java_never_ready(self):
        rep = self.frida(MARKS[:1])
        fr = rep["frida"]
        self.assertEqual((rep["status"], fr["state"], fr["last"]),
                         ("hooks_failed", "JAVA_NOT_READY", "script_loaded"))
        self.assertIsNone(fr["milestones"]["java_ready_s"])
        self.assertGreater(fr["waited_s"], 0)
        self.assertNotIn("attach", (fr["error"] or "").lower())

    def test_error_kinds(self):
        for lines, want in (
                (["Failed to attach: unable to access process with pid 4242"], "ATTACH_FAILED"),
                (["Failed to connect to remote frida-server: connection refused"], "TOOL_ERROR"),
                (["Failed to load script: SyntaxError: unexpected token"], "SCRIPT_ERROR"),
                (MARKS[:1] + ["MARK JAVA_ERROR run=<RUN> t=1700000002000", "Error: Java API not available"],
                 "JAVA_ERROR"),
                (MARKS, "HOOKS_INCOMPLETE"),
                ([], "UNKNOWN")):
            fr = self.frida(lines)["frida"]
            self.assertEqual(fr["state"], want, lines)
        self.assertEqual(fr["milestones"]["script_loaded_s"], None)

    def test_ready_needs_every_hook_and_every_milestone(self):
        # E1: READY chi khi du hook da khai bao (30/30 tren VM), khong SKIP, du 3 moc
        skip = ["SKIP x.Y.z (Error: no class)"]
        no_java = [l for l in GOOD_FRIDA if "JAVA_READY" not in l]
        no_expected = [l.replace(" expected=%d" % len(ALL_HOOKS), "") for l in GOOD_FRIDA]
        dup = GOOD_FRIDA[:2] + ALL_HOOKS[:1] * len(ALL_HOOKS) + GOOD_FRIDA[2 + len(ALL_HOOKS):]
        for lines in (GOOD_FRIDA + skip, no_java, no_expected, dup):
            self.assertEqual(self.frida(lines)["frida"]["state"], "HOOKS_INCOMPLETE")

    def test_java_error_wins_over_ready(self):
        lines = GOOD_FRIDA + ["MARK JAVA_ERROR run=<RUN> t=1700000003000"]
        self.assertEqual(self.frida(lines)["frida"]["state"], "JAVA_ERROR")

    def test_script_load_timeout(self):
        fr = self.frida(["Failed to load script: timeout was reached"])["frida"]
        self.assertEqual(fr["state"], "SCRIPT_LOAD_TIMEOUT")

    def test_ready_inside_an_error_or_from_another_run_is_not_success(self):
        rep = self.frida(["Error: expected READY but failed", "MARK SCRIPT_LOADED run=khac t=1"])
        self.assertFalse(rep["hooks_ready"])
        self.assertIsNone(rep["frida"]["milestones"]["script_loaded_s"])
        self.assertEqual(rep["status"], "hooks_failed")

    def test_missing_required_group_is_partial_and_keeps_events(self):
        lines = MARKS + [h for h in ALL_HOOKS if "SmsManager" not in h] + [
            "SKIP android.telephony.SmsManager.sendTextMessage (Error: x)", "READY",
            'EVT {"t":1,"capability":"shell_exec","api":"a","detail":"id"}']
        rep = self.frida(lines)
        self.assertEqual(rep["frida"]["hooks"]["missing_required"], ["sms"])
        self.assertEqual((rep["frida"]["state"], rep["coverage"], rep["event_count"]),
                         ("HOOKS_INCOMPLETE", "partial", 1))

    def test_no_process_means_attach_not_attempted(self):
        rep = self.frida([], launched=False)
        self.assertEqual(rep["frida"]["state"], "NOT_ATTEMPTED")

    def test_mark_is_planted_before_frida_starts(self):
        w = World()
        w.frida_lines = GOOD_FRIDA
        rep = self.go(w)
        self.assertEqual((rep["status"], rep["frida"]["state"]), ("completed", "READY"))
        self.assertTrue(w.frida_marked)
        self.assertLess(w.index(lambda e: e == ("frida_mark_set",)), w.index(lambda e: e == ("frida_start",)))

    def installed(self, w):
        return w.index(lambda e: e[:2] == ("adb", "install")) is not None

    def test_frida_already_used_without_rollback_is_refused_before_install(self):
        # Buoc D: Frida 17.26.2 chi chay duoc phien dau sau rollback. E: khong tu bo Frida ma chay tiep.
        w = World()
        w.frida_marked = True
        rep, _, code = self.base.run_main(w)
        self.assertEqual(code, 1)
        self.assertFalse(self.installed(w))
        self.assertIsNone(w.index(lambda e: e == ("frida_start",)))
        self.assertEqual((rep["status"], rep["frida_mode"], rep["frida"]["state"]),
                         ("awaiting_reset", "on", "DEVICE_NOT_RESET"))
        self.assertTrue(any("rollback" in x for x in rep["limitations"]))

    def test_unknown_sample_refused_on_used_device_even_without_frida(self):
        w = World(egress="blocked")
        w.frida_marked = True
        rep, _, _ = self.base.run_main(w, "--no-frida", benign=False, env=base.UNKNOWN_ENV)
        self.assertEqual(rep["status"], "awaiting_reset")
        self.assertFalse(self.installed(w))

    def test_benign_run_without_frida_is_allowed_on_used_device(self):
        w = World()
        w.frida_marked = True
        rep = self.go(w, "--no-frida")
        self.assertEqual((rep["status"], rep["frida_mode"]), ("completed", "off"))

    def test_unreadable_mark_is_not_taken_as_clean(self):
        w = World()
        w.frida_mark_unreadable = True
        rep = self.go(w)
        self.assertEqual(rep["status"], "device_unavailable")
        self.assertFalse(self.installed(w))

    def test_server_stop_does_not_kill_its_own_shell(self):
        w = World()
        self.go(w, "--no-frida")
        kills = [e[1] for e in w.log if e[0] == "frida_server_kill"]
        self.assertTrue(kills)
        for cmd in kills:
            self.assertNotIn("pkill", cmd)      # pkill -f khop ca dong lenh cua chinh sh
            self.assertNotIn("killall", cmd)

    def test_error_text_is_redacted(self):
        out = rs.redact("Failed /home/cherry/lab/x token=abc123 a@b.com http://u:p@h/x?k=1")
        for secret in ("cherry", "abc123", "a@b.com", "u:p", "k=1"):
            self.assertNotIn(secret, out)


class SourceTests(Base):
    def test_zero_is_not_null(self):
        w = World()
        w.frida_lines = GOOD_FRIDA
        src = self.go(w)["sources"]
        self.assertEqual((src["network"]["status"], src["network"]["events"]), ("ok", 0))
        self.assertEqual((src["files"]["status"], src["files"]["events"]), ("ok", 0))
        self.assertEqual((src["api"]["status"], src["api"]["events"]), ("ok", 0))

    def test_one_broken_source_does_not_hide_the_others(self):
        w = World(snapshot_fails=True)
        w.frida_lines = MARKS[:1]
        w.net_lines = TCP_LINES
        real = w.sh

        def sh(cmd, timeout=60):
            if len(cmd) > 4 and "stat -c %u /data/data/" in cmd[4]:
                return 1, "stat: loi"
            return real(cmd, timeout)
        w.sh = sh
        rep = self.go(w)
        src = rep["sources"]
        for name in ("network", "files", "api"):
            self.assertEqual((src[name]["status"], src[name]["events"]), ("error", None), name)
            self.assertTrue(src[name]["error"], name)
        self.assertEqual(src["process"]["status"], "ok")
        self.assertEqual(src["log"]["status"], "ok")
        self.assertEqual((rep["status"], rep["coverage"]), ("hooks_failed", "partial"))

    def test_observer_does_not_count_a_dead_adb_as_a_dead_app(self):
        obs = rs.Observer(PKG, 10123)
        obs.t0 = 0
        with mock.patch.object(rs, "sh", lambda *a, **k: (1, "error: device offline")):
            obs.sample()
        s = obs.summary()
        self.assertEqual((s["samples"], s["errors"], s["first_gone_s"]), (0, 1, None))

    def test_not_started_is_none_and_no_frida_is_partial(self):
        self.assertEqual(self.go(World(launched=False))["coverage"], "none")
        rep = self.go(World(), "--no-frida")
        self.assertEqual((rep["frida"]["state"], rep["sources"]["api"]["status"], rep["coverage"]),
                         ("NOT_USED", "not_run", "partial"))


class GateEnvTests(unittest.TestCase):
    def test_gate_passes_the_wait_setting(self):
        fake = types.ModuleType("fcntl")
        with mock.patch.dict(base.sys.modules, {"fcntl": fake}):
            g = base.load("aw_layer4_gate_wait", base.VM / "layer4_gate")
        self.assertIn("L4_LAUNCH_WAIT_S", g.ENV_KEYS)


if __name__ == "__main__":
    unittest.main()
