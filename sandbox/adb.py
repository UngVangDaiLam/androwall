"""Dieu khien thiet bi Android qua adb. Moi doi so phia thiet bi duoc shlex.quote.

`adb shell a b c` GHEP cac doi so thanh MOT dong lenh shell tren thiet bi, nen chuoi lay tu
app (ten tep, ten goi) phai quote, neu khong mau doc co the dat ten tep de chen lenh.
"""
import re
import shlex
import subprocess
import time

PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+")
FOCUS_LINE_RE = re.compile(r"^[ \t]*(mCurrentFocus|mFocusedApp)=(.*)$", re.M)
FOCUS_APP_RE = re.compile(r"Window\{\S+ u\d+ ([A-Za-z][A-Za-z0-9_.]*)/")
FOCUS_KINDS = (("Application Error: ", "crash_dialog"), ("Application Not Responding: ", "anr_dialog"),
               ("Splash Screen ", "starting"), ("PopupWindow:", "popup"))
TEXT_RE = re.compile(r"[A-Za-z0-9@._+-]{1,64}")   # chi gia tri gia do he thong sinh


# The two log lines let the scoring tool tell Monkey input from Agent input. `timeout` ends Monkey on the
# device even if the adb link is lost. Touches only: no keys, no drags that could open quick settings.
MONKEY_SH = """
log -t AWMonkey "round_start $1"
timeout -k 2 "$2" monkey -p "$3" --throttle "$4" --pct-touch 100 -s "$5" "$6" 2>&1
rc=$?
log -t AWMonkey "round_end $1"
exit $rc
"""


class AdbError(Exception):
    code = None


class AdbDriver:
    def __init__(self, serial, adb="adb", timeout=30, runner=subprocess.run, popen=subprocess.Popen):
        if not re.fullmatch(r"[A-Za-z0-9.:_-]{1,64}", serial or ""):
            raise ValueError("serial adb khong hop le")
        self.base, self.timeout, self.run, self.popen = [adb, "-s", serial], timeout, runner, popen

    def _adb(self, *args, binary=False, timeout=None):
        p = self.run([*self.base, *args], capture_output=True, timeout=timeout or self.timeout, check=False)
        if p.returncode != 0:
            err = AdbError("adb %s that bai (ma %s)" % (args[0], p.returncode))
            err.code = p.returncode
            raise err
        return p.stdout if binary else p.stdout.decode("utf-8", "replace")

    def shell(self, *argv, binary=False, timeout=None):
        """argv da tach san; tung phan duoc quote truoc khi ghep cho shell cua thiet bi."""
        return self._adb("shell", " ".join(shlex.quote(str(a)) for a in argv), binary=binary, timeout=timeout)

    def pull(self, remote, local, timeout=120):
        self._adb("pull", str(remote), str(local), timeout=timeout)

    # --- thao tac giao dien (agent/monkey) ---
    def dump_ui(self):
        # Exit codes separate dump failure from missing/empty XML. No old XML reuse.
        return self.shell("sh", "-c", """
f=/data/local/tmp/aw_ui_$$.xml
umask 077
rm -f "$f" || exit 40
trap 'rm -f "$f"' EXIT
uiautomator dump "$f" >/dev/null 2>&1 || exit 41
test -s "$f" || exit 42
cat "$f" || exit 43
""")

    def focus(self):
        """{package, kind, raw}. raw giu dong goc de chan doan: tieu de cua so do app dat, khong tin cay."""
        lines = FOCUS_LINE_RE.findall(self.shell("dumpsys", "window"))
        raw = re.sub(r"[^ -~]", "?", " | ".join("%s=%s" % (k, v.strip()[:130]) for k, v in lines[:4]))[:300]
        windows = [v.strip() for k, v in lines if k == "mCurrentFocus"]
        for value in windows:                       # nhieu man hinh: lay cua so app dau tien
            m = FOCUS_APP_RE.match(value)
            if m:
                return {"package": m.group(1), "kind": "app", "raw": raw}
        shown = [v for v in windows if v != "null"]
        kind = "other" if shown else "null" if windows else "missing"
        for value in shown:
            title = re.sub(r"^Window\{\S+ u\d+ ", "", value)
            kind = next((k for prefix, k in FOCUS_KINDS if title.startswith(prefix)), kind)
        return {"package": None, "kind": kind, "raw": raw}

    def foreground(self):
        return self.focus()["package"]

    def tap(self, x, y):
        self.shell("input", "tap", int(x), int(y))

    def text(self, value):
        if not TEXT_RE.fullmatch(value or ""):
            raise ValueError("chi nhap duoc gia tri gia an toan")
        self.shell("input", "text", value)

    def key(self, code):
        self.shell("input", "keyevent", int(code))

    def swipe(self, x1, y1, x2, y2, ms=300):
        self.shell("input", "swipe", int(x1), int(y1), int(x2), int(y2), int(ms))

    def launch(self, package):
        if not PACKAGE_RE.fullmatch(package or ""):
            raise ValueError("ten goi khong hop le")
        self.shell("monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1")

    def monkey(self, package, seed, events, throttle_ms, limit_s, number, watch):
        """One bounded round of touches. watch() is asked every second and once at the end; a reason stops the round.
        injected is None when Monkey was cut off: the count is unknown, not zero."""
        if not PACKAGE_RE.fullmatch(package or ""):
            raise ValueError("ten goi khong hop le")
        args = ("sh", "-c", MONKEY_SH, "sh", number, limit_s, package, throttle_ms, seed, events)
        proc = self.popen([*self.base, "shell", " ".join(shlex.quote(str(a)) for a in args)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        stopped, end = None, time.monotonic() + limit_s + 5
        while True:
            try:
                raw = proc.communicate(timeout=5 if stopped else 1)[0]
                break
            except subprocess.TimeoutExpired:
                if stopped:                    # killed on the device, yet the command did not end
                    proc.kill()
                    proc.communicate()
                    raise AdbError("monkey khong dung") from None
                stopped = watch() or ("time_limit" if time.monotonic() > end else None)
                if stopped:
                    try:
                        self.shell("pkill", "-9", "-f", "com[.]android[.]commands[.]monkey")
                    except AdbError:           # already gone
                        pass
        out, rc = raw.decode("utf-8", "replace"), proc.returncode
        crashed, anr = "// CRASH" in out, "// NOT RESPONDING" in out
        if not stopped and rc in (124, 137, 143):
            stopped = "time_limit"
        if rc and not (stopped or crashed or anr):
            err = AdbError("monkey that bai (ma %s)" % rc)
            err.code = rc
            raise err
        m = re.search(r"Events injected:\s*(\d+)", out)
        why = watch()
        return {"exit": rc, "injected": int(m.group(1)) if m else None, "crashed": crashed, "anr": anr,
                "stopped": why if why and stopped in (None, "time_limit") else stopped}
