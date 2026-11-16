"""Dieu khien thiet bi Android qua adb. Moi doi so phia thiet bi duoc shlex.quote.

`adb shell a b c` GHEP cac doi so thanh MOT dong lenh shell tren thiet bi, nen chuoi lay tu
app (ten tep, ten goi) phai quote, neu khong mau doc co the dat ten tep de chen lenh.
"""
import re
import shlex
import subprocess

PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+")
TEXT_RE = re.compile(r"[A-Za-z0-9@._+-]{1,64}")   # chi gia tri gia do he thong sinh


class AdbError(Exception):
    pass


class AdbDriver:
    def __init__(self, serial, adb="adb", timeout=30, runner=subprocess.run):
        if not re.fullmatch(r"[A-Za-z0-9.:_-]{1,64}", serial or ""):
            raise ValueError("serial adb khong hop le")
        self.base, self.timeout, self.run = [adb, "-s", serial], timeout, runner

    def _adb(self, *args, binary=False, timeout=None):
        p = self.run([*self.base, *args], capture_output=True, timeout=timeout or self.timeout, check=False)
        if p.returncode != 0:
            raise AdbError("adb %s that bai (ma %s)" % (args[0], p.returncode))
        return p.stdout if binary else p.stdout.decode("utf-8", "replace")

    def shell(self, *argv, binary=False, timeout=None):
        """argv da tach san; tung phan duoc quote truoc khi ghep cho shell cua thiet bi."""
        return self._adb("shell", " ".join(shlex.quote(str(a)) for a in argv), binary=binary, timeout=timeout)

    def pull(self, remote, local, timeout=120):
        self._adb("pull", str(remote), str(local), timeout=timeout)

    # --- thao tac giao dien (agent/monkey) ---
    def dump_ui(self):
        return self.shell("sh", "-c", "uiautomator dump /sdcard/.aw_ui.xml >/dev/null 2>&1 && "
                                      "cat /sdcard/.aw_ui.xml && rm -f /sdcard/.aw_ui.xml")

    def foreground(self):
        out = self.shell("dumpsys", "window")
        m = re.search(r"mCurrentFocus=.*?\s([A-Za-z0-9_.]+)/", out)
        return m.group(1) if m else None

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
