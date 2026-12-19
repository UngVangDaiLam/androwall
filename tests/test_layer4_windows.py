"""E6: bo ket noi Tang 4 phai nap duoc tren may khong co fcntl (web chay tren Windows).

Moi test chay mot tien trinh Python rieng, dat sys.modules['fcntl'] = None de mo phong
Windows ca khi test chay tren Linux.
"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NO_FCNTL = "import sys; sys.modules['fcntl'] = None; sys.path.insert(0, %r); " % ROOT


def run(code, env=None):
    return subprocess.run([sys.executable, "-X", "utf8", "-c", NO_FCNTL + code], capture_output=True,
                          text=True, timeout=60, env=dict(os.environ, **(env or {})))


class ConnectorWithoutFcntl(unittest.TestCase):
    def test_import_and_budget_work(self):
        p = run("from web.layer4_connector import budget_s; "
                "print(budget_s({'LAYER4_DURATION': '90', 'LAYER4_DRIVER': 'hybrid'}))")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), "1750")

    def test_jobs_start_with_command_set(self):
        p = run("from web.layer4_jobs import Layer4Jobs; import tempfile; "
                "j = Layer4Jobs('[\"python\", \"x.py\"]', {}, store_dir=tempfile.mkdtemp()); print(j.timeout)",
                {"LAYER4_DURATION": "90", "LAYER4_DRIVER": "hybrid"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip().splitlines()[-1], "1810")

    def test_background_reset_refused_before_any_run(self):
        d = tempfile.mkdtemp()
        files = [os.path.join(d, n) for n in ("key", "known_hosts", "a.apk")]
        for f in files:
            open(f, "w").close()
        p = run("from web import layer4_connector as c; c.main([%r, 'a' * 64])" % files[2],
                {"LAYER4_SSH_KEY": files[0], "LAYER4_SSH_KNOWN_HOSTS": files[1],
                 "LAYER4_SSH_TARGET": "cherry@10.0.0.1", "LAYER4_AUTO_RESET": "1",
                 "LAYER4_RESET_IN_BACKGROUND": "1"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("LAYER4_RESET_IN_BACKGROUND", p.stderr)
        self.assertEqual(p.stdout, "")


if __name__ == "__main__":
    unittest.main()
