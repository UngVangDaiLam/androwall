import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from scripts import layer4_batch


class BatchDriverTest(unittest.TestCase):
    def plan(self, drivers):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.apk").write_bytes(b"PK\x03\x04 khong phai apk that")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                layer4_batch.main(["--apk-dir", d, "--drivers", drivers, "--frida", "on",
                                   "--duration", "90", "--out", str(Path(d, "out"))])
            return out.getvalue()

    def test_hybrid_la_driver_chinh_thuc_duoc_nhan(self):
        self.assertIn("hybrid", self.plan("hybrid"))

    def test_mac_dinh_khong_doi(self):
        self.assertNotIn("hybrid", self.plan(",".join(layer4_batch.DRIVERS)))


if __name__ == "__main__":
    unittest.main()
