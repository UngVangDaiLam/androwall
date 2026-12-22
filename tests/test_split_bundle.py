"""Tang 4: cai goi tach (.apks/.xapk) bang adb install-multiple. Thiet bi gia, khong cai app that."""
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from scripts import layer4_batch
from tests import test_run_sample as base
from tests.test_run_sample import World, rs


def bundle(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


SPLITS = {"com.a.apk": b"PK\x03\x04 base", "config.x86_64.apk": b"PK\x03\x04 abi"}


class SplitBundleTests(unittest.TestCase):
    def setUp(self):
        self.base = base.RunSampleTests("run")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)

    def go(self, data, *args, world=None, **kw):
        self.base.apk.write_bytes(data)
        w = world or World()
        return self.base.run_main(w, *args, **kw)[0], w

    def installs(self, w):
        return [e[1:] for e in w.log if e[0] == "adb" and str(e[1]).startswith("install")]

    def test_goi_tach_cai_mot_lan_du_moi_split(self):
        data = bundle(dict(SPLITS, **{"manifest.json": "{}", "../../thoat.apk": b"PK\x03\x04 lang"}))
        sent = {}
        w = World()
        real = w.sh

        def sh(cmd, timeout=60):
            if "install-multiple" in cmd:
                sent.update({p: Path(p).read_bytes() for p in cmd if p.endswith(".apk")})
            return real(cmd, timeout)
        w.sh = sh
        rep, w = self.go(data, "--driver", "scripted", world=w)
        (cmd,) = self.installs(w)
        self.assertEqual(cmd[:2], ("install-multiple", "-r"))
        self.assertNotIn("-g", cmd)
        self.assertEqual(sorted(sent.values()), sorted([*SPLITS.values(), b"PK\x03\x04 lang"]))
        self.assertEqual(len({Path(p).parent for p in sent}), 1, "ten trong ZIP khong duoc quyet dinh duong dan")
        self.assertFalse(any(Path(p).exists() for p in sent), "phai don tep tam")
        self.assertEqual(rep["status"], "completed")
        self.assertEqual(rep["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual({f["name"]: f["sha256"] for f in rep["split_apks"]}["config.x86_64.apk"],
                         hashlib.sha256(SPLITS["config.x86_64.apk"]).hexdigest())

    def test_apk_thuong_van_dung_install(self):
        for data in (b"PK\x03\x04 fake apk", bundle({"AndroidManifest.xml": b"x", "assets/con.apk": b"PK"})):
            rep, w = self.go(data)
            self.assertEqual([c[0] for c in self.installs(w)], ["install"])
            self.assertIsNone(rep["split_apks"])

    def test_goi_khong_hop_le_bi_tu_choi_truoc_khi_cham_sandbox(self):
        rep, w = self.go(bundle({"toc.pb": b"x", "splits/base-master.apk": b"PK"}))
        self.assertEqual((rep["status"], rep["launch"]["state"]), ("install_failed", "INSTALL_FAILED"))
        self.assertEqual(self.installs(w), [])
        self.assertIsNone(rep["reset"], "chua cham sandbox thi khong can khoi phuc")
        for limit in ("MAX_SPLITS", "MAX_SPLIT_BYTES"):
            with mock.patch.object(rs, limit, 1):
                rep, w = self.go(bundle(SPLITS))
            self.assertEqual((rep["status"], self.installs(w)), ("install_failed", []), limit)

    def test_goi_hong_crc_bi_tu_choi(self):
        rep, w = self.go(bundle(SPLITS).replace(b"PK\x03\x04 abi", b"PK\x03\x04 abX", 1))
        self.assertEqual((rep["status"], self.installs(w)), ("install_failed", []))

    def test_xapk_co_obb_ghi_gioi_han(self):
        rep, _ = self.go(bundle(dict(SPLITS, **{"Android/obb/com.a/main.1.com.a.obb": b"x"})))
        self.assertTrue(any("OBB" in x for x in rep["limitations"]))

    def test_batch_nhan_goi_tach(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("a.apk", "b.apks", "c.xapk", "d.zip"):
                Path(d, n).write_bytes(b"PK\x03\x04")
            self.assertEqual([p.name for p in layer4_batch.find_apks(d, None)], ["a.apk", "b.apks", "c.xapk"])


if __name__ == "__main__":
    unittest.main()
