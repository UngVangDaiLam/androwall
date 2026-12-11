import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from web.scan_cache import ScanCache, cacheable, default_fingerprint  # noqa: E402
import tempfile  # noqa: E402


class ScanCacheTests(unittest.TestCase):
    def setUp(self):
        self.fp = [1]
        self.c = ScanCache(max_items=2, fingerprint_fn=lambda: self.fp[0])

    def test_luu_va_tra_ban_sao(self):
        r = {"success": True, "label": "SMS", "deep": {"x": [1]}}
        self.assertTrue(self.c.put("AB", r))
        got = self.c.get("ab")
        self.assertEqual(got["label"], "SMS")
        got["deep"]["x"].append(2)
        r["label"] = "doi"
        self.assertEqual(self.c.get("ab"), {"success": True, "label": "SMS", "deep": {"x": [1]}})

    def test_khong_luu_luot_loi_hoac_chua_day_du(self):
        self.assertFalse(cacheable({"success": False}))
        self.assertFalse(cacheable({"success": True, "analysis_incomplete": True}))
        self.assertFalse(self.c.put("aa", {"success": True, "analysis_incomplete": True}))
        self.assertIsNone(self.c.get("aa"))
        self.assertFalse(self.c.put("", {"success": True}))

    def test_doi_model_thi_khong_dung_ket_qua_cu(self):
        self.c.put("aa", {"success": True})
        self.fp[0] = 2
        self.assertIsNone(self.c.get("aa"))

    def test_gioi_han_so_muc_bo_muc_cu_nhat(self):
        for k in ("a", "b"):
            self.c.put(k, {"success": True, "k": k})
        self.c.get("a")                      # a moi dung -> b la cu nhat
        self.c.put("c", {"success": True})
        self.assertIsNone(self.c.get("b"))
        self.assertIsNotNone(self.c.get("a"))
        self.assertEqual(len(self.c), 2)

    def test_dau_van_tay_doi_khi_model_doi(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "models"))
            p = os.path.join(d, "models", "static_model.pkl")
            with open(p, "wb") as f:
                f.write(b"a")
            a = default_fingerprint(d)
            self.assertEqual(a, default_fingerprint(d))
            with open(p, "wb") as f:
                f.write(b"bb")
            self.assertNotEqual(a, default_fingerprint(d))


if __name__ == "__main__":
    unittest.main()
