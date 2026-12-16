import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from scanner.artifact_scan import scan_artifacts
from scanner.capabilities import capabilities_of
from scanner.dex_loader import decoy_dex_names, official_dex_names


class DexNameTests(unittest.TestCase):
    FILES = ["classes.dex", "classes2.dex", "classes4.dex", "classes1.dex", "classes001.dex",
             "assets/classes3.dex", "AndroidManifest.xml"]

    def test_chi_nap_lien_mach_nhu_android(self):
        self.assertEqual(official_dex_names(self.FILES), ["classes.dex", "classes2.dex"])

    def test_dex_moi_la_ten_goc_android_bo_qua(self):
        self.assertEqual(decoy_dex_names(self.FILES), ["classes001.dex", "classes1.dex", "classes4.dex"])

    def test_apk_binh_thuong_khong_co_dex_moi(self):
        self.assertEqual(decoy_dex_names(["classes.dex", "classes2.dex", "classes3.dex"]), [])

    def test_khong_co_classes_dex(self):
        self.assertEqual(official_dex_names(["classes2.dex"]), [])


class DecoyArtifactTests(unittest.TestCase):
    def test_bao_dex_moi_va_quet_noi_dung_trung_mot_lan(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.apk"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("classes.dex", b"dex\n035\x00" + b"\x01" * 200)
                for i in range(1, 6):
                    z.writestr(f"classes00{i}.dex", b"\x00" * 4096)
            report = scan_artifacts(str(path))
        decoy = [f for f in report["findings"] if f["rule_id"] == "decoy_dex"]
        self.assertEqual(len(decoy), 1)
        self.assertEqual(decoy[0]["count"], 5)
        self.assertEqual(report["counts"]["duplicate_members"], 4)
        self.assertNotIn("decoy_dex", report["indicator_techniques"])
        self.assertEqual(capabilities_of(decoy[0]), [])


if __name__ == "__main__":
    unittest.main()
