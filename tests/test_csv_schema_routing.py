"""Quet CSV: tu chon mo hinh theo cot (Tang 1 / CICMalDroid 2020), schema la -> loi ro rang."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import detect_and_classify as dc  # noqa: E402

CIC_DEMO = ROOT / "TEST" / "Demo_Test_Loai_4.csv"


@unittest.skipUnless(os.path.exists(dc.CIC_MODEL_PATH), "chua co models/cic_maldroid2020_model.pkl")
class CsvSchemaRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = dc.MalwareDetector()

    def _scan(self, df):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.csv")
            df.to_csv(p, index=False)
            return self.det.analyze_csv(p, "x.csv")

    def test_cic_csv_uses_cic_model(self):
        r = self.det.analyze_csv(str(CIC_DEMO), CIC_DEMO.name)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["schema"], "cic_maldroid2020")
        self.assertEqual(r["total_samples"], 4)
        self.assertIn(r["first_sample"]["label"], {"Adware", "Banking", "SMS", "Riskware", "Benign"})

    def test_layer1_csv_uses_layer1_model(self):
        r = self._scan(pd.DataFrame([[0] * len(self.det.feature_names)], columns=self.det.feature_names))
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["schema"], "layer1")
        self.assertIsNone(r["model_note"])

    def test_unknown_schema_is_rejected(self):
        r = self._scan(pd.DataFrame({"a": [1], "b": [2]}))
        self.assertFalse(r["success"])
        self.assertIn("CICMalDroid 2020", r["error"])


if __name__ == "__main__":
    unittest.main()
