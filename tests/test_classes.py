import unittest

from scanner import classes as c
from scanner import meta_arbiter as m


class ClassListTests(unittest.TestCase):
    def test_eight_groups_plus_benign(self):
        self.assertEqual(len(c.MALWARE_GROUPS), 8)
        self.assertEqual(c.CLASSES[0], "Benign")
        self.assertTrue(set(c.LEGACY_CLASSES) <= set(c.CLASSES))
        self.assertEqual(set(c.DISPLAY), set(c.CLASSES))

    def test_categorize_family_beats_generic_tag(self):
        self.assertEqual(c.categorize("Anatsa", ["dropper", "apk"]), "Banking")
        self.assertEqual(c.categorize("SpyNote", ["apk"]), "RAT")
        self.assertEqual(c.categorize("Joker", []), "SMS")
        self.assertEqual(c.categorize("SLocker", []), "Ransomware")
        self.assertEqual(c.categorize(None, ["spyware", "apk"]), "Spyware")
        self.assertEqual(c.categorize("HiddenAds", []), "Adware")
        self.assertEqual(c.categorize("Necro", []), "Dropper")

    def test_categorize_matches_whole_words_only(self):
        self.assertIsNone(c.categorize("Pirate", []))
        self.assertIsNone(c.categorize("AdBlocker", []))
        self.assertIsNone(c.categorize("", ["apk"]))
        self.assertIsNone(c.categorize(None, None))

    def test_detector_info_covers_all_classes(self):
        from scanner.detect_and_classify import MALWARE_INFO
        self.assertEqual(set(MALWARE_INFO), set(c.CLASSES))
        self.assertEqual(sorted(v["class"] for v in MALWARE_INFO.values()), [str(i) for i in range(1, 10)])


class MetaArbiterClassSetTests(unittest.TestCase):
    def _l1(self, probs):
        return {"analysis_incomplete": False, "manifest_tampered": 0, "zip_tampered": 0, "probabilities": probs}

    def test_legacy_five_class_model_still_accepted(self):
        out = m.weighted_vote([m.from_layer1(self._l1(
            {"Benign": 5.0, "Adware": 5.0, "Banking": 80.0, "SMS": 5.0, "Riskware": 5.0}))])
        self.assertEqual(out["label"], "Banking")
        self.assertEqual(set(out["class_probs"]), set(c.LEGACY_CLASSES))

    def test_nine_class_model_can_output_new_group(self):
        p = {k: 2.0 for k in c.CLASSES}
        p["Spyware"] = 100.0 - 2.0 * 8
        out = m.weighted_vote([m.from_layer1(self._l1(p))])
        self.assertEqual(out["label"], "Spyware")

    def test_unknown_class_rejected(self):
        with self.assertRaises(ValueError):
            m.from_layer1(self._l1({"Benign": 50.0, "Trojan": 50.0}))


if __name__ == "__main__":
    unittest.main()
