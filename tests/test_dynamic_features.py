r"""Tang 4 -> ho C (scanner/dynamic_features.py) va the trang thai cua layer4_jobs.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_dynamic_features
"""
import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch

from scanner.capabilities import CAPABILITIES, FAMILY_C
from scanner.dynamic_features import WEIGHTS, score_family_c
from scanner.family_arbiter import arbitrate, family_c_from_layer4


def rep(events=(), **kw):
    r = {"layer": 4, "status": "completed", "hooks_ready": True, "dynamic_available": 1,
         "events": list(events), "event_count": len(events), "truncated": False, "driver": "monkey"}
    r.update(kw)
    return r


ev = lambda cap, api="api", detail="": {"capability": cap, "api": api, "detail": detail}


class FamilyCTests(unittest.TestCase):
    def test_not_usable_reports_are_absent_not_zero(self):
        for r in (None, {}, {"layer": 3}, rep(status="install_failed"), rep(hooks_ready=False),
                  rep(dynamic_available=0), rep(hooks_ready="true")):
            out = score_family_c(r)
            self.assertFalse(out["available"])
            self.assertIsNone(out["score"])
            self.assertEqual(family_c_from_layer4(out)["available"], False)

    def test_quiet_run_is_zero_with_warning(self):
        out = score_family_c(rep([ev("network_connect")] * 5))
        self.assertTrue(out["available"])
        self.assertLess(out["score"], 0.05)
        self.assertTrue(out["quiet"])
        self.assertTrue(any("không phải bằng chứng an toàn" in n for n in out["notes"]))

    def test_each_capability_counted_once(self):
        one = score_family_c(rep([ev("sms_send")]))["score"]
        many = score_family_c(rep([ev("sms_send")] * 50))
        self.assertEqual(one, many["score"])
        self.assertEqual(many["evidence"][0]["count"], 50)

    def test_noisy_or_and_cap(self):
        s = score_family_c(rep([ev("sms_send"), ev("overlay")]))["score"]
        self.assertAlmostEqual(s, 1 - (1 - 0.55) * (1 - 0.45), places=4)
        everything = score_family_c(rep([ev(k) for k in WEIGHTS]))["score"]
        self.assertLessEqual(everything, 0.95)

    def test_alias_merges(self):
        out = score_family_c(rep([ev("accessibility"), ev("accessibility_abuse")]))
        self.assertEqual([e["capability"] for e in out["evidence"]], ["accessibility_abuse"])

    def test_unknown_capability_noted_not_scored(self):
        out = score_family_c(rep([ev("teleport"), "rac", None]))
        self.assertEqual(out["score"], 0.0)
        self.assertTrue(any("teleport" in n for n in out["notes"]))

    def test_dropped_files_yara(self):
        out = score_family_c(rep([], dropped_files=[{"path": "/data/x.dex", "yara": ["DEX_SMS_Interception"]},
                                                    {"path": "/data/y.dex", "yara": ["Lạ"]}, "rac"]))
        self.assertAlmostEqual(out["score"], 0.45)
        self.assertEqual(out["evidence"][0]["capability"], "dropped_code_payload")
        self.assertEqual(out["evidence"][0]["count"], 2)

    def test_truncated_is_partial(self):
        self.assertTrue(score_family_c(rep([ev("sms_send")], truncated=True))["partial"])

    def test_all_output_capabilities_are_family_c(self):
        for cap, _ in WEIGHTS.values():
            self.assertEqual(CAPABILITIES.get(cap), FAMILY_C, cap)

    def test_arbiter_accepts_family_c(self):
        c = score_family_c(rep([ev("sms_send"), ev("accessibility_abuse"), ev("overlay")]))
        out = arbitrate(None, None, c)
        fc = [f for f in out["families"] if f["key"] == "C"][0]
        self.assertTrue(fc["available"] and fc["over"])
        json.dumps(out, ensure_ascii=False)


class Layer4JobsFamilyCTests(unittest.TestCase):
    def test_completed_status_carries_family_c(self):
        from web.layer4_jobs import Layer4Jobs
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"PK apk")
        sha = hashlib.sha256(b"PK apk").hexdigest()
        report = rep([ev("sms_send", "SmsManager.sendTextMessage", "+84...")], sha256=sha)

        class R:
            returncode, stdout = 0, json.dumps(report)
        with patch("web.layer4_jobs.threading.Thread"), patch("web.layer4_jobs.subprocess.run", return_value=R()):
            out = Layer4Jobs('["x"]', {}).run(f.name, sha)
        self.assertEqual(out["status"], "completed")
        self.assertEqual(out["report"]["driver"], "monkey")
        self.assertGreater(out["family_c"]["score"], 0.5)


if __name__ == "__main__":
    unittest.main()
