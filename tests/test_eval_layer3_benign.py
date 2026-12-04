import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import eval_layer3_benign as B  # noqa: E402


def f(rule, origin="application", types=("Vị trí",)):
    return {"rule_id": rule, "origin": origin, "data_types": list(types)}


class BenignSummaryTests(unittest.TestCase):
    def app(self, status, *findings):
        return {"status": status, "seconds": 1.0, "rules": B.summarize_app({"findings": list(findings)})}

    def test_counts_by_rule_origin_and_chain_only(self):
        apps = [self.app("completed", f("sensitive_network_same_method")),
                self.app("completed", f("sensitive_network_call_chain", "third_party")),
                self.app("completed", f("sensitive_network_call_chain"), f("sensitive_network_same_method", "third_party")),
                self.app("completed"),
                self.app("timeout", f("sensitive_network_call_chain"))]
        s = B.summarize(apps)
        self.assertEqual((s["apps"], s["apps_completed"]), (5, 4))
        self.assertEqual(s["not_completed"], {"timeout": 1})
        self.assertEqual(s["sensitive_network_same_method_any"], 2)
        self.assertEqual(s["sensitive_network_same_method_app_or_unknown"], 1)
        self.assertEqual(s["sensitive_network_call_chain_any"], 2)
        self.assertEqual(s["sensitive_network_call_chain_app_or_unknown"], 1)
        self.assertEqual(s["call_chain_only_any"], 1)
        self.assertEqual(s["call_chain_only_app_or_unknown"], 1)
        self.assertEqual(s["either_rule_any"], 3)
        self.assertEqual(s["either_rule_app_or_unknown"], 2)


if __name__ == "__main__":
    unittest.main()
