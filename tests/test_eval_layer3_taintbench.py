"""Khop ten ham giua nhan TaintBench (kieu Java) va phat hien Tang 3 (kieu Dalvik)."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import eval_layer3_taintbench as T  # noqa: E402


class MethodKeyTests(unittest.TestCase):
    def test_nested_class_java_and_dalvik_forms_match(self):
        java = T.method_key("com.smart.studio.proxy.ProxyService.PollerThread", "public void run()")
        dalvik = T.method_key("Lcom/smart/studio/proxy/ProxyService$PollerThread;", "run(")
        self.assertEqual(java, dalvik)
        self.assertEqual(java, ("com.smart.studio.proxy.ProxyService.PollerThread", "run"))

    def test_nested_class_constructor_is_init(self):
        self.assertEqual(T.method_key("com.a.Outer.Inner", "public Inner(int x)"),
                         ("com.a.Outer.Inner", "<init>"))

    def test_different_methods_or_classes_do_not_match(self):
        a = T.method_key("Lcom/a/Outer$Inner;", "run(")
        self.assertNotEqual(a, T.method_key("com.a.Outer", "public void run()"))
        self.assertNotEqual(a, T.method_key("com.a.Outer.Inner", "public void start()"))

    def test_evaluate_app_counts_nested_class_hit(self):
        flows = [{"id": 1, "kind": "network", "same_method": True,
                  "source_method": ("com.a.S.Poller", "run"), "sink_method": ("com.a.S.Poller", "run")},
                 {"id": 2, "kind": "other", "same_method": True,
                  "source_method": ("com.a.S.Poller", "run"), "sink_method": ("com.a.S.Poller", "run")}]
        layer3 = {"findings": [{"class_name": "Lcom/a/S$Poller;", "method_name": "run"}]}
        rows, unmatched = T.evaluate_app(layer3, flows)
        self.assertEqual([r["detected"] for r in rows], [True])  # luong "other" khong tinh
        self.assertEqual(unmatched, [])

    def test_call_chain_matches_any_method_in_chain(self):
        # Phat hien dat o ham goi chung C; luong nhan la A -> B (khong co C) van phai khop.
        flows = [{"id": 1, "kind": "network", "same_method": False,
                  "source_method": ("com.a.Info", "imei"), "sink_method": ("com.a.Net", "post")}]
        layer3 = {"findings": [{"rule_id": "sensitive_network_call_chain",
                                "class_name": "Lcom/a/Main;", "method_name": "run",
                                "chains": [{"methods": [{"class_name": "Lcom/a/Info;", "method_name": "imei"},
                                                        {"class_name": "Lcom/a/Net;", "method_name": "post"},
                                                        {"class_name": "Lcom/a/Main;", "method_name": "run"}]}]}]}
        rows, unmatched = T.evaluate_app(layer3, flows)
        self.assertTrue(rows[0]["detected"])
        self.assertEqual(rows[0]["detected_by"], ["sensitive_network_call_chain"])
        self.assertEqual(unmatched, [])

    def test_unrelated_chain_is_outside_ground_truth(self):
        flows = [{"id": 1, "kind": "network", "same_method": False,
                  "source_method": ("com.a.Info", "imei"), "sink_method": ("com.a.Net", "post")}]
        layer3 = {"findings": [{"rule_id": "sensitive_network_call_chain",
                                "class_name": "Lcom/b/X;", "method_name": "go", "chains": []}]}
        rows, unmatched = T.evaluate_app(layer3, flows)
        self.assertFalse(rows[0]["detected"])
        self.assertEqual(unmatched, ["com.b.X.go"])


if __name__ == "__main__":
    unittest.main()
