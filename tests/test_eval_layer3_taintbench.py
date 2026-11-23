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


if __name__ == "__main__":
    unittest.main()
