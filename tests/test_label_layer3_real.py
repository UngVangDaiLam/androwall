"""Bộ gán nhãn độc lập Tầng 3: chỉ đọc ZIP/DEX; test này (không phải công cụ) so danh sách với scanner."""
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import label_layer3_real as L  # noqa: E402
from tests.dex_fixture import make_dex  # noqa: E402

APP = "Lorg/example/Main;"


def m(name, desc="()V", calls=(), strings=()):
    return {"key": (APP, name, desc), "calls": list(calls), "strings": list(strings)}


LAT = ("Landroid/location/Location;", "getLatitude", "()D")
OUT = ("Ljava/net/HttpURLConnection;", "getOutputStream", "()Ljava/io/OutputStream;")


class InstructionTests(unittest.TestCase):
    def test_skips_switch_payload_and_reads_const_string(self):
        insns = [0x1A | (0 << 8), 7,              # const-string v0, string@7
                 0x2B, 0, 0,                      # packed-switch 31t (3 đơn vị)
                 0x6E | (0x10 << 8), 5, 0,        # invoke-virtual method@5
                 0x0E,                            # return-void
                 0x0100, 2, 0, 0, 0, 0, 0, 0, 0]  # payload packed-switch size=2: 4+2*2 đơn vị
        calls, consts = L.iter_invokes(insns)
        self.assertEqual(calls, [5])
        self.assertEqual(consts, [7])

    def test_wide_const_does_not_desync(self):
        calls, _ = L.iter_invokes([0x18, 1, 2, 3, 4, 0x6E, 9, 0])  # const-wide (5) rồi invoke
        self.assertEqual(calls, [9])


class DexTests(unittest.TestCase):
    def test_fixture_leak_method_is_same_method(self):
        found = L.analyze(L.parse_dex_methods(make_dex()))
        self.assertEqual([f["holder"][1] for f in found["same_method"]], ["leak"])
        self.assertEqual(found["call_chain"], [])

    def test_apk_labels_and_broken_dex(self):
        with tempfile.TemporaryDirectory() as tmp:
            good, bad = Path(tmp) / "g.apk", Path(tmp) / "b.apk"
            with zipfile.ZipFile(good, "w") as z:
                z.writestr("classes.dex", make_dex())
            with zipfile.ZipFile(bad, "w") as z:
                z.writestr("classes.dex", b"dex\n035\0" + b"\0" * 40)
            labels, _ = L.label_apk(good)
            self.assertTrue(labels["same_method_app"] and labels["layer3_positive_app"])
            self.assertFalse(labels["call_chain_app"])
            labels, evidence = L.label_apk(bad)
            self.assertIsNone(labels["layer3_positive_app"])
            self.assertTrue(evidence["dex_errors"])


class ChainTests(unittest.TestCase):
    def test_patterns(self):
        sink = m("send", "(Ljava/lang/String;)V", [OUT])
        source = m("read", "()Ljava/lang/String;", [LAT])
        cases = {
            "source_caller_to_sink_callee": [m("a", calls=[LAT, sink["key"]]), sink],
            "sink_caller_to_source_callee": [m("b", calls=[OUT, source["key"]]), source],
            "common_caller": [m("c", calls=[source["key"], sink["key"]]), source, sink],
        }
        for pattern, methods in cases.items():
            found = L.analyze(methods)
            self.assertEqual([f["pattern"] for f in found["call_chain"]], [pattern], pattern)

    def test_void_source_or_no_arg_sink_is_not_a_chain(self):
        sink = m("send", "()V", [OUT])
        source = m("read", "()V", [LAT])
        found = L.analyze([m("c", calls=[source["key"], sink["key"]]), source, sink])
        self.assertEqual(found["call_chain"], [])

    def test_content_uri_needs_resolver_and_boundary(self):
        query = ("Landroid/content/ContentResolver;", "query", "()V")
        self.assertTrue(L.analyze([m("x", calls=[query, OUT], strings=["content://sms/inbox"])])["same_method"])
        self.assertFalse(L.analyze([m("x", calls=[query, OUT], strings=["content://sms.example"])])["same_method"])
        self.assertFalse(L.analyze([m("x", calls=[OUT], strings=["content://sms"])])["same_method"])

    def test_library_holder_excluded_from_app_label(self):
        self.assertTrue(L.is_library(("Lcom/google/x/Y;", "a", "()V")))
        self.assertFalse(L.is_library((APP, "a", "()V")))


class DefinitionDriftTests(unittest.TestCase):
    def test_lists_match_scanner_definition(self):
        from scanner import code_layers as C
        self.assertEqual(set(L.SOURCES), set(C.SOURCES))
        self.assertEqual(L.SINKS, C.SINKS)
        self.assertEqual(set(L.URI_SOURCES), set(C.URI_SOURCES))
        self.assertEqual(L.LIBRARY_PREFIXES, C.LIBRARY_PREFIXES)


if __name__ == "__main__":
    unittest.main()
