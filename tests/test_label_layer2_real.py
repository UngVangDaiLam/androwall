"""Bộ gán nhãn độc lập Tầng 2 trên APK thật: chỉ đọc ZIP/DEX, không import scanner."""
import base64
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import label_layer2_real as L  # noqa: E402
from tests.dex_fixture import make_dex  # noqa: E402


def build_apk(members):
    handle = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
    handle.close()
    with zipfile.ZipFile(handle.name, "w") as apk:
        for name, data in members.items():
            apk.writestr(name, data)
    return Path(handle.name)


class DexParserTests(unittest.TestCase):
    def test_reads_method_refs_and_classes(self):
        strings, methods, classes = L.parse_dex(make_dex())
        self.assertIn(("Landroid/location/Location;", "getLatitude"), methods)
        self.assertEqual(classes, ["Lorg/example/Main;"])
        self.assertIn("leak", strings)

    def test_rejects_non_dex(self):
        with self.assertRaises(ValueError):
            L.parse_dex(b"PK\x03\x04" + b"\0" * 200)


class EncodedStringTests(unittest.TestCase):
    def test_text_and_executables_are_encoded(self):
        self.assertEqual(L.decoded_kind(base64.b64encode(b"http://evil.example/gate.php").decode()), "text")
        self.assertEqual(L.decoded_kind(base64.b64encode(b"dex\n035\0" + b"\1" * 20).decode()), "dex")
        self.assertEqual(L.decoded_kind(base64.urlsafe_b64encode(b"Landroid/telephony/SmsManager;").decode()), "text")

    def test_random_bytes_and_identifiers_are_not(self):
        self.assertIsNone(L.decoded_kind(base64.b64encode(bytes(range(200, 240))).decode()))
        self.assertIsNone(L.decoded_kind("AccessibilityService"))
        self.assertIsNone(L.decoded_kind("abc"))
        self.assertIsNone(L.decoded_kind("SystemJobScheduler"))  # giải ra byte ngoài ASCII
        self.assertIsNone(L.decoded_kind("2655365527940419"))    # số thuần


class ApkLabelTests(unittest.TestCase):
    def test_disguised_payloads(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("classes.dex", b"dex\n035\0")
        apk = build_apk({"classes.dex": make_dex(), "assets/logo.png": b"\x7fELF" + b"\0" * 16,
                         "assets/ab.o": inner.getvalue(), "lib/arm64-v8a/libx.so": b"\x7fELF" + b"\0" * 16,
                         "res/anim.zip": b"PK\x03\x04" + b"\0" * 30})
        try:
            labels, evidence = L.label_apk(apk)
        finally:
            apk.unlink()
        self.assertTrue(labels["embedded_payload"])
        self.assertEqual({p["file"] for p in evidence["payloads"]}, {"assets/logo.png", "assets/ab.o"})
        self.assertFalse(labels["dynamic_loading"])
        self.assertFalse(labels["native_loading"])  # không có lời gọi loadLibrary
        self.assertFalse(labels["name_obfuscation"])

    def test_elf_in_lib_is_not_payload_and_broken_dex_is_unknown(self):
        apk = build_apk({"classes.dex": b"dex\n035\0" + b"\0" * 10, "lib/x86/liba.so": b"\x7fELF" + b"\0" * 8})
        try:
            labels, _ = L.label_apk(apk)
        finally:
            apk.unlink()
        self.assertFalse(labels["embedded_payload"])
        for key in ("dynamic_loading", "reflection", "native_loading", "encoded_strings", "name_obfuscation"):
            self.assertIsNone(labels[key])

    def test_groups(self):
        root = Path("D:/x/raw_apk")
        self.assertEqual(L.group_of(root / "benign" / "a.apk", root), ("benign", "Benign"))
        self.assertEqual(L.group_of(root / "malicious" / "SMS" / "a.apk", root), ("malicious", "SMS"))
        self.assertEqual(L.group_of(root / "_cho_kiem_tra" / "a.apk", root)[0], "chua_kiem_tra")


if __name__ == "__main__":
    unittest.main()
