"""Pham vi quet payload nhung cua scan_artifacts va dinh nghia chuoi ma hoa cua Tang 2 (v2.5.0).

Chi tao tep ZIP gia tren dia tam; khong co APK that, khong thuc thi gi.
"""
import base64
import os
import tempfile
import unittest
import zipfile

from scanner.artifact_scan import scan_artifacts
from scanner.code_layers import encoded_candidate, encoded_decoded_kind

DEX = b"dex\n035\x00" + bytes(range(256)) * 2
ELF = b"\x7fELF\x02\x01\x01" + bytes(range(7, 200))
PLAIN_PNG = b"\x89PNG\r\n\x1a\n" + bytes(200)


def make_apk(members):
    handle = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
    handle.close()
    with zipfile.ZipFile(handle.name, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name), data)
    return handle.name


def zip_bytes(names):
    import io
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as inner:
        for name in names:
            inner.writestr(name, b"x" * 80)
    return buffer.getvalue()


class ArtifactScopeTests(unittest.TestCase):
    def scan(self, members):
        path = make_apk(members)
        self.addCleanup(os.remove, path)
        return scan_artifacts(path)

    def test_payload_hidden_in_drawable_png_is_found(self):
        report = self.scan({"classes.dex": DEX, "AndroidManifest.xml": b"x" * 100,
                            "res/drawable/image_1.png": DEX})
        self.assertIn("res/drawable/image_1.png", report["embedded_payloads"])

    def test_dex_with_odd_zip_entry_names_is_payload(self):
        report = self.scan({"classes.dex": DEX, "//classes.dex": DEX,
                            "META-INF/classes.dex": DEX, "assets.dex": DEX})
        for name in ("//classes.dex", "META-INF/classes.dex", "assets.dex"):
            self.assertIn(name, report["embedded_payloads"], name)

    def test_hidden_copy_of_root_dex_is_still_listed(self):
        report = self.scan({"classes.dex": DEX, "res/raw/copy.bin": DEX, "assets/copy.bin": DEX})
        self.assertEqual(sorted(report["embedded_payloads"]), ["assets/copy.bin", "res/raw/copy.bin"])
        self.assertEqual(report["counts"]["embedded_payloads"], 2)
        self.assertEqual(report["counts"]["dex_files"], 1)

    def test_plain_image_and_root_classes_are_not_payloads(self):
        report = self.scan({"classes.dex": DEX, "classes2.dex": DEX,
                            "res/drawable/icon.png": PLAIN_PNG, "assets/data.txt": b"hello" * 40})
        self.assertEqual(report["embedded_payloads"], [])

    def test_native_libs_under_lib_are_not_embedded_payloads(self):
        report = self.scan({"classes.dex": DEX, "lib/arm64-v8a/libx.so": ELF})
        self.assertEqual(report["embedded_payloads"], [])
        self.assertIn("lib/arm64-v8a/libx.so", report["native_libs"])

    def test_elf_in_assets_is_still_payload(self):
        report = self.scan({"classes.dex": DEX, "assets/helper.bin": ELF})
        self.assertIn("assets/helper.bin", report["embedded_payloads"])

    def test_jar_with_only_class_files_is_not_payload(self):
        report = self.scan({"classes.dex": DEX,
                            "assets/google-play-services.jar": zip_bytes(["a/B.class", "c/D.class"])})
        self.assertEqual(report["embedded_payloads"], [])

    def test_jar_that_contains_dex_is_payload(self):
        report = self.scan({"classes.dex": DEX, "assets/plugin.jar": zip_bytes(["classes.dex"])})
        self.assertIn("assets/plugin.jar", report["embedded_payloads"])


class EncodedStringTests(unittest.TestCase):
    def b64(self, raw):
        return base64.b64encode(raw).decode()

    def test_base64_of_dex_zip_elf_is_candidate(self):
        for raw, kind in ((DEX, "dex"), (b"PK\x03\x04" + bytes(range(5, 90)), "zip"), (ELF, "elf")):
            self.assertEqual(encoded_decoded_kind(self.b64(raw)), kind)

    def test_base64_of_readable_text_is_candidate_even_when_short(self):
        value = self.b64(b"http://evil.example.com/gate")
        self.assertGreaterEqual(len(value), 28)
        self.assertEqual(encoded_decoded_kind(value), "ascii")
        self.assertTrue(encoded_candidate(value))

    def test_random_binary_key_or_hash_is_not_candidate(self):
        import hashlib
        self.assertFalse(encoded_candidate(self.b64(hashlib.sha512(b"k").digest())))
        self.assertFalse(encoded_candidate(self.b64(bytes((i * 37) % 256 for i in range(96)))))

    def test_alphabet_hex_digits_and_identifiers_are_not_candidates(self):
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" * 2
        for value in (alphabet, "a" * 100, "0123456789abcdef" * 4, "9" * 60,
                      "androidx.work.impl.background.systemjob.SystemJobScheduler",
                      "https://example.com/" * 10):
            self.assertFalse(encoded_candidate(value), value[:30])

    def test_length_and_type_bounds(self):
        self.assertFalse(encoded_candidate(self.b64(b"abcdefghijkl")[:20]))
        self.assertFalse(encoded_candidate(None))
        self.assertFalse(encoded_candidate(self.b64(DEX * 40)))  # > 4096 ky tu


if __name__ == "__main__":
    unittest.main()
