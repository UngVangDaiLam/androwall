r"""Moi luat YARA trong scanner/rules/layer2.yar: mot mau duong, mot mau am sat bien, va co capability.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_yara_rules
"""
import re
import unittest

from scanner.artifact_scan import RULE_FILE, _compile_rules
from scanner.capabilities import (CAPABILITIES, FAMILY_B, NO_CAPABILITY_RULES, RULE_TO_CAPABILITY,
                                  capabilities_of)

DEX = b"dex\n035\x00"
ELF = b"\x7fELF\x02\x01\x01\x00"


def s(*parts):
    """Gia lap bang chuoi DEX/ELF: cac chuoi ngan cach bang byte 0."""
    return b"\x00".join(p.encode() for p in parts) + b"\x00"


# rule -> (mau duong, [mau am sat bien...])
CASES = {
    "DEX_Dynamic_Load_Reflection": (
        DEX + s("Ldalvik/system/DexClassLoader;", "Ljava/lang/reflect/Method;"),
        [DEX + s("Ldalvik/system/DexClassLoader;"), ELF + s("Ldalvik/system/DexClassLoader;", "Ljava/lang/reflect/Method;")]),
    "DEX_Cipher_Base64": (
        DEX + s("Ljavax/crypto/Cipher;", "Landroid/util/Base64;"),
        [DEX + s("Ljavax/crypto/Cipher;")]),
    "Native_DEX_Loader": (ELF + s("JNI_OnLoad", "InMemoryDexClassLoader"), [ELF + s("JNI_OnLoad")]),
    "DEX_Packer_Stub": (DEX + s("Lcom/stub/StubApp;"),
                        [DEX + s("Lcom/stub/StubAppX"[:-1] + "Helper;"), ELF + s("Lcom/stub/StubApp;"),
                         DEX + s("Lcom/example/MainApp;"),
                         # SDK chong gian lan liet ke ten thu vien packer -> KHONG phai app bi dong goi
                         DEX + s("libjiagu.so", "libDexHelper.so", "libsecexe.so", "com.stub.StubApp")]),
    "DEX_Accessibility_Automation": (
        DEX + s("Landroid/accessibilityservice/AccessibilityService;", "getRootInActiveWindow",
                "performAction", "dispatchGesture"),
        # app tro nang chi doc man hinh (khong thao tac) -> khong khop
        [DEX + s("Landroid/accessibilityservice/AccessibilityService;", "getRootInActiveWindow", "performAction"),
         DEX + s("Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture")]),
    "DEX_SMS_Interception": (
        DEX + s("createFromPdu", "abortBroadcast", "getOriginatingAddress"),
        # doc SMS (vd app OTP) ma khong chan -> khong khop
        [DEX + s("createFromPdu", "getMessageBody"), DEX + s("abortBroadcast", "getMessageBody")]),
    "DEX_Device_Admin_Lock": (
        DEX + s("Landroid/app/admin/DevicePolicyManager;", "lockNow", "resetPassword"),
        # app khoa man hinh chi goi lockNow -> khong khop
        [DEX + s("Landroid/app/admin/DevicePolicyManager;", "lockNow")]),
    "DEX_Telegram_Bot_API": (DEX + s("https://API.Telegram.org/bot123:abc/sendMessage"),
                             [DEX + s("https://telegram.org/"), DEX + s("t.me/channel")]),
    # Ban manh: >=3 dau hieu, trong do co dau hieu QEMU chuyen sau ($f/$g/$h).
    "DEX_Emulator_Checks": (DEX + s("goldfish", "ranchu", "/dev/socket/qemud"),
                            [DEX + s("goldfish", "ranchu", "genymotion"),     # to hop cua app ngan hang sach
                             DEX + s("goldfish", "generic_x86"),              # co $h nhung chi 2 dau hieu
                             ELF + s("goldfish", "ranchu", "/dev/socket/qemud")]),
    # Ban yeu (chi hien thi): >=3 dau hieu pho bien, khong co $f/$g/$h -> loai tru voi ban manh.
    "DEX_Emulator_Checks_Weak": (DEX + s("goldfish", "ranchu", "genymotion"),
                                 [DEX + s("goldfish", "ranchu", "/system/lib/libc_malloc_debug_qemu.so"),
                                  DEX + s("goldfish", "ranchu")]),
    "Frida_Detection": (ELF + s("frida-gadget"), [DEX + s("frida"), DEX + s("gum")]),
    "Native_Anti_Debug": (ELF + s("TracerPid", "ptrace", "/proc/self/status"),
                          [ELF + s("TracerPid", "/proc/self/status"), DEX + s("TracerPid", "ptrace", "/proc/self/status")]),
}


class YaraRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = RULE_FILE.read_text(encoding="utf-8")
        cls.rules = _compile_rules(cls.source)
        cls.names = re.findall(r"^rule\s+(\w+)", cls.source, re.M)

    def hits(self, data):
        return {m.rule for m in self.rules.match(data=data)}

    def test_every_rule_has_cases(self):
        self.assertEqual(sorted(self.names), sorted(CASES))

    def test_positive_and_negative(self):
        for name, (pos, negs) in CASES.items():
            with self.subTest(rule=name):
                self.assertIn(name, self.hits(pos))
                for neg in negs:
                    self.assertNotIn(name, self.hits(neg))

    def display_only_names(self):
        return {r.identifier for r in self.rules if r.meta.get("display_only") is True}

    def test_display_only_meta_matches_capability_list(self):
        listed = {k[len("yara_"):] for k, why in NO_CAPABILITY_RULES.items() if why == "display_only"}
        self.assertEqual(self.display_only_names(), listed)
        self.assertEqual(listed, {"DEX_Emulator_Checks_Weak"})
        for name in listed:
            self.assertEqual(capabilities_of({"rule_id": "yara_" + name}), [])
            self.assertNotIn("yara_" + name, RULE_TO_CAPABILITY)

    def test_retired_rules_are_gone_but_old_reports_still_parse(self):
        for rid, why in NO_CAPABILITY_RULES.items():
            if why == "retired":
                self.assertNotIn(rid[len("yara_"):], self.names)
                self.assertNotIn(rid, RULE_TO_CAPABILITY)
                self.assertEqual(capabilities_of({"rule_id": rid, "severity": "info"}), [])
        self.assertIn("yara_Native_Dynamic_Linker", NO_CAPABILITY_RULES)

    def test_strong_and_weak_emulator_rules_are_exclusive(self):
        for data in (DEX + s("goldfish", "ranchu", "genymotion", "/dev/socket/qemud", "generic_x86"),
                     DEX + s("goldfish", "ranchu", "genymotion", "ro.kernel.qemu")):
            hits = self.hits(data) & {"DEX_Emulator_Checks", "DEX_Emulator_Checks_Weak"}
            self.assertEqual(len(hits), 1, hits)

    def test_display_only_hit_adds_no_score(self):
        """Luat chi hien thi: van co trong danh sach phat hien, nhung khong vao diem Tang 2 / ho B."""
        import tempfile, zipfile
        from pathlib import Path
        from scanner.artifact_scan import scan_artifacts
        from scanner.capabilities import merge_family_b
        from scanner.code_layers import analyze_code_layers
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / "weak.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("classes.dex", DEX + s("goldfish", "ranchu", "genymotion") + b"\x00" * 64)
            art = scan_artifacts(apk)
        weak = [f for f in art["findings"] if f["rule_id"] == "yara_DEX_Emulator_Checks_Weak"]
        self.assertEqual(len(weak), 1)
        self.assertTrue(weak[0]["display_only"])
        self.assertNotIn("anti_analysis_weak", art["indicator_techniques"])
        empty = SimpleNamespace(get_methods=lambda: iter(()), get_strings=lambda: iter(()))
        report = analyze_code_layers(SimpleNamespace(get_package=lambda: "x"), empty, {}, art)["layer2"]
        self.assertIn("yara_DEX_Emulator_Checks_Weak", [f["rule_id"] for f in report["findings"]])
        self.assertEqual(merge_family_b(report), {})

    def test_every_rule_maps_to_family_b_capability(self):
        for name in self.names:
            if name in self.display_only_names():
                continue  # kiem rieng o test_display_only_meta_matches_capability_list
            with self.subTest(rule=name):
                cap = RULE_TO_CAPABILITY.get("yara_" + name)
                self.assertIsNotNone(cap, "thieu anh xa capability cho yara_" + name)
                self.assertEqual(CAPABILITIES[cap], FAMILY_B)
                self.assertEqual(capabilities_of({"rule_id": "yara_" + name}), [cap])

    def test_meta_is_valid(self):
        for rule in self.rules:
            with self.subTest(rule=rule.identifier):
                self.assertIn(rule.meta.get("severity"), ("info", "low", "medium"))
                self.assertTrue(rule.meta.get("title"))
                self.assertTrue(rule.meta.get("technique"))

    def test_plain_text_and_empty_match_nothing(self):
        for data in (b"", b"harmless text", b"PK\x03\x04" + s("Lcom/stub/StubApp;", "frida-server")):
            self.assertEqual(self.hits(data), set())


if __name__ == "__main__":
    unittest.main()
