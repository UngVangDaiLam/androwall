r"""Moi luat YARA trong scanner/rules/layer2.yar: mot mau duong, mot mau am sat bien, va co capability.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_yara_rules
"""
import re
import unittest

from scanner.artifact_scan import RULE_FILE, _compile_rules
from scanner.capabilities import CAPABILITIES, FAMILY_B, RULE_TO_CAPABILITY, capabilities_of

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
    "Native_Dynamic_Linker": (ELF + s("dlopen", "dlsym"), [ELF + s("dlopen"), DEX + s("dlopen", "dlsym")]),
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
    "DEX_Emulator_Checks": (DEX + s("goldfish", "ranchu", "ro.kernel.qemu"),
                            [DEX + s("goldfish", "ranchu")]),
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

    def test_every_rule_maps_to_family_b_capability(self):
        for name in self.names:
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
