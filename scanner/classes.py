"""Nguon DUY NHAT cho danh sach lop cua Tang 1 (Benign + 8 nhom ma doc).

Truoc 05/12/2026 danh sach 5 lop (Benign, Adware, Banking, SMS, Riskware) bi viet cung o
nhieu file. Gio moi file import tu day. Thu tu nhom khop Bang 2 trong bao cao.

LEGACY_CLASSES giu 5 lop cu de doc model/CSV cu (models/static_label_encoder.pkl hien tai).
Luc suy luan, tap lop THAT luon lay tu label encoder cua model dang trien khai, khong lay tu day.
"""
import re

BENIGN = "Benign"

# 8 nhom ma doc (Bang 2 "Cac nhom ma doc Android chinh").
MALWARE_GROUPS = ["Banking", "SMS", "Spyware", "Adware", "Riskware", "RAT", "Dropper", "Ransomware"]
CLASSES = [BENIGN] + MALWARE_GROUPS
LEGACY_CLASSES = [BENIGN, "Adware", "Banking", "SMS", "Riskware"]

# Ten hien thi tren web / bao cao.
DISPLAY = {
    "Benign": "Sạch (Benign)",
    "Banking": "Banking Trojan",
    "SMS": "SMS Trojan / Toll Fraud",
    "Spyware": "Spyware / Stalkerware",
    "Adware": "Adware",
    "Riskware": "Riskware",
    "RAT": "RAT / Backdoor",
    "Dropper": "Dropper / Loader",
    "Ransomware": "Ransomware / Locker",
}

# Gan nhom tu signature + tags cua MalwareBazaar. Thu tu KIEM TRA quan trong: nhom cu the
# (Ransomware, RAT, Spyware, Dropper, Banking, SMS, Adware) truoc, Riskware cuoi cung.
# Moi tu khoa so theo NGUYEN TU (xem categorize) de khong khop nham "pirate", "adblocker"...
CATEGORY_KEYWORDS = [
    ("Ransomware", ["ransom", "ransomware", "locker", "slocker", "simplocker", "koler",
                    "lockerpin", "filecoder", "doublelocker", "wannalocker",
                    "covidlock", "sauron"]),
    ("RAT", ["rat", "backdoor", "spynote", "spymax", "craxsrat", "craxs", "ahmyth", "androrat",
             "dendroid", "triada", "irata", "cypherrat", "eaglespy", "eaglerat", "g700", "bratarat",
             "spyrat", "hydrarat", "l3mon", "dracarys", "badbazaar",
             "btmobrat", "coralcobra", "aetherc2"]),
    ("Spyware", ["spyware", "stalkerware", "spy", "spyagent", "spyloan", "monokle", "hermit",
                 "vajraspy", "moonshine", "boogr", "mobstspy", "spyinstaller", "fakecalls",
                 "infostealer", "stealer", "smsspy",
                 "tispy", "andrmonitor", "thetruthspy", "truthspy", "silentnet", "easylogger"]),
    ("Dropper", ["dropper", "loader", "downloader", "trojandropper", "necro",
                 "zombinder", "securitymodule"]),
    ("Banking", ["bank", "banker", "banking", "trojanbanker", "cerberus", "anubis", "hydra", "teabot", "octo",
                 "medusa", "flubot", "gustuff", "ermac", "coper", "xenomorph", "sharkbot",
                 "godfather", "hook", "anatsa", "alienbot", "brokewell", "tanglebot",
                 "chameleon", "vultur", "sova", "copybara", "toxicpanda", "gigabud",
                 "crocodilus", "herodotus", "albiriox", "klopatra", "sturnus", "mamont"]),
    ("SMS", ["sms", "smsthief", "smsreg", "fakeinst", "smssend", "smsagent", "tollfraud",
             "fleeceware", "opfake", "boxer", "joker", "harly"]),
    ("Adware", ["adware", "hiddad", "dowgin", "airpush", "revmob", "adload", "hiddenads",
                "mobidash", "kuguo", "youmi", "adfraud", "clicker"]),
    ("Riskware", ["riskware", "pua", "potentially unwanted", "hacktool", "root", "monitor",
                  "remoteadmin", "tool"]),
]

# Tu chung chung (khong phai ten ho). Ten ho uu tien hon: 'Anatsa' + tag 'dropper' -> Banking.
GENERIC_KEYWORDS = {
    "ransom", "ransomware", "locker", "rat", "backdoor", "spyware", "stalkerware", "spy",
    "stealer", "infostealer", "dropper", "loader", "downloader", "trojandropper", "bank",
    "banker", "banking", "trojanbanker", "sms", "smssend", "tollfraud", "fleeceware", "adware",
    "adfraud", "clicker", "riskware", "pua", "potentially unwanted", "hacktool", "root",
    "monitor", "remoteadmin", "tool",
}

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokens(text):
    return set(_TOKEN_RE.findall(text))


def categorize(signature, tags=()):
    """Tra ve ten nhom (mot phan tu cua MALWARE_GROUPS) hoac None neu khong du can cu.

    So khop theo NGUYEN TU (tach theo ky tu khong phai chu/so) de 'rat' khop 'SpyNote RAT'
    nhung khong khop 'Pirate', 'locker' khong khop 'AdBlocker'. Tu khoa nhieu tu
    ('potentially unwanted') so khop nguyen cum.
    """
    text = " ".join([signature or ""] + [t for t in (tags or []) if t]).lower()
    toks = _tokens(text)
    if not toks:
        return None
    for generic in (False, True):          # luot 1: ten ho; luot 2: tu chung chung
        for group, kws in CATEGORY_KEYWORDS:
            for kw in kws:
                if (kw in GENERIC_KEYWORDS) != generic:
                    continue
                if (" " in kw and kw in text) or kw in toks:
                    return group
    return None


def check_labels(labels, allowed=None):
    """Bao loi neu co nhan ngoai tap cho phep (mac dinh CLASSES). Tra ve tap nhan."""
    allowed = set(CLASSES if allowed is None else allowed)
    labels = set(labels)
    bad = labels - allowed
    if bad:
        raise ValueError("Nhan ngoai danh sach lop: %s (cho phep: %s)" % (sorted(bad), sorted(allowed)))
    return labels
