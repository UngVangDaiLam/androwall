r"""
label_unknown_with_vt.py  (10/12/2026)
Bo sung cac nhom it mau (Adware, Riskware, Dropper, Ransomware) tu nhung mau APK tren
MalwareBazaar KHONG ghi ten ho (categorize() tra None nen download_malwarebazaar.py bo qua).

Cach lam (chi nguon mo + khoa VirusTotal mien phi da co trong .env):
  1) Lay danh sach APK MalwareBazaar (theo tag + file_type apk), giu mau chua co va chua xep nhom.
  2) Tra HASH tren VirusTotal (khong tai file len), doc popular_threat_classification:
     nhom VT pho bien nhat (bo qua 'trojan' chung chung) -> anh xa sang 8 nhom cua du an.
     Chi nhan khi >= --min-votes engine dong y nhom do.
  3) Chi tai tu MalwareBazaar nhung mau roi vao --groups.
Ket qua tra VT luu dataset/raw_apk/vt_labels_mb.csv (chay lai se bo qua hash da tra).

Luu y bao cao: day la nhan theo dong thuan engine VirusTotal (AVClass-kieu), khong phai nhan chuyen gia.

CHAY:
  .\venv\Scripts\python.exe -B scripts\label_unknown_with_vt.py --max-vt 400
"""
import argparse
import csv
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")
os.environ.setdefault("MALWAREBAZAAR_AUTH_KEY", os.getenv("ABUSECH_AUTH_KEY", ""))
import download_malwarebazaar as mb  # noqa: E402
from scanner.classes import categorize  # noqa: E402

DEST = ROOT / "dataset" / "raw_apk" / "malicious"
CACHE = ROOT / "dataset" / "raw_apk" / "vt_labels_mb.csv"
MANIFEST = ROOT / "dataset" / "raw_apk" / "manifest.csv"
VT_URL = "https://www.virustotal.com/api/v3/files/{}"
TAGS = ["apk", "adware", "riskware", "pua", "dropper", "downloader", "trojan", "android",
        "banker", "spyware", "sms", "ransomware", "locker"]

# Nhom VirusTotal (popular_threat_category) -> nhom du an
VT_MAP = {
    "adware": "Adware", "pua": "Riskware", "hacktool": "Riskware", "miner": "Riskware",
    "riskware": "Riskware", "dropper": "Dropper", "downloader": "Dropper",
    "ransomware": "Ransomware", "banker": "Banking", "spyware": "Spyware", "sms": "SMS",
}
CACHE_FIELDS = ["sha256", "mb_signature", "mb_tags", "vt_label", "vt_categories", "nhom", "vt_luc"]


def read_cache():
    if not CACHE.exists():
        return {}
    with open(CACHE, encoding="utf-8") as f:
        return {r["sha256"]: r for r in csv.DictReader(f)}


def append(path, fields, row):
    new = not path.exists() or path.stat().st_size == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)


def family_group(label):
    """Nhom theo TEN HO trong nhan VT (vd 'trojan.ahmyth/abrisk' -> RAT); None neu nhan khong co ten ho
    nao trong scanner/classes.py. Uu tien hon nhom VT vi nhom VT hay nhieu (AhMyth bi goi 'dropper')."""
    from scanner.classes import CATEGORY_KEYWORDS, GENERIC_KEYWORDS
    toks = set(re.findall(r"[a-z0-9]+", (label or "").lower()))
    for grp, kws in CATEGORY_KEYWORDS:
        if any(k in toks for k in kws if k not in GENERIC_KEYWORDS):
            return grp
    return None


def vt_group(attrs, min_votes):
    ptc = attrs.get("popular_threat_classification") or {}
    cats = sorted(ptc.get("popular_threat_category") or [], key=lambda c: -c.get("count", 0))
    label = ptc.get("suggested_threat_label") or ""
    fam = family_group(label)
    if fam:
        return fam, label, cats
    for c in cats:
        v = (c.get("value") or "").lower()
        if v == "trojan":
            continue
        if v in VT_MAP and c.get("count", 0) >= min_votes:
            return VT_MAP[v], label, cats
        break
    return None, label, cats


def collect():
    seen = {}
    for t in TAGS:
        for d in mb.fetch_tag(t, 500):
            seen[d["sha256_hash"]] = d
        time.sleep(1)
    try:
        r = mb.api_post({"query": "get_file_type", "file_type": "apk", "limit": 1000}, timeout=120)
        for d in r.get("data") or []:
            seen.setdefault(d["sha256_hash"], d)
    except Exception as e:
        print("   get_file_type apk: %s" % type(e).__name__)
    return seen


def existing():
    have = set()
    for d in DEST.iterdir():
        if d.is_dir():
            have |= {f.stem for f in d.iterdir() if f.suffix == ".apk"}
    return have


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--groups", default="Adware,Riskware,Dropper,Ransomware")
    ap.add_argument("--max-vt", type=int, default=400, help="so lan tra VT toi da lan nay (mien phi ~500/ngay)")
    ap.add_argument("--vt-delay", type=float, default=16.0)
    ap.add_argument("--min-votes", type=int, default=3)
    a = ap.parse_args()
    groups = {g.strip() for g in a.groups.split(",") if g.strip()}
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        sys.exit("Thieu VT_API_KEY trong .env")

    cache, have = read_cache(), existing()
    cands = collect()
    todo = [d for s, d in cands.items()
            if s not in have and categorize(d.get("signature"), d.get("tags") or []) is None]
    print("Ung vien MB: %d; chua co va khong ro ho: %d; da tra VT truoc do: %d"
          % (len(cands), len(todo), sum(1 for d in todo if d["sha256_hash"] in cache)))

    s = requests.Session()
    s.headers.update({"x-apikey": key})
    stats, used = Counter(), 0
    for d in todo:
        sha = d["sha256_hash"]
        row = cache.get(sha)
        if row is None:
            if used >= a.max_vt:
                continue
            used += 1
            try:
                r = s.get(VT_URL.format(sha), timeout=60)
                if r.status_code == 429:
                    print("   VT het han muc, dung tra.")
                    used = a.max_vt
                    continue
                attrs = r.json().get("data", {}).get("attributes", {}) if r.status_code == 200 else {}
            except requests.RequestException as e:
                print("   VT loi %s" % type(e).__name__)
                attrs = {}
            grp, label, cats = vt_group(attrs, a.min_votes) if attrs else (None, "", [])
            row = {"sha256": sha, "mb_signature": d.get("signature") or "",
                   "mb_tags": ";".join(d.get("tags") or []), "vt_label": label,
                   "vt_categories": ";".join("%s:%s" % (c.get("value"), c.get("count")) for c in cats),
                   "nhom": grp or "", "vt_luc": datetime.now().isoformat(timespec="seconds")}
            append(CACHE, CACHE_FIELDS, row)
            cache[sha] = row
            time.sleep(a.vt_delay)
        grp = row["nhom"]
        stats["vt_" + (grp or "khong_ro")] += 1
        if grp not in groups:
            continue
        try:
            data = mb.download_sample(sha)
        except requests.RequestException:
            data = None
        if not data:
            stats["tai_loi"] += 1
            continue
        out = DEST / grp / (sha + ".apk")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        have.add(sha)
        append(MANIFEST, ["sha256", "category", "signature", "source", "downloaded_at", "path"],
               {"sha256": sha, "category": grp, "signature": row["vt_label"],
                "source": "MalwareBazaar+VT", "downloaded_at": datetime.now().isoformat(), "path": str(out)})
        stats["da_tai_" + grp] += 1
        print("   [%s] %s  (VT: %s)" % (grp, sha[:16], row["vt_label"]))
        time.sleep(1)
    print("Tong:", dict(stats), "| so lan tra VT lan nay:", used)


if __name__ == "__main__":
    sys.exit(main())
