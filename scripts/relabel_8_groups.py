r"""Gan lai nhan 8 nhom cho mau da co trong dataset/raw_apk/malicious/<nhom>/.

Vi sao can: truoc 05/12/2026 Tang 1 chi co 4 nhom doc, nen fetch_androtruth.py don moi mau
Trojan-Spy / Backdoor / Trojan-Dropper / Trojan-Ransom vao "Riskware", va download_malwarebazaar.py
xep SpyNote/RAT vao "Riskware". Script nay doc lai can cu va chuyen mau sang dung nhom.

Thu tu can cu (manh -> yeu):
  1. AndroTruth (nhan tu bao cao chuyen gia) - neu SHA256 co trong AndroTruth.csv
  2. signature + tags cua MalwareBazaar (get_info, can ABUSECH_AUTH_KEY) hoac cot signature/tags
     trong malware_manifest.csv
  3. khong co can cu -> GIU NGUYEN thu muc hien tai, ghi "giu_nguyen" de ban tu xem.

Mac dinh CHI IN KE HOACH (khong di chuyen gi). Them --apply de chuyen tep va cap nhat
malware_manifest.csv (sao luu .bak truoc khi ghi).

CHAY (PowerShell, tai thu muc goc repo):
  .\venv\Scripts\python.exe scripts\relabel_8_groups.py                 # xem ke hoach
  .\venv\Scripts\python.exe scripts\relabel_8_groups.py --online        # hoi them MalwareBazaar
  .\venv\Scripts\python.exe scripts\relabel_8_groups.py --apply         # chuyen that
"""
import argparse
import csv
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scanner.classes import MALWARE_GROUPS, categorize  # noqa: E402
from scripts import fetch_androtruth as fa  # noqa: E402

MAL_ROOT = ROOT / "dataset" / "raw_apk" / "malicious"
MANIFEST = ROOT / "malware_manifest.csv"
MANIFEST_FIELDS = fa.MANIFEST_FIELDS
PLAN_OUT = ROOT / "dataset" / "relabel_8_groups_plan.csv"


def scan_apks(root):
    """[(sha256, nhom_hien_tai, path)] - nhom = ten thu muc con."""
    out = []
    if not Path(root).is_dir():
        return out
    for d in sorted(Path(root).iterdir()):
        if d.is_dir():
            for p in sorted(d.glob("*.apk")):
                out.append((p.stem.lower(), d.name, p))
    return out


def read_manifest(path):
    if not Path(path).exists():
        return {}
    with open(path, encoding="utf-8-sig", newline="") as f:
        return {r["sha256"].strip().lower(): r for r in csv.DictReader(f)}


def decide(sha, current, androtruth, manifest_row=None, bazaar_info=None):
    """Tra ve (nhom_moi, nguon_can_cu, ghi_chu). nhom_moi == current neu khong doi."""
    if sha in androtruth:
        r = androtruth[sha]
        if r["lop"]:
            return r["lop"], "androtruth", "%s (%s)" % (r["nhom_androtruth"], r["ho"])
        return current, "giu_nguyen", "AndroTruth '%s' (%s) khong du can cu" % (r["nhom_androtruth"], r["ho"])
    if bazaar_info:
        g = categorize(bazaar_info.get("signature"), bazaar_info.get("tags") or [])
        if g:
            return g, "malwarebazaar_signature", "%s %s" % (bazaar_info.get("signature"), bazaar_info.get("tags"))
    if manifest_row and (manifest_row.get("signature") or manifest_row.get("tags")):
        tags = [t for t in (manifest_row.get("tags") or "").replace(";", " ").split() if t]
        g = categorize(manifest_row.get("signature"), tags)
        if g:
            return g, "manifest_signature", "%s %s" % (manifest_row.get("signature"), manifest_row.get("tags"))
    return current, "giu_nguyen", "khong co signature/tags"


def load_androtruth_index(path=None):
    """{sha256: dong AndroTruth}; dong co Category khong map duoc van giu (lop=None) de bao cao."""
    import io
    import urllib.request
    if path and Path(path).exists():
        text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    else:
        with urllib.request.urlopen(fa.CSV_URL, timeout=60) as r:
            text = r.read().decode("utf-8-sig", errors="replace")
    idx = {}
    for r in csv.DictReader(io.StringIO(text)):
        sha = (r.get("File hash") or "").strip().lower()
        if len(sha) == 64:
            idx[sha] = {"lop": fa.map_category(r.get("Category")), "ho": (r.get("Reported family") or "").strip(),
                        "nhom_androtruth": (r.get("Category") or "").strip()}
    return idx


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=str(MAL_ROOT))
    ap.add_argument("--manifest", default=str(MANIFEST))
    ap.add_argument("--androtruth-csv", help="AndroTruth.csv da tai (mac dinh tai tu GitHub)")
    ap.add_argument("--online", action="store_true", help="Hoi MalwareBazaar get_info cho mau khong co trong AndroTruth")
    ap.add_argument("--apply", action="store_true", help="Chuyen tep + cap nhat manifest (mac dinh chi in ke hoach)")
    a = ap.parse_args(argv)

    apks = scan_apks(a.root)
    if not apks:
        sys.exit("Khong thay APK nao trong %s" % a.root)
    manifest = read_manifest(a.manifest)
    androtruth = load_androtruth_index(a.androtruth_csv)
    bazaar = None
    if a.online:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
        bazaar = fa.Bazaar(os.environ.get("ABUSECH_AUTH_KEY") or os.environ.get("MALWAREBAZAAR_AUTH_KEY"))

    plan = []
    for sha, current, path in apks:
        info = None
        if bazaar and sha not in androtruth:
            try:
                info = bazaar.info(sha)
            except Exception as e:  # mang loi -> dung can cu offline
                print("  [canh bao] get_info %s...: %s" % (sha[:12], e))
        new, source, note = decide(sha, current, androtruth, manifest.get(sha), info)
        plan.append({"sha256": sha, "nhom_cu": current, "nhom_moi": new, "can_cu": source,
                     "ghi_chu": note, "path": str(path)})

    moves = [p for p in plan if p["nhom_moi"] != p["nhom_cu"]]
    print("Tong %d mau; %d mau doi nhom." % (len(plan), len(moves)))
    print("Chuyen nhom:", dict(Counter("%s -> %s" % (p["nhom_cu"], p["nhom_moi"]) for p in moves)))
    print("Khong du can cu (giu nguyen):", dict(Counter(p["nhom_cu"] for p in plan if p["can_cu"] == "giu_nguyen")))
    after = Counter(p["nhom_moi"] for p in plan)
    print("\nSo mau moi nhom SAU khi gan lai:")
    for g in MALWARE_GROUPS:
        print("  %-11s %4d" % (g, after.get(g, 0)))

    PLAN_OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(PLAN_OUT, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(plan[0]))
        w.writeheader()
        w.writerows(plan)
    print("\nDa ghi ke hoach: %s" % PLAN_OUT)

    if not a.apply:
        print("CHUA chuyen gi. Xem ke hoach roi chay lai voi --apply.")
        return plan

    for p in moves:
        dest = Path(a.root) / p["nhom_moi"] / Path(p["path"]).name
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            print("  [bo qua] da ton tai: %s" % dest)
            continue
        shutil.move(p["path"], dest)
    if Path(a.manifest).exists():
        shutil.copy2(a.manifest, str(a.manifest) + ".bak")
    by_sha = {p["sha256"]: p for p in plan}
    rows = list(manifest.values())
    for sha, p in by_sha.items():
        row = manifest.get(sha)
        if row is None:
            row = {k: "" for k in MANIFEST_FIELDS}
            row["sha256"] = sha
            rows.append(row)
        if p["nhom_moi"] != row.get("nhom") or p["can_cu"] != "giu_nguyen":
            row["nhom"] = p["nhom_moi"]
            if p["can_cu"] != "giu_nguyen":
                row["nguon_nhan"] = p["can_cu"]
    with open(a.manifest, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=MANIFEST_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print("Da chuyen %d tep va cap nhat %s (ban cu: .bak)." % (len(moves), a.manifest))
    print("Buoc tiep: chay lai build_static_dataset.py va audit_static_dataset.py.")
    return plan


if __name__ == "__main__":
    main()
