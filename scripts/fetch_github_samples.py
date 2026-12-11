r"""
fetch_github_samples.py  (10/12/2026)
Bo sung mau ma doc Android tu cac kho GitHub CONG KHAI (nguon mo, khong can tai khoan):
  - ashishb/android-malware        : ~300 APK, moi thu muc mot ho
  - sk3ptre/AndroidMalware_2018..2022 : moi tep zip mot chien dich (mat khau 'infected')

Nhom gan bang scanner.classes.categorize() tu TEN THU MUC / TEN CHIEN DICH (tach camelCase,
bo tien to thang), cong them bang EXTRA_MAP cho mot so chien dich noi tieng ma ten khong chua
tu khoa. Mau khong xep duoc nhom thi BO QUA va ghi vao log de xem lai, khong doan.
Moi tep duoc kiem cau truc APK (AndroidManifest.xml + classes*.dex) truoc khi ghi.
Chi GHI tep de phan tich tinh, khong chay.

CHAY (thu muc goc du an):
  .\venv\Scripts\python.exe -B scripts\fetch_github_samples.py --plan    (chi liet ke, khong tai)
  .\venv\Scripts\python.exe -B scripts\fetch_github_samples.py           (tai that)
"""
import argparse
import csv
import hashlib
import io
import os
import re
import sys
import time
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scanner.classes import categorize  # noqa: E402

REPOS = ["ashishb/android-malware"] + ["sk3ptre/AndroidMalware_%d" % y for y in range(2018, 2023)]
DEST = ROOT / "dataset" / "raw_apk" / "malicious"
MANIFEST = ROOT / "dataset" / "raw_apk" / "manifest.csv"
LOG = ROOT / "dataset" / "raw_apk" / "github_samples_log.csv"
PASSWORDS = [b"infected", b"virus", None]
MAX_BYTES = 100 * 1024 * 1024
UA = {"User-Agent": "AndroWall-Research/1.0"}

# Chien dich/ho noi tieng ma ten khong chua tu khoa cua classes.py (nguon: mo ta cong khai cua ho)
EXTRA_MAP = {
    "domestickitten": "Spyware", "bahamut": "Spyware", "pegasus": "Spyware", "chrysaor": "Spyware",
    "exodus": "Spyware", "skygofree": "Spyware", "dragonegg": "Spyware", "hornbill": "Spyware",
    "sunbird": "Spyware", "goldenrat": "RAT", "lodarat": "RAT", "cosmosrat": "RAT", "ahmyth": "RAT",
    "flubot": "Banking", "cabassous": "Banking", "eventbot": "Banking", "ginp": "Banking",
    "brata": "Banking", "oscorp": "Banking", "blackrock": "Banking", "teabot": "Banking",
    "joker": "SMS", "billingfraud": "SMS", "fakeinst": "SMS", "simplocker": "Ransomware",
    "koler": "Ransomware", "lockerpin": "Ransomware", "doublelocker": "Ransomware",
    "hiddenad": "Adware", "hiddad": "Adware", "xhelper": "Dropper", "necro": "Dropper",
    "badnews": "Adware", "triada": "RAT",
    # Adware / quang cao, click gian lan
    "adultswine": "Adware", "clickfraud": "Adware", "hiddenapp": "Adware", "aggressiveads": "Adware",
    "barcodead": "Adware", "adware": "Adware", "infectiousads": "Adware", "malvertising": "Adware",
    "xtaoad": "Adware", "beitad": "Adware", "agentsmith": "Adware", "fraudpushnotifications": "Adware",
    # Banking
    "blackrose": "Banking", "mysterybot": "Banking", "fakebankers": "Banking", "riltok": "Banking",
    "gplayed": "Banking", "xloader": "Banking", "roamingmantis": "Banking", "coybot": "Banking",
    "brazking": "Banking", "sharkbot": "Banking", "xeno": "Banking", "zanubis": "Banking",
    "bianlian": "Banking", "ubel": "Banking", "indianbanks": "Banking", "geost": "Banking",
    "mazarbot": "Banking",
    # Spyware / APT giam sat
    "darkcaracal": "Spyware", "henbox": "Spyware", "kevdroid": "Spyware", "lipizzan": "Spyware",
    "stealthmango": "Spyware", "tarambuka": "Spyware", "triout": "Spyware", "zoopark": "Spyware",
    "bitterapt": "Spyware", "donot": "Spyware", "scarletmimic": "Spyware", "strongpity": "Spyware",
    "targetedsurveillance": "Spyware", "farseer": "Spyware", "stealjob": "Spyware",
    "2fastealer": "Spyware", "facebookcredsteal": "Spyware", "mandrake": "Spyware",
    # SMS / tru tien thue bao
    "darkherring": "SMS", "grifthorse": "SMS", "subscriberfraud": "SMS", "dropdialer": "SMS",
    "jssmsers": "SMS", "rumms": "SMS",
    # Dropper / Downloader
    "camscanner": "Dropper", "rootnik": "Dropper",
    # RAT / backdoor
    "obad": "RAT",
    # Riskware (dao tien ao, root)
    "hiddenminer": "Riskware", "cryptominer": "Riskware", "cryptomining": "Riskware",
    "rootingmalware": "Riskware",
}
MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september",
          "october", "november", "december", "jan", "feb", "mar", "apr", "jun", "jul", "aug",
          "sep", "sept", "oct", "nov", "dec")


def label_from_name(name):
    """'aprilBrata.zip' -> Banking; 'Android.Spy.277.origin' -> Spyware; khong ro -> None."""
    base = re.sub(r"\.(zip|apk)$", "", name, flags=re.I)
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", base)
    words = re.sub(r"[^A-Za-z0-9]+", " ", words).lower().split()
    if words and words[0] in MONTHS:
        words = words[1:]
    joined = "".join(words)
    for key, grp in EXTRA_MAP.items():
        if key in joined:
            return grp
    return categorize(" ".join(words + [joined]), [])


def gh_json(url):
    for i in range(4):
        r = requests.get(url, headers=UA, timeout=60)
        if r.status_code == 200:
            return r.json()
        print("   GitHub %s -> HTTP %d, thu lai" % (url, r.status_code))
        time.sleep(10 * (i + 1))
    r.raise_for_status()


def list_repo(repo):
    meta = gh_json("https://api.github.com/repos/%s" % repo)
    branch = meta["default_branch"]
    tree = gh_json("https://api.github.com/repos/%s/git/trees/%s?recursive=1" % (repo, branch))
    return branch, [t for t in tree.get("tree", []) if t["type"] == "blob"]


def is_apk(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
    except zipfile.BadZipFile:
        return False
    return "AndroidManifest.xml" in names and any(n.startswith("classes") and n.endswith(".dex") for n in names)


def unpack_zip(data):
    """Tra ve danh sach (ten, bytes) cac tep trong zip co mat khau; giai nen trong bo nho."""
    import pyzipper
    out = []
    with pyzipper.AESZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if info.is_dir() or info.file_size > MAX_BYTES:
                continue
            for pw in PASSWORDS:
                try:
                    z.setpassword(pw)
                    out.append((info.filename, z.read(info)))
                    break
                except RuntimeError:
                    continue
                except Exception:
                    break
    return out


def candidates(repo, files):
    """(ten_dung_de_gan_nhan, duong_dan_trong_repo, kieu) cho moi tep co the la mau."""
    out = []
    for f in files:
        p = f["path"]
        if f.get("size", 0) > MAX_BYTES or p.startswith(".github") or "/." in p or p.startswith("."):
            continue
        low = p.lower()
        if low.endswith((".md", ".pdf", ".txt", ".yaml", ".yml", ".ds_store", "readme", ".png", ".jpg")):
            continue
        if repo.startswith("sk3ptre/"):
            if low.endswith(".zip"):
                out.append((Path(p).name, p, "zip"))
        else:
            top = p.split("/")[0]
            parent = p.split("/")[-2] if "/" in p else top
            out.append(("%s %s" % (top, parent), p, "zip" if low.endswith(".zip") else "file"))
    return out


def existing():
    have = set()
    if DEST.exists():
        for d in DEST.iterdir():
            if d.is_dir():
                have |= {f.stem for f in d.iterdir() if f.suffix == ".apk"}
    return have


def append(path, fields, rows):
    new = not path.exists() or path.stat().st_size == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", action="store_true", help="chi liet ke ung vien va nhom, khong tai")
    ap.add_argument("--repos", default=",".join(REPOS))
    a = ap.parse_args()

    have = existing()
    stats = Counter()
    for repo in [r.strip() for r in a.repos.split(",") if r.strip()]:
        print("== %s" % repo)
        try:
            branch, files = list_repo(repo)
        except Exception as e:
            print("   bo qua repo: %s" % e)
            continue
        cands = candidates(repo, files)
        plan = Counter(label_from_name(n) for n, _, _ in cands)
        print("   %d ung vien; du kien nhom: %s" % (len(cands), dict(plan)))
        if a.plan:
            unk = sorted({n for n, _, _ in cands if label_from_name(n) is None})
            print("   khong ro nhom (bo qua):", unk[:40], "..." if len(unk) > 40 else "")
            continue
        for name, path, kind in cands:
            grp = label_from_name(name)
            log = {"repo": repo, "path": path, "nhom": grp or "", "sha256": "", "trang_thai": ""}
            if grp is None:
                log["trang_thai"] = "khong_ro_nhom"
                append(LOG, list(log), [log]); stats["khong_ro_nhom"] += 1
                continue
            url = "https://raw.githubusercontent.com/%s/%s/%s" % (repo, branch, requests.utils.quote(path))
            try:
                r = requests.get(url, headers=UA, timeout=180)
                r.raise_for_status()
                blobs = unpack_zip(r.content) if kind == "zip" else [(path, r.content)]
            except Exception as e:
                log["trang_thai"] = "loi: %s" % type(e).__name__
                append(LOG, list(log), [log]); stats["loi"] += 1
                continue
            for inner, data in blobs:
                row = dict(log)
                if not is_apk(data):
                    row["trang_thai"] = "khong_phai_apk"
                    stats["khong_phai_apk"] += 1
                    append(LOG, list(row), [row])
                    continue
                sha = hashlib.sha256(data).hexdigest()
                row["sha256"] = sha
                if sha in have:
                    row["trang_thai"] = "trung"
                else:
                    out = DEST / grp / (sha + ".apk")
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(data)
                    have.add(sha)
                    row["trang_thai"] = "da_tai"
                    append(MANIFEST, ["sha256", "category", "signature", "source", "downloaded_at", "path"],
                           [{"sha256": sha, "category": grp, "signature": name, "source": "GitHub:" + repo,
                             "downloaded_at": datetime.now().isoformat(), "path": str(out)}])
                    print("   [%s] %s  (%s)" % (grp, sha[:16], name[:50]))
                stats[row["trang_thai"]] += 1
                append(LOG, list(row), [row])
            time.sleep(0.5)
    print("Tong:", dict(stats))


if __name__ == "__main__":
    sys.exit(main())
