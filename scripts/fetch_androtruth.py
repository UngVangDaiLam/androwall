r"""Mo rong tap ma doc cho Tang 1/2 bang danh sach AndroTruth (RAID 2026).

AndroTruth (https://github.com/bhpiamnothing/ThreatIntel-Andro-Dataset) cho 8.172 SHA256 ma doc
Android, moi mau co ho ma doc lay tu BAO CAO CHUYEN GIA (McAfee, Kaspersky, ESET...), nhom
(Trojan-Banker, Trojan-SMS, Adware...) va ngay gui VirusTotal dau tien (2016-2025).
Kho APK cua ho can xin quyen; script nay chi dung DANH SACH HASH + NHAN, con APK thi lay tu
MalwareBazaar (neu MalwareBazaar co mau do) bang khoa ABUSECH_AUTH_KEY trong .env.

Vi sao: nhan hien tai cua 65 mau lay theo ten thu muc va khong co ngay; AndroTruth cho nhan
ho tin cay hon va ngay de chia train/test theo thoi gian (thi nghiem do troi).

Anh xa nhom AndroTruth -> 5 lop hien tai cua Tang 1 (ghi ro trong manifest, cot tags):
  Trojan-Banker -> Banking | Trojan-SMS -> SMS | Adware, Trojan-Clicker -> Adware
  RiskTool, Trojan-Spy, Backdoor, Trojan, Trojan-Dropper/Downloader, Trojan-Ransom... -> Riskware
  (giong quy uoc cu cua extract_malware.py: spyware/RAT xep vao Riskware). Mau nhieu nhom lay
  theo uu tien Banking > SMS > Adware > Riskware.

CHAY (thu muc goc du an; dataset\raw_apk\malicious da duoc loai tru Defender):
  .\venv\Scripts\python.exe scripts\fetch_androtruth.py --plan                 (chi in ke hoach chon mau)
  .\venv\Scripts\python.exe scripts\fetch_androtruth.py --check --per-class 40 (hoi MalwareBazaar mau nao co)
  .\venv\Scripts\python.exe scripts\fetch_androtruth.py --download --per-class 40
  .\venv\Scripts\python.exe scripts\fetch_androtruth.py --fill-existing        (dien signature/tags/ngay
                                                                                 cho mau cu con trong)
  .\venv\Scripts\python.exe scripts\fetch_androtruth.py --from-github          (tai cac APK ma kho
                                    AndroTruth tu dang trong thu muc apks/ - khong can khoa abuse.ch)
Chay lai bao nhieu lan cung duoc: mau da co (theo SHA256) duoc bo qua; nhat ky o
dataset\raw_apk\androtruth_log.csv. Mau giai nen duoc kiem lai SHA256 truoc khi ghi.
KHONG cai, KHONG chay APK. KHONG dua mau len GitHub.
"""
import argparse
import csv
import hashlib
import io
import os
import random
import sys
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Kho da doi ten (ThreatIntel-Andro-Dataset -> AndroTruth-Dataset), nhanh mac dinh la main.
REPO = "bhpiamnothing/AndroTruth-Dataset"
RAW_BASE = "https://raw.githubusercontent.com/%s/main/" % REPO
CSV_URL = RAW_BASE + "AndroTruth.csv"
TREE_URL = "https://api.github.com/repos/%s/git/trees/main" % REPO
API_URL = "https://mb-api.abuse.ch/api/v1/"
PASSWORD = b"infected"
from scanner.classes import MALWARE_GROUPS
CLASSES = tuple(MALWARE_GROUPS)
MANIFEST_FIELDS = ["sha256", "nhom", "signature", "tags", "nguoi_dang", "ngay", "nguon_nhan"]
LOG_FIELDS = ["sha256", "lop", "ho", "nhom_androtruth", "ngay", "trang_thai", "ghi_chu"]
MAX_BYTES = 100 * 1024 * 1024


def map_category(category):
    """Nhom Kaspersky cua AndroTruth -> 8 nhom cua AndroWall (scanner/classes.py).

    Mot mau co the mang nhieu nhom; uu tien nhom cu the/nguy hiem hon:
    Banker > Ransom > SMS > Backdoor > Spy/PSW > Dropper/Downloader > Adware/Clicker > RiskTool.
    'Trojan' chung chung, FakeAV, Proxy khong du can cu -> None (khong dung de train).
    """
    parts = {p.strip() for p in (category or "").split(";") if p.strip()}
    for keys, group in (({"Trojan-Banker"}, "Banking"),
                        ({"Trojan-Ransom"}, "Ransomware"),
                        ({"Trojan-SMS"}, "SMS"),
                        ({"Backdoor"}, "RAT"),
                        ({"Trojan-Spy", "Trojan-PSW"}, "Spyware"),
                        ({"Trojan-Dropper", "Trojan-Downloader"}, "Dropper"),
                        ({"Adware", "Trojan-Clicker"}, "Adware"),
                        ({"RiskTool"}, "Riskware")):
        if parts & keys:
            return group
    return None


def norm_date(value):
    """'2024/2/9' -> '2024-02-09'; sai dinh dang -> ''."""
    try:
        y, m, d = (int(x) for x in str(value).strip().replace("-", "/").split("/")[:3])
        return "%04d-%02d-%02d" % (y, m, d)
    except (ValueError, TypeError):
        return ""


def load_androtruth(path=None, opener=None):
    if path and Path(path).exists():
        text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    else:
        import urllib.request
        opener = opener or urllib.request.urlopen
        with opener(CSV_URL, timeout=60) as r:
            text = r.read().decode("utf-8-sig", errors="replace")
    rows = []
    for r in csv.DictReader(io.StringIO(text)):
        sha = (r.get("File hash") or "").strip().lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            continue
        cls = map_category(r.get("Category"))
        if cls is None:
            continue
        rows.append({"sha256": sha, "lop": cls, "ho": (r.get("Reported family") or "").strip(),
                     "nhom_androtruth": (r.get("Category") or "").strip(),
                     "ngay": norm_date(r.get("First Submission date")),
                     "nguon": (r.get("Source") or "").strip()})
    return rows


def plan(rows, per_class, max_per_family, seed=7, exclude=()):
    """Chon mau can bang theo lop, gioi han moi ho, rai deu theo nam (de chia theo thoi gian).

    Godfather co 1.173 mau: khong gioi han thi mot ho chiem gan het lop Banking va mo hinh
    hoc 'nhan ra Godfather' thay vi 'nhan ra ma doc ngan hang'.
    """
    rng = random.Random(seed)
    exclude = set(exclude)
    chosen = {}
    for cls in CLASSES:
        pool = [r for r in rows if r["lop"] == cls and r["sha256"] not in exclude]
        by_year = defaultdict(list)
        for r in pool:
            by_year[r["ngay"][:4] or "?"].append(r)
        for lst in by_year.values():
            rng.shuffle(lst)
        fam_count, picked = Counter(), []
        # Lay vong tron qua cac nam de khong don het vao nam nhieu mau nhat.
        while len(picked) < per_class and any(by_year.values()):
            for year in sorted(by_year):
                lst = by_year[year]
                while lst:
                    r = lst.pop()
                    if fam_count[r["ho"].lower()] < max_per_family:
                        fam_count[r["ho"].lower()] += 1
                        picked.append(r)
                        break
                if len(picked) >= per_class:
                    break
            by_year = {y: l for y, l in by_year.items() if l}
        chosen[cls] = picked
    return chosen


def read_hashes(path):
    """SHA256 tu tep: moi dong mot hash, hoac CSV co cot 'sha256'. Bo dong sai dinh dang."""
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()
    if lines and "sha256" in lines[0].lower().split(","):
        values = [r.get("sha256", "") for r in csv.DictReader(io.StringIO(text))]
    else:
        values = [line.split(",")[0] for line in lines]
    out = []
    for v in values:
        v = v.strip().lower()
        if len(v) == 64 and all(c in "0123456789abcdef" for c in v) and v not in out:
            out.append(v)
    return out


def pick_hashes(rows, hashes, exclude=()):
    """{lop: [dong AndroTruth]} cho dung cac hash cho truoc (giu thu tu); hash khong co nhan bi bo."""
    at = {r["sha256"]: r for r in rows}
    chosen = {cls: [] for cls in CLASSES}
    for sha in hashes:
        if sha in at and sha not in set(exclude):
            chosen[at[sha]["lop"]].append(at[sha])
    return chosen


def existing_hashes(dest_root):
    return {p.stem.lower() for p in Path(dest_root).rglob("*.apk")} if Path(dest_root).exists() else set()


class Bazaar:
    def __init__(self, key, session=None, pause=1.0):
        if not key:
            raise SystemExit("[LOI] Thieu ABUSECH_AUTH_KEY trong .env (khoa tai https://auth.abuse.ch/).")
        if session is None:
            import requests
            session = requests.Session()
        self.s, self.key, self.pause = session, key, pause

    def _post(self, data, timeout=120):
        time.sleep(self.pause)  # lich su voi may chu abuse.ch
        r = self.s.post(API_URL, headers={"Auth-Key": self.key,
                                          "User-Agent": "AndroWall-Research/1.0 (do an sinh vien)"},
                        data=data, timeout=timeout)
        r.raise_for_status()
        return r

    def info(self, sha):
        j = self._post({"query": "get_info", "hash": sha}).json()
        if j.get("query_status") != "ok" or not j.get("data"):
            return None
        return j["data"][0]

    def file(self, sha):
        r = self._post({"query": "get_file", "sha256_hash": sha}, timeout=300)
        if r.headers.get("content-type", "").startswith("application/json"):
            return None   # {"query_status": "file_not_found"} ...
        return r.content


def unpack(zip_bytes, sha):
    """Giai nen ZIP AES cua MalwareBazaar vao BO NHO, kiem SHA256 va cau truc APK."""
    import pyzipper
    with pyzipper.AESZipFile(io.BytesIO(zip_bytes)) as z:
        z.setpassword(PASSWORD)
        names = [i for i in z.infolist() if not i.is_dir()]
        if len(names) != 1:
            raise ValueError("ZIP co %d tep" % len(names))
        if names[0].file_size > MAX_BYTES:
            raise ValueError("APK vuot %d MB" % (MAX_BYTES >> 20))
        data = z.read(names[0])
    return check_apk(data, sha)


def check_apk(data, sha):
    """SHA256 dung voi hash da chon + cau truc APK toi thieu. Tra lai data, sai thi ValueError."""
    if len(data) > MAX_BYTES:
        raise ValueError("APK vuot %d MB" % (MAX_BYTES >> 20))
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError("SHA256 khong khop")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as apk:
            listing = apk.namelist()
    except zipfile.BadZipFile:
        raise ValueError("khong phai ZIP/APK") from None
    if "AndroidManifest.xml" not in listing:
        raise ValueError("khong co AndroidManifest.xml")
    if not any(n.startswith("classes") and n.endswith(".dex") for n in listing):
        raise ValueError("khong co classes.dex")
    return data


def github_apk_hashes(opener=None):
    """SHA256 cua cac APK trong thu muc apks/ cua kho AndroTruth (ten tep = <sha256>.apk)."""
    import json
    import urllib.request
    opener = opener or urllib.request.urlopen

    def tree(url):
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "AndroWall-Research/1.0"})
        with opener(req, timeout=60) as r:
            return json.loads(r.read(20 * 1024 * 1024).decode("utf-8"))
    root = tree(TREE_URL)
    sub = [e for e in root.get("tree", []) if e.get("path") == "apks" and e.get("type") == "tree"]
    if not sub:
        return []
    listing = tree(TREE_URL.rsplit("/", 1)[0] + "/" + sub[0]["sha"])
    out = []
    for e in listing.get("tree", []):
        name = str(e.get("path", ""))
        stem = name[:-4].lower() if name.lower().endswith(".apk") else ""
        if e.get("type") == "blob" and len(stem) == 64 and all(c in "0123456789abcdef" for c in stem):
            out.append(stem)
    return sorted(set(out))


def download_github_apk(sha, opener=None):
    import urllib.request
    opener = opener or urllib.request.urlopen
    req = urllib.request.Request(RAW_BASE + "apks/%s.apk" % sha, headers={"User-Agent": "AndroWall-Research/1.0"})
    with opener(req, timeout=300) as r:
        data = r.read(MAX_BYTES + 1)
    return check_apk(data, sha)


def append_csv(path, fields, rows):
    path = Path(path)
    new = not path.exists() or path.stat().st_size == 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", newline="", encoding="utf-8-sig" if new else "utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerows(rows)


def fill_existing(manifest_path, bazaar, androtruth):
    """Dien signature/tags/ngay cho dong manifest con trong. Khong doi cot 'nhom' (nhan dang dung)."""
    path = Path(manifest_path)
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    at = {r["sha256"]: r for r in androtruth}
    changed = 0
    for row in rows:
        sha = row["sha256"].strip().lower()
        if row.get("ngay") and row.get("signature"):
            continue
        if sha in at:
            a = at[sha]
            row.update(signature=row.get("signature") or a["ho"], tags=row.get("tags") or a["nhom_androtruth"],
                       ngay=row.get("ngay") or a["ngay"], nguoi_dang=row.get("nguoi_dang") or "AndroTruth:" + a["nguon"])
            changed += 1
            continue
        try:
            d = bazaar.info(sha)
        except Exception as exc:
            print("  [LOI] %s %s" % (sha[:12], type(exc).__name__))
            continue
        if not d:
            print("  [KHONG CO] %s khong co tren MalwareBazaar" % sha[:12])
            continue
        row["signature"] = row.get("signature") or (d.get("signature") or "")
        row["tags"] = row.get("tags") or ",".join(d.get("tags") or [])
        row["nguoi_dang"] = row.get("nguoi_dang") or (d.get("reporter") or "")
        row["ngay"] = row.get("ngay") or (d.get("first_seen") or "")[:10]
        changed += 1
        print("  [OK] %s %s %s" % (sha[:12], row["signature"] or "-", row["ngay"]))
    if changed:
        backup = path.with_suffix(".csv.bak_truoc_dien")
        if not backup.exists():
            backup.write_bytes(path.read_bytes())
        with path.open("w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
    return changed


def from_github(rows, dest_root, manifest, log_path, hashes, downloader):
    """Tai cac APK kho AndroTruth tu dang, chi mau co nhan trong AndroTruth.csv, bo qua mau da co."""
    at = {r["sha256"]: r for r in rows}
    have = existing_hashes(dest_root)
    stats = Counter()
    for sha in hashes:
        r = at.get(sha)
        log = dict(r) if r else {"sha256": sha}
        if r is None:
            log.update(trang_thai="khong_co_nhan", ghi_chu="khong co trong AndroTruth.csv hoac nhom khong anh xa")
        elif sha in have:
            log.update(trang_thai="da_co")
        else:
            try:
                data = downloader(sha)
                out = Path(dest_root) / r["lop"] / (sha + ".apk")
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
                append_csv(manifest, MANIFEST_FIELDS, [{
                    "sha256": sha, "nhom": r["lop"], "signature": r["ho"],
                    "tags": "AndroTruth:" + r["nhom_androtruth"],
                    "nguoi_dang": "AndroTruth:" + r["nguon"], "ngay": r["ngay"],
                    "nguon_nhan": "androtruth_github"}])
                have.add(sha)
                log.update(trang_thai="da_tai", ghi_chu="github %.1f MB" % (len(data) / 1e6))
            except Exception as exc:
                log.update(trang_thai="loi", ghi_chu="%s: %s" % (type(exc).__name__, str(exc)[:120]))
        stats[log["trang_thai"]] += 1
        append_csv(log_path, LOG_FIELDS, [log])
        print("  [%s] %s %-8s %s" % (log["trang_thai"], sha[:12], log.get("lop", "-"), log.get("ho", "")[:20]))
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--download", action="store_true")
    mode.add_argument("--fill-existing", action="store_true")
    mode.add_argument("--from-github", action="store_true")
    ap.add_argument("--csv", help="AndroTruth.csv da tai (mac dinh tai tu GitHub)")
    ap.add_argument("--per-class", type=int, default=40)
    ap.add_argument("--max-per-family", type=int, default=5)
    ap.add_argument("--groups", help="chi lay cac nhom nay, cach nhau dau phay "
                                     "(vd Spyware,RAT,Dropper,Ransomware); mac dinh ca 8 nhom")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--hashes", help="tep danh sach SHA256 can lay (moi dong mot hash, hoac CSV co cot "
                                     "sha256) thay cho ke hoach tu chon; vd mau co nhan Tang 3")
    ap.add_argument("--dest-root", default=str(Path("dataset") / "raw_apk" / "malicious"))
    ap.add_argument("--manifest", default="malware_manifest.csv")
    ap.add_argument("--log", default=str(Path("dataset") / "raw_apk" / "androtruth_log.csv"))
    a = ap.parse_args(argv)
    groups = [g.strip() for g in (a.groups or "").split(",") if g.strip()]
    bad = [g for g in groups if g not in CLASSES]
    if bad:
        ap.error("--groups khong hop le: %s (chon trong %s)" % (bad, ", ".join(CLASSES)))

    rows = load_androtruth(a.csv)
    print("AndroTruth: %d mau; theo lop %s" % (len(rows), dict(Counter(r["lop"] for r in rows))))
    if a.fill_existing:
        from dotenv import load_dotenv
        load_dotenv()
        n = fill_existing(a.manifest, Bazaar(os.getenv("ABUSECH_AUTH_KEY")), rows)
        print("Da dien %d dong (ban cu: %s.bak_truoc_dien)" % (n, a.manifest))
        return
    if a.from_github:
        hashes = github_apk_hashes()
        print("Kho AndroTruth co %d APK trong apks/" % len(hashes))
        stats = from_github(rows, a.dest_root, a.manifest, a.log, hashes, download_github_apk)
        print("Tong:", dict(stats))
        return
    have = existing_hashes(a.dest_root)
    if a.hashes:
        chosen = pick_hashes(rows, read_hashes(a.hashes), exclude=have)
    else:
        chosen = plan(rows, a.per_class, a.max_per_family, a.seed, exclude=have)
    if groups:
        chosen = {cls: lst for cls, lst in chosen.items() if cls in groups}
    for cls, lst in chosen.items():
        years = Counter(r["ngay"][:4] for r in lst)
        print("  %-8s %3d mau, %2d ho, nam %s" % (cls, len(lst), len({r['ho'].lower() for r in lst}),
                                                  dict(sorted(years.items()))))
    if a.plan:
        return
    from dotenv import load_dotenv
    load_dotenv()
    bz = Bazaar(os.getenv("ABUSECH_AUTH_KEY"))
    stats = Counter()
    for cls, lst in chosen.items():
        for r in lst:
            sha, log = r["sha256"], dict(r)
            try:
                d = bz.info(sha)
                if not d:
                    log.update(trang_thai="khong_co_tren_mb")
                elif a.check:
                    log.update(trang_thai="co_tren_mb", ghi_chu=d.get("signature") or "")
                else:
                    blob = bz.file(sha)
                    if not blob:
                        log.update(trang_thai="khong_tai_duoc")
                    else:
                        data = unpack(blob, sha)
                        out = Path(a.dest_root) / cls / (sha + ".apk")
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(data)
                        append_csv(a.manifest, MANIFEST_FIELDS, [{
                            "sha256": sha, "nhom": cls, "signature": r["ho"],
                            "tags": "AndroTruth:" + r["nhom_androtruth"],
                            "nguoi_dang": "AndroTruth:" + r["nguon"], "ngay": r["ngay"],
                            "nguon_nhan": "androtruth"}])
                        log.update(trang_thai="da_tai", ghi_chu="%.1f MB" % (len(data) / 1e6))
            except Exception as exc:
                log.update(trang_thai="loi", ghi_chu="%s: %s" % (type(exc).__name__, str(exc)[:120]))
            stats[log["trang_thai"]] += 1
            append_csv(a.log, LOG_FIELDS, [log])
            print("  [%s] %s %-8s %-14s %s" % (log["trang_thai"], sha[:12], cls, r["ho"][:14], r["ngay"]))
    print("Tong:", dict(stats))


if __name__ == "__main__":
    sys.exit(main())
