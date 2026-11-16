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

CSV_URL = ("https://raw.githubusercontent.com/bhpiamnothing/ThreatIntel-Andro-Dataset/"
           "master/AndroTruth.csv")
API_URL = "https://mb-api.abuse.ch/api/v1/"
PASSWORD = b"infected"
CLASSES = ("Banking", "SMS", "Adware", "Riskware")
MANIFEST_FIELDS = ["sha256", "nhom", "signature", "tags", "nguoi_dang", "ngay", "nguon_nhan"]
LOG_FIELDS = ["sha256", "lop", "ho", "nhom_androtruth", "ngay", "trang_thai", "ghi_chu"]
MAX_BYTES = 100 * 1024 * 1024


def map_category(category):
    parts = {p.strip() for p in (category or "").split(";") if p.strip()}
    if "Trojan-Banker" in parts:
        return "Banking"
    if "Trojan-SMS" in parts:
        return "SMS"
    if parts & {"Adware", "Trojan-Clicker"}:
        return "Adware"
    return "Riskware" if parts else None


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
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError("SHA256 sau giai nen khong khop")
    with zipfile.ZipFile(io.BytesIO(data)) as apk:
        listing = apk.namelist()
    if "AndroidManifest.xml" not in listing:
        raise ValueError("khong co AndroidManifest.xml")
    if not any(n.startswith("classes") and n.endswith(".dex") for n in listing):
        raise ValueError("khong co classes.dex")
    return data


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


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--download", action="store_true")
    mode.add_argument("--fill-existing", action="store_true")
    ap.add_argument("--csv", help="AndroTruth.csv da tai (mac dinh tai tu GitHub)")
    ap.add_argument("--per-class", type=int, default=40)
    ap.add_argument("--max-per-family", type=int, default=5)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--dest-root", default=str(Path("dataset") / "raw_apk" / "malicious"))
    ap.add_argument("--manifest", default="malware_manifest.csv")
    ap.add_argument("--log", default=str(Path("dataset") / "raw_apk" / "androtruth_log.csv"))
    a = ap.parse_args(argv)

    rows = load_androtruth(a.csv)
    print("AndroTruth: %d mau; theo lop %s" % (len(rows), dict(Counter(r["lop"] for r in rows))))
    if a.fill_existing:
        from dotenv import load_dotenv
        load_dotenv()
        n = fill_existing(a.manifest, Bazaar(os.getenv("ABUSECH_AUTH_KEY")), rows)
        print("Da dien %d dong (ban cu: %s.bak_truoc_dien)" % (n, a.manifest))
        return
    have = existing_hashes(a.dest_root)
    chosen = plan(rows, a.per_class, a.max_per_family, a.seed, exclude=have)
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
