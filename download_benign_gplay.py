r"""
download_benign_gplay.py
Tai mau APK "sach" kieu Google Play (qua APKPure) va chi dua vao tap sach khi
VirusTotal xac nhan khong engine nao bao. Muc dich: tap sach khong con toan F-Droid.

CHAY (tu thu muc goc du an):
  .\venv\Scripts\python.exe download_benign_gplay.py --limit 5        (thu 5 app truoc)
  .\venv\Scripts\python.exe download_benign_gplay.py                  (chay tiep, tu bo qua app da xong)
  .\venv\Scripts\python.exe download_benign_gplay.py --from-dir D:\apk_tai_tay   (APK/XAPK tu tai bang trinh duyet)
  .\venv\Scripts\python.exe download_benign_gplay.py --skip-download  (chi kiem VirusTotal cho file dang cho)

CAN: dong VT_API_KEY=... trong file .env (khoa mien phi tai virustotal.com, muc API key).
Script chi TRA CUU hash tren VirusTotal, khong tai file nao len.

LUONG XU LY:
  tai ve -> dataset/raw_apk/_cho_kiem_tra/  (hang cho, chua duoc coi la sach)
  VT sach           -> dataset/raw_apk/benign/gplay_<package>.apk
  VT co engine bao  -> dataset/raw_apk/_bi_loai/
  VT chua co / it engine -> o lai hang cho, lan sau kiem lai
  Nhat ky: dataset/raw_apk/benign_gplay_manifest.csv
  Package loi 404 / qua lon: dataset/raw_apk/benign_gplay_loi.csv (lan sau tu bo qua;
  them --retry-failed de thu lai, vd sau khi tang --max-mb)

Luu y: APK la phan mem co ban quyen, chi dung cho nghien cuu, khong phat tan lai,
khong dua len GitHub (.gitignore da chan *.apk va dataset/raw_apk/).
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
import time
import zipfile
from datetime import datetime, timezone

RAW_ROOT = os.path.join("dataset", "raw_apk")
BENIGN_DIR = os.path.join(RAW_ROOT, "benign")
STAGING_DIR = os.path.join(RAW_ROOT, "_cho_kiem_tra")
REJECT_DIR = os.path.join(RAW_ROOT, "_bi_loai")
MANIFEST_PATH = os.path.join(RAW_ROOT, "benign_gplay_manifest.csv")
FAILED_PATH = os.path.join(RAW_ROOT, "benign_gplay_loi.csv")   # package loi vinh vien (404, qua lon)
PACKAGE_LIST = "benign_packages.txt"

APKPURE_URLS = (
    "https://d.apkpure.com/b/APK/{pkg}?version=latest",
    "https://d.apkpure.com/b/XAPK/{pkg}?version=latest",
)
VT_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")

FIELDS = ["sha256", "package", "nhom_app", "nguon", "trang_thai", "vt_malicious",
          "vt_suspicious", "vt_engines", "ngay", "vt_kiem_luc", "tai_luc", "path", "ghi_chu"]
DONE_STATES = {"sach", "bi_bao", "trung"}   # khong xu ly lai


# ---------------------------------------------------------------- tien ich
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def load_env_key(name="VT_API_KEY", env_path=".env"):
    """Doc khoa tu bien moi truong, neu khong co thi doc file .env. Khong in khoa."""
    val = os.environ.get(name, "").strip()
    if val or not os.path.exists(env_path):
        return val
    with open(env_path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line.startswith(name + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def read_package_list(path):
    """Moi dong: package[,nhom_app]. Dong trong va dong bat dau bang # bi bo qua."""
    out, seen = [], set()
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if parts[0] in seen:
                continue
            seen.add(parts[0])
            out.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return out


def load_manifest(path=None):
    path = path or MANIFEST_PATH
    rows = {}
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                rows[r["sha256"]] = {k: r.get(k, "") for k in FIELDS}
    return rows


def save_manifest(rows, path=None):
    path = path or MANIFEST_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in rows.values():
            w.writerow({k: r.get(k, "") for k in FIELDS})
    os.replace(tmp, path)


def is_permanent_failure(note):
    """404 (sai ten package / app da go) va file qua lon: chay lai cung loi, khong phai bi chan."""
    return note.startswith("HTTP 404") or note.startswith("lon hon")


def load_failed(path=None):
    path = path or FAILED_PATH
    out = {}
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                out[r["package"]] = r.get("ly_do", "")
    return out


def save_failed(failed, path=None):
    path = path or FAILED_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["package", "ly_do"])
        for k, v in sorted(failed.items()):
            w.writerow([k, v])


def existing_hashes(root=None):
    """sha256 cua moi APK da co trong benign/ va malicious/ (chong trung)."""
    root = root or RAW_ROOT
    found = set()
    for sub in ("benign", "malicious"):
        for dirpath, _, files in os.walk(os.path.join(root, sub)):
            for fn in files:
                if fn.lower().endswith(".apk"):
                    found.add(sha256_file(os.path.join(dirpath, fn)))
    return found


# ---------------------------------------------------------------- APK / XAPK
def classify_archive(path):
    """Tra ve ('apk', None) | ('xapk', ten_apk_goc) | ('invalid', ly_do)."""
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"PK":
                return "invalid", "khong phai file zip (co the la trang HTML chan bot)"
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if "AndroidManifest.xml" in names:
                return "apk", None
            inner = [n for n in names if n.lower().endswith(".apk") and "/" not in n]
            if not inner:
                return "invalid", "zip khong chua AndroidManifest.xml hay file .apk"
            pkg = ""
            if "manifest.json" in names:
                try:
                    pkg = json.loads(z.read("manifest.json").decode("utf-8", "replace")).get("package_name", "")
                except ValueError:
                    pkg = ""
            for cand in (pkg + ".apk", "base.apk"):
                if cand in inner:
                    return "xapk", cand
            main = [n for n in inner if not n.lower().startswith(("config.", "split_"))] or inner
            return "xapk", max(main, key=lambda n: z.getinfo(n).file_size)
    except (zipfile.BadZipFile, OSError) as e:
        return "invalid", f"zip hong: {e}"


def normalize_to_apk(src, dst):
    """Dua file tai ve (APK hoac XAPK) thanh mot APK goc tai dst. Tra ve (ok, ghi_chu)."""
    kind, info = classify_archive(src)
    if kind == "invalid":
        return False, info
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if kind == "apk":
        shutil.copyfile(src, dst)
        return True, ""
    with zipfile.ZipFile(src) as z, z.open(info) as fin, open(dst, "wb") as fout:
        shutil.copyfileobj(fin, fout)
    if classify_archive(dst)[0] != "apk":
        os.remove(dst)
        return False, "APK goc trong XAPK khong hop le"
    return True, "tach APK goc tu XAPK (bo cac split)"


def download_package(session, pkg, dst, max_mb=200, timeout=120):
    """Tai 1 package tu APKPure vao dst. Tra ve (ok, ghi_chu)."""
    tmp = dst + ".part"
    last = "khong tai duoc"
    for tpl in APKPURE_URLS:
        try:
            r = session.get(tpl.format(pkg=pkg), headers={"User-Agent": USER_AGENT},
                            stream=True, timeout=timeout, allow_redirects=True)
        except Exception as e:                       # loi mang
            last = f"loi mang: {type(e).__name__}"
            continue
        if r.status_code != 200:
            last = f"HTTP {r.status_code}"
            continue
        size, too_big = 0, False
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                size += len(chunk)
                if size > max_mb * (1 << 20):
                    too_big = True
                    break
                f.write(chunk)
        if too_big:
            os.remove(tmp)
            return False, f"lon hon {max_mb} MB, bo qua"
        ok, note = normalize_to_apk(tmp, dst)
        os.remove(tmp)
        if ok:
            return True, note
        last = note
    return False, last


# ---------------------------------------------------------------- VirusTotal
def vt_lookup(session, sha256, api_key, timeout=60):
    """Tra cuu hash. status: found | not_found | rate_limited | auth_error | error."""
    try:
        r = session.get(VT_URL.format(sha256=sha256), headers={"x-apikey": api_key}, timeout=timeout)
    except Exception as e:
        return {"status": "error", "note": f"loi mang: {type(e).__name__}"}
    if r.status_code == 404:
        return {"status": "not_found"}
    if r.status_code == 429:
        return {"status": "rate_limited"}
    if r.status_code in (401, 403):
        return {"status": "auth_error"}
    if r.status_code != 200:
        return {"status": "error", "note": f"HTTP {r.status_code}"}
    try:
        attrs = r.json()["data"]["attributes"]
        stats = attrs["last_analysis_stats"]
    except (ValueError, KeyError, TypeError):
        return {"status": "error", "note": "phan hoi VT khong dung dinh dang"}
    mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    engines = mal + sus + int(stats.get("harmless", 0)) + int(stats.get("undetected", 0))
    first = attrs.get("first_submission_date")
    ngay = datetime.fromtimestamp(first, timezone.utc).strftime("%Y-%m-%d") if first else ""
    return {"status": "found", "malicious": mal, "suspicious": sus, "engines": engines, "ngay": ngay}


def decide(vt, max_detections=0, min_engines=40):
    """sach | bi_bao | it_engine | chua_co_tren_vt | (None neu loi tam thoi)."""
    if vt["status"] == "not_found":
        return "chua_co_tren_vt"
    if vt["status"] != "found":
        return None
    if vt["malicious"] + vt["suspicious"] > max_detections:
        return "bi_bao"
    if vt["engines"] < min_engines:
        return "it_engine"
    return "sach"


# ---------------------------------------------------------------- cac buoc
def staging_path(pkg):
    return os.path.join(STAGING_DIR, pkg + ".apk")


def step_download(session, packages, rows, limit, delay, max_mb, log=print,
                  max_fail_streak=5, retry_failed=False):
    known = {r["package"] for r in rows.values()}
    failed = {} if retry_failed else load_failed()
    todo = [(p, g) for p, g in packages
            if p not in known and p not in failed and not os.path.exists(staging_path(p))]
    if failed:
        log(f"Bo qua {len(failed)} package da loi vinh vien o lan truoc (xem {FAILED_PATH}).")
    log(f"Can tai: {len(todo)} package (lan nay dung khi du {limit} file tai thanh cong).")
    failed = load_failed()
    ok_n = fail_n = streak = 0
    for pkg, group in todo:
        if ok_n >= limit:
            break
        if streak >= max_fail_streak:
            log(f"{streak} package lien tiep loi mang/bi tu choi -> dung tai (co the dang bi chan).")
            break
        dst = staging_path(pkg)
        ok, note = download_package(session, pkg, dst, max_mb=max_mb)
        if ok:
            ok_n, streak = ok_n + 1, 0
            if failed.pop(pkg, None) is not None:
                save_failed(failed)
            digest = sha256_file(dst)
            rows[digest] = dict.fromkeys(FIELDS, "") | {
                "sha256": digest, "package": pkg, "nhom_app": group, "nguon": "APKPure",
                "trang_thai": "cho_kiem_tra", "tai_luc": now_iso(), "path": dst, "ghi_chu": note}
            log(f"[{ok_n}/{limit}] OK   {pkg}  {note}")
            save_manifest(rows)
        else:
            fail_n += 1
            if is_permanent_failure(note):
                failed[pkg] = note
                save_failed(failed)
            else:
                streak += 1
            log(f"        LOI  {pkg}: {note}")
        if delay:
            time.sleep(delay)
    return ok_n, fail_n


def step_import_dir(src_dir, rows, log=print):
    """Nhan APK/XAPK tu tai tay; ten file (bo duoi) duoc dung lam ten package."""
    n = 0
    for fn in sorted(os.listdir(src_dir)):
        if not fn.lower().endswith((".apk", ".xapk")):
            continue
        pkg = os.path.splitext(fn)[0]
        dst = staging_path(pkg)
        if os.path.exists(dst):
            continue
        ok, note = normalize_to_apk(os.path.join(src_dir, fn), dst)
        if not ok:
            log(f"LOI  {fn}: {note}")
            continue
        digest = sha256_file(dst)
        if digest in rows and rows[digest]["trang_thai"] in DONE_STATES:
            os.remove(dst)
            continue
        rows[digest] = dict.fromkeys(FIELDS, "") | {
            "sha256": digest, "package": pkg, "nguon": "tai tay", "trang_thai": "cho_kiem_tra",
            "tai_luc": now_iso(), "path": dst, "ghi_chu": note}
        n += 1
        log(f"NHAN {fn}")
    save_manifest(rows)
    return n


def step_vt(session, api_key, rows, vt_delay, max_detections, min_engines, log=print, sleep=time.sleep):
    """Kiem VT cho moi file trong hang cho va chuyen file theo ket qua."""
    if not os.path.isdir(STAGING_DIR):
        return {}
    have = existing_hashes()
    counts = {}
    files = sorted(f for f in os.listdir(STAGING_DIR) if f.lower().endswith(".apk"))
    log(f"Hang cho co {len(files)} file can kiem VirusTotal.")
    for i, fn in enumerate(files):
        path = os.path.join(STAGING_DIR, fn)
        digest = sha256_file(path)
        row = rows.setdefault(digest, dict.fromkeys(FIELDS, "") | {
            "sha256": digest, "package": os.path.splitext(fn)[0], "nguon": "khong ro",
            "tai_luc": now_iso(), "path": path})
        if digest in have:
            os.remove(path)
            row.update(trang_thai="trung", path="", ghi_chu="da co trong dataset/raw_apk")
            counts["trung"] = counts.get("trung", 0) + 1
            save_manifest(rows)
            continue
        if i:
            sleep(vt_delay)
        vt = vt_lookup(session, digest, api_key)
        if vt["status"] == "rate_limited":
            log("VirusTotal bao het han muc (HTTP 429). Dung lai; chay lai sau voi --skip-download.")
            break
        if vt["status"] == "auth_error":
            log("VirusTotal tu choi khoa (HTTP 401/403). Kiem tra VT_API_KEY trong .env.")
            break
        state = decide(vt, max_detections, min_engines)
        if state is None:
            log(f"TAM LOI {fn}: {vt.get('note', '')}")
            continue
        row.update(trang_thai=state, vt_kiem_luc=now_iso())
        if vt["status"] == "found":
            row.update(vt_malicious=vt["malicious"], vt_suspicious=vt["suspicious"],
                       vt_engines=vt["engines"], ngay=vt["ngay"])
        if state == "sach":
            os.makedirs(BENIGN_DIR, exist_ok=True)
            dst = os.path.join(BENIGN_DIR, "gplay_" + fn)
            shutil.move(path, dst)
            row["path"] = dst
            have.add(digest)
        elif state == "bi_bao":
            os.makedirs(REJECT_DIR, exist_ok=True)
            dst = os.path.join(REJECT_DIR, fn)
            shutil.move(path, dst)
            row["path"] = dst
        counts[state] = counts.get(state, 0) + 1
        det = f"{row['vt_malicious']}+{row['vt_suspicious']}/{row['vt_engines']}" if vt["status"] == "found" else "-"
        log(f"{state:<16} {fn}  (bao/engine: {det})")
        save_manifest(rows)
    return counts


def main(argv=None):
    ap = argparse.ArgumentParser(description="Tai mau sach kieu Google Play + kiem VirusTotal")
    ap.add_argument("--list", default=PACKAGE_LIST, help="file danh sach package")
    ap.add_argument("--limit", type=int, default=40, help="so file tai thanh cong toi da moi lan chay")
    ap.add_argument("--delay", type=float, default=5.0, help="giay nghi giua 2 lan tai")
    ap.add_argument("--max-mb", type=int, default=200, help="bo qua file lon hon nguong nay")
    ap.add_argument("--from-dir", help="thu muc chua APK/XAPK tu tai tay (khong tai tu APKPure)")
    ap.add_argument("--retry-failed", action="store_true",
                    help="thu lai ca package da loi 404/qua lon o lan truoc")
    ap.add_argument("--skip-download", action="store_true")
    ap.add_argument("--skip-vt", action="store_true")
    ap.add_argument("--vt-delay", type=float, default=16.0, help="giay nghi giua 2 lan hoi VT")
    ap.add_argument("--max-detections", type=int, default=0, help="so engine bao toi da van coi la sach")
    ap.add_argument("--min-engines", type=int, default=40, help="so engine da quet toi thieu")
    args = ap.parse_args(argv)

    import requests
    session = requests.Session()
    rows = load_manifest()

    if args.from_dir:
        print(f"Da nhan {step_import_dir(args.from_dir, rows)} file tu {args.from_dir}")
    elif not args.skip_download:
        if not os.path.exists(args.list):
            print(f"Khong thay {args.list}.")
            return 1
        ok_n, fail_n = step_download(session, read_package_list(args.list), rows,
                                     args.limit, args.delay, args.max_mb,
                                     retry_failed=args.retry_failed)
        print(f"Tai xong: {ok_n} thanh cong, {fail_n} loi.")
        if fail_n and not ok_n:
            print("Khong tai duoc file nao: nhieu kha nang APKPure chan truy cap tu dong.\n"
                  "Cach thay the: tai APK bang trinh duyet vao 1 thu muc roi chay voi --from-dir.")

    if not args.skip_vt:
        key = load_env_key()
        if not key:
            print("Thieu VT_API_KEY trong .env -> chua kiem duoc VirusTotal; file van nam trong hang cho.")
            return 1
        counts = step_vt(session, key, rows, args.vt_delay, args.max_detections, args.min_engines)
        print("Ket qua VirusTotal lan nay:", counts or "khong co file nao")

    total = {}
    for r in rows.values():
        total[r["trang_thai"]] = total.get(r["trang_thai"], 0) + 1
    print("Tong theo trang thai (toan bo nhat ky):", total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
