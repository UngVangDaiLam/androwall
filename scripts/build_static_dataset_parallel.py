r"""
build_static_dataset_parallel.py  (10/12/2026)
Ban song song + chay tiep duoc cua build_static_dataset.py, cho bo du lieu lon (~6.000 APK).

- Dung CHUNG extract_features() / FEATURE_SCHEMA / find_apks() voi build_static_dataset.py,
  nen CSV dau ra giong het dinh dang cu (dataset/processed/static_features.csv).
- Moi APK xong duoc ghi ngay vao bo nho tam dataset/processed/static_features_cache.jsonl
  (khoa = duong dan + kich thuoc). Bi ngat (mat o F:, tat may) thi chay lai se bo qua APK da xong.
- Bo qua thu muc nhan khong thuoc scanner.classes.CLASSES (vd malicious/Malware = khong ro nhom).
- Chi doc tep de phan tich tinh, khong cai/chay APK. Nen chay bang python -I.

CHAY (thu muc goc du an):
  .\venv\Scripts\python.exe -I -B scripts\build_static_dataset_parallel.py --workers 10
  .\venv\Scripts\python.exe -I -B scripts\build_static_dataset_parallel.py --only-write   (chi ghep CSV tu cache)
"""
import argparse
import csv
import json
import os
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

CACHE = ROOT / "dataset" / "processed" / "static_features_cache.jsonl"
OUT = ROOT / "dataset" / "processed" / "static_features.csv"


def _quiet():
    try:
        from loguru import logger
        logger.remove()
        logger.add(sys.stderr, level="ERROR")
    except Exception:
        pass


def _work(item):
    path, label, size = item
    _quiet()
    from scanner.static_features import extract_features
    t0 = time.time()
    for attempt in range(2):          # Defender doi khi chan doc tam thoi (OSError 22)
        try:
            feats = extract_features(path)
            return {"path": path, "size": size, "label": label, "feats": feats,
                    "sec": round(time.time() - t0, 1)}
        except OSError as e:
            err = "%s: %s" % (type(e).__name__, e)
            time.sleep(3)
        except Exception as e:
            err = "%s: %s" % (type(e).__name__, str(e)[:200])
            break
    return {"path": path, "size": size, "label": label, "error": err, "sec": round(time.time() - t0, 1)}


def read_cache():
    done = {}
    if CACHE.exists():
        with open(CACHE, encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue          # dong ghi do khi bi ngat
                done[(r["path"], r["size"])] = r
    return done


def write_csv(items, done):
    from scanner.static_features import FEATURE_SCHEMA
    fields = FEATURE_SCHEMA + ["sha256", "package_name", "manifest_source", "label"]
    if OUT.exists():
        bak = OUT.with_name(OUT.name + ".bak-" + time.strftime("%Y%m%d"))
        if not bak.exists():
            OUT.replace(bak)
            print("Sao luu CSV cu ->", bak.name)
    counts, seen_sha, dup, bad = Counter(), set(), 0, Counter()
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for path, label, size in items:
            r = done.get((path, size))
            if not r or "feats" not in r:
                continue
            feats = dict(r["feats"])
            sha = feats.get("sha256")
            if sha and sha in seen_sha:   # cung mot APK nam o 2 thu muc -> chi giu 1 dong
                dup += 1
                continue
            # Khong doc duoc DEX (tong opcode = 0) hoac thieu package/SHA -> bo, audit cam train
            if (sum(float(feats.get(k) or 0) for k in FEATURE_SCHEMA if k.startswith("opcode__")) <= 0
                    or not str(feats.get("package_name") or "").strip() or not sha):
                bad[label] += 1
                continue
            seen_sha.add(sha)
            feats["label"] = label
            w.writerow(feats)
            counts[label] += 1
    print("Da ghi %s: %d mau, bo %d ban trung SHA256" % (OUT, sum(counts.values()), dup))
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        print("   %-11s %5d" % (k, v))
    if bad:
        print("Bo vi khong doc duoc DEX/thieu package (%d):" % sum(bad.values()), dict(bad))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=max(2, (os.cpu_count() or 4) - 4))
    ap.add_argument("--only-write", action="store_true")
    a = ap.parse_args()

    import build_static_dataset as b
    from scanner.classes import CLASSES
    raw = b.find_apks()
    skip = Counter(lbl for _, lbl in raw if lbl not in CLASSES)
    items = [(p, lbl, os.path.getsize(p)) for p, lbl in raw if lbl in CLASSES]
    if skip:
        print("Bo qua nhan khong thuoc 9 lop:", dict(skip))
    done = read_cache()
    todo = [it for it in items if (it[0], it[2]) not in done]
    print("Tong %d APK; da co trong cache %d; con %d; %d tien trinh"
          % (len(items), len(items) - len(todo), len(todo), a.workers))

    if todo and not a.only_write:
        t0, n, fail = time.time(), 0, 0
        todo.sort(key=lambda it: it[2])   # file nho truoc -> thay tien do som
        with Pool(a.workers, maxtasksperchild=50) as pool, open(CACHE, "a", encoding="utf-8") as fc:
            for r in pool.imap_unordered(_work, todo, chunksize=1):
                fc.write(json.dumps(r, ensure_ascii=False) + "\n")
                fc.flush()
                done[(r["path"], r["size"])] = r
                n += 1
                if "error" in r:
                    fail += 1
                    print("[%d/%d] LOI %-10s %s: %s" % (n, len(todo), r["label"], os.path.basename(r["path"]), r["error"]))
                elif n % 25 == 0 or n == len(todo):
                    rate = n / max(time.time() - t0, 1)
                    print("[%d/%d] %.2f APK/s, con ~%.0f phut, loi %d"
                          % (n, len(todo), rate, (len(todo) - n) / rate / 60, fail), flush=True)
    write_csv(items, done)


if __name__ == "__main__":
    main()
