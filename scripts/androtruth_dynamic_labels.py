r"""Rut nhan hanh vi dong (DroidBox cua Koodous) tu AndroTruth de doi chieu Tang 2/3/4.

Moi dong: sha256 + co/khong cho tung hanh vi DroidBox thay khi chay app:
  dexclass    -> app THUC SU nap DEX luc chay  (doi chieu luat dynamic_dex cua Tang 2)
  cryptousage -> co dung API ma hoa            (doi chieu crypto / encoded_string)
  sendnet     -> co gui du lieu ra mang         (goi y cho Tang 3, khong phai bang chung ro ri)
  sendsms     -> co gui SMS
  dns, recvnet, libraries (nap thu vien native), servicestart
DroidBox chi thay hanh vi DA CHAY trong lan phan tich; "khong" nghia la "khong quan sat duoc",
khong phai "chac chan khong co". Vi vay chi dung lam nhan duong (do recall), khong do false positive.

CHAY:
  git clone --depth 1 https://github.com/bhpiamnothing/ThreatIntel-Andro-Dataset D:\Malware\androtruth
  .\venv\Scripts\python.exe scripts\androtruth_dynamic_labels.py D:\Malware\androtruth\AndroTruth_dynamic_analysis ^
        --out dataset\androtruth_droidbox.csv
"""
import argparse
import csv
import json
import sys
from pathlib import Path

KEYS = ("dexclass", "cryptousage", "sendnet", "sendsms", "dns", "recvnet", "libraries", "servicestart")


def labels_from_report(report):
    box = ((report or {}).get("dynamic_analysis") or {}).get("droidbox")
    if not isinstance(box, dict):
        return None
    sha = str(((report.get("apk_info") or {}).get("sha256")) or "").lower()
    if len(sha) != 64:
        return None
    return {"sha256": sha, **{k: int(bool(box.get(k))) for k in KEYS}}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--out", default="androtruth_droidbox.csv")
    a = ap.parse_args(argv)
    rows, bad = [], 0
    for p in sorted(Path(a.folder).glob("*.json")):
        try:
            row = labels_from_report(json.loads(p.read_text(encoding="utf-8")))
        except (ValueError, OSError):
            row = None
        if row is None:
            bad += 1
        else:
            rows.append(row)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sha256", *KEYS])
        w.writeheader()
        w.writerows(rows)
    print("%d mau co bao cao DroidBox, %d tep bo qua -> %s" % (len(rows), bad, a.out))
    print({k: sum(r[k] for r in rows) for k in KEYS})


if __name__ == "__main__":
    sys.exit(main())
