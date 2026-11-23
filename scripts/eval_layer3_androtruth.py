r"""Danh gia Tang 3 tren nhan "ro ri quan sat duoc luc chay" cua AndroTruth (DroidBox).

Nhan lay tu scripts/androtruth_layer3_leaks.py. Script nay chi chay PHAN TICH TINH (Tang 2/3
qua run_deep_analysis) tren cac APK da co trong may va co nhan; khong cai, khong chay APK.

Chi so (cap APP; DroidBox "khong thay" != "khong co", nen KHONG tinh bao dong gia o day):
  recall_app      : trong cac app 'strong', Tang 3 co it nhat mot phat hien
  recall_category : ... phat hien co data_type thuoc dung nhom da thay bi gui ra mang
Cac nhan 'weak' / 'payload_only' bao cao rieng de doi chieu, khong tinh vao recall chinh.
So mau nho -> chi minh hoa phuong phap; luon ghi n canh moi ti le.

CHAY:
  .\venv\Scripts\python.exe scripts\eval_layer3_androtruth.py --labels dataset\androtruth_layer3_labels.csv ^
        --apk-root dataset\raw_apk\malicious --out reports\layer3_androtruth.json
"""
import argparse
import csv
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# nhom nhan -> data_type cua scanner/code_layers.py (SOURCES / URI_SOURCES)
CATEGORY_DATA_TYPES = {
    "device_id": {"Định danh thiết bị"},
    "subscriber": {"Định danh thuê bao"},
    "phone": {"Số điện thoại"},
    "location": {"Vị trí"},
    "account": {"Tài khoản"},
    "contacts": {"Danh bạ"},
    "sms": {"SMS", "MMS"},
}
EVAL_LABELS = ("strong", "payload_only", "weak")


def load_labels(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return {r["sha256"]: r for r in csv.DictReader(f) if r.get("status") == "ok"}


def find_apks(roots):
    out = {}
    for root in roots:
        for p in Path(root).rglob("*.apk"):
            stem = p.stem.lower()
            if len(stem) == 64 and stem not in out:
                out[stem] = p
    return out


def score_app(label_row, layer3):
    """Mot dong ket qua cho mot app tu nhan + bao cao Tang 3."""
    status = (layer3 or {}).get("status")
    findings = (layer3 or {}).get("findings") or []
    found_types = sorted({t for f in findings for t in (f.get("data_types") or [])})
    wanted = [c for c in (label_row.get("sent_categories") or "").split(";") if c]
    wanted_types = set().union(*(CATEGORY_DATA_TYPES.get(c, set()) for c in wanted)) if wanted else set()
    usable = status == "completed"
    return {"sha256": label_row["sha256"], "label": label_row["label"], "lop": label_row.get("lop", ""),
            "ho": label_row.get("ho", ""), "sent_categories": wanted, "layer3_status": status,
            "layer3_findings": len(findings), "layer3_data_types": found_types,
            "detected": bool(usable and findings),
            "category_match": bool(usable and wanted_types and wanted_types & set(found_types)),
            "truncated": bool((layer3 or {}).get("truncated"))}


def summarize(apps):
    out = {}
    for label in EVAL_LABELS:
        rows = [a for a in apps if a["label"] == label]
        usable = [a for a in rows if a["layer3_status"] == "completed"]
        n = len(usable)
        out[label] = {
            "n_with_apk": len(rows), "n_layer3_completed": n,
            "layer3_not_completed": dict(Counter(a["layer3_status"] for a in rows if a["layer3_status"] != "completed")),
            "detected": sum(a["detected"] for a in usable),
            "category_match": sum(a["category_match"] for a in usable),
            "recall_app": round(sum(a["detected"] for a in usable) / n, 3) if n else None,
            "recall_category": round(sum(a["category_match"] for a in usable) / n, 3) if n else None,
        }
    by_cat = defaultdict(lambda: [0, 0])
    for a in apps:
        if a["label"] == "strong" and a["layer3_status"] == "completed":
            for c in a["sent_categories"]:
                by_cat[c][0] += 1
                by_cat[c][1] += int(bool(CATEGORY_DATA_TYPES.get(c, set()) & set(a["layer3_data_types"])))
    out["strong_by_category"] = {c: {"n": n, "layer3_same_category": k} for c, (n, k) in sorted(by_cat.items())}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", default=str(Path("dataset") / "androtruth_layer3_labels.csv"))
    ap.add_argument("--apk-root", action="append", default=None)
    ap.add_argument("--out", default=str(Path("reports") / "layer3_androtruth.json"))
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args(argv)
    roots = a.apk_root or [str(Path("dataset") / "raw_apk" / "malicious")]
    labels = load_labels(a.labels)
    apks = find_apks(roots)
    todo = [(sha, labels[sha]) for sha in sorted(apks) if sha in labels and labels[sha]["label"] in EVAL_LABELS]
    label_counts = Counter(r["label"] for r in labels.values())
    print("Nhan: %d app %s; APK trong may: %d; can danh gia: %d" % (len(labels), dict(label_counts), len(apks), len(todo)))
    from scanner.analysis_runner import run_deep_analysis
    apps = []
    for sha, row in todo:
        t0 = time.monotonic()
        try:
            report = run_deep_analysis(apks[sha], a.timeout)
            layer3 = report.get("layer3")
        except Exception as exc:
            layer3 = {"status": "error:%s" % type(exc).__name__}
        app = score_app(row, layer3)
        app["seconds"] = round(time.monotonic() - t0, 1)
        apps.append(app)
        print("  %s %-12s %-10s L3=%s findings=%d types=%s match=%s %.0fs" % (
            sha[:12], row["label"], row.get("ho", "")[:10], app["layer3_status"], app["layer3_findings"],
            ",".join(app["layer3_data_types"]) or "-", app["category_match"], app["seconds"]), flush=True)
    result = {"labels_file": str(a.labels), "label_counts_all": dict(label_counts),
              "apk_roots": roots, "summary": summarize(apps), "apps": apps,
              "note": "Nhan tu DroidBox (Koodous) trong AndroTruth: chi do recall cap app; "
                      "'khong thay' khong co nghia la 'khong co'. Mau nho, chi minh hoa phuong phap."}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(result["summary"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    sys.exit(main())
