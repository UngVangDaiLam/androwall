r"""Do tung luat YARA cua Tang 2 tren APK that: khop bao nhieu mau sach (bao dong gia) va mau doc.

Nhan lay theo thu muc: <goc>\benign\*.apk la sach; <goc>\malicious\<nhom>\*.apk la doc (nhom = ten thu muc).
APK nam ngoai hai thu muc tren (vd _cho_kiem_tra) KHONG co nhan: bi bo qua, khong tinh vao mau so
(truoc 23/11 bi tinh nham la doc).
Co the truyen nhieu goc. Chi doc tep (scan_artifacts), khong cai/chay APK.

CHAY:
  .\venv\Scripts\python.exe scripts\eval_yara_rules.py dataset\raw_apk --out reports\yara_rules_eval.json
"""
import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def label_of(path, root):
    parts = [p.lower() for p in path.relative_to(root).parts[:-1]]
    if "benign" in parts:
        return "Benign"
    if "malicious" in parts:
        i = parts.index("malicious")
        return path.relative_to(root).parts[i + 1] if len(parts) > i + 1 else "Malware"
    return None  # khong ro nhan -> khong tinh la sach hay doc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0, help="toi da N APK moi goc (0 = tat ca)")
    a = ap.parse_args(argv)
    from scanner.artifact_scan import scan_artifacts
    per_rule = defaultdict(Counter)
    per_label, status, samples, skipped = Counter(), Counter(), [], []
    started = time.monotonic()
    for root in map(Path, a.roots):
        files = sorted(root.rglob("*.apk"))
        if a.limit:
            files = files[:a.limit]
        for apk in files:
            label = label_of(apk, root)
            if label is None:
                skipped.append(str(apk.relative_to(root)))
                continue
            try:
                rep = scan_artifacts(apk)
            except Exception as exc:          # scan_artifacts tu bat loi; day la phong ho
                status["loi"] += 1
                print("LOI", apk.name, type(exc).__name__)
                continue
            status[rep.get("yara_status")] += 1
            per_label[label] += 1
            rules = sorted({f["rule_id"] for f in rep.get("findings", []) if f["rule_id"].startswith("yara_")})
            for r in rules:
                per_rule[r][label] += 1
            samples.append({"file": apk.name, "label": label, "rules": rules, "yara_status": rep.get("yara_status")})
    labels = sorted(per_label, key=lambda x: (x != "Benign", x))
    mal = sum(n for l, n in per_label.items() if l != "Benign")
    print("So mau:", dict(per_label), "| trang thai YARA:", dict(status),
          "| %.0f giay" % (time.monotonic() - started))
    if skipped:
        print("Bo qua %d APK khong co nhan (ngoai benign/, malicious/): %s" % (len(skipped), ", ".join(skipped[:5])))
    print("%-36s %14s %14s   %s" % ("luat", "sach (FP)", "doc", "  ".join(l for l in labels if l != "Benign")))
    table = {}
    for rule in sorted(per_rule):
        c = per_rule[rule]
        b = c["Benign"]
        m = sum(v for l, v in c.items() if l != "Benign")
        table[rule] = {"benign": b, "benign_n": per_label["Benign"], "malicious": m, "malicious_n": mal,
                       "by_label": dict(c)}
        pct = lambda x, n: "%d/%d (%2.0f%%)" % (x, n, 100 * x / n) if n else "-"
        print("%-36s %14s %14s   %s" % (rule, pct(b, per_label["Benign"]), pct(m, mal),
                                        "  ".join(str(c[l]) for l in labels if l != "Benign")))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"counts": dict(per_label), "rules": table, "samples": samples,
                                           "skipped_unlabelled": skipped},
                                          ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
