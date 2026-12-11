"""Tổng hợp evaluation.json của Tầng 2 trên APK thật theo kỹ thuật và nhóm (sạch/độc/chưa kiểm tra).

python -X utf8 -B scripts/summarize_layer2_real.py reports/layer2_real_20261210 --labels labels_v2.json --runs run run2
Ghép báo cáo của nhiều lượt run_benchmark theo SHA256 (chỉ khi mã bộ quét giống hệt nhau),
chấm bằng scripts/evaluate_layers.evaluate rồi tổng hợp theo nhóm. Không chạy APK.
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts.evaluate_layers import evaluate  # noqa: E402

TECHS = ["native_loading", "embedded_payload", "encoded_strings", "name_obfuscation",
         "dynamic_loading", "reflection"]
GROUPS = ["benign", "malicious", "chua_kiem_tra"]


def ratio(a, b):
    return round(a / b, 3) if b else None


def cell(c):
    tp, fp, fn, tn = c["TP"], c["FP"], c["FN"], c["TN"]
    return {"gold_positive": tp + fn, "gold_negative": fp + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "excluded": c["excluded"], "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "false_positive_rate": ratio(fp, fp + tn)}


def merge_and_evaluate(folder, labels_name, runs):
    """Ánh xạ SHA256 -> báo cáo; bắt buộc detector_sha256 giống nhau giữa các lượt."""
    detectors, reports = [], {}
    for run in runs:
        meta = json.loads((folder / run / "run_metadata.json").read_text(encoding="utf-8"))
        detectors.append(meta["detector_sha256"])
        for path in sorted((folder / run / "reports").glob("*.json")):
            sha = json.loads(path.read_text(encoding="utf-8"))["info"]["sha256"].lower()
            reports.setdefault(sha, str(path.resolve()))
    if any(d != detectors[0] for d in detectors):
        raise ValueError("Mã bộ quét khác nhau giữa các lượt chạy; không được ghép")
    labels = json.loads((folder / labels_name).read_text(encoding="utf-8"))
    records = [{k: v for k, v in r.items() if k != "evidence"} | {"report": reports.get(r["sha256"], str(folder / "missing.json"))}
               for r in labels["records"]]
    inputs = folder / "evaluation_inputs_merged.json"
    inputs.write_text(json.dumps({"records": records}, ensure_ascii=False, indent=1), encoding="utf-8")
    evaluation = evaluate(inputs)
    evaluation["merged_runs"] = list(runs)
    evaluation["detector_sha256_identical"] = True
    (folder / "evaluation_merged.json").write_text(json.dumps(evaluation, ensure_ascii=False, indent=1), encoding="utf-8")
    return labels, evaluation


def summarize(folder, labels_name="labels.json", runs=("run",)):
    folder = Path(folder)
    labels, evaluation = merge_and_evaluate(folder, labels_name, runs)
    groups = {r["sample_id"]: r["group"] for r in labels["records"]}
    classes = {r["sample_id"]: r["class_label"] for r in labels["records"]}
    counts = defaultdict(Counter)
    by_class = defaultdict(Counter)
    reasons = defaultdict(Counter)
    errors = defaultdict(list)
    for rec in evaluation["records"]:
        group = groups[rec["sample_id"]]
        for tech in TECHS:
            t = rec["techniques"][tech]
            counts[(tech, group)][t["outcome"]] += 1
            counts[(tech, "all")][t["outcome"]] += 1
            if t["outcome"] == "excluded":
                reasons[tech][t["excluded_reason"]] += 1
            if t["outcome"] in ("TP", "FN"):
                by_class[tech][classes[rec["sample_id"]]] += 1
            if t["outcome"] in ("FP", "FN") and len(errors[(tech, t["outcome"])]) < 15:
                errors[(tech, t["outcome"])].append(rec["sample_id"])
    return {
        "sample_count": evaluation["sample_count"],
        "group_sizes": dict(Counter(groups.values())),
        "techniques": {tech: {"all": cell(counts[(tech, "all")]),
                              **{g: cell(counts[(tech, g)]) for g in GROUPS},
                              "gold_positive_by_class": dict(by_class[tech]),
                              "excluded_reasons": dict(reasons[tech]),
                              "fp_examples": errors[(tech, "FP")], "fn_examples": errors[(tech, "FN")]}
                       for tech in TECHS},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder")
    parser.add_argument("--labels", default="labels.json")
    parser.add_argument("--runs", nargs="+", default=["run"])
    args = parser.parse_args()
    folder = Path(args.folder)
    result = summarize(folder, args.labels, args.runs)
    (folder / "summary.json").write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{'kỹ thuật':18} {'dương':>5} {'âm':>4} {'TP':>4} {'FP':>4} {'FN':>4} {'loại':>4}  prec  recall  FPR")
    for tech, row in result["techniques"].items():
        a = row["all"]
        print(f"{tech:18} {a['gold_positive']:5} {a['gold_negative']:4} {a['tp']:4} {a['fp']:4} {a['fn']:4} "
              f"{a['excluded']:4}  {a['precision']}  {a['recall']}  {a['false_positive_rate']}")


if __name__ == "__main__":
    main()
