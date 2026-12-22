"""
Huan luyen mo hinh phu cho CSV CICMalDroid 2020 (feature_vectors_syscallsbinders_frequency_5_Cat.csv,
470 cot syscall/binder dong, 5 nhom). Mo hinh nay CHI dung de quet CSV cung schema tren web;
khong thuoc pipeline 4 tang (APK di qua Tang 1-4 nhu cu).

    python -I -X utf8 scripts/train_cic_csv_model.py <duong_dan_csv> [--out models]

Danh gia: 20% giu rieng + 5-fold tren phan con lai, chia theo nhom vector trung nhau
(StratifiedGroupKFold) de dong trung khong roi vao ca train lan test.
"""
import argparse
import json
import os

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import StratifiedGroupKFold

# Ma nhom cua ban phat hanh CICMalDroid 2020 (so mau khop: 1253/2100/3904/2546/1795)
CLASS_MAP = {1: "Adware", 2: "Banking", 3: "SMS", 4: "Riskware", 5: "Benign"}
LABEL_COL = "Class"


def make_model():
    return xgb.XGBClassifier(tree_method="hist", n_estimators=300, learning_rate=0.05, max_depth=8,
                             subsample=0.8, colsample_bytree=0.8, random_state=42, n_jobs=4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--out", default="models")
    a = ap.parse_args()

    df = pd.read_csv(a.csv, low_memory=False)
    features = [c for c in df.columns if c != LABEL_COL]
    X = df[features].apply(pd.to_numeric, errors="coerce").fillna(0)
    y_name = df[LABEL_COL].map(CLASS_MAP)
    assert y_name.notna().all(), "Cot Class co ma ngoai 1..5"

    groups = pd.util.hash_pandas_object(X, index=False).to_numpy()
    conflict = pd.Series(y_name.values).groupby(groups).transform("nunique").to_numpy() > 1
    X, y_name, groups = X[~conflict].reset_index(drop=True), y_name[~conflict].reset_index(drop=True), groups[~conflict]

    classes = sorted(CLASS_MAP.values())
    y = y_name.map({c: i for i, c in enumerate(classes)}).to_numpy()

    outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    dev_idx, test_idx = next(outer.split(X, y, groups))  # 1/5 = 20% giu rieng
    Xd, yd, gd = X.iloc[dev_idx], y[dev_idx], groups[dev_idx]

    cv = []
    for tr, va in StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=7).split(Xd, yd, gd):
        m = make_model().fit(Xd.iloc[tr], yd[tr])
        p = m.predict(Xd.iloc[va])
        cv.append({"accuracy": accuracy_score(yd[va], p), "macro_f1": f1_score(yd[va], p, average="macro")})

    model = make_model().fit(Xd, yd)
    pt = model.predict(X.iloc[test_idx])
    report = classification_report(y[test_idx], pt, target_names=classes, output_dict=True, zero_division=0)
    print(classification_report(y[test_idx], pt, target_names=classes, zero_division=0))

    metrics = {
        "dataset": os.path.basename(a.csv),
        "n_rows": int(len(df)), "dropped_conflicting_rows": int(conflict.sum()),
        "class_counts": {c: int((y_name == c).sum()) for c in classes},
        "test_class_counts": {c: int((y[test_idx] == i).sum()) for i, c in enumerate(classes)},
        "cv5_dev": {k: [round(f[k], 4) for f in cv] for k in ("accuracy", "macro_f1")},
        "holdout_accuracy": round(accuracy_score(y[test_idx], pt), 4),
        "holdout_macro_f1": round(f1_score(y[test_idx], pt, average="macro"), 4),
        "holdout_report": report,
        "versions": {"xgboost": xgb.__version__, "pandas": pd.__version__},
    }
    os.makedirs(a.out, exist_ok=True)
    # Mo hinh cuoi = mo hinh fit tren 80% dev; so lieu holdout o tren la cua chinh mo hinh nay
    joblib.dump({"model": model, "features": features, "classes": classes, "label_col": LABEL_COL},
                os.path.join(a.out, "cic_maldroid2020_model.pkl"))
    with open(os.path.join(a.out, "cic_maldroid2020_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: metrics[k] for k in ("class_counts", "cv5_dev", "holdout_accuracy", "holdout_macro_f1")},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    np.random.seed(42)
    main()
