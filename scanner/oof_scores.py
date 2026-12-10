# scanner/oof_scores.py
"""
Buoc 5.2 - Diem OUT-OF-FOLD (OOF) cua Tang 1, dung de huan luyen meta (Tang 5).

Moi mau chi duoc cham diem boi mo hinh KHONG thay mau do (va khong thay cac mau
cung leakage_group: package/vector/root DEX) luc huan luyen. Test cuoi tach
truoc va khong bao gio vao OOF. Cau hinh mo hinh + can bang lop GIONG
train_static_model.py cho candidate thu nghiem: cung tham so
XGBoost, sample_weight 'balanced' tinh tren tap train cua tung fold, KHONG SMOTE.
tests/test_oof_config.py kiem tra tu dong de hai file khong bi lech lai.

Chay: python -m scanner.oof_scores --csv CSV --groups GROUPS --plan-dir NEW_DIR
      --dry-run [--folds 5]. Mac dinh binary, multiclass la che do doi chieu cu.
  --permute : xao tron nhan truoc khi chay. Neu quy trinh khong ro ri thi do chinh xac
              phai tut ve muc ngau nhien (= tong binh phuong ti le cac lop, xem dong
              'Muc ngau nhien' in ra). Neu van cao hon ro ret -> CO RO RI.
"""
import argparse
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from scanner.group_split import development_folds, prepare_plan, write_plan
from scanner.model_config import xgb_parameters
from scanner.classes import CLASSES as _CLASS_LIST
CLASSES = sorted(_CLASS_LIST)  # thu tu alphabet = thu tu LabelEncoder

# Shared candidate configuration; this does not replace deployed multiclass weights.
XGB_PARAMS = xgb_parameters('binary')


def make_model(task='binary'):
    # n_jobs=1 chi de OOF tai lap duoc tung bit; khong doi dinh nghia mo hinh.
    return XGBClassifier(**xgb_parameters(task), n_jobs=1)


def fit_predict(Xtr, ytr, Xte, K):
    """Giong train_static_model.py: KHONG SMOTE; can bang lop bang sample_weight 'balanced'
    tinh CHI tren tap train cua fold. Tra xac suat cho Xte (cot theo thu tu 0..K-1)."""
    if len(np.unique(ytr)) < K:
        raise RuntimeError("Tap train thieu lop - giam --folds")
    w = compute_sample_weight("balanced", ytr)
    return make_model('binary' if K == 2 else 'multiclass').fit(Xtr, ytr, sample_weight=w).predict_proba(Xte)


def run_oof(X, y, groups, K, n_splits, seed, planned_folds=None):
    splits = planned_folds if planned_folds is not None else development_folds(y, groups, n_splits, seed)
    # Check every fold before fitting anything, including class coverage.
    coverage = np.zeros(len(y), dtype=int)
    group_values = np.asarray(groups)
    for f, (tr, te) in enumerate(splits):
        if set(np.unique(y[tr])) != set(range(K)) or set(np.unique(y[te])) != set(range(K)):
            raise RuntimeError('fold %d: missing class' % f)
        if set(group_values[tr]) & set(group_values[te]):
            raise RuntimeError('fold %d: group leakage' % f)
        coverage[te] += 1
    if not (coverage == 1).all():
        raise RuntimeError('OOF coverage must be exactly once')
    oof = np.full((len(y), K), np.nan)
    fold = np.full(len(y), -1)
    for f, (tr, te) in enumerate(splits):
        if len(np.unique(y[tr])) < K:
            raise RuntimeError("fold %d: tap train thieu lop - giam --folds" % f)
        if set(group_values[tr]) & set(group_values[te]):
            raise RuntimeError("fold %d: nhom bi chia doi giua train/test" % f)
        oof[te] = fit_predict(X.iloc[tr], y[tr], X.iloc[te], K)
        fold[te] = f
    if np.isnan(oof).any() or (fold < 0).any():
        raise RuntimeError("Con mau chua duoc cham OOF")
    return oof, fold


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=os.path.join(ROOT, "dataset", "processed", "static_features.csv"))
    ap.add_argument('--task', choices=['binary', 'multiclass'], default='binary')
    ap.add_argument("--schema", default=os.path.join(ROOT, "models", "static_feature_schema.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "dataset", "processed", "oof_layer1.csv"))
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument('--groups', required=True, help='Same leakage_groups.csv used by trainer')
    ap.add_argument('--plan-dir', required=True, help='New split manifest/report directory')
    ap.add_argument('--dry-run', action='store_true', help='Split validation only; no fit or OOF probabilities')
    ap.add_argument('--test-size', type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--permute", action="store_true")
    ap.add_argument("--drop", default="", help="bo cac dac trung nay (cach nhau dau phay)")
    ap.add_argument("--only", default="", help="CHI dung cac dac trung nay (cach nhau dau phay)")
    ap.add_argument("--add", default="", help="THEM cot cua CSV ngoai schema (chi de chan doan)")
    a = ap.parse_args()
    drop = [x.strip() for x in a.drop.split(",") if x.strip()]
    only = [x.strip() for x in a.only.split(",") if x.strip()]
    add = [x.strip() for x in a.add.split(",") if x.strip()]

    df = pd.read_csv(a.csv, low_memory=False)
    with open(a.schema, encoding="utf-8") as f:
        feats = list(json.load(f))
    group_features = list(feats)
    miss = [c for c in feats + ["label", "sha256", "package_name"] if c not in df.columns]
    if miss:
        sys.exit("CSV thieu cot: %s" % miss[:8])

    # 1) chi giu cac lop cua mo hinh Tang 1 (scanner/classes.py)
    keep = df["label"].isin(CLASSES)
    if (~keep).any():
        print("Phat hien %d mau co nhan nguon khong hop le: %s" %
              ((~keep).sum(), df.loc[~keep, "label"].value_counts().to_dict()))
    if (~keep).any():
        sys.exit('Unexpected labels: review CSV and rebuild its bound group manifest')
    df = df.reset_index(drop=True)
    # 2) giong train_static_model.py: tong opcode__* = 0 -> khong co DEX -> bo
    opc = [c for c in feats if c.startswith("opcode__")]
    nodex = df[opc].sum(axis=1) == 0
    if nodex.any():
        print("Phat hien %d mau khong co opcode (khong co DEX)" % nodex.sum())
    if nodex.any():
        sys.exit('Zero opcode samples must be reviewed outside training/OOF')

    # 3) tuy chon CHAN DOAN: them / bo / chi giu mot so dac trung (kiem tra tin hieu 'thoi dai').
    #    Cot NGOAI schema cua model (vd min_sdk) chi dung de chan doan, khong anh huong model that.
    extra = [c for c in dict.fromkeys(add + only) if c not in feats]
    nocol = [c for c in extra if c not in df.columns]
    if nocol:
        sys.exit("CSV khong co cot: %s" % nocol)
    pool = feats + extra
    if only:
        pool = [c for c in pool if c in only]
    bad = [c for c in drop if c not in pool]
    if bad:
        sys.exit("Khong bo duoc (khong nam trong tap dac trung dang dung): %s" % bad)
    feats = [c for c in pool if c not in drop]
    if not feats:
        sys.exit("Khong con dac trung nao.")
    if only or drop or add:
        print("THU NGHIEM DAC TRUNG: dung %d dac trung%s" % (len(feats), " " + str(feats) if len(feats) <= 8 else ""))
        if extra:
            print("CANH BAO: dung cot NGOAI schema cua model (chi de chan doan): %s" % extra)

    try:
        X = df[feats].fillna(0).astype(float)  # giong train_static_model.py (hien du lieu khong co NaN)
    except (ValueError, TypeError):
        sys.exit("Co cot khong phai so trong: %s" % feats)
    plan = prepare_plan(df, group_features, a.groups, a.folds, a.seed, a.test_size, a.dry_run, a.task)
    summary = write_plan(plan, df, a.csv, a.groups, a.plan_dir)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if a.dry_run:
        print('DRY RUN: no models fitted; no OOF probabilities written.')
        return
    if os.path.exists(a.out) and not (drop or only or add or a.permute):
        sys.exit('Refusing to overwrite existing OOF output; choose a new --out')
    # Outer test is never passed to fit_predict, CV, permutation or meta-training.
    dev = plan['development']
    X = X.iloc[dev].reset_index(drop=True)
    df = df.iloc[dev].reset_index(drop=True)
    classes = ['Benign', 'Malware'] if a.task == 'binary' else CLASSES
    source_labels = df['label'].copy()
    df['label'] = plan['targets'].iloc[dev].to_numpy()
    y = df["label"].map({c: i for i, c in enumerate(classes)}).to_numpy()
    K = len(classes)
    groups = plan['groups'].iloc[dev].reset_index(drop=True)

    counts = np.bincount(y, minlength=K)
    print("So mau moi lop:", dict(zip(classes, map(int, counts))), "| tong", len(y))
    print("So leakage groups (development only): %d / %d mau" % (groups.nunique(), len(y)))
    print("Baseline lop da so (luon doan %s): %.3f" % (classes[int(counts.argmax())], counts.max() / len(y)))
    folds = a.folds

    if a.permute:
        y = np.random.RandomState(a.seed).permutation(y)
        print(">>> CHE DO XAO TRON NHAN: ket qua phai ~ ngau nhien <<<")
        print("Muc ngau nhien ky vong (tong p_i^2): %.3f" % float(((counts / len(y)) ** 2).sum()))

    oof, fold = run_oof(X, y, groups, K, folds, a.seed, plan['folds'])
    pred = oof.argmax(axis=1)
    acc = accuracy_score(y, pred)
    print("\nOOF accuracy (%d fold): %.3f" % (folds, acc))
    print(classification_report(y, pred, labels=list(range(K)), target_names=classes, zero_division=0))
    print("Confusion matrix (hang=that, cot=doan; thu tu:", classes, ")")
    print(confusion_matrix(y, pred, labels=list(range(K))))

    if not a.permute:
        # che do thu nghiem dac trung KHONG ghi file (khong de len diem OOF dung cho meta)
        write_out = not (drop or only or add)
        ins = fit_predict(X, y, X, K).argmax(axis=1)
        acc_in = accuracy_score(y, ins)
        print("\nIn-sample accuracy (mo hinh da THAY nhan): %.3f" % acc_in)
        print("Khoang cach in-sample - OOF = %.3f  <- day la muc 'ao tuong' neu dung diem in-sample" % (acc_in - acc))
        if not write_out:
            print("(Thu nghiem dac trung: khong ghi file OOF)")
            return
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        out = pd.DataFrame({"sha256": df["sha256"], "package_name": df["package_name"],
                            "label": df["label"], "fold": fold,
                            'leakage_group': groups, 'role': 'development'})
        out['source_label'] = source_labels
        for i, c in enumerate(classes):
            out["p_" + c] = oof[:, i]
        out.to_csv(a.out, index=False)
        print("Da ghi:", a.out)


if __name__ == "__main__":
    main()
