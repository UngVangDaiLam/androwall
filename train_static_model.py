r"""
train_static_model.py
Huan luyen lai model Tang 1 (dac trung TINH) tu dataset/processed/static_features.csv
(sinh boi build_static_dataset.py, dung chung extract_features() voi luc app chay that).

Mac dinh Benign/Malware, giu label nhom nguon de audit. --task multiclass la
che do doi chieu cu; binary can du 2 target, khong bat buoc du 5 nhom nguon.
CSV va leakage_groups.csv rang buoc SHA/package/vector/root DEX. Holdout theo
nhom, threshold chi chon bang development OOF. --dry-run khong fit/ghi model.

CHAY:
  .venv\Scripts\python.exe train_static_model.py --csv CSV --groups GROUPS
      --plan-dir NEW_DIR --dry-run
Train that phai chi dinh --model-dir NEW_DIR; khong ghi de model dang dung.
"""

import os
import argparse
import sys
import json
import importlib.metadata
from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.utils.class_weight import compute_sample_weight

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except Exception:
    HAS_XGB = False

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from scanner.static_features import FEATURE_SCHEMA
from scanner.group_split import prepare_plan, write_plan, file_hash
from scanner.model_config import xgb_parameters
from scanner.binary_metrics import metrics as binary_metrics, recall_constrained_threshold

# Source groups retained for audit; the binary target is derived separately.
CLASSES = ["Benign", "Adware", "Banking", "SMS", "Riskware"]
# Cot van duoc extract_features() trich nhung KHONG dua vao model.
EXCLUDE_FEATURES = ["min_sdk", "target_sdk"]
MODEL_FEATURES = [c for c in FEATURE_SCHEMA if c not in EXCLUDE_FEATURES]

CSV_PATH = "dataset/processed/static_features.csv"


def make_model(task='binary'):
    if not HAS_XGB:
        raise RuntimeError('XGBoost is required for this experiment')
    return XGBClassifier(**xgb_parameters(task), n_jobs=1)


def load_data(csv_path=CSV_PATH):
    if not os.path.exists(csv_path):
        print(f"Khong tim thay {csv_path}. Chay build_static_dataset.py truoc.")
        sys.exit(1)

    df = pd.read_csv(csv_path)
    print(f"Doc {len(df)} dong tu {csv_path}")

    missing = [c for c in MODEL_FEATURES if c not in df.columns]
    if missing:
        print(f"CSV thieu {len(missing)} cot dac trung (vi du: {missing[:5]}...).")
        print("Co the CSV nay sinh tu phien ban static_features.py cu hon. Chay lai build_static_dataset.py.")
        sys.exit(1)

    print("\nPhan bo nhan trong CSV:")
    print(df["label"].value_counts().to_string())

    dropped = df[~df["label"].isin(CLASSES)]
    if len(dropped):
        print(f"\nPhat hien {len(dropped)} mau co nhan nguon khong hop le {CLASSES}:")
        print(dropped["label"].value_counts().to_string())
    if len(dropped):
        raise ValueError('Unexpected classes: review data and rebuild the bound group manifest')
    df = df.reset_index(drop=True)
    print(f"CSV co {len(df)} mau; class coverage duoc kiem tra truoc train.")

    # APK khong dem duoc lenh DEX nao (DEX hong/bi lam meo) -> moi cot opcode__* = 0.
    # Luc suy luan, mau nhu vay bi danh dau analysis_incomplete va KHONG du doan,
    # nen cung loai khoi train/danh gia de model khong hoc tu vector thieu.
    opcode_cols = [c for c in MODEL_FEATURES if c.startswith("opcode__")]
    no_dex = df[opcode_cols].fillna(0).sum(axis=1) == 0
    print(f"\nPhat hien {int(no_dex.sum())} mau co tong opcode__* = 0 (khong dem duoc lenh DEX):")
    if no_dex.any():
        print(df.loc[no_dex, "label"].value_counts().to_string())
    if no_dex.any():
        raise ValueError('Zero opcode samples are not valid training data; rebuild reviewed CSV/groups')
    print(f"Con lai {len(df)} mau de train/danh gia.")

    return df


def main():
    ap = argparse.ArgumentParser(description='Group-disjoint outer test and development-only OOF plan')
    ap.add_argument('--csv', default=CSV_PATH)
    ap.add_argument('--task', choices=['binary', 'multiclass'], default='binary')
    ap.add_argument('--target-recall', type=float, default=0.95, help='Choose threshold only from development OOF')
    ap.add_argument('--groups', required=True, help='SHA/vector-bound leakage_groups.csv')
    ap.add_argument('--plan-dir', required=True, help='New directory for split manifest/report')
    ap.add_argument('--dry-run', action='store_true', help='Validate split only; never fit or save a model')
    ap.add_argument('--folds', type=int, default=5)
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--test-size', type=float, default=0.2)
    ap.add_argument('--model-dir', help='New candidate directory required for actual training')
    args = ap.parse_args()
    if not 0 < args.target_recall <= 1:
        ap.error('--target-recall must be in (0,1]')
    if not args.dry_run and (not args.model_dir or os.path.exists(args.model_dir)):
        ap.error('Actual training requires a new --model-dir; deployed models are never overwritten')
    df = load_data(args.csv)
    plan = prepare_plan(df, MODEL_FEATURES, args.groups, args.folds, args.seed, args.test_size, args.dry_run, args.task)
    summary = write_plan(plan, df, args.csv, args.groups, args.plan_dir)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.dry_run:
        print('DRY RUN: no model fitted; missing source groups are reported separately from target classes.')
        return
    model_dir = args.model_dir
    project_root = Path(__file__).resolve().parent
    deployed_before = {name: file_hash(project_root / 'models' / name) for name in
                       ['static_model.pkl', 'static_label_encoder.pkl', 'static_feature_schema.json']}
    model_path = os.path.join(model_dir, 'static_model.pkl')
    encoder_path = os.path.join(model_dir, 'static_label_encoder.pkl')
    schema_path = os.path.join(model_dir, 'static_feature_schema.json')

    X = df[MODEL_FEATURES].fillna(0).astype(float)
    y_raw = plan['targets'].astype(str)

    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    print(f"\nCac lop: {list(le.classes_)}")

    train, test = plan['development'], plan['test']
    X_train, X_test, y_train, y_test = X.iloc[train], X.iloc[test], y[train], y[test]

    threshold = 0.5
    development_result = None
    if args.task == 'binary':
        from scanner.oof_scores import run_oof
        dev_groups = plan['groups'].iloc[train].reset_index(drop=True)
        oof, fold = run_oof(X_train.reset_index(drop=True), y_train, dev_groups,
                            2, args.folds, args.seed, plan['folds'])
        threshold = recall_constrained_threshold(y_train, oof[:, 1], args.target_recall)
        development_result = binary_metrics(y_train, oof[:, 1], threshold)
        dev_output = pd.DataFrame({'sha256': df['sha256'].iloc[train].to_numpy(),
                                   'source_label': df['label'].iloc[train].to_numpy(),
                                   'label': plan['targets'].iloc[train].to_numpy(),
                                   'leakage_group': dev_groups, 'fold': fold,
                                   'p_Benign': oof[:, 0], 'p_Malware': oof[:, 1]})
        dev_output['role'] = 'development'
        dev_output.to_csv(os.path.join(args.plan_dir, 'development_oof.csv'), index=False)

    # Khong dung SMOTE (mau tong hop de lot vao danh gia); can bang bang trong so
    # nhu eval_5class_cv.py, chi tinh tren tap train.
    w_train = compute_sample_weight("balanced", y_train)

    if HAS_XGB:
        import xgboost
        print(f"\nHuan luyen XGBoost (xgboost {xgboost.__version__}, python {sys.version.split()[0]}, "
              f"{sys.executable})...")
        clf = make_model(args.task)
    else:
        raise RuntimeError('XGBoost is required; no silent replacement algorithm')

    clf.fit(X_train, y_train, sample_weight=w_train)

    test_scores = clf.predict_proba(X_test)[:, 1] if args.task == 'binary' else None
    y_pred = (test_scores >= threshold).astype(int) if args.task == 'binary' else clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nDo chinh xac tren tap test: {acc:.4f}")
    all_labels = list(range(len(le.classes_)))
    missing = [le.classes_[i] for i in all_labels if i not in set(y_test)]
    if missing:
        print("\n" + "!" * 60)
        print(f"CANH BAO QUAN TRONG: tap test KHONG co mau nao cua lop {missing}.")
        print("Accuracy/precision/recall o duoi KHONG CO Y NGHIA - chua duoc dua vao bao cao.")
        print("Can them mau cho cac lop nay roi build + train lai.")
        print("!" * 60)
    print("\nBao cao phan loai:")
    print(classification_report(y_test, y_pred, labels=all_labels,
                                target_names=le.classes_, zero_division=0))

    os.makedirs(model_dir, exist_ok=False)
    joblib.dump(clf, model_path)
    joblib.dump(le, encoder_path)
    # Luu dung danh sach + thu tu cot model dung, de luc suy luan lay lai y het
    with open(schema_path, "w", encoding="utf-8") as f:
        json.dump(MODEL_FEATURES, f, ensure_ascii=False, indent=2)

    experiment = {'task': args.task, 'model_fitted': True, 'fitted_rows': len(train),
                  'classes': le.classes_.tolist(), 'split': summary,
                  'model_parameters': xgb_parameters(args.task), 'threshold': threshold,
                  'missing_source_groups': plan['missing_source_classes'],
                  'source_label_mapping': {'Benign': 'Benign', 'Adware': 'Malware', 'Banking': 'Malware',
                                           'SMS': 'Malware', 'Riskware': 'Malware (operational source-positive; not proof of malicious intent)'},
                  'development_oof_metrics': development_result,
                  'label_limitations': 'Source labels, F-Droid source bias; not adjudicated real-world accuracy',
                  'deployed': False}
    experiment['environment'] = {'python': sys.version, **{name: importlib.metadata.version(name)
                                 for name in ['xgboost', 'scikit-learn', 'numpy', 'pandas']}}
    experiment['source_sha256'] = {name: file_hash(project_root / name) for name in
        ['train_static_model.py', 'scanner/oof_scores.py', 'scanner/group_split.py',
         'scanner/model_config.py', 'scanner/binary_metrics.py']}
    experiment['artifacts_sha256'] = {Path(path).name: file_hash(path) for path in [model_path, encoder_path, schema_path]}
    deployed_after = {name: file_hash(project_root / 'models' / name) for name in deployed_before}
    if deployed_after != deployed_before:
        raise RuntimeError('Deployed model changed during experiment')
    experiment['deployed_model_sha256_unchanged'] = deployed_before
    if args.task == 'binary':
        experiment['threshold_selection'] = {'data': 'development OOF only', 'target_recall': args.target_recall}
        experiment['test_metrics'] = binary_metrics(y_test, test_scores, threshold)
        experiment['test_metrics_fixed_0_5'] = binary_metrics(y_test, test_scores, 0.5)
        experiment['by_source_group'] = {}
        source_test = df['label'].iloc[test].to_numpy()
        for source in CLASSES:
            mask = source_test == source
            experiment['by_source_group'][source] = binary_metrics(y_test[mask], test_scores[mask], threshold) if mask.any() else {'count': 0, 'not_evaluated': True}
        pd.DataFrame({'sha256': df['sha256'].iloc[test].to_numpy(), 'source_label': source_test,
                      'target': y_test, 'p_Malware': test_scores, 'prediction': y_pred,
                      'leakage_group': plan['groups'].iloc[test].to_numpy()}).to_csv(os.path.join(model_dir, 'test_predictions.csv'), index=False)
    with open(os.path.join(model_dir, 'experiment.json'), 'w', encoding='utf-8') as stream:
        json.dump(experiment, stream, ensure_ascii=False, indent=2, allow_nan=False)
    print(json.dumps(experiment.get('test_metrics', {}), indent=2))

    print(f"\nDa luu model: {model_path}")
    print(f"Da luu label encoder: {encoder_path}")
    print(f"Da luu feature schema: {schema_path}")

    print("\n" + "=" * 60)
    print("TOM TAT")
    print("=" * 60)
    print("So mau moi nhan dich:")
    print(f"{'Lop':10s} {'Tong':>5s} {'Train':>6s} {'Test':>5s}")
    for i, c in enumerate(le.classes_):
        print(f"{c:10s} {int((y == i).sum()):5d} {int((y_train == i).sum()):6d} {int((y_test == i).sum()):5d}")
    print(f"\nCot dau vao model: {len(MODEL_FEATURES)} "
          f"(= {len(FEATURE_SCHEMA)} FEATURE_SCHEMA - {len(EXCLUDE_FEATURES)} loai tru {EXCLUDE_FEATURES})")
    print(", ".join(MODEL_FEATURES))
    print("\nMa tran nham lan tren tap test (hang = that, cot = du doan), thu tu lop:", list(le.classes_))
    print(confusion_matrix(y_test, y_pred, labels=all_labels))
    print(f"\nLUU Y: Tang 1 tinh, {len(MODEL_FEATURES)} dac trung doc tu {schema_path}.")
    print('Candidate chua duoc trien khai. Dung threshold/mapping trong experiment.json khi danh gia.')


if __name__ == "__main__":
    main()
