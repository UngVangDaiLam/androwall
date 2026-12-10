"""Hash-bound leakage groups, outer holdout and development-only OOF planning."""
import hashlib
import json
from pathlib import Path
import re

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

from scanner.classes import CLASSES as _CLASS_LIST

CLASSES = set(_CLASS_LIST)


def target_labels(df, task='multiclass'):
    if task not in ('binary', 'multiclass'):
        raise ValueError('Unknown classification task')
    if not set(df['label']) <= CLASSES:
        raise ValueError('Unexpected source class')
    return df['label'].map(lambda label: 'Benign' if label == 'Benign' else 'Malware') if task == 'binary' else df['label'].copy()


def file_hash(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def bound_groups(df, manifest_path, model_features):
    """Reject stale, partial, tampered or internally split group manifests."""
    required = model_features + ['sha256', 'package_name', 'label']
    missing = [k for k in required if k not in df]
    if missing or df.empty:
        raise ValueError('Empty data or missing columns: ' + str(missing))
    if df[required].isna().any().any():
        raise ValueError('Missing feature/identity values are not valid training data')
    numeric = df[model_features].to_numpy(dtype=float)
    if not np.isfinite(numeric).all():
        raise ValueError('Non-finite feature values')
    opcode = [k for k in model_features if k.startswith('opcode__')]
    if opcode and (df[opcode].astype(float).sum(axis=1) <= 0).any():
        raise ValueError('Zero opcode rows must be reviewed outside training')
    if not set(df['label']) <= CLASSES:
        raise ValueError('Unexpected class labels')
    if df['sha256'].duplicated().any() or not df['sha256'].astype(str).str.fullmatch('[a-f0-9]{64}').all():
        raise ValueError('Duplicate/invalid sample SHA256')
    manifest = pd.read_csv(manifest_path, dtype=str, keep_default_na=False)
    keys = ['sha256', 'package_name', 'label', 'model_vector_sha256', 'root_dex_set_sha256', 'leakage_group']
    if any(k not in manifest for k in keys) or manifest['sha256'].duplicated().any():
        raise ValueError('Invalid group manifest columns/duplicate SHA')
    if set(manifest['sha256']) != set(df['sha256']):
        raise ValueError('Group manifest must cover exactly the input CSV')
    manifest = manifest.set_index('sha256').loc[df['sha256']].reset_index()
    tokens = {}
    for index, row in enumerate(df.to_dict('records')):
        saved = manifest.iloc[index]
        vector = hashlib.sha256(json.dumps([float(row[k]) for k in model_features], separators=(',', ':')).encode()).hexdigest()
        if saved['package_name'] != str(row['package_name']) or saved['label'] != row['label'] or saved['model_vector_sha256'] != vector:
            raise ValueError('Stale group manifest: package/label/vector mismatch')
        package = str(row['package_name']).strip()
        group = saved['leakage_group']
        if not package or not re.fullmatch('[a-f0-9]{64}', group):
            raise ValueError('Missing package/invalid leakage_group')
        checks = ['package:' + package, 'vector:' + vector]
        dex = saved['root_dex_set_sha256']
        if dex:
            if not re.fullmatch('[a-f0-9]{64}', dex):
                raise ValueError('Invalid DEX set digest')
            checks.append('dex:' + dex)
        for token in checks:
            if token in tokens and tokens[token] != group:
                raise ValueError('Manifest splits related package/vector/DEX across groups')
            tokens[token] = group
    return pd.Series(manifest['leakage_group'].to_numpy(), index=df.index, name='leakage_group')


def holdout_indices(y, groups, seed=42, test_size=0.2):
    y, groups = np.asarray(y), np.asarray(groups)
    if not 0 < test_size < 1 or len(y) != len(groups) or len(set(y)) < 2:
        raise ValueError('Need at least two classes and a valid holdout fraction')
    for label in set(y):
        if len(set(groups[y == label])) < 2:
            raise ValueError('Each class needs at least two independent groups')
    classes = set(y)
    best = None
    splitter = GroupShuffleSplit(n_splits=128, test_size=test_size, random_state=seed)
    for train, test in splitter.split(np.zeros(len(y)), y, groups):
        if set(y[train]) != classes or set(y[test]) != classes:
            continue
        # Choose by label/row proportions only, before any model/test scores exist.
        cost = abs(len(test) / len(y) - test_size)
        cost += sum(abs(np.mean(y[test] == label) - np.mean(y == label)) for label in sorted(classes))
        if best is None or cost < best[0]:
            best = cost, train, test
    if best is None:
        raise ValueError('Cannot form a group-disjoint holdout containing all classes')
    _, train, test = best
    if set(groups[train]) & set(groups[test]):
        raise ValueError('Holdout group leakage')
    return train, test


def development_folds(y, groups, n_splits=5, seed=42):
    """Validate ALL folds before fitting the first model; never fall back to rows."""
    y, groups = np.asarray(y), np.asarray(groups)
    if n_splits < 2 or len(y) != len(groups) or len(set(y)) < 2:
        raise ValueError('Invalid development folds')
    classes = set(y)
    if any(len(set(groups[y == label])) < n_splits for label in classes):
        raise ValueError('Not enough independent groups per class for requested folds')
    cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    folds = list(cv.split(np.zeros(len(y)), y, groups))
    coverage = np.zeros(len(y), dtype=int)
    for index, (train, validation) in enumerate(folds):
        if set(groups[train]) & set(groups[validation]):
            raise ValueError(f'Fold {index}: group leakage')
        if set(y[train]) != classes or set(y[validation]) != classes:
            raise ValueError(f'Fold {index}: missing class; cannot silently reduce/fallback')
        coverage[validation] += 1
    if not (coverage == 1).all():
        raise ValueError('OOF validation must cover each development sample once')
    return folds


def prepare_plan(df, model_features, manifest_path, folds=5, seed=42, test_size=0.2, diagnostic=False, task='multiclass'):
    groups = bound_groups(df, manifest_path, model_features)
    targets = target_labels(df, task)
    missing_sources = sorted(CLASSES - set(df['label']))
    expected = {'Benign', 'Malware'} if task == 'binary' else CLASSES
    missing = sorted(expected - set(targets))
    if missing and not diagnostic:
        raise ValueError(f'{task} training blocked; missing: ' + ', '.join(missing))
    development, test = holdout_indices(targets, groups, seed, test_size)
    inner = development_folds(targets.to_numpy()[development], groups.to_numpy()[development], folds, seed)
    for train, validation in inner:
        if set(groups.iloc[development[train]]) & set(groups.iloc[test]) or set(groups.iloc[development[validation]]) & set(groups.iloc[test]):
            raise ValueError('Final holdout entered an OOF fold')
    return {'groups': groups, 'development': development, 'test': test, 'folds': inner,
            'diagnostic_only': diagnostic, 'missing_classes': missing, 'seed': seed, 'test_size': test_size,
            'task': task, 'targets': targets, 'missing_source_classes': missing_sources}


def write_plan(plan, df, csv_path, groups_path, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    assignment = pd.DataFrame({'sha256': df['sha256'].to_numpy(), 'package_name': df['package_name'].to_numpy(),
                               'label': df['label'].to_numpy(), 'leakage_group': plan['groups'].to_numpy(),
                               'role': 'test', 'oof_fold': -1})
    assignment['target_label'] = plan['targets'].to_numpy()
    assignment.loc[plan['development'], 'role'] = 'development'
    for index, (_, validation) in enumerate(plan['folds']):
        assignment.loc[plan['development'][validation], 'oof_fold'] = index
    assignment.to_csv(output / 'split_manifest.csv', index=False)
    details = []
    for index, (train, validation) in enumerate(plan['folds']):
        tr, va = plan['development'][train], plan['development'][validation]
        details.append({'fold': index, 'train_rows': len(tr), 'validation_rows': len(va),
                        'train_groups': plan['groups'].iloc[tr].nunique(),
                        'validation_groups': plan['groups'].iloc[va].nunique(),
                        'group_overlap': 0, 'final_test_rows_in_fold': 0,
                        'train_class_counts': df['label'].iloc[tr].value_counts().to_dict(),
                        'validation_class_counts': df['label'].iloc[va].value_counts().to_dict()})
    summary = {'diagnostic_only': plan['diagnostic_only'], 'model_fitted': False, 'task': plan['task'],
               'missing_source_classes': plan['missing_source_classes'],
               'missing_classes': plan['missing_classes'], 'rows': len(df),
               'groups': plan['groups'].nunique(), 'development_rows': len(plan['development']),
               'test_rows': len(plan['test']), 'outer_group_overlap': 0,
               'development_class_counts': df['label'].iloc[plan['development']].value_counts().to_dict(),
               'test_class_counts': df['label'].iloc[plan['test']].value_counts().to_dict(),
               'seed': plan['seed'], 'requested_test_fraction': plan['test_size'],
               'csv_sha256': file_hash(csv_path), 'groups_sha256': file_hash(groups_path),
               'split_manifest_sha256': file_hash(output / 'split_manifest.csv'), 'folds': details}
    (output / 'split_report.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    return summary
