"""Validate static training candidates and create leakage groups, without training.

Groups connect identical packages, exact model vectors and (when available)
identical root DEX sets. These are conservative safeguards, not a guarantee
against related-family/near-clone leakage. No split is issued for missing classes.
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scanner.classes import CLASSES as _CLASS_LIST
CLASSES = set(_CLASS_LIST)


def read_rows(paths, fields):
    rows, seen = [], set()
    for path in paths:
        with Path(path).open(encoding='utf-8-sig', newline='') as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != fields + ['sha256', 'package_name', 'manifest_source', 'label']:
                raise ValueError('CSV schema/order mismatch: ' + str(path))
            for row in reader:
                if not re.fullmatch('[0-9a-f]{64}', row['sha256']) or row['sha256'] in seen:
                    raise ValueError('Invalid/duplicate SHA256')
                if row['label'] not in CLASSES or not row['package_name'].strip():
                    raise ValueError('Invalid label/package')
                if not all(math.isfinite(float(row[k])) for k in fields):
                    raise ValueError('Non-finite numeric feature')
                if sum(float(row[k]) for k in fields if k.startswith('opcode__')) <= 0:
                    raise ValueError('Zero opcode row must not train')
                seen.add(row['sha256'])
                rows.append(row)
    return rows


def make_groups(rows, model, apk_dirs=()):
    parent = list(range(len(rows)))
    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    seen = {}
    entries = []
    for i, row in enumerate(rows):
        vector = hashlib.sha256(json.dumps([float(row[k]) for k in model], separators=(',', ':')).encode()).hexdigest()
        tokens = ['package:' + row['package_name'].strip(), 'vector:' + vector]
        dex_digest = ''
        apk = next((Path(d) / (row['sha256'] + '.apk.disabled') for d in apk_dirs
                    if (Path(d) / (row['sha256'] + '.apk.disabled')).is_file()), None)
        if apk:
            with apk.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != row['sha256']:
                    raise ValueError('APK hash changed')
            dex = []
            with zipfile.ZipFile(apk) as archive:
                for item in archive.infolist():
                    if re.fullmatch(r'classes(?:\d+)?\.dex', item.filename):
                        if item.file_size > 64 * 1024 * 1024:
                            raise ValueError('Oversized DEX')
                        dex.append(hashlib.sha256(archive.read(item)).hexdigest())
            if dex:
                dex_digest = hashlib.sha256(json.dumps(sorted(dex)).encode()).hexdigest()
                tokens.append('dex:' + dex_digest)
        for token in tokens:
            if token in seen:
                parent[find(i)] = find(seen[token])
            else:
                seen[token] = i
        entries.append({'sha256': row['sha256'], 'package_name': row['package_name'],
                        'label': row['label'], 'model_vector_sha256': vector, 'root_dex_set_sha256': dex_digest})
    members = {}
    for i, row in enumerate(rows):
        members.setdefault(find(i), []).append(row['sha256'])
    for i, entry in enumerate(entries):
        entry['leakage_group'] = hashlib.sha256('\n'.join(sorted(members[find(i)])).encode()).hexdigest()
    return entries


def plan_split(entries, test_fraction=0.2, task='multiclass'):
    """Deterministic group split; fail closed when any class lacks both sides."""
    labels = {r['label'] for r in entries}
    targets = [('Benign' if r['label'] == 'Benign' else 'Malware') if task == 'binary' else r['label'] for r in entries]
    expected = {'Benign', 'Malware'} if task == 'binary' else CLASSES
    if set(targets) != expected:
        return None, 'missing_classes:' + ','.join(sorted(expected - set(targets)))
    from scanner.group_split import holdout_indices
    try:
        _, test = holdout_indices(targets,
                                  [r['leakage_group'] for r in entries], 42, test_fraction)
    except ValueError:
        return None, 'insufficient_independent_groups_for_all_classes'
    test = set(test)
    return [{**r, 'split': 'test' if i in test else 'train'} for i, r in enumerate(entries)], 'group_holdout_seed:42'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv', nargs='+', type=Path, required=True)
    parser.add_argument('--task', choices=['binary', 'multiclass'], default='binary')
    parser.add_argument('--apk-dir', nargs='*', type=Path, default=[])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    from scanner.static_features import FEATURE_SCHEMA
    model = json.loads((ROOT / 'models/static_feature_schema.json').read_text(encoding='utf-8'))
    rows = read_rows(args.csv, FEATURE_SCHEMA)
    entries = make_groups(rows, model, args.apk_dir)
    split, reason = plan_split(entries, task=args.task)
    with (args.output / 'leakage_groups.csv').open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(entries[0]))
        writer.writeheader()
        writer.writerows(entries)
    if split:
        with (args.output / 'split_manifest.csv').open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(split[0]))
            writer.writeheader()
            writer.writerows(split)
    counts = {label: sum(r['label'] == label for r in rows) for label in sorted(CLASSES)}
    summary = {'task': args.task, 'rows': len(rows), 'unique_sha256': len(rows), 'classes': counts,
               'missing_source_groups': sorted(CLASSES - {r['label'] for r in rows}),
               'leakage_groups': len({r['leakage_group'] for r in entries}),
               'unique_packages': len({r['package_name'] for r in entries}),
               'unique_model_vectors': len({r['model_vector_sha256'] for r in entries}),
               'root_dex_hash_available': sum(bool(r['root_dex_set_sha256']) for r in entries),
               'split_created': split is not None, 'split_reason': reason,
               'inputs': {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in args.csv},
               'limitations': ['No near-clone/family cluster guarantee', 'Source labels not independently adjudicated',
                               'Trainer/OOF must use the same bound group manifest and outer split settings']}
    (args.output / 'audit.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == '__main__':
    main()
