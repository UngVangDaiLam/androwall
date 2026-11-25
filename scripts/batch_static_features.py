"""Resumable static APK feature extraction from a SHA-bound TAR manifest.

No APK installation/execution, training, network, or model replacement.
Outputs are local data and must not be committed. A subprocess is a timeout
boundary, not a security sandbox. Run in an analysis VM when required.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import csv
import gzip
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
import warnings

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
VERSION = 1
MODEL_FILES = ('static_model.pkl', 'static_label_encoder.pkl', 'static_feature_schema.json')


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf-8')
    temp.replace(path)


def load_manifest(path):
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    for key in ('sha256', 'sample_id', 'archive_path'):
        if len({r[key] for r in rows}) != len(rows):
            raise ValueError('Duplicate manifest ' + key)
    for row in rows:
        if not re.fullmatch(r'[a-f0-9]{64}', row['sha256']):
            raise ValueError('Invalid SHA256')
        if not re.fullmatch(r'[A-Za-z0-9_-]+', row['sample_id']):
            raise ValueError('Invalid sample ID')
        if not 0 < int(row['size_bytes']) <= 64 * 1024 * 1024:
            raise ValueError('Invalid/bounded member size')
    return rows


def stage(archive_path, rows, directory):
    wanted = {r['archive_path']: r for r in rows if r['apk_structure'] == 'APK_CANDIDATE'}
    seen = set()
    # No extractall: archive member names never become filesystem paths.
    with gzip.open(archive_path, 'rb') as gz:
        with tarfile.open(fileobj=gz, mode='r|') as archive:
            for member in archive:
                if member.name not in wanted:
                    continue
                if member.name in seen:
                    raise ValueError('Duplicate selected archive path')
                row = wanted[member.name]
                if not member.isfile() or member.size != int(row['size_bytes']):
                    raise ValueError('Member type/size mismatch: ' + row['sample_id'])
                with archive.extractfile(member) as stream:
                    data = stream.read(member.size + 1)
                if len(data) != member.size or hashlib.sha256(data).hexdigest() != row['sha256']:
                    raise ValueError('SHA mismatch: ' + row['sample_id'])
                target = directory / (row['sha256'] + '.apk.disabled')
                if not target.exists() or sha(target) != row['sha256']:
                    temp = target.with_suffix('.tmp')
                    temp.write_bytes(data)
                    temp.replace(target)
                seen.add(member.name)
        # TAR ends before GZIP trailer. Drain to EOF to actually verify gzip CRC.
        while gz.read(1024 * 1024):
            pass
    if seen != set(wanted):
        raise ValueError('Manifest members missing from archive')
    return len(seen)


def schema():
    from scanner.static_features import FEATURE_SCHEMA
    model = json.loads((ROOT / 'models/static_feature_schema.json').read_text(encoding='utf-8'))
    if len(FEATURE_SCHEMA) != 73 or len(model) != 71 or [k for k in FEATURE_SCHEMA if k not in ('min_sdk', 'target_sdk')] != model:
        raise ValueError('Extractor/model schema mismatch')
    return FEATURE_SCHEMA, model


def validate_features(features, expected_sha, fields):
    if set(features) != set(fields) | {'sha256', 'package_name', 'manifest_source'}:
        raise ValueError('Unexpected/missing feature keys')
    if features['sha256'] != expected_sha:
        raise ValueError('Extractor SHA mismatch')
    if not all(type(features[k]) in (int, float) and math.isfinite(features[k]) for k in fields):
        raise ValueError('Non-finite/non-numeric feature')


def worker(apk, output):
    from loguru import logger
    logger.remove()
    from scanner.analysis_runner import preflight
    preflight(Path(apk))
    from scanner.static_features import extract_features
    fields, _ = schema()
    with warnings.catch_warnings(record=True) as caught, contextlib.redirect_stdout(sys.stderr):
        warnings.simplefilter('always')
        features = extract_features(apk)
    validate_features(features, sha(apk), fields)
    opcode_sum = sum(features[k] for k in fields if k.startswith('opcode__'))
    notes = [str(w.message)[:2000] for w in caught]
    reasons = (['python_warning'] if notes else []) + (['zero_opcode'] if opcode_sum <= 0 else []) + (['missing_package'] if not features['package_name'] else [])
    write_json(Path(output), {'features': features, 'opcode_sum': opcode_sum,
                             'warnings': notes, 'quality_reasons': reasons,
                             'status': 'needs_review' if reasons else 'pass'})


def run_one(row, output, timeout):
    start = time.monotonic()
    sid = row['sample_id']
    result_path = output / 'results' / (sid + '.json')
    feature_path = output / 'features' / (sid + '.json')
    log_path = output / 'logs' / (sid + '.log')
    record = dict(row, verified_sha256=row['sha256'],
                  local_path=str(output / 'apk_disabled' / (row['sha256'] + '.apk.disabled')))
    try:
        with log_path.open('wb') as log:
            process = subprocess.run([sys.executable, '-X', 'utf8', '-B', str(Path(__file__).resolve()),
                                      '--worker', record['local_path'], str(feature_path)],
                                     cwd=ROOT, stdout=log, stderr=log, timeout=timeout,
                                     env=dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1'),
                                     **({'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}))
        if process.returncode:
            record.update(status='error', reason='worker_exit', returncode=process.returncode,
                          error=log_path.read_text(encoding='utf-8', errors='replace')[-4000:])
        else:
            result = json.loads(feature_path.read_text(encoding='utf-8'))
            fields, _ = schema()
            validate_features(result['features'], row['sha256'], fields)
            record.update(status=result['status'], reason=','.join(result['quality_reasons']),
                          warnings=result['warnings'], opcode_sum=result['opcode_sum'],
                          feature_file_sha256=sha(feature_path))
    except subprocess.TimeoutExpired:
        record.update(status='timeout', reason=f'worker_deadline_{timeout}s')
    except Exception as error:
        record.update(status='error', reason=type(error).__name__, error=str(error))
    record['seconds'] = round(time.monotonic() - start, 3)
    write_json(result_path, record)
    return record


def saved_record(output, row):
    path = output / 'results' / (row['sample_id'] + '.json')
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding='utf-8'))
    if any(data[k] != row[k] for k in ('sha256', 'archive_path', 'sample_id', 'size_bytes', 'source_label')):
        raise ValueError('Stale cached record')
    if data['status'] in ('pass', 'needs_review'):
        feature = output / 'features' / (row['sample_id'] + '.json')
        if sha(feature) != data['feature_file_sha256']:
            raise ValueError('Changed cached features')
        validate_features(json.loads(feature.read_text(encoding='utf-8'))['features'], row['sha256'], schema()[0])
    return data


def export(output, rows, export_dir):
    fields, model = schema()
    records = [saved_record(output, r) for r in rows]
    records = [r for r in records if r is not None]
    export_dir.mkdir(parents=True, exist_ok=True)
    extras = ['sha256', 'package_name', 'manifest_source', 'label']
    for name, columns in [('static_features.csv', fields), ('static_features_model71.csv', model)]:
        target = export_dir / name
        temp = target.with_suffix('.tmp')
        with temp.open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=columns + extras)
            writer.writeheader()
            for row in records:
                if row['status'] != 'pass':
                    continue
                data = json.loads((output / 'features' / (row['sample_id'] + '.json')).read_text(encoding='utf-8'))['features']
                writer.writerow({**{k: data[k] for k in columns + extras[:-1]}, 'label': row['source_label']})
        temp.replace(target)
    status_path = output / 'status.csv'
    with status_path.open('w', encoding='utf-8', newline='') as stream:
        columns = ['sample_id', 'sha256', 'archive_path', 'source_label', 'status', 'seconds', 'reason', 'error']
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(records)
    counts = {status: sum(r['status'] == status for r in records) for status in ('pass', 'needs_review', 'timeout', 'error')}
    counts['pending'] = len(rows) - len(records)
    summary = {'counts': counts, 'total_candidates': len(rows),
               'worker_seconds': round(sum(r['seconds'] for r in records), 3),
               'csv_rows': counts['pass'], 'train_ready_five_classes': False,
               'label_provenance': 'source_manifest_not_independent_malware_verification',
               'csv_sha256': {n: sha(export_dir / n) for n in ('static_features.csv', 'static_features_model71.csv')}}
    write_json(output / 'summary.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', nargs=2)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--export-dir', type=Path)
    parser.add_argument('--workers', type=int, default=2)
    parser.add_argument('--batch-size', type=int, default=50)
    parser.add_argument('--timeout', type=int, default=90)
    parser.add_argument('--retry-failed', action='store_true')
    args = parser.parse_args()
    if args.worker:
        worker(*args.worker)
        return
    if not 1 <= args.workers <= 4 or not 1 <= args.batch_size <= 100 or args.timeout <= 0:
        parser.error('workers 1..4, batch-size 1..100, timeout > 0')
    output = args.output.resolve()
    export_dir = args.export_dir.resolve()
    output.relative_to(ROOT)
    export_dir.relative_to(ROOT)
    if export_dir.exists() and not (output / 'run.json').exists() and any(export_dir.glob('static_features*.csv')):
        raise ValueError('Refusing to overwrite pre-existing dataset')
    for folder in ('apk_disabled', 'results', 'features', 'logs'):
        (output / folder).mkdir(parents=True, exist_ok=True)
    lock = output / 'RUNNING.lock'
    with lock.open('x', encoding='utf-8') as stream:
        stream.write(str(os.getpid()))
    try:
        rows = load_manifest(args.manifest)
        candidates = [r for r in rows if r['apk_structure'] == 'APK_CANDIDATE']
        version_files = ['scripts/batch_static_features.py', 'scanner/static_features.py', 'scanner/analysis_runner.py']
        identity = {'version': VERSION, 'manifest_sha256': sha(args.manifest),
                    'archive_sha256': sha(args.archive),
                    'sources': {f: sha(ROOT / f) for f in version_files},
                    'models': {f: sha(ROOT / 'models' / f) for f in MODEL_FILES},
                    'libraries': {p: importlib.metadata.version(p) for p in ('androguard', 'apkInspector')},
                    'timeout': args.timeout}
        metadata_path = output / 'run.json'
        if metadata_path.exists():
            if json.loads(metadata_path.read_text(encoding='utf-8'))['identity'] != identity:
                raise ValueError('Resume fingerprint mismatch; use a new output directory')
        else:
            write_json(metadata_path, {'identity': identity, 'archive': str(args.archive.resolve()),
                                      'manifest': str(args.manifest.resolve()), 'vm_used': False,
                                      'apk_execution': False, 'excluded_manifest_rows': [r for r in rows if r not in candidates]})
        print('Verifying and staging archive members...', flush=True)
        verified = stage(args.archive, rows, output / 'apk_disabled')
        write_json(output / 'archive_verification.json', {'verified_candidates': verified, 'gzip_crc_to_eof': True,
                                                        'archive_sha256': identity['archive_sha256']})
        pending = []
        for row in candidates:
            old = saved_record(output, row)
            if old is None or (args.retry_failed and old['status'] in ('error', 'timeout')):
                pending.append(row)
        export(output, candidates, export_dir)
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for start in range(0, len(pending), args.batch_size):
                batch = pending[start:start + args.batch_size]
                for result in pool.map(lambda row: run_one(row, output, args.timeout), batch):
                    print(f"{result['sample_id']} {result['status']} {result['seconds']}s", flush=True)
                summary = export(output, candidates, export_dir)
                print('CHECKPOINT ' + json.dumps(summary['counts']), flush=True)
        summary = export(output, candidates, export_dir)
        assert identity['models'] == {f: sha(ROOT / 'models' / f) for f in MODEL_FILES}
        print('FINISHED ' + json.dumps(summary), flush=True)
    finally:
        lock.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
