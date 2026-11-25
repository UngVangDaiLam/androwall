import csv
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import subprocess
import sys
from unittest.mock import patch

from scripts import batch_static_features as batch


class BatchTests(unittest.TestCase):
    def test_real_failure_is_excluded_and_resume_keeps_finished_record(self):
        local = batch.ROOT / 'reports/local'
        local.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=local) as temporary:
            root = Path(temporary)
            content = b'not an APK ZIP'
            digest = hashlib.sha256(content).hexdigest()
            archive = root / 'input.tar.gz'
            with tarfile.open(archive, 'w:gz') as stream:
                member = tarfile.TarInfo('bad')
                member.size = len(content)
                stream.addfile(member, io.BytesIO(content))
            manifest = root / 'manifest.csv'
            with manifest.open('w', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=['sample_id', 'archive_path', 'size_bytes', 'sha256', 'source_label', 'apk_structure'])
                writer.writeheader()
                writer.writerow(dict(sample_id='A1', archive_path='bad', size_bytes=len(content),
                                     sha256=digest, source_label='Adware', apk_structure='APK_CANDIDATE'))
            command = [sys.executable, '-X', 'utf8', '-B', str(batch.ROOT / 'scripts/batch_static_features.py'),
                       '--manifest', str(manifest), '--archive', str(archive), '--output', str(root / 'run'),
                       '--export-dir', str(root / 'csv'), '--workers', '1']
            first = subprocess.run(command, cwd=batch.ROOT, capture_output=True, timeout=40)
            self.assertEqual(first.returncode, 0, first.stderr.decode(errors='replace'))
            record = root / 'run/results/A1.json'
            original = record.read_bytes()
            self.assertEqual(json.loads(original)['status'], 'error')
            with (root / 'csv/static_features.csv').open() as stream:
                self.assertEqual(list(csv.DictReader(stream)), [])
            second = subprocess.run(command, cwd=batch.ROOT, capture_output=True, timeout=40)
            self.assertEqual(second.returncode, 0, second.stderr.decode(errors='replace'))
            self.assertEqual(record.read_bytes(), original)

    def test_staging_does_not_trust_archive_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'input.tar.gz'
            content = b'bounded test member'
            digest = hashlib.sha256(content).hexdigest()
            row = {'archive_path': '../../outside.apk', 'sample_id': 'A1',
                   'sha256': digest, 'size_bytes': str(len(content)), 'apk_structure': 'APK_CANDIDATE'}
            with tarfile.open(archive, 'w:gz') as stream:
                member = tarfile.TarInfo(row['archive_path'])
                member.size = len(content)
                stream.addfile(member, io.BytesIO(content))
            output = root / 'safe'
            output.mkdir()
            self.assertEqual(batch.stage(archive, [row], output), 1)
            self.assertEqual([p.name for p in output.iterdir()], [digest + '.apk.disabled'])
            self.assertFalse((root / 'outside.apk').exists())
            row['sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'SHA mismatch'):
                batch.stage(archive, [row], output)

    def test_duplicate_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'manifest.csv'
            path.write_text('sample_id,sha256,archive_path,size_bytes\nA1,' + 'a' * 64 + ',a,1\nA2,' + 'a' * 64 + ',b,1\n')
            with self.assertRaisesRegex(ValueError, 'Duplicate manifest sha256'):
                batch.load_manifest(path)

    def test_nonfinite_features_rejected(self):
        features = {'x': float('nan'), 'sha256': 'a', 'package_name': 'p', 'manifest_source': 'test'}
        with self.assertRaisesRegex(ValueError, 'Non-finite'):
            batch.validate_features(features, 'a', ['x'])

    def test_export_excludes_review_timeout_and_detects_tampered_cache(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(batch, 'schema', return_value=(['x', 'min_sdk'], ['x'])):
            root = Path(temporary)
            for name in ('results', 'features'):
                (root / name).mkdir()
            rows = []
            for sid, status in [('A1', 'pass'), ('A2', 'needs_review'), ('A3', 'timeout')]:
                row = dict(sample_id=sid, sha256=sid, archive_path=sid, size_bytes='1', source_label='Adware')
                rows.append(row)
                record = dict(row, status=status, seconds=1)
                if status != 'timeout':
                    feature = root / 'features' / (sid + '.json')
                    batch.write_json(feature, {'features': {'x': 1, 'min_sdk': 2, 'sha256': sid,
                                                          'package_name': 'p', 'manifest_source': 'test'}})
                    record['feature_file_sha256'] = batch.sha(feature)
                batch.write_json(root / 'results' / (sid + '.json'), record)
            summary = batch.export(root, rows, root / 'csv')
            self.assertEqual(summary['csv_rows'], 1)
            with (root / 'csv/static_features_model71.csv').open() as stream:
                reader = csv.DictReader(stream)
                self.assertNotIn('min_sdk', reader.fieldnames)
                self.assertEqual([r['sha256'] for r in reader], ['A1'])
            (root / 'features/A1.json').write_text('{}')
            with self.assertRaisesRegex(ValueError, 'Changed cached features'):
                batch.saved_record(root, rows[0])


if __name__ == '__main__':
    unittest.main()
