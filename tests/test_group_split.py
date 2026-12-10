import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from scanner.group_split import bound_groups, development_folds, prepare_plan
from scanner import oof_scores


class GroupSplitTests(unittest.TestCase):
    def fixture(self, directory, classes=('Adware', 'Benign')):
        rows, manifest = [], []
        for label in classes:
            for group_index in range(20):
                number = len(rows) + 1
                group = hashlib.sha256(f'{label}:{group_index}'.encode()).hexdigest()
                for version in range(2):
                    sha = hashlib.sha256(f'{group}:{version}'.encode()).hexdigest()
                    row = dict(sha256=sha, package_name=f'{label}.p{group_index}', label=label,
                               opcode__return=float(number))
                    rows.append(row)
                    vector = hashlib.sha256(json.dumps([float(number)], separators=(',', ':')).encode()).hexdigest()
                    manifest.append({**{k: row[k] for k in ('sha256', 'package_name', 'label')},
                                     'model_vector_sha256': vector,
                                     'root_dex_set_sha256': group, 'leakage_group': group})
        path = Path(directory) / 'groups.csv'
        pd.DataFrame(manifest).to_csv(path, index=False)
        return pd.DataFrame(rows), path

    def test_outer_and_all_inner_folds_group_disjoint_and_reproducible(self):
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary)
            plan = prepare_plan(df, ['opcode__return'], path, diagnostic=True)
            again = prepare_plan(df, ['opcode__return'], path, diagnostic=True)
            np.testing.assert_array_equal(plan['test'], again['test'])
            groups = plan['groups'].to_numpy()
            held_out = set(groups[plan['test']])
            self.assertFalse(held_out & set(groups[plan['development']]))
            coverage = []
            for train, validation in plan['folds']:
                tr, va = plan['development'][train], plan['development'][validation]
                self.assertFalse(set(groups[tr]) & set(groups[va]))
                self.assertFalse(held_out & (set(groups[tr]) | set(groups[va])))
                coverage.extend(va)
            self.assertEqual(sorted(coverage), sorted(plan['development']))

    def test_real_training_requires_all_five_classes(self):
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary)
            with self.assertRaisesRegex(ValueError, 'missing:'):
                prepare_plan(df, ['opcode__return'], path)

    def test_binary_plan_requires_two_targets_not_five_source_groups(self):
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary)
            plan = prepare_plan(df, ['opcode__return'], path, task='binary')
            self.assertEqual(set(plan['targets']), {'Benign', 'Malware'})
            self.assertEqual(plan['missing_classes'], [])
            self.assertEqual(plan['missing_source_classes'],
                             ['Banking', 'Dropper', 'RAT', 'Ransomware', 'Riskware', 'SMS', 'Spyware'])
            self.assertFalse(plan['diagnostic_only'])

    def test_nine_class_plan_can_be_prepared_without_fitting(self):
        from scanner.classes import CLASSES
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary, classes=tuple(CLASSES))
            plan = prepare_plan(df, ['opcode__return'], path)
            self.assertFalse(plan['diagnostic_only'])
            self.assertEqual(plan['missing_classes'], [])
            for train, validation in plan['folds']:
                self.assertEqual(df.iloc[plan['development'][train]]['label'].nunique(), 9)
                self.assertEqual(df.iloc[plan['development'][validation]]['label'].nunique(), 9)

    def test_old_five_class_data_is_blocked_for_multiclass_but_allowed_for_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary, classes=('Adware', 'Banking', 'Benign', 'Riskware', 'SMS'))
            with self.assertRaisesRegex(ValueError, 'missing: Dropper, RAT, Ransomware, Spyware'):
                prepare_plan(df, ['opcode__return'], path)
            self.assertEqual(set(prepare_plan(df, ['opcode__return'], path, task='binary')['targets']),
                             {'Benign', 'Malware'})

    def test_binding_rejects_tamper_partial_duplicates_and_stale_features(self):
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary)
            original = pd.read_csv(path)
            for mutation in ('partial', 'duplicate', 'split_group'):
                changed = original.copy()
                if mutation == 'partial':
                    changed = changed.iloc[:-1]
                elif mutation == 'duplicate':
                    changed = pd.concat([changed, changed.iloc[:1]])
                else:
                    changed.loc[1, 'leakage_group'] = 'f' * 64
                changed.to_csv(path, index=False)
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    bound_groups(df, path, ['opcode__return'])
            original.to_csv(path, index=False)
            changed = df.copy()
            changed.loc[0, 'opcode__return'] += 0.1
            with self.assertRaisesRegex(ValueError, 'Stale'):
                bound_groups(changed, path, ['opcode__return'])

    def test_insufficient_class_groups_never_falls_back_to_rows(self):
        y = np.array([0] * 10 + [1] * 10)
        groups = np.array(['one'] * 10 + ['two'] * 10)
        with self.assertRaisesRegex(ValueError, 'independent groups'):
            development_folds(y, groups, 5)

    def test_oof_uses_only_development_with_mocked_model(self):
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary)
            plan = prepare_plan(df, ['opcode__return'], path, diagnostic=True)
            dev = plan['development']
            X = df[['opcode__return']].iloc[dev].reset_index(drop=True)
            y = df['label'].iloc[dev].map({'Adware': 0, 'Benign': 1}).to_numpy()
            groups = plan['groups'].iloc[dev].reset_index(drop=True)
            seen = []
            def predict(train, ytrain, validation, classes):
                seen.extend(dev[train.index])
                seen.extend(dev[validation.index])
                return np.full((len(validation), classes), 1 / classes)
            with patch.object(oof_scores, 'fit_predict', side_effect=predict):
                probabilities, folds = oof_scores.run_oof(X, y, groups, 2, 5, 42, plan['folds'])
            self.assertFalse(set(seen) & set(plan['test']))
            self.assertEqual(probabilities.shape, (len(dev), 2))
            self.assertEqual(set(folds), set(range(5)))

    def test_invalid_later_fold_is_rejected_before_any_fit(self):
        X = pd.DataFrame({'x': range(4)})
        y = np.array([0, 1, 0, 1])
        groups = pd.Series(['a', 'b', 'c', 'd'])
        bad = [(np.array([0, 1]), np.array([2, 3])), (np.array([0, 1]), np.array([0, 1]))]
        with patch.object(oof_scores, 'fit_predict') as fit:
            with self.assertRaisesRegex(RuntimeError, 'leakage'):
                oof_scores.run_oof(X, y, groups, 2, 2, 42, bad)
            fit.assert_not_called()

    def test_both_actual_entrypoints_dry_run_never_fit_or_save_model(self):
        import train_static_model as trainer
        with tempfile.TemporaryDirectory() as temporary:
            df, path = self.fixture(temporary)
            # Production schema, with distinct finite vectors and opcode > 0.
            for feature in trainer.FEATURE_SCHEMA:
                if feature not in df:
                    df[feature] = 0
            features = trainer.MODEL_FEATURES
            manifest = pd.read_csv(path, dtype=str)
            for i, row in df.iterrows():
                manifest.loc[i, 'model_vector_sha256'] = hashlib.sha256(json.dumps([float(row[k]) for k in features], separators=(',', ':')).encode()).hexdigest()
            manifest.to_csv(path, index=False)
            csv_path = Path(temporary) / 'input.csv'
            df.to_csv(csv_path, index=False)
            arguments = ['--csv', str(csv_path), '--groups', str(path), '--dry-run']
            with patch.object(trainer.XGBClassifier, 'fit', side_effect=AssertionError('fit forbidden')), patch.object(trainer.joblib, 'dump', side_effect=AssertionError('save forbidden')):
                with patch.object(sys, 'argv', ['trainer'] + arguments + ['--plan-dir', str(Path(temporary) / 'train')]), patch('builtins.print'):
                    trainer.main()
                with patch.object(sys, 'argv', ['oof'] + arguments + ['--plan-dir', str(Path(temporary) / 'oof')]), patch('builtins.print'):
                    oof_scores.main()
            self.assertEqual((Path(temporary) / 'train/split_manifest.csv').read_bytes(),
                             (Path(temporary) / 'oof/split_manifest.csv').read_bytes())
            self.assertEqual(sorted(p.name for p in Path(temporary).iterdir()), ['groups.csv', 'input.csv', 'oof', 'train'])


if __name__ == '__main__':
    unittest.main()
