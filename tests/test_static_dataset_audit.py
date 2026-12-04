import unittest
from scripts.audit_static_dataset import make_groups, plan_split, CLASSES


class DatasetAuditTests(unittest.TestCase):
    def test_transitive_package_and_vector_groups(self):
        rows = [dict(sha256=str(i), package_name=p, label='Adware', x=x)
                for i, (p, x) in enumerate([('p', 1), ('p', 2), ('q', 2), ('z', 3)])]
        entries = make_groups(rows, ['x'])
        self.assertEqual(len({r['leakage_group'] for r in entries[:3]}), 1)
        self.assertNotEqual(entries[2]['leakage_group'], entries[3]['leakage_group'])

    def test_split_blocks_missing_classes_and_indivisible_groups(self):
        self.assertIsNone(plan_split([dict(label='Adware', leakage_group='a')])[0])
        self.assertIsNone(plan_split([dict(label=label, leakage_group='a') for label in CLASSES])[0])

    def test_binary_split_does_not_require_all_source_groups(self):
        entries = [dict(label=label, leakage_group=label + str(i))
                   for label in ['Adware', 'Benign'] for i in range(20)]
        split, _ = plan_split(entries, task='binary')
        self.assertIsNotNone(split)
        self.assertEqual({r['label'] for r in split if r['split'] == 'test'}, {'Adware', 'Benign'})

    def test_split_is_reproducible_and_group_disjoint(self):
        entries = [dict(label=label, leakage_group=label + str(i), sha256=label + str(i))
                   for label in sorted(CLASSES) for i in range(20)]
        first, reason = plan_split(entries)
        self.assertEqual((first, reason), plan_split(entries))
        train = {r['leakage_group'] for r in first if r['split'] == 'train'}
        test = {r['leakage_group'] for r in first if r['split'] == 'test'}
        self.assertFalse(train & test)
        self.assertEqual({r['label'] for r in first if r['split'] == 'test'}, CLASSES)


if __name__ == '__main__':
    unittest.main()
