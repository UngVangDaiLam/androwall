import unittest
import numpy as np
import pandas as pd
from scanner.binary_metrics import metrics, recall_constrained_threshold
from scanner.group_split import target_labels


class BinaryTests(unittest.TestCase):
    def test_mapping_keeps_source_labels_intact(self):
        df = pd.DataFrame({'label': ['Benign', 'Adware', 'Banking', 'SMS', 'Riskware']})
        self.assertEqual(target_labels(df, 'binary').tolist(), ['Benign', 'Malware', 'Malware', 'Malware', 'Malware'])
        self.assertEqual(df['label'].iloc[-1], 'Riskware')
        with self.assertRaises(ValueError):
            target_labels(pd.DataFrame({'label': ['unknown']}), 'binary')

    def test_threshold_uses_development_recall_constraint(self):
        y = np.array([0, 0, 1, 1, 1, 1])
        scores = np.array([0.1, 0.8, 0.3, 0.6, 0.7, 0.9])
        threshold = recall_constrained_threshold(y, scores, 0.75)
        self.assertEqual(threshold, 0.6)
        result = metrics(y, scores, threshold)
        self.assertEqual(result['recall'], 0.75)
        self.assertEqual((result['tp'], result['fp'], result['tn'], result['fn']), (3, 1, 1, 1))
        self.assertEqual(result['fpr'], 0.5)

    def test_zero_observed_false_positives_does_not_mean_zero_upper_bound(self):
        result = metrics([0, 0, 1], [0.01, 0.02, 0.9])
        self.assertEqual(result['fpr'], 0)
        self.assertGreater(result['fpr_wilson95'][1], 0)
        self.assertIsNone(metrics([1], [0.9])['fpr'])


if __name__ == '__main__':
    unittest.main()
