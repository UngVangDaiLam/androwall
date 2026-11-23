"""Binary malware endpoint; thresholds chosen exclusively on development OOF."""
import math
import numpy as np


def recall_constrained_threshold(y, scores, target_recall=0.95):
    y, scores = np.asarray(y), np.asarray(scores, dtype=float)
    if set(y) != {0, 1} or not np.isfinite(scores).all() or not ((0 <= scores) & (scores <= 1)).all() or not 0 < target_recall <= 1:
        raise ValueError('Need binary OOF truth, finite probabilities and valid recall target')
    positives = np.sort(scores[y == 1])[::-1]
    required = math.ceil(target_recall * len(positives))
    # Highest threshold reaching the preregistered recall target on OOF positives.
    return float(positives[required - 1])


def metrics(y, scores, threshold=0.5):
    y, scores = np.asarray(y), np.asarray(scores, dtype=float)
    if len(y) != len(scores) or not set(y) <= {0, 1} or not np.isfinite(scores).all():
        raise ValueError('Invalid binary inputs')
    predicted = scores >= threshold
    tp = int(np.sum((y == 1) & predicted))
    fp = int(np.sum((y == 0) & predicted))
    tn = int(np.sum((y == 0) & ~predicted))
    fn = int(np.sum((y == 1) & ~predicted))
    negatives = fp + tn
    fpr = fp / negatives if negatives else None
    interval = None
    if negatives:
        z = 1.959963984540054
        denominator = 1 + z*z/negatives
        center = (fpr + z*z/(2*negatives))/denominator
        radius = z * math.sqrt(fpr*(1-fpr)/negatives + z*z/(4*negatives**2))/denominator
        interval = [max(0, center-radius), min(1, center+radius)]
    return {'count': len(y), 'threshold': float(threshold), 'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
            'recall': tp/(tp+fn) if tp+fn else None,
            'precision': tp/(tp+fp) if tp+fp else None,
            'f1': 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
            'fpr': fpr, 'fpr_wilson95': interval, 'benign_count': negatives,
            'accuracy': (tp+tn)/len(y) if len(y) else None}
