r"""oof_scores.py phai dung DUNG cau hinh cua train_static_model.py (mo hinh dang trien khai).

Doc train_static_model.py bang ast (khong chay file do, khong nap models/*.pkl).
Chay:  .\venv\Scripts\python.exe -B tests\test_oof_config.py -v
"""
import os
import sys
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from scanner import oof_scores  # noqa: E402


def _train_xgb_kwargs():
    import train_static_model
    from scanner.model_config import xgb_parameters
    expected = xgb_parameters('binary')
    actual = train_static_model.make_model('binary').get_params()
    assert all(actual[k] == value for k, value in expected.items())
    return expected


class TestOofConfig(unittest.TestCase):
    def test_tham_so_xgboost_khop_train_static_model(self):
        self.assertEqual(oof_scores.XGB_PARAMS, _train_xgb_kwargs())
        import train_static_model
        for task in ['binary', 'multiclass']:
            self.assertEqual(train_static_model.make_model(task).get_params(), oof_scores.make_model(task).get_params())

    def test_can_bang_lop_bang_sample_weight_khong_smote(self):
        src_oof = Path(oof_scores.__file__).read_text(encoding="utf-8")
        src_train = Path(ROOT, "train_static_model.py").read_text(encoding="utf-8")
        self.assertIn('compute_sample_weight("balanced"', src_train)
        self.assertIn('compute_sample_weight("balanced"', src_oof)
        self.assertNotIn("SMOTE(", src_oof)

    def test_shared_group_folds_default_five(self):
        from scanner import group_split
        src_oof = Path(oof_scores.__file__).read_text(encoding="utf-8")
        src_shared = Path(group_split.__file__).read_text(encoding="utf-8")
        self.assertIn("StratifiedGroupKFold(", src_shared)
        self.assertIn('prepare_plan(', src_oof)
        self.assertIn('ap.add_argument("--folds", type=int, default=5)', src_oof)


if __name__ == "__main__":
    unittest.main()
