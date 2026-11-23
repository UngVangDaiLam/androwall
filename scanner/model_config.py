"""Shared experimental XGBoost parameters for trainer and development OOF."""


def xgb_parameters(task='binary'):
    if task not in ('binary', 'multiclass'):
        raise ValueError('Unknown task')
    return dict(n_estimators=300, max_depth=6, learning_rate=0.1,
                subsample=0.9, colsample_bytree=0.9, random_state=42,
                eval_metric='logloss' if task == 'binary' else 'mlogloss')
