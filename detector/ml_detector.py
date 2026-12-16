"""Reproducible UNSW-NB15 and KDD flow classification. Only locally created models are loaded."""
import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

from .ml_schema import read_frame, KDD_FEATURES, KDD_CATEGORICAL

CATEGORICAL = ['proto', 'service', 'state']
NUMERIC = '''dur spkts dpkts sbytes dbytes rate sttl dttl sload dload sloss dloss sinpkt
dinpkt sjit djit swin stcpb dtcpb dwin tcprtt synack ackdat smean dmean trans_depth
response_body_len ct_srv_src ct_state_ttl ct_dst_ltm ct_src_dport_ltm ct_dst_sport_ltm
ct_dst_src_ltm is_ftp_login ct_ftp_cmd ct_flw_http_mthd ct_src_ltm ct_srv_dst is_sm_ips_ports'''.split()
FEATURES = NUMERIC + CATEGORICAL
MODEL = Path(__file__).resolve().parents[1] / 'models' / 'random_forest.joblib'


def read_csv(raw):
    return read_frame(raw)


def schema(frame):
    if set(FEATURES) <= set(frame):
        return "UNSW-NB15", NUMERIC, CATEGORICAL
    if set(KDD_FEATURES) <= set(frame):
        return "KDD / NSL-KDD", [c for c in KDD_FEATURES if c not in KDD_CATEGORICAL], KDD_CATEGORICAL
    raise ValueError("Unrecognized feature schema. Supported ML datasets are UNSW-NB15 and KDD/NSL-KDD (41 features, optional label and difficulty). Train and test must use the same schema.")


def features(frame, bundle=None):
    if bundle is None:
        name, numeric, categorical = schema(frame)
    else:
        name = bundle.get("schema", "UNSW-NB15")
        numeric = bundle.get("numeric_columns", NUMERIC)
        categorical = bundle.get("categorical_columns", CATEGORICAL)
    columns = numeric + categorical
    missing = sorted(set(columns) - set(frame))
    if missing:
        raise ValueError(f'This model expects {name}. Train a new model with matching training and testing files. Missing features: ' + ', '.join(missing[:8]) + (' ...' if len(missing)>8 else ''))
    result = frame[columns].copy()
    for col in numeric:
        result[col] = pd.to_numeric(result[col], errors='coerce').replace([np.inf, -np.inf], np.nan).astype(float)
    for col in categorical:
        result[col] = result[col].fillna('Unknown').astype(str).str.strip()
        if result[col].nunique() > 512:
            raise ValueError('Unexpected number of categories in ' + col)
    if result[numeric].isna().all(axis=0).any():
        raise ValueError('One or more numeric features contain no valid numbers.')
    return result


def targets(frame, task):
    column = 'label' if task == 'Binary' else 'attack_cat'
    if column not in frame:
        raise ValueError('Evaluation/training requires ' + column)
    if task == 'Binary':
        values = pd.to_numeric(frame[column], errors='coerce')
        if not values.isin([0, 1]).all():
            raise ValueError('Binary labels must be 0 or 1.')
        return values.map({0: 'Normal', 1: 'Suspicious'})
    values = frame[column].fillna('').astype(str).str.strip()
    if (values == '').any() or values.nunique() > 100:
        raise ValueError('Invalid attack categories.')
    return values


def train(frame, task='Binary', trees=120):
    start = time.perf_counter()
    name, numeric, categorical = schema(frame)
    x, y = features(frame), targets(frame, task)
    if y.nunique() < 2:
        raise ValueError('Training requires at least two classes.')
    prep = ColumnTransformer([
        ('numeric', SimpleImputer(strategy='median'), numeric),
        ('category', OrdinalEncoder(handle_unknown='use_encoded_value', unknown_value=-1), categorical)])
    pipeline = Pipeline([('prepare', prep), ('forest', RandomForestClassifier(
        n_estimators=trees, max_depth=20, min_samples_leaf=2,
        class_weight='balanced_subsample', random_state=42, n_jobs=2))])
    pipeline.fit(x, y)
    baseline = {c: float(x[c].median()) for c in numeric}
    baseline.update({c: x[c].mode().iloc[0] for c in categorical})
    hashes = pd.util.hash_pandas_object(x, index=False).to_numpy()
    return dict(pipeline=pipeline, task=task, train_rows=len(x), baseline=baseline,
                train_hashes=hashes, train_seconds=time.perf_counter()-start,
                feature_columns=numeric+categorical, numeric_columns=numeric, categorical_columns=categorical, schema=name, seed=42)


def predict(bundle, frame):
    x = features(frame, bundle)
    pipeline = bundle['pipeline']
    proba = pipeline.predict_proba(x)
    choices = proba.argmax(axis=1)
    labels = pipeline.classes_[choices]
    result = frame.copy()
    result.insert(0, 'CSV row', np.arange(len(frame))+frame.attrs.get('csv_row_offset',2))
    result['Prediction'] = labels
    result['Model probability'] = proba.max(axis=1)
    result['Evidence source'] = 'Random Forest prediction'
    return result


def evaluate(bundle, frame):
    start = time.perf_counter()
    truth = targets(frame, bundle['task'])
    result = predict(bundle, frame)
    predicted = result['Prediction']
    classes = sorted(set(truth) | set(bundle['pipeline'].classes_))
    matrix = confusion_matrix(truth, predicted, labels=classes)
    report = classification_report(truth, predicted, labels=classes, output_dict=True, zero_division=0)
    normal = classes.index('Normal') if 'Normal' in classes else None
    fpr = None
    if normal is not None and matrix[normal].sum():
        fpr = float((matrix[normal].sum()-matrix[normal,normal])/matrix[normal].sum())
    hash_frame = features(frame, bundle)
    if "schema" not in bundle:
        for col in NUMERIC:
            hash_frame[col] = pd.to_numeric(frame[col],errors="coerce").replace([np.inf,-np.inf],np.nan)
    hashes = pd.util.hash_pandas_object(hash_frame, index=False).to_numpy()
    return dict(schema=bundle.get('schema','UNSW-NB15'), task=bundle['task'], test_rows=len(frame), train_rows=bundle['train_rows'],
                accuracy=float(accuracy_score(truth, predicted)), report=report, classes=classes,
                confusion=matrix.tolist(), false_positive_rate=fpr,
                feature_overlap_rows=int(np.isin(hashes,bundle['train_hashes']).sum()),
                train_seconds=bundle['train_seconds'], predict_seconds=time.perf_counter()-start), result


def importance(bundle):
    return pd.DataFrame({'Feature':bundle['feature_columns'], 'Importance':bundle['pipeline']['forest'].feature_importances_}).sort_values('Importance',ascending=False)


def explain(bundle, frame):
    """One-feature replacement sensitivity, relative to training median/mode."""
    x = features(frame.iloc[:1], bundle)
    columns = bundle["feature_columns"]
    pipeline = bundle['pipeline']
    probabilities = pipeline.predict_proba(x)[0]
    cls = int(probabilities.argmax())
    changes = pd.concat([x]*len(columns), ignore_index=True)
    for i,c in enumerate(columns):
        changes.loc[i,c] = bundle['baseline'][c]
    replaced = pipeline.predict_proba(changes)[:,cls]
    return pd.DataFrame({'Feature': columns, 'Observed value':[str(x.iloc[0][c]) for c in columns],
                         'Training reference':[str(bundle['baseline'][c]) for c in columns],
                         'Probability change':probabilities[cls]-replaced}).sort_values(
                             'Probability change', key=abs, ascending=False)


def persist(bundle, evaluation, path=MODEL, results=None):
    if results is not None:
        bundle = dict(bundle, saved_predictions=results)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix('.tmp')
    joblib.dump(bundle, temp, compress=3)
    temp.replace(path)
    path.with_suffix('.json').write_text(json.dumps(evaluation,indent=2),encoding='utf8')


def load_model(path=MODEL):
    return joblib.load(path)


def fingerprint(raw):
    return hashlib.sha256(raw).hexdigest()
