"""Offline QRShield experiments. Never replace the live scanner model."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit
import json

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier

from classifier import features, hybrid, load_model
from evaluate_external import external_rows
from train import choose_thresholds, domain_group, load_splits, metrics, write_json


def deep(r):
    url = urlsplit(r['url'])
    return bool(url.path.strip('/') or url.query)


def prepare():
    train, validation, test = load_splits()
    groups = [{domain_group(r['host']) for r, _ in rows} for rows in (train, validation, test)]
    assert sum(map(len, groups)) == len(set.union(*groups))
    seen = {r['url'] for r, _ in train}
    source, _ = external_rows(set())
    supplement = [(r, y) for r, y in source
                  if domain_group(r['host']) in groups[0] and r['url'] not in seen]
    independent, _ = external_rows(set.union(*groups))
    return train, supplement, validation, {'primary': test, 'independent': independent}


def matrix(rows):
    return np.log1p([list(features(r['host']).values()) for r, _ in rows])


def measure(rows, alerts):
    truth = np.array([bool(y) for _, y in rows])
    counts = Counter(domain_group(r['host']) for r, y in rows if y)
    weights = np.array([1/counts[domain_group(r['host'])] if y else 0 for r,y in rows])
    links = np.array([not y and deep(r) for r,y in rows])
    return dict(**metrics(truth, alerts), domain_recall=float(weights[alerts].sum()/len(counts)),
                legitimate_deep_links=int(links.sum()), deep_link_alerts=int(alerts[links].sum()))


def main():
    train, extra, val, tests = prepare()
    report = {'source_sha256': sha256(Path('phiusiil.zip').read_bytes()).hexdigest(),
              'original_train': len(train), 'extra': len(extra),
              'extra_legitimate': sum(1-y for _,y in extra),
              'extra_legitimate_deep_links': sum(deep(r) and not y for r,y in extra),
              'validation': len(val), 'models': {}}
    live = load_model()
    report['baseline'] = {k: measure(rows, np.array([hybrid(r, live)['verdict'] != 'Safe'
                                                   for r,_ in rows])) for k,rows in tests.items()}
    valid = matrix(val)
    matrices = {k: matrix(rows) for k,rows in tests.items()}
    for name, estimator in [
        ('logistic', LogisticRegression(max_iter=500)),
        ('random_forest', RandomForestClassifier(n_estimators=80, max_depth=14,
                                                min_samples_leaf=5, random_state=42, n_jobs=2)),
        ('xgboost', XGBClassifier(n_estimators=120, max_depth=5, learning_rate=.1,
                                 random_state=42, n_jobs=2, tree_method='hist'))]:
        rows = train + extra
        estimator.fit(matrix(rows), [y for _,y in rows])
        cutoff, _, policy = choose_thresholds(val, estimator.predict_proba(valid)[:,1])
        result = {'validation': policy}
        for k, subset in tests.items():
            alerts = estimator.predict_proba(matrices[k])[:,1] >= cutoff
            alerts |= np.array([r['verdict'] != 'Safe' for r,_ in subset])
            result[k] = measure(subset, alerts)
        report['models'][name] = result
        print(name, result, flush=True)
    report['validation_winner'] = max(report['models'], key=lambda k:
                                      report['models'][k]['validation']['hybrid_warning_f1'])
    write_json(Path('evaluation/benchmark.json'), report)


if __name__ == '__main__':
    main()
