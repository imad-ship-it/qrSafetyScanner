"""Train and evaluate the QR scanner using the original UCI PhiUSIIL archive."""
import csv
import hashlib
import json
import os
import random
from collections import Counter
from html.parser import HTMLParser
from io import BytesIO, TextIOWrapper
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
from zipfile import ZipFile

import numpy as np
import qrcode
import tldextract
from qrcode.exceptions import DataOverflowError
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score

from classifier import MODEL, features, hybrid
from detection import assess

TIERS = ("Safe", "Suspicious", "Dangerous")
SUFFIX = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def domain_group(host):
    host = host.removesuffix(".").removeprefix("[").removesuffix("]")
    return SUFFIX(host).top_domain_under_public_suffix or host


def load_splits(archive_path="phiusiil.zip"):
    labels = {}
    split_rows = [[], [], []]
    with ZipFile(archive_path) as archive:
        name = next(n for n in archive.namelist() if n.lower().endswith(".csv"))
        with archive.open(name) as stream:
            for row in csv.DictReader(TextIOWrapper(stream, encoding="utf-8-sig")):
                label = row["label"]
                if label not in {"0", "1"}:
                    raise ValueError("Unknown PhiUSIIL label")
                labels.setdefault(row["URL"], set()).add(label)
    for url, classes in labels.items():
        if len(classes) != 1:
            continue
        try:
            result = assess(url)
        except ValueError:
            continue
        group = domain_group(result["host"])
        bucket = int.from_bytes(hashlib.sha256(group.encode()).digest()[:4], "big") % 100
        split = 0 if bucket < 70 else 1 if bucket < 85 else 2
        split_rows[split].append((result, int(classes == {"0"})))
    return split_rows


def ratio(numerator, denominator):
    return float(numerator / denominator) if denominator else None


def metrics(actual, warning):
    tp = int(np.sum(actual & warning))
    fp = int(np.sum(~actual & warning))
    tn = int(np.sum(~actual & ~warning))
    fn = int(np.sum(actual & ~warning))
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, accuracy=ratio(tn + tp, len(actual)),
                precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn),
                false_positive_rate=ratio(fp, fp + tn))


def evaluate(rows, model):
    """Compare deployed decision logic on labeled (rules result, 0/1 phishing flag) pairs.

    Group-balanced recall and FPR give equal weight to each registrable domain
    present in the corresponding class. Undefined rates are represented by null.
    """
    actual = np.array([label for _, label in rows], dtype=bool)
    domains = np.array([domain_group(result["host"]) for result, _ in rows], dtype=str)
    benign_counts = Counter(domains[~actual].tolist())
    phishing_counts = Counter(domains[actual].tolist())
    top_domain, top_count = phishing_counts.most_common(1)[0] if phishing_counts else (None, 0)
    weights = np.array([1 / (phishing_counts if phish else benign_counts)[domain]
                        for domain, phish in zip(domains, actual)])
    remaining = domains != top_domain
    scan_results = [hybrid(result, model) for result, _ in rows]
    report = {}
    for method, key in (("rules", "baseline"), ("ml", "ml_verdict"), ("hybrid", "verdict")):
        verdicts = np.array([result[key] for result in scan_results], dtype=str)
        warning = verdicts != "Safe"
        recall = ratio(weights[actual & warning].sum(), len(phishing_counts))
        fpr = ratio(weights[~actual & warning].sum(), len(benign_counts))
        report[method] = {
            **metrics(actual, warning),
            "tiers": {tier: {"legitimate": int(np.sum(~actual & (verdicts == tier))),
                             "phishing": int(np.sum(actual & (verdicts == tier)))}
                      for tier in TIERS},
            "domain_balanced": {
                "recall": recall, "false_positive_rate": fpr,
                "balanced_accuracy": (1 + recall - fpr) / 2 if recall is not None and fpr is not None else None,
            },
            "without_largest_phishing_domain": metrics(actual[remaining], warning[remaining]),
        }

    new_alerts = np.array([r["ml_verdict"] == "Safe" and r["verdict"] != "Safe" for r in scan_results], dtype=bool)
    report["ml_to_hybrid"] = {
        "additional_true_positives": int(np.sum(actual & new_alerts)),
        "additional_false_positives": int(np.sum(~actual & new_alerts)),
    }
    report["concentration"] = {
        "legitimate_domains": len(benign_counts), "phishing_domains": len(phishing_counts),
        "largest_phishing_domain": top_domain, "phishing_urls_in_largest_domain": top_count,
        "share_of_phishing_urls": ratio(top_count, actual.sum()),
    }
    coverage = {"legitimate": Counter(), "phishing": Counter()}
    for result, label in rows:
        group = coverage["phishing" if label else "legitimate"]
        url = urlsplit(result["url"])
        group["samples"] += 1
        group["nonroot_path"] += bool(url.path.strip("/"))
        group["query_or_fragment"] += bool(url.query or url.fragment)
        group["www_prefix"] += result["host"].startswith("www.")
    report["coverage"] = {label: dict(counts) for label, counts in coverage.items()}
    return report


def choose_thresholds(rows, scores):
    """Select both policies using validation labels, before scoring held-out rows."""
    labels = np.array([label for _, label in rows], dtype=bool)
    rules_warn = np.array([r["verdict"] != "Safe" for r, _ in rows])
    rules_danger = np.array([r["verdict"] == "Dangerous" for r, _ in rows])
    candidates = [n / 100 for n in range(15, 86, 5)]
    threshold = max(candidates, key=lambda t: f1_score(labels, rules_warn | (scores >= t), zero_division=0))
    target = 0.95
    high = None
    for candidate in [n / 100 for n in range(50, 100)]:
        if candidate <= threshold:
            continue
        alerts = rules_danger | (scores >= candidate)
        if alerts.any() and labels[alerts].mean() >= target:
            high = candidate
            break
    danger = rules_danger.copy() if high is None else rules_danger | (scores >= high)
    selection = {
        "warning_threshold": threshold,
        "hybrid_warning_f1": float(f1_score(labels, rules_warn | (scores >= threshold), zero_division=0)),
        "danger_threshold": high, "target_danger_precision": target,
        "danger_count": int(danger.sum()), "danger_precision": ratio(labels[danger].sum(), danger.sum()),
    }
    return threshold, high, selection


class ScanPage(HTMLParser):
    """Read the displayed fields from the rendered upload response."""
    def __init__(self):
        super().__init__()
        self.url = None
        self.verdict = None
        self.reading_url = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "data-decoded-url" in attributes:
            self.reading_url = True
            self.url = ""
        if "data-verdict" in attributes:
            self.verdict = attributes["data-verdict"]

    def handle_endtag(self, tag):
        if self.reading_url:
            self.reading_url = False

    def handle_data(self, data):
        if self.reading_url:
            self.url += data


def qr_check(test, model, *, client=None, per_class=25):
    if client is None:
        from app import create_app
        client = create_app(model=model).test_client()
    rng = random.Random(42)
    counts = dict.fromkeys(("samples", "decoded", "correctly_classified", "image_generation_failures",
                            "request_errors", "decode_failures", "wrong_payload", "missing_verdict",
                            "wrong_verdict", "label_errors"), 0)
    for label in (0, 1):
        sample = rng.sample([r for r in test if r[1] == label], per_class)
        for i, (result, _) in enumerate(sample):
            counts["samples"] += 1
            url = result["url"]
            fmt = "JPEG" if i % 2 else "PNG"
            image = BytesIO()
            try:
                qrcode.make(url).convert("RGB").save(image, fmt)
            except DataOverflowError:
                counts["image_generation_failures"] += 1
                continue
            image.seek(0)
            response = client.post("/scan", data={"image": (image, "qr." + fmt.lower())})
            if response.status_code >= 500:
                counts["request_errors"] += 1
                continue
            page = ScanPage()
            page.feed(response.get_data(as_text=True))
            page.close()
            if response.status_code != 200 or page.url is None:
                counts["decode_failures"] += 1
                continue
            if page.url != url:
                counts["wrong_payload"] += 1
                continue
            counts["decoded"] += 1
            if page.verdict not in TIERS:
                counts["missing_verdict"] += 1
                continue
            if page.verdict != hybrid(result, model)["verdict"]:
                counts["wrong_verdict"] += 1
            if (page.verdict != "Safe") == label:
                counts["correctly_classified"] += 1
            else:
                counts["label_errors"] += 1
    return counts


def write_json(path, data):
    """Readers always see a complete JSON document when replacing an artifact."""
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stage:
        staged = Path(stage.name)
        try:
            json.dump(data, stage, indent=2, allow_nan=False)
            stage.write("\n")
        except BaseException:
            stage.close()
            staged.unlink(missing_ok=True)
            raise
    try:
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def main():
    train, validation, test = load_splits()
    names = list(features(train[0][0]["host"]))

    def matrix(rows):
        return np.log1p([list(features(result["host"]).values()) for result, _ in rows])

    training_features = matrix(train)
    clf = LogisticRegression(max_iter=500).fit(training_features, [y for _, y in train])
    scores = clf.predict_proba(matrix(validation))[:, 1]
    threshold, high, selection = choose_thresholds(validation, scores)
    model = dict(weights=dict(zip(names, clf.coef_[0])), intercept=clf.intercept_[0],
                 centers=dict(zip(names, training_features.mean(axis=0))), threshold=threshold, high=high)
    report = dict(train=len(train), validation=len(validation), test=len(test),
                  threshold_selection=selection, **evaluate(test, model), qr=qr_check(test, model))
    write_json(MODEL, model)
    write_json(Path("results.json"), report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
