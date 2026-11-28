import unittest
from unittest.mock import Mock

import numpy as np
from flask import Response

from classifier import features
from train import choose_thresholds, domain_group, evaluate, qr_check


def observation(host, verdict="Safe", path="/"):
    return dict(url=f"https://{host}{path}", host=host, verdict=verdict, reasons=[])


# A model that leaves every lexical verdict at Safe, for isolating rule behavior.
LOW_MODEL = {
    "weights": dict.fromkeys(features("example.org"), 0),
    "centers": dict.fromkeys(features("example.org"), 0),
    "intercept": -10, "threshold": 0.5, "high": 0.9,
}


class EvaluationTests(unittest.TestCase):
    def test_per_method_domain_weights_and_alert_changes(self):
        phishing = [
            (observation("a.example.org", "Dangerous", "/a"), 1),
            (observation("b.example.org", "Suspicious", "/b"), 1),
            (observation("example.org", "Suspicious", "/c"), 1),
            (observation("example.net"), 1),
        ]
        legitimate = [(observation("www.example.com", path="/menu?today=1"), 0)]
        report = evaluate(phishing + legitimate, LOW_MODEL)
        self.assertEqual(report["hybrid"]["tiers"]["Dangerous"], {"legitimate": 0, "phishing": 1})
        self.assertEqual(report["ml"]["fn"], 4)
        self.assertEqual(report["hybrid"]["recall"], 0.75)
        self.assertEqual(report["hybrid"]["domain_balanced"]["recall"], 0.5)
        self.assertEqual(report["hybrid"]["without_largest_phishing_domain"]["recall"], 0.0)
        self.assertEqual(report["concentration"]["largest_phishing_domain"], "example.org")
        self.assertEqual(report["ml_to_hybrid"], {"additional_true_positives": 3, "additional_false_positives": 0})
        self.assertEqual(report["coverage"]["legitimate"],
                         {"samples": 1, "nonroot_path": 1, "query_or_fragment": 1, "www_prefix": 1})

    def test_equivalent_domain_spellings_share_features_and_group(self):
        self.assertEqual(domain_group("account.example.co.uk."), domain_group("example.co.uk"))
        self.assertEqual(features("www.example.org."), features("example.org"))

    def test_validation_cutoffs_and_unattainable_precision(self):
        rows = [(observation("example.org"), label) for label in (1, 1, 0, 0)]
        scores = np.array([0.90, 0.46, 0.80, 0.05])
        warning, danger, report = choose_thresholds(rows, scores)
        self.assertLess(warning, danger)
        self.assertEqual(danger, 0.81)
        self.assertEqual(report["danger_precision"], 1.0)
        rows[-1][0]["verdict"] = "Dangerous"
        _, danger, report = choose_thresholds(rows, scores)
        self.assertIsNone(danger)
        self.assertEqual(report["danger_count"], 1)
        self.assertEqual(report["danger_precision"], 0)

    def test_upload_failures_do_not_hide_later_samples_or_label_errors(self):
        clean = observation("example.org")
        flagged = observation("example.net", "Dangerous")
        rows = [(clean, 0), (flagged, 1)] * 4

        def displayed(row, tier):
            return Response(f'<h2 data-verdict="{tier}">Result</h2><bdi data-decoded-url>{row["url"]}</bdi>')

        client = Mock()
        client.post.side_effect = [
            displayed(clean, "Safe"), displayed(clean, "Dangerous"),
            displayed(flagged, "Dangerous"), Response(status=400),
            Response(status=500), displayed(flagged, ""),
            displayed(flagged, "Suspicious"), displayed(flagged, "Dangerous"),
        ]
        counts = qr_check(rows, LOW_MODEL, client=client, per_class=4)
        self.assertEqual(client.post.call_count, 8)
        self.assertEqual(counts, dict(samples=8, decoded=5, correctly_classified=3,
                                      image_generation_failures=0, request_errors=1, decode_failures=1,
                                      wrong_payload=1, missing_verdict=1, wrong_verdict=2, label_errors=1))


if __name__ == "__main__":
    unittest.main()
