"""Evaluate the frozen scanner on a separate published corpus and official QR destinations."""
import csv
import hashlib
import json
from collections import Counter
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

import qrcode

from app import create_app
from classifier import MODEL, hybrid
from detection import assess
from train import ScanPage, domain_group, evaluate, load_splits, write_json

DATASET = Path("dataset_B_05_2020.csv")
DATASET_SHA256 = "21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c"
DATASET_DOI = "10.17632/c2gw7fy2j4.3"

# Official public pages selected before scoring. These are QR use cases, not a random sample.
DESTINATIONS = {
    "Restaurant menu": "https://www.mcdonalds.com/us/en-us/full-menu.html",
    "Museum visitor guide": "https://www.metmuseum.org/plan-your-visit",
    "Payment information": "https://www.irs.gov/payments",
    "Park visitor guide": "https://www.nps.gov/yell/planyourvisit/index.htm",
    "Transit journey planner": "https://tfl.gov.uk/plan-a-journey/",
}


def external_rows(known_domains):
    if hashlib.sha256(DATASET.read_bytes()).hexdigest() != DATASET_SHA256:
        raise ValueError("The input must match Mendeley dataset_B_05_2020.csv, version 3.")
    labels = {}
    counts = Counter()
    with DATASET.open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            if row["status"] not in {"legitimate", "phishing"}:
                raise ValueError("Unexpected external dataset label")
            labels.setdefault(row["url"], set()).add(row["status"])
            counts["source_rows"] += 1
    counts["duplicate_rows"] = counts["source_rows"] - len(labels)
    rows = []
    for url, classes in labels.items():
        if len(classes) != 1:
            counts["conflicting_urls"] += 1
            continue
        try:
            result = assess(url)
        except ValueError:
            counts["unsupported_urls"] += 1
            continue
        if domain_group(result["host"]) in known_domains:
            counts["excluded_primary_corpus_domain"] += 1
            continue
        rows.append((result, int("phishing" in classes)))
    counts["evaluated"] = len(rows)
    return rows, counts


def official_qr_checks(model):
    client = create_app(model=model).test_client()
    cases = []
    for use, url in DESTINATIONS.items():
        image = BytesIO()
        qrcode.make(url).save(image, format="PNG")
        image.seek(0)
        response = client.post("/scan", data={"image": (image, "sample.png")})
        page = ScanPage()
        page.feed(response.get_data(as_text=True))
        page.close()
        cases.append(dict(use=use, source=url, http_status=response.status_code,
                          exact_payload=page.url == url, tier=page.verdict))
    return cases


def main():
    model_bytes = MODEL.read_bytes()
    model = json.loads(model_bytes)
    known_domains = {domain_group(result["host"]) for split in load_splits() for result, _ in split}
    rows, counts = external_rows(known_domains)
    benign_deep_links = []
    for result, label in rows:
        location = urlsplit(result["url"])
        if label == 0 and (location.path.strip("/") or location.query):
            benign_deep_links.append(result)
    warnings = sum(hybrid(result, model)["verdict"] != "Safe" for result in benign_deep_links)
    report = dict(source_doi=DATASET_DOI, csv_sha256=DATASET_SHA256,
                  model_sha256=hashlib.sha256(model_bytes).hexdigest(),
                  filtering=dict(counts), **evaluate(rows, model),
                  legitimate_deep_links=dict(tested=len(benign_deep_links), flagged=warnings),
                  official_qr_uploads=official_qr_checks(model))
    write_json(Path("external-results.json"), report)
    print(f"Evaluated {len(rows)} independent URLs and {len(DESTINATIONS)} official QR destinations.")


if __name__ == "__main__":
    main()
