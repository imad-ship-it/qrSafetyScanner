# QRShield

Run the local scanner with the instructions below. Try **University fees (demo)** and upload `demo/fees.png` and `demo/substitution.png` together. The first address matches the local record. The second changes the host and must produce a destination mismatch. Both examples use reserved example domains. The comparison is exact, including the path, query and fragment. Any change raises the top alert. An exact match never cancels a warning. To add profiles, edit `destinations.json` using independently confirmed full addresses and restart Flask. Protect that file. This is an address comparison and provides no proof of a QR issuer's identity.

The scanner accepts pasted HTTP(S) addresses, camera captures on localhost or HTTPS, or up to eight images per batch. The camera sends one frame when you press Capture. Total uploads are limited to approximately 5 MiB per request and 12 megapixels per image. The optional host history retains six hosts in browser session storage. Clear the session before sharing a device. Printed reports contain complete URLs which may include private data. Keep the local server on loopback. Only the manual VirusTotal link opens an external service and discloses the hostname to that service.

The detector retains the original model. Brand similarity, path and query observations are advisory. None changes the statistical score. A selected destination profile can independently raise an alert. The dashboard uses stored experimental results, separate from tab activity.

## Reproduce the QRShield experiments

After installing the training requirements below, run these in order with both source files present.

```powershell
.\.venv\Scripts\python -m unittest discover -s tests -v
.\.venv\Scripts\python benchmark.py
.\.venv\Scripts\python experiment.py
```

The first experiment writes `evaluation/benchmark.json` without replacing the live model. It adds 1,294 previously excluded, distinct URLs only on primary training domains. All candidates use the same eight hostname features and validation threshold policy. Both test sets remain domain-disjoint from training. The second collection now contributes training examples, so the new external test is a domain holdout, not a fully unseen source. Random forest won validation F1 but raised the external false-positive rate from 16.87% to 25.18%. Restart the app to reload updated metrics.

The second experiment writes `evaluation/workflow.json` for 400 labeled codes and 180 synthetic comparison trials. Timing varies by machine. To repeat the optional UI check with installed Chrome, install `playwright==1.66.0` in the virtual environment and run `browser_check.py`. It uses a simulated camera. The original training commands below overwrite baseline files and are unnecessary for the new experiments.

Upload a PNG or JPEG to inspect a QR link before opening it. The Flask app displays the original QR text, the browser-normalized destination hostname, the rule-based verdict and the model score. It processes uploads in memory without contacting the destination.

## Run locally on Windows

From the project directory, create the environment on a fresh checkout and install the runtime dependencies.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m flask --app app run --port 5050
```

Open http://127.0.0.1:5050. The included `model.json` lets the scanner run offline. Images must contain one QR code and fit within 5 MiB and 12 megapixels.

## Demonstrate a scan

1. Upload `demo/ordinary.png`. Read the host and the “No strong warning detected” message.
2. Upload `demo/warning.png`. Identify the destination host and explain which rules triggered the warning.
3. Upload `demo/plain-text.png`. A non-web payload receives an explanation without a verdict.

The scanner combines eight URL checks with logistic regression on eight hostname features. Either component can raise the warning level. “No strong warning detected” is the UI wording for the internal `Safe` tier. The percentage is a model score. Phishing pages on legitimate hosts and ordinary-looking phishing links can receive low scores.

## Evaluation design

The primary corpus is the PhiUSIIL dataset by Arvind Prasad and Shalini Chandra (CC BY 4.0). Training uses raw URLs and labels. After exact deduplication and removal of conflicting labels and unsupported inputs, a stable hash of each registrable domain assigns its URLs to training, validation or testing. Validation selects the warning cutoff by hybrid F1 and the higher cutoff by a target of 95% observed precision for Dangerous. The evaluation compares rules, model and hybrid on the same held-out URLs. [Primary dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

The independent benchmark uses the version 3 dataset by Abdelhakim Hannousse and Salima Yahiouche (CC BY 4.0). Evaluation checks the source checksum and excludes registrable domains appearing anywhere in the primary corpus. The frozen model scores the remaining historical URL labels offline. The report records the false alerts on legitimate deep links, defined here as a non-root path or a query. Five separately selected official pages exercise common QR uses, including menus, visitor information and payments, through the image upload form. Their sources and individual outcomes are in `external-results.json`. [Independent dataset](https://doi.org/10.17632/c2gw7fy2j4.3)

Both reports count Suspicious and Dangerous as alerts. URL-level recall weights each phishing URL equally. Domain-balanced recall first calculates recall within each phishing registrable domain and weights those domains equally. Each report also gives confusion counts, labels within each verdict tier, and performance after excluding the largest phishing domain.

## Original baseline results

| Corpus | Method | Precision | Recall | False-positive rate | Domain-balanced recall |
| --- | --- | ---: | ---: | ---: | ---: |
| Primary holdout · 36,502 URLs | Rules | 100.00% | 0.59% | 0.00% | 0.56% |
| Primary holdout | Model | 83.64% | 65.31% | 10.34% | 31.56% |
| Primary holdout | Hybrid | 83.65% | 65.35% | 10.34% | 31.62% |
| Independent · 8,462 URLs | Rules | 95.42% | 3.05% | 0.14% | 3.56% |
| Independent | Model | 68.37% | 38.60% | 16.73% | 32.75% |
| Independent | Hybrid | 68.25% | 38.70% | 16.87% | 32.86% |

The primary holdout contained zero legitimate non-root paths. One hosting domain accounted for 35.0% of its phishing URLs. The rules added seven phishing detections to the model on that holdout. On the independent corpus, they added four detections and six false alarms. The hybrid flagged 495 of 2,579 legitimate deep links. All five selected official pages decoded correctly through the upload form, and the transit planner received a false warning. [Primary results](results.json) · [Independent results](external-results.json)

The labeled QR batch decoded 50 of 50 generated images and correctly classified 35. A separate photographic check decoded nine views of one printed URL exactly and correctly handled one non-URL control. The linked guide records the visual review and identifies photos to use for a manual demonstration. Participant usability testing is still open. [Photograph test and guide](evaluation/camera/README.md) · [Photograph outcomes](camera-results.json)

## Reproduce the checks

Save the primary archive as `phiusiil.zip` and the independent source CSV as `dataset_B_05_2020.csv` in the project directory. The CSV's SHA-256 is `21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c`.

```powershell
.\.venv\Scripts\python -m pip install -r requirements-training.txt
.\.venv\Scripts\python -m unittest discover -s tests -v
.\.venv\Scripts\python train.py
.\.venv\Scripts\python evaluate_external.py
```

`train.py` writes the model and `results.json`. The upload check attempts 25 randomly selected images per class with a fixed seed, records failures and compares the displayed URL and verdict with the expected values. `evaluate_external.py` writes `external-results.json`. Restart Flask after retraining to load the new model.
