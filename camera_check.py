"""Check original camera images through the scanner's multipart upload endpoint."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import gettempdir
from urllib.request import urlopen

from app import create_app
from classifier import MODEL
from detection import UNSUPPORTED_URL
from train import ScanPage, TIERS, write_json


REVISION = "f0f1a94439db0300ff0c4618f4e0a41aa630aeac"
SOURCE = f"https://raw.githubusercontent.com/zxing/zxing/{REVISION}/core/src/test/resources/blackbox/qrcode-3"
CACHE = Path(gettempdir()) / f"qr-photo-evaluation-{REVISION}"
CORPUS_SHA256 = "6be7c80bbb59e9eea6e5d59709fbee7b7bce8519753ceb6aa3784de9baf4631c"


def fixtures(download):
    checksum = sha256()
    files = {}
    for index in range(1, 11):
        for ext in ("png", "txt"):
            name = f"{index:02d}.{ext}"
            path = CACHE / name
            if download:
                CACHE.mkdir(parents=True, exist_ok=True)
                with urlopen(f"{SOURCE}/{name}", timeout=30) as response:
                    path.write_bytes(response.read())
            elif not path.is_file():
                raise SystemExit(f"Missing {name}. Run camera_check.py --download to populate the cache.")
            data = path.read_bytes()
            checksum.update(name.encode("ascii") + b"\0" + sha256(data).digest())
            files[name] = data
    if checksum.hexdigest() != CORPUS_SHA256:
        raise SystemExit("Camera fixture checksum mismatch. Refresh the pinned files with --download.")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="refresh the temporary fixture cache from ZXing")
    files = fixtures(parser.parse_args().download)
    model_bytes = MODEL.read_bytes()
    client = create_app(model=json.loads(model_bytes)).test_client()
    rows = []
    unique_urls = set()
    for index in range(1, 11):
        stem = f"{index:02d}"
        name = f"{stem}.png"
        key = files[f"{stem}.txt"].decode("utf-8")
        response = client.post("/scan", data={"image": (BytesIO(files[name]), name)})
        html = response.get_data(as_text=True)
        page = ScanPage()
        page.feed(html)
        page.close()
        expected_url = key.startswith(("https://", "http://"))
        if expected_url:
            unique_urls.add(key)
            passed = response.status_code == 200 and page.url == key and page.verdict in TIERS
        else:
            passed = response.status_code == 400 and UNSUPPORTED_URL in html and page.verdict is None
        rows.append(dict(image=name, expected="url" if expected_url else "unsupported",
                         status=response.status_code, verdict=page.verdict, passed=passed))

    report = dict(revision=REVISION, corpus_sha256=CORPUS_SHA256,
                  model_sha256=sha256(model_bytes).hexdigest(), distinct_expected_urls=len(unique_urls),
                  url_photos_passed=sum(r["passed"] for r in rows if r["expected"] == "url"),
                  unsupported_controls_passed=sum(r["passed"] for r in rows if r["expected"] == "unsupported"),
                  cases=rows)
    write_json(Path(__file__).with_name("camera-results.json"), report)
    print(f"{sum(r['passed'] for r in rows)}/{len(rows)} photograph checks passed. Cache: {CACHE}")
    return 0 if all(r["passed"] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
