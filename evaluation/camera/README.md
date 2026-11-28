# Photographed QR codes

This test uses consecutive photos 01 through 10 from ZXing’s qrcode-3 collection, selected before scanning. Photos 01 through 09 contain nine views of one printed URL. Photo 10 contains a different, non-URL payload. The project downloads the original images and answer keys to a temporary directory. [Pinned upstream fixtures](https://github.com/zxing/zxing/tree/f0f1a94439db0300ff0c4618f4e0a41aa630aeac/core/src/test/resources/blackbox/qrcode-3) · [Upstream license](https://github.com/zxing/zxing/blob/f0f1a94439db0300ff0c4618f4e0a41aa630aeac/LICENSE)

With the training dependencies installed, run these commands from the project root. The first command downloads and checks the fixtures. The second repeats the check offline.

```powershell
.\.venv\Scripts\python camera_check.py --download
.\.venv\Scripts\python camera_check.py
```

Every case uploads the original PNG through Flask's `POST /scan` endpoint. Each URL case passes when the response is HTTP 200, the URL displayed in the HTML matches the upstream text exactly, and the page contains a verdict. The control must return the specific unsupported-URL message with HTTP 400 and no verdict. The results record the fixture checksum, model checksum, and outcome of each upload. This collection has no phishing labels.

## Visual review

All ten originals are 240 × 240 pixels. Photos 03 and 05 show a smaller code alongside print. Photo 04 is tilted, and photo 07 shows perspective distortion. Photo 10 shows a separate square label. The nine URL responses displayed the expected address. The page for photo 04 included its destination host, warning, and model score. The control returned an unsupported-URL message.

To repeat the review in a browser, run the scanner and upload 03.png, 04.png, and 10.png from the cache path printed by the script. For the first two, compare the displayed text with the matching local `.txt` file. For the last, check that the page explains the unsupported payload. A usability study with people requires participant observations.
